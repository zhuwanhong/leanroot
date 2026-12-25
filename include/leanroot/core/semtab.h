#ifndef LEANROOT_CORE_SEMTAB_H
#define LEANROOT_CORE_SEMTAB_H

/*
 * System V 信号量的规矩（semget / semop / semtimedop / semctl；2026-11-19）。
 *
 * 为什么要它：安卓的内核不开 System V IPC、App 的 seccomp 也 TRAP 这几个号；非 Linux 宿主也可直接复用 —— 用它的程序
 * （fakeroot 的 faked、Apache 的 accept 锁、编译时选了 sysv 信号量的数据库……）拿到的是 ENOSYS。共享内存（shmtab.c）早就有。
 *
 * 宿主中立核心层（跟 shmtab.c、creds.c 一个道理）：这里是纯逻辑 —— 不碰 ptrace、不碰客体内存、不睡觉。
 * 「等」是这么分工的：
 *   · semop 现在做不了、又没给 IPC_NOWAIT：把调用方给的那个 waiter 排进这一组信号量的队里，回 LR_IPC_BLOCKED；
 *   · 之后别人动了这组信号量（semop、SETVAL / SETALL、退出时的 undo、IPC_RMID），**表这边替排着的人把那几步做掉**
 *     （内核的 update_queue 也是这样：叫醒之前操作已经替它做完了），在 waiter 上记下 done / result，调一下 wake 回调；
 *   · 调用方（leanroot 中由 tracer 把线程从 ppoll 叫出；其他宿主可自行唤醒）看见 done 就把 result 当返回值；
 *   · 被信号打断、超时、线程没了：调用方 lr_sem_cancel 把它从队里拿掉。
 *
 * 规矩照内核 ipc/sem.c：一次 semop 的几步要么全做、要么一步不做（中途做不下去的退回去）；SEM_UNDO 的账按进程记（共用
 * CLONE_SYSVSEM 的线程一份），最后一个放手的时候倒着加回去、夹在 [0, SEMVMX]；GETNCNT / GETZCNT 数的是「卡在这一格上」的人。
 *
 * 不带锁：调用方自己拿着它那把锁调（leanroot 单线程，多线程宿主自行加锁）。回的错是**宿主** errno 的负数（见 shmtab.c 文件头）。
 */

#include <stddef.h>
#include <stdint.h>

#include "creds.h"
#include "ipcperm.h"

#define LR_SEMMNI 32000      /* 最多几组（Linux 默认） */
#define LR_SEMMSL 32000      /* 一组最多几个 */
#define LR_SEMMNS 1024000000 /* 全系统最多几个（SEMMNI * SEMMSL） */
#define LR_SEMOPM 500        /* 一次 semop 最多几步 */
#define LR_SEMVMX 32767      /* 值的上限 */
#define LR_SEMDS_MAX 104     /* struct semid64_ds：asm-generic（aarch64）88 字节，x86_64 自己的那份 104 字节 */
#define LR_SEMINFO_SIZE 40   /* struct seminfo：十个 int */

#define LR_SEM_UNDO 0x1000
/* semctl 的命令（include/uapi/linux/sem.h；IPC_RMID / IPC_SET / IPC_STAT / IPC_INFO 是 0..3） */
#define LR_SEM_GETPID 11
#define LR_SEM_GETVAL 12
#define LR_SEM_GETALL 13
#define LR_SEM_GETNCNT 14
#define LR_SEM_GETZCNT 15
#define LR_SEM_SETVAL 16
#define LR_SEM_SETALL 17
#define LR_SEM_STAT 18
#define LR_SEM_INFO 19
#define LR_SEM_STAT_ANY 20

/* struct sembuf（6 字节，两个架构一样） */
typedef struct lr_sembuf {
  uint16_t num;
  int16_t op;
  int16_t flg;
} lr_sembuf_t;

/* 一个进程对一组信号量欠着的调整量（SEM_UNDO） */
typedef struct lr_sem_undo {
  struct lr_sem_undo *next;
  int id;
  uint32_t n;
  int16_t *adj;
} lr_sem_undo_t;

/* 一个进程的 undo 账（共用 CLONE_SYSVSEM 的线程一份；fork 出来的是空的；exec 留着）。计数归调用方管 */
typedef struct lr_sem_undos {
  int refs;
  lr_sem_undo_t *head;
  struct lr_sem_undos *next_all; /* 表里那条「所有的账」的链（SETVAL / SETALL / IPC_RMID 要挨个清） */
} lr_sem_undos_t;

struct lr_sem_set;

/* 排着队的一个人。调用方的（放在它自己那条线程的记录里）；ops 也是调用方的、排着的时候不能放 */
typedef struct lr_sem_waiter {
  struct lr_sem_waiter *next, *prev;
  struct lr_sem_set *set; /* 排在哪一组上；NULL = 没排着 */
  int done;               /* 别人替它做完了（或者那一组没了）：result 是返回值 */
  long result;
  int32_t pid;
  lr_sem_undos_t *undos;
  const lr_sembuf_t *ops;
  uint32_t nops;
  uint32_t blocking;      /* 上一次试卡在第几步（GETNCNT / GETZCNT 数它） */
  int alter;
  void *ctx;              /* 调用方的：哪条线程 */
} lr_sem_waiter_t;

typedef struct lr_sem_set {
  lr_ipc_perm_t perm;
  int64_t otime, ctime;
  uint32_t nsems;
  struct lr_sem_one {
    uint16_t val;
    int32_t pid;
  } *sem;
  lr_sem_waiter_t *q_head, *q_tail;
} lr_sem_set_t;

typedef struct lr_sem_tab {
  lr_sem_set_t **set; /* cap 个槽，用到了才长 */
  uint16_t *seq;      /* 每个槽下一次用的序号 */
  int cap, used;
  uint64_t used_sems;
  int x86_layout;     /* semid64_ds 用 x86_64 那一份布局（客体是 x86_64） */
  lr_sem_undos_t *all_undos;
  void (*wake)(lr_sem_waiter_t *w, void *ctx); /* 一个排着的人有结果了 */
  void *ctx;
  const struct lr_userns *owner; /* 这张表（这个 IPC 命名空间）归哪一层用户命名空间：NULL = 最外面那一层（init 之后调用方设） */
} lr_sem_tab_t;

void lr_sem_tab_init(lr_sem_tab_t *t, int x86_layout, void (*wake)(lr_sem_waiter_t *, void *), void *ctx);
/* 全删。还排着的人不管（调用方收场时自己的线程也都没了）；还没放手的 undo 账从链上摘掉、不再动 */
void lr_sem_tab_free(lr_sem_tab_t *t);

lr_sem_set_t *lr_sem_find(lr_sem_tab_t *t, int id, int *slot);

/* semget：回 id 或 -errno */
long lr_sem_get(lr_sem_tab_t *t, const lr_creds_t *c, int32_t key, int nsems, int flg, int64_t now);

/* semop / semtimedop 的那几步（ops 已经从客体读进来了）。回 0（做完了）、-errno、或者 LR_IPC_BLOCKED（w 排上了队）。
   undos：这个进程的 undo 账；有哪一步带 SEM_UNDO 而它是 NULL 回 -ENOMEM。w 不能是 NULL */
long lr_sem_op(lr_sem_tab_t *t, const lr_creds_t *c, int32_t pid, lr_sem_undos_t *undos, int id, const lr_sembuf_t *ops, uint32_t nops,
               int64_t now, lr_sem_waiter_t *w);
/* 不等了（信号、超时、线程没了）：从队里拿掉。没排着的什么都不做 */
void lr_sem_cancel(lr_sem_waiter_t *w);

/* semctl 要一块多大的缓冲（IPC_STAT 的结构、GETALL / SETALL 的数组……；0 = 不用），*in = 1：先从客体读进来再调 lr_sem_ctl */
size_t lr_sem_ctl_io(lr_sem_tab_t *t, int id, int cmd, int *in);
/* semctl。cmd 已经去掉 IPC_64；arg 是第四个参数原样（SETVAL 取它的低 32 位）。io 是上面那块缓冲，io_ok = 0：要读的没读进来（EFAULT 留给这边
   按内核的先后报）。*out：要写回客体多少字节。回系统调用的返回值或 -errno */
long lr_sem_ctl(lr_sem_tab_t *t, const lr_creds_t *c, int32_t pid, int id, int semnum, int cmd, unsigned long arg, uint8_t *io, int io_ok,
                size_t *out, int64_t now);

/* /proc/sysvipc/sem 的内容（内核 ipc/sem.c 的格式：一行表头、每组一行）。malloc 的；内存不够 NULL */
char *lr_sem_proc_text(const lr_sem_tab_t *t);

/* undo 账：new 回一份计数 1 的（内存不够 NULL）；unref 到 0 就是「进程没了」—— 欠着的调整量加回去（内核的 exit_sem），排着的人该醒的醒 */
lr_sem_undos_t *lr_sem_undos_new(lr_sem_tab_t *t);
void lr_sem_undos_unref(lr_sem_tab_t *t, lr_sem_undos_t *u, int32_t pid, int64_t now);

#endif

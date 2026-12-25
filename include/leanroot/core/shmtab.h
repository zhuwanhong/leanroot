#ifndef LEANROOT_CORE_SHMTAB_H
#define LEANROOT_CORE_SHMTAB_H

/*
 * System V 共享内存的「段表」（shmget / shmctl 的规矩：键、权限、IPC_STAT 的布局、IPC_RMID 之后的去留）。
 *
 * 宿主中立核心层实现：leanroot（sysvshm.c：tracer 替客体执行 openat + mmap）与其他宿主（内核层自行映射）
 * 可共用同一套状态机与规则 —— 跟 creds.c 一个道理。
 * 纯逻辑：不碰 ptrace、不碰客体内存、不碰文件（「段背后是什么」由调用方给的两个回调管）。规矩照内核 ipc/shm.c、ipc/util.c。
 *
 * 不带锁：调用方自己拿着它那把锁调（leanroot 单线程，多线程宿主自行加锁）。
 */

#include <stddef.h>
#include <stdint.h>

#include "creds.h"

#define LR_SHMMNI 4096 /* 最多几段（Linux 默认） */
#define LR_SHMDS_SIZE 112 /* struct shmid64_ds（asm-generic 64 位：aarch64、x86_64 同一个布局） */

/* Linux 的常数（include/uapi/linux/ipc.h、shm.h） */
#define LR_IPC_PRIVATE 0
#define LR_IPC_CREAT 01000
#define LR_IPC_EXCL 02000
#define LR_IPC_RMID 0
#define LR_IPC_SET 1
#define LR_IPC_STAT 2
#define LR_IPC_INFO 3
#define LR_SHM_LOCK 11
#define LR_SHM_UNLOCK 12
#define LR_SHM_STAT 13
#define LR_SHM_INFO 14
#define LR_SHM_STAT_ANY 15
#define LR_SHM_RDONLY 010000
#define LR_SHM_RND 020000
#define LR_SHM_REMAP 040000
#define LR_SHM_EXEC 0100000
#define LR_SHM_DEST 01000   /* shm_perm.mode 里：标了删除、等最后一个人走 */
#define LR_SHM_LOCKED 02000 /* shm_perm.mode 里：SHM_LOCK 过 */

typedef struct lr_shm_seg {
  int32_t key;
  uint64_t size;
  uint32_t uid, gid, cuid, cgid, mode; /* mode：低 9 位权限 + SHM_DEST / SHM_LOCKED */
  uint16_t seq;
  int64_t atime, dtime, ctime;
  int32_t cpid, lpid;
  uint64_t nattch;
  void *backing; /* 段背后的东西（调用方的：其他宿主可为自定义句柄，leanroot 是一个文件） */
} lr_shm_seg_t;

typedef struct lr_shm_tab {
  lr_shm_seg_t *seg[LR_SHMMNI];
  uint16_t seq[LR_SHMMNI]; /* 每个槽下一次用的序号：删掉再建，id 不重样 */
  int used;
  uint64_t page;                              /* 段的大小按它取整（客体的页） */
  void *(*make)(uint64_t size, void *ctx);    /* 建一段的底子；失败回 NULL */
  void (*drop)(void *backing, void *ctx);     /* 删掉一段的底子 */
  void *ctx;
  const struct lr_userns *owner; /* 这张表（这个 IPC 命名空间）归哪一层用户命名空间：NULL = 最外面那一层（init 之后调用方设） */
} lr_shm_tab_t;

/* 新表：page 是客体的页大小（段的大小、IPC_INFO 的数按它算） */
void lr_shm_tab_init(lr_shm_tab_t *t, uint64_t page, void *(*make)(uint64_t, void *), void (*drop)(void *, void *), void *ctx);
/* 全删（tracer / App 收场） */
void lr_shm_tab_free(lr_shm_tab_t *t);

/* id → 段（序号对不上 = 那一段已经没了）。slot 可以是 NULL */
lr_shm_seg_t *lr_shm_find(lr_shm_tab_t *t, int id, int *slot);
int lr_shm_id(const lr_shm_tab_t *t, int slot);
/* 内核的 ipcperms：want 是 4（读）/ 6（读写）这种三位；有效 uid 是 0 的不受限（CAP_IPC_OWNER） */
int lr_shm_may(const lr_creds_t *c, const struct lr_userns *owner, const lr_shm_seg_t *s, int want);

/* shmget：回 id 或 -errno（errno 是 Linux 的数，具体见 shmtab.c） */
long lr_shm_get(lr_shm_tab_t *t, const lr_creds_t *c, int32_t pid, int32_t key, uint64_t size, int flg, int64_t now);

/* shmat 的前半截：查 id、按权限挡、取整地址。回 0 并给出段和要映射的长度；或者 -errno。
   *addr 进来是客体给的、出去是取整过的（0 = 自己挑） */
long lr_shm_at_check(lr_shm_tab_t *t, const lr_creds_t *c, int id, int flg, uint64_t *addr, lr_shm_seg_t **seg, uint64_t *len);
/* 挂上了 / 摘掉了一个（计数、时间、最后操作的 pid）。detach 之后标了删除、又没人挂着的当场删 */
void lr_shm_attached(lr_shm_tab_t *t, int id, int32_t pid, int64_t now);
void lr_shm_detached(lr_shm_tab_t *t, int id, int32_t pid, int64_t now);
/* fork 出来的又挂了一份（只加计数，Linux 的 shm_open） */
void lr_shm_forked(lr_shm_tab_t *t, int id);

/* /proc/sysvipc/shm 的内容（内核 ipc/shm.c 的格式；驻留 / 换出去了多少量不到，报 0）。malloc 的；内存不够 NULL */
char *lr_shm_proc_text(const lr_shm_tab_t *t);

/* shmctl 要从客体读进来多少字节（IPC_SET：一整个 shmid64_ds；别的 0）。cmd 已经去掉 IPC_64 */
size_t lr_shm_ctl_in(int cmd);
/* shmctl。io 进来是读进来的那份（IPC_SET），出去是要写回客体的（*out 字节；0 = 不写）。回值是系统调用的返回值或 -errno */
long lr_shm_ctl(lr_shm_tab_t *t, const lr_creds_t *c, int id, int cmd, uint8_t io[LR_SHMDS_SIZE], size_t *out, int64_t now);

#endif

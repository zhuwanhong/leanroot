#ifndef LEANROOT_SYSVSHM_H
#define LEANROOT_SYSVSHM_H

/*
 * System V 共享内存（shmget / shmat / shmdt / shmctl；2026-11-09）—— leanroot（Linux ptrace）的做法。
 *
 * 为什么要它：安卓的内核不开 System V IPC，App 的 seccomp 白名单里也没有这几个号（bionic 的 SYSCALLS.TXT 没有，
 * 不在白名单的一律 SECCOMP_RET_TRAP）—— PostgreSQL 起来时一定要一小段，`initdb` 停在
 * 「could not create shared memory segment: Function not implemented」。
 *
 * 规矩（键、权限、IPC_STAT、IPC_RMID）是跟 其他宿主共用的 shmtab.c；这里管「怎么挂上」：
 *   · 一段 = tracer 临时目录里的一个文件（<LEANROOT_TMP_DIR>/sysv-<tracer pid>/<槽号>），tracer 收场时整个目录删掉；
 *   · shmget / shmctl / 找不到的 shmdt：tracer 里直接算出结果，客体那条系统调用不执行；
 *   · shmat：tracer **替客体依次执行** openat(那个文件) → mmap(MAP_SHARED) → close —— 每一步改好寄存器、把 PC 退回那条 svc
 *     让它重跑、在出口停上读结果；最后寄存器恢复成接管那一刻的、填上映射到的地址。shmdt 同样替它 munmap；
 *   · 期间来的信号先扣住（不然信号处理函数里的系统调用会被当成「替它执行的那一条」），做完用 tgkill 补发（附带的说明丢了）。
 * 接管点：seccomp 加速下 shm* 在我们自己的过滤器里是 TRAP（安卓 App 那层本来也 TRAP）—— 一律从 SIGSYS 那一停接；
 * 纯 ptrace 下在入口停接（先换成 getpid，到它的出口再开始）。
 *
 * 挂载的账按地址空间记（lr_shm_mm_t）：clone 出来共用地址空间的线程共用一份，fork / vfork 出来的抄一份（计数 +1），
 * exec、整个进程没了全摘。客体自己 munmap / MAP_FIXED 盖掉的：不去拦每一次 munmap（那会拖慢所有程序），
 * 而是在要用计数之前（shmctl、shmdt）读一眼 /proc/<pid>/maps 核对，映射不在了的摘掉。
 *
 * 跟 Linux 还不一样的：
 *   · 段表按 tracer 记 —— 每个 leanroot（终端的一个标签、agent 的一条命令）各是一个「IPC 命名空间」。用得着同一段的进程本来就在
 *     同一个 leanroot 里（主进程一退，leanroot 把剩下的都收掉）；其他宿主是整个 App 一张表；
 *   · 扣下的信号补发时说明（siginfo）没了，变成 tracer 发的 SI_TKILL；
 *   · vfork 出来的子进程当成另一个地址空间记（计数 +1、exec 时 −1，净数一样）。
 */

#include <stdint.h>
#include <sys/types.h>

#include "arch.h"
#include "tracer.h"

typedef struct lr_shm_att {
  unsigned long start, len;
  int id;
  lr_shm_tab_t *tab;     /* 哪个 IPC 命名空间的段表 */
  struct lr_nsobj *ns;   /* 那个命名空间（NULL = 最初那个）：拿着一个引用 —— 挂着段，那个命名空间就还在（内核一样） */
  int remote;
  uint64_t remote_att_id;
  ino_t remote_ino;
} lr_shm_att_t;

/* 一个地址空间挂着的那几段 */
typedef struct lr_shm_mm {
  int refs;
  pid_t pid;           /* 这个地址空间里的一条线程：读 /proc/<pid>/maps 核对用 */
  size_t n, cap;
  lr_shm_att_t *att;
  struct lr_shm_mm *next_mm; /* tracer 那张「所有地址空间」的链（核对时挨个看） */
} lr_shm_mm_t;

/* 替客体执行到一半的那件事（一条线程同时只有一件） */
typedef struct lr_shm_op {
  int state;           /* LR_SHMOP_*（sysvshm.c） */
  int kind;            /* shmat / shmdt */
  int step;
  lr_regs_t orig;      /* 接管那一刻的寄存器：做完照它恢复，换上返回值 */
  int id, flg;
  lr_shm_tab_t *tab;   /* shmat：接管那一刻它所在的 IPC 命名空间的段表 */
  struct lr_nsobj *ns;
  int remote;
  char *remote_path;
  ino_t remote_ino;
  unsigned long addr, len, mapped, scratch;
  long fd, result;
  unsigned long inj_nr;
  uint64_t deferred;   /* 期间扣下的信号（位 sig-1） */
} lr_shm_op_t;

int lr_sysvshm_init(lr_tracer_t *t);
void lr_sysvshm_free(lr_tracer_t *t);

/* 是不是 shmget / shmat / shmdt / shmctl */
int lr_sysvshm_nr(unsigned long nr);

/* 接管一条 shm* 系统调用。r 是此刻的寄存器（参数还在）。
   at_entry = 0：SIGSYS 那一停（那条没执行、PC 已经在 svc 后面）—— 要替它执行的话这里当场开始、并且已经把 tracee 放走，回 2；
   at_entry = 1：纯 ptrace 的入口停 —— 一律回 1（调用方把它换成 getpid、等出口；出口停交给 lr_sysvshm_stop：
     当场就有结果的在那儿填，要替它执行的从那儿开始）；
   SIGSYS 那一停当场就有结果的回 0，*ret 是返回值（调用方照它原来的路填回去）。 */
int lr_sysvshm_take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int at_entry, long *ret);

/* 这条线程正在被替着执行（tracer.c 每一停先问这个）。 */
int lr_sysvshm_busy(const lr_tracee_t *e);
/* 正在被替着执行的那条线程的一停：sig 是 WSTOPSIG，event 是 st >> 16。
   回 -1：已经把它放走了；回 >= 0：调用方按平常的规矩放走它（tracee_resume），带这个信号。 */
int lr_sysvshm_stop(lr_tracer_t *t, lr_tracee_t *e, int event, int sig);

/* fork / vfork / clone 事件（flags：clone 的标志，看 CLONE_VM / CLONE_VFORK）、exec 成功、这条线程没了（删之前调） */
void lr_sysvshm_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, unsigned long flags);
void lr_sysvshm_exec(lr_tracer_t *t, lr_tracee_t *e);
void lr_sysvshm_gone(lr_tracer_t *t, lr_tracee_t *e);

#endif

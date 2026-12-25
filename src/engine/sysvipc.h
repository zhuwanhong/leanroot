#ifndef LEANROOT_SYSVIPC_H
#define LEANROOT_SYSVIPC_H

/*
 * System V 信号量和消息队列（sem* / msg*；2026-11-19）—— leanroot（Linux ptrace）的做法。共享内存在 sysvshm.c。
 *
 * 规矩（键、权限、semop 的几步要么全做要么不做、SEM_UNDO、挑哪条消息、*ctl 的布局）是跟 其他宿主共用的 semtab.c / msgtab.c；
 * 这里管三件事：从客体读参数 / 把结果写回去、**阻塞着等**、进程没了收账。
 *
 * 接管点跟共享内存一样：seccomp 加速下这八个号在我们自己的过滤器里是 TRAP（安卓 App 那层本来也 TRAP）—— 从 SIGSYS 那一停接；
 * 纯 ptrace 下在入口停接（先换成 getpid，到它的出口再说）。当场有结果的（绝大多数）在那一停上填返回值，客体那条不执行。
 *
 * 等（semop 减不下去、msgrcv 没有要的那种、msgsnd 队列满了）：
 *   · tracer 是单线程的事件循环，不能替它睡；把线程按在停住的状态又收不到信号（Ctrl-C 杀不掉它）。所以让它**自己睡**：
 *     寄存器换成 ppoll(NULL, 0, 超时, NULL)、PC 退回那条 svc，放走 —— 它在内核里睡着，信号照常打断它；
 *   · 别人动了那组信号量 / 那个队列，semtab / msgtab 当场替它把事做完、记在它的 waiter 上，这边 PTRACE_INTERRUPT 把它从 ppoll 里
 *     叫出来（那条 ppoll 的出口停上看见「有结果了」）：寄存器恢复成接管那一刻的、填上返回值；
 *   · 被信号打断：ppoll 的出口停上是 -ERESTARTNOHAND。这时还不知道那个信号有没有处理函数 —— 不动寄存器、接着放。
 *     下一停是信号要送进去的那一停：有处理函数的 → 不等了，寄存器恢复成接管时的、返回 EINTR（处理函数存下的就是对的那一份）；
 *     没有处理函数的（被忽略的）→ 不管，内核自己把 ppoll 再跑一遍（入口停上认出是它），接着睡。
 *     这正好是 semop / msgrcv / msgsnd 的规矩：有处理函数一律 EINTR（不看 SA_RESTART），被忽略的不算打断。
 *     把它停下的信号（SIGSTOP、没人管的 SIGTSTP……）：semop 照 Linux 回 EINTR（续上之后看见的就是它），msgrcv / msgsnd 接着等；
 *   · 超时（semtimedop）：到点的时刻 tracer 记着（单调钟），ppoll 带着剩下的时间；ppoll 自己到点返回 0 → EAGAIN；
 *   · 不是 PTRACE_SEIZE 附上的（回退路径，没有 PTRACE_INTERRUPT）：ppoll 每 20 毫秒醒一次自己回来看。
 *
 * SEM_UNDO 的账按进程记：共用 CLONE_SYSVSEM 的线程一份（pthread 建的线程都带），fork 出来的是空的，exec 留着；
 * 最后一条线程没了，欠的加回去（内核的 exit_sem）。
 *
 * 跟 Linux 还不一样的：
 *   · 表按 tracer 记（每个 leanroot 各是一个「IPC 命名空间」），跟共享内存一样、理由一样（sysvshm.h）；
 *   · /proc/sysvipc/sem、msg、shm 是 open 的时候合成的那一份（syscalls.c 的 open_proc_sysvipc）：`ls /proc` 里有没有这个目录看宿主。
 */

#include <sys/types.h>

#include "arch.h"
#include "tracer.h"

int lr_sysvipc_init(lr_tracer_t *t);
void lr_sysvipc_free(lr_tracer_t *t);

/* 是不是 semget / semop / semtimedop / semctl / msgget / msgsnd / msgrcv / msgctl */
int lr_sysvipc_nr(unsigned long nr);

/* 接管一条。r 是此刻的寄存器（参数还在）。回值跟 lr_sysvshm_take 一个意思：
   at_entry = 0（SIGSYS 那一停）：当场有结果回 0、*ret 是返回值；要等的话已经让它睡下并放走了，回 2；
   at_entry = 1（纯 ptrace 的入口停）：回 1 —— 调用方把这条换成 getpid，出口停交给 lr_sysvipc_stop；记账的内存都没有回 0（*ret = -ENOMEM）。 */
int lr_sysvipc_take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int at_entry, long *ret);

/* 这条线程正等着（或者纯 ptrace 下那条换成的 getpid 还没到出口）：tracer.c 每一停先问这个 */
int lr_sysvipc_busy(const lr_tracee_t *e);
/* 那样一条线程的一停。回 -1：已经把它放走了；回 >= 0：调用方按平常的规矩放走它（tracee_resume），带这个信号；
   回 -2：这一停不归这边（信号、事件）—— 调用方照平常的规矩接着处理（该做的收尾这边已经做了）。 */
int lr_sysvipc_stop(lr_tracer_t *t, lr_tracee_t *e, int event, int sig);

/* fork / vfork / clone 事件（flags：clone 的标志，看 CLONE_SYSVSEM）、这条线程没了（删之前调） */
void lr_sysvipc_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, unsigned long flags);
void lr_sysvipc_gone(lr_tracer_t *t, lr_tracee_t *e);
void lr_sysvipc_leave(lr_tracer_t *t, lr_tracee_t *e);

/* Sidecar IPC daemon wakeup polling helpers. */
int lr_sysvipc_remote_waiters(const lr_tracer_t *t);
void lr_sysvipc_poll_remote(lr_tracer_t *t);

#endif

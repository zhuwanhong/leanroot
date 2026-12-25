/* pid 命名空间。规矩（谁能建、一层的号怎么给、1 号收不收信号）宿主中立核心层实现（creds.c 的 lr_pidns_*）；
   这里是 leanroot 那一半：宿主的内核不知道这些层 —— 进程是宿主上的进程、号是宿主的号。tracer 给每条线程记它在每一层的号，
   进出内核的号照「发起的那个所在的那一层」翻（入口：客体给的号换成宿主的；出口：宿主的换成客体那一层的）。
   只有在别的那一层里的进程要翻：它们身上多装一层 seccomp 过滤器（lr_pidns_filter），getpid 那一类才停；最外面那一层的一下都不多停。 */
#ifndef LEANROOT_PIDNS_H
#define LEANROOT_PIDNS_H

#include <sys/types.h>

#include "arch.h"
#include "tracee.h"
#include "tracer.h"
#include "leanroot/core/userns.h"

/* 宿主的号 host 在 view 那一层看是几号（看不见 0；view NULL = 最外面那一层，原样） */
int lr_pidns_h2v(const lr_nsobj_t *view, pid_t host);
/* view 那一层的 v 号是宿主上哪一个（没有 -1） */
pid_t lr_pidns_v2h(const lr_nsobj_t *view, int v);
/* fork / clone 出来那一下（tracer.c）：孩子进哪一层、各层的号；clone 的号写回 CLONE_PARENT_SETTID（父进程这时停着） */
void lr_pidns_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, unsigned long flags, int event, const lr_regs_t *fr);
/* 孩子第一停：CLONE_CHILD_SETTID 那个字换成它自己那一层的号 */
void lr_pidns_settle(lr_tracer_t *t, lr_tracee_t *e);
/* 一条线程走了（记录留着：进程组、会话号还要翻） */
void lr_pidns_gone(pid_t host);
/* 一层的 1 号要退出（PTRACE_EVENT_EXIT）：那一层不再给号、里面剩下的全 SIGKILL。回 1 = 先扣住它（里面的都死了再放：lr_pidns_reap） */
int lr_pidns_exit_event(lr_tracer_t *t, lr_tracee_t *e);
/* 有 tracee 死了：扣着的 1 号里面空了的放走 */
void lr_pidns_reap(lr_tracer_t *t);
/* 发给它的信号（signal-delivery-stop，tracer.c）：si_pid 翻成它那一层的；一层的 1 号没装处理函数的丢掉。回要投的信号（0 = 丢掉） */
int lr_pidns_signal(lr_tracer_t *t, lr_tracee_t *e, int sig);
/* 那一层多装的过滤器（seccomp 的 BPF）：malloc，*n 条 */
void *lr_pidns_filter(size_t *n);
/* 收场 */
void lr_pidns_free_all(void);
/* 建出来的每一层都记一个引用留到收场（pid 命名空间里挂的 proc 的绑定只指着它，不拿引用） */
void lr_pidns_keep(lr_nsobj_t *n);
/* /proc 里的文件照 view 那一层改号（view NULL = 最外面那一层）：status 的 Tgid / Pid / PPid / TracerPid / NStgid / NSpid / NSpgid / NSsid，
   stat 的 pid / ppid / pgrp / session / tpgid。text 是宿主那份（malloc，拿走）；回改过的（malloc） */
char *lr_pidns_fix_status(const lr_nsobj_t *view, pid_t tg, pid_t tid, pid_t tracer_host_pid, char *text);
char *lr_pidns_fix_stat(const lr_nsobj_t *view, char *text);
/* 目录项（getdents 出口）：view 那一层的 /proc 根（task 0）或者 /proc/<号>/task（task 1）—— 数字的换成那一层的号、看不见的去掉。回新的长度 */
long lr_pidns_fix_dirents(const lr_nsobj_t *view, unsigned char *buf, long n, int legacy);

/* 系统调用（syscalls.c 调）：入口回 1 = 这一条已经当场答了（*pending 填好了）；要出口停的置 *needs_exit。出口照入口记下的翻 */
int lr_pidns_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *pending, int *needs_exit);
void lr_pidns_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r);
/* 发给一组（pg > 0，宿主上的组号）或者所有人（pg == -1）的信号照发件人的假身份挑收件人：回 0 / -EPERM / -ESRCH
   （tracer 已经替它发了），或者 LR_SIG_PASS = 都发得了、组里也没有 tracer / App，交给宿主内核原样发 */
#define LR_SIG_PASS 1
long lr_sig_group(lr_tracer_t *t, lr_tracee_t *e, pid_t pg, int sig);
/* PI 锁、robust 锁：锁的那个字里存的是主人在它那一层的线程号（用户态写的是 gettid 的），宿主内核按宿主的号认。
   线程退出那一停（PTRACE_EVENT_EXIT，内核走 robust 链表之前）：链表上主人是它的换成宿主号（非 PI 的强制带上 WAITERS）。
   lr_pidns_fx_owner_stopped：主人 host 停下来了 —— 扣着等它的那几个换好号放掉（tracer.c 每一个事件先调它） */
void lr_pidns_robust_exit(lr_tracer_t *t, lr_tracee_t *e);
void lr_pidns_fx_owner_stopped(lr_tracer_t *t, pid_t host);
int lr_pidns_fx_any(void);
void lr_pidns_fx_forget(lr_tracee_t *e); /* 扣着的那个自己死了 */
void lr_pidns_fx_now(lr_tracer_t *t, lr_tracee_t *e); /* 主人本来就停着：入口这一停一完就换、就放 */
/* 宿主上的号 hp 那个进程的真 uid（最外面那一层的）：投递信号、waitid 的 si_uid 用。有 1 */
int lr_cred_of_hostpid(lr_tracer_t *t, pid_t hp, uint32_t host_uid, uint32_t *kuid);
/* tracer 替谁发给 to 的 sig：取回那一笔（真发件人的宿主号、他那一刻的真 uid）；没有回 0。不经投递那一停收走的也要取 */
int lr_pidns_relay_take(pid_t to, int sig, pid_t *from, uint32_t *kuid);
int lr_eids_of_hostpid(lr_tracer_t *t, pid_t hp, uint32_t host_uid, uint32_t *kuid, uint32_t *kgid);

#endif

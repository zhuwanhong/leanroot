// tracer 的全局状态。
#ifndef LEANROOT_TRACER_H
#define LEANROOT_TRACER_H

#include "arch.h"
#include "cli_internal.h"
#include "cow.h"
#include "l2s.h"
#include "mounts.h"
#include "leanroot/core/msgtab.h"
#include "path.h"
#include "leanroot/core/semtab.h"
#include "leanroot/core/shmtab.h"
#include "tracee.h"

typedef struct {
  lr_cli_t *cli;
  lr_pathcfg_t cfg;      /* 会话的翻译配置（-r 那个视角）；binds 归下面的挂载表管 */
  const lr_pathio_t *io;
  lr_mnttab_t mnt;       /* 挂载表：-b 来的 + 假 root 下 mount 模拟出来的 */
  lr_fsroot_t *fs0;      /* 会话最初的根（"/"）；没 chroot 过的进程都用它 */

  /* 环境变量 */
  char *loader_path; /* LEANROOT_LOADER：loader 在宿主的路径 */
  char *tmp_dir;     /* LEANROOT_TMP_DIR */
  char *comm_dir;    /* 进程名用的那一摞符号链接（都指着 loader，名字是程序名的前 15 个字节）放哪；NULL = 不用（经符号链接 exec 不行 —— 启动时量的） */
  char *l2s_dir;     /* LEANROOT_L2S_DIR（-l 才用） */
  int verbose;       /* LEANROOT_VERBOSE */

  lr_l2s_t l2s;      /* -l 的记账（meta 在 tmp 下） */
  lr_cow_t cow;      /* 写时复制的共享仓库：<l2s>/.cow（cow.h；跟 -l 一起才认） */
  lr_tracees_t tracees;
  lr_shm_tab_t shm;      /* System V 共享内存的段表（shmtab.c，跟 其他宿主共用；sysvshm.c 管挂上） */
  char *shm_dir;         /* 段背后的文件放在哪：<LEANROOT_TMP_DIR>/sysv-<tracer pid>（第一次用才建，收场删） */
  struct lr_shm_mm *shm_mms; /* 所有地址空间的挂载账（核对 /proc/<pid>/maps 时挨个看） */
  lr_sem_tab_t sem;      /* System V 信号量（semtab.c，跟 其他宿主共用；sysvipc.c 管读写客体、等、收账） */
  lr_msg_tab_t msg;      /* System V 消息队列（msgtab.c，同上） */
  /* 上面那三张是最初那个 IPC 命名空间的；后来建的（unshare / clone 的 CLONE_NEWIPC）挂在 lr_nsobj_t.priv（lr_ipcns_t）上 */
  struct lr_nsobj *uts0; /* 最初那个 UTS 命名空间（主机名照宿主的 uname；假 root sethostname 改的是它）：第一次用到时建 */
  struct lr_ipcd_client *ipcd; /* Optional sidecar daemon client for cross-session SysV IPC and initial UTS. */
  int exit_code;
  int seized;        /* PTRACE_SEIZE succeeded (EVENT_STOP / PTRACE_LISTEN available) */
  int seccomp_on;    /* seccomp filter installed (EVENT_SECCOMP mode) */
  int force_seccomp; /* -1 = use env LEANROOT_SECCOMP/PROOT_SECCOMP, 0 = force off, 1 = try on */

  /* 预先拼好的 loader 配置环境变量 */
  char *conf_env[5];
  size_t conf_len[5];
  size_t nconf;
  char *default_guest_interp;
  char *default_host_interp;
  char *qemu_host;
  char **qemu_argv;
  size_t qemu_argc;
  int qemu_is_qemu;
  char *qemu_interp;

  /* 停止信号（0002）的探测状态机：定时器 LISTEN 一轮的所有结果收齐后
     再统一放行（sa3 的教训：逐条放会放半个组）。 */
  struct {
    int active;      /* 一轮 LISTEN 探测进行中，等 pending 收齐 */
    int pending;     /* 已发 LISTEN、还没回收结果的线程数 */
    int continued;   /* 这轮至少一个线程确认「已继续」 */
    pid_t cont_tgid; /* 那个线程的 tgid（放行它同组的其余线程） */
    int ticks;       /* 卡住的定时器周期数（aarch64：LISTEN 后还停着的
                        线程可能不重新排队事件，超时强制放行） */
  } probe;
  int timer_armed;
} lr_tracer_t;

int lr_tracer_init(lr_tracer_t *t, lr_cli_t *cli);
int lr_tracer_init_with(lr_tracer_t *t, lr_cli_t *cli,
                        const char *loader_override,
                        const char *tmp_override,
                        const char *l2s_override,
                        int force_seccomp);
void lr_tracer_free(lr_tracer_t *t);
/* syscalls.c 收场：被 /proc/<pid>/ns/mnt 问过的命名空间（留到这一趟收场的）放掉、描述符的账放掉 */
void lr_syscalls_free(lr_tracer_t *t);
/* 新进程 / 新线程：父进程手上带着写开的 /proc/<pid>/uid_map 那几个（用户命名空间）孩子也有一份；same_group：新线程 */
void lr_syscalls_idfd_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, int same_group);
void lr_syscalls_alias_fd_fork(lr_tracee_t *parent, lr_tracee_t *child, int same_group);
void lr_syscalls_tg_left(lr_tracer_t *t, pid_t tg); /* 一条线程没了：它那一组一条不剩的话清掉按线程组记的号 */
/* 新进程 / 新线程：UTS / IPC / cgroup 命名空间跟着父的，clone 带着 CLONE_NEW* 那几位的另建 */
void lr_syscalls_ns_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child);
/* 这一条 SIGSYS 是不是客体自己装的过滤器 TRAP 的（照它的过滤器跑一遍） */
int lr_syscalls_guest_trap(const lr_tracee_t *e, const lr_regs_t *r, unsigned long nr);
/* time 命名空间：fork / clone 出来那一下（clone_vm：带着 CLONE_VM —— 线程、vfork）、孩子第一停（要换 vDSO 的这时候换）、
   execve 成功那一停（src：发起 execve 的那条线程） */
void lr_syscalls_timens_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, int clone_vm);
void lr_syscalls_timens_settle(lr_tracer_t *t, lr_tracee_t *e);
void lr_syscalls_timens_exec(lr_tracer_t *t, lr_tracee_t *e, lr_tracee_t *src);

/* #!（内核的 binfmt_script，syscalls.c）：从 host（客体里叫 gpath）起一层层读 #! 行、开解释器，走到一个 ELF。
   客体里的 execve（do_execve）和首启的那个程序（lr_tracer_run）用的是这同一份。e 是 NULL = 首启（还没有 tracee：
   相对的解释器从 -w 算）。成功返回 0；失败返回 -errno（ENOENT、ENOTDIR、EACCES、ENOEXEC、ELOOP…），*out 里什么都没有。 */
typedef struct {
  char *host;   /* 真去跑的那个 ELF 的宿主路径（不是脚本就是 host 那条） */
  char *guest;  /* 它的客体名字：最里面那一层 #! 行上写的解释器；不是脚本是 NULL（= 调用方给的 gpath） */
  char **argv;  /* 换掉原 argv[0] 的那几样，NULL 结尾：[最里面的解释器, (它的参数), 上一层的路径, …, (最外层的参数), gpath]；
                   不是脚本是 NULL。原 argv[1..] 接在它后面 */
  size_t argc;
  int foreign_elf; /* Non-zero when target ELF requires configured user-mode emulator. */
} lr_binfmt_t;
long lr_exec_binfmt(lr_tracer_t *t, lr_tracee_t *e, const char *host, const char *gpath, lr_binfmt_t *out);
void lr_binfmt_free(lr_binfmt_t *b);

/* 主循环；返回进程退出码。 */
int lr_tracer_run(lr_tracer_t *t);

/* 线程 pid 所在的线程组（/proc/<pid>/status 的 Tgid）。读不到返回 0。 */
pid_t lr_tgid_of(pid_t pid);
/* 这条线程给 sig 装了处理函数吗（/proc/<pid>/status 的 SigCgt）。读不到算没有。 */
int lr_sig_caught(pid_t pid, int sig);
void lr_tracer_resume(lr_tracer_t *t, lr_tracee_t *e);
/* exec 真去执行的那条宿主路径：一个跟 guest 程序同名（gpath 的最后一段，前 15 个字节）、指着 loader 的符号链接 ——
   内核 exec 时把进程名设成「给它的那条路径的最后一段」，名字从 exec 那一刻起就对。用不了就是 loader 自己。buf 至少 PATH_MAX */
const char *lr_tracer_exec_path(lr_tracer_t *t, const char *gpath, char *buf, size_t n); /* 照平常的规矩放一个停着的 */

/* 入口 / 出口翻译（syscalls.c）。
   lr_syscall_enter 返回 1 表示需要等待 exit stop，返回 0 表示无需 exit stop 可直接 PTRACE_CONT。 */
int lr_syscall_enter(lr_tracer_t *t, lr_tracee_t *e);
/* 这一停是谁（syscalls.c：own_proc、System V 记下的号的翻法都看它）。e 可以是 NULL */
void lr_syscalls_set_current(lr_tracer_t *t, const lr_tracee_t *e);
void lr_syscall_exit(lr_tracer_t *t, lr_tracee_t *e);
/* seccomp 的 SIGSYS 那一停（安卓 App 的过滤器 TRAP 掉的调用）：假 root 下模拟的那几个（mount、umount2、chroot…）
   在这里照样模拟。是那几个返回 1、*ret 填结果；不是返回 0（照旧回 ENOSYS）。 */
int lr_syscall_sigsys(lr_tracer_t *t, lr_tracee_t *e, long *ret);
/* 假 root（-0）下的 set*id / setgroups（creds.h）：是那一族返回 1、*ret 填系统调用的返回值（这条线程的假身份跟着改）；
   不是那一族、或者没开 -0 返回 0。seccomp 下它们被 TRAP 到 SIGSYS 那一停，纯 ptrace 下在入口停（syscalls.c 自己调）。 */
int lr_syscall_fakeid(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *ret);
/* 假 root 下 chown 一族（seccomp 加速下它们是 TRAP、停在 SIGSYS 上；纯 ptrace 下 syscalls.c 自己调）：不执行，
   回 creds.h 的 lr_creds_chown 给的答案（有特权 0；降了权的照内核规矩 0 / -EPERM）；那个名字在只读的一层上先回 -EROFS。r 是那一停的寄存器（参数还在）。 */
long lr_syscall_chown(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r);
/* 入口改过的参数寄存器改回原值。出口停里 lr_syscall_exit 自己会做；没有出口停的路（SIGSYS 那一停）调这个。 */
void lr_syscall_restore_args(lr_tracee_t *e, lr_regs_t *r);

/* 合成 /proc/stat、/proc/uptime，写到 tmp_dir 里，返回宿主路径（malloc）。
   guest 是原路径（"/proc/stat" 或 "/proc/uptime"）。失败返回 NULL。 */
char *lr_procstat_synthesize(lr_tracer_t *t, const char *guest);

/* 一个后来建的 IPC 命名空间的三张表：头一回用到时建（sysvipc.c 建信号量、消息队列那两张，sysvshm.c 建段表） */
typedef struct lr_ipcns {
  lr_sem_tab_t sem;
  lr_msg_tab_t msg;
  lr_shm_tab_t shm;
  int sv_ready, shm_ready;
} lr_ipcns_t;
/* 这条线程所在的 IPC 命名空间的表（最初那个就是 t->sem / t->msg / t->shm） */
lr_sem_tab_t *lr_sem_tab_of(lr_tracer_t *t, lr_tracee_t *e);
lr_msg_tab_t *lr_msg_tab_of(lr_tracer_t *t, lr_tracee_t *e);
lr_shm_tab_t *lr_shm_tab_of(lr_tracer_t *t, lr_tracee_t *e);
/* 换 IPC 命名空间之前（unshare / setns 的 CLONE_NEWIPC）：欠着的 SEM_UNDO 结清（内核的 exit_sem） */
void lr_sysvipc_leave(lr_tracer_t *t, lr_tracee_t *e);

#endif

// 被跟踪进程表。每个 tracee 一份小状态，挂在 tracer 里。
#ifndef LEANROOT_TRACEE_H
#define LEANROOT_TRACEE_H

#include <sys/types.h>

#include "arch.h"
#include "leanroot/core/creds.h"

/* scratch 区：tracer 写翻译后路径 / execve 参数 / sockaddr 的可写区。
   来源只有一个：loader 跳进 guest 前 mmap 的专属匿名区（LEANROOT_ENTER 上报）。拿不到就是没有 ——
   不去 /proc/<pid>/maps 现找一块（原来的兜底那么做，找到的都是 guest 还在用的内存：guest 的栈顶、
   argv/environ 字符串所在的内核栈）；没有 scratch 的那条系统调用回 ENOMEM。
   一块区会被几个 tracee 同时用：clone 出来的线程共用一个地址空间；fork 出来的也挂同一个（地址在
   COW 拷贝里一样有效，按下面的记账共用永远不会错，只是少一点空间 —— 不用去分辨 clone 的标志）。
   所以**按段记账**：每一段记着主人（tid）和分出去时是主人的第几「轮」，主人在下一次系统调用入口 /
   出口停下、处理完之后才收回上一轮的 —— 在那之前别人分不到这一段。原来是每个 tracee 一根各走各的
   游标、线程起点只错开 4KB，连着建的线程起点一模一样：tracer 刚给 A 写好路径、A 还没进内核拷走，
   就给 B 写在同一个地址上，A 打开的是 B 的文件（多线程实测串过）。 */
#define LR_SCRATCH_PIN 4096 /* 区头这 4KB 不进账：放要一直留着的东西（AT_EXECFN 指向的程序名） */
typedef struct lr_scratch {
  unsigned long base;
  size_t len;
  int refs;               /* 挂着它的 tracee 数 */
  size_t nlive, cap;
  struct lr_scratch_live {
    unsigned long lo, hi; /* [lo, hi) */
    pid_t owner;
    unsigned gen;         /* 分出去时 owner 的 scratch_gen */
  } *live;                /* 按 lo 排好、互不重叠 */
} lr_scratch_t;

/* 「没有待改的返回值」的记号：一个不可能是系统调用返回值的数。
   ★ 原来这个记号是 -1（而且那一格是 int）—— 而 -EPERM 就是 -1：「不执行、回 EPERM」的那几条（假身份降权之后 setuid(0)、
   改不了的共享文件的 fchmod……）被当成「没有待改的」，出口不改返回值。x86_64 上碰巧是对的（noop 把 rax 也写成了 -1，
   内核见了 -1 的系统调用号不执行、rax 原样留着）；aarch64 上 noop 是把那条换成 getpid，返回的就成了一个进程号 ——
   **该回 EPERM 的回了成功**。考卷在 x86_64 上跑，一直是绿的；2026-11-19 在 QEMU 的 arm64 内核上才看见（test/qemu/）。 */
#define LR_NO_PENDING (-0x7fffffffffffffffL - 1)

typedef struct lr_tracee {
  pid_t pid;
  int in_syscall;      /* 上一次 stop 是入口(0) 还是出口(1) */
  int is_main;         /* 是不是最初那个（它退出 = 整趟结束） */
  int exited;          /* 已死，等着收尸 */
  int stopped;         /* group-stop 被扣在 tracer 手里 */
  long pending_ret;    /* noop 那族：出口要改的返回值（LR_NO_PENDING = 没有） */
  int gd_fd;           /* getdents(64) 的 fd（入口存，出口翻 /proc/pid/fd） */
  unsigned long getcwd_buf; /* getcwd 的 buf 地址（aarch64 出口 x0 是返回值，得入口存） */
  size_t getcwd_size;       /* getcwd 的 size 参数（出口校验容量、处理宿主更长时的 -ERANGE） */
  char *cwd_guest;          /* 当前目录偏好的规范会话坐标（别名绑定下区分挂载前缀；NULL = 无显式偏好） */
  char *chdir_guest;        /* chdir / fchdir 入口暂存的新会话坐标（出口 rc==0 提交给线程组） */
  int chdir_clear;          /* chdir / fchdir 目标无别名/未知/客体外：出口 rc==0 清除线程组 cwd_guest */
  char *dir_open_guest;     /* 别名绑定内打开目录时，入口暂存的规范会话坐标（出口 rc>=0 进 alias_fd 表） */
  unsigned long uname_buf;  /* -k：uname 的 buf 地址（同理入口存） */
  char *st_path;       /* stat 族的宿主路径（入口存，出口按 st_buf 核对后用） */
  unsigned long st_buf; /* 上面对应的 statbuf 地址 */
  int st_fd;           /* 没有路径的 stat（fstat、AT_EMPTY_PATH）：那个描述符 —— 指着写时复制仓库里一份内容的话出口改 mode（cow.h） */
  char *guest_exe;     /* 当前 guest 程序的宿主真实路径（/proc/self/exe 要报它） */
  char *guest_cmdline; /* guest 的 argv 拼成 NUL 分隔串（/proc/self/cmdline 要报它） */
  size_t guest_cmdline_len; /* 它的字节数（每一段带着自己的 NUL）。不能 strlen：中间就是 NUL —— 原来就这么量的，cmdline 只报得出 argv[0] */
  unsigned char *guest_auxv; /* Captured guest auxiliary vector for /proc/<pid>/auxv. */
  size_t guest_auxv_len;
  unsigned long guest_entry; /* Guest ELF/interpreter entry point from LEANROOT_ENTER. */
  unsigned long guest_sp;    /* Guest initial stack pointer from LEANROOT_ENTER. */
  struct lr_gptrace *gp;     /* Guest nested ptrace state (gptrace.h). */
  struct lr_gp_wait *gp_wait;/* Blocked guest wait4/waitid state (gptrace.h). */
  int gp_enter_exec;         /* 1 = pending exec after PTRACE_EVENT_EXEC; 2 = waiting for LEANROOT_ENTER exit. */
  int gp_wait_echild_zero;   /* Rewrite -ECHILD to 0 on WNOHANG wait pass-through. */
  int gp_wait_is_id;         /* 1 = waitid, 0 = wait4 for gp_wait_echild_zero. */
  int rl_is_exe;       /* 这次 readlink(at) 读的是 /proc/self/exe 或 /proc/<pid>/exe */
  int rl_is_cwd;       /* 这次 readlink(at) 读的是 /proc/self/cwd 或 /proc/<pid>/cwd */
  pid_t rl_pid;        /* 上面那两样读的是哪个进程的（/proc/self = 自己；/proc/<pid> = 那个 pid） */
  int rl_fd;           /* readlink(at) 读的是 /proc/<pid>/fd/<n> 时的 fd 号（-1 = 不是） */
  unsigned long rl_buf;/* readlink(at) 的目标 buffer 地址 */
  size_t rl_bufsiz;    /* readlink(at) 的目标 buffer 容量 */
  char *l2s_open_host;   /* -l：open 一族入口若打开的是 l2s/cow 链接，暂存链接本身的宿主路径 */
  char *l2s_open_target; /* 同上：暂存仓库目标路径，出口成功后进 l2s_fd 表 */
  int in_loader;       /* 这个 tracee 正在跑 loader（loader 自己的 syscall 一律放行，
                          由 loader 用 LEANROOT_ENTER 的 prctl 标记「已跳进 guest」后清掉） */
  uint8_t dumpable;    /* 客体眼里的 PR_SET_DUMPABLE / PR_GET_DUMPABLE（默认 1）：不透传给宿主内核，否则无 CAP_SYS_PTRACE 时 tracer 调 process_vm_readv 回 EPERM、读 /proc/<pid>/{cwd,fd,exe} 回 EACCES（OpenSSH internal-sftp 会调它导致路径翻译失效） */
  int promoting;       /* 它所在的线程组正在「转正」（重投 group-stop 信号等内核报成 EVENT_STOP）—— 按线程组记，见 tracer.c */
  int probe_sent;      /* 这一轮 LISTEN 探测给这个线程发过 LISTEN，还没回收结果 */
  int wait_fork;       /* 子进程首停先于父进程 EVENT_FORK 到达：扣住等 EVENT_FORK 填好状态再放行 */
  int need_init_stop;  /* 父进程 EVENT_FORK 先于子进程首停到达：子进程首停到达时直接放行 */
  char *ren_ov;        /* renameat 的 new_host 当时是 l2s 链接：记下 target，出口 rc==0 时记账 */
  struct lr_fsroot *fs;  /* 这个进程眼里的根（chroot / pivot_root，mounts.h）；NULL = 会话最初那个 */
  struct lr_mntns *ns;   /* 这个进程的挂载命名空间（unshare(CLONE_NEWNS)，mounts.h）；NULL = 会话最初那个（tracer 里的 t->mnt） */
  int clone_newns;       /* 正在做的这条 clone 带着 CLONE_NEWNS（入口摘掉了那一位）：孩子出来时给它抄一份命名空间 */
  lr_creds_t *clone_cred; /* 正在做的这条 clone 带着 CLONE_NEWUSER（入口摘掉了那一位）：孩子的身份（新的一层） */
  /* 用户命名空间（syscalls.c「带着写开的 uid_map」那一段）：trace_all —— 这个线程组手上有带着写开的
     /proc/<pid>/uid_map、gid_map、setgroups：seccomp 加速下也每条系统调用都停（write 平时不停，写这几个得当场照规矩办）。
     idf_open / idf_dup：入口记下、出口拿到描述符号再登记的那一份；idf_unlink：出口删掉的合成文件（描述符开着照样读得到） */
  int trace_all;
  /* 别的命名空间（userns.h 的 lr_nsobj_t）：UTS、IPC、cgroup。NULL = 这一趟最初那一个。fork / clone 拿父的引用 */
  struct lr_nsobj *uts, *ipc, *cgns;
  struct lr_nsobj *tns, *tnsc; /* time 命名空间：自己在的、孩子进的（time_for_children）；NULL = 最初那一个 */
  int vdso_patched;            /* 这个地址空间的 vDSO 里 clock_gettime 换了（syscalls.c 的 timens_vdso）：1 换成自己加偏移的那一段（偏移在 vdso_off）、
                                  2 换成真系统调用（地方不够放那一段：停下来加）、3 换不成；fork 跟着父进程（内存是抄的） */
  long long vdso_off[2];       /* vdso_patched == 1：那一段里写着的偏移（MONOTONIC、BOOTTIME） */
  int vdso_pending;            /* 刚 fork 出来、进了 time_for_children 的孩子：第一停的时候换（那之前不在 ptrace 停里、写不进它的内存） */
  int tclock;                  /* 这一条要在出口照 time 命名空间改：clock_gettime 问的是哪个钟 + 1；sysinfo 是 100（0 = 不用） */
  unsigned long tbuf;          /* 那一条的结果写在哪（入口记：aarch64 的 x0 出口就是返回值了） */
  /* pid 命名空间（pidns.c）：自己在的、孩子进的（NULL = 最外面那一层）；各层的号记在 pidns.c 的表上 */
  struct lr_nsobj *pidns, *pidns_c;
  struct lr_nsobj *clone_newpid; /* 正在做的这条 clone 带着 CLONE_NEWPID：入口建好的那一层，孩子出来那一下进去 */
  int pidfilt;                   /* 身上装了那一层的过滤器（lr_pidns_filter；fork 跟着）*/
  int pid_traceall;              /* 装不上的：这个线程每条都停（trace_all；fork 跟着） */
  int want_prelude;              /* 下一条系统调用之前先替它做一条：1 装那一层的过滤器、2 PR_SET_CHILD_SUBREAPER（一层的 1 号） */
  int prelude;                   /* 正在做的那一条（出口那一停寄存器换回去、原来那一条重来） */
  lr_regs_t pre_regs;
  /* 出口补一条（prelude 6 / 7 / 8）那一段把这个线程的信号全挡着：挡之前的掩码；post_masked = 挡着 */
  int post_masked;
  uint64_t post_oldmask;
  unsigned long settid_addr;     /* CLONE_CHILD_SETTID：孩子第一停写它自己那一层的号 */
  int settid_val;
  int pid_hold;                  /* 一层的 1 号扣在 PTRACE_EVENT_EXIT 上（里面的都死了再放） */
  int guest_subreaper;           /* 客体自己 PR_SET_CHILD_SUBREAPER 的那一位（1 号身上的是我们替它开的，PR_GET 报这个） */
  unsigned long pid_exit, pid_buf; /* 出口要照那一层翻的那一条（号 + 1）、它写结果的地方 */
  long pid_aux;
  unsigned long clone_nsflags; /* 正在做的这条 clone 带着的 CLONE_NEWUTS / NEWIPC / NEWCGROUP / NEWNET（入口摘掉了，孩子出来时给它另建） */
  /* 网络命名空间（netns.c）：自己在的那一个（NULL = 最初那一个 —— App 的网）。socket 归建它那一刻的那一个：netns.c 照 inode 记 */
  struct lr_nsobj *netns;
  /* PI 锁：FUTEX_LOCK_PI / UNLOCK_PI / TRYLOCK_PI / LOCK_PI2 那几条的锁字地址、是哪一条；入口要等主人停下来才换得了号的：
     主人（宿主的号）、扣着没放（pidns.c 置、tracer.c 放）、出口要不要停、这一停是 seccomp 那一种还是纯 ptrace 的 */
  unsigned long fx_addr;
  int fx_cmd;
  pid_t fx_owner;
  uint32_t fx_ov;                 /* 主人在这一层的号（换回去用） */
  int fx_parked, fx_needs_exit, fx_seccomp, fx_now;
  int netfilt;                    /* 身上装了网络那一层的过滤器（lr_net_filter；fork 跟着） */
  int net_op;                     /* 出口要办的那一件（syscalls.c 的 NOP_*；0 = 没有） */
  int net_dom, net_type, net_any, net_hole, net_local;
  uint32_t net_src; /* connect / sendto 入口照路由挑的来源地址（本机 127.x 的是 0） */
  uint8_t net_src6[16];
  int net_src_fam;
  unsigned long net_ino;
  unsigned short net_gport, net_hport;
  unsigned char net_gsa[28];       /* bind / connect 入口：客体给的地址（原样）、长度、SO_REUSEADDR / SO_REUSEPORT、v6 的「任意」收不收 v4、绑的人的 uid */
  unsigned net_gsal;
  unsigned long net_dst_addr;      /* connect 入口：客体给的地址在它内存里的哪儿（换成 scratch 之前） */
  int net_reuse, net_dual;
  uint32_t net_uid;
  unsigned long net_buf, net_lenp; /* 报地址的那几条：地址写在哪、长度那一格在哪（入口记） */
  unsigned net_cap;                /* 调用方给的容量 */
  unsigned *net_caps;              /* recvmmsg：每一条的容量（malloc 的） */
  unsigned long net_vec;
  unsigned net_n;
  int nb_fd, nb_any;               /* 前面插的那一条 bind（prelude 4）：哪个描述符、地址、长度、宿主端口、是哪个 socket */
  unsigned long nb_addr, nb_ino;
  unsigned nb_len;
  unsigned short nb_hport;
  void *idf_open, *idf_dup;
  char *idf_unlink;
  /* 打开 / chdir 那一刻落在哪一层（syscalls.c 的「描述符的账」）：入口记，出口成功了记进账里。
     op_guest 是会话坐标（NULL = 这一条不用记）；op_fd：1 = open 一族（返回值是描述符）、2 = chdir */
  char *op_guest;
  unsigned long long op_ns;
  unsigned op_id;
  int op_kind;
  char *stat_host;       /* stat 族：问的那个东西的宿主路径 —— 有模拟的 tmpfs 挂着（出口换设备号）、-0（出口报记下的属主）时记 */
  int stat_follow;       /* 上面那个宿主路径最后一段跟不跟链接（stat 跟、lstat 不跟；描述符的是 /proc/<pid>/fd/<n>、跟） */
  char *st_mnt_sess;     /* Session path for statx STATX_MNT_ID / STATX_MNT_ID_UNIQUE. */
  char *own_new;         /* 这一下要新建的东西的宿主路径（open O_CREAT 时原来没有、mkdir、mknod、symlink、bind）：出口成了记成建的那个的 */
  uint32_t own_create_mode;
  int own_has_mode;
  unsigned long long own_gone_dev, own_gone_ino; /* 要删掉的那个是内存那张表里记着的（最后一个名字）：出口成了作废 */
  int own_gone;
  char *acl_chmod_host;
  int acl_chmod_follow;
  uint32_t acl_chmod_mode;
  unsigned long statfs_buf; /* statfs / fstatfs 的 buf（出口把模拟的 tmpfs 里的报成 tmpfs） */
  unsigned long sa_buf;  /* getsockname / getpeername 的 sockaddr 地址（入口存，出口把宿主路径换回 guest） */
  unsigned long sa_lenp; /* 上面对应的 addrlen 地址 */
  unsigned int sa_cap;   /* 调用方给的容量（入口时 *addrlen 的值） */
  unsigned long sfd_buf; /* 读 signalfd（read / readv）：客体的缓冲区（readv 是 iovec 数组）、个数；出口把 ssi_uid / ssi_pid 照收件人那一层翻 */
  unsigned long sfd_n;
  int sfd_fd, sfd_iov;
  unsigned long stw_buf; /* rt_sigtimedwait 给的 siginfo（可以是 0）；stw_on：出口要翻 */
  int stw_on;
  pid_t tgid; /* 线程组号：fork / clone 事件那一刻定（新线程是父线程那一组的、新进程是自己）；0 = 还不知道（tg_of 去 /proc 看） */
  int *fdfilt; /* 替它装过的「这个号才停」的过滤器（signalfd 的读、netlink 的发）：号 * 2 + 种类。内核把过滤器抄给 clone / fork 出来的、exec 也留着 —— 跟着抄 */
  unsigned nfdfilt, capfdfilt;
  unsigned long peercred_buf; /* getsockopt(SO_PEERCRED) 的 ucred（出口把 uid / gid 换成对方的假身份） */
  /* Unix socket 的「对方是谁」（peercred.c）：listen / connect / socketpair 的出口拍快照（哪一种、哪个号、socketpair 的数组）；
     getsockopt(SO_PEERGROUPS) 入口换成问 SO_PEERCRED（写到 scratch 里，出口拿宿主报的号找快照、把假的组写进客体原来的缓冲区） */
  int pc_op, pc_fd;
  unsigned long pc_buf, pc_lenp, pc_scratch;
  unsigned long wait_info; /* waitid 的 siginfo（出口把 si_uid 换成孩子的假身份） */
  /* rtnetlink（syscalls.c 的 nl_*）：这一条是哪一种（NL_*）、socketpair 那两个号写在 scratch 的哪儿、socket 原来的参数、
     哪一个 netlink socket（客体那一头的 inode）、发的是不是给别的 socket 的（不送）、收的来源写到哪儿；后面补的 close / 过滤器要返回的那个号 */
  int nl_op, nl_type, nl_drop, nl_newfd, nl_close;
  int32_t nl_cap; /* 收的来源：入口时客体给的容量 */
  unsigned long nl_addr, nl_a[3], nl_ino, nl_name, nl_lenp;
  int sys_stop_next; /* 出口那一停插了一条不在过滤器里的（close）：seccomp 加速下也照纯 ptrace 放（PTRACE_SYSCALL），好停在它的入口、出口 */
  unsigned long cm_msg;  /* recvmsg：客体的 msghdr（要了控制消息的；出口把 SCM_CREDENTIALS 照收件人那一层翻回来） */
  unsigned long mm_orig; /* sendmmsg / recvmmsg：客体那个 mmsghdr 数组的地址（入口存） */
  unsigned long mm_copy; /* sendmmsg：抄到 scratch、名字翻过的那份数组（出口把 msg_len 抄回 mm_orig） */
  unsigned mm_n;         /* 上面那个数组有几条 */
  unsigned int *mm_cap;  /* recvmmsg：每一条的 msg_namelen 入口时的值（出口那一格已经是真长度）；malloc 的 */
  lr_scratch_t *scratch; /* 见上面 lr_scratch_t；NULL = 没有（loader 阶段、loader 没上报） */
  unsigned scratch_gen;  /* 这个 tracee 在第几轮系统调用停下（lr_tracee_scratch_begin 加一） */
  int scratch_oom;       /* 这一轮要 scratch 没要到：入口处理完把这条系统调用改成回 ENOMEM */
  int xlate_fail;        /* 这一轮某个路径参数翻译不了（内存不足 / 段太多）：入口处理完把这条系统调用改成回这个 errno（负值），不原样放行 */
  unsigned arg_saved;    /* 这条系统调用入口改过哪几格参数寄存器（位 i = 第 i 格），出口改回 arg_orig */
  unsigned long arg_orig[6]; /* 入口原来的值 */
  unsigned long arg_set[6];  /* 入口写进去的值：出口时寄存器里还是它，才是「我们的改动还在」 */
  unsigned long arg_nr;      /* 是哪一条系统调用改的 */
  /* seccomp（bpf.h）：客体自己装的过滤器链（宿主上真的装着 —— tracer 留一份看它怎么说）、进没进严格模式、入口读下来出口成了才挂上的那一个 */
  struct lr_bpf_prog *sec_chain, *sec_pending;
  int sec_strict, sec_pending_tsync, sec_pending_strict;
  char *perm_fix;          /* 文件权限：宿主那边属主位不够、临时开出来的那个文件（宿主路径）；出口改回 perm_fix_mode */
  unsigned perm_fix_mode;
  int chmod_chr_ok;        /* 假 root 的 chmod 入口已放行且目标为可达字符设备（如 Android devpts /dev/pts/N SELinux setattr 禁写回 -EACCES） */
  struct lr_shm_mm *shm_mm; /* System V 共享内存：这条线程所在地址空间挂着的那几段（sysvshm.h；线程共用一份） */
  struct lr_shm_op *shm_op; /* 正在替它执行的 shmat / shmdt（sysvshm.h；NULL = 从没有过） */
  struct lr_ipc_op *ipc_op; /* System V 信号量 / 消息队列：这条线程手上的那一条（等着的、或者纯 ptrace 下还没到出口的；sysvipc.h） */
  struct lr_sem_undos *sem_undos; /* SEM_UNDO 的账（semtab.h）：共用 CLONE_SYSVSEM 的线程一份，fork 出来的是空的，最后一个放手时加回去 */
  void *remote_sem_undo;          /* Shared SEM_UNDO handle when connected to IPC daemon. */
  lr_creds_t cred;       /* 假 root（-0）下这条线程的假身份（creds.h）：fork / clone 拷父的，execve 成功时保存的跟着有效的走 */
  lr_fcaps_t exec_fc;    /* execve 入口看见的那个程序的文件能力（security.capability）：exec 成了那一停照它重算能力 */
  int exec_fc_set;
  uint32_t exec_mode;            /* execve 入口看见的那个程序的权限位、记下的属主、在不在 nosuid 的一层上（setuid / setgid） */
  lr_owner_t exec_owner;
  int exec_has_owner, exec_nosuid;
  struct lr_tracee *next;
} lr_tracee_t;

typedef struct {
  lr_tracee_t *head;
} lr_tracees_t;

lr_tracee_t *lr_tracee_add(lr_tracees_t *t, pid_t pid, int is_main);
lr_tracee_t *lr_tracee_find(lr_tracees_t *t, pid_t pid);
void lr_tracee_del(lr_tracees_t *t, pid_t pid);
/* 最近删掉的那些（退出了的）的真 uid / gid：SIGCHLD、waitid 的 si_uid 要孩子的，可投递那一停孩子多半已经不在表里了。有 1 */
int lr_tracee_ghost(pid_t pid, uint32_t *kuid, uint32_t *kgid);
int lr_tracee_ghost_e(pid_t pid, uint32_t *kuid, uint32_t *kgid); /* 同上，有效的 uid / gid */
int lr_tracee_count(lr_tracees_t *t);
/* 还有活着的吗（没 exited 的） */
int lr_tracee_alive(lr_tracees_t *t);

/* scratch 区的挂接：attach 新建一块（LEANROOT_ENTER 上报的 base/len）；share 让 child 挂到 parent
   那块上（fork / vfork / clone 事件）；detach 收回这个 tracee 手上的段并放掉引用（exec、死掉）。 */
int lr_tracee_scratch_attach(lr_tracee_t *e, unsigned long base, size_t len);
void lr_tracee_scratch_share(lr_tracee_t *child, const lr_tracee_t *parent);
void lr_tracee_scratch_detach(lr_tracee_t *e);

/* 一轮的开头和结尾：tracee 停在系统调用入口 / 出口时，处理之前 begin（轮数加一、清 oom），
   处理完 end（收回它上一轮以前分的段）。上一轮的段在处理这一轮时还占着：重启的系统调用
   （-ERESTARTSYS 那族）入口再读参数时，读的还是原来那份。 */
void lr_tracee_scratch_begin(lr_tracee_t *e);
void lr_tracee_scratch_end(lr_tracee_t *e);

/* 从 scratch 区拿 want 字节（16 对齐），记在这个 tracee 这一轮的账上，返回地址。
   没有区 / 放不下返回 0，并置 e->scratch_oom。 */
unsigned long lr_tracee_scratch(lr_tracee_t *e, size_t want);
/* 拿一段并把 buf 写进去；写不进去也算没拿到（返回 0、置 scratch_oom）。 */
unsigned long lr_tracee_scratch_put(lr_tracee_t *e, const void *buf, size_t len);
/* 把 s 写到区头那块不进账的地方（一直留着，下次 pin 才覆盖），返回地址；放不下返回 0。 */
unsigned long lr_tracee_scratch_pin(lr_tracee_t *e, const char *s);

#endif

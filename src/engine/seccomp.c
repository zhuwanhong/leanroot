#include "seccomp.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__aarch64__)
#define LR_AUDIT_ARCH (183u | 0x80000000u | 0x40000000u) /* EM_AARCH64|64BIT|LE */
#elif defined(__x86_64__)
#define LR_AUDIT_ARCH (62u | 0x80000000u | 0x40000000u) /* EM_X86_64|64BIT|LE */
#elif defined(__riscv) && (__riscv_xlen == 64)
#define LR_AUDIT_ARCH (243u | 0x80000000u | 0x40000000u) /* EM_RISCV|64BIT|LE */
#endif

/* 总是要拦的号：路径翻译（入口改参数）+ clone 族（ptrace 事件不能原生跑掉）
   + clone3（RET_ERRNO 回退 clone）+ getcwd/stat/getdents（出口要改）。
   Generated from public Linux syscall semantics;aarch64/x86_64 用 __NR_* 各自收敛。 */
static const int traced_always[] = {
    /* 路径翻译（入口） */
    __NR_execve,
    __NR_execveat,
    __NR_openat,
#ifdef __NR_openat2
    __NR_openat2,
#endif
    __NR_newfstatat,
    __NR_faccessat,
#ifdef __NR_faccessat2
    __NR_faccessat2,
#endif
    __NR_chdir,
    __NR_fchdir,
    __NR_readlinkat,
    __NR_unlinkat,
    __NR_linkat,
    __NR_mkdirat,
    __NR_mknodat,
    __NR_fchmodat,
    __NR_fchmod, /* 假 root 下 EPERM 要在出口改成 0 */
#ifdef __NR_fchown
    __NR_fchown, /* enforce -EROFS on read-only binds when fake_root is disabled */
#endif
    __NR_fchownat,
    __NR_renameat,
    __NR_renameat2,
    __NR_symlinkat,
    __NR_truncate,
    __NR_utimensat,
    __NR_statx,
    __NR_fstat, /* 出口要改（假 root 的属主） */
#ifdef __NR_prctl
    __NR_prctl,
#endif
#ifdef __NR_open /* x86_64 有，aarch64 没有 */
    __NR_open,
#endif
#ifdef __NR_creat
    __NR_creat,
#endif
#ifdef __NR_access
    __NR_access,
#endif
#ifdef __NR_readlink
    __NR_readlink,
#endif
#ifdef __NR_unlink
    __NR_unlink,
#endif
#ifdef __NR_link
    __NR_link,
#endif
#ifdef __NR_mkdir
    __NR_mkdir,
#endif
#ifdef __NR_mknod
    __NR_mknod,
#endif
#ifdef __NR_rmdir
    __NR_rmdir,
#endif
#ifdef __NR_chmod
    __NR_chmod,
#endif
#ifdef __NR_chown
    __NR_chown,
#endif
#ifdef __NR_lchown
    __NR_lchown,
#endif
#ifdef __NR_rename
    __NR_rename,
#endif
#ifdef __NR_utime
    __NR_utime,
#endif
#ifdef __NR_utimes
    __NR_utimes,
#endif
#ifdef __NR_stat /* x86_64 有，aarch64 没有 */
    __NR_stat,
#endif
#ifdef __NR_lstat
    __NR_lstat,
#endif
    __NR_getdents64,
#ifdef __NR_getdents
    __NR_getdents,
#endif
    __NR_getcwd,
    /* 原来没点名的几个带路径参数的 */
    __NR_inotify_add_watch,
    __NR_statfs,
    __NR_getxattr,
    __NR_lgetxattr,
    __NR_setxattr,
    __NR_lsetxattr,
    __NR_listxattr,
    __NR_llistxattr,
    __NR_removexattr,
    __NR_lremovexattr,
    452, /* fchmodat2：老内核头里没有 __NR_fchmodat2，号各架构统一 */
#ifdef __NR_symlink
    __NR_symlink, /* x86_64 才有 */
#endif
    __NR_name_to_handle_at,
    /* mount 那一族：假 root 下模拟；不是假 root 也要翻路径 */
    __NR_mount,
    __NR_umount2,
    __NR_chroot,
    __NR_pivot_root,
    428, 429, 430, 431, 432, 433, 442, 467, /* New mount API syscalls */
    457, 458, /* statmount, listmount */
    /* Unix socket 的路径：入口翻 sockaddr（bind / connect）、出口换回（getsockname / getpeername） */
    __NR_bind,
    __NR_connect,
    __NR_getsockname,
    __NR_getpeername,
    /* Unix 数据报发给一个路径 / 报回对方的路径：地址装在 msghdr 里的这三个每次都得停一下看；
       sendto / recvfrom / accept 的地址是参数，按参数筛（下面 traced_if_arg） */
    __NR_sendmsg,
    __NR_sendmmsg,
    __NR_recvmsg,
    __NR_recvmmsg,
    /* 第二批没点名的带路径参数的（syscalls.c）：都不在热路径上 */
    __NR_unshare, /* 带 CLONE_NEWNS 的：假 root 下给它一份自己的挂载表 */
    __NR_setns,   /* 进我们模拟的挂载命名空间（/proc/<pid>/ns/mnt 的替身，syscalls.c；2026-11-19） */
    __NR_fstatfs, /* 出口：模拟的 tmpfs 里的报 tmpfs（statfs 本来就在表里） */
    __NR_fanotify_mark,
    __NR_quotactl,
    __NR_swapon,
    __NR_swapoff,
    __NR_acct,
#ifdef __NR_futimesat
    __NR_futimesat,
#endif
    463, 464, 465, 466, /* setxattrat getxattrat listxattrat removexattrat（Linux 6.13） */
    468, 469,           /* file_getattr file_setattr（Linux 6.17） */
    /* Nested guest ptrace and wait multiplexing */
    __NR_ptrace,
#ifdef __NR_wait4
    __NR_wait4,
#endif
    __NR_waitid,
    /* 进程/线程的诞生必须走 ptrace 事件，不许原生跑掉。clone3 不在这张表里：它在 errno_nosys 里（内核直接回 ENOSYS） */
    __NR_clone,
#ifdef __NR_fork
    __NR_fork,
#endif
#ifdef __NR_vfork
    __NR_vfork,
#endif
    -1,
};

/* 第 arg 个参数（一个指针）不是 NULL 才 TRACE，是 NULL 就原生跑掉。
   这三个的地址参数是 NULL 的时候是热路径 —— 连好的 socket 上的 send / recv 在内核里就是 sendto / recvfrom 带 NULL ——
   那种一下都不停；带地址的（发给一个 Unix 路径、要对方的地址）才停下来翻。经典 BPF 看得见参数的值（seccomp_data.args），
   看不见它指着的内存，所以装在 msghdr 里的那几个（sendmsg / recvmsg）只能每次都停。 */
static const struct { int nr, arg; } traced_if_arg[] = {
    { __NR_sendto, 4 },   /* dest_addr */
    { __NR_recvfrom, 4 }, /* src_addr */
#ifdef __NR_accept
    { __NR_accept, 1 },   /* addr */
#endif
    { __NR_accept4, 1 },
    { -1, 0 },
};

/* 内核直接回 ENOSYS、不执行、连停都不停的：
   · clone3：glibc 回退 clone 才有 TRACECLONE 事件（原来夹在 traced_always 里特判）；
   · io_uring_setup / enter / register（425–427，各架构统一；2026-11-19）：io_uring 的操作不经过系统调用，ptrace 看不见 ——
     路径不翻译（直接落在宿主上）、写时复制的共享文件不拆开。回「这个内核没有」，用它的程序都带着退路。 */
static const int errno_nosys[] = {
    __NR_clone3,
    425, 426, 427,
    -1,
};

/* 假 root 的 no-op 号：这些 syscall **必须不执行**（RET_TRAP →
   SIGSYS delivery stop → tracer 写返回值；PC 已经在 svc/syscall 后面，不动 —— tracer.c 的 SIGSYS 分支）。
   只在 -0 打开时进过滤器。不进过滤器（纯 ptrace）时 syscalls.c 的 noop 在入口改号也是真 noop
   （aarch64 改的是 NT_ARM_SYSTEM_CALL，不是 x8 —— 只改 x8 内核不认，docs/ARCHITECTURE.md「aarch64 的 noop」）；
   放这里是让内核直接短路，省掉入口、出口两次停。返回值：chown 那族回 0；set*id / setgroups 照这条线程的
   假身份按内核规矩回 0 / EPERM / EINVAL（creds.c—— 原来也一律回 0，降权之后回得去，sshd 不干）。 */
static const int noop_fakeroot[] = {
#ifdef __NR_setuid
    __NR_setuid,
#endif
#ifdef __NR_setgid
    __NR_setgid,
#endif
#ifdef __NR_setreuid
    __NR_setreuid,
#endif
#ifdef __NR_setregid
    __NR_setregid,
#endif
#ifdef __NR_setresuid
    __NR_setresuid,
#endif
#ifdef __NR_setresgid
    __NR_setresgid,
#endif
#ifdef __NR_setgroups
    __NR_setgroups,
#endif
#ifdef __NR_setfsuid
    __NR_setfsuid,
#endif
#ifdef __NR_setfsgid
    __NR_setfsgid,
#endif
#ifdef __NR_chown
    __NR_chown,
#endif
#ifdef __NR_lchown
    __NR_lchown,
#endif
#ifdef __NR_fchown
    __NR_fchown,
#endif
    __NR_fchownat,
    -1,
};

/* System V 共享内存（sysvshm.c）：**一律 TRAP**（不管 -0 开没开）—— 不执行、报 SIGSYS，tracer 在那一停上自己做。
   安卓 App 的过滤器本来就 TRAP 这几个号（bionic 的白名单里没有），SIGSYS 比 TRACE 优先、反正也只会走到那一停；
   这里也 TRAP 是让没有那层过滤器的地方（容器、宿主上的考卷）走同一条路，而不是交给真内核的 System V —— 两边才是同一份行为。 */
static const int trap_sysv[] = {
    __NR_shmget,
    __NR_shmat,
    __NR_shmdt,
    __NR_shmctl,
    /* 信号量、消息队列（sysvipc.c）：同一个道理 */
    __NR_semget,
    __NR_semop,
    __NR_semtimedop,
    __NR_semctl,
    __NR_msgget,
    __NR_msgsnd,
    __NR_msgrcv,
    __NR_msgctl,
    -1,
};

/* 假 root 下出口要改 0 的 id 族（getuid/geteuid/getgid/getegid/getres*、
   getgroups）：TRACE —— 入口无事，exit stop 改返回值。只在 -0 打开时进。 */
static const int trace_fakeroot_id[] = {
    __NR_getuid,
    __NR_geteuid,
    __NR_getgid,
    __NR_getegid,
#ifdef __NR_getresuid
    __NR_getresuid,
#endif
#ifdef __NR_getresgid
    __NR_getresgid,
#endif
    __NR_getgroups,
    __NR_uname,         /* 主机名、域名照它所在的 UTS 命名空间 */
    __NR_capget,        /* 能力照这条线程的假身份（creds.c）：宿主上 App 一样都没有 */
    __NR_capset,
    __NR_sysinfo,       /* uptime 照它所在的 time 命名空间 */
    __NR_timer_create,  /* 记下定时器是哪个钟：之后 timer_settime 的绝对时刻要照 time 命名空间换 */
    __NR_fgetxattr,     /* 描述符上的扩展属性：security.*、trusted.*、我们自己的那几个名字归 tracer */
    __NR_fsetxattr,
    __NR_flistxattr,
    __NR_fremovexattr,
    __NR_sethostname,
    __NR_setdomainname,
    /* 发信号的权限照假身份：宿主上全是 App 那一个 uid，宿主不拦 */
    __NR_kill,
    __NR_tkill, /* tgkill 按参数筛（下面）：raise(SIGSTOP) 那一下不能停 —— 子进程装完过滤器、tracer 还没设好选项时就靠它停住 */
    __NR_rt_sigqueueinfo,
    __NR_rt_tgsigqueueinfo,
    424, /* pidfd_send_signal */
    __NR_seccomp, /* 装过滤器：没设 no_new_privs、又没有 CAP_SYS_ADMIN 的 EACCES（宿主那一位一直开着） */
    __NR_signalfd4, /* 记下 signalfd 的号、替它装一层「读它才停」的过滤器（读出来的 ssi_uid / ssi_pid 要翻） */
    __NR_rt_sigtimedwait, /* sigwaitinfo / sigtimedwait：收到的那一个的 si_uid / si_pid 要翻、tracer 替发的换回真发件人 */
    __NR_listen,     /* SO_PEERCRED 报 listen / socketpair 那一刻的身份：出口拍快照（connect 本来就停） */
    __NR_socketpair,
    __NR_accept4, /* 接出来的那个配上连上来的那一刻的身份：不带地址的也停（下面按参数筛的那一段在假 root 下跳过它们） */
#ifdef __NR_accept
    __NR_accept,
#endif
    -1,
};

static int arg_skip(int nr) { /* 按参数筛的那几个里、假 root 下一律停的（accept / accept4：） */
  return nr == __NR_accept4
#ifdef __NR_accept
         || nr == __NR_accept
#endif
      ;
}
static struct sock_filter emit(uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
  struct sock_filter f = { code, jt, jf, k };
  return f;
}

static size_t count_of(const int *p) {
  size_t n = 0;
  for (; *p != -1; p++) n++;
  return n;
}

struct sock_filter *lr_seccomp_prog(size_t *len, int fake_root, int trace_uname, int trace_nlsock) {
  size_t n_always = count_of(traced_always);
  size_t n_noop = fake_root ? count_of(noop_fakeroot) : 0;
  size_t n_id = fake_root ? count_of(trace_fakeroot_id) : 0;
  size_t n_sysv = count_of(trap_sysv);
  size_t n_nosys = count_of(errno_nosys);
  size_t n_arg = 0;
  for (size_t k = 0; traced_if_arg[k].nr != -1; k++)
    if (!(fake_root && arg_skip(traced_if_arg[k].nr))) n_arg++;
  size_t n = n_always + n_noop + n_id + n_sysv + n_nosys + (trace_uname ? 1 : 0);
  /* arch 检查 3 条（LD / JEQ / RET KILL）+ 1 条 LD nr + 每条 syscall 2 条
     （JEQ / RET 动作）+ 按参数筛的每条 7 条 + 收尾 1 条 */
  size_t total = 4 + n * 2 + n_arg * 7 + 1 + (fake_root ? 7 + 5 + 14 + 5 + 2 * 5 + 12 + 5 + 8 : 0) + (trace_nlsock == 1 ? 5 : trace_nlsock == 2 ? 7 : 0);
  struct sock_filter *f = calloc(total, sizeof *f);
  if (!f) return NULL;
  size_t i = 0;
  /* 不是本架构 → KILL_PROCESS（防御：ABI 变了什么都没法信） */
  f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4); /* seccomp_data.arch */
  f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, LR_AUDIT_ARCH);
  f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);

  /* 加载 syscall 编号到累加器 A（整段匹配复用 A，无需逐条重复读内存） */
  f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0); /* seccomp_data.nr */

  /* noop 号最先匹配：假 root 下 chown 族/fchownat 即使也在路径翻译表里，
     也要按「不执行、返回 0」处理。 */
  if (fake_root) {
    for (const int *p = noop_fakeroot; *p != -1; p++) {
      f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)*p);
      /* RET_TRAP：syscall 不执行，报 SIGSYS（不报 EVENT_SECCOMP —— 那是 RET_TRACE 的）。
         tracer 在 delivery stop 上按号认：set*id / setgroups 照这条线程的假身份改、回内核会回的值
         （lr_syscall_fakeid）；chown 那族是 no-op（tracer.c 的 is_fakeroot_noop），回 0。
         PC 已经在 svc/syscall 后面，不动。 */
      f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP);
    }
  }

  for (const int *p = trap_sysv; *p != -1; p++) {
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)*p);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP);
  }

  /* 直接回 ENOSYS 的（clone3、io_uring）：连一次停都不用。（clone3 这条原来写的是「不能在 ptrace 里 noop clone3」：
     那时 noop 在 aarch64 上只改 x8、内核不认，clone3 照跑建线程、rc 再被改成 ENOSYS、glibc 又
     fallback clone，首次 pthread_create 多建一个线程。noop 改用 NT_ARM_SYSTEM_CALL 之后纯 ptrace
     那条也是真 noop 了，见 syscalls.c。） */
  for (const int *p = errno_nosys; *p != -1; p++) {
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)*p);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
  }

  for (const int *p = traced_always; *p != -1; p++) {
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)*p);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
  }

  /* 按参数筛的：是这个号才看那个参数（64 位，小端：低 32 位在前），两半都是 0 = NULL → ALLOW，否则 TRACE。
     不是这个号就跳过整块 —— 那时累加器里还是系统调用号，后面的比较照常。
       [0] JEQ nr      是 → [1]，不是 → [7]
       [1] LD  参数低半
       [2] JEQ 0       是 → [3]，不是 → [6]
       [3] LD  参数高半
       [4] JEQ 0       是 → [5]，不是 → [6]
       [5] RET ALLOW
       [6] RET TRACE */
  for (size_t k = 0; traced_if_arg[k].nr != -1; k++) {
    if (fake_root && arg_skip(traced_if_arg[k].nr)) continue; /* 假 root 下一律停（trace_fakeroot_id） */
    uint32_t off = 16 + 8 * (uint32_t)traced_if_arg[k].arg; /* seccomp_data.args[arg] */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)traced_if_arg[k].nr);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, off);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 0);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, off + 4);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
  }

  if (fake_root) {
    /* nsfs 的 ioctl（NS_GET_USERNS … NS_GET_OWNER_UID，请求号 0xb701–0xb704）、网卡的（0x89xx：SIOCGIF* / SIOCSIFFLAGS / SIOCGIFCONF —— 别的网络命名空间里建的
       socket 用 SCM_RIGHTS 交给了从没进过那里的进程，它身上没有网络那一层的过滤器（lr_net_filter），在那个 socket 上问网卡得答那个命名空间的）：只这几个停下来（ioctl 平时很密，别的照放）。
       [0] JEQ ioctl 是 → [1]，不是 → [7]；[1] LD 参数 1 低半；[2] AND 0xffffff00；[3] JEQ 0xb700 是 → [5]；[4] JEQ 0x8900 是 → [5]，不是 → [6]；[5] TRACE；[6] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)__NR_ioctl);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
    f[i++] = emit(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0xffffff00u);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0xb700u);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0x8900u);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    /* fcntl(F_SETLEASE)（租约要是属主或者有 CAP_LEASE —— 宿主上文件都归 App，宿主不拦）：fcntl 很密，只这一个停。
       [0] JEQ fcntl 是 → [1]，不是 → [5]；[1] LD 参数 1 低半；[2] JEQ 1024 是 → [3]，不是 → [4]；[3] TRACE；[4] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)__NR_fcntl);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 1024u);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    /* tgkill（发信号的权限照假身份）：SIGSTOP 的不停（raise(SIGSTOP)：子进程装完过滤器停住等 tracer 的那一下 —— 那时候命中 TRACE 回 ENOSYS）。
       [0] JEQ tgkill 是 → [1]，不是 → [5]；[1] LD 参数 2 低半；[2] JEQ SIGSTOP 是 → [4]，不是 → [3]；[3] TRACE；[4] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)__NR_tgkill);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 2);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 19 /* SIGSTOP */);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    /* time 命名空间：clock_gettime 问的是 MONOTONIC / _RAW / _COARSE / BOOTTIME / BOOTTIME_ALARM 的才停（进了别的 time 命名空间的进程，
       vDSO 那个函数被换成了真系统调用 —— syscalls.c 的 timens_vdso；别的进程平时走 vDSO，一下都不停）；clock_nanosleep 带 TIMER_ABSTIME 的才停。
       [0] JEQ clock_gettime 是 → [1]，不是 → [14]；[1] LD 参数 0 低半；[2]–[6] JEQ 1 / 4 / 6 / 7 / 9 是 → [8]；[7] ALLOW；
       [8]–[11] 第三个参数是 vDSO 里那一段的暗号（LR_TIMENS_MAGIC：它自己加偏移）→ [12] ALLOW；不是 → [13] TRACE */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 13, (uint32_t)__NR_clock_gettime);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 5, 0, 1);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 4, 0, 4);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 3, 0, 6);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 7);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 9);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 2);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 3, (uint32_t)(LR_TIMENS_MAGIC & 0xffffffffu));
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 2 + 4);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)(LR_TIMENS_MAGIC >> 32));
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    /* [0] JEQ clock_nanosleep 是 → [1]，不是 → [5]；[1] LD 参数 1 低半；[2] JSET 1（TIMER_ABSTIME）是 → [3]，不是 → [4]；[3] TRACE；[4] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)__NR_clock_nanosleep);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
    f[i++] = emit(BPF_JMP | BPF_JSET | BPF_K, 0, 1, 1);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    /* timer_settime / timerfd_settime 带 TIMER_ABSTIME（TFD_TIMER_ABSTIME，都是 1）的：同上，五条一组 */
    static const int abs_timer[] = { __NR_timer_settime, __NR_timerfd_settime };
    for (size_t k = 0; k < 2; k++) {
      f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)abs_timer[k]);
      f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
      f[i++] = emit(BPF_JMP | BPF_JSET | BPF_K, 0, 1, 1);
      f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
      f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    }
    /* futex 的绝对时刻、单调钟的那几种（WAIT_BITSET 9、WAIT_REQUEUE_PI 11、LOCK_PI2 13，不带 FUTEX_CLOCK_REALTIME 256）而且真带着时刻的才停
       （内核 futex_init_timeout 照 time 命名空间换算的就是这几种）。不限时的条件变量（时刻指针是 0）照放。
       [0] JEQ futex 是 → [1]，不是 → [12]；[1] LD 参数 1 低半；[2] AND 0x17f；[3]–[5] JEQ 9 / 11 / 13 是 → [6]，都不是 → [11]；
       [6] LD 参数 3 低半；[7] JEQ 0 是 → [8]，不是 → [10]；[8] LD 参数 3 高半；[9] JEQ 0 是 → [11]，不是 → [10]；[10] TRACE；[11] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 11, (uint32_t)__NR_futex);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
    f[i++] = emit(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0x17fu);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 9);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 11);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, 13);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 3);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 3 + 4);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    /* getsockopt(SOL_SOCKET, SO_PEERCRED / SO_PEERGROUPS)：对方的 uid / gid / 组宿主上是 App 那一个 —— 出口换成对方的假身份。别的 getsockopt 照放。
       [0] JEQ getsockopt 是 → [1]，不是 → [8]；[1] LD 参数 1；[2] JEQ 1 是 → [3]，不是 → [7]；[3] LD 参数 2；[4] JEQ 17 是 → [6]，不是 → [5]；
       [5] JEQ 59 是 → [6]，不是 → [7]；[6] TRACE；[7] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 7, (uint32_t)__NR_getsockopt);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 1 /* SOL_SOCKET */);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 2);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 17 /* SO_PEERCRED */);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 59 /* SO_PEERGROUPS */);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    for (const int *p = trace_fakeroot_id; *p != -1; p++) {
      f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)*p);
      f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    }
  }
  if (trace_nlsock == 1) { /* socket(AF_NETLINK, …)：[0] JEQ socket 是 → [1]，不是 → [5]；[1] LD 参数 0；[2] JEQ 16 是 → [3]，不是 → [4]；[3] TRACE；[4] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)__NR_socket);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 16 /* AF_NETLINK */);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  } else if (trace_nlsock == 2) { /* 只停 socket(AF_NETLINK, *, NETLINK_SOCK_DIAG)（ss 那一路一律我们答）：[0] socket → [1]，不是 → [7]；
                                     [1] LD 参数 0；[2] JEQ 16 → [3]，不是 → [6]；[3] LD 参数 2；[4] JEQ 4 → [5]，不是 → [6]；[5] TRACE；[6] ALLOW */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)__NR_socket);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 16 /* AF_NETLINK */);
    f[i++] = emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 2);
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 4 /* NETLINK_SOCK_DIAG */);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  }
  if (trace_uname) { /* -k：出口把 release 那一格换掉 */
    f[i++] = emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)__NR_uname);
    f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
  }

  f[i++] = emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  *len = i;
  return f;
}

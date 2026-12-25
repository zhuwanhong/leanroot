// tracer: spawns the tracee, runs the ptrace event loop, and returns the guest exit code.
//
// SPDX-License-Identifier: Apache-2.0 OR MIT
#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arch.h"
#include "cli_internal.h"
#include "env.h"
#include "gptrace.h"
#include "ipcd.h"
#include "ptrace.h"
#include "seccomp.h"
#include "sysvipc.h"
#include "sysvshm.h"
#include "tracer.h"
#include "netns.h"
#include "peercred.h"
#include "pidns.h"
#include "qemu.h"

extern char **environ;

#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20) /* linux/ptrace.h，3.8 起 */
#endif

/* ── 停止信号（0002 的行为）的辅助 ─────────────────────────────────── */

static volatile sig_atomic_t alarm_fired;
static volatile sig_atomic_t sigio_fired;

static void on_alarm(int s) {
  (void)s;
  alarm_fired = 1;
}

static void on_sigio(int s) {
  (void)s;
  sigio_fired = 1;
}

static void arm_timer(lr_tracer_t *t, int on) {
  if (on == t->timer_armed) return;
  t->timer_armed = on;
  struct itimerval it = {0};
  if (on) {
    it.it_value.tv_usec = 250000;
    it.it_interval.tv_usec = 250000;
  }
  setitimer(ITIMER_REAL, &it, NULL);
}

/* 有处理函数的停止信号不停（考卷第 8 格）：读 /proc/<pid>/status 的 SigCgt。 */
int lr_sig_caught(pid_t pid, int sig) {
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/status", pid);
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  char line[256];
  unsigned long long mask = 0;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "SigCgt:", 7) == 0) {
      mask = strtoull(line + 7, NULL, 16);
      break;
    }
  }
  fclose(f);
  return sig > 0 && sig <= 64 && (mask & (1ull << (sig - 1))) != 0;
}

pid_t lr_tgid_of(pid_t pid) {
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/status", pid);
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  char line[256];
  int tgid = pid;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "Tgid:", 5) == 0) {
      tgid = atoi(line + 5);
      break;
    }
  }
  fclose(f);
  return tgid;
}

static int is_group_stop_sig(int sig) {
  return sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU;
}

/* ── seccomp 注入 ──────────────────────────────────────────────────── */

static inline void tracee_resume(lr_tracer_t *t, lr_tracee_t *e, pid_t pid, int sig) {
  int in_syscall = e ? e->in_syscall : 0;
  /* trace_all：这个线程组手上有带着写开的 /proc/<pid>/uid_map 那几个（syscalls.c）—— seccomp 加速下也每条都停 */
  int req = PTRACE_CONT;
  if (e && lr_gptrace_wants_singlestep(e) && !in_syscall && !e->in_loader && !e->prelude)
    req = PTRACE_SINGLESTEP;
  else if (!t->seccomp_on || in_syscall ||
           (e && (e->trace_all || e->sys_stop_next || lr_gptrace_wants_syscall(e))))
    req = PTRACE_SYSCALL;
  lr_invalidate_read_cache();
  ptrace(req, pid, NULL, (void *)(long)sig);
}
/* 别的文件要放一个停着的（pidns.c 的 PI 锁）：照平常的规矩放 */
void lr_tracer_resume(lr_tracer_t *t, lr_tracee_t *e) { tracee_resume(t, e, e->pid, 0); }

/* 系统调用出口的「要重启」返回值（内核内部的 errno，不进 UAPI 头；出口停下时 ptrace 看得见，
   随后信号处理完内核把 PC 拨回去、同一组参数再进一次）：ERESTARTSYS / ERESTARTNOINTR /
   ERESTARTNOHAND / ERESTART_RESTARTBLOCK。 */
static int is_restart_rc(long rc) {
  return rc == -512 || rc == -513 || rc == -514 || rc == -516;
}

static int is_fakeroot_noop(int fake_root, unsigned long nr) {
  if (!fake_root) return 0;
  switch (nr) {
#ifdef __NR_setuid
    case __NR_setuid:
#endif
#ifdef __NR_setgid
    case __NR_setgid:
#endif
#ifdef __NR_setreuid
    case __NR_setreuid:
#endif
#ifdef __NR_setregid
    case __NR_setregid:
#endif
#ifdef __NR_setresuid
    case __NR_setresuid:
#endif
#ifdef __NR_setresgid
    case __NR_setresgid:
#endif
#ifdef __NR_setgroups
    case __NR_setgroups:
#endif
#ifdef __NR_setfsuid
    case __NR_setfsuid:
#endif
#ifdef __NR_setfsgid
    case __NR_setfsgid:
#endif
#ifdef __NR_chown
    case __NR_chown:
#endif
#ifdef __NR_lchown
    case __NR_lchown:
#endif
#ifdef __NR_fchown
    case __NR_fchown:
#endif
    case __NR_fchownat:  /* chmod 一族不在这里：假 root 下照常执行、EPERM 才装成功（syscalls.c） */
      return 1;
    default:
      return 0;
  }
}

/* ── seccomp 加速的装载────────────────────────────────────
   fork 出来的子进程在 raise(SIGSTOP) 之前**自己**装：prctl(PR_SET_NO_NEW_PRIVS, 1)（没特权的进程装过滤器
   必须先有它）+ seccomp(SECCOMP_SET_MODE_FILTER)。过滤器跨 execve / fork 继承，loader 和之后的 guest 全在里面。
   原来是 tracer 在 loader 发 LEANROOT_ENTER 的那条 prctl 的出口停上往 tracee 里注入这两个系统调用（回卷 PC、
   让 svc 重跑）—— 注入只在「当前是出口停」时成立，aarch64 上改号又是另一套规矩（docs/ARCHITECTURE.md）；
   更早的版本注入在 execve(loader) 的入口停上，x86_64 上会把那次 execve 换掉。子进程自己调就没有这些前提。
   装完到 tracer 设好 PTRACE_O_TRACESECCOMP 之间，命中 RET_TRACE 的系统调用会回 ENOSYS（内核：没人接 TRACE）；
   这段时间子进程只做 write（报结果）和自停（getpid / gettid / tgkill），都不在过滤器里。 */
typedef struct {
  int stage; /* 0 = disabled (LEANROOT_SECCOMP=0 / compile error), 1 = no_new_privs failed, 2 = filter rejected, 3 = active */
  int err;
} seccomp_report_t;

static void child_install_seccomp(const struct sock_filter *bpf, size_t blen, int report_fd) {
  seccomp_report_t rep = { 0, 0 };
  /* Enable no_new_privs even when our accelerator filter is off so guests can install seccomp filters under emulated privileges. */
  if (!bpf) (void)syscall(LR_NR_PRCTL, LR_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  if (bpf) {
    struct sock_fprog fp = { (unsigned short)blen, (struct sock_filter *)bpf };
    if (syscall(LR_NR_PRCTL, LR_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
      rep.stage = 1;
      rep.err = errno;
    } else if (syscall(LR_NR_SECCOMP, SECCOMP_SET_MODE_FILTER, 0, &fp) != 0) {
      rep.stage = 2;
      rep.err = errno;
    } else {
      rep.stage = 3;
    }
  }
  if (report_fd >= 0) {
    ssize_t w = write(report_fd, &rep, sizeof rep);
    (void)w;
    close(report_fd);
  }
}

/* Read the child's seccomp installation report after its initial stop. */
static int read_seccomp_report(lr_tracer_t *t, int fd, size_t blen) {
  seccomp_report_t rep = { 0, 0 };
  ssize_t n = fd >= 0 ? read(fd, &rep, sizeof rep) : -1;
  if (fd >= 0) close(fd);
  if (n != (ssize_t)sizeof rep) rep.stage = 0;
  if (t->verbose >= 1) {
    if (rep.stage == 3) fprintf(stderr, "leanroot: seccomp accelerator enabled (%zu BPF instructions)\n", blen);
    else if (rep.stage == 1) fprintf(stderr, "leanroot: no_new_privs failed (%s); seccomp accelerator disabled\n", strerror(rep.err));
    else if (rep.stage == 2) fprintf(stderr, "leanroot: seccomp filter rejected (%s); falling back to ptrace syscall tracing\n", strerror(rep.err));
  }
  return rep.stage == 3;
}

/* ── 取事件：先把停着的一次收齐，再一个一个处理────────────
   waitpid(-1) 每次给的是**最近被跟踪的**那个停着的：内核把新 tracee 插在 tracer 的 ptraced 链表最前面、
   从前往后找第一个（kernel/ptrace.c 的 __ptrace_link、kernel/exit.c 的 ptrace_do_wait）。tracer 忙不过来的时候
   （纯 ptrace 下每个系统调用停两次），新线程停一次就先被服务一次，老线程 —— 包括主线程 —— 一直排在后面：
   96 条线程每 2 ms 睡一次时，主线程每秒只轮到 0.2–1 次（不被拖慢是 50 次），SIGCONT 之后好几秒才动。
   现在一次 waitpid 阻塞等到一个，再用 WNOHANG 把此刻停着的都收进来，按收到的顺序处理完再去等：
   每个停着的每一批都轮到一次。同一个 tracee 一批里最多是「一次停、之后死掉」，按收到的顺序（停先、死后），
   不能倒过来处理（死的先处理掉，它那次停就会被当成「新子进程的首停」登记一个影子 tracee）。 */
static struct {
  pid_t pid;
  int st;
} evq[4096];
static size_t evq_head, evq_len;

static pid_t next_event(int *st) {
  if (evq_len == 0) {
    pid_t p = waitpid(-1, st, __WALL);
    if (p < 0) return -1; /* errno 留给调用方（EINTR / ECHILD） */
    evq_head = 0;
    evq[0].pid = p;
    evq[0].st = *st;
    evq_len = 1;
    while (evq_len < sizeof evq / sizeof evq[0]) {
      int s2;
      pid_t p2 = waitpid(-1, &s2, __WALL | WNOHANG);
      if (p2 <= 0) break;
      evq[evq_len].pid = p2;
      evq[evq_len].st = s2;
      evq_len++;
    }
  }
  *st = evq[evq_head].st;
  pid_t p = evq[evq_head].pid;
  evq_head++;
  evq_len--;
  return p;
}

/* 这个线程组是不是正在「转正」（见 tracer.h）；把整组标上 / 清掉。 */
static int tgid_promoting(lr_tracer_t *t, pid_t tgid) {
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next)
    if (e->promoting && lr_tgid_of(e->pid) == tgid) return 1;
  return 0;
}
static void set_promoting(lr_tracer_t *t, pid_t tgid, int on) {
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next)
    if (lr_tgid_of(e->pid) == tgid) e->promoting = on;
}

/* 扣住的线程里还有几个（也用来决定定时器开不开）。 */
static int held_count(lr_tracer_t *t) {
  int n = 0;
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next)
    if (e->stopped) n++;
  return n;
}

/* 这一轮探测还欠几个回答：按 probe_sent 重数，不靠加减记账。
   放行整组、exec、线程死掉都会清掉 probe_sent，原来只有「收到回答」那一处给 pending 减一 ——
   别处清了标记，账上还挂着「欠 N 个」，下一次扣住时定时器只数格子、不发新的 LISTEN，
   SIGCONT 没人看见，只能等 12 格（3 秒）的兜底：多线程程序停 / 续，每两次就有一次慢两三秒。
   欠 0 个 = 这一轮探测结束。 */
static void probe_settle(lr_tracer_t *t) {
  int left = 0;
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next)
    if (e->probe_sent) left++;
  t->probe.pending = left;
  if (left == 0) {
    t->probe.active = 0;
    t->probe.continued = 0;
  }
}

/* 放行 tgid 里所有扣住的线程：注入 SIGCONT（清 group-stop；handler 照跑）。 */
static void release_tgid(lr_tracer_t *t, pid_t tgid) {
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next) {
    if (e->stopped && lr_tgid_of(e->pid) == tgid) {
      e->stopped = 0;
      e->probe_sent = 0;
      tracee_resume(t, e, e->pid, SIGCONT);
    }
  }
  if (held_count(t) == 0) arm_timer(t, 0);
  set_promoting(t, tgid, 0);
  t->probe.ticks = 0;
  probe_settle(t); /* 放掉的那几条的 LISTEN 回答不会再来认领了 */
}

/* 一轮探测：对每个扣住的线程 PTRACE_LISTEN —— 之后外面来了 SIGCONT，内核会给它报一个事件，
   tracer 就知道「已经被放了」。**还停着的不报**（原来这里写的是「还停着的会重新排队 group-stop 事件」：
   2026-10-28 在 x86_64 的 6.18 上量过，一直停着的那 12 格里一个回答都没有，aarch64 上原来也记过同样的事），
   所以这一轮靠 SIGCONT 结束、或者 12 格兜底复位（事件循环开头那段）。
   只 seized 模式有 LISTEN（TRACEME 回退模式靠 SIGCONT delivery-stop）。 */
static void start_probe(lr_tracer_t *t) {
  if (!t->seized) return;
  t->probe.active = 1;
  t->probe.pending = 0;
  t->probe.continued = 0;
  t->probe.ticks = 0;
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next) {
    if (e->stopped && !e->probe_sent) {
      if (ptrace(PTRACE_LISTEN, e->pid, NULL, NULL) == 0) {
        e->probe_sent = 1;
        t->probe.pending++;
      }
    }
  }
  if (t->probe.pending == 0) {
    t->probe.active = 0;
    arm_timer(t, held_count(t) > 0);
  }
}

/* ── exec 那一刻的进程名─────────────────────────────────────────────
   内核 exec 时把 comm（/proc/<pid>/comm、stat 第 2 格、status 的 Name、ps 那一列）设成「execve 给的那条路径的最后一段」（不解析符号链接）。
   宿主上执行的是 loader：原来名字一律先是 loader 的，等 loader 读完 ELF、映射好、自己 prctl(PR_SET_NAME) 才改过来 —— 中间那几毫秒 ps 看见的是 loader。
   现在 exec 一个跟程序同名、指着 loader 的符号链接：名字从 exec 那一刻起就对。链接放在临时目录下按 loader 路径分的一个目录里
   （安卓上重装一次 App，loader 的路径就变了 —— 旧的链接指着没了的那个）。经 App 数据目录里的符号链接 exec 行不行（安卓的 SELinux）启动时先量一次，不行照旧 */
/* 旧的那几个目录（App 更新过、loader 换了地方）：它的 leanroot-probe 指着的 loader 已经不在了 —— 里面的链接删掉、目录删掉。还在用的（loader 还在）不碰 */
static void comm_sweep(const lr_tracer_t *t, const char *mine) {
  DIR *dp = opendir(t->tmp_dir);
  if (!dp) return;
  struct dirent *de;
  while ((de = readdir(dp))) {
    if (strncmp(de->d_name, ".leanroot-comm-", 15) || !strcmp(de->d_name, mine)) continue;
    char d[PATH_MAX], probe[PATH_MAX + 16];
    struct stat st;
    if ((size_t)snprintf(d, sizeof d, "%s/%s", t->tmp_dir, de->d_name) >= sizeof d) continue;
    snprintf(probe, sizeof probe, "%s/leanroot-probe", d);
    if (lstat(probe, &st) != 0 || !S_ISLNK(st.st_mode) || stat(probe, &st) == 0) continue; /* 不是我们的样子、或者 loader 还在 */
    DIR *in = opendir(d);
    if (!in) continue;
    struct dirent *le;
    while ((le = readdir(in))) {
      char f[PATH_MAX + 272];
      snprintf(f, sizeof f, "%s/%s", d, le->d_name);
      if (lstat(f, &st) == 0 && S_ISLNK(st.st_mode)) unlink(f); /* 只删链接 */
    }
    closedir(in);
    rmdir(d);
  }
  closedir(dp);
}
static void comm_init(lr_tracer_t *t) {
  uint64_t h = 1469598103934665603ull; /* FNV-1a */
  for (const char *c = t->loader_path; *c; c++) h = (h ^ (unsigned char)*c) * 1099511628211ull;
  char d[PATH_MAX];
  if ((size_t)snprintf(d, sizeof d, "%s/.leanroot-comm-%016llx", t->tmp_dir, (unsigned long long)h) >= sizeof d) return;
  comm_sweep(t, d + strlen(t->tmp_dir) + 1);
  if (mkdir(d, 0700) != 0 && errno != EEXIST) return;
  char link[PATH_MAX + 16];
  snprintf(link, sizeof link, "%s/leanroot-probe", d);
  if (symlink(t->loader_path, link) != 0 && errno != EEXIST) return;
  const pid_t c = fork();
  if (c == 0) { /* loader 没给程序：报一句、退出码 127 —— exec 成了；exec 不成的话 125 */
    const int nul = open("/dev/null", O_WRONLY);
    if (nul >= 0) dup2(nul, 1), dup2(nul, 2);
    char *av[] = {(char *)"leanroot-probe", NULL}, *ev[] = {NULL};
    execve(link, av, ev);
    _exit(125);
  }
  int st = 0;
  if (c < 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 127) {
    if (t->verbose) fprintf(stderr, "leanroot: cannot exec loader via symlink (%s); process name will be set by loader\n", c < 0 ? strerror(errno) : "unexpected exit status");
    return;
  }
  t->comm_dir = strdup(d);
}
const char *lr_tracer_exec_path(lr_tracer_t *t, const char *gpath, char *buf, size_t n) {
  if (!t->comm_dir || !gpath) return t->loader_path;
  const char *b = gpath;
  for (const char *q = gpath; *q; q++)
    if (*q == '/') b = q + 1;
  char nm[16];
  size_t k = 0;
  while (b[k] && k < sizeof nm - 1) nm[k] = b[k], k++;
  nm[k] = 0;
  if (!k || !strcmp(nm, ".") || !strcmp(nm, "..")) return t->loader_path;
  if ((size_t)snprintf(buf, n, "%s/%s", t->comm_dir, nm) >= n) return t->loader_path;
  if (symlink(t->loader_path, buf) == 0) return buf;
  if (errno != EEXIST) return t->loader_path;
  /* 已经有了：得真是指着这个 loader 的链接（别的东西占了这个名字就换掉；换不掉照旧执行 loader） */
  char cur[PATH_MAX];
  const ssize_t k2 = readlink(buf, cur, sizeof cur - 1);
  if (k2 > 0 && (cur[k2] = 0, !strcmp(cur, t->loader_path))) return buf;
  if (unlink(buf) == 0 && symlink(t->loader_path, buf) == 0) return buf;
  return t->loader_path;
}

int lr_tracer_init_with(lr_tracer_t *t, lr_cli_t *cli,
                        const char *loader_override,
                        const char *tmp_override,
                        const char *l2s_override,
                        int force_seccomp) {
  memset(t, 0, sizeof *t);
  t->cli = cli;
  t->io = &lr_pathio_real;
  t->force_seccomp = force_seccomp;
  t->cfg.rootfs = cli->rootfs;
  t->cfg.rootfs_len = strlen(cli->rootfs);
  t->cfg.binds = cli->binds;
  t->cfg.nbind = cli->nbind;
  const char *lp = loader_override && loader_override[0]
      ? loader_override : lr_getenv("LEANROOT_LOADER", "PROOT_LOADER");
  const char *td = tmp_override && tmp_override[0]
      ? tmp_override : lr_getenv("LEANROOT_TMP_DIR", "PROOT_TMP_DIR");
  const char *ld = l2s_override && l2s_override[0]
      ? l2s_override : lr_getenv("LEANROOT_L2S_DIR", "PROOT_L2S_DIR");
  t->loader_path = strdup(lp ? lp : "");
  t->tmp_dir = strdup(td ? td : "/tmp");
  if (!t->tmp_dir) return -1;
  if (lr_sysvshm_init(t) != 0) return -1;
  lr_sysvipc_init(t);
  if (ld && ld[0]) {
    t->l2s_dir = strdup(ld);
  } else {
    size_t ln = strlen(t->tmp_dir) + 16;
    t->l2s_dir = malloc(ln);
    if (t->l2s_dir) snprintf(t->l2s_dir, ln, "%s/.l2s", t->tmp_dir);
  }
  t->cfg.l2s = t->l2s_dir;
  t->cfg.l2s_len = strlen(t->l2s_dir);
  if (lr_mnt_init(&t->mnt, &t->cfg) != 0) return -1;
  t->fs0 = lr_fsroot_new("/");
  if (!t->fs0) return -1;
  t->l2s.l2s = t->l2s_dir;
  if (lr_cow_init(&t->cow, t->l2s_dir) != 0) return -1;
  size_t mn = strlen(t->tmp_dir) + 16;
  t->l2s.meta = malloc(mn);
  if (!t->l2s.meta) return -1;
  snprintf(t->l2s.meta, mn, "%s/.l2s-meta", t->tmp_dir);
  const char *v = lr_getenv("LEANROOT_VERBOSE", "PROOT_VERBOSE");
  t->verbose = cli->verbose >= 0 ? cli->verbose : v ? atoi(v) : 0;
  const char *qs = (cli->qemu && cli->qemu[0]) ? cli->qemu : lr_getenv("LEANROOT_QEMU", "PROOT_QEMU");
  if (qs && qs[0]) {
    int qrc = lr_qemu_parse(qs, &t->qemu_argv, &t->qemu_argc, &t->qemu_host);
    if (qrc != 0) {
      fprintf(stderr, "leanroot error: emulator \"%s\": %s\n", qs, strerror(-qrc));
      return -1;
    }
    t->qemu_is_qemu = lr_qemu_is_qemu_binary(t->qemu_host);
    t->qemu_interp = lr_host_elf_interp(t->qemu_host);
  }
  const char *is = (cli->ipc_socket && cli->ipc_socket[0]) ? cli->ipc_socket : lr_getenv("LEANROOT_IPC_SOCKET", NULL);
  if (is && is[0]) {
    int ierr = 0;
    t->ipcd = lr_ipcd_connect(is, &ierr);
    if (!t->ipcd) {
      fprintf(stderr, "leanroot error: ipc-socket \"%s\": %s\n", is, strerror(ierr ? ierr : EIO));
      return -1;
    }
  }
  if (!t->loader_path || !t->tmp_dir || !t->l2s_dir) return -1;
  if (t->loader_path[0]) comm_init(t);

  /* 预先拼好 loader 配置环境变量，避免每次 execve 频繁 malloc/snprintf */
  size_t blen = 32;
  for (size_t i = 0; i < t->cfg.nbind; i++)
    blen += t->cfg.binds[i].host_len + t->cfg.binds[i].guest_len + 8;
  char *binds = malloc(blen);
  if (binds) {
    size_t bl = 0;
    for (size_t i = 0; i < t->cfg.nbind; i++) {
      bl += (size_t)snprintf(binds + bl, blen - bl, "%s%c%s%c", t->cfg.binds[i].host, '\x1f',
                             t->cfg.binds[i].guest, i + 1 < t->cfg.nbind ? '\x1f' : '\0');
    }
  }
  size_t n0 = strlen(t->cfg.rootfs) + 32;
  size_t n1 = (binds ? strlen(binds) : 0) + 32;
  size_t n2 = (t->l2s_dir ? strlen(t->l2s_dir) : 0) + 32;
  t->conf_env[0] = malloc(n0);
  t->conf_env[1] = malloc(n1);
  t->conf_env[2] = malloc(n2);
  if (!t->conf_env[0] || !t->conf_env[1] || !t->conf_env[2]) {
    free(binds);
    return -1;
  }
  t->conf_len[0] = (size_t)snprintf(t->conf_env[0], n0, "_LEANROOT_ROOTFS=%s", t->cfg.rootfs);
  t->conf_len[1] = (size_t)snprintf(t->conf_env[1], n1, "_LEANROOT_BINDS=%s", binds ? binds : "");
  t->conf_len[2] = (size_t)snprintf(t->conf_env[2], n2, "_LEANROOT_L2S=%s", t->l2s_dir ? t->l2s_dir : "");
  free(binds);
  t->nconf = 3;

  /* 预先探查并解析 rootfs 默认动态链接器宿主路径，让 loader 0 系统调用直接打开 */
  const char *candidate_interps[] = {
#if defined(__aarch64__)
    "/lib/ld-musl-aarch64.so.1",
    "/lib/ld-linux-aarch64.so.1",
#elif defined(__x86_64__)
    "/lib/ld-musl-x86_64.so.1",
    "/lib64/ld-linux-x86-64.so.2",
#elif defined(__riscv) && (__riscv_xlen == 64)
    "/lib/ld-musl-riscv64.so.1",
    "/lib/ld-linux-riscv64-lp64d.so.1",
#endif
    NULL
  };
  t->default_guest_interp = NULL;
  t->default_host_interp = NULL;
  for (int i = 0; candidate_interps[i]; i++) {
    char *h = lr_resolve(&t->cfg, t->io, candidate_interps[i], 1);
    if (h) {
      struct stat st;
      if (stat(h, &st) == 0 && S_ISREG(st.st_mode)) {
        t->default_guest_interp = strdup(candidate_interps[i]);
        t->default_host_interp = h;
        break;
      }
      free(h);
    }
  }

  if (t->default_guest_interp && t->default_host_interp) {
    size_t ng = strlen(t->default_guest_interp) + 32;
    size_t nh = strlen(t->default_host_interp) + 32;
    t->conf_env[3] = malloc(ng);
    t->conf_env[4] = malloc(nh);
    if (t->conf_env[3] && t->conf_env[4]) {
      t->conf_len[3] = (size_t)snprintf(t->conf_env[3], ng, "_LEANROOT_GINTERP=%s", t->default_guest_interp);
      t->conf_len[4] = (size_t)snprintf(t->conf_env[4], nh, "_LEANROOT_INTERP=%s", t->default_host_interp);
      t->nconf = 5;
    }
  }

  return 0;
}

int lr_tracer_init(lr_tracer_t *t, lr_cli_t *cli) {
  return lr_tracer_init_with(t, cli, NULL, NULL, NULL, -1);
}

void lr_tracer_free(lr_tracer_t *t) {
  while (t->tracees.head) {
    lr_sysvshm_gone(t, t->tracees.head);
    lr_sysvipc_gone(t, t->tracees.head);
    lr_tracee_del(&t->tracees, t->tracees.head->pid);
  }
  lr_gptrace_free_all();
  lr_sysvipc_free(t);
  lr_sysvshm_free(t); /* 段背后的文件、那个目录（tmp_dir 下面）：在放掉 tmp_dir 之前 */
  lr_ipcd_close(t->ipcd);
  t->ipcd = NULL;
  lr_fsroot_unref(t->fs0);
  lr_syscalls_free(t);  /* 留着的命名空间（setns 用的）：先放，它们的 tmpfs 跟着删 */
  lr_mnt_free(&t->mnt); /* 还挂着的 tmpfs：连目录一起删 */
  free(t->loader_path);
  free(t->comm_dir);
  free(t->tmp_dir);
  free(t->l2s_dir);
  free(t->l2s.meta);
  lr_cow_free(&t->cow);
  for (size_t i = 0; i < t->nconf; i++) free(t->conf_env[i]);
  free(t->default_guest_interp);
  free(t->default_host_interp);
  free(t->qemu_host);
  lr_qemu_free_argv(t->qemu_argv, t->qemu_argc);
  t->qemu_argv = NULL;
  t->qemu_argc = 0;
  free(t->qemu_interp);
}

/* 给 loader 的配置 env（首启时和 execve 改写时同一份写法） */
static char **loader_env(lr_tracer_t *t, const char *interp_override) {
  size_t ne = 0;
  for (char **p = environ; p && *p; p++) ne++;
  char **env = calloc(ne + t->nconf + 4, sizeof(char *));
  if (!env) return NULL;
  size_t k = 0;
  for (char **p = environ; p && *p; p++) env[k++] = *p;
  int replaced_interp = 0;
  for (size_t i = 0; i < t->nconf; i++) {
    if (interp_override && strncmp(t->conf_env[i], "_LEANROOT_INTERP=", 17) == 0) {
      size_t il = strlen(interp_override) + 20;
      char *ov = malloc(il);
      if (ov) {
        snprintf(ov, il, "_LEANROOT_INTERP=%s", interp_override);
        env[k++] = ov;
        replaced_interp = 1;
        continue;
      }
    }
    env[k++] = t->conf_env[i];
  }
  if (interp_override && !replaced_interp) {
    size_t il = strlen(interp_override) + 20;
    char *ov = malloc(il);
    if (ov) {
      snprintf(ov, il, "_LEANROOT_INTERP=%s", interp_override);
      env[k++] = ov;
    }
  }
  /* 首启也给 loader 那两样（之后每次 execve 是 syscalls.c 的 do_execve 给）：执行路径、假身份。这两个字符串跟 tracer 一样长寿，不放 */
  static char ids[96];
  if (t->cli->fake_root) {
    snprintf(ids, sizeof ids, "_LEANROOT_IDS=%u:%u:%u:%u", t->cli->fake_uid, t->cli->fake_uid, t->cli->fake_gid, t->cli->fake_gid);
    env[k++] = ids;
  }
  size_t fn = strlen(t->cli->cmd[0]) + 20;
  char *execfn = malloc(fn);
  if (execfn) {
    snprintf(execfn, fn, "_LEANROOT_EXECFN=%s", t->cli->cmd[0]);
    env[k++] = execfn;
  }
  return env;
}


static void mkdir_p(const char *path, mode_t mode) {
  char buf[4096];
  size_t len = strlen(path);
  if (len == 0 || len >= sizeof buf) return;
  memcpy(buf, path, len + 1);
  for (char *p = buf + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      mkdir(buf, mode);
      *p = '/';
    }
  }
  mkdir(buf, mode);
  chmod(buf, mode);
}

/* fork 出要跑 loader 的那个子进程：-w 的 chdir → （TRACEME 回退时）PTRACE_TRACEME → 装 seccomp 过滤器、
   把结果写进管道 → raise(SIGSTOP) 等父进程附上 / 设好选项 → execve(loader)。*report_fd 收管道的读端。 */
static pid_t spawn_child(lr_tracer_t *t, char **argv, char **env, int traceme,
                         const struct sock_filter *bpf, size_t blen, int *report_fd) {
  char xbuf[PATH_MAX]; /* 首启那个程序也经同名的符号链接 exec（进程名从一开始就对） */
  const char *xpath = lr_tracer_exec_path(t, t->cli->cmd[0], xbuf, sizeof xbuf);
  int fds[2] = { -1, -1 };
  if (pipe(fds) != 0) fds[0] = fds[1] = -1;
  for (int i = 0; i < 2; i++)
    if (fds[i] >= 0) fcntl(fds[i], F_SETFD, FD_CLOEXEC); /* 漏进 guest 的话它会多一个开着的描述符 */
  pid_t child = fork();
  if (child < 0) {
    if (fds[0] >= 0) { close(fds[0]); close(fds[1]); }
    return -1;
  }
  if (child == 0) {
    if (fds[0] >= 0) close(fds[0]);
    /* -w <cwd>：guest 的起始目录 → 宿主路径 → chdir。
       必须在 fork 之后、execve 之前（chdir 是进程级的）。 */
    if (t->cli->cwd && t->cli->cwd[0]) {
      char *h = lr_resolve(&t->cfg, t->io, t->cli->cwd, 1);
      if (h && chdir(h) != 0) {
        fprintf(stderr, "leanroot error: chdir(\"%s\"): %s\n", h, strerror(errno));
        _exit(1);
      }
      free(h);
    }
    if (traceme) ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    child_install_seccomp(bpf, blen, fds[1]);
    /* 不调 libc 的 raise(SIGSTOP)：Android 17（SDK 37）bionic 的 raise 改成先调 getuid
       再调 rt_tgsigqueueinfo，两者都在假 root 的 seccomp 过滤器里（SECCOMP_RET_TRACE）；
       此时父进程尚未设 PTRACE_O_TRACESECCOMP，rt_tgsigqueueinfo 回 ENOSYS、子进程根本没停住，
       直接落到下面的 execve 也回 ENOSYS。直调 tgkill(getpid, gettid, SIGSTOP)（seccomp.c 已放行 SIGSTOP），
       不再受各家 libc raise 实现变动影响。 */
    {
      const long self_pid = syscall(SYS_getpid);
      const long self_tid = syscall(SYS_gettid);
      syscall(SYS_tgkill, self_pid, self_tid, SIGSTOP);
    }
    execve(xpath, argv, env ? env : environ);
    fprintf(stderr, "leanroot error: execve(\"%s\"): %s\n", xpath, strerror(errno));
    _exit(127);
  }
  if (fds[1] >= 0) close(fds[1]);
  *report_fd = fds[0];
  return child;
}

int lr_tracer_run(lr_tracer_t *t) {
  mkdir(t->tmp_dir, 0700);
  if (t->l2s_dir[0]) mkdir(t->l2s_dir, 0700);
  mkdir(t->l2s.meta, 0700);

  if (t->cfg.rootfs && t->cfg.rootfs[0]) {
    for (size_t i = 0; i < t->cfg.nbind; i++) {
      struct stat st;
      if (stat(t->cfg.binds[i].host, &st) == 0 && S_ISDIR(st.st_mode) &&
          t->cfg.binds[i].guest[0] == '/' && t->cfg.binds[i].guest[1] != '\0') {
        char mp[4096];
        snprintf(mp, sizeof mp, "%s%s", t->cfg.rootfs, t->cfg.binds[i].guest);
        mkdir_p(mp, 0755);
      }
    }
    /* Ensure /work mountpoint directory is readable/traversable (mode 0755). */
    char work_mp[4096];
    snprintf(work_mp, sizeof work_mp, "%s/work", t->cfg.rootfs);
    struct stat wst;
    if (lstat(work_mp, &wst) == 0) {
      if (S_ISDIR(wst.st_mode)) chmod(work_mp, 0755);
    } else {
      mkdir(work_mp, 0755);
    }
  }

  /* 首启的程序跟客体里的 execve 走同一套（syscalls.c 的 lr_exec_binfmt）：相对路径从 -w 算、
     #! 脚本照内核展开成解释器（最多套 5 层）、不存在 / 没有执行位 / 套得太深 / 不是 ELF 在这里就照 execve 的错报掉 ——
     跟 chroot(8)、env(1) 一样：ENOENT 退 127，别的退 126。
     原来不管是什么都直接交给 loader：`leanroot … /usr/bin/npm`（指向 `#!/usr/bin/env node` 的脚本）报「loader: invalid ELF binary」、126；
     相对路径从客体的 / 算（`-w /tmp ./x` 找的是 /x）。 */
  const char *g0 = t->cli->cmd[0];
  lr_binfmt_t bf;
  memset(&bf, 0, sizeof bf);
  long brc = -ENOENT;
  {
    const char *cwd = t->cli->cwd && t->cli->cwd[0] ? t->cli->cwd : "/";
    size_t an = strlen(cwd) + strlen(g0) + 3;
    char *abs0 = g0[0] == '/' ? strdup(g0) : malloc(an);
    if (abs0 && g0[0] != '/') snprintf(abs0, an, "%s%s/%s", cwd[0] == '/' ? "" : "/", strcmp(cwd, "/") == 0 ? "" : cwd, g0);
    char *h0 = g0[0] && abs0 ? lr_resolve_name(&t->cfg, t->io, abs0, 0) : NULL;
    if (h0) brc = lr_exec_binfmt(t, NULL, h0, g0, &bf);
    if (t->verbose >= 2)
      fprintf(stderr, "leanroot: rootfs=[%s] cmd0=[%s] host_path=[%s] runs=[%s]\n",
              t->cfg.rootfs ? t->cfg.rootfs : "(null)", g0, h0 ? h0 : "(none)", brc ? strerror((int)-brc) : bf.host);
    free(abs0);
    free(h0);
  }
  if (brc) {
    fprintf(stderr, "leanroot error: execve(\"%s\"): %s\n", g0, strerror((int)-brc));
    return brc == -ENOENT ? 127 : 126;
  }

  /* Dispatch native ELFs directly, or foreign ELFs through the configured user-mode emulator. */
  const size_t nextra = bf.argv ? bf.argc - 1 : 0;
  char *gargv0 = bf.argv ? bf.argv[0] : t->cli->cmd[0];
  char *gprog = bf.guest ? bf.guest : t->cli->cmd[0];
  size_t n = (bf.foreign_elf ? (t->qemu_argc + 2 + (t->qemu_is_qemu ? 2 : 0) + 1) : 3) +
             nextra + (t->cli->ncmd > 1 ? t->cli->ncmd - 1 : 0) + 1;
  char **argv = calloc(n, sizeof(char *));
  if (!argv) { lr_binfmt_free(&bf); return 1; }
  size_t k = 0;
  if (bf.foreign_elf) {
    argv[k++] = t->qemu_argv[0];
    argv[k++] = t->loader_path;
    argv[k++] = t->qemu_host;
    for (size_t i = 1; i < t->qemu_argc; i++) argv[k++] = t->qemu_argv[i];
    if (t->qemu_is_qemu) {
      argv[k++] = (char *)"-0";
      argv[k++] = gargv0;
    }
    argv[k++] = gprog;
  } else {
    argv[k++] = gargv0;
    argv[k++] = t->loader_path;
    argv[k++] = bf.host;
  }
  for (size_t i = 0; i < nextra; i++) argv[k++] = bf.argv[i + 1];
  for (size_t i = 1; i < t->cli->ncmd; i++) argv[k++] = t->cli->cmd[i];
  char **env = loader_env(t, bf.foreign_elf ? t->qemu_interp : NULL);

  /* Seccomp accelerator: compile BPF before fork and install it in the child.
     Can be overridden via API (force_seccomp) or LEANROOT_SECCOMP=0 (PROOT_SECCOMP fallback). */
  size_t blen = 0;
  struct sock_filter *bpf = NULL;
  {
    int use_sc = t->force_seccomp;
    if (use_sc < 0) {
      const char *sc = lr_getenv("LEANROOT_SECCOMP", "PROOT_SECCOMP");
      use_sc = (!sc || atoi(sc) != 0) ? 1 : 0;
    }
    /* Intercept outer netlink when host denies it, and always intercept NETLINK_SOCK_DIAG (mode 2). */
    const int nlsock = t->cli->fake_root && lr_nl_ok() ? (lr_nl_outer() ? 1 : 2) : 0;
    if (use_sc) bpf = lr_seccomp_prog(&blen, t->cli->fake_root, t->cli->kernel_release != NULL || t->ipcd != NULL, nlsock);
  }
  int report_fd = -1;
  pid_t child = spawn_child(t, argv, env, 0, bpf, blen, &report_fd);
  if (child < 0) { free(bpf); return 1; }

  int st;
  /* PTRACE_SEIZE：group-stop 会作为 PTRACE_EVENT_STOP 报告，而且只有 seize 的
     tracee 支持 PTRACE_LISTEN（0002 的探测靠它）。Nested ptrace tracers may not support
     SEIZE —— 回退 TRACEME：基础功能照跑，0002 的 LISTEN 语义只有真内核有
     （云考卷环境）。 */
  t->seized = 0;
  if (ptrace(PTRACE_SEIZE, child, NULL, NULL) == 0) {
    t->seized = 1;
    if (waitpid(child, &st, __WALL) < 0) { free(bpf); return 1; } /* 收同步 stop */
    /* 它那一下 raise(SIGSTOP) 让整个线程组进了 group-stop：我们 PTRACE_CONT 放它走，内核那边「停着」的标记（SIGNAL_STOP_STOPPED）
       一直挂着 —— 只有 SIGCONT 清得掉。挂着的话以后对它发的每一次 PTRACE_INTERRUPT 都报成 SIGSTOP 的 group-stop，下面照规矩扣住等 SIGCONT：
       带着写开 /proc/self/uid_map、projid_map 那一下（syscalls.c 的 idfd_sync）就这么挂死过（满负载下 96 遍挂 9–13 遍；fork 出来的孩子有自己的
       signal_struct，只有第一个 guest 进程中招 ——）。补一个 SIGCONT：标记清掉，它到的时候是一个平常的投递停（下面照放） */
    kill(child, SIGCONT);
  } else {
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    if (report_fd >= 0) close(report_fd);
    child = spawn_child(t, argv, env, 1, bpf, blen, &report_fd);
    if (child < 0) { free(bpf); return 1; }
    if (waitpid(child, &st, 0) < 0) { free(bpf); return 1; }
  }
  free(bpf);
  t->seccomp_on = read_seccomp_report(t, report_fd, blen);
  long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
              PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT |
              PTRACE_O_TRACESECCOMP;
  /* EXITKILL：tracer 不管怎么没的（App 给整组 SIGKILL、被系统杀），每个 tracee 都跟着收到 SIGKILL。
     不设的话内核只是把它们放开 —— 不在原组里的（setsid 出去的、交互 shell 里的后台作业）就在没人翻译路径的状态下接着跑，
     谁都看不见、谁都收不掉（2026-11-06 宿主上实测：给整组 SIGKILL 之后 `setsid sleep` 还在）。
     随 fork / clone 自动附上的孩子继承这一格。老内核（< 3.8）不认它：退回不带它的那组，别的照旧。 */
  if (ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(opts | PTRACE_O_EXITKILL)) != 0 &&
      ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)opts) != 0) {
    if (t->verbose >= 1)
      fprintf(stderr, "leanroot: SETOPTIONS failed: %s\n", strerror(errno));
    return 1;
  }
  lr_tracee_add(&t->tracees, child, 1);
  {
    lr_tracee_t *main_e = lr_tracee_find(&t->tracees, child);
    if (main_e) {
      main_e->in_loader = 1; /* 它先跑 loader；loader 标记进入 guest 后清掉 */
      lr_creds_init(&main_e->cred); /* 0:0、root 的能力 */
      if (t->cli->fake_root) {
        /* 假身份的起点：-0 是 0:0；-i uid:gid 是那一对（四组都是它，没有附加组；不是 0 的什么能力都没有） */
        lr_creds_start(&main_e->cred, t->cli->fake_uid, t->cli->fake_gid);
      }
      main_e->fs = lr_fsroot_ref(t->fs0);
      if (t->cli->cwd && t->cli->cwd[0]) {
        char *cw = lr_canon(&t->cfg, t->io, t->cli->cwd, 0);
        main_e->cwd_guest = cw ? cw : strdup(t->cli->cwd);
      }
      main_e->guest_exe = strdup(bf.host); /* #! 脚本的是解释器（跟 do_execve 一样） */
      /* Record original guest argv (excluding loader and emulator wrapper arguments). */
      size_t cl = strlen(gargv0) + 1;
      for (size_t i = 0; i < nextra; i++) cl += strlen(bf.argv[i + 1]) + 1;
      for (size_t i = 1; i < t->cli->ncmd; i++) cl += strlen(t->cli->cmd[i]) + 1;
      char *gc = malloc(cl ? cl : 1);
      if (gc) {
        char *q = gc;
        size_t l = strlen(gargv0) + 1;
        memcpy(q, gargv0, l);
        q += l;
        for (size_t i = 0; i < nextra; i++) {
          l = strlen(bf.argv[i + 1]) + 1;
          memcpy(q, bf.argv[i + 1], l);
          q += l;
        }
        for (size_t i = 1; i < t->cli->ncmd; i++) {
          l = strlen(t->cli->cmd[i]) + 1;
          memcpy(q, t->cli->cmd[i], l);
          q += l;
        }
        if (q == gc) *q++ = '\0';
        main_e->guest_cmdline = gc;
        main_e->guest_cmdline_len = (size_t)(q - gc);
      }
    }
  }
  sigaction(SIGALRM, &(struct sigaction){ .sa_handler = on_alarm }, NULL);
  if (t->ipcd) {
    sigaction(SIGIO, &(struct sigaction){ .sa_handler = on_sigio }, NULL);
    (void)lr_ipcd_set_async(t->ipcd, 1);
  }
  /* 终止类信号 tracer 自己不吃(except fatal synchronous faults, which stay default)。
     App 的超时、停止都是 `kill(-组, SIGTERM)`，终端的 Ctrl+C / 挂断也落在这一组上 —— tracer 跟 guest 同组，
     不忽略的话它按默认动作先死：tracee 被内核放开、停在 signal-delivery-stop 里的那一下信号丢掉，
     主 sh 和 setsid 出去的接着跑（2026-11-06 实测）。忽略之后信号照常转给每个 tracee（tracee_resume 带着它），
     主进程死了由下面那段把剩下的收掉。**放在 fork 之后**：忽略这一格会跨 execve 继承，子进程得是默认的。 */
  {
    static const int quiet[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE };
    for (size_t i = 0; i < sizeof quiet / sizeof quiet[0]; i++)
      sigaction(quiet[i], &(struct sigaction){ .sa_handler = SIG_IGN }, NULL);
  }

  /* 事件循环：waitpid 报谁就继续谁。第一下也按模式放（seccomp 开着就 PTRACE_CONT：
     loader 的 execve 由 EVENT_SECCOMP 报上来，跟之后每一次 exec 同一条路）。 */
  tracee_resume(t, lr_tracee_find(&t->tracees, child), child, 0);
  lr_netcfg_set_v6(lr_nl_host_v6()); /* lo 起落发不发 ::1 的事件 */
  while (lr_tracee_alive(&t->tracees)) {
    lr_rtnl_deliver(); /* 攒着的 rtnetlink 事件（命名空间没了带走的 veth 那些） */
    if (t->ipcd) {
      if (sigio_fired || alarm_fired || lr_sysvipc_remote_waiters(t) > 0) {
        sigio_fired = 0;
        lr_sysvipc_poll_remote(t);
      }
      arm_timer(t, held_count(t) > 0 || lr_sysvipc_remote_waiters(t) > 0);
    }
    /* 定时器到了：给扣住的线程发一轮 LISTEN 探测 */
    if (alarm_fired) {
      alarm_fired = 0;
      if (t->probe.active && t->probe.pending > 0) {
        /* LISTEN 后还停在 group-stop 的线程不报事件（x86_64、aarch64 都量到过，见 start_probe），
           probe 收不齐。数到 12 个周期（3 秒，超过考卷 partial 的 2 秒观察窗）就复位这一轮、
           把扣住的都 PTRACE_CONT（真还停着的整组不会因此跑起来 —— 内核的 group-stop 还在，实测停 6 秒一下没动），
           下一格重新发 LISTEN。别把多轮 STOP/CONT 卡死。 */
        if (++t->probe.ticks >= 12) {
          t->probe.ticks = 0;
          t->probe.active = 0;
          t->probe.pending = 0;
          t->probe.continued = 0;
          for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
            if (q->stopped) {
              q->stopped = 0;
              q->probe_sent = 0;
              tracee_resume(t, q, q->pid, SIGCONT);
            }
          }
          if (held_count(t) == 0 && lr_sysvipc_remote_waiters(t) == 0) arm_timer(t, 0);
          for (lr_tracee_t *q = t->tracees.head; q; q = q->next) q->promoting = 0;
        }
      } else if (!t->probe.active && held_count(t) > 0) {
        start_probe(t);
      }
    }
    pid_t pid = next_event(&st);
    if (pid < 0) {
      if (errno == EINTR) continue;
      if (errno == ECHILD) break;
      continue;
    }
    if (t->verbose >= 3)
      fprintf(stderr, "[tracer] pid %d: %s event=%u sig=%d\n", pid,
              WIFSTOPPED(st) ? "stopped" : WIFEXITED(st) ? "exited" : "signaled",
              WIFSTOPPED(st) ? (unsigned int)(st >> 16) : 0, WIFSTOPPED(st) ? WSTOPSIG(st) : 0);

    lr_tracee_t *e = lr_tracee_find(&t->tracees, pid);
    if (lr_pidns_fx_any()) lr_pidns_fx_owner_stopped(t, pid); /* PI 锁：等这条线程停下来才换得了号的那几个，这时候换、放 */
    lr_syscalls_set_current(t, e); /* 这一停是谁：/proc/<pid> 的属主、System V 记下的号照它那一层翻 */
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
      if (e) {
        if (t->verbose >= 2)
          fprintf(stderr, "[tracer] pid %d dead st=%x main=%d\n", pid, st, e->is_main);
        if (WIFEXITED(st) && e->is_main) t->exit_code = WEXITSTATUS(st);
        else if (WIFSIGNALED(st) && e->is_main) t->exit_code = 128 + WTERMSIG(st);
        e->exited = 1;
        e->stopped = 0;
        if (e->is_main) {
          for (lr_tracee_t *q = t->tracees.head; q; q = q->next)
            if (!q->exited) kill(q->pid, SIGKILL);
        }
        int was_probed = e->probe_sent;
        lr_pidns_fx_forget(e); /* 扣着等主人的时候自己死了 */
        lr_gptrace_on_death(t, e, st);
        lr_gptrace_tracer_gone(t, pid);
        lr_sysvshm_gone(t, e); /* 它挂着的 System V 共享内存（整个地址空间没了才真摘） */
        lr_sysvipc_gone(t, e); /* 它排着的队、欠着的 SEM_UNDO（最后一条线程没了才加回去） */
        const pid_t gone_tg = e->tgid > 0 ? e->tgid : pid;
        lr_tracee_del(&t->tracees, pid);
        lr_syscalls_tg_left(t, gone_tg); /* 那一组一条不剩了：按线程组记的 signalfd / netlink 的号清掉 */
        lr_pidns_gone(pid); /* pid 命名空间：号的那一条留着（进程组、会话号还要翻）；扣着的 1 号里面空了的放走 */
        lr_pidns_reap(t);
        if (was_probed) probe_settle(t); /* 它的回答不会来了 */
      }
      arm_timer(t, held_count(t) > 0 || lr_sysvipc_remote_waiters(t) > 0);
      continue;
    }

    if (!WIFSTOPPED(st)) continue;
    unsigned int event = (unsigned int)(st >> 16);
    int sig = WSTOPSIG(st);

    /* 正在替它执行 shmat / shmdt 的那条线程（sysvshm.c）：每一停都交给那边，平常的规矩一概不走 ——
       替它执行的 openat 不能被当成 guest 的路径去翻，期间来的信号先扣住 */
    if (e && lr_sysvshm_busy(e)) {
      int rs = lr_sysvshm_stop(t, e, (int)event, sig);
      if (rs >= 0) {
        if (!lr_sysvshm_busy(e) && lr_gptrace_is_traced(e)) {
          lr_regs_t xr;
          memset(&xr, 0, sizeof xr);
          lr_getregs(pid, &xr);
          if (lr_gptrace_on_syscall_exit(t, e, &xr)) continue;
        }
        tracee_resume(t, e, pid, rs);
      }
      continue;
    }
    /* 等在 semop / msgrcv / msgsnd 里的那条线程（sysvipc.c）：它睡在我们换上去的那条 ppoll 里，那条 ppoll 的每一停归那边；
       信号、事件那边看一眼（有处理函数的信号 = 不等了、回 EINTR）之后还给下面平常的规矩 */
    if (e && lr_sysvipc_busy(e)) {
      int rs = lr_sysvipc_stop(t, e, (int)event, sig);
      if (rs == -1) continue;
      if (rs >= 0) {
        if (!lr_sysvipc_busy(e) && lr_gptrace_is_traced(e)) {
          lr_regs_t xr;
          memset(&xr, 0, sizeof xr);
          lr_getregs(pid, &xr);
          if (lr_gptrace_on_syscall_exit(t, e, &xr)) continue;
        }
        tracee_resume(t, e, pid, rs);
        continue;
      }
    }
    if (e && lr_gptrace_wait_busy(e)) {
      int rs = lr_gptrace_wait_stop(t, e, (int)event, sig);
      if (rs == -1) continue;
      if (rs >= 0) {
        if (lr_gptrace_is_traced(e)) {
          lr_regs_t xr;
          memset(&xr, 0, sizeof xr);
          lr_getregs(pid, &xr);
          if (lr_gptrace_on_syscall_exit(t, e, &xr)) continue;
        }
        tracee_resume(t, e, pid, rs);
        continue;
      }
    }

    if (!e) {
      /* 多核上新 fork/clone 出的子进程首停（EVENT_STOP / SIGSTOP）常比父进程的
         PTRACE_EVENT_FORK 先到 waitpid。这里只登记并把子进程按住（wait_fork=1，
         不调 PTRACE_SYSCALL 放行），等父进程 EVENT_FORK 到了挂好 scratch /
         guest_exe / in_loader 后再放行，同时避免 EVENT_FORK 重复 lr_tracee_add
         产生影子结构体导致 in_syscall / in_loader 错位。 */
      e = lr_tracee_add(&t->tracees, pid, 0);
      if (!e) continue;
      e->wait_fork = 1;
      continue;
    }
    if (e->need_init_stop) {
      /* 父进程 EVENT_FORK 先到、子进程首停后到：消费掉这次首停再放行。 */
      e->need_init_stop = 0;
      lr_syscalls_timens_settle(t, e); /* 进了别的 time 命名空间的孩子：这时候才写得进它的内存 */
      lr_pidns_settle(t, e);           /* CLONE_CHILD_SETTID 换成它自己那一层的号 */
      if (lr_gptrace_is_traced(e)) {
        lr_gptrace_init_stop(t, e);
        continue;
      }
      tracee_resume(t, e, pid, 0);
      continue;
    }

    /* ── 探测结果回收：这个事件是不是某个线程对 LISTEN 的回答 ── */
    if (t->probe.active && e->probe_sent) {
      e->probe_sent = 0;
      t->probe.pending--;
      if (!(event == PTRACE_EVENT_STOP && is_group_stop_sig(sig))) {
        /* 不是重新排队的 group-stop → 它直接跑起来了 = 已被 SIGCONT 清掉。
           aarch64 上这个事件报 SIGTRAP+PTRACE_EVENT_STOP，不能让它落到
           下面的 SIGTRAP 分支（会把 SIGTRAP 当未知 trap 再注回去，搅乱
           下一轮 STOP/CONT）。 */
        e->stopped = 0;
        if (!t->probe.continued) {
          t->probe.continued = 1;
          t->probe.cont_tgid = lr_tgid_of(pid);
          /* 有线程被外部 SIGCONT 唤醒了，就立即放行整组还扣着的线程：
             LISTEN 后还停在 group-stop 的线程可能不重新排队事件
             （aarch64 实测），等 pending==0 会永远等不到。 */
          release_tgid(t, t->probe.cont_tgid);
        }
        if (t->verbose >= 2) fprintf(stderr, "leanroot: group-stop already continued\n");
        if (t->probe.pending == 0) {
          t->probe.active = 0;
        }
        tracee_resume(t, e, pid, 0);
        continue;
      }
      if (t->probe.pending == 0) {
        t->probe.active = 0;
        if (t->probe.continued) release_tgid(t, t->probe.cont_tgid);
        else arm_timer(t, held_count(t) > 0 || lr_sysvipc_remote_waiters(t) > 0);
      }
      /* 回答「还停着」的 group-stop 事件落到下面扣住分支（幂等）。 */
    }

    if (event == PTRACE_EVENT_SECCOMP) {
      lr_regs_t dbgr;
      lr_getregs(pid, &dbgr);
      unsigned long snr = lr_syscall(&dbgr);
      if (t->verbose >= 3)
        fprintf(stderr, "[tracer] pid %d: seccomp-enter nr=%lu\n", pid, snr);
      if (snr == __NR_clone3) {
        /* clone3 是 RET_ERRNO：内核直接返回 ENOSYS，没有入口/出口 stop，
           状态机不动（这个事件之前 in_syscall 是 0）。 */
        tracee_resume(t, e, pid, 0);
        continue;
      }
      if (e->in_syscall) {
        /* 每条都停（trace_all）的线程：这一条在入口那一停已经办过了（内核先报入口停、再跑 seccomp 过滤器）—— 不再办一遍，接着等出口 */
        ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
        continue;
      }
      lr_tracee_scratch_begin(e);
      int needs_exit = lr_syscall_enter(t, e);
      lr_tracee_scratch_end(e);
      if (e->fx_parked) { /* PI 锁：扣在这一停、等主人停下来（lr_pidns_fx_owner_stopped 放；主人本来就停着的当场放） */
        e->fx_needs_exit = needs_exit, e->fx_seccomp = 1;
        lr_pidns_fx_now(t, e);
        continue;
      }
      if (needs_exit) {
        e->in_syscall = 1;
        ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
      } else {
        tracee_resume(t, e, pid, 0);
      }
      continue;
    }

    if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE) {
      unsigned long newpid = 0;
      if (ptrace(PTRACE_GETEVENTMSG, pid, NULL, &newpid) == 0 && newpid > 0) {
        if (t->verbose >= 3)
          fprintf(stderr, "[tracer] pid %d: fork/clone event=%u newpid=%lu\n",
                  pid, event, newpid);
        lr_tracee_t *child_e = lr_tracee_find(&t->tracees, (pid_t)newpid);
        int was_waiting = 0;
        int gp_hold_child = 0;
        int gp_hold_parent = 0;
        if (child_e) {
          was_waiting = child_e->wait_fork;
          child_e->wait_fork = 0;
        } else {
          child_e = lr_tracee_add(&t->tracees, (pid_t)newpid, 0);
          if (child_e) child_e->need_init_stop = 1;
        }
        if (child_e) {
          free(child_e->guest_exe);
          child_e->guest_exe = e->guest_exe ? strdup(e->guest_exe) : NULL;
          free(child_e->guest_cmdline);
          child_e->guest_cmdline = e->guest_cmdline ? malloc(e->guest_cmdline_len) : NULL;
          child_e->guest_cmdline_len = child_e->guest_cmdline ? e->guest_cmdline_len : 0;
          if (child_e->guest_cmdline) memcpy(child_e->guest_cmdline, e->guest_cmdline, e->guest_cmdline_len); /* 不是 strdup：中间有 NUL */
          free(child_e->guest_auxv);
          child_e->guest_auxv = (e->guest_auxv && e->guest_auxv_len) ? malloc(e->guest_auxv_len) : NULL;
          child_e->guest_auxv_len = child_e->guest_auxv ? e->guest_auxv_len : 0;
          if (child_e->guest_auxv) memcpy(child_e->guest_auxv, e->guest_auxv, e->guest_auxv_len);
          child_e->in_loader = e->in_loader;
          /* 假身份跟着父线程（内核的身份是按线程的，fork / clone 都拷一份）；带着 CLONE_NEWUSER 的那条（入口摘掉了那一位、
             把孩子的身份算好放在 clone_cred 上）给孩子新的那一层 */
          lr_creds_copy(&child_e->cred, e->clone_cred ? e->clone_cred : &e->cred);
          child_e->dumpable = e->dumpable;
          if (e->clone_cred) { lr_creds_free(e->clone_cred); free(e->clone_cred); e->clone_cred = NULL; }
          lr_syscalls_ns_fork(t, e, child_e); /* UTS / IPC / cgroup：身份定了之后（新建的归孩子那一层） */
          /* 眼里的根跟着父进程（chroot 之后 fork 出来的还在那个根里；值不可变，共用一份） */
          lr_fsroot_unref(child_e->fs);
          child_e->fs = lr_fsroot_ref(e->fs ? e->fs : t->fs0);
          free(child_e->cwd_guest);
          child_e->cwd_guest = e->cwd_guest ? strdup(e->cwd_guest) : NULL;
          /* 挂载命名空间跟着父进程；这条 clone 带着 CLONE_NEWNS 的（syscalls.c 入口摘掉了那一位、记在 clone_newns 上）
             给孩子抄一份它自己的，根也另起一个（不再跟父进程共用那个可以被 pivot_root 原地改的） */
          lr_mntns_unref(child_e->ns);
          child_e->ns = lr_mntns_ref(e->ns);
          if (e->clone_newns) {
            e->clone_newns = 0;
            lr_mntns_t *nn = lr_mntns_clone(e->ns ? &e->ns->mnt : &t->mnt, child_e->cred.ns);
            lr_fsroot_t *nf = nn ? lr_fsroot_new(child_e->fs->root) : NULL;
            if (nn && nf) {
              lr_mntns_unref(child_e->ns);
              child_e->ns = nn;
              lr_fsroot_unref(child_e->fs);
              child_e->fs = nf;
            } else {
              lr_mntns_unref(nn);
              lr_fsroot_unref(nf);
            }
          }
          /* scratch 区：挂到父进程那块上（同一份账，tracee.h 的 lr_scratch_t）。clone 共享同一个 mm、
             fork 是 COW 拷贝 —— 地址两边都有效。原来是各自一根游标、起点错开 4KB：连着建的线程
             起点一模一样，互相写在对方还没被内核拷走的路径上。 */
          lr_tracee_scratch_share(child_e, e);
          child_e->in_syscall = 0;
          /* System V 共享内存的挂载账：共用地址空间的线程共用一份，fork / vfork 抄一份（计数 +1）。clone 的标志在第 0 格参数 */
          lr_regs_t fr;
          memset(&fr, 0, sizeof fr);
          lr_getregs(pid, &fr);
          lr_sysvshm_fork(t, e, child_e, event == PTRACE_EVENT_FORK ? 0 : event == PTRACE_EVENT_VFORK ? 0x4000 /* CLONE_VFORK */ : lr_arg(&fr, 0));
          lr_sysvipc_fork(t, e, child_e, event == PTRACE_EVENT_CLONE ? lr_arg(&fr, 0) : 0); /* SEM_UNDO 的账：线程共用，fork 出来的是空的 */
          lr_syscalls_idfd_fork(t, e, child_e, event == PTRACE_EVENT_CLONE && (lr_arg(&fr, 0) & 0x00010000ul /* CLONE_THREAD */));
          lr_syscalls_alias_fd_fork(e, child_e, event == PTRACE_EVENT_CLONE && (lr_arg(&fr, 0) & 0x00010000ul /* CLONE_THREAD */));
          lr_syscalls_timens_fork(t, e, child_e, event == PTRACE_EVENT_VFORK || (event == PTRACE_EVENT_CLONE && (lr_arg(&fr, 0) & 0x00000100ul /* CLONE_VM */)));
          /* pid 命名空间：孩子进哪一层、各层的号；CLONE_PARENT_SETTID 写回父进程那一层看它的号 */
          /* glibc 的 fork 是带 SIGCHLD 的 clone（报成 PTRACE_EVENT_FORK）：照它真的 flags —— CLONE_CHILD_SETTID 那个字（glibc 缓存的线程号）也得换 */
          const int via_clone = event == PTRACE_EVENT_FORK && lr_syscall(&fr) == __NR_clone;
          lr_pidns_fork(t, e, child_e, event == PTRACE_EVENT_CLONE || via_clone ? lr_arg(&fr, 0) : event == PTRACE_EVENT_VFORK ? 0x4100ul : 0,
                        via_clone ? PTRACE_EVENT_CLONE + 100 : (int)event, &fr);
          if (child_e->pid_traceall) child_e->trace_all = 1;
          /* 新进程用了这个号：以前用过这个号的那个进程 listen / connect 时记的身份作废（SO_PEERCRED） */
          if (!(event == PTRACE_EVENT_CLONE && (lr_arg(&fr, 0) & 0x00010000ul /* CLONE_THREAD */))) lr_pc_forget(child_e->pid);
          gp_hold_parent = lr_gptrace_on_fork(t, e, child_e, event,
                                              (event == PTRACE_EVENT_CLONE || via_clone) ? lr_arg(&fr, 0) : 0,
                                              &gp_hold_child);
        }
        if (was_waiting) {
          lr_syscalls_timens_settle(t, child_e); /* 孩子已经停在那儿了：现在就换 */
          lr_pidns_settle(t, child_e);
          if (gp_hold_child) lr_gptrace_init_stop(t, child_e);
          else tracee_resume(t, child_e, (pid_t)newpid, 0);
        }
        if (gp_hold_parent) continue;
      }
      /* 父进程的 in_syscall 一个字都不动：fork 事件停在系统调用的中间，它是几
         就还是几。Under pure ptrace (LEANROOT_SECCOMP=0 / fallback) this is 1 ——
         入口停过了，PTRACE_SYSCALL 放行后下一停是 fork 的出口；原来在这里清成 0，
         那个出口就被当成入口，此后这个进程每个系统调用都错一停。
         seccomp 加速下这里本来就是 0（clone 族在 EVENT_SECCOMP 上 needs_exit=0、
         PTRACE_CONT 放的），照旧 PTRACE_CONT、没有出口停；哪天 clone 族要出口了，
         它就是 1、走 PTRACE_SYSCALL，出口照样配得上。两种模式都不需要在这里改它。 */
      tracee_resume(t, e, pid, 0);
      continue;
    }
    if (event == PTRACE_EVENT_EXEC) {
      /* execve 成功：内核还会报一个 syscall 出口 stop（execve 的「返回」），
         所以状态标成「在出口」而不是从头开始 */
      if (t->verbose >= 3) {
        char eb[512];
        ssize_t en = readlink("/proc/self/exe", eb, sizeof eb - 1);
        (void)en;
        char link[64];
        snprintf(link, sizeof link, "/proc/%d/exe", pid);
        ssize_t rn = readlink(link, eb, sizeof eb - 1);
        if (rn > 0) { eb[rn] = 0; } else { strcpy(eb, "(?)"); }
        fprintf(stderr, "[tracer] EVENT_EXEC pid=%d new-exe=%s\n", pid, eb);
      }
      e->in_syscall = 1;
      lr_tracee_scratch_detach(e); /* 旧地址空间没了；新的那块等 loader 的 LEANROOT_ENTER 上报 */
      /* 假身份：多线程的进程由别的线程 execve 时，内核把那条线程的 tid 换成组长的、身份是**那条线程的**（按线程记，
         它可能自己用裸系统调用改过）—— 这一停报在组长的 pid 上，原来那条线程的 tid 在 GETEVENTMSG 里 */
      unsigned long former = 0;
      lr_tracee_t *former_e = NULL;
      if (ptrace(PTRACE_GETEVENTMSG, pid, NULL, &former) == 0 && former > 0 && (pid_t)former != pid) {
        former_e = lr_tracee_find(&t->tracees, (pid_t)former);
        if (former_e) lr_creds_copy(&e->cred, &former_e->cred);
      }
      { /* 保存的、文件系统的跟着有效的走，能力重算（内核 execve 那一步）；入口看见的文件能力在发起 execve 的那条线程上 */
        lr_tracee_t *src = former_e ? former_e : e;
        lr_creds_exec_setid(&e->cred, src->exec_has_owner ? &src->exec_owner : NULL, src->exec_mode, src->exec_nosuid); /* setuid / setgid */
        lr_creds_exec(&e->cred, src->exec_fc_set ? &src->exec_fc : NULL, NULL);
        src->exec_fc_set = e->exec_fc_set = 0;
        e->dumpable = 1;
        lr_syscalls_timens_exec(t, e, src); /* time 命名空间：自己进 time_for_children、新的 vDSO */
      }
      lr_gptrace_on_exec_event(t, e, former_e);
      lr_sysvshm_exec(t, e);   /* 旧地址空间挂着的 System V 共享内存全摘 */
      e->stopped = 0;
      if (e->probe_sent) {
        e->probe_sent = 0;
        probe_settle(t);
      }
      /* execve 成功 = 又换成 loader 在跑（guest 里每次 execve 都被改写成
         execve(loader)）。重新进入 loader 阶段：loader 自己 open/mmap 的
         都是宿主路径（bionic 动态库、guest 二进制的宿主路径），要全放行，
         等它跳进 guest 前发 LEANROOT_ENTER 的 prctl 再切回翻译。少了这一行，
         guest 里第二个程序（如终端 exec zsh）就会报
         "CANNOT LINK EXECUTABLE ... libdl.so not found"。 */
      e->in_loader = 1;
      ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
      continue;
    }
    if (event == PTRACE_EVENT_EXIT) {
      /* 只放行，不在这里标 exited：最后一次 WIFEXITED/WIFSIGNALED 才标，
         那里同时记退出码。这里提前标会让 alive 检查短路，主 tracee 的
         退出码永远没人收（实测 _exit(7) 被报成 0，还留僵尸）。 */
      lr_pidns_robust_exit(t, e); /* robust 链表上主人是它的锁：字里的号换成宿主的，内核这就要走这张链表 */
      if (lr_pidns_exit_event(t, e)) continue; /* 一层的 1 号：里面的都死了再放它 */
      if (lr_gptrace_on_exit_event(t, e)) continue;
      ptrace(PTRACE_CONT, pid, NULL, NULL); /* 让它走完最后一程 */
      continue;
    }

    /* 转正注入的 group-stop 信号若被 handler 吃掉（程序继续跑，没有
       EVENT_STOP 回来），这轮转正就作废—— 清掉标志，下一轮 STOP 再转。 */
    if (e->promoting && !(event == PTRACE_EVENT_STOP && is_group_stop_sig(sig))) set_promoting(t, lr_tgid_of(pid), 0);

    /* pid 命名空间：投递停上 si_pid 翻成它那一层的；一层的 1 号没装处理函数的丢掉。假 root：si_uid 换成发件人的假身份 */
    if (event == 0 && (e->pidns || t->cli->fake_root) && sig > 0 && sig != (SIGTRAP | 0x80) && sig != SIGTRAP) {
      int ns_sig = lr_pidns_signal(t, e, sig);
      if (!ns_sig) {
        tracee_resume(t, e, pid, 0);
        continue;
      }
    }
    if ((event == PTRACE_EVENT_STOP || is_group_stop_sig(sig)) &&
        lr_gptrace_on_signal(t, e, (int)event, sig))
      continue;
    if (is_group_stop_sig(sig)) {
      /* group-stop：seized 模式包在 PTRACE_EVENT_STOP 里，TRACEME 模式是
         普通 stop（本机回退路径）—— 两种都扣。有处理函数的（SIGTSTP 等）
         照内核语义不停，注入放行；没处理函数的扣住等 SIGCONT（考卷的
         state=t 判据）。 */
      if (sig != SIGSTOP && lr_sig_caught(pid, sig)) {
        tracee_resume(t, e, pid, sig);
        continue;
      }
      if (t->seized && event != PTRACE_EVENT_STOP) {
        /* Oracle UEK 7.0 aarch64 实测：首次 group-stop 报成普通
           signal-stop（event=0），而 PTRACE_LISTEN 只认 PTRACE_EVENT_STOP，
           不转正的话 LISTEN 报 EIO，外部 SIGCONT 的探测永远失败（tracee
           卡在 t 状态）。注入同一个 group-stop 信号重投，内核会重新报
           PTRACE_EVENT_STOP，之后 LISTEN 可用。
           多线程组也必须转：不转正时只有 group leader 停在 group-stop，
           其他线程停在 syscall-stop（state=S），vfork 考卷要求整组
           state=t。每 tgid 一轮只转一次。 */
        pid_t tg = lr_tgid_of(pid);
        if (!tgid_promoting(t, tg)) {
          set_promoting(t, tg, 1);
          if (t->verbose >= 2)
            fprintf(stderr, "leanroot: pid %d group-stop promote event=%u sig=%d\n",
                    pid, event, sig);
          tracee_resume(t, e, pid, sig);
          continue;
        }
      }
      e->stopped = 1;
      if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d group-stop held\n", pid);
      arm_timer(t, 1);
      continue;
    }

    if (sig == (SIGTRAP | 0x80)) { /* syscall-stop */
      lr_regs_t dbgr;
      memset(&dbgr, 0, sizeof dbgr); /* 读失败（刚死）时出口那句 is_restart_rc 读到的是 0 */
      lr_getregs(pid, &dbgr);
      if (t->verbose >= 3)
        fprintf(stderr, "[tracer] pid %d: syscall nr=%lu %s arg0=%lx\n", pid,
                lr_syscall(&dbgr), e->in_syscall ? "EXIT" : "ENTER", lr_arg(&dbgr, 0));
      if (!e->in_syscall) {
        if (lr_gptrace_on_syscall_enter(t, e, &dbgr)) continue;
        lr_tracee_scratch_begin(e);
        lr_syscall_enter(t, e);
        lr_tracee_scratch_end(e);
        if (e->fx_parked) { /* PI 锁：同上（纯 ptrace 下放的时候照样 PTRACE_SYSCALL） */
          e->fx_needs_exit = 1, e->fx_seccomp = 0;
          lr_pidns_fx_now(t, e);
          continue;
        }
        e->in_syscall = 1;
        ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
        if (t->seized && lr_gptrace_interrupt_pending(e))
          ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
      } else {
        /* 被信号打断、内核要重启的（-ERESTARTSYS 那族）：重启时再从同一组参数读路径，
           那几段 scratch 留到重启的入口再收（tracee.h） */
        int restart = is_restart_rc(lr_ret(&dbgr));
        if (!restart) lr_tracee_scratch_begin(e);
        lr_syscall_exit(t, e);
        if (!restart) lr_tracee_scratch_end(e);
        e->in_syscall = 0;
        if (e->gp_enter_exec == 2) {
          if (lr_gptrace_on_exec_ready(t, e)) continue;
          tracee_resume(t, e, pid, 0);
          continue;
        }
        if (lr_gptrace_is_traced(e)) {
          lr_regs_t xregs;
          memset(&xregs, 0, sizeof xregs);
          lr_getregs(pid, &xregs);
          if (lr_gptrace_on_syscall_exit(t, e, &xregs)) continue;
        }
        if (lr_gptrace_check_interrupt(t, e)) continue;
        tracee_resume(t, e, pid, 0);
      }
      continue;
    }

    if (sig == SIGTRAP) { /* 未知 trap：打 PC 方便查，然后继续 */
      if (lr_gptrace_on_signal(t, e, (int)event, sig)) continue;
      lr_regs_t d2;
      if (t->verbose >= 3 && lr_getregs(pid, &d2) == 0)
        fprintf(stderr, "[tracer] pid %d: SIGTRAP at ip=%lx sp=%lx\n", pid, lr_ip(&d2), lr_sp(&d2));
      tracee_resume(t, e, pid, 0);
      continue;
    }

    /* SIGCONT 的 delivery-stop：内核已经清掉整个进程组的 group-stop。
       放行同 tgid 里所有扣住的线程，然后让 SIGCONT 自己（handler 照跑，
       默认处理则无副作用）。 */
    if (sig == SIGCONT) {
      e->stopped = 0;
      release_tgid(t, lr_tgid_of(pid));
      if (lr_gptrace_on_signal(t, e, (int)event, sig)) continue;
      tracee_resume(t, e, pid, SIGCONT);
      continue;
    }
    /* Android app 自带的 seccomp 过滤器对某些 syscall 返回 TRAP（SIGSYS）。
       bionic 会装 SIGSYS handler 把这些 syscall 转成 ENOSYS；musl guest 没有
       这个 handler，收到 SIGSYS 只会崩。这里替它做同一件事：确认是 seccomp
       （si_code == SYS_SECCOMP），就把这条 syscall 跳过、返回 -ENOSYS。
       我们自己的过滤器对假 root 的 set* 和 chown 族也返回 TRAP —— 那种情况
       按 fake root no-op 返回 0，而不是 ENOSYS。 */
    if (sig == SIGSYS) {
      siginfo_t si;
      memset(&si, 0, sizeof si);
      int is_seccomp = (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) == 0 && si.si_code == 1 /* SYS_SECCOMP */);
      if (is_seccomp) {
        lr_regs_t r;
        lr_getregs(pid, &r);
        unsigned long nr = lr_syscall(&r);
        if (lr_syscalls_guest_trap(e, &r, (unsigned long)si.si_syscall)) { /* 客体自己装的过滤器 TRAP 的：原样投给它 */
          e->in_syscall = 0;
          if (lr_gptrace_on_signal(t, e, (int)event, SIGSYS)) continue;
          tracee_resume(t, e, pid, SIGSYS);
          continue;
        }
#if defined(__NR_accept) && defined(__NR_accept4)
        if (nr == __NR_accept) {
          /* Android app seccomp 过滤器在 64 位（特别是 aarch64）下拦截了 __NR_accept（返回 TRAP），
             因为 Android bionic 仅使用 __NR_accept4。
             musl 的 accept 发出 __NR_accept。在此处将系统调用转为 __NR_accept4：
             1. 将系统调用号改为 __NR_accept4
             2. 设置第 4 个参数（flags）为 0
             3. 将 PC 倒退回 svc/syscall 指令重新执行（accept4 在 Android seccomp 允许名单内） */
          lr_set_syscall(&r, __NR_accept4);
          lr_set_arg(&r, 3, 0);
          lr_syscall_rewind(&r);
          lr_setregs(pid, &r);
          e->in_syscall = 0;
          tracee_resume(t, e, pid, 0);
          if (t->verbose >= 1)
            fprintf(stderr, "leanroot: seccomp SIGSYS accept rewound to accept4\n");
          continue;
        }
#endif
        long ret = -ENOSYS, emu = 0;
        if (lr_sysvshm_nr(nr)) {
          /* System V 共享内存（sysvshm.c）：我们自己的过滤器里是 TRAP，安卓 App 那层本来也 TRAP。shmat / shmdt 要替它执行
             openat + mmap / munmap：那边当场开始、已经把它放走了（回 2）；别的当场有结果 */
          if (lr_sysvshm_take(t, e, &r, 0, &emu) == 2) continue;
          ret = emu;
        } else if (lr_sysvipc_nr(nr)) {
          /* System V 信号量 / 消息队列（sysvipc.c）：同样是 TRAP 过来的。当场有结果的填上；要等的那边已经让它睡下、放走了（回 2） */
          if (lr_sysvipc_take(t, e, &r, 0, &emu) == 2) continue;
          ret = emu;
        } else if (lr_syscall_fakeid(t, e, &r, &emu)) {
          /* 假 root 的 set*id 那一族：按这条线程的假身份照内核规矩改，回 0 / EPERM / EINVAL */
          ret = emu;
        } else if (is_fakeroot_noop(t->cli->fake_root, nr)) {
          ret = lr_syscall_chown(t, e, &r); /* 只剩 chown 那一族走到这儿（set*id 上面接走了）：有特权 0，降了权的照内核规矩 */
        } else if (lr_syscall_sigsys(t, e, &emu)) {
          /* 安卓 App 的 seccomp 拦掉的 mount / umount2 / chroot：假 root 下照样模拟 */
          ret = emu;
        } else if (e->pending_ret != LR_NO_PENDING) {
          /* 我们自己 TRAP 的 no-op 号：syscall 没执行，按入口算好的 rc 返回 */
          ret = e->pending_ret;
          e->pending_ret = LR_NO_PENDING;
        }
        /* 注意：SECCOMP_RET_TRAP 报 SIGSYS 时内核已经走完 syscall_trace_enter/exit，
           r.pc 已经指向 svc/syscall 的下一条指令，千万不能再调 lr_syscall_advance(&r)，
           否则在 aarch64 上会跳过紧跟 svc #0 的那条指令（如 ret），导致崩溃。 */
        /* 纯 ptrace 下这条在入口停上翻过路径的话，没有出口停替它改回参数寄存器 */
        lr_syscall_restore_args(e, &r);
        lr_set_ret(&r, ret);
        lr_setregs(pid, &r);
        e->in_syscall = 0;
        if (lr_gptrace_on_syscall_exit(t, e, &r)) continue;
        tracee_resume(t, e, pid, 0);
        if (t->verbose >= 1)
          fprintf(stderr, "leanroot: seccomp SIGSYS syscall=%lu -> %ld\n", nr, ret);
        continue;
      }
    }
    if (lr_gptrace_on_signal(t, e, (int)event, sig)) continue;
    if (t->verbose >= 3 && (sig == SIGSEGV || sig == SIGILL || sig == SIGBUS)) {
      lr_regs_t d3;
      lr_getregs(pid, &d3);
      fprintf(stderr, "[tracer] pid %d: signal %d at ip=%lx x0=%lx x1=%lx x2=%lx x3=%lx x9=%lx sp=%lx\n",
              pid, sig, lr_ip(&d3), lr_arg(&d3, 0), lr_arg(&d3, 1), lr_arg(&d3, 2),
              lr_arg(&d3, 3),
#ifdef LEANROOT_AARCH64
              (unsigned long)d3.regs[9],
#else
              (unsigned long)0,
#endif
              lr_sp(&d3));
      char mp[64];
      snprintf(mp, sizeof mp, "/proc/%d/maps", pid);
      FILE *mf = fopen(mp, "r");
      char line[512];
      int ln = 0;
      while (mf && fgets(line, sizeof line, mf) && ln < 24) {
        fprintf(stderr, "  map: %s", line);
        ln++;
      }
      if (mf) fclose(mf);
    }
    tracee_resume(t, e, pid, sig);
  }

  /* 收尸 */
  while (waitpid(-1, &st, __WALL) > 0) {}
  free(argv);
  free(env);
  lr_binfmt_free(&bf);
  return t->exit_code;
}


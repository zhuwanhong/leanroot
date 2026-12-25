/* pid 命名空间：leanroot 那一半（文件头在 pidns.h）。
 *
 * 号记在哪：一张表，一条线程一条（宿主的 tid → 它所在的那一层、各层的号）。只给在别的那一层里的线程记（最外面那一层的号就是宿主的）。
 * 线程走了那一条留着（死了的组长的号还当进程组号、会话号用）；表长了收掉死了的、又没人拿它当组号 / 会话号的。
 *
 * 一层的 init：拿到 1 号的那一个进程。它没装处理函数的信号丢掉（lr_pidns_init_drops）：SIGKILL / SIGSTOP 那两个在 kill 的入口拦
 * （宿主上不会报 signal-delivery-stop），别的在投递那一停拦。孤儿交给它：它第一条系统调用之前替它 prctl(PR_SET_CHILD_SUBREAPER)（syscalls.c 的 prelude）。
 * 它退出（PTRACE_EVENT_EXIT）：那一层不再给号，里面剩下的全 SIGKILL，扣住它到里面的都死了再放（内核 zap_pid_ns_processes：父进程 wait 到它的时候里面已经空了）。
 */
#include "pidns.h"

#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "leanroot/core/creds.h"
#include "ptrace.h"
#include "seccomp.h"

typedef struct {
  pid_t host, tg;          /* 宿主的 tid、它的线程组 */
  lr_nsobj_t *ns;          /* 它在的那一层（拿着一个引用） */
  int v[LR_PIDNS_MAX + 1]; /* 各层的号（[0] = 宿主的） */
  int alive;
} prec_t;
static prec_t *g_rec;
static size_t g_nrec, g_caprec;

static prec_t *rec_of(pid_t host) {
  for (size_t i = g_nrec; i-- > 0;)
    if (g_rec[i].host == host) return &g_rec[i];
  return NULL;
}

int lr_pidns_h2v(const lr_nsobj_t *view, pid_t host) {
  if (!view || host <= 0) return host;
  const prec_t *r = rec_of(host);
  return r && lr_pidns_covers(view, r->ns) ? r->v[view->plevel] : 0;
}
pid_t lr_pidns_v2h(const lr_nsobj_t *view, int v) {
  if (!view) return v;
  if (v <= 0) return -1;
  const int L = view->plevel;
  pid_t dead = -1;
  for (size_t i = g_nrec; i-- > 0;) {
    const prec_t *r = &g_rec[i];
    if (r->v[L] != v || !lr_pidns_covers(view, r->ns)) continue;
    if (r->alive) return r->host;
    if (dead < 0) dead = r->host;
  }
  return dead;
}

/* 收掉死了的、宿主上也没有这个号了的（组长先走了、组号还在用的那种 —— 宿主上 /proc/<号> 还在说明它是僵尸或者号还被别人占着，留着） */
static void prune(void) {
  size_t w = 0;
  for (size_t i = 0; i < g_nrec; i++) {
    if (!g_rec[i].alive && kill(g_rec[i].host, 0) != 0 && errno == ESRCH && getpgid(g_rec[i].host) < 0) {
      /* 还有活着的拿它当进程组 / 会话号：宿主的 getpgid 对组号本身查不出来 —— 照活着的那些问一遍 */
      int used = 0;
      for (size_t j = 0; j < g_nrec && !used; j++)
        if (g_rec[j].alive && (getpgid(g_rec[j].host) == g_rec[i].host || getsid(g_rec[j].host) == g_rec[i].host)) used = 1;
      if (!used) {
        lr_nsobj_unref(g_rec[i].ns);
        continue;
      }
    }
    g_rec[w++] = g_rec[i];
  }
  g_nrec = w;
}
static prec_t *rec_add(pid_t host, pid_t tg, lr_nsobj_t *ns) {
  prec_t *old = rec_of(host);
  if (old) { /* 宿主的号被重新用了：老的那条作废 */
    lr_nsobj_unref(old->ns);
    *old = g_rec[--g_nrec];
  }
  if (g_nrec >= 2048) prune();
  if (g_nrec == g_caprec) {
    size_t nc = g_caprec ? g_caprec * 2 : 64;
    prec_t *n = realloc(g_rec, nc * sizeof *n);
    if (!n) return NULL;
    g_rec = n;
    g_caprec = nc;
  }
  prec_t *r = &g_rec[g_nrec++];
  memset(r, 0, sizeof *r);
  r->host = host;
  r->tg = tg;
  r->ns = lr_nsobj_ref(ns);
  r->v[0] = host;
  r->alive = 1;
  return r;
}
/* ── tracer 替客体发的信号────────────────────────────────
   发给一组、发给所有人的（kill(0)、kill(-组号)、kill(-1)）：宿主上全是 App 那一个 uid（谁都发得了），tracer 跟最外面的 guest 同组，
   kill(-1) 连 App 自己都打 —— 由 tracer 照假身份挑出该收的、一个一个 kill。tracer 发的信号收件人看见的发件人是 tracer：
   这里记下「发给谁、哪个信号、真发件人、他那一刻的真 uid」，收件人那一停（signal-delivery-stop）换回来。
   同一个信号对同一个进程按先后排（实时信号一个一个排队）；普通信号已经挂着的内核不再挂第二个 —— 那一下不记。 */
typedef struct {
  pid_t to, from;
  int sig;
  uint32_t kuid;
} relay_t;
static relay_t *g_relay;
static size_t g_nrelay, g_caprelay;
/* 进程 tg 共享的那一份挂着的信号里有没有 sig（/proc/<tg>/status 的 ShdPnd） */
static int shd_pending(pid_t tg, int sig) {
  char p[64], line[256];
  snprintf(p, sizeof p, "/proc/%d/status", (int)tg);
  FILE *f = fopen(p, "r");
  unsigned long long m = 0;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "ShdPnd:", 7)) { m = strtoull(line + 7, NULL, 16); break; }
  if (f) fclose(f);
  return sig >= 1 && sig <= 64 && (m >> (sig - 1)) & 1;
}
/* 这个进程有没有哪条线程正停在 ptrace 的那一停里（/proc/<tg>/task/<tid>/stat 的状态是 t）：取出了一个信号、我们还没处理到的那种 */
static int tg_traced_stop(pid_t tg) {
  char d[64];
  snprintf(d, sizeof d, "/proc/%d/task", (int)tg);
  DIR *dp = opendir(d);
  if (!dp) return 0;
  int any = 0;
  struct dirent *de;
  while (!any && (de = readdir(dp))) {
    if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
    char p[320], b[512];
    snprintf(p, sizeof p, "/proc/%d/task/%s/stat", (int)tg, de->d_name);
    FILE *f = fopen(p, "r");
    if (!f) continue;
    const size_t n = fread(b, 1, sizeof b - 1, f);
    fclose(f);
    b[n] = 0;
    const char *r = strrchr(b, ')');
    any = r && r[1] == ' ' && r[2] == 't';
  }
  closedir(dp);
  return any;
}
static void relay_add(pid_t to, int sig, pid_t from, uint32_t kuid) {
  if (sig == SIGKILL) return; /* SIGKILL 没有投递那一停 */
  const int pend = shd_pending(to, sig);
  if (sig < SIGRTMIN && pend) return; /* 挂着的普通信号内核不再挂 */
  /* 账上还有给它的这一个、可它身上已经不挂着了：那几笔对应的信号被扔了（改成 SIG_IGN / 默认忽略的 SIG_DFL —— 内核 do_sigaction 连屏蔽着的一起扔，
     不经投递那一停、我们看不见）。留着的话这一回替发的取到的是那几笔（先来先取）、发件人认错。
     正停在 ptrace 那一停里的不算（取出来了、我们还没处理到）—— 那几笔还要用 */
  if (!pend && g_nrelay && !tg_traced_stop(to)) {
    size_t k = 0;
    for (size_t i = 0; i < g_nrelay; i++)
      if (g_relay[i].to != to || g_relay[i].sig != sig) g_relay[k++] = g_relay[i];
    g_nrelay = k;
  }
  if (g_nrelay == g_caprelay) {
    const size_t c = g_caprelay ? 2 * g_caprelay : 16;
    relay_t *n = realloc(g_relay, c * sizeof *n);
    if (!n) return;
    g_relay = n, g_caprelay = c;
  }
  g_relay[g_nrelay++] = (relay_t){to, from, sig, kuid};
}
static int relay_take(pid_t to, int sig, pid_t *from, uint32_t *kuid) {
  for (size_t i = 0; i < g_nrelay; i++) {
    if (g_relay[i].to != to || g_relay[i].sig != sig) continue;
    *from = g_relay[i].from, *kuid = g_relay[i].kuid;
    memmove(&g_relay[i], &g_relay[i + 1], (g_nrelay - i - 1) * sizeof *g_relay);
    g_nrelay--;
    return 1;
  }
  return 0;
}
/* 不经投递那一停收走的（sigtimedwait、signalfd ——）也照这一笔换：syscalls.c 用 */
int lr_pidns_relay_take(pid_t to, int sig, pid_t *from, uint32_t *kuid) { return g_nrelay ? relay_take(to, sig, from, kuid) : 0; }
static void relay_drop(pid_t to) {
  size_t k = 0;
  for (size_t i = 0; i < g_nrelay; i++)
    if (g_relay[i].to != to) g_relay[k++] = g_relay[i];
  g_nrelay = k;
}

void lr_pidns_gone(pid_t host) {
  prec_t *r = rec_of(host);
  if (r) r->alive = 0;
  relay_drop(host); /* 替别人发给它、还没投到的：不会投了 */
}
static lr_nsobj_t **g_keep;
static size_t g_nkeep;
void lr_pidns_keep(lr_nsobj_t *n) {
  lr_nsobj_t **k = realloc(g_keep, (g_nkeep + 1) * sizeof *k);
  if (!k) return;
  g_keep = k;
  g_keep[g_nkeep++] = lr_nsobj_ref(n);
}
void lr_pidns_free_all(void) {
  for (size_t i = 0; i < g_nrec; i++) lr_nsobj_unref(g_rec[i].ns);
  free(g_rec);
  g_rec = NULL;
  g_nrec = g_caprec = 0;
  for (size_t i = 0; i < g_nkeep; i++) lr_nsobj_unref(g_keep[i]);
  free(g_keep);
  g_keep = NULL;
  g_nkeep = 0;
  free(g_relay);
  g_relay = NULL;
  g_nrelay = g_caprelay = 0;
}

/* path.c 的两个钩子（pid 命名空间里挂的 proc：/proc/<号> 照那一层翻） */
static long pv_v2h(const void *view, long v) {
  pid_t h = lr_pidns_v2h((const lr_nsobj_t *)view, (int)v);
  return h > 0 ? h : 0;
}
static long pv_h2v(const void *view, long h) { return lr_pidns_h2v((const lr_nsobj_t *)view, (pid_t)h); }
__attribute__((constructor)) static void pv_init(void) {
  lr_path_pid_v2h = pv_v2h;
  lr_path_pid_h2v = pv_h2v;
}

static pid_t tg_host(pid_t tid) {
  const prec_t *r = rec_of(tid);
  if (r) return r->tg;
  pid_t g = lr_tgid_of(tid);
  return g > 0 ? g : tid;
}
/* 这个宿主线程组是不是它那一层的 1 号；是的话 *ns 填那一层 */
static int is_init(pid_t tg, const lr_nsobj_t **ns) {
  const prec_t *r = rec_of(tg);
  if (!r || !r->ns || r->v[r->ns->plevel] != 1) return 0;
  if (ns) *ns = r->ns;
  return 1;
}

/* ── fork / clone ─────────────────────────────────────────────────────── */
void lr_pidns_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, unsigned long flags, int event, const lr_regs_t *fr) {
  (void)t;
  /* event 是 PTRACE_EVENT_CLONE + 100：PTRACE_EVENT_FORK、不过父进程那一条是 clone 系统调用（flags 是真的） */
  const int fork_by_clone = event == PTRACE_EVENT_CLONE + 100;
  if (fork_by_clone) event = PTRACE_EVENT_FORK;
  const int thread = event == PTRACE_EVENT_CLONE && (flags & 0x00010000ul /* CLONE_THREAD */);
  lr_nsobj_t *ns = thread ? parent->pidns : parent->clone_newpid ? parent->clone_newpid : parent->pidns_c;
  lr_nsobj_unref(child->pidns);
  lr_nsobj_unref(child->pidns_c);
  child->pidns = lr_nsobj_ref(ns);
  child->pidns_c = lr_nsobj_ref(thread ? parent->pidns_c : ns);
  child->pidfilt = parent->pidfilt;
  if (!thread && parent->clone_newpid) {
    lr_nsobj_unref(parent->clone_newpid);
    parent->clone_newpid = NULL;
  }
  if (!ns) return;
  prec_t *r = rec_add(child->pid, thread ? tg_host(parent->pid) : child->pid, ns);
  if (!r) return;
  for (int k = 1; k <= ns->plevel; k++) {
    long v = lr_pidns_alloc(lr_pidns_at(ns, k));
    r->v[k] = v > 0 ? (int)v : 0; /* 入口查过那一层还给号（ENOMEM）：这里不会是负的 */
  }
  if (!thread && r->v[ns->plevel] == 1) { /* 这一层的 init */
    ns->pinit = child->pid;
    child->want_prelude = 2; /* PR_SET_CHILD_SUBREAPER（syscalls.c） */
  }
  if ((event != PTRACE_EVENT_CLONE && !fork_by_clone) || !fr) return;
#if defined(LEANROOT_AARCH64) || defined(LEANROOT_RISCV64)
  const unsigned long ctid = lr_arg(fr, 4);
#else
  const unsigned long ctid = lr_arg(fr, 3);
#endif
  if ((flags & 0x00100000ul /* CLONE_PARENT_SETTID */) && parent->pidns) { /* 父进程那一层看它的号（父进程这时停着） */
    int32_t v = lr_pidns_h2v(parent->pidns, child->pid);
    lr_write_mem(parent->pid, lr_arg(fr, 2), &v, sizeof v);
  }
  if (flags & 0x01000000ul /* CLONE_CHILD_SETTID */) { /* 它自己那一层的号：孩子第一停的时候写（这时它还不在 ptrace 停里） */
    child->settid_addr = ctid;
    child->settid_val = r->v[ns->plevel];
  }
}
void lr_pidns_settle(lr_tracer_t *t, lr_tracee_t *e) {
  (void)t;
  if (!e->settid_addr) return;
  int32_t v = e->settid_val;
  lr_write_mem(e->pid, e->settid_addr, &v, sizeof v);
  e->settid_addr = 0;
}

/* ── 1 号退出 ─────────────────────────────────────────────────────────── */
static int members_left(lr_tracer_t *t, const lr_nsobj_t *ns, pid_t init_tg, int kill_them) {
  int n = 0;
  for (lr_tracee_t *x = t->tracees.head; x; x = x->next) {
    if (x->exited || !x->pidns || !lr_pidns_covers(ns, x->pidns)) continue;
    pid_t tg = tg_host(x->pid);
    if (tg == init_tg) continue;
    n++;
    if (kill_them) kill(tg, SIGKILL);
  }
  return n;
}
int lr_pidns_exit_event(lr_tracer_t *t, lr_tracee_t *e) {
  const lr_nsobj_t *ns0 = NULL;
  if (!e->pidns || !is_init(e->pid, &ns0) || tg_host(e->pid) != e->pid) return 0; /* 组长那一条退出才算 */
  lr_nsobj_t *ns = e->pidns;
  ns->pdead = 1;
  if (!members_left(t, ns, e->pid, 1)) return 0;
  e->pid_hold = 1;
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d（第 %d 层的 1 号）退出：里面剩下的全 SIGKILL，等它们死了再放它\n", e->pid, ns->plevel);
  return 1;
}
void lr_pidns_reap(lr_tracer_t *t) {
  for (lr_tracee_t *x = t->tracees.head; x; x = x->next) {
    if (!x->pid_hold || x->exited) continue;
    if (members_left(t, x->pidns, x->pid, 0)) continue;
    x->pid_hold = 0;
    ptrace(PTRACE_CONT, x->pid, NULL, NULL);
  }
}

/* ── 信号 ─────────────────────────────────────────────────────────────── */
static int caught(pid_t pid, int sig) {
  char p[64], line[256];
  snprintf(p, sizeof p, "/proc/%d/status", (int)pid);
  FILE *f = fopen(p, "r");
  unsigned long long m = 0;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "SigCgt:", 7)) { m = strtoull(line + 7, NULL, 16); break; }
  if (f) fclose(f);
  return sig >= 1 && sig <= 64 && (m >> (sig - 1)) & 1;
}
/* siginfo 里有没有发的那个的号（内核 has_si_pid_and_uid：kill / tkill / sigqueue / mq_notify、SIGCHLD） */
static int has_pid(int sig, const siginfo_t *si) {
  if (sig == SIGCHLD && si->si_code > 0) return 1;
  return si->si_code == SI_USER || (si->si_code < 0 && si->si_code != SI_TIMER && si->si_code != SI_SIGIO && si->si_code != SI_ASYNCIO);
}
/* 宿主上的号 hp 那个进程的真 uid（最外面那一层的）：我们跟着的、最近退出的照它的假身份；都不是、宿主上报的又是 App 自己的 uid：最外面那一层的 root。有 1 */
/* 同上，有效的 uid / gid（SO_PEERCRED：内核存的是对方 connect / socketpair 那一刻的有效身份 —— 这里用它现在的） */
int lr_eids_of_hostpid(lr_tracer_t *t, pid_t hp, uint32_t host_uid, uint32_t *kuid, uint32_t *kgid) {
  const lr_tracee_t *s = hp > 0 ? lr_tracee_find(&t->tracees, hp) : NULL;
  if (s) *kuid = s->cred.uid.e, *kgid = s->cred.gid.e;
  else if (!lr_tracee_ghost_e(hp, kuid, kgid)) {
    if (host_uid != (uint32_t)getuid()) return 0;
    *kuid = *kgid = 0;
  }
  return 1;
}
int lr_cred_of_hostpid(lr_tracer_t *t, pid_t hp, uint32_t host_uid, uint32_t *kuid) {
  const lr_tracee_t *s = hp > 0 ? lr_tracee_find(&t->tracees, hp) : NULL;
  uint32_t kg;
  if (s) *kuid = s->cred.uid.r;
  else if (!lr_tracee_ghost(hp, kuid, &kg)) {
    if (host_uid != (uint32_t)getuid()) return 0;
    *kuid = 0;
  }
  return 1;
}

int lr_pidns_signal(lr_tracer_t *t, lr_tracee_t *e, int sig) {
  if (sig <= 0 || (!e->pidns && !t->cli->fake_root)) return sig;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  if (ptrace(PTRACE_GETSIGINFO, e->pid, NULL, &si) != 0) return sig;
  /* tracer 替谁发的：发件人换回真的那个（号、他发的那一刻的真 uid） */
  uint32_t rku = 0;
  int relayed = 0;
  if (si.si_code == SI_USER && si.si_pid == getpid() && g_nrelay) {
    pid_t from;
    if (relay_take(tg_host(e->pid), sig, &from, &rku)) si.si_pid = from, relayed = 1;
  }
  /* 同步的那几个（段错误、总线错、非法指令、算术、断点、seccomp 的 TRAP）：内核 force_sig，1 号也照收（force_sig_info_to_task 去掉 SIGNAL_UNKILLABLE）——
     不碰；seccomp TRAP 来的 SIGSYS 是给 tracer 的（安卓 App 的过滤器拦掉的 mount 那几条，tracer.c 接着办），丢了的话那一条什么都没做就「成功」了 */
  if (si.si_code > 0 && (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP || sig == SIGSYS)) return sig;
  const int hp = has_pid(sig, &si);
  int dirty = relayed;
  /* si_uid：宿主上发的都是 App 那一个 uid —— 换成发件人的真 uid（SIGCHLD：那个孩子的），在收件人那一层用户命名空间里看 */
  uint32_t ku = rku;
  if (hp && si.si_pid > 0 && t->cli->fake_root && (relayed || lr_cred_of_hostpid(t, si.si_pid, si.si_uid, &ku))) {
    const uint32_t u = lr_creds_show(&e->cred, LR_ID_UID, ku);
    if (u != (uint32_t)si.si_uid) si.si_uid = u, dirty = 1;
  }
  if (!e->pidns) {
    if (dirty) ptrace(PTRACE_SETSIGINFO, e->pid, NULL, &si);
    return sig;
  }
  const pid_t tg = tg_host(e->pid);
  const lr_nsobj_t *ins = NULL;
  if (is_init(tg, &ins)) {
    /* 发的那个在 1 号那一层看不见（从上面发来的）、或者是内核发的：内核那边 force（SIGKILL / SIGSTOP 照收）；里面的人发的：一律丢 */
    const int above = !hp || si.si_code == SI_KERNEL || !lr_pidns_h2v(ins, si.si_pid);
    if (!caught(e->pid, sig) && lr_pidns_init_drops(sig, 1, above)) {
      if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d（1 号）没装处理函数：信号 %d 丢掉\n", e->pid, sig);
      return 0;
    }
  }
  if (hp && si.si_pid > 0) {
    const int v = lr_pidns_h2v(e->pidns, si.si_pid);
    if (v != si.si_pid) si.si_pid = v, dirty = 1;
  }
  if (dirty) ptrace(PTRACE_SETSIGINFO, e->pid, NULL, &si);
  return sig;
}

/* ── 多装的那一层过滤器 ───────────────────────────────────────────────── */
static struct sock_filter mk(uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) { return (struct sock_filter){code, jt, jf, k}; }
void *lr_pidns_filter(size_t *n) {
  static const int nrs[] = {
      __NR_getpid, __NR_getppid, __NR_gettid, __NR_getpgid, __NR_getsid, __NR_setsid, __NR_setpgid, __NR_set_tid_address,
      __NR_kill, __NR_tkill, __NR_tgkill, __NR_rt_sigqueueinfo, __NR_rt_tgsigqueueinfo, __NR_wait4, __NR_waitid,
      __NR_sched_setaffinity, __NR_sched_getaffinity, __NR_sched_setparam, __NR_sched_getparam, __NR_sched_setscheduler,
      __NR_sched_getscheduler, __NR_sched_rr_get_interval, __NR_sched_setattr, __NR_sched_getattr, __NR_prlimit64,
      __NR_getpriority, __NR_setpriority, __NR_ioprio_get, __NR_ioprio_set, __NR_process_vm_readv, __NR_process_vm_writev,
      __NR_kcmp, __NR_get_robust_list, __NR_rt_sigtimedwait, 434 /* pidfd_open */,
#ifdef __NR_getpgrp
      __NR_getpgrp,
#endif
  };
  const size_t nn = sizeof nrs / sizeof nrs[0];
  /* [0] LD nr；[1..nn] JEQ → TRACE；然后四条按参数筛的：fcntl 的 cmd、ioctl 的请求号、futex 的 PI 那几个操作、getsockopt 的 optname；ALLOW；TRACE */
  const size_t total = 1 + nn + 8 + 5 + 9 + 4 + 2;
  struct sock_filter *f = calloc(total, sizeof *f);
  if (!f) return NULL;
  size_t i = 0;
  const size_t tr = total - 1;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0);
  for (size_t k = 0; k < nn; k++, i++) f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), 0, (uint32_t)nrs[k]);
  /* fcntl：F_GETLK 5、F_SETOWN 8、F_GETOWN 9、F_SETOWN_EX 15、F_GETOWN_EX 16、F_OFD_GETLK 36 */
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, 0, 7, (uint32_t)__NR_fcntl), i++;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
  static const uint32_t cmds[] = {5, 8, 9, 15, 16, 36};
  for (int k = 0; k < 6; k++, i++) f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), k == 5 ? (uint8_t)(tr - i - 2) : 0, cmds[k]);
  /* ioctl：TIOCGPGRP、TIOCSPGRP、TIOCGSID */
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)__NR_ioctl), i++;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
  static const uint32_t req[] = {0x540f, 0x5410, 0x5429};
  for (int k = 0; k < 3; k++, i++) f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), k == 2 ? (uint8_t)(tr - i - 2) : 0, req[k]);
  /* futex 的 LOCK_PI 6、UNLOCK_PI 7、TRYLOCK_PI 8、LOCK_PI2 13、WAIT_REQUEUE_PI 11、CMP_REQUEUE_PI 12；操作号去掉 PRIVATE / CLOCK_REALTIME 两位 */
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, 0, 8, (uint32_t)__NR_futex), i++;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
  f[i++] = mk(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0x7f);
  static const uint32_t pis[] = {6, 7, 8, 11, 12, 13};
  for (int k = 0; k < 6; k++, i++) f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), k == 5 ? (uint8_t)(tr - i - 2) : 0, pis[k]);
  /* getsockopt 的 SO_PEERCRED（17） */
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, (uint32_t)__NR_getsockopt), i++;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 2);
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), 0, 17), i++;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0); /* 补齐：跳到 ALLOW 之前那条（读 nr，不影响） */
  f[i++] = mk(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  f[i++] = mk(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
  *n = i;
  return f;
}

/* ── 系统调用 ─────────────────────────────────────────────────────────── */
/* 客体给的号 → 宿主的（0 原样；找不到回 -1） */
static long in_pid(const lr_nsobj_t *V, long v) {
  if (v == 0) return 0;
  return lr_pidns_v2h(V, (int)v);
}
/* 一层的 1 号收 SIGKILL / SIGSTOP 吗（宿主上不会给这两个报投递停：在 kill 的入口拦）：没装处理函数、发的人在它那一层里 → 丢 */
static int init_drops_now(pid_t host, int sig, const lr_tracee_t *sender) {
  const lr_nsobj_t *ins = NULL;
  if ((sig != SIGKILL && sig != SIGSTOP) || !is_init(tg_host(host), &ins)) return 0;
  if (!lr_pidns_covers(ins, sender->pidns)) return 0; /* 从上面发来的：照收 */
  return !caught(host, sig);
}

/* 是不是一个进程的组长线程（tgkill(号, 号, 0) 只有号就是线程组号的才成） */
static int is_leader(pid_t tid) {
  const prec_t *r = rec_of(tid);
  if (r) return r->tg == tid;
  return syscall(SYS_tgkill, tid, tid, 0) == 0;
}
/* 发给一组（pg > 0，宿主上的组号）或者所有人（pg == -1）：照发件人 e 的假身份挑（内核 check_kill_permission：同一个进程、
   身份对得上、有 CAP_KILL；SIGCONT 发给同一个会话里的不看身份）。只在我们跟着的里面挑 —— tracer、App、宿主上别的进程不算。
   kill(-1)：发件人那一层看得见的、号大于 1 的、不是自己这个进程的；发不了的不算错（一个都发不了也回 0），一个都没有 ESRCH。
   一组：一个都发不了 EPERM、组里没有 ESRCH；都发得了、组里又没有 tracer / App 的交给宿主内核原样发（回 LR_SIG_PASS），
   不然 tracer 只发给发得了的那些（收件人那一停把发件人换回来）。 */
long lr_sig_group(lr_tracer_t *t, lr_tracee_t *e, pid_t pg, int sig) {
  if (sig < 0 || sig > 64) return LR_SIG_PASS; /* 内核回 EINVAL */
  const lr_nsobj_t *V = e->pidns;
  const pid_t me = tg_host(e->pid);
  const pid_t sid = getsid(e->pid);
  int n = 0, ok = 0;
  /* 先数：有几个、几个发得了 */
  for (int pass = 0; pass < 2; pass++) {
    for (lr_tracee_t *x = t->tracees.head; x; x = x->next) {
      if (x->exited || !is_leader(x->pid)) continue;
      if (pg == -1 ? x->pid == me || (V && lr_pidns_h2v(V, x->pid) <= 1) : getpgid(x->pid) != pg) continue;
      const int may = x->pid == me || (sig == SIGCONT && getsid(x->pid) == sid) || lr_kill_ok(&e->cred, &x->cred);
      if (pass == 0) {
        n++, ok += may;
        continue;
      }
      if (!may || !sig || init_drops_now(x->pid, sig, e)) continue;
      uint32_t ku = e->cred.uid.r;
      relay_add(x->pid, sig, me, ku);
      if (kill(x->pid, sig) != 0) relay_drop(x->pid);
    }
    if (pass == 0) {
      if (pg == -1) {
        if (!n) return -ESRCH;
      } else {
        if (!n) return -ESRCH;
        if (!ok) return -EPERM;
        if (ok == n && pg != getpgrp() && pg != getpgid(getppid())) return LR_SIG_PASS;
      }
      if (!ok || !sig) return 0;
    }
  }
  return 0;
}

/* ── PI 锁、robust 锁──────────────────────────────────────
   锁的那个字（u32）低 30 位是主人的线程号：用户态快路径写的是它在自己那一层的号（gettid），内核（FUTEX_LOCK_PI 找主人挂上去、UNLOCK_PI 核对主人、
   线程死的时候走 robust 链表）认的是宿主的号。照「谁停着」分三种时候换：
   · UNLOCK_PI 入口：调的就是主人、停着 —— 这一层的号换成宿主的；
   · LOCK_PI / TRYLOCK_PI / LOCK_PI2 出口（拿到了）：内核写的是自己的宿主号 —— 换回这一层的，顺手带上 WAITERS（下面说为什么）；
   · LOCK_PI 那几条的入口：字里是别人（主人）的号。主人可能正在用户态把字清成 0（快路径的 cmpxchg）—— tracer 读改写不是原子的，
     赶上了就成了「已经放了的锁又被我们写回去一个主人」，等的人永远等不到。所以主人在跑的话先把调用方扣在这一停、PTRACE_INTERRUPT 叫停主人，
     主人那一停到了（tracer.c 每一个事件先问 lr_pidns_fx_owner_stopped）再换、再放调用方进内核。
   出口带上 WAITERS：换号是读改写，同一时刻别的线程可能正在内核里给这个字补 WAITERS（LOCK_PI 挂上来）—— 我们写的时候一律带上它就丢不了；
   代价是主人放锁时快路径的 cmpxchg 不成、多走一趟 UNLOCK_PI（内核那边没人等就直接清成 0）。
   robust 链表：线程退出那一停（PTRACE_EVENT_EXIT 在内核走 robust 链表之前）把链表上主人是它的字换成宿主号；非 PI 的强制带上 WAITERS
   （等的人在用户态补 WAITERS 跟我们撞了也丢不了 —— 内核看见 WAITERS 才叫醒一个）。主人自己停着，别人不会把字清掉。
   号碰巧既是这一层某条线程的号、又是宿主上某条线程的号的（宿主号一般大得多）原来认错了：字里此刻是宿主号的那一种认出来了（fx_is_host_now）。
   REQUEUE_PI 那两条（条件变量配 PI 锁）也照这一套：锁在 uaddr2 上。 */
#define FX_TID 0x3fffffffu
#define FX_WAITERS 0x80000000u
static int g_nparked;
int lr_pidns_fx_any(void) { return g_nparked > 0; }
static int fx_rw(pid_t pid, unsigned long a, uint32_t *w, int write) {
  return write ? lr_write_mem(pid, a, w, sizeof *w) : lr_read_mem(pid, a, w, sizeof *w);
}
/* 字里的号是这一层的哪条线程（宿主号）；不是 0 */
static pid_t fx_host_of(const lr_nsobj_t *V, uint32_t w) {
  const uint32_t v = w & FX_TID;
  if (!v) return 0;
  const pid_t h = lr_pidns_v2h(V, (int)v);
  return h > 0 && (uint32_t)h != v ? h : 0;
}
static void fx_to_host(lr_tracee_t *e) {
  uint32_t w;
  if (fx_rw(e->pid, e->fx_addr, &w, 0) != 0) return;
  const pid_t h = fx_host_of(e->pidns, w);
  if (!h) return;
  w = (w & ~FX_TID) | ((uint32_t)h & FX_TID);
  fx_rw(e->pid, e->fx_addr, &w, 1);
}
/* 字里的主人号还是宿主那个的话换回它这一层的（ov），别的位不动 */
static void fx_restore(pid_t pid, unsigned long a, pid_t host, uint32_t ov) {
  uint32_t w;
  if (fx_rw(pid, a, &w, 0) != 0 || (w & FX_TID) != ((uint32_t)host & FX_TID)) return;
  w = (w & ~FX_TID) | (ov & FX_TID);
  fx_rw(pid, a, &w, 1);
}
static char fx_state(pid_t tid) {
  char p[64], b[512];
  snprintf(p, sizeof p, "/proc/%d/stat", (int)tid);
  FILE *f = fopen(p, "r");
  if (!f) return 0;
  const size_t n = fread(b, 1, sizeof b - 1, f);
  fclose(f);
  b[n] = 0;
  const char *r = strrchr(b, ')');
  return r && r[1] == ' ' ? r[2] : 0;
}
/* 主人停着的时候：换成宿主号、放调用方进内核，等它在内核里挂上（睡着了：S / D）或者已经回来停在出口（t）—— 内核读过字了 ——
   再把主人的号换回这一层的（主人回到用户态看见的还是自己的号：glibc / musl 放锁时核对字里的主人是不是自己，对不上直接 EPERM、不进内核）。
   最多等 2 秒 */
static void fx_release(lr_tracer_t *t, lr_tracee_t *x) {
  fx_to_host(x);
  x->fx_parked = 0;
  g_nparked--;
  if (x->fx_needs_exit) {
    x->in_syscall = 1;
    ptrace(PTRACE_SYSCALL, x->pid, NULL, NULL);
  } else {
    lr_tracer_resume(t, x);
  }
  for (int k = 0; k < 2000; k++) {
    const char st = fx_state(x->pid);
    if (!st || st == 'S' || st == 'D' || st == 't' || st == 'T' || st == 'Z' || st == 'X') break;
    usleep(1000);
  }
  fx_restore(x->pid, x->fx_addr, x->fx_owner, x->fx_ov);
}
/* 字里那个号此刻其实是宿主号：那条线程正在这个字上的 PI 那几条里（内核刚把它的宿主号写进去，它还停在出口没换回来）——
   再当这一层的号翻，号碰巧也是这一层某条线程的号就认错了（原来照实记着「很少撞上」）。认不出来的（共享内存在两边地址不一样）照旧当这一层的 */
static int fx_is_host_now(lr_tracer_t *t, unsigned long a, uint32_t tid) {
  for (lr_tracee_t *x = t->tracees.head; x; x = x->next)
    if (!x->exited && (uint32_t)x->pid == tid && x->fx_addr == a && x->pid_exit == __NR_futex + 1) return 1;
  return 0;
}
static void fx_enter(lr_tracer_t *t, lr_tracee_t *e) {
  uint32_t w;
  if (fx_rw(e->pid, e->fx_addr, &w, 0) != 0) return;
  if (fx_is_host_now(t, e->fx_addr, w & FX_TID)) return;
  const pid_t h = fx_host_of(e->pidns, w);
  if (!h) return;
  lr_tracee_t *o = lr_tracee_find(&t->tracees, h);
  /* UNLOCK_PI（调的就是主人）、自己锁自己（内核回 EDEADLK）：当场换（出口没成的换回来）。主人不是我们跟着的：没法叫停，当场换、不换回来 */
  if (e->fx_cmd == 7 || h == e->pid || !o || o->exited) {
    fx_to_host(e);
    return;
  }
  e->fx_parked = 1, e->fx_owner = h, e->fx_ov = w & FX_TID;
  g_nparked++;
  /* 主人本来就停着（扣着的 group-stop、扣着等里面都死的 1 号、自己也在等）、没法叫停（没 seize）：这一停一完就放（tracer.c 看 fx_now） */
  e->fx_now = o->stopped || o->fx_parked || o->pid_hold || !t->seized;
  if (!e->fx_now) ptrace(PTRACE_INTERRUPT, h, NULL, NULL);
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d FUTEX_LOCK_PI 等主人 %d 停下来再换号%s\n", e->pid, h, e->fx_now ? "（主人本来就停着）" : "");
}
void lr_pidns_fx_forget(lr_tracee_t *e) {
  if (e && e->fx_parked) e->fx_parked = 0, g_nparked--;
}
void lr_pidns_fx_now(lr_tracer_t *t, lr_tracee_t *e) {
  if (e->fx_parked && e->fx_now) fx_release(t, e);
}
void lr_pidns_fx_owner_stopped(lr_tracer_t *t, pid_t host) {
  if (!g_nparked) return;
  for (lr_tracee_t *x = t->tracees.head; x; x = x->next)
    if (x->fx_parked && !x->fx_now && x->fx_owner == host) fx_release(t, x);
}
/* 出口：拿到了 —— 内核写的自己的宿主号换回这一层的（带上 WAITERS）；没成的 —— 入口替它换成宿主号的换回来 */
static void fx_exit(lr_tracee_t *e, long rc) {
  uint32_t w;
  if (fx_rw(e->pid, e->fx_addr, &w, 0) != 0 || (w & FX_TID) != ((uint32_t)e->pid & FX_TID)) return;
  const int v = lr_pidns_h2v(e->pidns, e->pid);
  if (v <= 0 || v == e->pid) return;
  w = (w & ~FX_TID) | ((uint32_t)v & FX_TID) | (rc == 0 && e->fx_cmd != 7 ? FX_WAITERS : 0);
  fx_rw(e->pid, e->fx_addr, &w, 1);
}
static void fx_dead(pid_t pid, unsigned long a, int pi, uint32_t vt, uint32_t ht) {
  uint32_t w;
  if (fx_rw(pid, a, &w, 0) != 0 || (w & FX_TID) != vt) return;
  w = (w & ~FX_TID) | (ht & FX_TID) | (pi ? 0 : FX_WAITERS);
  fx_rw(pid, a, &w, 1);
}
void lr_pidns_robust_exit(lr_tracer_t *t, lr_tracee_t *e) {
  (void)t;
  if (!e || !e->pidns) return;
  const int v = lr_pidns_h2v(e->pidns, e->pid);
  if (v <= 0 || v == e->pid) return;
  unsigned long head = 0;
  size_t len = 0;
  if (syscall(SYS_get_robust_list, e->pid, &head, &len) != 0 || !head || len < 24) return;
  uint64_t h[3]; /* struct robust_list_head：next、futex_offset、list_op_pending */
  if (lr_read_mem(e->pid, head, h, sizeof h) != 0) return;
  const long off = (long)h[1];
  const uint64_t pend = h[2];
  uint64_t ent = h[0];
  for (int n = 0; n < 2048 && ent && (ent & ~1ull) != head; n++) { /* 内核 ROBUST_LIST_LIMIT */
    const uint64_t a = ent & ~1ull;
    if (a != (pend & ~1ull)) fx_dead(e->pid, (unsigned long)(a + (uint64_t)off), (int)(ent & 1), (uint32_t)v, (uint32_t)e->pid);
    if (lr_read_mem(e->pid, (unsigned long)a, &ent, sizeof ent) != 0) break;
  }
  if (pend) fx_dead(e->pid, (unsigned long)((pend & ~1ull) + (uint64_t)off), (int)(pend & 1), (uint32_t)v, (uint32_t)e->pid);
}

int lr_pidns_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *ret, int *needs_exit) {
  const lr_nsobj_t *V = e->pidns;
  e->pid_exit = 0;
  if (!V) return 0;
  /* pid_t 是 32 位的：寄存器的高半截不算（x86_64 上 int 的 -1 进来是 0xffffffff） */
  long a0 = (long)(int)lr_arg(r, 0), a1 = (long)(int)lr_arg(r, 1);
  switch (nr) {
    case __NR_getpid:
    case __NR_getppid:
    case __NR_gettid:
#ifdef __NR_getpgrp
    case __NR_getpgrp:
#endif
    case __NR_setsid:
    case __NR_set_tid_address:
    case __NR_clone:
#ifdef __NR_fork
    case __NR_fork:
#endif
#ifdef __NR_vfork
    case __NR_vfork:
#endif
      break;
    case __NR_getpgid:
    case __NR_getsid: {
      long h = in_pid(V, a0);
      if (h < 0) { *ret = -ESRCH; return 1; }
      lr_set_arg(r, 0, (unsigned long)h);
      break;
    }
    case __NR_setpgid: {
      long h = in_pid(V, a0), g = in_pid(V, a1);
      if (h < 0) { *ret = -ESRCH; return 1; }
      if (g < 0) { *ret = -EPERM; return 1; }
      lr_set_arg(r, 0, (unsigned long)h);
      lr_set_arg(r, 1, (unsigned long)g);
      return 0;
    }
    case __NR_kill: {
      const int sig = (int)a1;
      if (a0 == -1) { /* 看得见的全部，除了那一层的 1 号和自己（内核 kill_something_info）：tracer 照身份替它挨个发 */
        const long g = lr_sig_group(t, e, -1, sig);
        *ret = g == LR_SIG_PASS ? -EINVAL : g;
        return 1;
      }
      long h = a0 > 0 ? in_pid(V, a0) : a0 < -1 ? -in_pid(V, -a0) : 0;
      if (a0 != 0 && (h == -1 || h == 1)) {
        if (h == 1 && a0 < -1) { /* -1 号组：in_pid 回 -1 → h = 1 */
          *ret = -ESRCH;
          return 1;
        }
        if (h == -1) { *ret = -ESRCH; return 1; }
      }
      if (a0 > 0 && init_drops_now((pid_t)h, sig, e)) { *ret = kill((pid_t)h, 0) == 0 ? 0 : -errno; return 1; }
      lr_set_arg(r, 0, (unsigned long)h);
      return 0;
    }
    case __NR_tkill:
    case __NR_rt_sigqueueinfo: {
      long h = in_pid(V, a0);
      if (h <= 0) { *ret = -ESRCH; return 1; }
      if (nr == __NR_tkill && init_drops_now((pid_t)h, (int)a1, e)) { *ret = 0; return 1; }
      lr_set_arg(r, 0, (unsigned long)h);
      return 0;
    }
    case __NR_tgkill:
    case __NR_rt_tgsigqueueinfo: {
      long g = in_pid(V, a0), h = in_pid(V, a1);
      if (g <= 0 || h <= 0) { *ret = -ESRCH; return 1; }
      if (nr == __NR_tgkill && init_drops_now((pid_t)h, (int)lr_arg(r, 2), e)) { *ret = 0; return 1; }
      lr_set_arg(r, 0, (unsigned long)g);
      lr_set_arg(r, 1, (unsigned long)h);
      return 0;
    }
    case __NR_wait4: {
      long h = a0 > 0 ? in_pid(V, a0) : a0 < -1 ? in_pid(V, -a0) : 0;
      if ((a0 > 0 || a0 < -1) && h < 0) { *ret = -ECHILD; return 1; }
      if (a0 > 0) lr_set_arg(r, 0, (unsigned long)h);
      else if (a0 < -1) lr_set_arg(r, 0, (unsigned long)-h);
      break;
    }
    case __NR_waitid: {
      if (a0 == 1 /* P_PID */ || a0 == 2 /* P_PGID */) {
        long h = in_pid(V, a1);
        if (h <= 0) { *ret = -ECHILD; return 1; }
        lr_set_arg(r, 1, (unsigned long)h);
      }
      e->pid_buf = lr_arg(r, 2);
      break;
    }
    case __NR_sched_setaffinity:
    case __NR_sched_getaffinity:
    case __NR_sched_setparam:
    case __NR_sched_getparam:
    case __NR_sched_setscheduler:
    case __NR_sched_getscheduler:
    case __NR_sched_rr_get_interval:
    case __NR_sched_setattr:
    case __NR_sched_getattr:
    case __NR_prlimit64:
    case __NR_process_vm_readv:
    case __NR_process_vm_writev:
    case __NR_get_robust_list:
    case 434 /* pidfd_open */: {
      long h = in_pid(V, a0);
      if (h < 0) { *ret = -ESRCH; return 1; }
      lr_set_arg(r, 0, (unsigned long)h);
      return 0;
    }
    case __NR_kcmp: {
      long h = in_pid(V, a0), g = in_pid(V, a1);
      if (h <= 0 || g <= 0) { *ret = -ESRCH; return 1; }
      lr_set_arg(r, 0, (unsigned long)h);
      lr_set_arg(r, 1, (unsigned long)g);
      return 0;
    }
    case __NR_getpriority:
    case __NR_setpriority:
    case __NR_ioprio_get:
    case __NR_ioprio_set: {
      const int proc_or_grp = (nr == __NR_getpriority || nr == __NR_setpriority) ? (a0 == 0 || a0 == 1) : (a0 == 1 || a0 == 2);
      if (proc_or_grp && a1) {
        long h = in_pid(V, a1);
        if (h < 0) { *ret = -ESRCH; return 1; }
        lr_set_arg(r, 1, (unsigned long)h);
      }
      return 0;
    }
    case __NR_fcntl: {
      const long cmd = a1, arg = (long)(int)lr_arg(r, 2);
      if (cmd == 8 /* F_SETOWN */ && arg) {
        long h = arg > 0 ? in_pid(V, arg) : in_pid(V, -arg);
        if (h < 0) { *ret = -ESRCH; return 1; }
        lr_set_arg(r, 2, (unsigned long)(arg > 0 ? h : -h));
        return 0;
      }
      if (cmd == 15 /* F_SETOWN_EX */) {
        int32_t ox[2];
        if (lr_read_mem(e->pid, (unsigned long)arg, ox, sizeof ox) != 0) return 0;
        long h = in_pid(V, ox[1]);
        if (h < 0) { *ret = -ESRCH; return 1; }
        ox[1] = (int32_t)h;
        unsigned long s = lr_tracee_scratch_put(e, ox, sizeof ox);
        if (s) lr_set_arg(r, 2, s);
        return 0;
      }
      if (cmd != 5 && cmd != 9 && cmd != 16 && cmd != 36) return 0;
      e->pid_buf = (unsigned long)arg;
      e->pid_aux = cmd;
      break;
    }
    case __NR_ioctl: {
      const unsigned long req = lr_arg(r, 1) & 0xffffffffu;
      if (req == 0x5410 /* TIOCSPGRP */) {
        int32_t v;
        if (lr_read_mem(e->pid, lr_arg(r, 2), &v, sizeof v) != 0) return 0;
        long h = in_pid(V, v);
        if (h <= 0) { *ret = -ESRCH; return 1; }
        v = (int32_t)h;
        unsigned long s = lr_tracee_scratch_put(e, &v, sizeof v);
        if (s) lr_set_arg(r, 2, s);
        return 0;
      }
      if (req != 0x540f && req != 0x5429) return 0;
      e->pid_buf = lr_arg(r, 2);
      break;
    }
    case __NR_prctl: /* 我们替一层的 1 号开的 PR_SET_CHILD_SUBREAPER 不让它看见（内核里 1 号不是子收割者，是那一层的 child_reaper）：它自己设的照记 */
      if (a0 == 36) {
        e->guest_subreaper = a1 != 0;
        if (is_init(tg_host(e->pid), NULL)) { *ret = 0; return 1; }
        return 0;
      }
      if (a0 == 37 && is_init(tg_host(e->pid), NULL)) {
        int32_t v = e->guest_subreaper;
        *ret = lr_write_mem(e->pid, lr_arg(r, 1), &v, sizeof v) == 0 ? 0 : -EFAULT;
        return 1;
      }
      return 0;
    case __NR_getsockopt:
      if (a1 != 1 /* SOL_SOCKET */ || (int)lr_arg(r, 2) != 17 /* SO_PEERCRED */) return 0;
      e->pid_buf = lr_arg(r, 3);
      break;
    case __NR_futex: {
      const int cmd = (int)a1 & 0x7f;
      if (cmd != 6 && cmd != 7 && cmd != 8 && cmd != 11 && cmd != 12 && cmd != 13) return 0;
      /* REQUEUE_PI 那两条：锁是 uaddr2（参数 4）。WAIT_REQUEUE_PI 入口内核不看 uaddr2 —— 只记下，出口拿到了的换回自己这一层的号；
         CMP_REQUEUE_PI 入口内核要照 uaddr2 里的主人挂上去（或者替排在前头的那个拿下来）—— 跟 LOCK_PI 入口一样换 */
      e->fx_addr = cmd == 11 || cmd == 12 ? lr_arg(r, 4) : lr_arg(r, 0), e->fx_cmd = cmd;
      if (cmd != 11) fx_enter(t, e);
      break; /* 出口：拿到了的换回自己这一层的号；没成的换回入口换掉的 */
    }
    default:
      return 0;
  }
  e->pid_exit = nr + 1;
  *needs_exit = 1;
  return 0;
}

static long out_pid(const lr_nsobj_t *V, long h) { return h > 0 ? lr_pidns_h2v(V, (pid_t)h) : h; }

void lr_pidns_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  (void)t;
  const unsigned long nr = e->pid_exit - 1;
  e->pid_exit = 0;
  const lr_nsobj_t *V = e->pidns;
  if (!V) return;
  long rc = lr_ret(r);
  switch (nr) {
    case __NR_futex: fx_exit(e, rc); break; /**/
    case __NR_getpid: lr_set_ret(r, out_pid(V, tg_host(e->pid))); break; /* 宿主那条可能报的是 tgid：照记的线程组翻 */
    case __NR_gettid: lr_set_ret(r, out_pid(V, e->pid)); break;
    case __NR_getppid:
#ifdef __NR_getpgrp
    case __NR_getpgrp:
#endif
    case __NR_getpgid:
    case __NR_getsid:
    case __NR_setsid:
    case __NR_set_tid_address:
    case __NR_clone:
#ifdef __NR_fork
    case __NR_fork:
#endif
#ifdef __NR_vfork
    case __NR_vfork:
#endif
    case __NR_wait4:
      if (rc > 0) lr_set_ret(r, out_pid(V, rc));
      break;
    case __NR_waitid: {
      if (rc < 0 || !e->pid_buf) break;
      int32_t hdr[5]; /* si_signo si_errno si_code pad si_pid */
      if (lr_read_mem(e->pid, e->pid_buf, hdr, sizeof hdr) != 0) break;
      siginfo_t si;
      memset(&si, 0, sizeof si);
      si.si_signo = hdr[0];
      si.si_code = hdr[2];
      if (hdr[4] > 0 && has_pid(hdr[0], &si)) {
        hdr[4] = (int32_t)out_pid(V, hdr[4]);
        lr_write_mem(e->pid, e->pid_buf + 16, &hdr[4], 4);
      }
      break;
    }
    case __NR_fcntl:
      if (e->pid_aux == 9 /* F_GETOWN */) {
        if (rc > 0) lr_set_ret(r, out_pid(V, rc));
        else if (rc < -4095 || (rc < 0 && rc > -4096 && 0)) lr_set_ret(r, -out_pid(V, -rc));
      } else if (rc == 0 && (e->pid_aux == 5 || e->pid_aux == 36)) { /* struct flock 的 l_pid（偏移 24） */
        int32_t p;
        if (lr_read_mem(e->pid, e->pid_buf + 24, &p, 4) == 0 && p > 0) {
          p = (int32_t)out_pid(V, p);
          lr_write_mem(e->pid, e->pid_buf + 24, &p, 4);
        }
      } else if (rc == 0 && e->pid_aux == 16) { /* struct f_owner_ex 的 pid（偏移 4） */
        int32_t p;
        if (lr_read_mem(e->pid, e->pid_buf + 4, &p, 4) == 0 && p > 0) {
          p = (int32_t)out_pid(V, p);
          lr_write_mem(e->pid, e->pid_buf + 4, &p, 4);
        }
      }
      break;
    case __NR_ioctl:
    case __NR_getsockopt: { /* TIOCGPGRP / TIOCGSID 的那个 int、struct ucred 的 pid：都在开头 */
      int32_t p;
      if (rc == 0 && e->pid_buf && lr_read_mem(e->pid, e->pid_buf, &p, 4) == 0 && p > 0) {
        p = (int32_t)out_pid(V, p);
        lr_write_mem(e->pid, e->pid_buf, &p, 4);
      }
      break;
    }
    default: break;
  }
  e->pid_buf = 0;
  e->pid_aux = 0;
}

/* ── /proc 里的号 ─────────────────────────────────────────────────────── */
typedef struct {
  char *s;
  size_t n, cap;
} sbuf_t;
static void sput(sbuf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#include <stdarg.h>
static void sput(sbuf_t *b, const char *fmt, ...) {
  va_list ap;
  for (;;) {
    va_start(ap, fmt);
    int k = vsnprintf(b->s ? b->s + b->n : NULL, b->s ? b->cap - b->n : 0, fmt, ap);
    va_end(ap);
    if (k < 0) return;
    if (b->s && b->n + (size_t)k < b->cap) { b->n += (size_t)k; return; }
    size_t nc = (b->cap + (size_t)k + 64) * 2;
    char *ns = realloc(b->s, nc);
    if (!ns) return;
    b->s = ns;
    b->cap = nc;
  }
}
/* host 那个号（它所在的那一层的那一串）从 view 那一层往下的几个号，一格一个 tab */
static void ns_list(sbuf_t *b, const lr_nsobj_t *view, pid_t host) {
  const prec_t *r = rec_of(host);
  const int L = lr_pidns_level(view);
  if (!r) { /* 最外面那一层的进程：只有宿主那个号（在别的那一层里看不见 —— 什么都不写） */
    if (!view && host > 0) sput(b, "\t%d", (int)host);
    return;
  }
  if (!lr_pidns_covers(view, r->ns)) return;
  for (int k = L; k <= r->ns->plevel; k++) sput(b, "\t%d", r->v[k]);
}
char *lr_pidns_fix_status(const lr_nsobj_t *view, pid_t tg, pid_t tid, pid_t tracer_host_pid, char *text) {
  if (!text) return NULL;
  sbuf_t b = {0};
  long pgid = -1, sid = -1;
  int tv = tracer_host_pid > 0 ? lr_pidns_h2v(view, tracer_host_pid) : 0;
  for (char *line = text, *nl; line && *line; line = nl) {
    nl = strchr(line, '\n');
    if (nl) *nl++ = 0;
    if (!strncmp(line, "NSpgid:", 7)) pgid = strtol(line + 7, NULL, 10);
    else if (!strncmp(line, "NSsid:", 6)) sid = strtol(line + 6, NULL, 10);
    if (!strncmp(line, "Tgid:", 5)) sput(&b, "Tgid:\t%d\n", lr_pidns_h2v(view, tg));
    else if (!strncmp(line, "Pid:", 4)) sput(&b, "Pid:\t%d\n", lr_pidns_h2v(view, tid));
    else if (!strncmp(line, "PPid:", 5)) sput(&b, "PPid:\t%d\n", lr_pidns_h2v(view, (pid_t)strtol(line + 5, NULL, 10)));
    else if (!strncmp(line, "TracerPid:", 10)) sput(&b, "TracerPid:\t%d\n", tv > 0 ? tv : 0);
    else if (!strncmp(line, "NStgid:", 7)) { sput(&b, "NStgid:"); ns_list(&b, view, tg); sput(&b, "\n"); }
    else if (!strncmp(line, "NSpid:", 6)) { sput(&b, "NSpid:"); ns_list(&b, view, tid); sput(&b, "\n"); }
    else if (!strncmp(line, "NSpgid:", 7)) { sput(&b, "NSpgid:"); ns_list(&b, view, (pid_t)pgid); sput(&b, "\n"); }
    else if (!strncmp(line, "NSsid:", 6)) { sput(&b, "NSsid:"); ns_list(&b, view, (pid_t)sid); sput(&b, "\n"); }
    else sput(&b, "%s\n", line);
  }
  free(text);
  return b.s ? b.s : strdup("");
}
char *lr_pidns_fix_stat(const lr_nsobj_t *view, char *text) {
  if (!text || !view) return text;
  char *rp = strrchr(text, ')');
  if (!rp) return text;
  long pid = strtol(text, NULL, 10);
  int ppid = 0, pgrp = 0, sess = 0, tty = 0, tpgid = 0;
  char st = '?';
  int used = 0;
  if (sscanf(rp + 1, " %c %d %d %d %d %d%n", &st, &ppid, &pgrp, &sess, &tty, &tpgid, &used) < 6) return text;
  sbuf_t b = {0};
  sput(&b, "%d %.*s %c %d %d %d %d %d%s", lr_pidns_h2v(view, (pid_t)pid), (int)(rp + 1 - strchr(text, '(')), strchr(text, '('), st,
       lr_pidns_h2v(view, ppid), lr_pidns_h2v(view, pgrp), lr_pidns_h2v(view, sess), tty, tpgid > 0 ? lr_pidns_h2v(view, tpgid) : tpgid,
       rp + 1 + used);
  free(text);
  return b.s;
}
long lr_pidns_fix_dirents(const lr_nsobj_t *view, unsigned char *buf, long n, int legacy) {
  unsigned char *out = malloc((size_t)n);
  if (!out) return n;
  long o = 0, w = 0;
  const size_t name_off = legacy ? 18 : 19;
  while (o + (long)name_off < n) {
    unsigned short reclen;
    memcpy(&reclen, buf + o + 16, 2);
    if (reclen < name_off + 1 || o + reclen > n) break;
    const char *name = (const char *)(buf + o + name_off);
    char *end;
    long num = strtol(name, &end, 10);
    if (name[0] >= '1' && name[0] <= '9' && *end == 0) { /* 一个进程（线程）的目录：照那一层的号，看不见的去掉 */
      int v = lr_pidns_h2v(view, (pid_t)num);
      if (v > 0) {
        char vs[16];
        int vl = snprintf(vs, sizeof vs, "%d", v);
        size_t need = (name_off + (size_t)vl + 1 + (legacy ? 1 : 0) + 7) & ~(size_t)7;
        if (need <= reclen) { /* 号变短（或一样长）：原来那一格放得下 */
          memcpy(out + w, buf + o, reclen);
          memset(out + w + name_off, 0, reclen - name_off);
          memcpy(out + w + name_off, vs, (size_t)vl);
          if (legacy) out[w + reclen - 1] = buf[o + reclen - 1]; /* 老格式的 d_type 在最后一个字节 */
          w += reclen;
        }
      }
    } else {
      memcpy(out + w, buf + o, reclen);
      w += reclen;
    }
    o += reclen;
  }
  memcpy(buf, out, (size_t)w);
  free(out);
  return w;
}

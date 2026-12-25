/* 网络命名空间：leanroot 那一半（文件头在 netns.h）。
 *
 * socket 的账：一张表，一个 socket 一条（inode → 它归哪一个网络命名空间、TCP 还是 UDP、绑过没有）。只记归别的那个的；
 * socket 什么时候真没了（最后一个描述符关掉）ptrace 看不见 —— 表长了照 /proc/<pid>/fd 收一遍（lr_net_sweep），端口表里那几条一起放；
 * 两次收之间放掉的端口：bind 撞上的时候先在宿主上试绑一下（lr_net_port_alive），绑得上就是没人了。
 */
#include "netns.h"

#include <dirent.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "leanroot/core/creds.h"
#include "env.h"

static lr_psock_t *g_socks;
static size_t g_nsocks, g_capsocks, g_sweep_at = 4096;

int lr_net_any(void) { return g_nsocks != 0; }

unsigned long lr_net_ino(pid_t pid, int fd) {
  if (fd < 0) return 0;
  char p[64], l[64];
  snprintf(p, sizeof p, "/proc/%d/fd/%d", (int)pid, fd);
  ssize_t n = readlink(p, l, sizeof l - 1);
  if (n <= 0) return 0;
  l[n] = 0;
  unsigned long ino = 0;
  return sscanf(l, "socket:[%lu]", &ino) == 1 ? ino : 0;
}

lr_psock_t *lr_net_sock_by_ino(unsigned long ino) {
  if (!ino) return NULL;
  for (size_t i = 0; i < g_nsocks; i++)
    if (g_socks[i].ino == ino) return &g_socks[i];
  return NULL;
}
lr_psock_t *lr_net_sock(pid_t pid, int fd) { return g_nsocks ? lr_net_sock_by_ino(lr_net_ino(pid, fd)) : NULL; }

void lr_net_sock_add(pid_t pid, int fd, lr_nsobj_t *ns, int domain, int type, int bound) {
  unsigned long ino = lr_net_ino(pid, fd);
  if (!ino || !ns) return;
  lr_psock_t *p = lr_net_sock_by_ino(ino);
  if (!p) {
    if (g_nsocks >= g_sweep_at) {
      lr_net_sweep();
      if (g_nsocks >= g_sweep_at / 2) g_sweep_at *= 2;
    }
    if (g_nsocks == g_capsocks) {
      size_t nc = g_capsocks ? g_capsocks * 2 : 64;
      lr_psock_t *a = realloc(g_socks, nc * sizeof *a);
      if (!a) return;
      g_socks = a;
      g_capsocks = nc;
    }
    p = &g_socks[g_nsocks++];
  } else {
    lr_nsobj_unref(p->ns); /* 号用回来了（前一个早没了） */
    lr_netns_port_gone(ino);
  }
  memset(p, 0, sizeof *p);
  p->ino = ino;
  p->ns = lr_nsobj_ref(ns);
  p->domain = domain;
  p->proto = (type & 0xf) == SOCK_STREAM ? LR_NP_TCP : LR_NP_UDP;
  p->bound = bound;
}

static int sa_family_of(const unsigned char *sa) { return sa[0] | sa[1] << 8; }

static unsigned short pick_one(int fam, int proto, const unsigned char *sa, size_t len, int *keep) {
  int s = socket(fam, (proto == LR_NP_TCP ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC, 0);
  if (s < 0) return 0;
  unsigned char b[28];
  memset(b, 0, sizeof b);
  memcpy(b, sa, len < sizeof b ? len : sizeof b);
  b[2] = b[3] = 0;
  socklen_t bl = fam == AF_INET ? 16 : 28;
  unsigned short port = 0;
  if (bind(s, (struct sockaddr *)b, bl) == 0 && getsockname(s, (struct sockaddr *)b, &bl) == 0) port = (unsigned short)(b[2] << 8 | b[3]);
  if (keep) *keep = s;
  else close(s);
  return port;
}
unsigned short lr_net_pick_port(int proto, const unsigned char *sa, size_t len, unsigned short avoid) {
  const int fam = sa_family_of(sa);
  if ((fam != AF_INET && fam != AF_INET6) || len < (fam == AF_INET ? 16u : 24u)) return 0;
  /* 宿主挑的跟客体要的那个号碰巧一样（客体常用的端口落在内核的临时端口段 32768–60999 里）：外面的进程连这个号就真连到里面去了 ——
     命名空间隔不开。先占着撞上的那个，再挑一个 */
  int held[4], nh = 0;
  unsigned short port = pick_one(fam, proto, sa, len, NULL);
  while (avoid && port == avoid && nh < 4) {
    if (!pick_one(fam, proto, sa, len, &held[nh])) break;
    nh++;
    port = pick_one(fam, proto, sa, len, NULL);
  }
  while (nh > 0) close(held[--nh]);
  return avoid && port == avoid ? 0 : port;
}

int lr_net_port_alive(int proto, unsigned short hport, int reuse) {
  for (int k = 0; k < 2; k++) {
    const int fam = k ? AF_INET6 : AF_INET;
    int s = socket(fam, (proto == LR_NP_TCP ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC, 0);
    if (s < 0) continue;
    int one = 1;
    /* TCP：新绑的那个带了 SO_REUSEADDR 才带着试（关掉了的连接留着的 TIME_WAIT 不算占着 —— 内核也让带它的绑上；监听着的照样占着；
       没带的内核那边 TIME_WAIT 也算占着）。原来一律带着试：带着 SO_REUSEADDR 绑着、还没 listen 的也试得上，被当成「早没人了」删了。
       UDP 不带（客体的 UDP socket 常带 SO_REUSEADDR，带着试会绑得上、把活着的当成没了） */
    if (proto == LR_NP_TCP && reuse) setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (fam == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    unsigned char b[28];
    memset(b, 0, sizeof b);
    b[0] = (unsigned char)fam;
    b[2] = (unsigned char)(hport >> 8), b[3] = (unsigned char)hport;
    if (fam == AF_INET) b[4] = 127, b[7] = 1;
    else b[23] = 1;
    int r = bind(s, (struct sockaddr *)b, fam == AF_INET ? 16 : 28);
    int e = errno;
    close(s);
    if (r != 0 && e == EADDRINUSE) return 1;
  }
  return 0;
}

/* 黑洞：tracer 自己开着的几个宿主 socket（v4、v6 各一套），没人收的往这儿换 —— 照 lr_netns_dest 回的那三种：
   LR_ND_SILENT 静的：一个谁都不读的 UDP socket（lo 放下来了：发出去了、没人收）；
   LR_ND_REFUSE 回绝的：一个 connect 着它自己的 UDP socket（没人绑着：别人发来的它不收，宿主内核回 ICMP —— connect 着的发件人下一下 ECONNREFUSED）；
   LR_ND_SINK 接不进来的：一个 backlog 0 的 TCP 监听 socket，队列里先塞一条（自己连自己、不 accept）—— 再来的 SYN 宿主内核扔掉，
     连的那一头照宿主的规矩重发、等到超时（两分钟出头；TCP_SYNCNT、SO_SNDTIMEO、非阻塞的 EINPROGRESS 都是宿主内核自己的） */
static unsigned short g_hole[4][2];
static int g_hole_fd[4][2] = {{-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}};
static pthread_mutex_t g_hole_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_plug_fd[2] = {-1, -1}; /* 接不进来的那个队列里塞着的那一条（连的那一头） */
unsigned short lr_net_hole_of(int v4, int kind) {
  if (kind < LR_ND_SILENT || kind > LR_ND_SINK) return 0;
  const int k = v4 ? 0 : 1;
  pthread_mutex_lock(&g_hole_lock);
  if (g_hole[kind][k]) {
    const unsigned short p = g_hole[kind][k];
    pthread_mutex_unlock(&g_hole_lock);
    return p;
  }
  const int fam = v4 ? AF_INET : AF_INET6;
  int s = socket(fam, (kind == LR_ND_SINK ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC, 0);
  unsigned char b[28];
  socklen_t bl = v4 ? 16 : 28;
  int ok = s >= 0;
  if (ok) {
    int small = 1;
    if (kind != LR_ND_SINK) setsockopt(s, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    memset(b, 0, sizeof b);
    b[0] = (unsigned char)fam;
    if (v4) b[4] = 127, b[7] = 1;
    else b[23] = 1;
    ok = bind(s, (struct sockaddr *)b, bl) == 0 && getsockname(s, (struct sockaddr *)b, &bl) == 0;
  }
  if (ok && kind == LR_ND_REFUSE) ok = connect(s, (struct sockaddr *)b, bl) == 0; /* connect 着自己：只收自己发的 */
  if (ok && kind == LR_ND_SINK) {
    ok = listen(s, 0) == 0;
    const int plug = ok ? socket(fam, SOCK_STREAM | SOCK_CLOEXEC, 0) : -1; /* 塞一条：之后 accept 队列一直是满的 */
    if (plug >= 0 && connect(plug, (struct sockaddr *)b, bl) != 0) close(plug);
    else if (plug >= 0) g_plug_fd[k] = plug;
  }
  if (!ok) {
    if (s >= 0) close(s);
    pthread_mutex_unlock(&g_hole_lock);
    return 0;
  }
  g_hole_fd[kind][k] = s;
  g_hole[kind][k] = (unsigned short)(b[2] << 8 | b[3]);
  const unsigned short p = g_hole[kind][k];
  pthread_mutex_unlock(&g_hole_lock);
  return p;
}
unsigned short lr_net_hole(int v4) { return lr_net_hole_of(v4, LR_ND_SILENT); }
int lr_net_is_hole(unsigned short port) {
  if (!port) return 0;
  for (int kind = LR_ND_SILENT; kind <= LR_ND_SINK; kind++)
    if (port == g_hole[kind][0] || port == g_hole[kind][1]) return 1;
  return 0;
}

/* ── 抽象名字 ── */
typedef struct lr_absmap {
  struct lr_absmap *next;
  unsigned char in[110], out[110]; /* 垫过的（哈希过的）、原来的（都从 sun_path 起，带开头那个 \0） */
  unsigned inl, outl;
} lr_absmap_t;
static lr_absmap_t *g_abs;

void lr_net_abs_in(const lr_nsobj_t *ns, unsigned char *sa, unsigned *len) {
  if (!ns || *len <= 3 || *len > 110 || sa_family_of(sa) != AF_UNIX || sa[2] != 0) return;
  char pre[40];
  int pl = snprintf(pre, sizeof pre, "lrns%llu:", ns->serial);
  const unsigned nl = *len - 3; /* 名字（开头的 \0 之后） */
  if (3 + (unsigned)pl + nl <= 110) {
    memmove(sa + 3 + pl, sa + 3, nl);
    memcpy(sa + 3, pre, (size_t)pl);
    *len = 3 + (unsigned)pl + nl;
    return;
  }
  /* 垫不下：换成哈希，记一笔好换回来 */
  uint64_t h = 1469598103934665603ull;
  for (unsigned i = 0; i < nl; i++) h = (h ^ sa[3 + i]) * 1099511628211ull;
  char nm[64];
  int k = snprintf(nm, sizeof nm, "lrns%llu#%016llx", ns->serial, (unsigned long long)h);
  lr_absmap_t *m = NULL;
  for (lr_absmap_t *a = g_abs; a; a = a->next)
    if (a->inl == 1 + (unsigned)k && !memcmp(a->in + 1, nm, (size_t)k)) m = a;
  if (!m && (m = calloc(1, sizeof *m))) {
    m->in[0] = 0;
    memcpy(m->in + 1, nm, (size_t)k);
    m->inl = 1 + (unsigned)k;
    memcpy(m->out, sa + 2, *len - 2);
    m->outl = *len - 2;
    m->next = g_abs;
    g_abs = m;
  }
  memcpy(sa + 3, nm, (size_t)k);
  *len = 3 + (unsigned)k;
}

int lr_net_abs_out(unsigned char *sa, unsigned *len) {
  if (*len <= 3 || sa_family_of(sa) != AF_UNIX || sa[2] != 0 || *len - 3 < 6 || memcmp(sa + 3, "lrns", 4) != 0) return 0;
  unsigned i = 7;
  while (i < *len && sa[i] >= '0' && sa[i] <= '9') i++;
  if (i == 7 || i >= *len) return 0;
  if (sa[i] == ':') {
    const unsigned skip = i + 1 - 3;
    memmove(sa + 3, sa + i + 1, *len - (i + 1));
    *len -= skip;
    return 1;
  }
  if (sa[i] != '#') return 0;
  for (lr_absmap_t *a = g_abs; a; a = a->next)
    if (a->inl == *len - 2 && !memcmp(a->in, sa + 2, a->inl)) {
      memcpy(sa + 2, a->out, a->outl);
      *len = 2 + a->outl;
      return 1;
    }
  return 0;
}

/* ── 多装的那一层过滤器：socket、listen、accept、accept4、网卡的 ioctl（请求号 0x89xx）才停 ── */
static struct sock_filter mk(uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) { return (struct sock_filter){code, jt, jf, k}; }
void *lr_net_filter(size_t *n) {
  static const int nrs[] = {
      __NR_socket, __NR_listen, __NR_accept4,
#ifdef __NR_accept
      __NR_accept,
#endif
  };
  const size_t nn = sizeof nrs / sizeof nrs[0];
  /* [0] LD nr；[1..nn] JEQ → TRACE；ioctl：JEQ → LD 参数 1 低半、AND 0xffffff00、JEQ 0x8900 → TRACE；ALLOW；TRACE */
  const size_t total = 1 + nn + 4 + 2;
  struct sock_filter *f = calloc(total, sizeof *f);
  if (!f) return NULL;
  size_t i = 0;
  const size_t tr = total - 1, al = total - 2;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0);
  for (size_t k = 0; k < nn; k++, i++) f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), 0, (uint32_t)nrs[k]);
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, 0, (uint8_t)(al - i - 1), (uint32_t)__NR_ioctl), i++;
  f[i++] = mk(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16 + 8 * 1);
  f[i++] = mk(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0xffffff00u);
  f[i] = mk(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(tr - i - 1), 0, 0x8900), i++;
  f[i++] = mk(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  f[i++] = mk(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE);
  *n = i;
  return f;
}

/* ── 收一遍 ── */
static int cmp_ul(const void *a, const void *b) {
  unsigned long x = *(const unsigned long *)a, y = *(const unsigned long *)b;
  return x < y ? -1 : x > y;
}
void lr_net_sweep(void) {
  unsigned long *live = NULL;
  size_t nl = 0, cl = 0;
  DIR *pd = opendir("/proc");
  struct dirent *de;
  while (pd && (de = readdir(pd))) {
    if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
    char p[300];
    snprintf(p, sizeof p, "/proc/%s/fd", de->d_name);
    DIR *fd = opendir(p);
    struct dirent *fe;
    while (fd && (fe = readdir(fd))) {
      if (fe->d_name[0] < '0' || fe->d_name[0] > '9') continue;
      char q[600], l[64];
      snprintf(q, sizeof q, "/proc/%s/fd/%s", de->d_name, fe->d_name);
      ssize_t n = readlink(q, l, sizeof l - 1);
      unsigned long ino;
      if (n <= 0) continue;
      l[n] = 0;
      if (sscanf(l, "socket:[%lu]", &ino) != 1) continue;
      if (nl == cl) {
        size_t nc = cl ? cl * 2 : 256;
        unsigned long *a = realloc(live, nc * sizeof *a);
        if (!a) break;
        live = a;
        cl = nc;
      }
      live[nl++] = ino;
    }
    if (fd) closedir(fd);
  }
  if (pd) closedir(pd);
  if (!pd) { free(live); return; } /* 读不了 /proc：一个都不收（不知道谁还活着） */
  qsort(live, nl, sizeof *live, cmp_ul);
  size_t w = 0;
  for (size_t i = 0; i < g_nsocks; i++) {
    if (bsearch(&g_socks[i].ino, live, nl, sizeof *live, cmp_ul)) {
      g_socks[w++] = g_socks[i];
    } else {
      lr_netns_port_closed(g_socks[i].ino); /* 连出去过的 TCP 先留着（TIME_WAIT 要看） */
      lr_nsobj_unref(g_socks[i].ns);
    }
  }
  g_nsocks = w;
  free(live);
}

/* ── rtnetlink（netns.h）── */
static lr_nlent_t *g_nl;
static size_t g_nnl, g_capnl;

/* 量的时候临时接住 SIGSYS：老安卓（12 以前）App 的 seccomp 白名单里可能没有 pidfd_open / pidfd_getfd —— 那是 TRAP，默认动作会把 tracer 打死。
   TRAP 掉的那一条没执行、返回值寄存器里是参数（看起来像个号）：只认「没被 TRAP」 */
static volatile sig_atomic_t g_nl_trapped;
static void nl_on_sigsys(int sig) {
  (void)sig;
  g_nl_trapped = 1;
}
int lr_nl_ok(void) {
  static int ok = -1;
  if (ok < 0) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = nl_on_sigsys;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSYS, &sa, &old);
    g_nl_trapped = 0;
    int pfd = (int)syscall(434 /* pidfd_open */, getpid(), 0);
    if (g_nl_trapped) pfd = -1;
    int fd = pfd >= 0 ? (int)syscall(438 /* pidfd_getfd */, pfd, 0, 0) : -1;
    if (g_nl_trapped) fd = -1;
    sigaction(SIGSYS, &old, NULL);
    ok = fd >= 0;
    if (fd >= 0) close(fd);
    if (pfd >= 0) close(pfd);
  }
  return ok;
}
int lr_nl_any(void) { return g_nnl != 0; }
lr_nlent_t *lr_nl_by_ino(unsigned long ino) {
  if (!ino) return NULL;
  for (size_t i = 0; i < g_nnl; i++)
    if (g_nl[i].ino == ino) return &g_nl[i];
  return NULL;
}
static void nl_drop_at(size_t i) {
  lr_nl_release(&g_nl[i].s);
  if (g_nl[i].s.ns) lr_nsobj_unref(g_nl[i].s.ns);
  close(g_nl[i].tfd);
  if (g_nl[i].hfd >= 0) close(g_nl[i].hfd);
  g_nl[i] = g_nl[--g_nnl];
}
static void nl_ev_emit(void *u, const uint8_t *p, size_t len) {
  ssize_t w = send((int)(intptr_t)u, p, len, MSG_DONTWAIT | MSG_NOSIGNAL); /* 收件箱满了：丢（内核记 ENOBUFS —— 不做） */
  (void)w;
}
lr_nlent_t *lr_nl_add(unsigned long ino, int tfd, lr_nsobj_t *ns, int type, const lr_creds_t *opener) {
  for (size_t i = 0; i < g_nnl; i++)
    if (g_nl[i].ino == ino) { /* 号用回来了（前一个早没了） */
      nl_drop_at(i);
      break;
    }
  if (g_nnl == g_capnl) {
    size_t nc = g_capnl ? g_capnl * 2 : 16;
    lr_nlent_t *a = realloc(g_nl, nc * sizeof *a);
    if (!a) return NULL;
    g_nl = a;
    g_capnl = nc;
  }
  lr_nlent_t *n = &g_nl[g_nnl++];
  memset(n, 0, sizeof *n);
  n->ino = ino;
  n->tfd = tfd;
  n->hfd = -1;
  lr_nl_init(&n->s, ns ? lr_nsobj_ref(ns) : NULL, type, opener, (uintptr_t)ino);
  if (ns) lr_nl_set_events(&n->s, nl_ev_emit, (void *)(intptr_t)tfd); /* 事件：表会挪，记 tracer 这一头的号 —— release 摘了才关它 */
  return n;
}
static void nl_emit(void *u, const uint8_t *p, size_t len) {
  lr_nlent_t *n = u;
  ssize_t w = send(n->tfd, p, len, MSG_DONTWAIT | MSG_NOSIGNAL); /* 客体的收件箱满了：丢（内核记 ENOBUFS —— 不做） */
  (void)w;
}
/* 最外面那一层：一条请求原样转给宿主，宿主的回答一个数据报一个数据报地抄给客体（号换成客体的）。
   不是 dump 的替它要一个 ACK（好知道答完了）：客体没要的那个 ACK 不给它、出错的那条里抄回去的头照它原来的旗 */
static void nl_forward(lr_nlent_t *n, const uint8_t *msg, size_t len) {
  static uint8_t rb[65536];
  uint8_t q[4096];
  if (len > sizeof q) {
    lr_nl_error(&n->s, msg, -EMSGSIZE, nl_emit, n);
    return;
  }
  if (n->hfd < 0) n->hfd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0 /* NETLINK_ROUTE */);
  if (n->hfd < 0) {
    lr_nl_error(&n->s, msg, -errno, nl_emit, n);
    return;
  }
  const int opts[][2] = {{11, LR_NLF_EXT_ACK}, {12, LR_NLF_STRICT}, {10, LR_NLF_CAP_ACK}};
  for (int i = 0; i < 3; i++) {
    int v = (n->s.flags & opts[i][1]) != 0;
    setsockopt(n->hfd, 270 /* SOL_NETLINK */, opts[i][0], &v, sizeof v);
  }
  memcpy(q, msg, len);
  uint16_t type, flags;
  memcpy(&type, q + 4, 2);
  memcpy(&flags, q + 6, 2);
  const int dump = ((type - 16) & 3) == 2 && (flags & 0x300);
  const int want_ack = flags & 4;
  if (!dump) {
    const uint16_t f2 = flags | 4;
    memcpy(q + 6, &f2, 2);
  }
  if (send(n->hfd, q, len, 0) < 0) {
    lr_nl_error(&n->s, msg, -errno, nl_emit, n);
    return;
  }
  const uint32_t gpid = (uint32_t)n->s.portid;
  for (int k = 0; k < 4096; k++) {
    struct pollfd p = {n->hfd, POLLIN, 0};
    if (poll(&p, 1, 5000) <= 0) return;
    const ssize_t got = recv(n->hfd, rb, sizeof rb, MSG_DONTWAIT);
    if (got <= 0) return;
    int end = 0;
    size_t keep = (size_t)got;
    for (size_t off = 0; off + 16 <= (size_t)got;) {
      uint32_t ml;
      uint16_t t;
      memcpy(&ml, rb + off, 4);
      memcpy(&t, rb + off + 4, 2);
      if (ml < 16 || off + ml > (size_t)got) break;
      memcpy(rb + off + 12, &gpid, 4);
      if (t == 3 /* NLMSG_DONE */) end = 1;
      if (t == 2 /* NLMSG_ERROR */ && ml >= 36) {
        int32_t err;
        memcpy(&err, rb + off + 16, 4);
        memcpy(rb + off + 20 + 6, &flags, 2); /* 抄回去的那条头：照客体原来的旗 */
        end = 1;
        if (err == 0 && !want_ack && !dump) keep = off; /* 我们替它要的 ACK：不给它 */
      }
      off += (ml + 3) & ~3u;
    }
    if (keep) lr_nl_emit_split(nl_emit, n, rb, keep, lr_nl_goodsize((uint32_t)sysconf(_SC_PAGESIZE))); /* 宿主给我们的那一块是照 tracer 的 64 KB 缓冲长的（最多 32 KB）：照客体该收到的重新切 */
    if (end) return;
  }
}

void lr_nl_pump(lr_nlent_t *n, const lr_creds_t *sender, const lr_rtnl_env_t *env, int drop) {
  static uint8_t buf[65536];
  for (int k = 0; k < 1024; k++) {
    const ssize_t got = recv(n->tfd, buf, sizeof buf, MSG_DONTWAIT);
    if (got <= 0) break; /* 收完了（EAGAIN）、对面关了（0） */
    if (drop) continue;
    if (n->s.ns) {
      lr_rtnl_input(&n->s, sender, env, buf, (size_t)got, nl_emit, n);
      continue;
    }
    /* 最外面那一层：一条一条看 —— RTM_GETLINK、「改」的、不是请求的、控制消息我们答（规矩那一层），别的「取」转给宿主（内核 netlink_rcv_skb 的顺序：长度不对的那一条连同后面的不要） */
    size_t len = (size_t)got;
    const uint8_t *m = buf;
    while (len >= 16) {
      uint32_t ml;
      uint16_t t, f;
      memcpy(&ml, m, 4);
      memcpy(&t, m + 4, 2);
      memcpy(&f, m + 6, 2);
      if (ml < 16 || ml > len) break;
      if ((f & 1) && t >= 16 && t <= 127 && ((t - 16) & 3) == 2 /* 取 */ && t != 18 /* RTM_GETLINK */) nl_forward(n, m, ml); /* 「改」的照我们的规矩：最初那一个改不了 EPERM、不认得的 EOPNOTSUPP（宿主那边是 App 没有 CAP_NET_ADMIN） */
      else lr_rtnl_input(&n->s, sender, env, m, ml, nl_emit, n);
      size_t step = (ml + 3) & ~(size_t)3;
      if (step > len) step = len;
      m += step, len -= step;
    }
  }
}

void lr_nl_pump_diag(lr_nlent_t *n, const lr_sockdiag_env_t *env, int drop) {
  static uint8_t buf[65536];
  for (int k = 0; k < 1024; k++) {
    const ssize_t got = recv(n->tfd, buf, sizeof buf, MSG_DONTWAIT);
    if (got <= 0) break;
    if (!drop) lr_sockdiag_input(&n->s, env, buf, (size_t)got, nl_emit, n);
  }
}

int lr_nl_outer(void) {
  static int v = -1;
  if (v >= 0) return v;
  const char *e = lr_getenv("LEANROOT_NETLINK", "PROOT_NETLINK");
  if (e && !strcmp(e, "emulate")) return v = 1;
  if (e && !strcmp(e, "host")) return v = 0;
  /* 量一次：宿主答不答 RTM_GETLINK（不 bind —— musl 的 getifaddrs 也不 bind） */
  v = 0;
  const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
  if (fd < 0) return v = (errno == EACCES || errno == EPERM);
  uint8_t rq[32];
  memset(rq, 0, sizeof rq);
  const uint32_t l = 32;
  const uint16_t t = 18, f = 0x301;
  memcpy(rq, &l, 4);
  memcpy(rq + 4, &t, 2);
  memcpy(rq + 6, &f, 2);
  if (send(fd, rq, sizeof rq, 0) < 0) {
    v = errno == EACCES || errno == EPERM;
  } else {
    struct pollfd p = {fd, POLLIN, 0};
    uint8_t rb[4096];
    if (poll(&p, 1, 2000) > 0) {
      const ssize_t got = recv(fd, rb, sizeof rb, MSG_DONTWAIT);
      uint16_t rt = 0;
      int32_t err = 0;
      if (got >= 20) memcpy(&rt, rb + 4, 2), memcpy(&err, rb + 16, 4);
      if (got < 0) v = errno == EACCES || errno == EPERM;
      else if ((rt == 2 || rt == 3) && (err == -EACCES || err == -EPERM)) v = 1;
    }
  }
  close(fd);
  return v;
}

int lr_nl_host_ifs(lr_netif_t *out, int cap) {
  const int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s < 0) return 0;
  int n = 0, miss = 0;
  for (int idx = 1; idx < 4096 && n < cap && n < 64 && miss < 256; idx++) {
    struct ifreq r;
    memset(&r, 0, sizeof r);
    r.ifr_ifindex = idx;
    if (ioctl(s, SIOCGIFNAME, &r) != 0) {
      miss++;
      continue;
    }
    miss = 0;
    lr_netif_t *f = &out[n];
    memset(f, 0, sizeof *f);
    memcpy(f->name, r.ifr_name, sizeof f->name);
    f->name[sizeof f->name - 1] = 0;
    f->link_nsid = -1;
    f->index = idx;
    f->partial = 1;
    if (ioctl(s, SIOCGIFFLAGS, &r) == 0) f->flags = (uint16_t)r.ifr_flags;
    if (ioctl(s, SIOCGIFMTU, &r) == 0) f->mtu = r.ifr_mtu;
    if (ioctl(s, SIOCGIFTXQLEN, &r) == 0) f->txq = r.ifr_qlen;
    f->hwfam = (f->flags & IFF_LOOPBACK) ? 772 : 65534 /* ARPHRD_NONE：问不到 */;
    if (ioctl(s, SIOCGIFHWADDR, &r) == 0) {
      f->hwfam = r.ifr_hwaddr.sa_family;
      if (f->hwfam == 1 /* ARPHRD_ETHER */ || f->hwfam == 772 /* ARPHRD_LOOPBACK */) {
        memcpy(f->hw, r.ifr_hwaddr.sa_data, 6);
        f->hwlen = 6;
      }
    } else if (f->flags & IFF_LOOPBACK) {
      f->hwlen = 6;
    }
    n++;
  }
  close(s);
  return n;
}
int lr_nl_host_v6(void) {
  static int v = -1;
  if (v < 0) {
    int s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    v = s >= 0;
    if (s >= 0) close(s);
  }
  return v;
}
void lr_nl_sweep(void) {
  for (size_t i = 0; i < g_nnl;) {
    struct pollfd p = {g_nl[i].tfd, 0, 0};
    if (poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL))) nl_drop_at(i);
    else i++;
  }
}

void lr_net_free_all(void) {
  while (g_nnl) nl_drop_at(g_nnl - 1);
  free(g_nl);
  g_nl = NULL;
  g_capnl = 0;
  for (size_t i = 0; i < g_nsocks; i++) {
    lr_netns_port_gone(g_socks[i].ino);
    lr_nsobj_unref(g_socks[i].ns);
  }
  free(g_socks);
  g_socks = NULL;
  g_nsocks = g_capsocks = 0;
  for (int kind = 0; kind < 4; kind++)
    for (int k = 0; k < 2; k++) {
      if (g_hole_fd[kind][k] >= 0) close(g_hole_fd[kind][k]);
      g_hole_fd[kind][k] = -1;
      g_hole[kind][k] = 0;
    }
  for (int k = 0; k < 2; k++) {
    if (g_plug_fd[k] >= 0) close(g_plug_fd[k]);
    g_plug_fd[k] = -1;
  }
  while (g_abs) {
    lr_absmap_t *n = g_abs->next;
    free(g_abs);
    g_abs = n;
  }
}

/* rtnetlink 的规矩（文件头在 rtnl.h）。宿主中立核心层实现（可供其他宿主直接引用）。
 * 照的是真内核（net/netlink/af_netlink.c、net/core/rtnetlink.c、net/ipv4/devinet.c、fib_frontend.c、net/ipv6/addrconf.c 的行为 ——
 * 不是抄源码，是照新网络命名空间里量出来的回答排）。 */
#include "../../include/leanroot/core/rtnl.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── 常数（Linux 的，不 include 内核头：非 Linux 宿主可能没有） ── */
/* 错误号一律是 Linux 的（回答里的 nlmsgerr / DONE 照原样给客体；非 Linux 宿主的 errno 跟 Linux 不是一套） */
enum {
  LX_EADDRINUSE = 98,
  LX_EADDRNOTAVAIL = 99,
  LX_EAFNOSUPPORT = 97,
  LX_ECONNREFUSED = 111,
  LX_EEXIST = 17,
  LX_EINVAL = 22,
  LX_ENETUNREACH = 101,
  LX_ENODEV = 19,
  LX_ENOENT = 2,
  LX_ENOMEM = 12,
  LX_ENOPROTOOPT = 92,
  LX_EOPNOTSUPP = 95,
  LX_EPERM = 1,
  LX_EPROTONOSUPPORT = 93,
  LX_ESOCKTNOSUPPORT = 94,
  LX_EHOSTUNREACH = 113,
  LX_EACCES = 13,
  LX_EAGAIN = 11,
  LX_ESRCH = 3,
  LX_ENETDOWN = 100,
  LX_EBUSY = 16,
  LX_ENFILE = 23,
  LX_EBADF = 9,
};
/* creds.c 回的是宿主的错误号（非 Linux 平台上与 Linux 不同）：翻成 Linux 的 */
static long lx_err(long e) {
  if (e >= 0) return e;
  switch (-e) {
    case EEXIST: return -LX_EEXIST;
    case EINVAL: return -LX_EINVAL;
    case ENODEV: return -LX_ENODEV;
    case ENOMEM: return -LX_ENOMEM;
    case EADDRNOTAVAIL: return -LX_EADDRNOTAVAIL;
    case ENETUNREACH: return -LX_ENETUNREACH;
    case EHOSTUNREACH: return -LX_EHOSTUNREACH;
    case EACCES: return -LX_EACCES;
    case EAGAIN: return -LX_EAGAIN;
    case ESRCH: return -LX_ESRCH;
    case ENETDOWN: return -LX_ENETDOWN;
    case EBUSY: return -LX_EBUSY;
    case ENFILE: return -LX_ENFILE;
    case EPERM: return -LX_EPERM;
    case ENOENT: return -LX_ENOENT;
    case EOPNOTSUPP: return -LX_EOPNOTSUPP;
    default: return -LX_EINVAL;
  }
}

enum {
  NLMSG_NOOP_ = 1,
  NLMSG_ERROR_ = 2,
  NLMSG_DONE_ = 3,
  NLMSG_MIN_TYPE_ = 16,
  NLM_F_REQUEST_ = 1,
  NLM_F_MULTI_ = 2,
  NLM_F_ACK_ = 4,
  NLM_F_DUMP_FILTERED_ = 0x20,
  NLM_F_DUMP_ = 0x300,
  NLM_F_EXCL_ = 0x200,
  NLM_F_CREATE_ = 0x400,
  NLM_F_REPLACE_ = 0x100,
  NLM_F_CAPPED_ = 0x100,
  NLM_F_ACK_TLVS_ = 0x200,
  RTM_NEWLINK_ = 16,
  RTM_DELLINK_ = 17,
  RTM_GETLINK_ = 18,
  RTM_SETLINK_ = 19,
  RTM_NEWADDR_ = 20,
  RTM_DELADDR_ = 21,
  RTM_GETADDR_ = 22,
  RTM_NEWROUTE_ = 24,
  RTM_DELROUTE_ = 25,
  RTM_GETROUTE_ = 26,
  RTM_GETNEIGH_ = 30,
  RTM_NEWRULE_ = 32,
  RTM_GETRULE_ = 34,
  RTM_MAX_ = 127,
  AF_UNSPEC_ = 0,
  AF_INET_ = 2,
  AF_INET6_ = 10,
  AF_NETLINK_ = 16,
  IFF_UP_ = 1,
  IFF_LOOPBACK_ = 8,
  IFF_LOWER_UP_ = 0x10000,
};
enum { IFLA_ADDRESS_ = 1, IFLA_BROADCAST_ = 2, IFLA_IFNAME_ = 3, IFLA_MTU_ = 4, IFLA_STATS_ = 7, IFLA_QDISC_ = 6, IFLA_MASTER_ = 10, IFLA_MAP_ = 14, IFLA_TXQLEN_ = 13,
       IFLA_OPERSTATE_ = 16, IFLA_LINKMODE_ = 17, IFLA_LINKINFO_ = 18, IFLA_STATS64_ = 23, IFLA_GROUP_ = 27, IFLA_EXT_MASK_ = 29, IFLA_PROMISCUITY_ = 30,
       IFLA_NUM_TX_QUEUES_ = 31, IFLA_NUM_RX_QUEUES_ = 32, IFLA_CARRIER_ = 33, IFLA_CARRIER_CHANGES_ = 35, IFLA_PROTO_DOWN_ = 39, IFLA_GSO_MAX_SEGS_ = 40,
       IFLA_GSO_MAX_SIZE_ = 41, IFLA_XDP_ = 43, IFLA_CARRIER_UP_COUNT_ = 47, IFLA_CARRIER_DOWN_COUNT_ = 48, IFLA_MIN_MTU_ = 50, IFLA_MAX_MTU_ = 51,
       IFLA_ALT_IFNAME_ = 53, IFLA_GRO_MAX_SIZE_ = 58, IFLA_TSO_MAX_SIZE_ = 59, IFLA_TSO_MAX_SEGS_ = 60, IFLA_ALLMULTI_ = 61, IFLA_GSO_IPV4_MAX_SIZE_ = 63,
       IFLA_GRO_IPV4_MAX_SIZE_ = 64, IFLA_TARGET_NETNSID_ = 46, IFLA_LINK_ = 5, IFLA_NET_NS_PID_ = 19, IFLA_NET_NS_FD_ = 28, IFLA_LINK_NETNSID_ = 37 };
enum { IFLA_INFO_KIND_ = 1, IFLA_INFO_DATA_ = 2, VETH_INFO_PEER_ = 1 };
enum { IFA_ADDRESS_ = 1, IFA_LOCAL_ = 2, IFA_LABEL_ = 3, IFA_BROADCAST_ = 4, IFA_CACHEINFO_ = 6, IFA_FLAGS_ = 8, IFA_PROTO_ = 11 };
enum { RTA_DST_ = 1, RTA_SRC_ = 2, RTA_IIF_ = 3, RTA_OIF_ = 4, RTA_GATEWAY_ = 5, RTA_PRIORITY_ = 6, RTA_PREFSRC_ = 7, RTA_METRICS_ = 8, RTA_MULTIPATH_ = 9,
       RTA_CACHEINFO_ = 12, RTA_TABLE_ = 15, RTA_PREF_ = 20, RTA_ENCAP_TYPE_ = 21, RTA_ENCAP_ = 22, RTA_UID_ = 25, RTA_VIA_ = 18, RTA_NH_ID_ = 30 };
enum { FRA_PRIORITY_ = 6, FRA_SUPPRESS_PREFIXLEN_ = 14, FRA_TABLE_ = 15, FRA_PROTOCOL_ = 21 };

/* ── 号那张表（每个网络命名空间各管各的） ── */
typedef struct lr_nlport {
  struct lr_nlport *next;
  const lr_nsobj_t *ns;
  int32_t portid;
  uintptr_t key;
} lr_nlport_t;
static pthread_mutex_t g_nlp = PTHREAD_MUTEX_INITIALIZER;
static lr_nlport_t *g_nlports;
static int32_t g_rover = -4096;

/* ── 订阅的那张表（事件发给谁）── 一个 socket 一条（init 挂上、release 摘掉），组跟着 bind / ADD_MEMBERSHIP 变。
   发的时候先拿 g_nldel（release 也拿它 —— 发着的时候那个 socket 不会没了），再在 g_nlsub 里抄出该发的那几个、放开 g_nlsub 再一个一个交：
   平台的 emit 自己拿它那个 socket 的锁（其他宿主的 socket 锁；若持锁时再回调本模块可能死锁） */
typedef struct lr_nlsub {
  struct lr_nlsub *next;
  const lr_nsobj_t *ns;
  uint64_t groups;
  lr_nl_emit_fn emit;
  void *u;
} lr_nlsub_t;
static pthread_mutex_t g_nldel = PTHREAD_MUTEX_INITIALIZER, g_nlsub = PTHREAD_MUTEX_INITIALIZER;
static lr_nlsub_t *g_nlsubs;
static void sub_groups(lr_nlsock_t *s) {
  pthread_mutex_lock(&g_nlsub);
  if (s->sub) ((lr_nlsub_t *)s->sub)->groups = s->groups;
  pthread_mutex_unlock(&g_nlsub);
}
void lr_nl_set_events(lr_nlsock_t *s, lr_nl_emit_fn emit, void *u) {
  pthread_mutex_lock(&g_nlsub);
  lr_nlsub_t *b = s->sub;
  if (!b && (b = calloc(1, sizeof *b)) != NULL) {
    b->ns = s->ns;
    b->next = g_nlsubs;
    g_nlsubs = b;
    s->sub = b;
  }
  if (b) b->emit = emit, b->u = u, b->groups = s->groups;
  pthread_mutex_unlock(&g_nlsub);
}

static lr_nlport_t *port_find(const lr_nsobj_t *ns, int32_t portid) {
  for (lr_nlport_t *p = g_nlports; p; p = p->next)
    if (p->ns == ns && p->portid == portid) return p;
  return NULL;
}
static long port_insert(lr_nlsock_t *s, int32_t portid) { /* 锁着调 */
  if (s->bound) return s->portid == portid ? 0 : -LX_EINVAL;
  if (port_find(s->ns, portid)) return -LX_EADDRINUSE;
  lr_nlport_t *p = calloc(1, sizeof *p);
  if (!p) return -LX_ENOMEM;
  p->ns = s->ns, p->portid = portid, p->key = s->key;
  p->next = g_nlports;
  g_nlports = p;
  s->portid = portid;
  s->bound = 1;
  return 0;
}

long lr_nl_socket_check(int type, int proto) {
  if (type & ~(0xf | 02000000 | 04000)) return -LX_EINVAL; /* SOCK_CLOEXEC / SOCK_NONBLOCK 之外的旗 */
  const int t = type & 0xf;
  if (t != 3 /* SOCK_RAW */ && t != 2 /* SOCK_DGRAM */) return -LX_ESOCKTNOSUPPORT;
  if (proto < 0 || proto >= 32) return -LX_EPROTONOSUPPORT;
  if (proto != 0 /* NETLINK_ROUTE */ && proto != 4 /* NETLINK_SOCK_DIAG */) return -LX_EPROTONOSUPPORT;
  return 0;
}

void lr_nl_init(lr_nlsock_t *s, lr_nsobj_t *ns, int type, const lr_creds_t *opener, uintptr_t key) {
  memset(s, 0, sizeof *s);
  s->ns = ns;
  s->type = type & 0xf;
  if (lr_creds_copy(&s->opener, opener) != 0) { /* 拷不出来（没内存）：当它什么能力都没有 */
    lr_creds_init(&s->opener);
    s->opener.cap_prm = s->opener.cap_eff = s->opener.cap_bnd = 0;
    s->opener.uid.r = s->opener.uid.e = s->opener.uid.s = s->opener.uid.fs = 65534;
  }
  s->key = key;
}

void lr_nl_release(lr_nlsock_t *s) {
  if (s->sub) {
    pthread_mutex_lock(&g_nldel);
    pthread_mutex_lock(&g_nlsub);
    for (lr_nlsub_t **pp = &g_nlsubs; *pp; pp = &(*pp)->next)
      if (*pp == s->sub) {
        *pp = (*pp)->next;
        break;
      }
    free(s->sub);
    s->sub = NULL;
    pthread_mutex_unlock(&g_nlsub);
    pthread_mutex_unlock(&g_nldel);
  }
  pthread_mutex_lock(&g_nlp);
  for (lr_nlport_t **pp = &g_nlports; *pp; pp = &(*pp)->next)
    if ((*pp)->key == s->key && (*pp)->ns == s->ns) {
      lr_nlport_t *d = *pp;
      *pp = d->next;
      free(d);
      break;
    }
  pthread_mutex_unlock(&g_nlp);
  s->bound = 0;
  lr_creds_free(&s->opener);
}

long lr_nl_autobind(lr_nlsock_t *s, int32_t tgid) {
  pthread_mutex_lock(&g_nlp);
  long r = 0;
  if (!s->bound) {
    int32_t want = tgid;
    for (int k = 0; k < 65536; k++) {
      r = port_insert(s, want);
      if (r != -LX_EADDRINUSE) break;
      want = g_rover = g_rover == INT32_MIN ? -4096 : g_rover - 1;
    }
  }
  pthread_mutex_unlock(&g_nlp);
  return r;
}

static uint32_t rd32(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}
static int ns_cap(const lr_creds_t *c, const lr_nsobj_t *ns, int cap) { return lr_creds_ns_capable(c, ns ? ns->owner : NULL, cap); }

long lr_nl_bind(lr_nlsock_t *s, const uint8_t *sa, size_t len, int32_t tgid) {
  if (len < 12) return -LX_EINVAL;
  if ((sa[0] | sa[1] << 8) != AF_NETLINK_) return -LX_EINVAL;
  const uint32_t pid = rd32(sa + 4), groups = rd32(sa + 8);
  if (groups) s->has_groups = 1;
  pthread_mutex_lock(&g_nlp);
  long r = 0;
  if (s->bound) {
    if (pid != (uint32_t)s->portid) r = -LX_EINVAL;
  } else if (pid) {
    r = port_insert(s, (int32_t)pid);
  }
  pthread_mutex_unlock(&g_nlp);
  if (!r && !s->bound) r = lr_nl_autobind(s, tgid);
  if (r) return r;
  s->groups = (s->groups & ~0xffffffffull) | groups;
  sub_groups(s);
  return 0;
}

long lr_nl_connect(lr_nlsock_t *s, const lr_creds_t *c, const uint8_t *sa, size_t len, int32_t tgid) {
  if (len < 2) return -LX_EINVAL;
  const int fam = sa[0] | sa[1] << 8;
  if (fam == AF_UNSPEC_) {
    s->dst_portid = s->dst_group = 0;
    return 0;
  }
  if (fam != AF_NETLINK_ || len < 12) return -LX_EINVAL;
  const uint32_t pid = rd32(sa + 4), groups = rd32(sa + 8);
  if ((pid || groups) && !ns_cap(c, s->ns, LR_CAP_NET_ADMIN)) return -LX_EPERM;
  long r = s->bound ? 0 : lr_nl_autobind(s, tgid);
  if (r) return r;
  s->dst_portid = pid;
  s->dst_group = groups ? (uint32_t)__builtin_ffs((int)groups) : 0;
  return 0;
}

static void put_nl(uint8_t out[12], uint32_t pid, uint32_t groups) {
  memset(out, 0, 12);
  out[0] = AF_NETLINK_;
  memcpy(out + 4, &pid, 4);
  memcpy(out + 8, &groups, 4);
}
void lr_nl_name(const lr_nlsock_t *s, int peer, uint8_t out[12]) {
  if (peer) put_nl(out, s->dst_portid, s->dst_group ? 1u << (s->dst_group - 1) : 0);
  else put_nl(out, s->bound ? (uint32_t)s->portid : 0, (uint32_t)s->groups);
}
void lr_nl_from(uint8_t out[12]) { put_nl(out, 0, 0); }

long lr_nl_setsockopt(lr_nlsock_t *s, const lr_creds_t *c, int opt, const uint8_t *val, size_t len) {
  const uint32_t v = len >= 4 ? rd32(val) : 0;
  int bit = 0;
  switch (opt) {
    case 3: bit = LR_NLF_PKTINFO; break;
    case 1:   /* NETLINK_ADD_MEMBERSHIP */
    case 2: { /* NETLINK_DROP_MEMBERSHIP */
      s->has_groups = 1;
      if (!v || v - 1 >= LR_NL_NGROUPS) return -LX_EINVAL;
      if (opt == 1) s->groups |= 1ull << (v - 1);
      else s->groups &= ~(1ull << (v - 1));
      sub_groups(s);
      return 0;
    }
    case 4: bit = LR_NLF_BCAST_ERR; break;
    case 5: bit = LR_NLF_NO_ENOBUFS; break;
    case 8:
      if (!ns_cap(c, s->ns, 11 /* CAP_NET_BROADCAST */)) return -LX_EPERM;
      bit = LR_NLF_LISTEN_ALL;
      break;
    case 10: bit = LR_NLF_CAP_ACK; break;
    case 11: bit = LR_NLF_EXT_ACK; break;
    case 12: bit = LR_NLF_STRICT; break;
    default: return -LX_ENOPROTOOPT;
  }
  if (v) s->flags |= bit;
  else s->flags &= ~bit;
  return 0;
}

long lr_nl_getsockopt(const lr_nlsock_t *s, int opt, uint8_t *out, int *len) {
  if (*len < 0) return -LX_EINVAL;
  int bit;
  switch (opt) {
    case 3: bit = LR_NLF_PKTINFO; break;
    case 4: bit = LR_NLF_BCAST_ERR; break;
    case 5: bit = LR_NLF_NO_ENOBUFS; break;
    case 8: bit = LR_NLF_LISTEN_ALL; break;
    case 10: bit = LR_NLF_CAP_ACK; break;
    case 11: bit = LR_NLF_EXT_ACK; break;
    case 12: bit = LR_NLF_STRICT; break;
    case 9: { /* NETLINK_LIST_MEMBERSHIPS：一个 u32 一个 u32 地写到放不下为止，长度报整张表的 */
      const int all = s->has_groups ? 8 : 0;
      for (int pos = 0; pos < all && *len - pos >= 4; pos += 4) {
        const uint32_t w = (uint32_t)(s->groups >> (pos * 8));
        memcpy(out + pos, &w, 4);
      }
      *len = all;
      return 0;
    }
    default: return -LX_ENOPROTOOPT;
  }
  if (*len < 4) return -LX_EINVAL;
  const uint32_t v = (s->flags & bit) ? 1 : 0;
  memcpy(out, &v, 4);
  *len = 4;
  return 0;
}

long lr_nl_send_prep(lr_nlsock_t *s, const lr_creds_t *c, const uint8_t *sa, size_t salen, int32_t tgid) {
  uint32_t dpid = s->dst_portid, dgrp = s->dst_group;
  if (sa && salen) {
    if (salen < 12 || (sa[0] | sa[1] << 8) != AF_NETLINK_) return -LX_EINVAL;
    dpid = rd32(sa + 4);
    dgrp = rd32(sa + 8);
    if ((dpid || dgrp) && !ns_cap(c, s->ns, LR_CAP_NET_ADMIN)) return -LX_EPERM;
  }
  if (!s->bound) {
    const long r = lr_nl_autobind(s, tgid);
    if (r) return r;
  }
  if (dgrp) return 1; /* 发给组（用户进程之间的组播不做）：当它送到了 */
  if (!dpid) return 0;
  pthread_mutex_lock(&g_nlp);
  const int there = port_find(s->ns, (int32_t)dpid) != NULL;
  pthread_mutex_unlock(&g_nlp);
  return there ? 1 : -LX_ECONNREFUSED;
}

/* ── 拼回答 ── */
typedef struct {
  uint8_t *p;
  size_t n, cap;
  int oom;
} nb_t;
static void *nb_room(nb_t *b, size_t n) {
  if (b->oom) return NULL;
  if (b->n + n > b->cap) {
    size_t nc = b->cap ? b->cap * 2 : 4096;
    while (nc < b->n + n) nc *= 2;
    uint8_t *q = realloc(b->p, nc);
    if (!q) {
      b->oom = 1;
      return NULL;
    }
    b->p = q;
    b->cap = nc;
  }
  void *r = b->p + b->n;
  memset(r, 0, n);
  b->n += n;
  return r;
}
static size_t al4(size_t n) { return (n + 3) & ~(size_t)3; }
/* 消息头：回开头的位置 */
static size_t nb_msg(nb_t *b, int type, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = b->n;
  uint8_t *h = nb_room(b, 16);
  if (!h) return at;
  const uint16_t t = (uint16_t)type, f = (uint16_t)flags;
  memcpy(h + 4, &t, 2);
  memcpy(h + 6, &f, 2);
  memcpy(h + 8, &seq, 4);
  memcpy(h + 12, &pid, 4);
  return at;
}
static void nb_end(nb_t *b, size_t at) {
  if (b->oom) return;
  const uint32_t len = (uint32_t)(b->n - at);
  memcpy(b->p + at, &len, 4);
  nb_room(b, al4(b->n) - b->n);
}
static void nb_raw(nb_t *b, const void *d, size_t n) {
  uint8_t *q = nb_room(b, n);
  if (q && n) memcpy(q, d, n);
}
static void nb_attr(nb_t *b, int type, const void *d, size_t n) {
  uint8_t *a = nb_room(b, 4);
  if (!a) return;
  const uint16_t l = (uint16_t)(4 + n), t = (uint16_t)type;
  memcpy(a, &l, 2);
  memcpy(a + 2, &t, 2);
  nb_raw(b, d, n);
  nb_room(b, al4(n) - n);
}
static void nb_u32(nb_t *b, int type, uint32_t v) { nb_attr(b, type, &v, 4); }
static void nb_u8(nb_t *b, int type, uint8_t v) { nb_attr(b, type, &v, 1); }
static void nb_str(nb_t *b, int type, const char *s) { nb_attr(b, type, s, strlen(s) + 1); }
static void nb_zero(nb_t *b, int type, size_t n) {
  uint8_t z[256];
  memset(z, 0, sizeof z);
  nb_attr(b, type, z, n < sizeof z ? n : sizeof z);
}
static void be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v; }
static void nb_ip4(nb_t *b, int type, uint32_t a) {
  uint8_t x[4];
  be32(x, a);
  nb_attr(b, type, x, 4);
}

/* ── 网卡 ── */
static int if_up(const lr_netif_t *f) { return f->flags & IFF_UP_; }
static int if_lo(const lr_netif_t *f) { return f->flags & IFF_LOOPBACK_; }
static int if_ever(const lr_netif_t *f) { return if_up(f) || f->addr; } /* 起来过：挂过 qdisc、地址还在 */
static int has_v6lo(const lr_rtnl_env_t *v, const lr_netif_t *f) { return v->v6 && if_lo(f) && if_up(f); }
static const lr_netif_t *if_by_index(const lr_rtnl_env_t *v, int idx) {
  for (int i = 0; i < v->n; i++)
    if (v->ifs[i].index == idx) return &v->ifs[i];
  return NULL;
}
static const lr_netif_t *if_by_name(const lr_rtnl_env_t *v, const char *nm, size_t n) {
  for (int i = 0; i < v->n; i++)
    if (strlen(v->ifs[i].name) + 1 == n && !memcmp(v->ifs[i].name, nm, n)) return &v->ifs[i];
  return NULL;
}

/* 收发计数（估的 —— 见 creds.h 的 lr_netif_t.st）：rtnl_link_stats64 前四格、rtnl_link_stats 前四格 */
static void put_stats(nb_t *b, const lr_netif_t *f) {
  uint8_t s64[200], s32[96];
  memset(s64, 0, sizeof s64), memset(s32, 0, sizeof s32);
  for (int i = 0; i < 4; i++) {
    const uint64_t v = f->st[i];
    const uint32_t w = (uint32_t)v;
    memcpy(s64 + i * 8, &v, 8);
    memcpy(s32 + i * 4, &w, 4);
  }
  nb_attr(b, IFLA_STATS64_, s64, sizeof s64);
  nb_attr(b, IFLA_STATS_, s32, sizeof s32);
}
static void put_link_t(nb_t *b, const lr_netif_t *f, int type, int flags, uint32_t seq, uint32_t pid, uint32_t change) {
  const size_t at = nb_msg(b, type, flags, seq, pid);
  uint8_t ifi[16];
  memset(ifi, 0, sizeof ifi);
  const uint16_t hw = (uint16_t)f->hwfam;
  const int32_t idx = f->index;
  /* LOWER_UP（有载波）：lo 起着就有；veth 两头都起着才有（RUNNING 就是这个意思）；照宿主问出来的看 RUNNING（ioctl 的 flags 只有低 16 位） */
  const int lower = (f->partial || f->veth) ? (f->flags & 0x40 /* IFF_RUNNING */) != 0 : if_up(f) != 0;
  const uint32_t fl = (uint32_t)f->flags | (lower ? IFF_LOWER_UP_ : 0);
  memcpy(ifi + 2, &hw, 2);
  memcpy(ifi + 4, &idx, 4);
  memcpy(ifi + 8, &fl, 4);
  memcpy(ifi + 12, &change, 4);
  nb_raw(b, ifi, sizeof ifi);
  const int lo = if_lo(f);
  if (f->partial) { /* 照宿主现问出来的（安卓最外面那一层）：只报知道的 —— 不编 qdisc、队列数、GSO 那些 */
    nb_str(b, IFLA_IFNAME_, f->name);
    nb_u32(b, IFLA_TXQLEN_, (uint32_t)f->txq);
    nb_u8(b, IFLA_OPERSTATE_, !if_up(f) ? 2 : lo ? 0 : lower ? 6 : 2);
    nb_u8(b, IFLA_LINKMODE_, 0);
    nb_u32(b, IFLA_MTU_, (uint32_t)f->mtu);
    nb_u32(b, IFLA_GROUP_, 0);
    nb_u32(b, IFLA_PROMISCUITY_, (f->flags & 0x100) ? 1 : 0);
    nb_u8(b, IFLA_CARRIER_, lower ? 1 : 0);
    if (f->hwlen) {
      static const uint8_t ff[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, z[8] = {0};
      const size_t hl = f->hwlen > 6 ? 6 : f->hwlen;
      nb_attr(b, IFLA_ADDRESS_, f->hw, hl);
      nb_attr(b, IFLA_BROADCAST_, (lo || !(f->flags & 0x2 /* IFF_BROADCAST */)) ? z : ff, hl);
    }
    nb_zero(b, IFLA_STATS64_, 200);
    nb_zero(b, IFLA_STATS_, 96);
    nb_end(b, at);
    return;
  }
  nb_str(b, IFLA_IFNAME_, f->name);
  nb_u32(b, IFLA_TXQLEN_, (uint32_t)f->txq);
  const uint8_t oper = !if_up(f) ? 2 /* DOWN */
                       : (lo || f->veth == LR_IFK_DUMMY) ? 0 /* UNKNOWN */
                       : (f->veth == LR_IFK_VETH && !lower) ? 3 /* LOWERLAYERDOWN */
                       : (f->veth == LR_IFK_BRIDGE && !lower) ? 2 /* DOWN */
                       : 6 /* UP */;
  nb_u8(b, IFLA_OPERSTATE_, oper);
  nb_u8(b, IFLA_LINKMODE_, 0);
  nb_u32(b, IFLA_MTU_, (uint32_t)f->mtu);
  nb_u32(b, IFLA_MIN_MTU_, lo ? 0 : 68);
  nb_u32(b, IFLA_MAX_MTU_, lo ? 0 : 65535);
  nb_u32(b, IFLA_GROUP_, 0);
  nb_u32(b, IFLA_PROMISCUITY_, 0);
  nb_u32(b, IFLA_ALLMULTI_, 0);
  nb_u32(b, IFLA_NUM_TX_QUEUES_, 1);
  nb_u32(b, IFLA_GSO_MAX_SEGS_, 65535);
  nb_u32(b, IFLA_GSO_MAX_SIZE_, 65536);
  nb_u32(b, IFLA_GRO_MAX_SIZE_, 65536);
  nb_u32(b, IFLA_GSO_IPV4_MAX_SIZE_, 65536);
  nb_u32(b, IFLA_GRO_IPV4_MAX_SIZE_, 65536);
  nb_u32(b, IFLA_TSO_MAX_SIZE_, (lo || f->veth == LR_IFK_VETH) ? 524280 : 65536);
  nb_u32(b, IFLA_TSO_MAX_SEGS_, 65535);
  nb_u32(b, IFLA_NUM_RX_QUEUES_, 1);
  if (f->veth == LR_IFK_VETH && f->link) nb_u32(b, IFLA_LINK_, (uint32_t)f->link);
  if (f->master > 0) nb_u32(b, IFLA_MASTER_, (uint32_t)f->master);
  nb_u8(b, IFLA_CARRIER_, f->veth ? (uint8_t)lower : 1);
  nb_u32(b, IFLA_CARRIER_CHANGES_, 0);
  nb_u32(b, IFLA_CARRIER_UP_COUNT_, 0);
  nb_u32(b, IFLA_CARRIER_DOWN_COUNT_, 0);
  nb_u8(b, IFLA_PROTO_DOWN_, 0);
  nb_attr(b, IFLA_ADDRESS_, f->hw, 6);
  static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, zero6[6] = {0};
  nb_attr(b, IFLA_BROADCAST_, lo ? zero6 : bcast, 6);
  put_stats(b, f);
  {
    const uint8_t xdp[8] = {5, 0, 2, 0, 0, 0, 0, 0}; /* IFLA_XDP_ATTACHED = 0 (XDP_ATTACHED_NONE) */
    nb_attr(b, IFLA_XDP_, xdp, sizeof xdp);
  }
  if (f->veth) {
    const char *ks = f->veth == LR_IFK_DUMMY ? "dummy" : f->veth == LR_IFK_BRIDGE ? "bridge" : "veth";
    const size_t kl = strlen(ks) + 1;
    uint8_t li[32];
    memset(li, 0, sizeof li);
    const uint16_t al = (uint16_t)(4 + kl), at_k = IFLA_INFO_KIND_;
    memcpy(li, &al, 2);
    memcpy(li + 2, &at_k, 2);
    memcpy(li + 4, ks, kl);
    nb_attr(b, IFLA_LINKINFO_, li, al4(al));
    if (f->veth == LR_IFK_VETH && f->link_nsid >= 0) nb_u32(b, IFLA_LINK_NETNSID_, (uint32_t)f->link_nsid);
  }
  nb_str(b, IFLA_QDISC_, f->veth ? (f->ever ? "noqueue" : "noop") : !if_ever(f) ? "noop" : lo ? "noqueue" : "fq_codel");
  nb_zero(b, IFLA_MAP_, 32);
  nb_end(b, at);
}
static void put_link(nb_t *b, const lr_netif_t *f, int flags, uint32_t seq, uint32_t pid) { put_link_t(b, f, RTM_NEWLINK_, flags, seq, pid, 0); }

static void put_cacheinfo(nb_t *b, uint32_t stamp) {
  uint32_t ci[4] = {0xffffffffu, 0xffffffffu, stamp, stamp};
  nb_attr(b, IFA_CACHEINFO_, ci, sizeof ci);
}
static int plen_of(uint32_t mask) { return mask ? 32 - __builtin_ctz(mask) : 0; }
static void put_addr4(nb_t *b, const lr_rtnl_env_t *v, const lr_netif_t *f, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, RTM_NEWADDR_, flags, seq, pid);
  const int plen = plen_of(f->mask);
  uint8_t ifa[8] = {AF_INET_, (uint8_t)plen, 0x80 /* IFA_F_PERMANENT */, (uint8_t)(if_lo(f) ? 254 : 0)};
  memcpy(ifa + 4, &f->index, 4);
  nb_raw(b, ifa, sizeof ifa);
  nb_ip4(b, IFA_ADDRESS_, f->addr);
  nb_ip4(b, IFA_LOCAL_, f->addr);
  if (!if_lo(f) && plen < 31) nb_ip4(b, IFA_BROADCAST_, f->addr | ~f->mask);
  nb_str(b, IFA_LABEL_, f->name);
  nb_u32(b, IFA_FLAGS_, 0x80);
  put_cacheinfo(b, v->stamp);
  nb_end(b, at);
}
/* 别的网络命名空间里的地址（照 creds.c 那一份；内核 inet_fill_ifaddr 的次序） */
static void put_naddr(nb_t *b, const lr_naddr_t *a, int type, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, type, flags, seq, pid);
  uint8_t ifa[8] = {AF_INET_, a->plen, a->flags, a->scope};
  memcpy(ifa + 4, &a->ifindex, 4);
  nb_raw(b, ifa, sizeof ifa);
  if (a->address) nb_ip4(b, IFA_ADDRESS_, a->address);
  if (a->local) nb_ip4(b, IFA_LOCAL_, a->local);
  if (a->bcast) nb_ip4(b, IFA_BROADCAST_, a->bcast);
  if (a->label[0]) nb_str(b, IFA_LABEL_, a->label);
  nb_u32(b, IFA_FLAGS_, a->flags);
  put_cacheinfo(b, a->stamp);
  nb_end(b, at);
}
static void put_nroute(nb_t *b, const lr_nroute_t *r, int type, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, type, flags, seq, pid);
  uint8_t rt[12] = {AF_INET_, r->dlen, 0, 0, r->table, r->proto, r->scope, r->type};
  const uint32_t rfl = r->flags;
  memcpy(rt + 8, &rfl, 4);
  nb_raw(b, rt, sizeof rt);
  nb_u32(b, RTA_TABLE_, r->table);
  if (r->dlen) nb_ip4(b, RTA_DST_, r->dst);
  if (r->prio) nb_u32(b, RTA_PRIORITY_, r->prio);
  if (r->prefsrc) nb_ip4(b, RTA_PREFSRC_, r->prefsrc);
  if (r->gw) nb_ip4(b, RTA_GATEWAY_, r->gw);
  if (r->oif) nb_u32(b, RTA_OIF_, (uint32_t)r->oif);
  nb_end(b, at);
}
static void put_naddr6(nb_t *b, const lr_naddr6_t *a, int type, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, type, flags, seq, pid);
  uint8_t ifa[8] = {AF_INET6_, a->plen, a->flags, a->scope};
  memcpy(ifa + 4, &a->ifindex, 4);
  nb_raw(b, ifa, sizeof ifa);
  nb_attr(b, IFA_ADDRESS_, a->addr, 16);
  put_cacheinfo(b, a->stamp);
  nb_u32(b, IFA_FLAGS_, a->flags);
  if (a->proto) nb_u8(b, IFA_PROTO_, a->proto);
  nb_end(b, at);
}
static void put_nroute6(nb_t *b, const lr_nroute6_t *r, int type, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, type, flags, seq, pid);
  uint8_t rt[12] = {AF_INET6_, r->dlen, 0, 0, r->table, r->proto, r->scope, r->type};
  const uint32_t rfl = r->flags;
  memcpy(rt + 8, &rfl, 4);
  nb_raw(b, rt, sizeof rt);
  nb_u32(b, RTA_TABLE_, r->table);
  if (r->dlen) nb_attr(b, RTA_DST_, r->dst, 16);
  nb_u32(b, RTA_PRIORITY_, r->prio);
  if (r->has_prefsrc) nb_attr(b, RTA_PREFSRC_, r->prefsrc, 16);
  if (r->has_gw) nb_attr(b, RTA_GATEWAY_, r->gw, 16);
  if (r->oif) nb_u32(b, RTA_OIF_, (uint32_t)r->oif);
  nb_zero(b, RTA_CACHEINFO_, 32);
  nb_u8(b, RTA_PREF_, 0);
  nb_end(b, at);
}
static const uint8_t V6LO[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static void put_addr6lo(nb_t *b, const lr_rtnl_env_t *v, const lr_netif_t *f, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, RTM_NEWADDR_, flags, seq, pid);
  uint8_t ifa[8] = {AF_INET6_, 128, 0x80, 254};
  memcpy(ifa + 4, &f->index, 4);
  nb_raw(b, ifa, sizeof ifa);
  nb_attr(b, IFA_ADDRESS_, V6LO, 16);
  put_cacheinfo(b, v->stamp);
  nb_u32(b, IFA_FLAGS_, 0x80);
  nb_u8(b, IFA_PROTO_, 1 /* IFAPROT_KERNEL_LO */);
  nb_end(b, at);
}

/* 路由：一条一条（照内核 dump 的次序：表号的哈希桶 254（main）在 255（local）前面，表里照前缀从小到大） */
typedef struct {
  int fam, dst_len, table, proto, scope, type;
  uint32_t dst, src, gw; /* v4 */
  int oif;
} rt4_t;
static int routes4(const lr_rtnl_env_t *v, rt4_t *out, int cap) {
  int n = 0;
  /* main：别的网络命名空间里一条都没有（表都不存在）；平台最初那一个：默认路由、eth0 那个网段 */
  for (int i = 0; i < v->n && n + 2 <= cap; i++) {
    const lr_netif_t *f = &v->ifs[i];
    if (if_lo(f) || !f->addr || !if_up(f)) continue;
    if (v->gw && (v->gw & f->mask) == (f->addr & f->mask)) out[n++] = (rt4_t){AF_INET_, 0, 254, 3 /* boot */, 0, 1, 0, 0, v->gw, f->index};
    out[n++] = (rt4_t){AF_INET_, plen_of(f->mask), 254, 2, 253, 1, f->addr & f->mask, f->addr, 0, f->index};
  }
  /* local：照地址从小到大排；lo 的：起来过的（127.0.0.0/8、127.0.0.1 放下来也还在）、广播那条只在起着的时候 */
  rt4_t loc[16];
  int m = 0;
  for (int i = 0; i < v->n && m + 3 <= 16; i++) {
    const lr_netif_t *f = &v->ifs[i];
    if (!f->addr) continue;
    const int plen = plen_of(f->mask);
    if (if_lo(f)) {
      loc[m++] = (rt4_t){AF_INET_, plen, 255, 2, 254, 2, f->addr & f->mask, f->addr, 0, f->index};
      loc[m++] = (rt4_t){AF_INET_, 32, 255, 2, 254, 2, f->addr, f->addr, 0, f->index};
    } else if (if_up(f)) {
      loc[m++] = (rt4_t){AF_INET_, 32, 255, 2, 254, 2, f->addr, f->addr, 0, f->index};
    }
    if (if_up(f) && plen < 31) loc[m++] = (rt4_t){AF_INET_, 32, 255, 2, 253, 3, f->addr | ~f->mask, f->addr, 0, f->index};
  }
  for (int i = 1; i < m; i++) /* 插入排序：前缀（地址）从小到大，同一个地址短的在前 */
    for (int j = i; j > 0 && (loc[j].dst < loc[j - 1].dst || (loc[j].dst == loc[j - 1].dst && loc[j].dst_len < loc[j - 1].dst_len)); j--) {
      const rt4_t t = loc[j];
      loc[j] = loc[j - 1];
      loc[j - 1] = t;
    }
  for (int i = 0; i < m && n < cap; i++) out[n++] = loc[i];
  return n;
}
static void put_route4(nb_t *b, const rt4_t *r, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, RTM_NEWROUTE_, flags, seq, pid);
  uint8_t rt[12] = {AF_INET_, (uint8_t)r->dst_len, 0, 0, (uint8_t)r->table, (uint8_t)r->proto, (uint8_t)r->scope, (uint8_t)r->type};
  nb_raw(b, rt, sizeof rt);
  nb_u32(b, RTA_TABLE_, (uint32_t)r->table);
  if (r->dst_len) nb_ip4(b, RTA_DST_, r->dst);
  if (r->src) nb_ip4(b, RTA_PREFSRC_, r->src);
  if (r->gw) nb_ip4(b, RTA_GATEWAY_, r->gw);
  nb_u32(b, RTA_OIF_, (uint32_t)r->oif);
  nb_end(b, at);
}
static void put_route6lo(nb_t *b, const lr_netif_t *f, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, RTM_NEWROUTE_, flags, seq, pid);
  uint8_t rt[12] = {AF_INET6_, 128, 0, 0, 255, 2, 0, 2};
  nb_raw(b, rt, sizeof rt);
  nb_u32(b, RTA_TABLE_, 255);
  nb_attr(b, RTA_DST_, V6LO, 16);
  nb_u32(b, RTA_PRIORITY_, 0);
  nb_u32(b, RTA_OIF_, (uint32_t)f->index);
  nb_zero(b, RTA_CACHEINFO_, 32);
  nb_u8(b, RTA_PREF_, 0);
  nb_end(b, at);
}
static void put_rule(nb_t *b, int fam, int table, uint32_t prio, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, RTM_NEWRULE_, flags, seq, pid);
  uint8_t h[12] = {(uint8_t)fam, 0, 0, 0, (uint8_t)table, 0, 0, 1 /* FR_ACT_TO_TBL */};
  nb_raw(b, h, sizeof h);
  nb_u32(b, FRA_TABLE_, (uint32_t)table);
  nb_u32(b, FRA_SUPPRESS_PREFIXLEN_, 0xffffffffu);
  nb_u8(b, FRA_PROTOCOL_, 2);
  if (prio) nb_u32(b, FRA_PRIORITY_, prio);
  nb_end(b, at);
}

/* ── 收到的请求 ── */
typedef struct {
  lr_nlsock_t *s;
  const lr_creds_t *sender;
  const lr_rtnl_env_t *env;
  lr_rtnl_env_t live; /* NEWLINK 改了之后的样子（同一个数据报后面的几条看得见） */
  lr_nl_emit_fn emit;
  void *u;
  nb_t b;
} rq_t;
size_t lr_nl_goodsize(uint32_t page) {
  const size_t p = page ? page : 4096;
  return (p < 8192 ? p : 8192) - 320; /* 320：64 位内核的 skb_shared_info（按 64 字节对齐） */
}
void lr_nl_emit_split(lr_nl_emit_fn emit, void *u, const uint8_t *p, size_t n, size_t cap) {
  size_t start = 0, at = 0;
  while (at + 16 <= n) {
    uint32_t ml;
    memcpy(&ml, p + at, 4);
    if (ml < 16 || ml > n - at) break;
    const size_t step = al4(ml) < n - at ? al4(ml) : n - at;
    if (at > start && at + step - start > cap) { /* 这一条放不下了：前面攒的先交（内核 nlmsg_put 看的是对齐以后的长度） */
      emit(u, p + start, at - start);
      start = at;
    }
    at += step;
  }
  if (n > start) emit(u, p + start, n - start);
}
/* 攒着的交出去（原来整个 dump 一个数据报 —— 移动设备上常见较多网卡，RTM_GETLINK 的回答过了 8 KB，musl 的 getifaddrs 拿 8 KB 的缓冲收、
   被截断，它那个只看「还剩不剩一个头」的循环走出缓冲、在栈上的垃圾里空转：node 的 os.networkInterfaces 卡死，npm 一启动就卡） */
static void flush(rq_t *q) {
  if (q->b.n && !q->b.oom) lr_nl_emit_split(q->emit, q->u, q->b.p, q->b.n, lr_nl_goodsize(q->env ? q->env->page : 0));
  q->b.n = 0;
  q->b.oom = 0;
}
static uint32_t portid_of(const rq_t *q) { return (uint32_t)q->s->portid; }

/* NLMSG_ERROR（err 0 = ACK）：原来那条的头；出错、没设 CAP_ACK 的连身子一起；EXT_ACK 开着、有话说的带一句 */
static void put_ack(rq_t *q, const uint8_t *h, long err, const char *msg) {
  uint32_t len, seq;
  memcpy(&len, h, 4);
  memcpy(&seq, h + 8, 4);
  const int full = err && !(q->s->flags & LR_NLF_CAP_ACK);
  const int tlv = msg && (q->s->flags & LR_NLF_EXT_ACK);
  const size_t at = nb_msg(&q->b, NLMSG_ERROR_, (full ? 0 : NLM_F_CAPPED_) | (tlv ? NLM_F_ACK_TLVS_ : 0), seq, portid_of(q));
  const int32_t e = (int32_t)err;
  nb_raw(&q->b, &e, 4);
  nb_raw(&q->b, h, full ? len : 16);
  nb_room(&q->b, al4(q->b.n) - q->b.n);
  if (tlv) nb_str(&q->b, 1 /* NLMSGERR_ATTR_MSG */, msg);
  nb_end(&q->b, at);
  flush(q);
}
/* DONE（dump 完了 / dump 一开头就错了：err 是负的 errno） */
static void put_done(rq_t *q, uint32_t seq, int extra, long err, const char *msg) {
  const int tlv = msg && (q->s->flags & LR_NLF_EXT_ACK);
  const size_t at = nb_msg(&q->b, NLMSG_DONE_, NLM_F_MULTI_ | extra | (tlv ? NLM_F_ACK_TLVS_ : 0), seq, portid_of(q));
  const int32_t e = (int32_t)err;
  nb_raw(&q->b, &e, 4);
  if (tlv) nb_str(&q->b, 1, msg);
  nb_end(&q->b, at);
}

/* 属性：找第一个这一种的（回 payload、*n 是长度；没有 NULL） */
static const uint8_t *attr_find(const uint8_t *p, size_t len, int type, size_t *n) {
  while (len >= 4) {
    uint16_t al, at;
    memcpy(&al, p, 2);
    memcpy(&at, p + 2, 2);
    if (al < 4 || al > len) break;
    if ((at & 0x3fff) == type) {
      *n = al - 4u;
      return p + 4;
    }
    const size_t step = al4(al);
    if (step >= len) break;
    p += step, len -= step;
  }
  return NULL;
}
static int attr_only(const uint8_t *p, size_t len, const int *ok, int nok) { /* 只有这几种：回 1 */
  while (len >= 4) {
    uint16_t al, at;
    memcpy(&al, p, 2);
    memcpy(&at, p + 2, 2);
    if (al < 4 || al > len) break;
    int good = 0;
    for (int i = 0; i < nok; i++) good |= (at & 0x3fff) == ok[i];
    if (!good) return 0;
    const size_t step = al4(al);
    if (step >= len) break;
    p += step, len -= step;
  }
  return 1;
}

/* dump：回 0 = 开始了（DONE 已经排好）；负数 = 没开始（EOPNOTSUPP 之类，走 ACK） */
static long dump_link(rq_t *q, const uint8_t *body, size_t bl, uint32_t seq) {
  if (q->s->flags & LR_NLF_STRICT) {
    const char *m = NULL;
    if (bl < 16) m = "Invalid header for link dump";
    else if (body[1] || rd32(body + 8) || rd32(body + 12) || (body[2] | body[3] << 8)) m = "Invalid values in header for link dump request";
    else if (rd32(body + 4)) m = "Filter by device index not supported for link dumps";
    if (m) {
      put_done(q, seq, 0, -LX_EINVAL, m);
      flush(q);
      return 0;
    }
  }
  for (int i = 0; i < q->live.n; i++) put_link(&q->b, &q->live.ifs[i], NLM_F_MULTI_, seq, portid_of(q));
  flush(q);
  put_done(q, seq, 0, 0, NULL);
  flush(q);
  return 0;
}
/* 地址的 strict 检查（一族一份，话前面带「ipv4: 」/「ipv6: 」）。回 0 = 过了（*ifidx 是筛的号） */
static long addr_strict(rq_t *q, const uint8_t *body, size_t bl, int v6, int *ifidx, const char **msg) {
  *ifidx = 0;
  if (!(q->s->flags & LR_NLF_STRICT)) return 0;
  if (bl < 8) {
    *msg = v6 ? "ipv6: Invalid header for address dump request" : "ipv4: Invalid header for address dump request";
    return -LX_EINVAL;
  }
  if (body[1] || body[2] || body[3]) {
    *msg = v6 ? "ipv6: Invalid values in header for address dump request" : "ipv4: Invalid values in header for address dump request";
    return -LX_EINVAL;
  }
  int32_t idx;
  memcpy(&idx, body + 4, 4);
  *ifidx = idx;
  if (idx && !if_by_index(&q->live, idx)) return -LX_ENODEV;
  return 0;
}
static long dump_addr(rq_t *q, int fam, const uint8_t *body, size_t bl, uint32_t seq) {
  const int do4 = fam != AF_INET6_ || !q->live.v6, do6 = q->live.v6 && fam != AF_INET_;
  const int only6 = do6 && !do4;
  int idx4 = 0, idx6 = 0, filt = 0;
  const char *msg = NULL;
  long r = 0;
  if (do4) r = addr_strict(q, body, bl, 0, &idx4, &msg);
  if (!r && do6) r = addr_strict(q, body, bl, 1, &idx6, &msg);
  filt = (idx4 || idx6) ? NLM_F_DUMP_FILTERED_ : 0;
  if (r) {
    put_done(q, seq, filt, r, msg);
    flush(q);
    return 0;
  }
  int any = 0;
  if (do4 && q->s->ns) { /* 别的网络命名空间：照那一份地址表 */
    lr_naddr_t as[128];
    const size_t na = lr_netcfg_addrs(q->s->ns, as, 128);
    for (size_t i = 0; i < na && i < 128; i++) {
      if (idx4 && as[i].ifindex != idx4) continue;
      put_naddr(&q->b, &as[i], RTM_NEWADDR_, NLM_F_MULTI_ | filt, seq, portid_of(q));
      any = 1;
    }
  }
  for (int i = 0; do4 && !q->s->ns && i < q->live.n; i++) {
    const lr_netif_t *f = &q->live.ifs[i];
    if (!f->addr || (idx4 && f->index != idx4)) continue;
    put_addr4(&q->b, &q->live, f, NLM_F_MULTI_ | filt, seq, portid_of(q));
    any = 1;
  }
  if (do6 && q->s->ns) {
    lr_naddr6_t a6[128];
    const size_t n6 = lr_netcfg_addrs6(q->s->ns, a6, 128);
    for (size_t i = 0; i < n6 && i < 128; i++) {
      if (idx6 && a6[i].ifindex != idx6) continue;
      put_naddr6(&q->b, &a6[i], RTM_NEWADDR_, NLM_F_MULTI_ | filt, seq, portid_of(q));
      any = 1;
    }
  }
  for (int i = 0; do6 && !q->s->ns && i < q->live.n; i++) {
    const lr_netif_t *f = &q->live.ifs[i];
    if (!has_v6lo(&q->live, f) || (idx6 && f->index != idx6)) continue;
    put_addr6lo(&q->b, &q->live, f, NLM_F_MULTI_ | filt, seq, portid_of(q));
    any = 1;
  }
  if (any && !only6) flush(q); /* v6 那一份把 DONE 跟最后一条放在一个数据报里；v4 / 不分族的分开 */
  put_done(q, seq, filt, 0, NULL);
  flush(q);
  return 0;
}
static long dump_route(rq_t *q, int fam, const uint8_t *body, size_t bl, uint32_t seq) {
  const int do4 = fam != AF_INET6_ || !q->live.v6, do6 = q->live.v6 && fam != AF_INET_;
  int table = 0, oif = 0, filt = 0, cloned = 0;
  if (q->s->flags & LR_NLF_STRICT) {
    const char *m = NULL;
    long e = -LX_EINVAL;
    if (bl < 12) m = "Invalid header for FIB dump request";
    else if (body[1] || body[2] || body[3] || body[6]) m = "Invalid values in header for FIB dump request";
    else if (rd32(body + 8) & ~0xa00u) m = "Invalid flags for FIB dump request";
    if (!m) {
      table = body[4];
      cloned = (rd32(body + 8) & 0x200) != 0;
      static const int ok[] = {RTA_TABLE_, RTA_OIF_};
      size_t n;
      const uint8_t *a;
      if (!attr_only(body + 12, bl - 12, ok, 2)) m = "Unsupported attribute in dump request";
      if (!m && (a = attr_find(body + 12, bl - 12, RTA_TABLE_, &n)) && n >= 4) table = (int)rd32(a);
      if (!m && (a = attr_find(body + 12, bl - 12, RTA_OIF_, &n)) && n >= 4) {
        oif = (int)rd32(a);
        if (!if_by_index(&q->live, oif)) e = -LX_ENODEV, m = "";
      }
      if (rd32(body + 8) || body[5] || body[7] || table || oif) filt = NLM_F_DUMP_FILTERED_;
    }
    if (m) {
      put_done(q, seq, filt, e, *m ? m : NULL);
      flush(q);
      return 0;
    }
    const int texists = q->s->ns ? (fam == AF_INET6_ ? lr_netcfg_table6_exists(q->s->ns, table) : lr_netcfg_table_exists(q->s->ns, table))
                                 : ((table == 255 && q->live.n && q->live.ifs[0].addr) || (table == 254 && q->live.gw));
    if (table && fam == AF_INET_ && !texists) {
      put_done(q, seq, filt, -LX_ENOENT, "ipv4: FIB table does not exist");
      flush(q);
      return 0;
    }
    if (table && fam == AF_INET6_ && q->s->ns && !texists) {
      put_done(q, seq, filt, -LX_ENOENT, "ipv6: FIB table does not exist");
      flush(q);
      return 0;
    }
  } else if (bl >= 12) {
    cloned = (rd32(body + 8) & 0x200) != 0;
  }
  int any = 0;
  if (!cloned && do4 && q->s->ns) {
    lr_nroute_t rs[256];
    const size_t nr = lr_netcfg_routes(q->s->ns, rs, 256);
    for (size_t i = 0; i < nr && i < 256; i++) {
      if ((table && rs[i].table != table) || (oif && rs[i].oif != oif)) continue;
      put_nroute(&q->b, &rs[i], RTM_NEWROUTE_, NLM_F_MULTI_ | filt, seq, portid_of(q));
      any = 1;
    }
  }
  if (!cloned) {
    rt4_t rs[24];
    const int n4 = do4 && !q->s->ns ? routes4(&q->live, rs, 24) : 0;
    for (int i = 0; i < n4; i++) {
      if ((table && rs[i].table != table) || (oif && rs[i].oif != oif)) continue;
      put_route4(&q->b, &rs[i], NLM_F_MULTI_ | filt, seq, portid_of(q));
      any = 1;
    }
    if (do6 && q->s->ns) {
      lr_nroute6_t r6[256];
      const size_t nr6 = lr_netcfg_routes6(q->s->ns, r6, 256);
      for (size_t i = 0; i < nr6 && i < 256; i++) {
        if ((table && r6[i].table != table) || (oif && r6[i].oif != oif)) continue;
        put_nroute6(&q->b, &r6[i], RTM_NEWROUTE_, NLM_F_MULTI_ | filt, seq, portid_of(q));
        any = 1;
      }
    }
    for (int i = 0; do6 && !q->s->ns && i < q->live.n; i++) {
      const lr_netif_t *f = &q->live.ifs[i];
      if (!has_v6lo(&q->live, f) || (table && table != 255) || (oif && f->index != oif)) continue;
      put_route6lo(&q->b, f, NLM_F_MULTI_ | filt, seq, portid_of(q));
      any = 1;
    }
  }
  if (any) flush(q);
  put_done(q, seq, filt, 0, NULL);
  flush(q);
  return 0;
}
static long dump_rule(rq_t *q, int fam, uint32_t seq) {
  const int do4 = fam == AF_UNSPEC_ || fam == AF_INET_, do6 = (fam == AF_UNSPEC_ || fam == AF_INET6_) && q->live.v6;
  if (!do4 && !do6) {
    put_done(q, seq, 0, -LX_EAFNOSUPPORT, NULL);
    flush(q);
    return 0;
  }
  if (do4) {
    put_rule(&q->b, AF_INET_, 255, 0, NLM_F_MULTI_, seq, portid_of(q));
    put_rule(&q->b, AF_INET_, 254, 32766, NLM_F_MULTI_, seq, portid_of(q));
    put_rule(&q->b, AF_INET_, 253, 32767, NLM_F_MULTI_, seq, portid_of(q));
  }
  if (do6) {
    put_rule(&q->b, AF_INET6_, 255, 0, NLM_F_MULTI_, seq, portid_of(q));
    put_rule(&q->b, AF_INET6_, 254, 32766, NLM_F_MULTI_, seq, portid_of(q));
  }
  put_done(q, seq, 0, 0, NULL); /* 规则那一份 DONE 跟最后一条在一个数据报里 */
  flush(q);
  return 0;
}

/* RTM_GETLINK（不是 dump）：按号、按名字 */
static long get_link(rq_t *q, const uint8_t *body, size_t bl, uint32_t seq, const char **msg) {
  if (bl < 16) return -LX_EINVAL;
  const uint8_t *at = body + 16;
  const size_t al = bl - 16;
  if (q->s->flags & LR_NLF_STRICT) {
    if ((body[2] | body[3] << 8) || rd32(body + 8) || rd32(body + 12) || body[1]) {
      *msg = "Invalid values in header for get link request";
      return -LX_EINVAL;
    }
    static const int ok[] = {IFLA_IFNAME_, IFLA_ALT_IFNAME_, IFLA_EXT_MASK_, IFLA_TARGET_NETNSID_};
    if (!attr_only(at, al, ok, 4)) {
      *msg = "Unsupported attribute in get link request";
      return -LX_EINVAL;
    }
  }
  int32_t idx;
  memcpy(&idx, body + 4, 4);
  const lr_netif_t *f = NULL;
  size_t n;
  const uint8_t *nm;
  if (idx > 0) f = if_by_index(&q->live, idx);
  else if ((nm = attr_find(at, al, IFLA_IFNAME_, &n)) || (nm = attr_find(at, al, IFLA_ALT_IFNAME_, &n))) f = if_by_name(&q->live, (const char *)nm, n);
  else return -LX_EINVAL;
  if (!f) return -LX_ENODEV;
  put_link(&q->b, f, 0, seq, portid_of(q));
  flush(q);
  return 0;
}
/* RTM_NEWLINK / RTM_SETLINK：只认改 lo 起没起（别的属性、建网卡 EOPNOTSUPP） */
static long new_link(rq_t *q, int type, int nlflags, const uint8_t *body, size_t bl, const char **msg) {
  if (bl < 16) return -LX_EINVAL;
  const uint8_t *at = body + 16;
  const size_t al = bl - 16;
  int32_t idx;
  memcpy(&idx, body + 4, 4);
  const lr_netif_t *f = NULL;
  size_t n;
  const uint8_t *nm = attr_find(at, al, IFLA_IFNAME_, &n);
  if (!nm) nm = attr_find(at, al, IFLA_ALT_IFNAME_, &n);
  int specified = 1;
  if (idx > 0) {
    f = if_by_index(&q->live, idx);
  } else if (idx < 0) {
    *msg = "ifindex can't be negative";
    return -LX_EINVAL;
  } else if (nm) {
    f = if_by_name(&q->live, (const char *)nm, n);
  } else {
    specified = 0;
  }
  if (type == RTM_SETLINK_ && !f) return specified ? -LX_ENODEV : -LX_EINVAL;
  if (!f) {
    if (!(nlflags & NLM_F_CREATE_)) return -LX_ENODEV;
    (void)specified;
    *msg = "Unknown device type";
    return -LX_EOPNOTSUPP;
  }
  if (type == RTM_NEWLINK_ && (nlflags & NLM_F_EXCL_)) return -LX_EEXIST;
  if (type == RTM_NEWLINK_ && (nlflags & NLM_F_REPLACE_)) return -LX_EOPNOTSUPP;
  /* 只认这几种属性：名字（跟它自己的一样 —— 当选择用）、IFLA_EXT_MASK、IFLA_MTU（跟现在的一样） */
  for (const uint8_t *p = at; al >= 4 && p + 4 <= at + al;) {
    uint16_t l, t;
    memcpy(&l, p, 2);
    memcpy(&t, p + 2, 2);
    if (l < 4 || p + l > at + al) break;
    t &= 0x3fff;
    const int same_name = (t == IFLA_IFNAME_ || t == IFLA_ALT_IFNAME_) && strlen(f->name) + 1 == (size_t)(l - 4) && !memcmp(f->name, p + 4, l - 4u);
    const int same_mtu = t == IFLA_MTU_ && l >= 8 && rd32(p + 4) == (uint32_t)f->mtu;
    if (!same_name && !same_mtu && t != IFLA_EXT_MASK_ && t != IFLA_GROUP_) return -LX_EOPNOTSUPP;
    p += al4(l);
  }
  uint32_t fl = rd32(body + 8), ch = rd32(body + 12);
  const uint32_t cur = (uint32_t)f->flags;
  const uint32_t want = ch ? ((fl & ch) | (cur & ~ch)) : fl;
  const int up = (want & IFF_UP_) != 0;
  if (up == (if_up(f) != 0)) return 0;
  if (!if_lo(f) || !q->s->ns) return -LX_EPERM; /* 平台最初那一个（App 的网）改不了 */
  lr_netns_set_up(q->s->ns, up);
  q->live.n = lr_netns_ifs(q->s->ns, q->live.ifs, 64);
  return 0;
}

/* ── 别的网络命名空间里改东西（规矩在 creds.c 的 lr_netcfg）── */
static void live_refresh(rq_t *q) { q->live.n = lr_netns_ifs(q->s->ns, q->live.ifs, 64); }
static uint32_t be32v(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
/* IFLA_NET_NS_PID / IFLA_NET_NS_FD：*has 有没有给；*out 拿着一个引用（NULL = 最外面那一个）。要在那个命名空间的属主那一层有 CAP_NET_ADMIN（内核 rtnl_link_get_net_capable） */
static long ns_attr(rq_t *q, const uint8_t *at, size_t al, lr_nsobj_t **out, int *has) {
  size_t n;
  const uint8_t *p;
  int kind = -1;
  int32_t v = 0;
  *has = 0, *out = NULL;
  if ((p = attr_find(at, al, IFLA_NET_NS_PID_, &n)) && n >= 4) kind = 0, v = (int32_t)rd32(p);
  else if ((p = attr_find(at, al, IFLA_NET_NS_FD_, &n)) && n >= 4) kind = 1, v = (int32_t)rd32(p);
  if (kind < 0) return 0;
  *has = 1;
  if (!q->live.ns_of) return -LX_EOPNOTSUPP;
  const long e = q->live.ns_of(q->live.ns_ctx, kind, v, out);
  if (e) return e;
  if (*out && !ns_cap(q->sender, *out, LR_CAP_NET_ADMIN)) {
    lr_nsobj_unref(*out);
    *out = NULL;
    return -LX_EPERM;
  }
  return 0;
}
static void attr_name(const uint8_t *p, size_t n, char out[16]) {
  size_t k = 0;
  while (k < n && k < 15 && p[k]) k++;
  memcpy(out, p, k);
  out[k] = 0;
}
static long new_link_ns(rq_t *q, int type, int nlflags, const uint8_t *body, size_t bl, uint32_t seq, const char **msg) {
  if (bl < 16) return -LX_EINVAL;
  const uint8_t *at = body + 16;
  const size_t al = bl - 16;
  int32_t idx;
  memcpy(&idx, body + 4, 4);
  if (idx < 0) {
    *msg = "ifindex can't be negative";
    return -LX_EINVAL;
  }
  size_t n, nml = 0;
  const uint8_t *nm = attr_find(at, al, IFLA_IFNAME_, &n);
  if (nm) nml = n;
  else if ((nm = attr_find(at, al, IFLA_ALT_IFNAME_, &n)) != NULL) nml = n;
  if (nm && strnlen((const char *)nm, nml) >= 16) return -LX_EINVAL; /* IFNAMSIZ（ifla_policy） */
  char name[16] = "";
  if (nm) attr_name(nm, nml, name);
  const lr_netif_t *f = idx > 0 ? if_by_index(&q->live, idx) : nm ? if_by_name(&q->live, (const char *)nm, nml) : NULL;
  const int specified = idx > 0 || nm;
  lr_nsobj_t *tns = NULL, *pns = NULL;
  int has_ns = 0, has_pns = 0;
  long e = ns_attr(q, at, al, &tns, &has_ns);
  const uint8_t *li = e ? NULL : attr_find(at, al, IFLA_LINKINFO_, &n);
  const size_t lil = li ? n : 0;
  char kind[16] = "";
  const uint8_t *idata = NULL, *kp;
  size_t idl = 0;
  if (li && (kp = attr_find(li, lil, IFLA_INFO_KIND_, &n)) != NULL) attr_name(kp, n, kind);
  if (li) idata = attr_find(li, lil, IFLA_INFO_DATA_, &idl);
  const uint8_t *mp = attr_find(at, al, IFLA_MTU_, &n);
  const int mtu = mp && n >= 4 ? (int)rd32(mp) : 0;
  const uint8_t *mstp = attr_find(at, al, IFLA_MASTER_, &n);
  const int has_master = mstp && n >= 4;
  const int master = has_master ? (int)rd32(mstp) : 0;
  const uint8_t *hw = attr_find(at, al, IFLA_ADDRESS_, &n);
  if (hw && n != 6) hw = NULL;
  const uint32_t fl = rd32(body + 8), ch = rd32(body + 12);
  if (e) goto out;
  if (!f) {
    if (type == RTM_SETLINK_) {
      e = specified ? -LX_ENODEV : -LX_EINVAL;
      goto out;
    }
    if (!(nlflags & NLM_F_CREATE_)) {
      e = -LX_ENODEV;
      goto out;
    }
    const int is_veth = !strcmp(kind, "veth");
    const int is_dummy = !strcmp(kind, "dummy");
    const int is_bridge = !strcmp(kind, "bridge");
    if (!is_veth && !is_dummy && !is_bridge) {
      *msg = "Unknown device type";
      e = -LX_EOPNOTSUPP;
      goto out;
    }
    char pname[16] = "";
    const uint8_t *phw = NULL;
    int pmtu = 0;
    if (is_veth) {
      const uint8_t *pe = idata ? attr_find(idata, idl, VETH_INFO_PEER_, &n) : NULL;
      if (pe && n >= 16) {
        const uint8_t *pa = pe + 16;
        const size_t pl = n - 16;
        const uint8_t *x;
        size_t xn;
        if ((x = attr_find(pa, pl, IFLA_IFNAME_, &xn)) != NULL) attr_name(x, xn, pname);
        if ((x = attr_find(pa, pl, IFLA_ADDRESS_, &xn)) != NULL && xn == 6) phw = x;
        if ((x = attr_find(pa, pl, IFLA_MTU_, &xn)) != NULL && xn >= 4) pmtu = (int)rd32(x);
        e = ns_attr(q, pa, pl, &pns, &has_pns);
        if (e) goto out;
      }
    }
    if ((has_ns && !tns) || (has_pns && !pns)) {
      e = -LX_EPERM;
      goto out;
    }
    lr_nsobj_t *dns = has_ns ? tns : q->s->ns;
    long ni;
    if (is_veth) ni = lr_netcfg_veth_add(dns, name, pname, has_pns ? pns : q->s->ns, hw, phw, mtu ? mtu : pmtu, seq, portid_of(q));
    else if (is_dummy) ni = lr_netcfg_dummy_add(dns, name, hw, mtu, seq, portid_of(q));
    else ni = lr_netcfg_bridge_add(dns, name, hw, mtu, seq, portid_of(q));
    e = ni > 0 ? 0 : lx_err(ni);
    if (ni > 0 && ((fl & IFF_UP_) || has_master)) {
      const lr_nlinkset_t how = {(fl & IFF_UP_) ? 1 : -1, NULL, 0, NULL, NULL, 0, master, has_master};
      const long se = lr_netcfg_link_set(dns, (int)ni, &how, seq, portid_of(q));
      if (se && !e) e = lx_err(se);
    }
    goto out;
  }
  if (type == RTM_NEWLINK_ && (nlflags & NLM_F_EXCL_)) {
    e = -LX_EEXIST;
    goto out;
  }
  if (type == RTM_NEWLINK_ && (nlflags & NLM_F_REPLACE_)) {
    e = -LX_EOPNOTSUPP;
    goto out;
  }
  const char *fkind = f->veth == LR_IFK_DUMMY ? "dummy" : f->veth == LR_IFK_BRIDGE ? "bridge" : f->veth == LR_IFK_VETH ? "veth" : "";
  for (const uint8_t *p = at; al >= 4 && p + 4 <= at + al;) {
    uint16_t l, t;
    memcpy(&l, p, 2);
    memcpy(&t, p + 2, 2);
    if (l < 4 || p + l > at + al) break;
    t &= 0x3fff;
    int ok = t == IFLA_EXT_MASK_ || t == IFLA_GROUP_ || (t == IFLA_TXQLEN_ && l >= 8 && rd32(p + 4) == (uint32_t)f->txq);
    if (t == IFLA_IFNAME_ || t == IFLA_ALT_IFNAME_) ok = f->veth || (strlen(f->name) + 1 == (size_t)(l - 4) && !memcmp(f->name, p + 4, l - 4u));
    if (t == IFLA_MTU_) ok = f->veth || (l >= 8 && rd32(p + 4) == (uint32_t)f->mtu);
    if (t == IFLA_ADDRESS_ || t == IFLA_NET_NS_PID_ || t == IFLA_NET_NS_FD_ || t == IFLA_MASTER_) ok = f->veth != 0;
    if (t == IFLA_LINKINFO_) ok = f->veth && !strcmp(kind, fkind);
    if (!ok) {
      e = (t == IFLA_NET_NS_PID_ || t == IFLA_NET_NS_FD_) ? -LX_EINVAL : -LX_EOPNOTSUPP;
      goto out;
    }
    p += al4(l);
  }
  {
    lr_nlinkset_t how = {-1, NULL, 0, NULL, NULL, 0, master, has_master};
    if (fl || ch) {
      const uint32_t want = ch ? ((fl & ch) | ((uint32_t)f->flags & ~ch)) : fl;
      how.up = (want & IFF_UP_) != 0;
      if (how.up == (if_up(f) != 0)) how.up = -1;
    }
    if (f->veth && name[0] && strcmp(name, f->name)) how.name = name;
    if (f->veth && mtu && mtu != f->mtu) how.mtu = mtu;
    if (f->veth && hw) how.hw = hw;
    if (has_ns) how.move = 1, how.to = tns;
    if (how.up < 0 && !how.name && !how.mtu && !how.hw && !how.move && !how.has_master) goto out;
    e = lx_err(lr_netcfg_link_set(q->s->ns, f->index, &how, seq, portid_of(q)));
  }
out:
  if (tns) lr_nsobj_unref(tns);
  if (pns) lr_nsobj_unref(pns);
  live_refresh(q);
  return e;
}
static long del_link_ns(rq_t *q, const uint8_t *body, size_t bl, uint32_t seq) {
  if (bl < 16) return -LX_EINVAL;
  int32_t idx;
  memcpy(&idx, body + 4, 4);
  size_t n;
  const uint8_t *nm = attr_find(body + 16, bl - 16, IFLA_IFNAME_, &n);
  const lr_netif_t *f = idx > 0 ? if_by_index(&q->live, idx) : nm ? if_by_name(&q->live, (const char *)nm, n) : NULL;
  if (!f) return idx > 0 || nm ? -LX_ENODEV : -LX_EINVAL;
  const long e = lx_err(lr_netcfg_link_del(q->s->ns, f->index, seq, portid_of(q)));
  live_refresh(q);
  return e;
}
static long addr_ns(rq_t *q, int type, int nlflags, const uint8_t *body, size_t bl, uint32_t seq) {
  if (bl < 8) return -LX_EINVAL;
  const uint8_t *at = body + 8;
  const size_t al = bl - 8;
  size_t n;
  const uint8_t *p;
  if (body[0] == AF_INET6_) {
    lr_naddr6_t a6;
    memset(&a6, 0, sizeof a6);
    a6.plen = body[1];
    a6.flags = body[2];
    a6.scope = body[3];
    memcpy(&a6.ifindex, body + 4, 4);
    int has_addr = 0;
    if ((p = attr_find(at, al, IFA_LOCAL_, &n)) != NULL && n >= 16) memcpy(a6.addr, p, 16), has_addr = 1;
    else if ((p = attr_find(at, al, IFA_ADDRESS_, &n)) != NULL && n >= 16) memcpy(a6.addr, p, 16), has_addr = 1;
    if ((p = attr_find(at, al, IFA_FLAGS_, &n)) != NULL && n >= 4) a6.flags = (uint8_t)rd32(p);
    if ((p = attr_find(at, al, IFA_PROTO_, &n)) != NULL && n >= 1) a6.proto = p[0];
    if (!has_addr || a6.plen > 128) return -LX_EINVAL;
    const long e = type == RTM_NEWADDR_ ? lr_netcfg_addr6_add(q->s->ns, &a6, nlflags, seq, portid_of(q))
                                        : lr_netcfg_addr6_del(q->s->ns, &a6, seq, portid_of(q));
    live_refresh(q);
    return lx_err(e);
  }
  if (body[0] != AF_INET_) return -LX_EOPNOTSUPP;
  lr_naddr_t a;
  memset(&a, 0, sizeof a);
  a.plen = body[1], a.flags = body[2], a.scope = body[3];
  memcpy(&a.ifindex, body + 4, 4);
  int has_local = 0, has_addr = 0;
  if ((p = attr_find(at, al, IFA_LOCAL_, &n)) != NULL && n >= 4) a.local = be32v(p), has_local = 1;
  if ((p = attr_find(at, al, IFA_ADDRESS_, &n)) != NULL && n >= 4) a.address = be32v(p), has_addr = 1;
  if ((p = attr_find(at, al, IFA_BROADCAST_, &n)) != NULL && n >= 4) a.bcast = be32v(p);
  if ((p = attr_find(at, al, IFA_LABEL_, &n)) != NULL) attr_name(p, n, a.label);
  long e;
  if (type == RTM_NEWADDR_) {
    if (!has_local) a.local = a.address, has_local = has_addr;
    if (!has_addr) a.address = a.local;
    if (a.plen > 32 || !has_local) return -LX_EINVAL;
    e = lr_netcfg_addr_add(q->s->ns, &a, nlflags, seq, portid_of(q));
  } else {
    e = lr_netcfg_addr_del(q->s->ns, &a, has_local, has_addr, seq, portid_of(q));
  }
  live_refresh(q);
  return lx_err(e);
}
static long route_ns(rq_t *q, int type, int nlflags, const uint8_t *body, size_t bl, uint32_t seq) {
  if (bl < 12) return -LX_EINVAL;
  const uint8_t *at = body + 12;
  const size_t al = bl - 12;
  static const int no[] = {RTA_MULTIPATH_, RTA_VIA_, RTA_ENCAP_, RTA_ENCAP_TYPE_, RTA_NH_ID_};
  size_t n;
  const uint8_t *p;
  for (int i = 0; i < 5; i++)
    if (attr_find(at, al, no[i], &n)) return -LX_EOPNOTSUPP;
  if (body[0] == AF_INET6_) {
    lr_nroute6_t r6;
    memset(&r6, 0, sizeof r6);
    r6.dlen = body[1], r6.table = body[4], r6.proto = body[5], r6.scope = body[6], r6.type = body[7];
    if (r6.dlen > 128) return -LX_EINVAL;
    if ((p = attr_find(at, al, RTA_DST_, &n)) != NULL && n >= 16) memcpy(r6.dst, p, 16);
    if ((p = attr_find(at, al, RTA_OIF_, &n)) != NULL && n >= 4) r6.oif = (int)rd32(p);
    if ((p = attr_find(at, al, RTA_GATEWAY_, &n)) != NULL && n >= 16) memcpy(r6.gw, p, 16), r6.has_gw = 1;
    if ((p = attr_find(at, al, RTA_PREFSRC_, &n)) != NULL && n >= 16) memcpy(r6.prefsrc, p, 16), r6.has_prefsrc = 1;
    if ((p = attr_find(at, al, RTA_PRIORITY_, &n)) != NULL && n >= 4) r6.prio = rd32(p);
    if ((p = attr_find(at, al, RTA_TABLE_, &n)) != NULL && n >= 4) {
      const uint32_t t = rd32(p);
      if (t > 255) return -LX_EOPNOTSUPP;
      r6.table = (uint8_t)t;
    }
    if (r6.oif && !if_by_index(&q->live, r6.oif)) return -LX_ENODEV;
    const long e = type == RTM_NEWROUTE_ ? lr_netcfg_route6_add(q->s->ns, &r6, nlflags, seq, portid_of(q))
                                         : lr_netcfg_route6_del(q->s->ns, &r6, seq, portid_of(q));
    return lx_err(e);
  }
  if (body[0] != AF_INET_) return -LX_EOPNOTSUPP;
  lr_nroute_t r;
  memset(&r, 0, sizeof r);
  r.dlen = body[1], r.table = body[4], r.proto = body[5], r.scope = body[6], r.type = body[7];
  if (r.dlen > 32) return -LX_EINVAL;
  if ((p = attr_find(at, al, RTA_DST_, &n)) != NULL && n >= 4) r.dst = be32v(p);
  if ((p = attr_find(at, al, RTA_OIF_, &n)) != NULL && n >= 4) r.oif = (int)rd32(p);
  if ((p = attr_find(at, al, RTA_GATEWAY_, &n)) != NULL && n >= 4) r.gw = be32v(p);
  if ((p = attr_find(at, al, RTA_PREFSRC_, &n)) != NULL && n >= 4) r.prefsrc = be32v(p);
  if ((p = attr_find(at, al, RTA_PRIORITY_, &n)) != NULL && n >= 4) r.prio = rd32(p);
  if ((p = attr_find(at, al, RTA_TABLE_, &n)) != NULL && n >= 4) {
    const uint32_t t = rd32(p);
    if (t > 255) return -LX_EOPNOTSUPP;
    r.table = (uint8_t)t;
  }
  if (r.oif && !if_by_index(&q->live, r.oif)) return -LX_ENODEV;
  const long e = type == RTM_NEWROUTE_ ? lr_netcfg_route_add(q->s->ns, &r, nlflags, seq, portid_of(q)) : lr_netcfg_route_del(q->s->ns, &r, seq, portid_of(q));
  return lx_err(e);
}
/* RTM_GETADDR (non-dump): IPv6 only. */
static long get_addr(rq_t *q, int fam, const uint8_t *body, size_t bl, uint32_t seq) {
  if (fam != AF_INET6_ || !q->live.v6) return -LX_EOPNOTSUPP;
  if (bl < 8) return -LX_EINVAL;
  size_t n;
  const uint8_t *a = attr_find(body + 8, bl - 8, IFA_ADDRESS_, &n);
  if (!a) a = attr_find(body + 8, bl - 8, IFA_LOCAL_, &n);
  if (!a || n < 16) return -LX_EINVAL;
  if (q->s->ns) {
    int32_t ifidx = 0;
    memcpy(&ifidx, body + 4, 4);
    lr_naddr6_t a6[128];
    const size_t n6 = lr_netcfg_addrs6(q->s->ns, a6, 128);
    for (size_t i = 0; i < n6 && i < 128; i++) {
      if (!memcmp(a6[i].addr, a, 16) && (!ifidx || a6[i].ifindex == ifidx)) {
        put_naddr6(&q->b, &a6[i], RTM_NEWADDR_, 0, seq, portid_of(q));
        flush(q);
        return 0;
      }
    }
    return -LX_EADDRNOTAVAIL;
  }
  for (int i = 0; i < q->live.n; i++)
    if (has_v6lo(&q->live, &q->live.ifs[i]) && !memcmp(a, V6LO, 16)) {
      put_addr6lo(&q->b, &q->live, &q->live.ifs[i], 0, seq, portid_of(q));
      flush(q);
      return 0;
    }
  return -LX_EADDRNOTAVAIL;
}
/* RTM_GETROUTE (non-dump) for IPv6. */
static long get_route6(rq_t *q, const uint8_t *body, size_t bl, uint32_t seq) {
  if (bl < 12) return -LX_EINVAL;
  size_t n;
  const uint8_t *a = attr_find(body + 12, bl - 12, RTA_DST_, &n);
  if (q->s->ns) {
    uint8_t dst[16];
    memset(dst, 0, sizeof dst);
    if (a && n >= 16) memcpy(dst, a, 16);
    lr_nroute6_t r;
    const long e = lr_netcfg_lookup6(q->s->ns, dst, &r);
    if (e) return lx_err(e);
    const size_t at = nb_msg(&q->b, RTM_NEWROUTE_, 0, seq, portid_of(q));
    const uint8_t rt[12] = {AF_INET6_, 128, 0, 0, r.table, r.proto, r.scope, r.type};
    nb_raw(&q->b, rt, sizeof rt);
    nb_u32(&q->b, RTA_TABLE_, r.table);
    nb_attr(&q->b, RTA_DST_, dst, 16);
    if (r.has_prefsrc) nb_attr(&q->b, RTA_PREFSRC_, r.prefsrc, 16);
    if (r.has_gw) nb_attr(&q->b, RTA_GATEWAY_, r.gw, 16);
    if (r.oif) nb_u32(&q->b, RTA_OIF_, (uint32_t)r.oif);
    nb_u32(&q->b, RTA_PRIORITY_, r.prio);
    nb_zero(&q->b, RTA_CACHEINFO_, 32);
    nb_u8(&q->b, RTA_PREF_, 0);
    nb_end(&q->b, at);
    flush(q);
    return 0;
  }
  const lr_netif_t *lo = NULL;
  for (int i = 0; i < q->live.n && !lo; i++)
    if (has_v6lo(&q->live, &q->live.ifs[i])) lo = &q->live.ifs[i];
  if (!a || n < 16 || memcmp(a, V6LO, 16) || !lo) return -LX_ENETUNREACH;
  const size_t at = nb_msg(&q->b, RTM_NEWROUTE_, 0, seq, portid_of(q));
  const uint8_t rt[12] = {AF_INET6_, 128, 0, 0, 255, 2 /* kernel */, 0, 2 /* RTN_LOCAL */};
  nb_raw(&q->b, rt, sizeof rt);
  nb_u32(&q->b, RTA_TABLE_, 255);
  nb_attr(&q->b, RTA_DST_, V6LO, 16);
  nb_attr(&q->b, RTA_PREFSRC_, V6LO, 16);
  nb_u32(&q->b, RTA_OIF_, (uint32_t)lo->index);
  nb_u32(&q->b, RTA_PRIORITY_, 0);
  nb_zero(&q->b, RTA_CACHEINFO_, 32);
  nb_u8(&q->b, RTA_PREF_, 0);
  nb_end(&q->b, at);
  flush(q);
  return 0;
}
static long get_route(rq_t *q, int fam, const uint8_t *body, size_t bl, uint32_t seq) {
  if (fam == AF_INET6_ && q->live.v6) return get_route6(q, body, bl, seq);
  if (fam != AF_INET_) return -LX_EOPNOTSUPP;
  if (bl < 12) return -LX_EINVAL;
  size_t n;
  const uint8_t *a = attr_find(body + 12, bl - 12, RTA_DST_, &n);
  const uint32_t dst = a && n >= 4 ? (uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 | (uint32_t)a[2] << 8 | a[3] : 0;
  int rtype = 1, oif = 0;
  uint32_t src = 0, gw = 0;
  if (q->s->ns) { /* 别的网络命名空间：照那一份路由表 */
    lr_nroute_t r;
    const long e = lr_netcfg_lookup(q->s->ns, dst, &r);
    if (e) return lx_err(e);
    rtype = r.type, oif = r.oif, src = r.prefsrc, gw = r.gw;
  } else {
    /* 本机的（local 表：lo 那个网段、别的网卡自己的地址 —— 出口是 lo）→ 直连的网段 → 默认网关 */
    const lr_netif_t *lof = NULL, *out = NULL;
    for (int i = 0; i < q->live.n; i++)
      if (if_lo(&q->live.ifs[i])) lof = &q->live.ifs[i];
    int local = 0;
    for (int i = 0; i < q->live.n && !local; i++) {
      const lr_netif_t *f = &q->live.ifs[i];
      if (!f->addr) continue;
      if ((if_lo(f) && (dst & f->mask) == (f->addr & f->mask)) || (!if_lo(f) && if_up(f) && dst == f->addr)) local = 1, src = if_lo(f) ? f->addr : dst;
    }
    if (local) {
      oif = lof ? lof->index : 1;
      rtype = 2;
    } else {
      for (int i = 0; i < q->live.n && !out; i++) {
        const lr_netif_t *f = &q->live.ifs[i];
        if (!if_lo(f) && if_up(f) && f->addr && (dst & f->mask) == (f->addr & f->mask)) out = f;
      }
      for (int i = 0; i < q->live.n && !out && q->live.gw; i++) {
        const lr_netif_t *f = &q->live.ifs[i];
        if (!if_lo(f) && if_up(f) && f->addr && (q->live.gw & f->mask) == (f->addr & f->mask)) out = f, gw = q->live.gw;
      }
      if (!out) return -LX_ENETUNREACH;
      oif = out->index, src = out->addr;
    }
  }
  const size_t at = nb_msg(&q->b, RTM_NEWROUTE_, 0, seq, portid_of(q));
  uint8_t rt[12] = {AF_INET_, 32, 0, 0, 254, 0, 0, (uint8_t)rtype};
  /* RTCF_LOCAL（本机的、广播的）| RTCF_BROADCAST | RTM_F_CLONED */
  const uint32_t rfl = (rtype == 2 || rtype == 3 ? 0x80000000u : 0) | (rtype == 3 ? 0x10000000u : 0) | 0x200u;
  memcpy(rt + 8, &rfl, 4);
  nb_raw(&q->b, rt, sizeof rt);
  nb_u32(&q->b, RTA_TABLE_, 254);
  nb_ip4(&q->b, RTA_DST_, dst);
  nb_u32(&q->b, RTA_OIF_, (uint32_t)oif);
  if (src) nb_ip4(&q->b, RTA_PREFSRC_, src);
  if (gw) nb_ip4(&q->b, RTA_GATEWAY_, gw);
  nb_u32(&q->b, RTA_UID_, q->live.uid);
  nb_zero(&q->b, RTA_CACHEINFO_, 32);
  nb_end(&q->b, at);
  flush(q);
  return 0;
}

/* 一条请求（内核 rtnetlink_rcv_msg）。回 1 = dump 开始了（不再 ACK）；0 / 负数 = 照 ACK 的规矩 */
static long one(rq_t *q, const uint8_t *h, const char **msg) {
  uint32_t len;
  uint16_t type, flags;
  memcpy(&len, h, 4);
  memcpy(&type, h + 4, 2);
  memcpy(&flags, h + 6, 2);
  const uint32_t seq = rd32(h + 8);
  if (type > RTM_MAX_) return -LX_EOPNOTSUPP;
  const uint8_t *body = h + 16;
  const size_t bl = len - 16;
  if (bl < 1) return 0;
  const int fam = body[0];
  const int kind = (type - 16) & 3; /* 0 新、1 删、2 取、3 改 */
  if (kind != 2 && !(ns_cap(&q->s->opener, q->s->ns, LR_CAP_NET_ADMIN) && ns_cap(q->sender, q->s->ns, LR_CAP_NET_ADMIN))) return -LX_EPERM;
  if (kind == 2 && (flags & NLM_F_DUMP_)) {
    long r;
    switch (type) {
      case RTM_GETLINK_: r = dump_link(q, body, bl, seq); break;
      case RTM_GETADDR_: r = dump_addr(q, fam, body, bl, seq); break;
      case RTM_GETROUTE_: r = dump_route(q, fam, body, bl, seq); break;
      case RTM_GETRULE_: r = dump_rule(q, fam, seq); break;
      case RTM_GETNEIGH_:
        put_done(q, seq, 0, 0, NULL);
        flush(q);
        r = 0;
        break;
      default: return -LX_EOPNOTSUPP;
    }
    return r ? r : 1;
  }
  switch (type) {
    case RTM_GETLINK_: return get_link(q, body, bl, seq, msg);
    case RTM_NEWLINK_:
    case RTM_SETLINK_: return q->s->ns ? new_link_ns(q, type, flags, body, bl, seq, msg) : new_link(q, type, flags, body, bl, msg);
    case RTM_DELLINK_: return q->s->ns ? del_link_ns(q, body, bl, seq) : -LX_EOPNOTSUPP;
    case RTM_GETADDR_: return get_addr(q, fam, body, bl, seq);
    case RTM_NEWADDR_:
    case RTM_DELADDR_: return q->s->ns ? addr_ns(q, type, flags, body, bl, seq) : -LX_EOPNOTSUPP;
    case RTM_GETROUTE_: return get_route(q, fam, body, bl, seq);
    case RTM_NEWROUTE_:
    case RTM_DELROUTE_: return q->s->ns ? route_ns(q, type, flags, body, bl, seq) : -LX_EOPNOTSUPP;
    default: return -LX_EOPNOTSUPP;
  }
}

/* 事件：一条一条拼好，交给那个命名空间里订阅了那一组的 socket */
static void deliver(const lr_nsobj_t *ns, int group, const uint8_t *p, size_t n) {
  struct {
    lr_nl_emit_fn f;
    void *u;
  } *v = NULL;
  size_t k = 0, cap = 0;
  pthread_mutex_lock(&g_nldel);
  pthread_mutex_lock(&g_nlsub);
  for (lr_nlsub_t *s = g_nlsubs; s; s = s->next) {
    if (s->ns != ns || !s->emit || !((s->groups >> (group - 1)) & 1)) continue;
    if (k == cap) {
      const size_t nc = cap ? cap * 2 : 8;
      void *x = realloc(v, nc * sizeof *v);
      if (!x) break;
      v = x, cap = nc;
    }
    v[k].f = s->emit, v[k].u = s->u;
    k++;
  }
  pthread_mutex_unlock(&g_nlsub);
  for (size_t i = 0; i < k; i++) v[i].f(v[i].u, p, n);
  pthread_mutex_unlock(&g_nldel);
  free(v);
}
void lr_rtnl_deliver(void) {
  if (!lr_netcfg_events_pending()) return;
  lr_nev_t ev[16];
  size_t n;
  while ((n = lr_netcfg_take_events(ev, 16)) > 0)
    for (size_t i = 0; i < n; i++) {
      const lr_nev_t *e = &ev[i];
      nb_t b;
      memset(&b, 0, sizeof b);
      if (e->v6lo) {
        lr_netif_t lo;
        memset(&lo, 0, sizeof lo);
        memcpy(lo.name, "lo", 3);
        lo.index = 1, lo.flags = 0x49;
        lr_rtnl_env_t v;
        memset(&v, 0, sizeof v);
        if (e->group == 9) put_addr6lo(&b, &v, &lo, 0, 0, 0);
        else put_route6lo(&b, &lo, 0, 0, 0);
        if (b.n >= 6) {
          const uint16_t t = (uint16_t)e->type;
          memcpy(b.p + 4, &t, 2);
        }
      } else if (e->is_v6) {
        if (e->group == 9) put_naddr6(&b, &e->addr6, e->type, 0, e->seq, e->pid);
        else put_nroute6(&b, &e->rt6, e->type, 0, e->seq, e->pid);
      } else if (e->group == 1) {
        put_link_t(&b, &e->link, e->type, 0, e->seq, e->pid, e->change);
      } else if (e->group == 5) {
        put_naddr(&b, &e->addr, e->type, 0, e->seq, e->pid);
      } else {
        put_nroute(&b, &e->rt, e->type, 0, e->seq, e->pid);
      }
      if (!b.oom && b.n) deliver(e->ns, e->group, b.p, b.n);
      free(b.p);
    }
}

void lr_nl_error(lr_nlsock_t *s, const uint8_t *msg, long err, lr_nl_emit_fn emit, void *u) {
  rq_t q;
  memset(&q, 0, sizeof q);
  q.s = s, q.emit = emit, q.u = u;
  put_ack(&q, msg, err, NULL);
  free(q.b.p);
}

void lr_rtnl_input(lr_nlsock_t *s, const lr_creds_t *sender, const lr_rtnl_env_t *env, const uint8_t *buf, size_t len, lr_nl_emit_fn emit, void *u) {
  rq_t q;
  memset(&q, 0, sizeof q);
  q.s = s, q.sender = sender, q.env = env, q.live = *env, q.emit = emit, q.u = u;
  /* 内核 netlink_rcv_skb：一条一条地办；长度不对的那一条连同后面的都不要 */
  while (len >= 16) {
    uint32_t ml;
    uint16_t flags, type;
    memcpy(&ml, buf, 4);
    memcpy(&type, buf + 4, 2);
    memcpy(&flags, buf + 6, 2);
    if (ml < 16 || ml > len) break;
    long err = 0;
    const char *msg = NULL;
    if ((flags & NLM_F_REQUEST_) && type >= NLMSG_MIN_TYPE_) {
      err = one(&q, buf, &msg);
      flush(&q);
    }
    if (err == 1) err = 0; /* dump：不 ACK */
    else if ((flags & NLM_F_ACK_) || err) put_ack(&q, buf, err, msg);
    size_t step = al4(ml);
    if (step > len) step = len;
    buf += step, len -= step;
  }
  free(q.b.p);
}

/* ── NETLINK_SOCK_DIAG（文件头在 rtnl.h 的 lr_sockdiag_input 上面）── */
enum {
  SOCK_DIAG_BY_FAMILY_ = 20,
  SOCK_DESTROY_ = 21,
  TCPDIAG_GETSOCK_ = 18,
  DCCPDIAG_GETSOCK_ = 19,
  INET_DIAG_INFO_ = 2,
  INET_DIAG_SHUTDOWN_ = 8,
  UDIAG_SHOW_NAME_ = 1,
  UDIAG_SHOW_PEER_ = 4,
  UDIAG_SHOW_RQLEN_ = 16,
  UDIAG_SHOW_UID_ = 64,
  UNIX_DIAG_NAME_ = 0, /* unix_diag 的属性从 0 起（inet_diag 的前面有个 NONE、从 1 起） */
  UNIX_DIAG_PEER_ = 2,
  UNIX_DIAG_RQLEN_ = 4,
  UNIX_DIAG_SHUTDOWN_ = 6,
  UNIX_DIAG_UID_ = 7,
  AF_UNIX_DIAG_ = 1,
  IPPROTO_TCP_ = 6,
  IPPROTO_UDP_ = 17,
};
static int sd_listed(const lr_pnent_t *e, int fam, int proto) { /* 这一个在不在内核那张表里（同 /proc/net：没绑的 UDP、没监听没连的 TCP 不在） */
  if (e->family != fam) return 0;
  if (fam == AF_UNIX_DIAG_) return 1;
  if (proto == IPPROTO_TCP_) return e->type == 1 && e->state != 7;
  if (proto == IPPROTO_UDP_) return e->type == 2 && (e->lport || e->state == 1);
  return 0;
}
static void sd_inet(nb_t *b, const lr_pnent_t *e, int ext, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, SOCK_DIAG_BY_FAMILY_, flags, seq, pid);
  uint8_t m[72];
  memset(m, 0, sizeof m);
  m[0] = (uint8_t)e->family, m[1] = (uint8_t)e->state, m[2] = e->tw ? 3 : 0;
  m[4] = (uint8_t)(e->lport >> 8), m[5] = (uint8_t)e->lport, m[6] = (uint8_t)(e->rport >> 8), m[7] = (uint8_t)e->rport;
  const size_t al = e->family == AF_INET_ ? 4 : 16;
  memcpy(m + 8, e->laddr, al), memcpy(m + 24, e->raddr, al);
  const uint32_t ck[2] = {(uint32_t)e->ino, (uint32_t)((uint64_t)e->ino >> 32)};
  memcpy(m + 44, ck, 8);
  const int lis = e->type == 1 && e->state == 10;
  const uint32_t tail[5] = {0, e->tw ? 0 : e->rxq, e->tw ? 0 : lis ? e->backlog : e->txq, e->tw ? 0 : e->uid, (uint32_t)e->ino};
  memcpy(m + 52, tail, sizeof tail);
  nb_raw(b, m, sizeof m);
  if (!e->tw) {
    nb_u8(b, INET_DIAG_SHUTDOWN_, e->shut);
    if (e->type == 1 && (ext & (1 << (INET_DIAG_INFO_ - 1)))) { /* struct tcp_info 的头 104 个字节：只填状态（别的我们不知道） */
      uint8_t ti[104];
      memset(ti, 0, sizeof ti);
      ti[0] = (uint8_t)e->state;
      nb_attr(b, INET_DIAG_INFO_, ti, sizeof ti);
    }
  }
  nb_end(b, at);
}
static void sd_unix(nb_t *b, const lr_pnent_t *e, uint32_t show, int flags, uint32_t seq, uint32_t pid) {
  const size_t at = nb_msg(b, SOCK_DIAG_BY_FAMILY_, flags, seq, pid);
  uint8_t m[16];
  memset(m, 0, sizeof m);
  m[0] = AF_UNIX_DIAG_, m[1] = (uint8_t)e->type, m[2] = (uint8_t)e->state;
  const uint32_t ino = (uint32_t)e->ino;
  memcpy(m + 4, &ino, 4), memcpy(m + 8, &ino, 4);
  nb_raw(b, m, sizeof m);
  if ((show & UDIAG_SHOW_NAME_) && e->ulen > 0) { /* 路径的带着结尾的 NUL（内核 unix_mkname 把长度规范成那样）；抽象的照原样 */
    const size_t nl = e->upath[0] ? strnlen(e->upath, sizeof e->upath - 1) + 1 : (size_t)e->ulen;
    nb_attr(b, UNIX_DIAG_NAME_, e->upath, nl);
  }
  if ((show & UDIAG_SHOW_PEER_) && e->peer) nb_u32(b, UNIX_DIAG_PEER_, (uint32_t)e->peer);
  if (show & UDIAG_SHOW_RQLEN_) {
    const uint32_t q[2] = {e->rxq, e->state == 10 ? e->backlog : e->txq};
    nb_attr(b, UNIX_DIAG_RQLEN_, q, sizeof q);
  }
  nb_u8(b, UNIX_DIAG_SHUTDOWN_, e->shut);
  if (show & UDIAG_SHOW_UID_) nb_u32(b, UNIX_DIAG_UID_, e->uid);
  nb_end(b, at);
}
/* 一条请求：回 1 = dump 答完了（不 ACK），0 = 答了一条（要 ACK 的照 ACK），负数 = -errno */
static long sd_one(rq_t *q, const lr_sockdiag_env_t *env, const uint8_t *h) {
  uint32_t ml, seq;
  uint16_t type, flags;
  memcpy(&ml, h, 4), memcpy(&type, h + 4, 2), memcpy(&flags, h + 6, 2), memcpy(&seq, h + 8, 4);
  if (type == TCPDIAG_GETSOCK_ || type == DCCPDIAG_GETSOCK_ || type == SOCK_DESTROY_) return -LX_EOPNOTSUPP;
  if (type != SOCK_DIAG_BY_FAMILY_) return -LX_EINVAL;
  const uint8_t *r = h + 16;
  const size_t rl = ml - 16;
  if (rl < 2) return -LX_EINVAL;
  const int fam = r[0], dump = (flags & NLM_F_DUMP_) == NLM_F_DUMP_;
  const uint32_t pid = portid_of(q);
  if (fam == AF_INET_ || fam == AF_INET6_) {
    if (rl < 56) return -LX_EINVAL;
    const int proto = r[1], ext = r[2];
    uint32_t states;
    memcpy(&states, r + 4, 4);
    if (proto != IPPROTO_TCP_ && proto != IPPROTO_UDP_) return -LX_ENOENT;
    if (dump) {
      for (size_t i = 0; i < env->n; i++) {
        const lr_pnent_t *e = &env->v[i];
        if (sd_listed(e, fam, proto) && e->state >= 0 && e->state < 32 && (states & (1u << e->state))) sd_inet(&q->b, e, ext, NLM_F_MULTI_, seq, pid);
      }
      put_done(q, seq, 0, 0, NULL);
      return 1;
    }
    const uint8_t *id = r + 8; /* inet_diag_sockid：照端口、地址找那一个 */
    const unsigned sp = (unsigned)id[0] << 8 | id[1], dp = (unsigned)id[2] << 8 | id[3];
    const size_t al = fam == AF_INET_ ? 4 : 16;
    for (size_t i = 0; i < env->n; i++) {
      const lr_pnent_t *e = &env->v[i];
      if (sd_listed(e, fam, proto) && e->lport == sp && e->rport == dp && !memcmp(e->laddr, id + 4, al) && !memcmp(e->raddr, id + 20, al)) {
        sd_inet(&q->b, e, ext, 0, seq, pid);
        return 0;
      }
    }
    return -LX_ENOENT;
  }
  if (fam == AF_UNIX_DIAG_) {
    if (rl < 24) return -LX_EINVAL;
    uint32_t states, ino, show;
    memcpy(&states, r + 4, 4), memcpy(&ino, r + 8, 4), memcpy(&show, r + 12, 4);
    if (dump) {
      for (size_t i = 0; i < env->n; i++) {
        const lr_pnent_t *e = &env->v[i];
        if (sd_listed(e, fam, 0) && e->state >= 0 && e->state < 32 && (states & (1u << e->state))) sd_unix(&q->b, e, show, NLM_F_MULTI_, seq, pid);
      }
      put_done(q, seq, 0, 0, NULL);
      return 1;
    }
    for (size_t i = 0; i < env->n; i++)
      if (sd_listed(&env->v[i], fam, 0) && env->v[i].ino == ino) {
        sd_unix(&q->b, &env->v[i], show, 0, seq, pid);
        return 0;
      }
    return -LX_ENOENT;
  }
  return -LX_ENOENT; /* 别的族（AF_NETLINK、AF_PACKET 这些的 diag）没有 */
}
void lr_sockdiag_input(lr_nlsock_t *s, const lr_sockdiag_env_t *env, const uint8_t *buf, size_t len, lr_nl_emit_fn emit, void *u) {
  lr_rtnl_env_t pg;
  memset(&pg, 0, sizeof pg);
  pg.page = env->page;
  rq_t q;
  memset(&q, 0, sizeof q);
  q.s = s, q.env = &pg, q.emit = emit, q.u = u;
  while (len >= 16) {
    uint32_t ml;
    uint16_t flags, type;
    memcpy(&ml, buf, 4);
    memcpy(&type, buf + 4, 2);
    memcpy(&flags, buf + 6, 2);
    if (ml < 16 || ml > len) break;
    long err = 0;
    if ((flags & NLM_F_REQUEST_) && type >= NLMSG_MIN_TYPE_) {
      err = sd_one(&q, env, buf);
      flush(&q);
    }
    if (err == 1) err = 0; /* dump：不 ACK */
    else if ((flags & NLM_F_ACK_) || err) put_ack(&q, buf, err, NULL);
    size_t step = al4(ml);
    if (step > len) step = len;
    buf += step, len -= step;
  }
  free(q.b.p);
}

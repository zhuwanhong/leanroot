/* rtnl.c 的单元测试：rtnetlink 的规矩（宿主中立核心层）。
   跟真内核逐行比的那一份在 test/guest/netlink.c（宿主上没有 IPv6、QEMU 的 6.12 有）—— 那边测不到的在这里：
   其他宿主最初那个网络命名空间（lo + eth0、默认网关）的路由表和 `ip route get`、IPv6 开着时的那几份、号那张表、拼出来的字节。 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "leanroot/core/rtnl.h"

/* 核心回的是 Linux 的错误号（跟宿主 errno.h 在 macOS 上不是一套）：这份测试照 Linux 的数字断言，
   不拿宿主的宏比 —— 在 Linux 宿主上这几行是原值，在 macOS 上才有区别。 */
#undef EADDRINUSE
#undef EAFNOSUPPORT
#undef ECONNREFUSED
#undef ENOPROTOOPT
#undef EOPNOTSUPP
#undef EPROTONOSUPPORT
#undef ESOCKTNOSUPPORT
#define EADDRINUSE 98
#define EAFNOSUPPORT 97
#define ECONNREFUSED 111
#define ENOPROTOOPT 92
#define EOPNOTSUPP 95
#define EPROTONOSUPPORT 93
#define ESOCKTNOSUPPORT 94

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else {
    printf("✗ %s\n", what);
    fails++;
  }
}

/* 收回答：一个数据报一格 */
typedef struct {
  int n;
  size_t len[16];
  uint8_t buf[16][8192];
} got_t;
static void emit(void *u, const uint8_t *p, size_t n) {
  got_t *g = u;
  if (g->n >= 16 || n > sizeof g->buf[0]) return;
  memcpy(g->buf[g->n], p, n);
  g->len[g->n++] = n;
}
static uint16_t u16at(const uint8_t *p) {
  uint16_t v;
  memcpy(&v, p, 2);
  return v;
}
static uint32_t u32at(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}
/* 一个数据报里第 k 条消息（回开头；没有 NULL） */
static const uint8_t *msg_at(const got_t *g, int d, int k) {
  size_t off = 0;
  for (int i = 0; off + 16 <= g->len[d]; i++) {
    if (i == k) return g->buf[d] + off;
    off += (u32at(g->buf[d] + off) + 3) & ~3u;
  }
  return NULL;
}
static int msgs_in(const got_t *g, int d) {
  int k = 0;
  while (msg_at(g, d, k)) k++;
  return k;
}
static const uint8_t *attr(const uint8_t *m, size_t hdr, int type, size_t *n) {
  const uint32_t ml = u32at(m);
  for (size_t off = 16 + hdr; off + 4 <= ml;) {
    const uint16_t al = u16at(m + off), at = u16at(m + off + 2);
    if (al < 4) break;
    if ((at & 0x3fff) == type) {
      if (n) *n = al - 4u;
      return m + off + 4;
    }
    off += (al + 3u) & ~3u;
  }
  return NULL;
}

static size_t mkreq(uint8_t *b, int type, int flags, uint32_t seq, const void *body, size_t bl) {
  memset(b, 0, 16 + bl);
  const uint32_t len = (uint32_t)(16 + bl);
  const uint16_t t = (uint16_t)type, f = (uint16_t)flags;
  memcpy(b, &len, 4);
  memcpy(b + 4, &t, 2);
  memcpy(b + 6, &f, 2);
  memcpy(b + 8, &seq, 4);
  if (bl) memcpy(b + 16, body, bl);
  return len;
}
static void addattr(uint8_t *body, size_t *bl, int type, const void *d, size_t n) {
  size_t off = (*bl + 3) & ~(size_t)3;
  const uint16_t al = (uint16_t)(4 + n), t = (uint16_t)type;
  memcpy(body + off, &al, 2);
  memcpy(body + off + 2, &t, 2);
  memcpy(body + off + 4, d, n);
  *bl = off + ((4 + n + 3) & ~(size_t)3);
}

/* 其他宿主最初那一个：lo + eth0 10.0.2.15/24、网关 10.0.2.2 */
static lr_rtnl_env_t env_initial(int v6) {
  lr_rtnl_env_t v;
  memset(&v, 0, sizeof v);
  lr_netif_t lo = {"lo", 1, 0x49, 65536, 772, 1000, 0x7f000001u, 0xff000000u, {0}, 0, 0, 0, 0, 0, -1, {0}, 0};
  lr_netif_t e = {"eth0", 2, 0x1043, 1500, 1, 1000, 0x0a00020fu, 0xffffff00u, {0x52, 0x54, 0, 0x12, 0x34, 0x56}, 0, 0, 0, 0, 0, -1, {0}, 0};
  v.ifs[0] = lo, v.ifs[1] = e;
  v.n = 2;
  v.v6 = v6;
  v.gw = 0x0a000202u;
  v.uid = 0;
  return v;
}
static lr_rtnl_env_t env_ns(lr_nsobj_t *ns, int v6) {
  lr_rtnl_env_t v;
  memset(&v, 0, sizeof v);
  v.n = lr_netns_ifs(ns, v.ifs, 64);
  v.v6 = v6;
  return v;
}
static void run(lr_nlsock_t *s, const lr_creds_t *c, const lr_rtnl_env_t *v, const uint8_t *req, size_t len, got_t *g) {
  memset(g, 0, sizeof *g);
  lr_rtnl_input(s, c, v, req, len, emit, g);
}

int main(void) {
  lr_creds_t root;
  lr_creds_init(&root);
  lr_creds_t u1000 = root;
  lr_creds_setid(&u1000, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
  got_t *g = calloc(1, sizeof *g);
  uint8_t req[512], body[256];

  /* ── socket、号、bind / connect / getsockname ── */
  ok(lr_nl_socket_check(3, 0) == 0 && lr_nl_socket_check(2 | 02000000, 0) == 0, "socket：SOCK_RAW、SOCK_DGRAM|CLOEXEC 行");
  ok(lr_nl_socket_check(1, 0) == -ESOCKTNOSUPPORT && lr_nl_socket_check(5, 0) == -ESOCKTNOSUPPORT, "socket：SOCK_STREAM / SOCK_SEQPACKET ESOCKTNOSUPPORT");
  ok(lr_nl_socket_check(3, 32) == -EPROTONOSUPPORT && lr_nl_socket_check(3, 16) == -EPROTONOSUPPORT, "socket：协议 32、别的协议（GENERIC）EPROTONOSUPPORT");
  ok(lr_nl_socket_check(3 | 0x100, 0) == -EINVAL, "socket：不认得的旗 EINVAL");

  lr_nsobj_t *ns = lr_nsobj_new(LR_NS_NET, NULL, NULL), *ns2 = lr_nsobj_new(LR_NS_NET, NULL, NULL);
  lr_nlsock_t a, b, c2, d;
  lr_nl_init(&a, ns, 3, &root, 1);
  lr_nl_init(&b, ns, 3, &root, 2);
  lr_nl_init(&c2, ns2, 3, &root, 3);
  lr_nl_init(&d, ns, 3, &root, 4);
  uint8_t nm[12];
  lr_nl_name(&a, 0, nm);
  ok(nm[0] == 16 && u32at(nm + 4) == 0, "getsockname：还没号（0）");
  ok(lr_nl_autobind(&a, 500) == 0 && a.portid == 500, "第一个自动挑号：自己的进程号");
  ok(lr_nl_autobind(&b, 500) == 0 && b.portid < 0 && b.portid <= -4096, "撞了：负数（从 -4096 往下）");
  ok(lr_nl_autobind(&c2, 500) == 0 && c2.portid == 500, "别的网络命名空间里同一个号各管各的");
  uint8_t sa[12] = {16, 0};
  uint32_t p = 4242;
  memcpy(sa + 4, &p, 4);
  ok(lr_nl_bind(&d, sa, 12, 500) == 0 && d.portid == 4242, "bind 4242");
  ok(lr_nl_bind(&d, sa, 12, 500) == 0, "再 bind 同一个号：行");
  p = 1;
  memcpy(sa + 4, &p, 4);
  ok(lr_nl_bind(&d, sa, 12, 500) == -EINVAL, "再 bind 别的号 EINVAL");
  lr_nlsock_t e;
  lr_nl_init(&e, ns, 3, &root, 5);
  p = 4242;
  memcpy(sa + 4, &p, 4);
  ok(lr_nl_bind(&e, sa, 12, 500) == -EADDRINUSE, "别人占着的号 EADDRINUSE");
  ok(lr_nl_bind(&e, sa, 8, 500) == -EINVAL, "地址短了 EINVAL");
  lr_nl_release(&d);
  ok(lr_nl_bind(&e, sa, 12, 500) == 0, "放掉之后那个号又能 bind 了");
  uint8_t cn[12] = {16, 0};
  memcpy(cn + 4, &p, 4);
  ok(lr_nl_connect(&a, &u1000, cn, 12, 500) == -EPERM, "降了权的 connect 到别的号 EPERM");
  ok(lr_nl_connect(&a, &root, cn, 12, 500) == 0, "root connect 4242");
  lr_nl_name(&a, 1, nm);
  ok(u32at(nm + 4) == 4242, "getpeername 4242");
  ok(lr_nl_send_prep(&a, &root, NULL, 0, 500) == 1, "connect 过的发：给那个号（当它送到了）");
  uint8_t un[2] = {0, 0};
  ok(lr_nl_connect(&a, &root, un, 2, 500) == 0 && a.dst_portid == 0, "connect AF_UNSPEC 断开");
  ok(lr_nl_send_prep(&a, &root, NULL, 0, 500) == 0, "没连着：发给内核");
  p = 77777;
  memcpy(cn + 4, &p, 4);
  ok(lr_nl_send_prep(&a, &root, cn, 12, 500) == -ECONNREFUSED, "发给没人的号 ECONNREFUSED");
  ok(lr_nl_send_prep(&a, &root, cn, 6, 500) == -EINVAL, "发的地址短了 EINVAL");
  ok(lr_nl_send_prep(&a, &u1000, cn, 12, 500) == -EPERM, "降了权的发给别的号 EPERM");
  uint8_t g0[12] = {16, 0};
  uint32_t grp = 0x11;
  memcpy(g0 + 8, &grp, 4);
  lr_nlsock_t f;
  lr_nl_init(&f, ns, 3, &root, 6);
  ok(lr_nl_bind(&f, g0, 12, 600) == 0 && f.groups == 0x11 && f.has_groups, "bind 带组");
  lr_nl_name(&f, 0, nm);
  ok(u32at(nm + 8) == 0x11 && u32at(nm + 4) == 600, "getsockname 报组和号");

  /* ── 套接字选项 ── */
  uint8_t ov[16];
  int ol = 4;
  lr_nlsock_t h;
  lr_nl_init(&h, ns, 3, &root, 7);
  ok(lr_nl_getsockopt(&h, 9, ov, &ol) == 0 && ol == 0, "LIST_MEMBERSHIPS：没有组那张表报 0 个字节");
  uint32_t one = 1, seven = 7;
  ok(lr_nl_setsockopt(&h, &root, 1, (uint8_t *)&seven, 4) == 0, "ADD_MEMBERSHIP 7");
  ol = 4;
  ok(lr_nl_getsockopt(&h, 9, ov, &ol) == 0 && ol == 8 && u32at(ov) == 0x40, "LIST_MEMBERSHIPS：写得下 4 个字节、长度报 8");
  ok(lr_nl_setsockopt(&h, &root, 1, (uint8_t *)&(uint32_t){0}, 4) == -EINVAL && lr_nl_setsockopt(&h, &root, 1, (uint8_t *)&(uint32_t){40}, 4) == -EINVAL,
     "ADD_MEMBERSHIP 0 / 40 EINVAL");
  ok(lr_nl_setsockopt(&h, &root, 11, (uint8_t *)&one, 4) == 0 && (h.flags & LR_NLF_EXT_ACK), "EXT_ACK 开");
  ol = 4;
  ok(lr_nl_getsockopt(&h, 11, ov, &ol) == 0 && u32at(ov) == 1, "EXT_ACK 读回 1");
  ok(lr_nl_setsockopt(&h, &root, 11, (uint8_t *)&one, 2) == 0 && !(h.flags & LR_NLF_EXT_ACK), "选项短了：当成 0");
  ol = 4;
  ok(lr_nl_getsockopt(&h, 1, ov, &ol) == -ENOPROTOOPT && lr_nl_setsockopt(&h, &root, 6, (uint8_t *)&one, 4) == -ENOPROTOOPT, "不认得的 ENOPROTOOPT");
  ol = 2;
  ok(lr_nl_getsockopt(&h, 12, ov, &ol) == -EINVAL, "读的缓冲短了 EINVAL");
  ok(lr_nl_setsockopt(&h, &u1000, 8, (uint8_t *)&one, 4) == -EPERM, "LISTEN_ALL_NSID 要 CAP_NET_BROADCAST");

  /* ── 新的网络命名空间：lo 没起来 ── */
  lr_nlsock_t s;
  lr_nl_init(&s, ns, 3, &root, 8);
  lr_nl_autobind(&s, 700);
  lr_rtnl_env_t v = env_ns(ns, 0);
  uint8_t ifi[16] = {0};
  run(&s, &root, &v, req, mkreq(req, 18, 0x301, 1, ifi, 16), g);
  ok(g->n == 2 && msgs_in(g, 0) == 1 && u16at(msg_at(g, 1, 0) + 4) == 3, "GETLINK dump：一个数据报一块网卡、DONE 另一个");
  const uint8_t *m = msg_at(g, 0, 0);
  size_t an;
  ok(m && u16at(m + 6) == 2 && u32at(m + 12) == 700 && u32at(m + 8) == 1, "NLM_F_MULTI、号、序号");
  ok(m && u32at(m + 16 + 8) == 0x8 && !strcmp((const char *)attr(m, 16, 3, NULL), "lo") && !strcmp((const char *)attr(m, 16, 6, NULL), "noop"),
     "lo：flags 0x8、qdisc noop");
  ok(m && *attr(m, 16, 16, NULL) == 2 && u32at(attr(m, 16, 4, NULL)) == 65536 && attr(m, 16, 23, &an) && an == 200, "operstate DOWN、mtu、stats64 200 个字节");
  run(&s, &root, &v, req, mkreq(req, 22, 0x301, 2, (uint8_t[8]){0}, 8), g);
  ok(g->n == 1 && u16at(g->buf[0] + 4) == 3, "GETADDR dump：只有 DONE");
  /* 降了权的把 lo 起来 EPERM（开的人是 root 也不行） */
  uint8_t up[16] = {0};
  up[4] = 1, up[8] = 1, up[12] = 1;
  run(&s, &u1000, &v, req, mkreq(req, 16, 5, 3, up, 16), g);
  ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EPERM && u32at(g->buf[0]) == 16 + 4 + 32, "降了权的 NEWLINK：EPERM，带着原来那条");
  run(&s, &root, &v, req, mkreq(req, 16, 5, 4, up, 16), g);
  ok(g->n == 1 && u32at(g->buf[0] + 16) == 0 && u16at(g->buf[0] + 6) == 0x100 && u32at(g->buf[0]) == 36, "NEWLINK lo 起来：ACK 0、CAPPED、36 个字节");
  ok((ns->nlo & LR_NLO_UP) && (ns->nlo & LR_NLO_ADDR), "命名空间里 lo 起来了、地址挂上了");
  v = env_ns(ns, 1);
  run(&s, &root, &v, req, mkreq(req, 22, 0x301, 5, (uint8_t[8]){0}, 8), g);
  ok(g->n == 2 && msgs_in(g, 0) == 2, "GETADDR dump（有 IPv6）：v4、v6 一个数据报，DONE 另一个");
  m = msg_at(g, 0, 1);
  ok(m && m[16] == 10 && m[17] == 128 && attr(m, 8, 1, &an) && an == 16 && attr(m, 8, 11, NULL) && *attr(m, 8, 11, NULL) == 1, "::1/128、IFA_PROTO 1");
  run(&s, &root, &v, req, mkreq(req, 22, 0x301, 6, (uint8_t[8]){10}, 8), g);
  ok(g->n == 1 && msgs_in(g, 0) == 2 && u16at(msg_at(g, 0, 1) + 4) == 3, "GETADDR dump v6：最后一条跟 DONE 一个数据报");
  run(&s, &root, &v, req, mkreq(req, 26, 0x301, 7, (uint8_t[12]){10}, 12), g);
  ok(g->n == 2 && msgs_in(g, 0) == 1 && msg_at(g, 0, 0)[16] == 10, "GETROUTE dump v6：local ::1，DONE 另一个");
  run(&s, &root, &v, req, mkreq(req, 26, 0x301, 8, (uint8_t[12]){0}, 12), g);
  ok(g->n == 2 && msgs_in(g, 0) == 4, "GETROUTE dump 不分族：三条 v4 + 一条 v6");
  run(&s, &root, &v, req, mkreq(req, 34, 0x301, 9, (uint8_t[12]){0}, 12), g);
  ok(g->n == 1 && msgs_in(g, 0) == 6, "GETRULE 不分族：v4 三条、v6 两条、DONE 一个数据报");
  /* 没有 IPv6 的内核：要 v6 的照「不分族」、规则 EAFNOSUPPORT */
  v = env_ns(ns, 0);
  run(&s, &root, &v, req, mkreq(req, 22, 0x301, 10, (uint8_t[8]){10}, 8), g);
  ok(g->n == 2 && msg_at(g, 0, 0)[16] == 2, "没有 IPv6：GETADDR dump v6 退回不分族（报 v4 的）");
  run(&s, &root, &v, req, mkreq(req, 34, 0x301, 11, (uint8_t[12]){10}, 12), g);
  ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EAFNOSUPPORT, "没有 IPv6：GETRULE v6 DONE EAFNOSUPPORT");
  /* lo 放下来：地址还在、广播那条路由没了 */
  uint8_t dn[16] = {0};
  dn[4] = 1, dn[12] = 1;
  run(&s, &root, &v, req, mkreq(req, 16, 1, 12, dn, 16), g);
  ok(g->n == 0 && !(ns->nlo & LR_NLO_UP) && (ns->nlo & LR_NLO_ADDR), "放下来（没要 ACK：不回）");
  v = env_ns(ns, 1);
  run(&s, &root, &v, req, mkreq(req, 26, 0x301, 13, (uint8_t[12]){0}, 12), g);
  ok(g->n == 2 && msgs_in(g, 0) == 2, "放下来之后：只剩 local 127.0.0.0/8 和 127.0.0.1（::1 也没了）");
  run(&s, &root, &v, req, mkreq(req, 18, 0x301, 14, ifi, 16), g);
  ok(!strcmp((const char *)attr(msg_at(g, 0, 0), 16, 6, NULL), "noqueue"), "起来过的 lo：qdisc noqueue");

  /* ── 坏的请求 ── */
  run(&s, &root, &v, req, mkreq(req, 18, 0x301, 15, NULL, 0), g);
  ok(g->n == 0, "dump 没有身子：不回");
  run(&s, &root, &v, req, mkreq(req, 18, 0x305, 16, NULL, 0), g);
  ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "没有身子、要 ACK：ACK 0");
  size_t L = mkreq(req, 18, 5, 17, ifi, 16);
  const uint32_t big = 100;
  memcpy(req, &big, 4);
  run(&s, &root, &v, req, L, g);
  ok(g->n == 0, "nlmsg_len 比数据报长：不回");
  run(&s, &root, &v, req, mkreq(req, 200, 5, 18, ifi, 16), g);
  ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EOPNOTSUPP, "种类 200 EOPNOTSUPP");
  run(&s, &u1000, &v, req, mkreq(req, 117, 1, 19, ifi, 16), g);
  ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EPERM, "降了权、种类 117（删的那一类）：先查权限 EPERM");
  run(&s, &root, &v, req, mkreq(req, 18, 4, 20, ifi, 16), g);
  ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "没有 NLM_F_REQUEST：只 ACK");
  /* 一个数据报两条 */
  {
    uint8_t r2[128];
    uint8_t i1[16] = {0}, i9[16] = {0};
    i1[4] = 1, i9[4] = 9;
    size_t l1 = mkreq(r2, 18, 5, 21, i1, 16);
    size_t l2 = mkreq(r2 + l1, 18, 5, 21, i9, 16);
    run(&s, &root, &v, r2, l1 + l2, g);
    ok(g->n == 3 && u16at(g->buf[0] + 4) == 16 && u32at(g->buf[1] + 16) == 0 && (int32_t)u32at(g->buf[2] + 16) == -ENODEV, "两条：网卡、ACK、ENODEV 三个数据报");
  }
  /* CAP_ACK / EXT_ACK / strict */
  s.flags = LR_NLF_CAP_ACK;
  uint8_t i7[16] = {0};
  i7[4] = 7;
  run(&s, &root, &v, req, mkreq(req, 18, 5, 22, i7, 16), g);
  ok(g->n == 1 && u32at(g->buf[0]) == 36 && u16at(g->buf[0] + 6) == 0x100, "CAP_ACK：错了也只带头");
  s.flags = LR_NLF_EXT_ACK | LR_NLF_STRICT;
  uint8_t bad[16] = {0};
  bad[8] = 1;
  run(&s, &root, &v, req, mkreq(req, 18, 0x301, 23, bad, 16), g);
  m = g->buf[0];
  ok(g->n == 1 && u16at(m + 4) == 3 && u16at(m + 6) == 0x202 && (int32_t)u32at(m + 16) == -EINVAL && !strcmp((const char *)m + 24, "Invalid values in header for link dump request"),
     "strict：link dump 头里有东西 → DONE -EINVAL 带那句话");
  run(&s, &root, &v, req, mkreq(req, 22, 0x301, 24, (uint8_t[8]){2, 8}, 8), g);
  ok(g->n == 1 && !strcmp((const char *)g->buf[0] + 24, "ipv4: Invalid values in header for address dump request"), "strict：address dump 那句话带 ipv4:");
  {
    size_t bl = 12;
    memset(body, 0, sizeof body);
    body[0] = 2;
    uint32_t tb = 254;
    addattr(body, &bl, 15, &tb, 4);
    run(&s, &root, &v, req, mkreq(req, 26, 0x301, 25, body, bl), g);
    ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -ENOENT && u16at(g->buf[0] + 6) == 0x222, "strict：只要 main（别的命名空间里没有这张表）ENOENT、DUMP_FILTERED");
  }
  s.flags = 0;

  /* ── 其他宿主最初那一个：lo + eth0、默认网关 ── */
  lr_nlsock_t t;
  lr_nl_init(&t, NULL, 3, &root, 9);
  lr_nl_autobind(&t, 800);
  lr_rtnl_env_t vi = env_initial(0);
  run(&t, &root, &vi, req, mkreq(req, 18, 0x301, 30, ifi, 16), g);
  ok(g->n == 2 && msgs_in(g, 0) == 2, "GETLINK dump：lo、eth0");
  m = msg_at(g, 0, 1);
  ok(m && u32at(m + 24) == 0x11043 && attr(m, 16, 1, &an) && an == 6 && attr(m, 16, 1, NULL)[0] == 0x52 && attr(m, 16, 2, NULL)[0] == 0xff, "eth0：LOWER_UP、MAC、广播 ff");
  ok(m && *attr(m, 16, 16, NULL) == 6, "eth0：operstate UP");
  run(&t, &root, &vi, req, mkreq(req, 22, 0x301, 31, (uint8_t[8]){0}, 8), g);
  m = msg_at(g, 0, 1);
  ok(g->n == 2 && msgs_in(g, 0) == 2 && m && m[17] == 24 && m[19] == 0 && attr(m, 8, 4, NULL) && attr(m, 8, 4, NULL)[3] == 255, "eth0 的地址：/24、scope 0、广播 10.0.2.255");
  run(&t, &root, &vi, req, mkreq(req, 26, 0x301, 32, (uint8_t[12]){2}, 12), g);
  ok(g->n == 2 && msgs_in(g, 0) == 7, "路由：main 两条（默认、网段）+ local 五条");
  m = msg_at(g, 0, 0);
  ok(m && m[16 + 4] == 254 && m[17] == 0 && attr(m, 12, 5, NULL) && attr(m, 12, 5, NULL)[3] == 2, "第一条：默认路由 via 10.0.2.2");
  m = msg_at(g, 0, 2);
  ok(m && m[16 + 4] == 255 && attr(m, 12, 1, NULL)[0] == 10 && attr(m, 12, 1, NULL)[3] == 15, "local 表从 10.0.2.15 起（照地址排）");
  m = msg_at(g, 0, 6);
  ok(m && attr(m, 12, 1, NULL)[0] == 127 && attr(m, 12, 1, NULL)[3] == 255 && m[16 + 7] == 3, "最后一条：broadcast 127.255.255.255");
  /* route get */
  {
    size_t bl = 12;
    memset(body, 0, sizeof body);
    body[0] = 2, body[1] = 32;
    uint8_t dst[4] = {8, 8, 8, 8};
    addattr(body, &bl, 1, dst, 4);
    vi.uid = 1234;
    run(&t, &root, &vi, req, mkreq(req, 26, 1, 33, body, bl), g);
    m = g->buf[0];
    ok(g->n == 1 && u16at(m + 4) == 24 && m[16 + 7] == 1 && attr(m, 12, 5, NULL) && attr(m, 12, 5, NULL)[3] == 2 && u32at(attr(m, 12, 4, NULL)) == 2 &&
           u32at(attr(m, 12, 25, NULL)) == 1234,
       "route get 8.8.8.8：via 10.0.2.2 dev eth0、RTA_UID 是问的那个");
    bl = 12;
    dst[0] = 10, dst[1] = 0, dst[2] = 2, dst[3] = 15;
    memset(body + 12, 0, 16);
    addattr(body, &bl, 1, dst, 4);
    run(&t, &root, &vi, req, mkreq(req, 26, 1, 34, body, bl), g);
    m = g->buf[0];
    ok(g->n == 1 && m[16 + 7] == 2 && u32at(attr(m, 12, 4, NULL)) == 1 && attr(m, 12, 7, NULL)[3] == 15 && (u32at(m + 24) & 0x80000000u),
       "route get 10.0.2.15：local、出口 lo、源地址就是它");
    bl = 12;
    dst[3] = 9;
    memset(body + 12, 0, 16);
    addattr(body, &bl, 1, dst, 4);
    run(&t, &root, &vi, req, mkreq(req, 26, 1, 35, body, bl), g);
    m = g->buf[0];
    ok(g->n == 1 && m[16 + 7] == 1 && !attr(m, 12, 5, NULL) && u32at(attr(m, 12, 4, NULL)) == 2, "route get 10.0.2.9：直连、不经网关");
  }
  run(&t, &root, &vi, req, mkreq(req, 16, 5, 36, up, 16), g);
  ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "最初那一个：lo 本来就起着，再起一次 ACK 0（没改）");
  run(&t, &root, &vi, req, mkreq(req, 16, 5, 37, dn, 16), g);
  ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EPERM, "最初那一个：放下来 EPERM（App 的网改不了）");
  {
    size_t bl = 16;
    memset(body, 0, sizeof body);
    addattr(body, &bl, 3, "d0", 3);
    run(&t, &root, &vi, req, mkreq(req, 16, 0x605, 38, body, bl), g);
    ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EOPNOTSUPP, "建网卡 EOPNOTSUPP");
    run(&t, &root, &vi, req, mkreq(req, 16, 5, 39, body, bl), g);
    ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -ENODEV, "没有 NLM_F_CREATE、没有那块：ENODEV");
    bl = 16;
    memset(body, 0, sizeof body);
    body[4] = 1;
    uint32_t mtu = 1500;
    addattr(body, &bl, 4, &mtu, 4);
    run(&t, &root, &vi, req, mkreq(req, 16, 5, 40, body, bl), g);
    ok(g->n == 1 && (int32_t)u32at(g->buf[0] + 16) == -EOPNOTSUPP, "改 MTU：EOPNOTSUPP（不做）");
  }

  /* ── 网卡多的时候（移动设备上常有二三十块）：dump 照内核 NLMSG_GOODSIZE 切成几个数据报，消息不跨数据报 ——
        原来整个 dump 一个数据报，过了 8 KB；musl 的 getifaddrs 拿 8 KB 的缓冲收、被截断以后空转（npm 一启动就卡） ── */
  {
    lr_rtnl_env_t many;
    memset(&many, 0, sizeof many);
    for (int i = 0; i < 30; i++) {
      lr_netif_t f = {"", i + 1, 0x1043, 1500, 1, 1000, 0, 0, {0x52, 0x54, 0, 0, 0, (uint8_t)i}, 6, 0, 0, 0, 0, -1, {0}, 0};
      snprintf(f.name, sizeof f.name, "rmnet_data%d", i);
      many.ifs[i] = f;
    }
    many.n = 30;
    many.page = 4096;
    lr_nlsock_t mq;
    lr_nl_init(&mq, NULL, 3, &root, 30);
    lr_nl_autobind(&mq, 900);
    run(&mq, &root, &many, req, mkreq(req, 18, 0x301, 60, ifi, 16), g);
    int links = 0, whole = 1, small = 1, done = 0;
    for (int d = 0; d < g->n; d++) {
      size_t off = 0;
      if (g->len[d] > lr_nl_goodsize(4096)) small = 0;
      while (off + 16 <= g->len[d]) {
        const uint32_t ml = u32at(g->buf[d] + off);
        if (ml < 16 || off + ml > g->len[d]) break;
        if (u16at(g->buf[d] + off + 4) == 16) links++;
        if (u16at(g->buf[d] + off + 4) == 3) done++;
        off += (ml + 3) & ~3u;
      }
      if (off != g->len[d]) whole = 0;
    }
    ok(g->n >= 4 && links == 30 && done == 1 && whole && small, "30 块网卡的 GETLINK dump：切成几个数据报、每个不过 NLMSG_GOODSIZE（3776）、消息都是整的、30 条一条不少");
    ok(lr_nl_goodsize(4096) == 3776 && lr_nl_goodsize(16384) == 7872 && lr_nl_goodsize(0) == 3776, "NLMSG_GOODSIZE：4 KB 页 3776、16 KB 页 7872");
    /* 一条比上限还大的：单独一个数据报 */
    uint8_t big[6000];
    memset(big, 0, sizeof big);
    const uint32_t l1 = 5000, l2 = 100;
    memcpy(big, &l1, 4);
    memcpy(big + 5000, &l2, 4);
    memset(g, 0, sizeof *g);
    lr_nl_emit_split(emit, g, big, 5100, 3776);
    ok(g->n == 2 && g->len[0] == 5000 && g->len[1] == 100, "一条比上限还大的单独一个数据报");
    lr_nl_release(&mq);
  }

  /* dummy, bridge, IFLA_MASTER, IPv6 addr/route, and multicast delivery in a child netns */
  {
    lr_nsobj_t *nns = lr_nsobj_new(LR_NS_NET, NULL, NULL);
    lr_nlsock_t nq;
    lr_nl_init(&nq, nns, 3, &root, 901);
    got_t *ev = calloc(1, sizeof *ev);
    lr_nl_set_events(&nq, emit, ev);
    uint8_t nlsa[12] = {16, 0, 0, 0};
    uint32_t grps = (1u << 8) | (1u << 10); /* RTNLGRP_IPV6_IFADDR (9) | RTNLGRP_IPV6_ROUTE (11) */
    memcpy(nlsa + 8, &grps, 4);
    ok(lr_nl_bind(&nq, nlsa, sizeof nlsa, 901) == 0, "bind child netns socket to IPv6 multicast groups");
    lr_rtnl_env_t nv;
    memset(&nv, 0, sizeof nv);
    nv.v6 = 1;
    nv.n = lr_netns_ifs(nns, nv.ifs, 64);

    /* Bring lo up */
    run(&nq, &root, &nv, req, mkreq(req, 16, 5, 100, up, 16), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "child netns lo up");
    nv = env_ns(nns, 1);

    /* Create dummy0 and bring it up */
    size_t bl = 16;
    memset(body, 0, sizeof body);
    body[8] = 1; /* IFF_UP */
    addattr(body, &bl, 3, "dummy0", 7);
    {
      uint8_t li[16] = {10, 0, 1, 0, 'd', 'u', 'm', 'm', 'y', 0, 0, 0};
      addattr(body, &bl, 18, li, 12);
    }
    run(&nq, &root, &nv, req, mkreq(req, 16, 0x605, 101, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "create and bring up dummy0");
    int d0_idx = lr_netcfg_index_of(nns, "dummy0");
    ok(d0_idx > 1, "dummy0 assigned ifindex > 1");
    nv = env_ns(nns, 1);

    /* Create br0 and bring it up */
    bl = 16;
    memset(body, 0, sizeof body);
    body[8] = 1;
    addattr(body, &bl, 3, "br0", 4);
    {
      uint8_t li[16] = {11, 0, 1, 0, 'b', 'r', 'i', 'd', 'g', 'e', 0, 0};
      addattr(body, &bl, 18, li, 12);
    }
    run(&nq, &root, &nv, req, mkreq(req, 16, 0x605, 102, body, bl), g);
    int br_idx = lr_netcfg_index_of(nns, "br0");
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0 && br_idx > 1, "create and bring up br0");
    nv = env_ns(nns, 1);

    /* Create veth pair vethA/vethB, bring both up, enslave vethA to br0 */
    long va = lr_netcfg_veth_add(nns, "vethA", "vethB", nns, NULL, NULL, 1500, 0, 0);
    int vb = lr_netcfg_index_of(nns, "vethB");
    lr_nlinkset_t up_how = {1, NULL, 0, NULL, NULL, 0, 0, 0};
    ok(va > 1 && vb > 1 && lr_netcfg_link_set(nns, (int)va, &up_how, 0, 0) == 0 &&
           lr_netcfg_link_set(nns, vb, &up_how, 0, 0) == 0,
       "create and bring up vethA/vethB");
    nv = env_ns(nns, 1);

    bl = 16;
    memset(body, 0, sizeof body);
    memcpy(body + 4, &va, 4);
    uint32_t mval = (uint32_t)br_idx;
    addattr(body, &bl, 10 /* IFLA_MASTER */, &mval, 4);
    run(&nq, &root, &nv, req, mkreq(req, 16, 5, 103, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "enslave vethA to br0 via IFLA_MASTER");
    nv = env_ns(nns, 1);

    /* GETLINK vethA reports IFLA_MASTER=br0; GETLINK br0 reports IFF_LOWER_UP */
    bl = 16;
    memset(body, 0, sizeof body);
    memcpy(body + 4, &va, 4);
    run(&nq, &root, &nv, req, mkreq(req, 18, 1, 104, body, bl), g);
    const uint8_t *ma = g->n == 1 ? attr(g->buf[0], 16, 10, NULL) : NULL;
    ok(ma && u32at(ma) == (uint32_t)br_idx, "GETLINK vethA reports IFLA_MASTER=br0");

    bl = 16;
    memset(body, 0, sizeof body);
    memcpy(body + 4, &br_idx, 4);
    run(&nq, &root, &nv, req, mkreq(req, 18, 1, 105, body, bl), g);
    ok(g->n == 1 && (u32at(g->buf[0] + 24) & 0x10000u) != 0, "GETLINK br0 reports IFF_LOWER_UP");

    /* Detach vethA via IFLA_MASTER=0 */
    bl = 16;
    memset(body, 0, sizeof body);
    memcpy(body + 4, &va, 4);
    mval = 0;
    addattr(body, &bl, 10, &mval, 4);
    run(&nq, &root, &nv, req, mkreq(req, 16, 5, 106, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "detach vethA via IFLA_MASTER=0");
    nv = env_ns(nns, 1);
    bl = 16;
    memset(body, 0, sizeof body);
    memcpy(body + 4, &br_idx, 4);
    run(&nq, &root, &nv, req, mkreq(req, 18, 1, 107, body, bl), g);
    ok(g->n == 1 && (u32at(g->buf[0] + 24) & 0x10000u) == 0, "br0 drops IFF_LOWER_UP after detach");

    /* Drain prior events before testing IPv6 multicast */
    lr_rtnl_deliver();
    memset(ev, 0, sizeof *ev);

    /* IPv6 NEWADDR fd00:1::1/64 on dummy0 */
    const uint8_t ip6[16] = {0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t pfx6[16] = {0xfd, 0, 0, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const uint8_t dst6[16] = {0xfd, 0, 0, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};
    bl = 8;
    memset(body, 0, sizeof body);
    body[0] = 10; /* AF_INET6 */
    body[1] = 64;
    memcpy(body + 4, &d0_idx, 4);
    addattr(body, &bl, 1 /* IFA_ADDRESS */, ip6, 16);
    run(&nq, &root, &nv, req, mkreq(req, 20, 0x605, 108, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "IPv6 RTM_NEWADDR fd00:1::1/64 on dummy0");

    /* Non-dump GETADDR and dump GETADDR */
    bl = 8;
    memset(body, 0, sizeof body);
    body[0] = 10;
    addattr(body, &bl, 1, ip6, 16);
    run(&nq, &root, &nv, req, mkreq(req, 22, 1, 109, body, bl), g);
    ok(g->n == 1 && u16at(g->buf[0] + 4) == 20 && !memcmp(attr(g->buf[0], 8, 1, NULL), ip6, 16),
       "IPv6 non-dump RTM_GETADDR finds fd00:1::1");

    memset(body, 0, 8);
    body[0] = 10;
    run(&nq, &root, &nv, req, mkreq(req, 22, 0x301, 110, body, 8), g);
    int found_a6 = 0;
    for (int d = 0; d < g->n; d++)
      for (int k = 0; k < msgs_in(g, d); k++) {
        const uint8_t *m = msg_at(g, d, k);
        if (u16at(m + 4) == 20 && m[16] == 10 && attr(m, 8, 1, NULL) && !memcmp(attr(m, 8, 1, NULL), ip6, 16))
          found_a6 = 1;
      }
    ok(found_a6, "IPv6 RTM_GETADDR dump includes fd00:1::1");

    /* IPv6 NEWROUTE fd00:aa::/64 via fd00:1::1 dev dummy0 and GETROUTE */
    bl = 12;
    memset(body, 0, sizeof body);
    body[0] = 10; body[1] = 64; body[4] = 254; body[5] = 4; body[6] = 0; body[7] = 1;
    addattr(body, &bl, 1 /* RTA_DST */, pfx6, 16);
    uint32_t oif32 = (uint32_t)d0_idx;
    addattr(body, &bl, 4 /* RTA_OIF */, &oif32, 4);
    run(&nq, &root, &nv, req, mkreq(req, 24, 0x605, 111, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "IPv6 RTM_NEWROUTE fd00:aa::/64 dev dummy0");

    bl = 12;
    memset(body, 0, sizeof body);
    body[0] = 10;
    addattr(body, &bl, 1, dst6, 16);
    run(&nq, &root, &nv, req, mkreq(req, 26, 1, 112, body, bl), g);
    ok(g->n == 1 && u16at(g->buf[0] + 4) == 24 && u32at(attr(g->buf[0], 12, 4, NULL)) == (uint32_t)d0_idx,
       "IPv6 RTM_GETROUTE resolves fd00:aa::9 via dummy0");

    /* Verify IPv6 multicast events fired for NEWADDR and NEWROUTE */
    lr_rtnl_deliver();
    int saw_ev_a6 = 0, saw_ev_r6 = 0;
    for (int d = 0; d < ev->n; d++) {
      const uint16_t mt = u16at(ev->buf[d] + 4);
      if (mt == 20 && ev->buf[d][16] == 10) saw_ev_a6 = 1;
      if (mt == 24 && ev->buf[d][16] == 10) saw_ev_r6 = 1;
    }
    ok(saw_ev_a6 && saw_ev_r6, "multicast events emitted for IPv6 NEWADDR and NEWROUTE");

    /* IPv6 DELROUTE and DELADDR */
    bl = 12;
    memset(body, 0, sizeof body);
    body[0] = 10; body[1] = 64; body[4] = 254;
    addattr(body, &bl, 1, pfx6, 16);
    addattr(body, &bl, 4, &oif32, 4);
    run(&nq, &root, &nv, req, mkreq(req, 25, 5, 113, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "IPv6 RTM_DELROUTE fd00:aa::/64");

    bl = 8;
    memset(body, 0, sizeof body);
    body[0] = 10; body[1] = 64;
    memcpy(body + 4, &d0_idx, 4);
    addattr(body, &bl, 1, ip6, 16);
    run(&nq, &root, &nv, req, mkreq(req, 21, 5, 114, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0, "IPv6 RTM_DELADDR fd00:1::1/64");

    /* Delete dummy0 */
    nv = env_ns(nns, 1);
    bl = 16;
    memset(body, 0, sizeof body);
    memcpy(body + 4, &d0_idx, 4);
    run(&nq, &root, &nv, req, mkreq(req, 17, 5, 115, body, bl), g);
    ok(g->n == 1 && u32at(g->buf[0] + 16) == 0 && lr_netcfg_index_of(nns, "dummy0") == 0,
       "RTM_DELLINK removes dummy0");

    free(ev);
    lr_nl_release(&nq);
    lr_nsobj_unref(nns);
  }

  lr_nsobj_unref(ns);
  lr_nsobj_unref(ns2);
  free(g);
  printf(fails ? "%d 条没过\n" : "全过\n", fails);
  return fails != 0;
}

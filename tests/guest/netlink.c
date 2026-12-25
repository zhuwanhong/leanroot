// rtnetlink：`ip a` / `ip link set lo up` / `ip route` 走的那一套，每一步在一个新的网络命名空间里（unshare -n）。
// socket 的种类和选项、bind / getsockname / connect（端口号：第一个是自己的进程号、撞了是负数）；RTM_GETLINK（dump、按号、按名字）、RTM_NEWLINK 把 lo 起来 / 放下来；
// RTM_GETADDR / RTM_GETROUTE / RTM_GETRULE / RTM_GETNEIGH 的 dump、`ip route get`；回答怎么分数据报、NLM_F_MULTI / DONE / ACK / 错误带不带原来那条；
// 坏的请求（太短、不认识的种类、没有 NLM_F_REQUEST、一个数据报两条）；NETLINK_EXT_ACK / GET_STRICT_CHK / CAP_ACK；降了权的 EPERM；
// MSG_PEEK|MSG_TRUNC、收缓冲小了 MSG_TRUNC、read / write；glibc 的 getifaddrs / if_nameindex；lo 起落跟 127.0.0.1 / ::1 能不能 bind 对得上。
// 只打不同内核版本都一致的东西：网卡的属性只挑稳的那几个（新内核多的那几个、AF_SPEC 的长短不打）；时间戳、引用计数不打。
// 用法：netlink <基目录>（得还不存在）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *E(long r) { return r >= 0 ? "ok" : strerror(errno); }
static int g_seq = 1000;
static unsigned g_port; /* 这个 socket 的端口号（回答里的 nlmsg_pid 应该是它） */

static int nl_open(void) { return socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE); }
static unsigned portid(int fd) {
  struct sockaddr_nl sa;
  socklen_t sl = sizeof sa;
  memset(&sa, 0, sizeof sa);
  if (getsockname(fd, (void *)&sa, &sl)) return 0;
  return sa.nl_pid;
}

static void hexs(char *o, const unsigned char *p, int n) {
  for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", p[i]);
  o[2 * n] = 0;
}
static const char *ip(int fam, const void *a, char *b) {
  if (!inet_ntop(fam, a, b, 64)) strcpy(b, "?");
  return b;
}
static struct rtattr *find(struct rtattr *a, int len, int type) {
  for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
    if ((a->rta_type & NLA_TYPE_MASK) == type) return a;
  return NULL;
}
static long u32at(struct rtattr *a, int len, int type) {
  struct rtattr *x = find(a, len, type);
  if (!x) return -1;
  if (RTA_PAYLOAD(x) == 1) return *(unsigned char *)RTA_DATA(x);
  if (RTA_PAYLOAD(x) == 2) return *(unsigned short *)RTA_DATA(x);
  return *(unsigned *)RTA_DATA(x);
}
static void order(char *o, struct rtattr *a, int len) { /* 属性的种类，照出现的顺序 */
  o[0] = 0;
  for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) sprintf(o + strlen(o), "%s%d", o[0] ? "," : "", a->rta_type);
}

static void show_link(struct nlmsghdr *h) {
  struct ifinfomsg *i = NLMSG_DATA(h);
  struct rtattr *a = IFLA_RTA(i);
  int l = IFLA_PAYLOAD(h);
  struct rtattr *nm = find(a, l, IFLA_IFNAME), *qd = find(a, l, IFLA_QDISC), *ad = find(a, l, IFLA_ADDRESS), *br = find(a, l, IFLA_BROADCAST);
  char ah[40] = "-", bh[40] = "-";
  if (ad) hexs(ah, RTA_DATA(ad), RTA_PAYLOAD(ad));
  if (br) hexs(bh, RTA_DATA(br), RTA_PAYLOAD(br));
  printf("    link fam=%d type=%d idx=%d flags=%#x change=%#x name=%s mtu=%ld qlen=%ld oper=%ld mode=%ld group=%ld promisc=%ld txq=%ld rxq=%ld carrier=%ld"
         " qdisc=%s addr=%s brd=%s minmtu=%ld maxmtu=%ld gsosegs=%ld gsosize=%ld protodown=%ld stats64=%d stats=%d map=%d\n",
         i->ifi_family, i->ifi_type, i->ifi_index, i->ifi_flags, i->ifi_change, nm ? (char *)RTA_DATA(nm) : "-", u32at(a, l, IFLA_MTU), u32at(a, l, IFLA_TXQLEN),
         u32at(a, l, IFLA_OPERSTATE), u32at(a, l, IFLA_LINKMODE), u32at(a, l, IFLA_GROUP), u32at(a, l, IFLA_PROMISCUITY), u32at(a, l, IFLA_NUM_TX_QUEUES),
         u32at(a, l, IFLA_NUM_RX_QUEUES), u32at(a, l, IFLA_CARRIER), qd ? (char *)RTA_DATA(qd) : "-", ah, bh, u32at(a, l, IFLA_MIN_MTU), u32at(a, l, IFLA_MAX_MTU),
         u32at(a, l, IFLA_GSO_MAX_SEGS), u32at(a, l, IFLA_GSO_MAX_SIZE), u32at(a, l, IFLA_PROTO_DOWN), find(a, l, IFLA_STATS64) != NULL,
         find(a, l, IFLA_STATS) != NULL, find(a, l, IFLA_MAP) != NULL);
}
static void show_addr(struct nlmsghdr *h) {
  struct ifaddrmsg *i = NLMSG_DATA(h);
  struct rtattr *a = IFA_RTA(i);
  int l = IFA_PAYLOAD(h);
  char o[200], b1[64] = "-", b2[64] = "-", b3[64] = "-";
  order(o, a, l);
  struct rtattr *x;
  if ((x = find(a, l, IFA_ADDRESS))) ip(i->ifa_family, RTA_DATA(x), b1);
  if ((x = find(a, l, IFA_LOCAL))) ip(i->ifa_family, RTA_DATA(x), b2);
  if ((x = find(a, l, IFA_BROADCAST))) ip(i->ifa_family, RTA_DATA(x), b3);
  struct rtattr *lb = find(a, l, IFA_LABEL), *ci = find(a, l, IFA_CACHEINFO);
  unsigned pref = 0, valid = 0;
  if (ci) {
    struct ifa_cacheinfo *c = RTA_DATA(ci);
    pref = c->ifa_prefered, valid = c->ifa_valid;
  }
  printf("    addr fam=%d plen=%d flags=%#x scope=%d idx=%d attrs=%s address=%s local=%s brd=%s label=%s aflags=%#lx pref=%#x valid=%#x proto=%ld\n", i->ifa_family,
         i->ifa_prefixlen, i->ifa_flags, i->ifa_scope, i->ifa_index, o, b1, b2, b3, lb ? (char *)RTA_DATA(lb) : "-", u32at(a, l, IFA_FLAGS), pref, valid,
         u32at(a, l, IFA_PROTO));
}
static void show_route(struct nlmsghdr *h, int rule) {
  struct rtmsg *i = NLMSG_DATA(h);
  struct rtattr *a = RTM_RTA(i);
  int l = RTM_PAYLOAD(h);
  char o[200], b1[64] = "-", b2[64] = "-";
  order(o, a, l);
  struct rtattr *x;
  if (rule) {
    printf("    rule fam=%d dst=%d src=%d tos=%d table=%d action=%d flags=%#x attrs=%s ftable=%ld prio=%ld proto=%ld suppress=%#lx\n", i->rtm_family, i->rtm_dst_len,
           i->rtm_src_len, i->rtm_tos, i->rtm_table, i->rtm_type, i->rtm_flags, o, u32at(a, l, FRA_TABLE), u32at(a, l, FRA_PRIORITY), u32at(a, l, FRA_PROTOCOL),
           u32at(a, l, FRA_SUPPRESS_PREFIXLEN));
    return;
  }
  if ((x = find(a, l, RTA_DST))) ip(i->rtm_family, RTA_DATA(x), b1);
  if ((x = find(a, l, RTA_PREFSRC))) ip(i->rtm_family, RTA_DATA(x), b2);
  printf("    route fam=%d dst=%d src=%d tos=%d table=%d proto=%d scope=%d type=%d flags=%#x attrs=%s rtable=%ld to=%s prefsrc=%s oif=%ld prio=%ld pref=%ld uid=%ld\n",
         i->rtm_family, i->rtm_dst_len, i->rtm_src_len, i->rtm_tos, i->rtm_table, i->rtm_protocol, i->rtm_scope, i->rtm_type, i->rtm_flags, o, u32at(a, l, RTA_TABLE),
         b1, b2, u32at(a, l, RTA_OIF), u32at(a, l, RTA_PRIORITY), u32at(a, l, RTA_PREF), u32at(a, l, RTA_UID));
}
static void show_tlv(unsigned char *p, int n) {
  for (struct nlattr *a = (void *)p; n >= (int)sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= n; n -= NLA_ALIGN(a->nla_len), a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
    if (a->nla_type == NLMSGERR_ATTR_MSG) printf(" msg=\"%s\"", (char *)(a + 1));
    else printf(" tlv%d", a->nla_type);
  }
}
/* 收到 EAGAIN 为止，一个数据报一行（消息一条一行） */
static void drain(int fd, int seq) {
  static unsigned char buf[65536];
  for (int k = 0; k < 16; k++) {
    struct sockaddr_nl sa;
    memset(&sa, 0x55, sizeof sa);
    struct iovec iov = {buf, sizeof buf};
    struct msghdr m = {&sa, sizeof sa, &iov, 1, NULL, 0, 0};
    int n = recvmsg(fd, &m, MSG_DONTWAIT);
    if (n < 0) {
      printf("  收 %s\n", strerror(errno));
      return;
    }
    int cnt = 0;
    for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, (unsigned)n - (unsigned)((unsigned char *)h - buf)); h = (void *)((char *)h + NLMSG_ALIGN(h->nlmsg_len))) cnt++;
    printf("  收 #%d：%d 条 namelen=%d fam=%d nlpid=%u groups=%u msgflags=%#x\n", k, cnt, m.msg_namelen, sa.nl_family, sa.nl_pid, sa.nl_groups, m.msg_flags);
    int left = n;
    for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
      printf("   type=%d flags=%#x seq=%s pid=%s", h->nlmsg_type, h->nlmsg_flags, (int)h->nlmsg_seq == seq ? "对" : "错", h->nlmsg_pid == g_port ? "对" : "错");
      if (h->nlmsg_type == NLMSG_DONE) {
        printf(" done=%d len=%d", *(int *)NLMSG_DATA(h), h->nlmsg_len);
        if (h->nlmsg_len > NLMSG_LENGTH(4)) show_tlv((unsigned char *)NLMSG_DATA(h) + 4, h->nlmsg_len - NLMSG_LENGTH(4));
        printf("\n");
      } else if (h->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = NLMSG_DATA(h);
        printf(" error=%d len=%d 原来那条 type=%d len=%d flags=%#x seq=%s", e->error, h->nlmsg_len, e->msg.nlmsg_type, e->msg.nlmsg_len, e->msg.nlmsg_flags,
               (int)e->msg.nlmsg_seq == seq ? "对" : "错");
        int rest = h->nlmsg_len - NLMSG_LENGTH(sizeof *e);
        if (rest > 0 && !(h->nlmsg_flags & NLM_F_CAPPED)) {
          char hx[300];
          int pl = (int)e->msg.nlmsg_len - NLMSG_HDRLEN;
          if (pl > rest) pl = rest;
          if (pl > 140) pl = 140;
          hexs(hx, (unsigned char *)(e + 1), pl < 0 ? 0 : pl);
          printf(" 带着=%s", hx);
          rest -= NLMSG_ALIGN(e->msg.nlmsg_len - NLMSG_HDRLEN);
        }
        if (rest > 0 && (h->nlmsg_flags & NLM_F_ACK_TLVS)) show_tlv((unsigned char *)h + h->nlmsg_len - rest, rest);
        printf("\n");
      } else {
        printf("\n");
        if (h->nlmsg_type == RTM_NEWLINK) show_link(h);
        else if (h->nlmsg_type == RTM_NEWADDR) show_addr(h);
        else if (h->nlmsg_type == RTM_NEWROUTE) show_route(h, 0);
        else if (h->nlmsg_type == RTM_NEWRULE) show_route(h, 1);
        else printf("    （%d）\n", h->nlmsg_type);
      }
    }
  }
}
/* 发一条：how 0 = sendto 带内核的地址，1 = send，2 = sendmsg，3 = write */
static int req_how(int fd, int how, int type, int flags, const void *body, int blen, const char *what) {
  unsigned char b[1024];
  memset(b, 0, sizeof b);
  struct nlmsghdr *h = (void *)b;
  h->nlmsg_len = NLMSG_LENGTH(blen);
  h->nlmsg_type = type;
  h->nlmsg_flags = flags;
  h->nlmsg_seq = ++g_seq;
  if (blen) memcpy(NLMSG_DATA(h), body, blen);
  struct sockaddr_nl k = {.nl_family = AF_NETLINK};
  long n;
  if (how == 1) n = send(fd, b, h->nlmsg_len, 0);
  else if (how == 2) {
    struct iovec iov = {b, h->nlmsg_len};
    struct msghdr m = {&k, sizeof k, &iov, 1, NULL, 0, 0};
    n = sendmsg(fd, &m, 0);
  } else if (how == 3) n = write(fd, b, h->nlmsg_len);
  else n = sendto(fd, b, h->nlmsg_len, 0, (void *)&k, sizeof k);
  const char *er = E(n);
  printf(" %s：发 %ld %s\n", what, n, n >= 0 ? "" : er);
  if (!g_port) g_port = portid(fd);
  drain(fd, g_seq);
  return 0;
}
static int req(int fd, int type, int flags, const void *body, int blen, const char *what) { return req_how(fd, 0, type, flags, body, blen, what); }
static void addattr(void *body, int *blen, int type, const void *d, int dl) {
  struct rtattr *a = (void *)((char *)body + NLMSG_ALIGN(*blen));
  a->rta_type = type;
  a->rta_len = RTA_LENGTH(dl);
  memcpy(RTA_DATA(a), d, dl);
  *blen = NLMSG_ALIGN(*blen) + RTA_ALIGN(a->rta_len);
}
static void lo_set(int fd, int up, int how, const char *what) {
  struct ifinfomsg i = {.ifi_index = 1, .ifi_flags = up ? IFF_UP : 0, .ifi_change = IFF_UP};
  req_how(fd, how, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &i, sizeof i, what);
}
static void dump_link(int fd, const char *what) {
  struct ifinfomsg i = {0};
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, what);
}
static void dump_addr(int fd, int fam, const char *what) {
  struct ifaddrmsg i = {.ifa_family = fam};
  req_how(fd, 1, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, what);
}
static void dump_route(int fd, int fam, const char *what) {
  struct rtmsg r = {.rtm_family = fam};
  req_how(fd, 2, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &r, sizeof r, what);
}

static int child(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    alarm(30);
    if (unshare(CLONE_NEWNET)) {
      printf("unshare: %s\n", strerror(errno));
      _exit(1);
    }
    g_port = 0;
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}

/* L1：socket 的种类和选项、端口号 */
static void s1(void) {
  int t6 = socket(AF_INET6, SOCK_DGRAM, 0);
  printf("L1 IPv6=%s\n", t6 >= 0 ? "有" : strerror(errno));
  const int ty[] = {SOCK_RAW, SOCK_DGRAM, SOCK_STREAM, SOCK_SEQPACKET, SOCK_RAW, SOCK_RAW | SOCK_NONBLOCK}, pr[] = {0, 0, 0, 0, 32, 0};
  for (int k = 0; k < 6; k++) {
    int f = socket(AF_NETLINK, ty[k], pr[k]);
    const char *er = E(f);
    int fl = f >= 0 ? fcntl(f, F_GETFL) & O_NONBLOCK : -1;
    printf("L1 socket(type=%#x proto=%d)=%s nonblock=%d\n", ty[k], pr[k], er, fl);
    if (f >= 0) close(f);
  }
  int fd = nl_open();
  int v = -1;
  socklen_t ol = sizeof v;
  const int so[] = {SO_TYPE, SO_PROTOCOL, SO_DOMAIN};
  for (int k = 0; k < 3; k++) {
    v = -1, ol = sizeof v;
    long r = getsockopt(fd, SOL_SOCKET, so[k], &v, &ol);
    printf("L1 SOL_SOCKET %d=%s %d\n", so[k], E(r), v);
  }
  for (int o = 1; o <= 13; o++) {
    v = -1, ol = sizeof v;
    long r = getsockopt(fd, SOL_NETLINK, o, &v, &ol);
    const char *er = E(r);
    printf("L1 getsockopt(SOL_NETLINK, %d)=%s v=%d len=%d\n", o, er, v, ol);
  }
  int one = 1;
  for (int o = 1; o <= 13; o++) {
    int f = nl_open();
    long r = setsockopt(f, SOL_NETLINK, o, &one, sizeof one);
    const char *er = E(r);
    v = -1, ol = sizeof v;
    long g = o == 1 || o == 2 ? getsockopt(f, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, &v, &ol) : getsockopt(f, SOL_NETLINK, o, &v, &ol);
    const char *eg = E(g);
    printf("L1 setsockopt(SOL_NETLINK, %d, 1)=%s 再读=%s v=%d len=%d\n", o, er, eg, v, ol);
    close(f);
  }
  {
    int f = nl_open();
    long r = setsockopt(f, SOL_NETLINK, NETLINK_EXT_ACK, &one, 2);
    printf("L1 setsockopt 太短=%s\n", E(r));
    close(f);
  }
  struct sockaddr_nl sa;
  socklen_t sl = sizeof sa;
  memset(&sa, 0, sizeof sa);
  long r = getsockname(fd, (void *)&sa, &sl);
  printf("L1 bind 之前 getsockname=%s fam=%d pid=%u groups=%u len=%d\n", E(r), sa.nl_family, sa.nl_pid, sa.nl_groups, sl);
  sl = sizeof sa;
  memset(&sa, 0x55, sizeof sa);
  r = getpeername(fd, (void *)&sa, &sl);
  printf("L1 getpeername=%s fam=%d pid=%u groups=%u len=%d\n", E(r), sa.nl_family, sa.nl_pid, sa.nl_groups, sl);
  memset(&sa, 0, sizeof sa);
  sa.nl_family = AF_NETLINK;
  r = bind(fd, (void *)&sa, 8);
  printf("L1 bind 地址太短=%s\n", E(r));
  sa.nl_family = AF_INET;
  r = bind(fd, (void *)&sa, sizeof sa);
  printf("L1 bind AF_INET=%s\n", E(r));
  sa.nl_family = AF_NETLINK;
  r = bind(fd, (void *)&sa, sizeof sa);
  printf("L1 bind 端口 0=%s\n", E(r));
  sl = sizeof sa;
  r = getsockname(fd, (void *)&sa, &sl);
  printf("L1 getsockname=%s 是自己的进程号=%d len=%d\n", E(r), sa.nl_pid == (unsigned)getpid(), sl);
  sa.nl_pid = 4242;
  r = bind(fd, (void *)&sa, sizeof sa);
  printf("L1 再 bind 别的号=%s\n", E(r));
  sa.nl_pid = getpid();
  r = bind(fd, (void *)&sa, sizeof sa);
  printf("L1 再 bind 同一个号=%s\n", E(r));
  int f2 = nl_open(), f3 = nl_open(), f4 = nl_open();
  struct sockaddr_nl s2 = {.nl_family = AF_NETLINK, .nl_pid = 4242};
  r = bind(f2, (void *)&s2, sizeof s2);
  printf("L1 bind 4242=%s\n", E(r));
  r = bind(f3, (void *)&s2, sizeof s2);
  printf("L1 再一个 bind 4242=%s\n", E(r));
  s2.nl_pid = getpid();
  r = bind(f3, (void *)&s2, sizeof s2);
  printf("L1 bind 自己的进程号（被占了）=%s\n", E(r));
  s2.nl_pid = 0;
  r = bind(f3, (void *)&s2, sizeof s2);
  sl = sizeof s2;
  getsockname(f3, (void *)&s2, &sl);
  printf("L1 bind 端口 0（自己的号被占了）=%s 负数=%d\n", E(r), (int)s2.nl_pid < 0);
  struct sockaddr_nl c = {.nl_family = AF_NETLINK, .nl_pid = 4242};
  r = connect(f4, (void *)&c, sizeof c);
  printf("L1 connect 4242=%s\n", E(r));
  sl = sizeof s2;
  memset(&s2, 0, sizeof s2);
  r = getpeername(f4, (void *)&s2, &sl);
  printf("L1 getpeername=%s pid=%u len=%d\n", E(r), s2.nl_pid, sl);
  sl = sizeof s2;
  r = getsockname(f4, (void *)&s2, &sl);
  printf("L1 connect 之后 getsockname=%s 绑上了=%d\n", E(r), s2.nl_pid != 0);
  c.nl_family = AF_UNSPEC;
  r = connect(f4, (void *)&c, sizeof c);
  sl = sizeof s2;
  getpeername(f4, (void *)&s2, &sl);
  printf("L1 connect AF_UNSPEC=%s 之后 peer=%u\n", E(r), s2.nl_pid);
  c.nl_family = AF_INET;
  r = connect(f4, (void *)&c, sizeof c);
  printf("L1 connect AF_INET=%s\n", E(r));
  int f5 = nl_open();
  struct sockaddr_nl g = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR};
  r = bind(f5, (void *)&g, sizeof g);
  sl = sizeof g;
  memset(&g, 0, sizeof g);
  getsockname(f5, (void *)&g, &sl);
  printf("L1 bind 带组=%s groups=%#x 是自己的进程号=%d\n", E(r), g.nl_groups, g.nl_pid == (unsigned)getpid());
  int grp = RTNLGRP_IPV4_ROUTE;
  r = setsockopt(f5, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, sizeof grp);
  unsigned mem[4] = {0};
  socklen_t ml = sizeof mem;
  long r2 = getsockopt(f5, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, mem, &ml);
  printf("L1 ADD_MEMBERSHIP=%s LIST=%s %#x len=%d\n", E(r), E(r2), mem[0], ml);
  grp = 0;
  r = setsockopt(f5, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, sizeof grp);
  printf("L1 ADD_MEMBERSHIP 0=%s\n", E(r));
  grp = RTNLGRP_LINK;
  r = setsockopt(f5, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &grp, sizeof grp);
  sl = sizeof g;
  getsockname(f5, (void *)&g, &sl);
  printf("L1 DROP_MEMBERSHIP=%s groups=%#x\n", E(r), g.nl_groups);
}

/* L2：RTM_GETLINK、把 lo 起来 */
static void s2(void) {
  int fd = nl_open();
  dump_link(fd, "L2 GETLINK dump");
  struct rtgenmsg g = {0};
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &g, sizeof g, "L2 GETLINK dump（rtgenmsg 一个字节）");
  struct ifinfomsg i = {0};
  req_how(fd, 1, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK, &i, sizeof i, "L2 GETLINK dump 要 ACK");
  i.ifi_index = 1;
  req_how(fd, 2, RTM_GETLINK, NLM_F_REQUEST, &i, sizeof i, "L2 GETLINK 1 号");
  i.ifi_index = 7;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &i, sizeof i, "L2 GETLINK 7 号");
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct ifinfomsg);
    addattr(b, &bl, IFLA_IFNAME, "lo", 3);
    req(fd, RTM_GETLINK, NLM_F_REQUEST, b, bl, "L2 GETLINK 名字 lo");
  }
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct ifinfomsg);
    addattr(b, &bl, IFLA_IFNAME, "eth9", 5);
    req(fd, RTM_GETLINK, NLM_F_REQUEST, b, bl, "L2 GETLINK 名字 eth9");
  }
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct ifinfomsg);
    unsigned m = RTEXT_FILTER_VF | RTEXT_FILTER_SKIP_STATS;
    addattr(b, &bl, IFLA_EXT_MASK, &m, 4);
    req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, b, bl, "L2 GETLINK dump 带 IFLA_EXT_MASK");
  }
  i.ifi_index = 0;
  req(fd, RTM_GETLINK, NLM_F_REQUEST, &i, sizeof i, "L2 GETLINK 没号没名字");
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &g, 1, "L2 GETLINK 太短");
  dump_addr(fd, AF_UNSPEC, "L2 GETADDR dump（lo 没起来）");
  dump_route(fd, AF_INET, "L2 GETROUTE dump v4（lo 没起来）");
  struct ifinfomsg bad = {.ifi_index = 9, .ifi_flags = IFF_UP, .ifi_change = IFF_UP};
  req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &bad, sizeof bad, "L2 NEWLINK 9 号");
  lo_set(fd, 1, 3, "L2 NEWLINK lo 起来（write 发的）");
  struct ifreq ifr;
  memset(&ifr, 0, sizeof ifr);
  strcpy(ifr.ifr_name, "lo");
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  long r = ioctl(s, SIOCGIFFLAGS, &ifr);
  printf("L2 之后 SIOCGIFFLAGS=%s %#x\n", E(r), ifr.ifr_flags & 0xffff);
  dump_link(fd, "L2 GETLINK dump（起来之后）");
  ifr.ifr_flags = 0;
  r = ioctl(s, SIOCSIFFLAGS, &ifr);
  printf("L2 SIOCSIFFLAGS 放下来=%s\n", E(r));
  i.ifi_index = 1;
  req(fd, RTM_GETLINK, NLM_F_REQUEST, &i, sizeof i, "L2 GETLINK 1 号（ioctl 放下来之后）");
}

/* L3：地址、路由、规则、邻居 */
static void s3(void) {
  int fd = nl_open();
  lo_set(fd, 1, 0, "L3 NEWLINK lo 起来");
  dump_addr(fd, AF_UNSPEC, "L3 GETADDR dump");
  dump_addr(fd, AF_INET, "L3 GETADDR dump v4");
  dump_addr(fd, AF_INET6, "L3 GETADDR dump v6");
  {
    struct ifaddrmsg a = {.ifa_family = AF_UNSPEC};
    req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_ACK, &a, sizeof a, "L3 GETADDR 不是 dump");
  }
  dump_route(fd, AF_INET, "L3 GETROUTE dump v4");
  dump_route(fd, AF_INET6, "L3 GETROUTE dump v6");
  dump_route(fd, AF_UNSPEC, "L3 GETROUTE dump 不分族");
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct rtmsg);
    struct rtmsg *x = (void *)b;
    x->rtm_family = AF_INET;
    x->rtm_dst_len = 32;
    unsigned d = htonl(0x7f000001);
    addattr(b, &bl, RTA_DST, &d, 4);
    req(fd, RTM_GETROUTE, NLM_F_REQUEST, b, bl, "L3 route get 127.0.0.1");
    d = htonl(0x7f0000fe);
    memset(b, 0, sizeof b);
    bl = sizeof(struct rtmsg);
    x->rtm_family = AF_INET;
    x->rtm_dst_len = 32;
    addattr(b, &bl, RTA_DST, &d, 4);
    req(fd, RTM_GETROUTE, NLM_F_REQUEST, b, bl, "L3 route get 127.0.0.254");
    d = htonl(0x08080808);
    memset(b, 0, sizeof b);
    bl = sizeof(struct rtmsg);
    x->rtm_family = AF_INET;
    x->rtm_dst_len = 32;
    addattr(b, &bl, RTA_DST, &d, 4);
    req(fd, RTM_GETROUTE, NLM_F_REQUEST, b, bl, "L3 route get 8.8.8.8");
  }
  struct fib_rule_hdr fr = {.family = AF_INET};
  req(fd, RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, &fr, sizeof fr, "L3 GETRULE dump v4");
  fr.family = AF_INET6;
  req(fd, RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, &fr, sizeof fr, "L3 GETRULE dump v6");
  struct ndmsg nd = {.ndm_family = AF_UNSPEC};
  req(fd, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, &nd, sizeof nd, "L3 GETNEIGH dump");
  lo_set(fd, 0, 1, "L3 NEWLINK lo 放下来");
  dump_link(fd, "L3 GETLINK dump（放下来之后）");
  dump_addr(fd, AF_UNSPEC, "L3 GETADDR dump（放下来之后）");
  dump_route(fd, AF_UNSPEC, "L3 GETROUTE dump（放下来之后）");
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct ifinfomsg);
    addattr(b, &bl, IFLA_IFNAME, "lo", 3);
    struct ifinfomsg *x = (void *)b;
    x->ifi_flags = IFF_UP | IFF_LOOPBACK;
    x->ifi_change = 0;
    req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, b, bl, "L3 NEWLINK 按名字、change=0");
  }
  dump_addr(fd, AF_UNSPEC, "L3 GETADDR dump（再起来）");
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct ifinfomsg);
    char li[64];
    memset(li, 0, sizeof li);
    struct rtattr *k = (void *)li;
    k->rta_type = IFLA_INFO_KIND;
    k->rta_len = RTA_LENGTH(6);
    memcpy(RTA_DATA(k), "dummy", 6);
    addattr(b, &bl, IFLA_IFNAME, "d0", 3);
    addattr(b, &bl, IFLA_LINKINFO, li, RTA_ALIGN(k->rta_len));
    req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, b, bl, "L3 NEWLINK 建 dummy");
  }
}

/* L4：坏的请求、EXT_ACK / STRICT / CAP_ACK */
static void s4(void) {
  int fd = nl_open();
  struct ifaddrmsg a = {0};
  struct ifinfomsg i = {0};
  req(fd, 99, NLM_F_REQUEST | NLM_F_ACK, &a, sizeof a, "L4 种类 99");
  req(fd, 200, NLM_F_REQUEST | NLM_F_ACK, &a, sizeof a, "L4 种类 200");
  req(fd, RTM_DELLINK + 100, NLM_F_REQUEST, &a, sizeof a, "L4 种类 117（不要 ACK）");
  req(fd, RTM_GETLINK, NLM_F_ACK, &i, sizeof i, "L4 没有 NLM_F_REQUEST");
  req(fd, NLMSG_NOOP, NLM_F_REQUEST | NLM_F_ACK, &i, sizeof i, "L4 NLMSG_NOOP");
  req(fd, NLMSG_DONE, NLM_F_REQUEST, &i, sizeof i, "L4 NLMSG_DONE 不要 ACK");
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, 0, "L4 GETLINK dump 没有身子");
  struct {
    const char *what;
    int sendlen, nlen;
  } bad[] = {{"L4 nlmsg_len 比数据报长", 40, 100}, {"L4 nlmsg_len 比头短", 32, 8}, {"L4 只有 10 个字节", 10, 32}};
  for (int k = 0; k < 3; k++) {
    unsigned char b[64];
    memset(b, 0, sizeof b);
    struct nlmsghdr *h = (void *)b;
    h->nlmsg_len = bad[k].nlen;
    h->nlmsg_type = RTM_GETLINK;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = ++g_seq;
    long n = send(fd, b, bad[k].sendlen, 0);
    printf(" %s：发 %ld\n", bad[k].what, n);
    drain(fd, g_seq);
  }
  {
    unsigned char b[256];
    memset(b, 0, sizeof b);
    struct nlmsghdr *h = (void *)b;
    h->nlmsg_len = NLMSG_LENGTH(sizeof i);
    h->nlmsg_type = RTM_GETLINK;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = ++g_seq;
    ((struct ifinfomsg *)NLMSG_DATA(h))->ifi_index = 1;
    struct nlmsghdr *h2 = (void *)(b + NLMSG_ALIGN(h->nlmsg_len));
    h2->nlmsg_len = NLMSG_LENGTH(sizeof i);
    h2->nlmsg_type = RTM_GETLINK;
    h2->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h2->nlmsg_seq = g_seq; /* 同一个号：两条的回答都算「对」 */
    ((struct ifinfomsg *)NLMSG_DATA(h2))->ifi_index = 9;
    long n = send(fd, b, NLMSG_ALIGN(h->nlmsg_len) + h2->nlmsg_len, 0);
    printf(" L4 一个数据报两条：发 %ld\n", n);
    drain(fd, g_seq);
  }
  int one = 1, zero = 0;
  setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof one);
  i.ifi_index = 7;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &i, sizeof i, "L4 CAP_ACK：GETLINK 7 号");
  i.ifi_index = 0;
  setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &zero, sizeof zero);
  setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one);
  i.ifi_index = 7;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &i, sizeof i, "L4 EXT_ACK：GETLINK 7 号");
  i.ifi_index = 0;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, "L4 EXT_ACK：GETLINK dump");
  setsockopt(fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &one, sizeof one);
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, "L4 STRICT：GETLINK dump");
  i.ifi_flags = 1;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, "L4 STRICT：GETLINK dump 头里有东西");
  i.ifi_flags = 0;
  i.ifi_index = 1;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, "L4 STRICT：GETLINK dump 带号");
  i.ifi_index = 0;
  struct rtgenmsg g = {0};
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &g, sizeof g, "L4 STRICT：GETLINK dump rtgenmsg");
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &a, sizeof a, "L4 STRICT：GETADDR dump");
  a.ifa_family = AF_INET;
  a.ifa_prefixlen = 8;
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &a, sizeof a, "L4 STRICT：GETADDR dump v4 头里有东西");
  a.ifa_prefixlen = 0;
  a.ifa_index = 1;
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &a, sizeof a, "L4 STRICT：GETADDR dump v4 带号");
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &g, sizeof g, "L4 STRICT：GETADDR dump 太短");
  struct rtmsg rt = {.rtm_family = AF_INET};
  req(fd, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof rt, "L4 STRICT：GETROUTE dump v4");
  rt.rtm_dst_len = 8;
  req(fd, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof rt, "L4 STRICT：GETROUTE dump v4 头里有东西");
  rt.rtm_dst_len = 0;
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct rtmsg);
    ((struct rtmsg *)b)->rtm_family = AF_INET;
    unsigned tb = RT_TABLE_MAIN;
    addattr(b, &bl, RTA_TABLE, &tb, 4);
    req(fd, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, b, bl, "L4 STRICT：GETROUTE dump v4 只要 main");
  }
}

/* L5：降了权 */
static void s5(void) {
  int fd = nl_open();
  struct ifinfomsg up = {.ifi_index = 1, .ifi_flags = IFF_UP, .ifi_change = IFF_UP}, i = {0};
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    if (setresuid(1000, 1000, 1000)) printf("setresuid: %s\n", strerror(errno));
    req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &up, sizeof up, "L5 1000 拿 root 开的 socket 把 lo 起来");
    int f2 = nl_open();
    g_port = portid(f2);
    req(f2, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &up, sizeof up, "L5 1000 自己开的");
    g_port = 0;
    req(f2, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &i, sizeof i, "L5 1000 GETLINK dump");
    struct ifinfomsg bad = {.ifi_index = 9, .ifi_flags = IFF_UP, .ifi_change = IFF_UP};
    req(f2, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &bad, sizeof bad, "L5 1000 NEWLINK 9 号");
    fflush(stdout);
    _exit(0);
  }
  waitpid(p, NULL, 0);
  req(fd, RTM_GETLINK, NLM_F_REQUEST, &up, sizeof up, "L5 root GETLINK 1 号（还是 down 的）");
}

/* L6：收的那几样 */
static void s6(void) {
  int fd = nl_open();
  struct ifinfomsg z = {0};
  unsigned char rq[64], b[64];
  struct nlmsghdr *h = (void *)rq;
  h->nlmsg_len = NLMSG_LENGTH(sizeof z);
  h->nlmsg_type = RTM_GETLINK;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = ++g_seq;
  memcpy(NLMSG_DATA(h), &z, sizeof z);
  struct pollfd pf = {fd, POLLIN, 0};
  int pr = poll(&pf, 1, 0);
  printf("L6 发之前 poll=%d revents=%#x\n", pr, pf.revents);
  long n = send(fd, rq, h->nlmsg_len, 0);
  pr = poll(&pf, 1, 0);
  printf("L6 send=%ld 之后 poll=%d revents=%#x\n", n, pr, pf.revents);
  n = recv(fd, b, sizeof b, MSG_PEEK | MSG_TRUNC);
  printf("L6 MSG_PEEK|MSG_TRUNC=%s 跟 PEEK 一个字节的长度一样=%d\n", E(n), n == recv(fd, b, 1, MSG_PEEK | MSG_TRUNC));
  struct iovec iov = {b, sizeof b};
  struct msghdr m = {0};
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  n = recvmsg(fd, &m, 0);
  printf("L6 缓冲 64 的 recvmsg=%ld msg_flags=%#x namelen=%d type=%d\n", n, m.msg_flags, m.msg_namelen, ((struct nlmsghdr *)b)->nlmsg_type);
  struct sockaddr_nl from;
  socklen_t fl = sizeof from;
  memset(&from, 0x55, sizeof from);
  n = recvfrom(fd, b, sizeof b, 0, (void *)&from, &fl);
  printf("L6 recvfrom=%ld type=%d from fam=%d pid=%u groups=%u len=%d\n", n, ((struct nlmsghdr *)b)->nlmsg_type, from.nl_family, from.nl_pid, from.nl_groups, fl);
  n = recv(fd, b, sizeof b, MSG_DONTWAIT);
  printf("L6 再收=%s\n", E(n));
  pr = poll(&pf, 1, 0);
  printf("L6 收完 poll=%d revents=%#x\n", pr, pf.revents);
  h->nlmsg_seq = ++g_seq;
  struct iovec wv[2] = {{rq, 8}, {rq + 8, h->nlmsg_len - 8}};
  n = writev(fd, wv, 2);
  printf("L6 writev=%ld\n", n);
  n = read(fd, b, 16);
  printf("L6 read 16=%ld type=%d\n", n, ((struct nlmsghdr *)b)->nlmsg_type);
  n = read(fd, b, sizeof b);
  printf("L6 read=%ld type=%d done=%d\n", n, ((struct nlmsghdr *)b)->nlmsg_type, *(int *)NLMSG_DATA((struct nlmsghdr *)b));
  fl = 4;
  memset(&from, 0x55, sizeof from);
  h->nlmsg_seq = ++g_seq;
  send(fd, rq, h->nlmsg_len, 0);
  n = recvfrom(fd, b, sizeof b, 0, (void *)&from, &fl);
  printf("L6 名字的缓冲 4 个字节：recvfrom=%ld len=%d fam=%d pid=%#x\n", n, fl, from.nl_family, from.nl_pid);
  n = recv(fd, b, sizeof b, 0);
  printf("L6 阻塞着收 DONE=%ld\n", n);
  /* 发给别的进程（nl_pid 不是 0）：要 CAP_NET_ADMIN（root 有）—— 没有那个号 ECONNREFUSED */
  struct sockaddr_nl other = {.nl_family = AF_NETLINK, .nl_pid = 77777};
  n = sendto(fd, rq, h->nlmsg_len, 0, (void *)&other, sizeof other);
  printf("L6 sendto 没有的号=%s\n", E(n));
  other.nl_pid = 0;
  n = sendto(fd, rq, h->nlmsg_len, 0, (void *)&other, 6);
  printf("L6 sendto 地址太短=%s\n", E(n));
  other.nl_family = AF_INET;
  n = sendto(fd, rq, h->nlmsg_len, 0, (void *)&other, sizeof other);
  printf("L6 sendto 地址族不对=%s\n", E(n));
}

/* L7：glibc 的 getifaddrs / if_nameindex */
static void ifaddrs_show(const char *what) {
  struct ifaddrs *ia;
  if (getifaddrs(&ia)) {
    printf("L7 %s getifaddrs=%s\n", what, strerror(errno));
    return;
  }
  for (struct ifaddrs *x = ia; x; x = x->ifa_next) {
    char b1[64] = "-", b2[64] = "-";
    int fam = x->ifa_addr ? x->ifa_addr->sa_family : -1;
    if (fam == AF_INET) {
      ip(AF_INET, &((struct sockaddr_in *)x->ifa_addr)->sin_addr, b1);
      if (x->ifa_netmask) ip(AF_INET, &((struct sockaddr_in *)x->ifa_netmask)->sin_addr, b2);
    } else if (fam == AF_INET6) {
      ip(AF_INET6, &((struct sockaddr_in6 *)x->ifa_addr)->sin6_addr, b1);
      if (x->ifa_netmask) ip(AF_INET6, &((struct sockaddr_in6 *)x->ifa_netmask)->sin6_addr, b2);
    }
    printf("L7 %s %s fam=%d flags=%#x addr=%s mask=%s\n", what, x->ifa_name, fam, x->ifa_flags, b1, b2);
  }
  freeifaddrs(ia);
  struct if_nameindex *ni = if_nameindex();
  for (struct if_nameindex *x = ni; x && x->if_index; x++) printf("L7 %s if_nameindex %u %s\n", what, x->if_index, x->if_name);
  if (ni) if_freenameindex(ni);
}
static void s7(void) {
  ifaddrs_show("没起来");
  int fd = nl_open();
  lo_set(fd, 1, 2, "L7 NEWLINK lo 起来（sendmsg 发的）");
  ifaddrs_show("起来之后");
}

/* L8：lo 的起落跟能不能 bind 127.0.0.1 / ::1 对得上 */
static const char *try_bind(int fam) {
  int s = socket(fam, SOCK_STREAM, 0);
  if (s < 0) return strerror(errno);
  long r;
  if (fam == AF_INET) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    r = bind(s, (void *)&a, sizeof a);
  } else {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    r = bind(s, (void *)&a, sizeof a);
  }
  const char *er = E(r);
  close(s);
  return er;
}
static void s8(void) {
  int fd = nl_open();
  const char *a = try_bind(AF_INET), *b = try_bind(AF_INET6);
  printf("L8 没起来 bind 127.0.0.1=%s ::1=%s\n", a, b);
  lo_set(fd, 1, 0, "L8 起来");
  a = try_bind(AF_INET), b = try_bind(AF_INET6);
  printf("L8 起来之后 bind 127.0.0.1=%s ::1=%s\n", a, b);
  lo_set(fd, 0, 0, "L8 放下来");
  a = try_bind(AF_INET), b = try_bind(AF_INET6);
  printf("L8 放下来之后 bind 127.0.0.1=%s ::1=%s\n", a, b);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  void (*steps[])(void) = {s1, s2, s3, s4, s5, s6, s7, s8};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  return 0;
}

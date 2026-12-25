// rtnetlink 剩下那几样（2026-11-22）：整个在新的网络命名空间里跑（A），孩子 B 再进一个。
// M ip monitor：订阅 LINK / IPV4_IFADDR / IPV4_ROUTE，lo 起来、加地址、加路由、删地址、lo 放下来各自发出来的事件（种类、族、地址 / 前缀、网卡号、路由的表 / 类型 / 来源 / 范围）；
// A 加在 lo 上的地址（10.9.0.1/24）：绑得上、连得上、同一个网段别的地址也算本机的（lo 上的网段整个是 local 路由）；删了以后绑不上；
// R 加的路由在 dump 里、route get 走它；V veth：建一对（事件）、一头挪进 B（按号）、两头各配地址起来、B 听着 A 连得上（两边看见的地址对得上、收发）；
// S ip -s：lo、veth 两头的收发包数有数、lo 收 = 发；6 ip -6 route get ::1（这台宿主没有 IPv6 的话是错误码 —— QEMU 那台量得到）；
// I ifconfig / busybox ip link set 走的 ioctl：改名、MTU、SIOCSIFADDR（老式分类的掩码、广播）、SIOCSIFNETMASK（事件：删了再加）、读回来；lo 上删了 127.0.0.1 再起来又挂上。
// 原来：此前这几样都没有（事件不发、加地址 / 路由 / 建网卡 EOPNOTSUPP、计数全 0、v6 的 route get EOPNOTSUPP）。判据不抄数：宿主上真 root 跑一趟当标准答案。用法：rtnl2 <基目录>
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int nl(unsigned groups) {
  int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  bind(s, (struct sockaddr *)&a, sizeof a);
  return s;
}
static void addattr(struct nlmsghdr *n, int type, const void *d, int len) {
  struct rtattr *r = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
  r->rta_type = type, r->rta_len = RTA_LENGTH(len);
  memcpy(RTA_DATA(r), d, len);
  n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(r->rta_len);
}
static struct rtattr *nest(struct nlmsghdr *n, int type) {
  struct rtattr *r = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
  r->rta_type = type, r->rta_len = RTA_LENGTH(0);
  n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(r->rta_len);
  return r;
}
static void nest_end(struct nlmsghdr *n, struct rtattr *r) { r->rta_len = (unsigned short)((char *)n + n->nlmsg_len - (char *)r); }
static int ack(int s, struct nlmsghdr *n) {
  n->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
  send(s, n, n->nlmsg_len, 0);
  char b[8192];
  ssize_t k = recv(s, b, sizeof b, 0);
  struct nlmsghdr *h = (struct nlmsghdr *)b;
  if (k > 0 && h->nlmsg_type == NLMSG_ERROR) return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
  return 999;
}
static const char *ER(int e) { return e == 0 ? "0" : e < 0 ? strerror(-e) : "?"; }
static void ev_print(struct nlmsghdr *h) {
  const int t = h->nlmsg_type;
  if (t == RTM_NEWLINK || t == RTM_DELLINK) {
    struct ifinfomsg *i = NLMSG_DATA(h);
    char nm[32] = "?";
    int l = IFLA_PAYLOAD(h);
    for (struct rtattr *a = IFLA_RTA(i); RTA_OK(a, l); a = RTA_NEXT(a, l))
      if (a->rta_type == IFLA_IFNAME) snprintf(nm, sizeof nm, "%s", (char *)RTA_DATA(a));
    printf(" [%s %s 号=%d flags=%x]", t == RTM_NEWLINK ? "NEWLINK" : "DELLINK", nm, i->ifi_index, i->ifi_flags);
  } else if (t == RTM_NEWADDR || t == RTM_DELADDR) {
    struct ifaddrmsg *i = NLMSG_DATA(h);
    char ad[64] = "?";
    int l = IFA_PAYLOAD(h);
    for (struct rtattr *a = IFA_RTA(i); RTA_OK(a, l); a = RTA_NEXT(a, l))
      if (a->rta_type == IFA_LOCAL || (a->rta_type == IFA_ADDRESS && !strcmp(ad, "?"))) inet_ntop(i->ifa_family, RTA_DATA(a), ad, sizeof ad);
    printf(" [%s 族=%d %s/%d 号=%d]", t == RTM_NEWADDR ? "NEWADDR" : "DELADDR", i->ifa_family, ad, i->ifa_prefixlen, i->ifa_index);
  } else if (t == RTM_NEWROUTE || t == RTM_DELROUTE) {
    struct rtmsg *r = NLMSG_DATA(h);
    char ad[64] = "-";
    int oif = 0, l = RTM_PAYLOAD(h);
    for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, l); a = RTA_NEXT(a, l)) {
      if (a->rta_type == RTA_DST) inet_ntop(r->rtm_family, RTA_DATA(a), ad, sizeof ad);
      if (a->rta_type == RTA_OIF) memcpy(&oif, RTA_DATA(a), 4);
    }
    printf(" [%s 族=%d %s/%d 表=%d 类型=%d 来源=%d 范围=%d 出口=%d]", t == RTM_NEWROUTE ? "NEWROUTE" : "DELROUTE", r->rtm_family, ad, r->rtm_dst_len, r->rtm_table, r->rtm_type,
           r->rtm_protocol, r->rtm_scope, oif);
  } else {
    printf(" [种类 %d]", t);
  }
}
static void drain(int s, const char *tag) {
  char b[65536];
  printf("%s:", tag);
  for (;;) {
    struct pollfd p = {s, POLLIN, 0};
    if (poll(&p, 1, 200) <= 0) break;
    ssize_t k = recv(s, b, sizeof b, 0);
    if (k <= 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)b; NLMSG_OK(h, (unsigned)k); h = NLMSG_NEXT(h, k)) ev_print(h);
  }
  printf("\n");
}
// 一条 dump，每条印出来
static void dump(int s, int type, int fam, const char *tag) {
  char buf[256];
  memset(buf, 0, sizeof buf);
  struct nlmsghdr *n = (struct nlmsghdr *)buf;
  n->nlmsg_len = NLMSG_LENGTH(type == RTM_GETLINK ? sizeof(struct ifinfomsg) : type == RTM_GETADDR ? sizeof(struct ifaddrmsg) : sizeof(struct rtmsg));
  n->nlmsg_type = type, n->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  ((unsigned char *)NLMSG_DATA(n))[0] = (unsigned char)fam;
  send(s, n, n->nlmsg_len, 0);
  char b[65536];
  printf("%s:", tag);
  for (int done = 0; !done;) {
    ssize_t k = recv(s, b, sizeof b, 0);
    if (k <= 0) break;
    for (struct nlmsghdr *h = (struct nlmsghdr *)b; NLMSG_OK(h, (unsigned)k); h = NLMSG_NEXT(h, k)) {
      if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
        done = 1;
        break;
      }
      if (type == RTM_GETROUTE && ((struct rtmsg *)NLMSG_DATA(h))->rtm_table != RT_TABLE_MAIN) continue;  // 只看 main 表
      ev_print(h);
    }
  }
  printf("\n");
}
static int link_flags(int s, int idx, int up) {
  char buf[512];
  memset(buf, 0, sizeof buf);
  struct nlmsghdr *n = (struct nlmsghdr *)buf;
  n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), n->nlmsg_type = RTM_NEWLINK;
  struct ifinfomsg *ii = NLMSG_DATA(n);
  ii->ifi_index = idx, ii->ifi_flags = up ? IFF_UP : 0, ii->ifi_change = IFF_UP;
  return ack(s, n);
}
static int addr_op(int s, int type, int idx, const char *a, int plen) {
  char buf[512];
  memset(buf, 0, sizeof buf);
  struct nlmsghdr *n = (struct nlmsghdr *)buf;
  n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)), n->nlmsg_type = type, n->nlmsg_flags = type == RTM_NEWADDR ? NLM_F_CREATE | NLM_F_EXCL : 0;
  struct ifaddrmsg *ia = NLMSG_DATA(n);
  ia->ifa_family = AF_INET, ia->ifa_prefixlen = (unsigned char)plen, ia->ifa_index = idx;
  struct in_addr x;
  inet_pton(AF_INET, a, &x);
  addattr(n, IFA_LOCAL, &x, 4), addattr(n, IFA_ADDRESS, &x, 4);
  return ack(s, n);
}
static int route_op(int s, int type, const char *dst, int dlen, int oif) {
  char buf[512];
  memset(buf, 0, sizeof buf);
  struct nlmsghdr *n = (struct nlmsghdr *)buf;
  n->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), n->nlmsg_type = type, n->nlmsg_flags = type == RTM_NEWROUTE ? NLM_F_CREATE | NLM_F_EXCL : 0;
  struct rtmsg *rm = NLMSG_DATA(n);
  rm->rtm_family = AF_INET, rm->rtm_dst_len = (unsigned char)dlen, rm->rtm_table = RT_TABLE_MAIN, rm->rtm_protocol = RTPROT_BOOT, rm->rtm_scope = RT_SCOPE_LINK,
  rm->rtm_type = RTN_UNICAST;
  struct in_addr d;
  inet_pton(AF_INET, dst, &d);
  addattr(n, RTA_DST, &d, 4);
  addattr(n, RTA_OIF, &oif, 4);
  return ack(s, n);
}
// route get：出口号、来源地址、类型
static void route_get(int s, int fam, const char *dst, const char *tag) {
  char buf[512];
  memset(buf, 0, sizeof buf);
  struct nlmsghdr *n = (struct nlmsghdr *)buf;
  n->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), n->nlmsg_type = RTM_GETROUTE, n->nlmsg_flags = NLM_F_REQUEST;
  struct rtmsg *rm = NLMSG_DATA(n);
  rm->rtm_family = (unsigned char)fam, rm->rtm_dst_len = fam == AF_INET ? 32 : 128;
  unsigned char d[16];
  inet_pton(fam, dst, d);
  addattr(n, RTA_DST, d, fam == AF_INET ? 4 : 16);
  send(s, n, n->nlmsg_len, 0);
  char b[8192];
  ssize_t k = recv(s, b, sizeof b, 0);
  struct nlmsghdr *h = (struct nlmsghdr *)b;
  if (k <= 0) {
    printf("%s 收不到\n", tag);
    return;
  }
  if (h->nlmsg_type == NLMSG_ERROR) {
    printf("%s 错=%s\n", tag, ER(((struct nlmsgerr *)NLMSG_DATA(h))->error));
    return;
  }
  struct rtmsg *r = NLMSG_DATA(h);
  char src[64] = "-";
  int oif = 0, l = RTM_PAYLOAD(h);
  for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, l); a = RTA_NEXT(a, l)) {
    if (a->rta_type == RTA_OIF) memcpy(&oif, RTA_DATA(a), 4);
    if (a->rta_type == RTA_PREFSRC) inet_ntop(fam, RTA_DATA(a), src, sizeof src);
  }
  printf("%s 类型=%d 表=%d 出口=%d 来源=%s\n", tag, r->rtm_type, r->rtm_table, oif, src);
}
// 网卡的收发包数（IFLA_STATS64）
static void stats(int s, int idx, unsigned long long *rxp, unsigned long long *txp) {
  char buf[256];
  memset(buf, 0, sizeof buf);
  struct nlmsghdr *n = (struct nlmsghdr *)buf;
  n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), n->nlmsg_type = RTM_GETLINK, n->nlmsg_flags = NLM_F_REQUEST;
  ((struct ifinfomsg *)NLMSG_DATA(n))->ifi_index = idx;
  send(s, n, n->nlmsg_len, 0);
  char b[16384];
  ssize_t k = recv(s, b, sizeof b, 0);
  *rxp = *txp = 0;
  struct nlmsghdr *h = (struct nlmsghdr *)b;
  if (k <= 0 || h->nlmsg_type != RTM_NEWLINK) return;
  int l = IFLA_PAYLOAD(h);
  for (struct rtattr *a = IFLA_RTA((struct ifinfomsg *)NLMSG_DATA(h)); RTA_OK(a, l); a = RTA_NEXT(a, l))
    if (a->rta_type == IFLA_STATS64) {
      struct rtnl_link_stats64 st;
      memcpy(&st, RTA_DATA(a), sizeof st);
      *rxp = st.rx_packets, *txp = st.tx_packets;
    }
}
static int tcp_lst(const char *a, int port) {
  const int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in x = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
  inet_pton(AF_INET, a, &x.sin_addr);
  if (bind(s, (struct sockaddr *)&x, sizeof x) || listen(s, 4)) {
    const int e = errno;
    close(s);
    errno = e;
    return -1;
  }
  return s;
}
static int tcp_conn(const char *a, int port) {
  const int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in x = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
  inet_pton(AF_INET, a, &x.sin_addr);
  if (connect(s, (struct sockaddr *)&x, sizeof x)) {
    const int e = errno;
    close(s);
    errno = e;
    return -1;
  }
  return s;
}
static const char *nm4(int fd, int peer, char *b, size_t n) {
  struct sockaddr_in x;
  socklen_t l = sizeof x;
  if ((peer ? getpeername : getsockname)(fd, (struct sockaddr *)&x, &l)) return strerror(errno);
  char a[32];
  inet_ntop(AF_INET, &x.sin_addr, a, sizeof a);
  snprintf(b, n, "%s:%s", a, ntohs(x.sin_port) >= 32768 ? "<临时>" : "端口");
  if (ntohs(x.sin_port) < 32768) snprintf(b, n, "%s:%d", a, ntohs(x.sin_port));
  return b;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  if (unshare(CLONE_NEWNET)) {
    printf("unshare=%s\n", strerror(errno));
    return 1;
  }
  const int mon = nl(RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE), c = nl(0);
  // M
  printf("M1 lo 起来=%s\n", ER(link_flags(c, 1, 1)));
  drain(mon, "M1 事件");
  printf("M2 lo 上加 10.9.0.1/24=%s\n", ER(addr_op(c, RTM_NEWADDR, 1, "10.9.0.1", 24)));
  drain(mon, "M2 事件");
  printf("M3 加路由 10.8.0.0/16 dev lo=%s\n", ER(route_op(c, RTM_NEWROUTE, "10.8.0.0", 16, 1)));
  drain(mon, "M3 事件");
  printf("M4 再加一遍同一个地址=%s\n", ER(addr_op(c, RTM_NEWADDR, 1, "10.9.0.1", 24)));
  dump(c, RTM_GETADDR, AF_INET, "M5 地址");
  dump(c, RTM_GETROUTE, AF_INET, "M5 main 表的路由");
  // A：用加上的地址
  int L = tcp_lst("10.9.0.1", 7000);
  printf("A1 绑 10.9.0.1:7000 监听=%s", L < 0 ? strerror(errno) : "0");
  const int k = L >= 0 ? tcp_conn("10.9.0.1", 7000) : -1;
  char b1[64], b2[64];
  printf(" 连=%s", k < 0 ? strerror(errno) : "0");
  const int acc = L >= 0 && k >= 0 ? accept(L, NULL, NULL) : -1;
  printf(" 连的那一头本地=%s 接进来的对面=%s\n", k >= 0 ? nm4(k, 0, b1, sizeof b1) : "-", acc >= 0 ? nm4(acc, 1, b2, sizeof b2) : "-");
  for (int i = 0; i < 5 && k >= 0 && acc >= 0; i++) {
    char x;
    if (write(k, "q", 1) != 1 || read(acc, &x, 1) != 1 || write(acc, "r", 1) != 1 || read(k, &x, 1) != 1) break;
  }
  if (k >= 0) close(k);
  if (acc >= 0) close(acc);
  if (L >= 0) close(L);
  const int L2 = tcp_lst("10.9.0.77", 7001);
  printf("A2 同一个网段别的地址 10.9.0.77 也绑得上=%s\n", L2 < 0 ? strerror(errno) : "0");
  if (L2 >= 0) close(L2);
  route_get(c, AF_INET, "10.8.1.1", "R1 route get 10.8.1.1");
  route_get(c, AF_INET, "10.9.0.5", "R2 route get 10.9.0.5");
  route_get(c, AF_INET, "10.7.0.1", "R3 route get 10.7.0.1（没路由）");
  // S lo 的计数
  unsigned long long rx, tx;
  stats(c, 1, &rx, &tx);
  printf("S1 lo 收的包有数=%s 收=发=%s\n", rx > 0 ? "yes" : "no", rx == tx ? "yes" : "no");
  printf("M6 删 10.9.0.1/24=%s\n", ER(addr_op(c, RTM_DELADDR, 1, "10.9.0.1", 24)));
  drain(mon, "M6 事件");
  const int L3 = tcp_lst("10.9.0.1", 7002);
  printf("A3 删了以后再绑 10.9.0.1=%s\n", L3 < 0 ? strerror(errno) : "0");
  if (L3 >= 0) close(L3);
  printf("M7 删路由 10.8.0.0/16=%s\n", ER(route_op(c, RTM_DELROUTE, "10.8.0.0", 16, 1)));
  drain(mon, "M7 事件");
  // V：veth
  int p[2], q[2];
  if (pipe(p) || pipe(q)) return 1;
  fflush(stdout);
  const pid_t kid = fork();
  if (kid == 0) {  // B
    close(p[1]), close(q[0]);
    if (unshare(CLONE_NEWNET)) _exit(3);
    char go;
    if (write(q[1], "r", 1) != 1 || read(p[0], &go, 1) != 1) _exit(3);  // 等 A 把 v1 挪过来
    const int cb = nl(0);
    const unsigned v1 = if_nametoindex("v1");
    const int e1 = link_flags(cb, 1, 1), e2 = addr_op(cb, RTM_NEWADDR, (int)v1, "10.1.0.2", 24), e3 = link_flags(cb, (int)v1, 1);  // 一条一条来（参数的求值次序不定）
    printf("V3 B 里看见 v1=%s 起 lo=%s 配 10.1.0.2/24=%s 起 v1=%s\n", v1 ? "yes" : "no", ER(e1), ER(e2), ER(e3));
    route_get(cb, AF_INET, "10.1.0.1", "V3 B route get 10.1.0.1");
    const int LB = tcp_lst("10.1.0.2", 5000);
    if (write(q[1], "l", 1) != 1) _exit(3);
    const int ab = LB >= 0 ? accept(LB, NULL, NULL) : -1;
    char bb[64], bc[64], x[8] = {0};
    const ssize_t got = ab >= 0 ? read(ab, x, 4) : -1;
    if (ab >= 0 && write(ab, "pong", 4) != 4) _exit(3);
    printf("V5 B 接进来：本地=%s 对面=%s 收到=%.*s\n", ab >= 0 ? nm4(ab, 0, bb, sizeof bb) : "-", ab >= 0 ? nm4(ab, 1, bc, sizeof bc) : "-", got > 0 ? (int)got : 0, x);
    usleep(100000);
    unsigned long long brx, btx;
    stats(cb, (int)v1, &brx, &btx);
    printf("V6 B 的 v1 收发包有数=%s\n", brx > 0 && btx > 0 ? "yes" : "no");
    fflush(stdout);
    if (write(q[1], "d", 1) != 1) _exit(3);  // 印完了：A 接着印
    if (read(p[0], &go, 1) < 0) _exit(3);   // 等 A 删掉 v0 再走
    printf("V8 B 里 v1 还在=%s\n", if_nametoindex("v1") ? "yes" : "no");
    fflush(stdout);
    _exit(0);
  }
  close(p[0]), close(q[1]);
  char go;
  if (read(q[0], &go, 1) != 1) return 1;
  {  // 建 v0 / v1
    char buf[512];
    memset(buf, 0, sizeof buf);
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), n->nlmsg_type = RTM_NEWLINK, n->nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    addattr(n, IFLA_IFNAME, "v0", 3);
    struct rtattr *li = nest(n, IFLA_LINKINFO);
    addattr(n, IFLA_INFO_KIND, "veth", 4);
    struct rtattr *dt = nest(n, IFLA_INFO_DATA);
    struct rtattr *pe = nest(n, VETH_INFO_PEER);
    n->nlmsg_len += sizeof(struct ifinfomsg);
    addattr(n, IFLA_IFNAME, "v1", 3);
    nest_end(n, pe), nest_end(n, dt), nest_end(n, li);
    printf("V1 建 veth v0 / v1=%s\n", ER(ack(c, n)));
  }
  drain(mon, "V1 事件");
  const unsigned v0 = if_nametoindex("v0"), v1 = if_nametoindex("v1");
  {  // v1 挪进 B
    char buf[512];
    memset(buf, 0, sizeof buf);
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), n->nlmsg_type = RTM_NEWLINK;
    ((struct ifinfomsg *)NLMSG_DATA(n))->ifi_index = (int)v1;
    uint32_t pid = (uint32_t)kid;
    addattr(n, IFLA_NET_NS_PID, &pid, 4);
    const int mr = ack(c, n);
    printf("V2 v1 挪进 B（按号）=%s A 里还看得见 v1=%s\n", ER(mr), if_nametoindex("v1") ? "yes" : "no");
  }
  drain(mon, "V2 事件");
  printf("V2 A 配 v0 10.1.0.1/24（还没起来）=%s\n", ER(addr_op(c, RTM_NEWADDR, (int)v0, "10.1.0.1", 24)));
  drain(mon, "V2 配了地址的事件");
  printf("V2 起 v0=%s\n", ER(link_flags(c, (int)v0, 1)));
  drain(mon, "V2 起来以后的事件");
  dump(c, RTM_GETROUTE, AF_INET, "V2 main 表的路由");
  if (write(p[1], "g", 1) != 1 || read(q[0], &go, 1) != 1) return 1;
  route_get(c, AF_INET, "10.1.0.2", "V4 A route get 10.1.0.2");
  const int ka = tcp_conn("10.1.0.2", 5000);
  const int kerr = errno;
  char ba[64], x[8] = {0};
  if (ka >= 0 && write(ka, "ping", 4) != 4) return 1;
  const ssize_t got = ka >= 0 ? read(ka, x, 4) : -1;
  if (read(q[0], &go, 1) != 1) return 1;  // B 印完了
  printf("V4 A 连 10.1.0.2:5000=%s 本地=%s 收到=%.*s\n", ka < 0 ? strerror(kerr) : "0", ka >= 0 ? nm4(ka, 0, ba, sizeof ba) : "-", got > 0 ? (int)got : 0, x);
  unsigned long long arx, atx;
  stats(c, (int)v0, &arx, &atx);
  printf("V6 A 的 v0 收发包有数=%s\n", arx > 0 && atx > 0 ? "yes" : "no");
  if (ka >= 0) close(ka);
  {  // 删 v0（一对一起没了）
    char buf[256];
    memset(buf, 0, sizeof buf);
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), n->nlmsg_type = RTM_DELLINK;
    ((struct ifinfomsg *)NLMSG_DATA(n))->ifi_index = (int)v0;
    printf("V7 A 删 v0=%s\n", ER(ack(c, n)));
  }
  drain(mon, "V7 事件");
  if (write(p[1], "q", 1) != 1) return 1;
  waitpid(kid, NULL, 0);
  // 6：ip -6 route get ::1
  route_get(c, AF_INET6, "::1", "X1 ip -6 route get ::1");
  printf("M8 lo 放下来=%s\n", ER(link_flags(c, 1, 0)));
  drain(mon, "M8 事件");
  {  // I：ioctl 那条路
    char buf[512];
    memset(buf, 0, sizeof buf);
    struct nlmsghdr *n = (struct nlmsghdr *)buf;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), n->nlmsg_type = RTM_NEWLINK, n->nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    addattr(n, IFLA_IFNAME, "i0", 3);
    struct rtattr *li = nest(n, IFLA_LINKINFO);
    addattr(n, IFLA_INFO_KIND, "veth", 4);
    struct rtattr *dt = nest(n, IFLA_INFO_DATA);
    struct rtattr *pe = nest(n, VETH_INFO_PEER);
    n->nlmsg_len += sizeof(struct ifinfomsg);
    addattr(n, IFLA_IFNAME, "i1", 3);
    nest_end(n, pe), nest_end(n, dt), nest_end(n, li);
    printf("I1 建 veth i0 / i1=%s\n", ER(ack(c, n)));
    drain(mon, "I1 事件");
    const int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, "i1"), strcpy(r.ifr_newname, "j1");
    printf("I2 SIOCSIFNAME i1→j1=%s", ioctl(s, SIOCSIFNAME, &r) ? strerror(errno) : "0");
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, "j1");
    r.ifr_mtu = 9000;
    printf(" SIOCSIFMTU 9000=%s", ioctl(s, SIOCSIFMTU, &r) ? strerror(errno) : "0");
    r.ifr_mtu = 0;
    printf(" 读回来=%d", ioctl(s, SIOCGIFMTU, &r) ? -1 : r.ifr_mtu);
    r.ifr_mtu = 20;
    printf(" 太小的 20=%s\n", ioctl(s, SIOCSIFMTU, &r) ? strerror(errno) : "0");
    drain(mon, "I2 事件");
    struct sockaddr_in *sin = (struct sockaddr_in *)&r.ifr_addr;
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, "j1");
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, "10.4.0.1", &sin->sin_addr);
    printf("I3 SIOCSIFADDR 10.4.0.1=%s", ioctl(s, SIOCSIFADDR, &r) ? strerror(errno) : "0");
    char a1[32] = "-", a2[32] = "-";
    if (!ioctl(s, SIOCGIFNETMASK, &r)) inet_ntop(AF_INET, &sin->sin_addr, a1, sizeof a1);
    if (!ioctl(s, SIOCGIFBRDADDR, &r)) inet_ntop(AF_INET, &((struct sockaddr_in *)&r.ifr_broadaddr)->sin_addr, a2, sizeof a2);
    printf(" 掩码=%s 广播=%s\n", a1, a2);
    drain(mon, "I3 事件");
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, "j1");
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, "255.255.0.0", &sin->sin_addr);
    printf("I4 SIOCSIFNETMASK 255.255.0.0=%s", ioctl(s, SIOCSIFNETMASK, &r) ? strerror(errno) : "0");
    inet_pton(AF_INET, "255.0.255.0", &sin->sin_addr);
    printf(" 不连续的=%s", ioctl(s, SIOCSIFNETMASK, &r) ? strerror(errno) : "0");
    strcpy(a2, "-");
    if (!ioctl(s, SIOCGIFBRDADDR, &r)) inet_ntop(AF_INET, &((struct sockaddr_in *)&r.ifr_broadaddr)->sin_addr, a2, sizeof a2);
    printf(" 广播=%s\n", a2);
    drain(mon, "I4 事件");
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, "nosuch");
    printf("I5 没有的网卡 SIOCSIFMTU=%s\n", ioctl(s, SIOCSIFMTU, &r) ? strerror(errno) : "0");
    close(s);
    printf("I6 lo 上删 127.0.0.1/8=%s\n", ER(addr_op(c, RTM_DELADDR, 1, "127.0.0.1", 8)));
    drain(mon, "I6 事件");
    printf("I7 lo 再起来=%s\n", ER(link_flags(c, 1, 1)));
    drain(mon, "I7 事件");
    dump(c, RTM_GETADDR, AF_INET, "I7 地址");
  }
  printf("完\n");
  return 0;
}

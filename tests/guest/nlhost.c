// rtnetlink 在最外面那一层：安卓 11 起 App 的 netlink 被 SELinux 挡（bind、RTM_GETLINK 都 EACCES —— getifaddrs、`ip a`、
// node 的 os.networkInterfaces 全挂），leanroot 那时候换成自己答：网卡照宿主的 ioctl 现拼、别的请求转给宿主。这一份在宿主上真 root 跑当标准答案，
// leanroot 里（PROOT_NETLINK=emulate：测试机不挡，硬让它换）逐行比。不进新的网络命名空间 —— 看的就是这台机器自己的网卡。
// 只打两边都该一样的：网卡的号、名字、种类、flags、MTU、队列长度、状态、硬件地址；地址和路由（转给宿主的）原样；glibc 的 getifaddrs、if_nameindex；号。
// 不打：计数、qdisc、时间戳、邻居（ARP 表会自己变）。
// 用法：nlhost <基目录>（得还不存在）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_seq = 2000;
static unsigned g_port;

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
  return *(unsigned *)RTA_DATA(x);
}
static void order(char *o, struct rtattr *a, int len) {
  o[0] = 0;
  for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) sprintf(o + strlen(o), "%s%d", o[0] ? "," : "", a->rta_type);
}
static void show(struct nlmsghdr *h) {
  char b1[64] = "-", b2[64] = "-", b3[64] = "-", o[200];
  if (h->nlmsg_type == RTM_NEWLINK) {
    struct ifinfomsg *i = NLMSG_DATA(h);
    struct rtattr *a = IFLA_RTA(i), *x;
    int l = IFLA_PAYLOAD(h);
    struct rtattr *nm = find(a, l, IFLA_IFNAME);
    if ((x = find(a, l, IFLA_ADDRESS))) hexs(b1, RTA_DATA(x), RTA_PAYLOAD(x));
    if ((x = find(a, l, IFLA_BROADCAST))) hexs(b2, RTA_DATA(x), RTA_PAYLOAD(x));
    printf("    link idx=%d type=%d flags=%#x name=%s mtu=%ld qlen=%ld oper=%ld addr=%s brd=%s\n", i->ifi_index, i->ifi_type, i->ifi_flags, nm ? (char *)RTA_DATA(nm) : "-",
           u32at(a, l, IFLA_MTU), u32at(a, l, IFLA_TXQLEN), u32at(a, l, IFLA_OPERSTATE), b1, b2);
  } else if (h->nlmsg_type == RTM_NEWADDR) {
    struct ifaddrmsg *i = NLMSG_DATA(h);
    struct rtattr *a = IFA_RTA(i), *x;
    int l = IFA_PAYLOAD(h);
    order(o, a, l);
    if ((x = find(a, l, IFA_ADDRESS))) ip(i->ifa_family, RTA_DATA(x), b1);
    if ((x = find(a, l, IFA_LOCAL))) ip(i->ifa_family, RTA_DATA(x), b2);
    if ((x = find(a, l, IFA_BROADCAST))) ip(i->ifa_family, RTA_DATA(x), b3);
    struct rtattr *lb = find(a, l, IFA_LABEL);
    printf("    addr fam=%d plen=%d flags=%#x scope=%d idx=%d attrs=%s address=%s local=%s brd=%s label=%s\n", i->ifa_family, i->ifa_prefixlen, i->ifa_flags, i->ifa_scope,
           i->ifa_index, o, b1, b2, b3, lb ? (char *)RTA_DATA(lb) : "-");
  } else if (h->nlmsg_type == RTM_NEWROUTE) {
    struct rtmsg *i = NLMSG_DATA(h);
    struct rtattr *a = RTM_RTA(i), *x;
    int l = RTM_PAYLOAD(h);
    order(o, a, l);
    if ((x = find(a, l, RTA_DST))) ip(i->rtm_family, RTA_DATA(x), b1);
    if ((x = find(a, l, RTA_PREFSRC))) ip(i->rtm_family, RTA_DATA(x), b2);
    if ((x = find(a, l, RTA_GATEWAY))) ip(i->rtm_family, RTA_DATA(x), b3);
    printf("    route fam=%d dst=%s/%d table=%ld proto=%d scope=%d type=%d attrs=%s prefsrc=%s via=%s oif=%ld\n", i->rtm_family, b1, i->rtm_dst_len, u32at(a, l, RTA_TABLE),
           i->rtm_protocol, i->rtm_scope, i->rtm_type, o, b2, b3, u32at(a, l, RTA_OIF));
  } else if (h->nlmsg_type == NLMSG_DONE) {
    printf("    done %d\n", *(int *)NLMSG_DATA(h));
  } else if (h->nlmsg_type == NLMSG_ERROR) {
    struct nlmsgerr *e = NLMSG_DATA(h);
    printf("    error %d len=%d 原来那条 type=%d flags=%#x\n", e->error, h->nlmsg_len, e->msg.nlmsg_type, e->msg.nlmsg_flags);
  } else {
    printf("    （%d）\n", h->nlmsg_type);
  }
}
static void drain(int fd, int seq) {
  static unsigned char buf[65536];
  for (int k = 0; k < 64; k++) {
    struct sockaddr_nl sa;
    memset(&sa, 0x55, sizeof sa);
    struct iovec iov = {buf, sizeof buf};
    struct msghdr m = {&sa, sizeof sa, &iov, 1, NULL, 0, 0};
    int n = recvmsg(fd, &m, MSG_DONTWAIT);
    if (n < 0) {
      printf("  收 %s\n", strerror(errno));
      return;
    }
    int cnt = 0, left = n;
    for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) cnt++;
    printf("  收 #%d：%d 条 namelen=%d fam=%d nlpid=%u\n", k, cnt, m.msg_namelen, sa.nl_family, sa.nl_pid);
    left = n;
    for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
      printf("   type=%d flags=%#x seq=%s pid=%s\n", h->nlmsg_type, h->nlmsg_flags, (int)h->nlmsg_seq == seq ? "对" : "错", h->nlmsg_pid == g_port ? "对" : "错");
      show(h);
    }
  }
}
static void req(int fd, int type, int flags, const void *body, int blen, const char *what) {
  unsigned char b[512];
  memset(b, 0, sizeof b);
  struct nlmsghdr *h = (void *)b;
  h->nlmsg_len = NLMSG_LENGTH(blen);
  h->nlmsg_type = type;
  h->nlmsg_flags = flags;
  h->nlmsg_seq = ++g_seq;
  memcpy(NLMSG_DATA(h), body, blen);
  long n = send(fd, b, h->nlmsg_len, 0);
  printf("%s：发 %ld %s\n", what, n, n < 0 ? strerror(errno) : "");
  if (!g_port) {
    struct sockaddr_nl sa;
    socklen_t sl = sizeof sa;
    if (getsockname(fd, (void *)&sa, &sl) == 0) g_port = sa.nl_pid;
  }
  drain(fd, g_seq);
}
static void addattr(void *body, int *blen, int type, const void *d, int dl) {
  struct rtattr *a = (void *)((char *)body + NLMSG_ALIGN(*blen));
  a->rta_type = type;
  a->rta_len = RTA_LENGTH(dl);
  memcpy(RTA_DATA(a), d, dl);
  *blen = NLMSG_ALIGN(*blen) + RTA_ALIGN(a->rta_len);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    printf("socket %s\n", strerror(errno));
    return 0;
  }
  struct ifinfomsg ifi = {0};
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, &ifi, sizeof ifi, "H1 GETLINK dump");
  ifi.ifi_index = 1;
  req(fd, RTM_GETLINK, NLM_F_REQUEST, &ifi, sizeof ifi, "H2 GETLINK 1 号");
  ifi.ifi_index = 9999;
  req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, &ifi, sizeof ifi, "H2 GETLINK 9999 号");
  {
    unsigned char b[256] = {0};
    int bl = sizeof(struct ifinfomsg);
    addattr(b, &bl, IFLA_IFNAME, "lo", 3);
    req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, b, bl, "H2 GETLINK 名字 lo（要 ACK）");
  }
  struct ifaddrmsg a = {0};
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &a, sizeof a, "H3 GETADDR dump");
  a.ifa_family = AF_INET;
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, &a, sizeof a, "H3 GETADDR dump v4");
  a.ifa_family = 0;
  req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_ACK, &a, sizeof a, "H3 GETADDR 不是 dump");
  struct rtmsg r = {.rtm_family = AF_INET};
  req(fd, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &r, sizeof r, "H4 GETROUTE dump v4");
  req(fd, 99, NLM_F_REQUEST | NLM_F_ACK, &r, sizeof r, "H4 种类 99");
  req(fd, NLMSG_NOOP, NLM_F_REQUEST | NLM_F_ACK, &r, sizeof r, "H4 NOOP");
  /* 号 */
  struct sockaddr_nl sa;
  socklen_t sl = sizeof sa;
  getsockname(fd, (void *)&sa, &sl);
  printf("H5 号是自己的进程号=%d len=%d\n", sa.nl_pid == (unsigned)getpid(), sl);
  /* glibc 的 getifaddrs / if_nameindex */
  struct ifaddrs *ia;
  if (getifaddrs(&ia)) {
    printf("H6 getifaddrs=%s\n", strerror(errno));
  } else {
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
      printf("H6 %s fam=%d flags=%#x addr=%s mask=%s\n", x->ifa_name, fam, x->ifa_flags, b1, b2);
    }
    freeifaddrs(ia);
  }
  struct if_nameindex *ni = if_nameindex();
  for (struct if_nameindex *x = ni; x && x->if_index; x++) printf("H7 if_nameindex %u %s\n", x->if_index, x->if_name);
  if (ni) if_freenameindex(ni);
  return 0;
}

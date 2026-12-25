// 网卡多的时候的 netlink dump：内核 dump 一个数据报最多 NLMSG_GOODSIZE（4 KB 页上 3776 字节；之后随收件人用过的缓冲长），
// 消息从不跨数据报 —— 所以 8 KB、4 KB 的缓冲收都不会被截断。原来leanroot最外面那一层（宿主挡 netlink、leanroot 自己答）整个 dump 一个数据报：
// 移动设备上常有二三十块网卡，RTM_GETLINK 的回答过了 8 KB；musl 的 getifaddrs 拿 8 KB 的缓冲收、被截断，它那个只看「还剩不剩一个头」的循环走出缓冲、
// 在栈上的垃圾里空转 —— node 的 os.networkInterfaces 卡死、npm 一启动就卡（npm 的配置定义里要问本机地址）。
// 数据报怎么分不报（真内核后面那几个随收件人的缓冲变大，这里不知道收件人的缓冲）：只报截断了没有、消息整不整、一共几条、DONE 有没有。
// 用法：nlmany mk <几块> <每块几个地址>   在当前网络命名空间里建 tun 网卡（tn0、tn1……，起来、带 IPv4 地址；要 CAP_NET_ADMIN —— 判据外面真 root 跑）
//       nlmany                           量（GETLINK / GETADDR 的 dump 用 8 KB、4 KB 的缓冲收；getifaddrs；if_nameindex）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int mk(int n, int per) {
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  if (ioctl(s, SIOCGIFFLAGS, &r) == 0) {
    r.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &r);
  }
  for (int i = 0; i < n; i++) {
    const int fd = open("/dev/net/tun", O_RDWR);
    memset(&r, 0, sizeof r);
    r.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(r.ifr_name, IFNAMSIZ, "tn%d", i % 1000);
    if (fd < 0 || ioctl(fd, TUNSETIFF, &r) || ioctl(fd, TUNSETPERSIST, 1)) {
      perror("tun");
      return 1;
    }
    close(fd);
    for (int k = 0; k < per; k++) {
      memset(&r, 0, sizeof r);
      if (k) snprintf(r.ifr_name, IFNAMSIZ, "tn%d:%d", i % 1000, k % 100);
      else snprintf(r.ifr_name, IFNAMSIZ, "tn%d", i % 1000);
      struct sockaddr_in *a = (struct sockaddr_in *)&r.ifr_addr;
      a->sin_family = AF_INET;
      a->sin_addr.s_addr = htonl(0x0a000000u | (uint32_t)(i + 1) << 8 | (uint32_t)(k + 1));
      if (ioctl(s, SIOCSIFADDR, &r)) {
        perror("SIOCSIFADDR");
        return 1;
      }
    }
    memset(&r, 0, sizeof r);
    snprintf(r.ifr_name, IFNAMSIZ, "tn%d", i % 1000);
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &r)) {
      perror("SIOCSIFFLAGS");
      return 1;
    }
  }
  close(s);
  return 0;
}

// 一次 dump，用 cap 字节的缓冲一个数据报一个数据报地收
static void dump(const char *tag, int type, int fam, size_t cap) {
  const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  struct {
    struct nlmsghdr h;
    struct ifinfomsg i;
  } rq;
  memset(&rq, 0, sizeof rq);
  rq.h.nlmsg_len = sizeof rq;
  rq.h.nlmsg_type = (unsigned short)type;
  rq.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  rq.h.nlmsg_seq = 7;
  rq.i.ifi_family = (unsigned char)fam;
  if (send(fd, &rq, sizeof rq, 0) < 0) {
    printf("%s send 失败\n", tag);
    return;
  }
  char *b = malloc(cap);
  int trunc = 0, broken = 0, msgs = 0, done = 0;
  for (int round = 0; round < 1000 && !done; round++) {
    struct iovec io = {b, cap};
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    const ssize_t n = recvmsg(fd, &m, 0);
    if (n <= 0) break;
    if (m.msg_flags & MSG_TRUNC) trunc++;
    size_t off = 0;
    while (off + sizeof(struct nlmsghdr) <= (size_t)n) {
      const struct nlmsghdr *h = (const void *)(b + off);
      if (h->nlmsg_len < sizeof *h || off + h->nlmsg_len > (size_t)n) break;
      if (h->nlmsg_type == NLMSG_DONE) done = 1;
      else if (h->nlmsg_type == type - 2) msgs++;  // RTM_NEWLINK = GETLINK - 2、RTM_NEWADDR = GETADDR - 2
      off += NLMSG_ALIGN(h->nlmsg_len);
    }
    if (off < (size_t)n) broken++;
  }
  printf("%s %zu 字节的缓冲：截断的=%d 不整的=%d 条数=%d DONE=%d\n", tag, cap, trunc, broken, msgs, done);
  free(b);
  close(fd);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc >= 4 && !strcmp(argv[1], "mk")) return mk(atoi(argv[2]), atoi(argv[3]));
  dump("N1 GETLINK", RTM_GETLINK, AF_UNSPEC, 8192);
  dump("N1 GETLINK", RTM_GETLINK, AF_UNSPEC, 4096);
  dump("N2 GETADDR v4", RTM_GETADDR, AF_INET, 8192);
  dump("N2 GETADDR v4", RTM_GETADDR, AF_INET, 4096);
  struct ifaddrs *ifa;
  int v4 = 0, links = 0;
  const int r = getifaddrs(&ifa);
  if (r == 0) {
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
      if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET) v4++;
      if (p->ifa_addr && p->ifa_addr->sa_family == AF_PACKET) links++;
    }
    freeifaddrs(ifa);
  }
  printf("N3 getifaddrs=%s 网卡=%d IPv4 地址=%d\n", r ? "失败" : "ok", links, v4);
  struct if_nameindex *ni = if_nameindex();
  int k = 0;
  for (struct if_nameindex *p = ni; p && p->if_index; p++) k++;
  if (ni) if_freenameindex(ni);
  printf("N4 if_nameindex 几块=%d\n", k);
  printf("完\n");
  return 0;
}

// /proc/net/tcp 剩下那几样、ss 走的 SOCK_DIAG：
// 还没被 accept 的连接（内核里是一个完整的 socket，只是没有描述符：inode 0、uid 是监听的那个的、收队列是对面写过来的字节）；
// 先关的那一头进 TIME_WAIT（inode 0、uid 0、状态 06）；CLOSE_WAIT 读到头之前收队列是 1（对面的 FIN 占一个序号）、读到头以后是 0；
// SOCK_DIAG（NETLINK_SOCK_DIAG：inet_diag 列 TCP / UDP、unix_diag 列 Unix —— iproute2 的 ss 就走这条，不走 /proc/net）跟 /proc/net 对得上，
// 监听着的那一行收队列是等着 accept 的个数、发队列是 listen 给的 backlog（跟 /proc/net 不一样）。
// 原来：/proc/net 里没有没 accept 的、没有 TIME_WAIT、CLOSE_WAIT 的收队列一律算 1；SOCK_DIAG 不认（ss 退回去读 /proc/net）。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。整个在一个新的网络命名空间里跑。用法：procnet2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/unix_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct {
  const char *name;
  unsigned long ino;
} Named;
static Named socks[64];
static int ns;
static int pprotos[32];
static unsigned short ports[32];
static const char *pnames[32];
static int np;
static char base[256];

static unsigned long ino_of(int fd) {
  struct stat st;
  return fstat(fd, &st) ? 0 : (unsigned long)st.st_ino;
}
static void name_fd(const char *n, int fd) { socks[ns++] = (Named){n, ino_of(fd)}; }
static unsigned short port_of(int fd) {
  struct sockaddr_in a;
  socklen_t l = sizeof a;
  return getsockname(fd, (struct sockaddr *)&a, &l) ? 0 : ntohs(a.sin_port);
}
static void name_port(int proto, const char *n, int fd) {
  const unsigned short p = port_of(fd);
  if (p) pprotos[np] = proto, ports[np] = p, pnames[np++] = n;
}
static const char *who_ino(unsigned long ino) {
  if (!ino) return "(没有描述符)";
  for (int i = 0; i < ns; i++)
    if (socks[i].ino == ino) return socks[i].name;
  return NULL;
}
static void port_str(int proto, unsigned p, char *o, size_t n) {
  for (int i = 0; i < np; i++)
    if (pprotos[i] == proto && ports[i] == p) {
      snprintf(o, n, "%s", pnames[i]);
      return;
    }
  snprintf(o, n, p ? "别的" : "0");
}
static int lst(void) {  // 127.0.0.1 上一个空着的端口听着
  const int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 7)) printf("listen=%s\n", strerror(errno));
  return s;
}
static int conn(int l) {
  const int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port_of(l)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (connect(s, (struct sockaddr *)&a, sizeof a)) printf("connect=%s\n", strerror(errno));
  return s;
}
static void sort_print(const char *tag, char (*out)[400], int no) {
  for (int i = 0; i < no; i++)
    for (int j = i + 1; j < no; j++)
      if (strcmp(out[i], out[j]) > 0) {
        char t[400];
        memcpy(t, out[i], sizeof t), memcpy(out[i], out[j], sizeof t), memcpy(out[j], t, sizeof t);
      }
  for (int i = 0; i < no; i++) printf("%s %s\n", tag, out[i]);
}
// /proc/net/tcp：解出本地 / 对面 / 状态 / 队列 / uid / inode
static void dump_tcp(const char *tag) {
  FILE *f = fopen("/proc/net/tcp", "r");
  if (!f) {
    printf("%s /proc/net/tcp 开=%s\n", tag, strerror(errno));
    return;
  }
  char line[512], out[64][400];
  int no = 0;
  if (!fgets(line, sizeof line, f)) line[0] = 0;
  while (fgets(line, sizeof line, f)) {
    unsigned la, lp, ra, rp, st, txq, rxq, uid;
    unsigned long ino;
    if (sscanf(line, " %*d: %x:%x %x:%x %x %x:%x %*x:%*x %*x %u %*d %lu", &la, &lp, &ra, &rp, &st, &txq, &rxq, &uid, &ino) != 9) continue;
    const char *w = who_ino(ino);
    if (!w) continue;
    char lps[32], rps[32];
    port_str(IPPROTO_TCP, lp, lps, sizeof lps), port_str(IPPROTO_TCP, rp, rps, sizeof rps);
    if (no < 64) snprintf(out[no++], sizeof out[0], "%s 本地=%s 对面=%s 状态=%02X 发=%u 收=%u uid=%u", w, lps, rps, st, txq, rxq, uid);
  }
  fclose(f);
  sort_print(tag, out, no);
}
// SOCK_DIAG：inet_diag（TCP / UDP，v4）
static int diag_sock(void) {
  const int s = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
  if (s < 0) printf("socket(NETLINK_SOCK_DIAG)=%s\n", strerror(errno));
  return s;
}
static void dump_inet_diag(const char *tag, int proto) {
  const int s = diag_sock();
  if (s < 0) return;
  struct {
    struct nlmsghdr h;
    struct inet_diag_req_v2 r;
  } q;
  memset(&q, 0, sizeof q);
  q.h.nlmsg_len = sizeof q, q.h.nlmsg_type = SOCK_DIAG_BY_FAMILY, q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, q.h.nlmsg_seq = 9;
  q.r.sdiag_family = AF_INET, q.r.sdiag_protocol = (unsigned char)proto, q.r.idiag_states = ~0u;
  if (send(s, &q, sizeof q, 0) < 0) {
    printf("%s send=%s\n", tag, strerror(errno));
    close(s);
    return;
  }
  char buf[16384], out[64][400];
  int no = 0, done = 0, err = 0;
  while (!done) {
    ssize_t n0 = recv(s, buf, sizeof buf, 0);
    if (n0 <= 0) break;
    int n = (int)n0;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
      if (h->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (h->nlmsg_type == NLMSG_ERROR) {
        err = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
        done = 1;
        break;
      }
      const struct inet_diag_msg *m = NLMSG_DATA(h);
      const char *w = who_ino(m->idiag_inode);
      if (!w) continue;
      char lps[32], rps[32], rq[32];
      port_str(proto, ntohs(m->id.idiag_sport), lps, sizeof lps), port_str(proto, ntohs(m->id.idiag_dport), rps, sizeof rps);
      // UDP 的收队列报的是收缓冲占的内存（连 skb 的开销 —— 跟机器有关）：只比有没有
      if (proto == IPPROTO_UDP) snprintf(rq, sizeof rq, "%s", m->idiag_rqueue ? "有" : "0");
      else snprintf(rq, sizeof rq, "%u", m->idiag_rqueue);
      if (no < 64)
        snprintf(out[no++], sizeof out[0], "%s 本地=%s 对面=%s 状态=%02X 收=%s 发=%u uid=%u 族=%u", w, lps, rps, m->idiag_state, rq, m->idiag_wqueue, m->idiag_uid,
                 m->idiag_family);
    }
  }
  close(s);
  if (err) printf("%s 错=%s\n", tag, strerror(-err));
  sort_print(tag, out, no);
}
// unix_diag：名字、对面的 inode、队列
static void dump_unix_diag(const char *tag) {
  const int s = diag_sock();
  if (s < 0) return;
  struct {
    struct nlmsghdr h;
    struct unix_diag_req r;
  } q;
  memset(&q, 0, sizeof q);
  q.h.nlmsg_len = sizeof q, q.h.nlmsg_type = SOCK_DIAG_BY_FAMILY, q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, q.h.nlmsg_seq = 10;
  q.r.sdiag_family = AF_UNIX, q.r.udiag_states = ~0u, q.r.udiag_show = UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN;
  if (send(s, &q, sizeof q, 0) < 0) {
    printf("%s send=%s\n", tag, strerror(errno));
    close(s);
    return;
  }
  char buf[16384], out[64][400];
  int no = 0, done = 0, err = 0;
  while (!done) {
    ssize_t n0 = recv(s, buf, sizeof buf, 0);
    if (n0 <= 0) break;
    int n = (int)n0;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
      if (h->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (h->nlmsg_type == NLMSG_ERROR) {
        err = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
        done = 1;
        break;
      }
      const struct unix_diag_msg *m = NLMSG_DATA(h);
      const char *w = who_ino(m->udiag_ino);
      if (!w) continue;
      char name[300] = "-", peer[64] = "-", rq[64] = "-";
      int len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *m));
      for (struct rtattr *a = (struct rtattr *)(m + 1); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type == UNIX_DIAG_NAME) {
          const char *p = RTA_DATA(a);
          const int pl = (int)RTA_PAYLOAD(a);
          const size_t bl = strlen(base);
          if (pl > 0 && p[0] == 0) snprintf(name, sizeof name, "@%.*s", pl - 1, p + 1);
          else if ((size_t)pl >= bl && !strncmp(p, base, bl)) snprintf(name, sizeof name, "<目录>%.*s", pl - (int)bl, p + bl);
          else snprintf(name, sizeof name, "%.*s", pl, p);
          char *z = memchr(name, 0, sizeof name);
          (void)z;
        } else if (a->rta_type == UNIX_DIAG_PEER) {
          const char *pw = who_ino(*(unsigned *)RTA_DATA(a));
          snprintf(peer, sizeof peer, "%s", pw ? pw : "别的");
        } else if (a->rta_type == UNIX_DIAG_RQLEN) {
          const struct unix_diag_rqlen *ql = RTA_DATA(a);
          // 监听着的：等着 accept 的个数 / backlog；别的：收着没读的字节 / 发出去还占着的内存（连 skb 的开销，跟机器有关 —— 只比有没有）
          if (m->udiag_state == 10) snprintf(rq, sizeof rq, "%u/%u", ql->udiag_rqueue, ql->udiag_wqueue);
          else snprintf(rq, sizeof rq, "%u/%s", ql->udiag_rqueue, ql->udiag_wqueue ? "有" : "0");
        }
      }
      if (no < 64) snprintf(out[no++], sizeof out[0], "%s 类型=%u 状态=%u 名字=%s 对面=%s 队列=%s", w, m->udiag_type, m->udiag_state, name, peer, rq);
    }
  }
  close(s);
  if (err) printf("%s 错=%s\n", tag, strerror(-err));
  sort_print(tag, out, no);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  snprintf(base, sizeof base, "%s", argv[1]);
  if (unshare(CLONE_NEWNET)) {
    printf("unshare(CLONE_NEWNET)=%s\n", strerror(errno));
    return 1;
  }
  {  // lo 起来
    const int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &r);
    close(s);
  }
  // P1 没 accept 的：L1 听着，C1 连上、写 3 个字节
  const int L1 = lst();
  name_fd("L1", L1), name_port(IPPROTO_TCP, "L1", L1);
  const int C1 = conn(L1);
  name_fd("C1", C1), name_port(IPPROTO_TCP, "C1", C1);
  if (write(C1, "abc", 3) != 3) printf("write=%s\n", strerror(errno));
  // P2 TIME_WAIT：L2 听着、C2 连上、accept 出 S2；C2 先关，S2 读到头再关
  const int L2 = lst();
  name_fd("L2", L2), name_port(IPPROTO_TCP, "L2", L2);
  const int C2 = conn(L2);
  name_port(IPPROTO_TCP, "C2", C2);
  const int S2 = accept(L2, NULL, NULL);
  close(C2);
  char c;
  const ssize_t e2 = read(S2, &c, 1);
  close(S2);
  usleep(200000);
  // P3 CLOSE_WAIT：L3、C3 连上、S3 accept；C3 shutdown 写那一半
  const int L3 = lst();
  name_fd("L3", L3), name_port(IPPROTO_TCP, "L3", L3);
  const int C3 = conn(L3);
  name_fd("C3", C3), name_port(IPPROTO_TCP, "C3", C3);
  const int S3 = accept(L3, NULL, NULL);
  name_fd("S3", S3);
  shutdown(C3, SHUT_WR);
  usleep(200000);
  printf("P2 S2 读到头=%zd\n", e2);
  dump_tcp("T1 /proc/net/tcp");
  dump_inet_diag("D1 SOCK_DIAG tcp", IPPROTO_TCP);
  const ssize_t e3 = read(S3, &c, 1);
  printf("P3 S3 读到头=%zd\n", e3);
  dump_tcp("T2 读到头以后 /proc/net/tcp");
  dump_inet_diag("D2 读到头以后 SOCK_DIAG tcp", IPPROTO_TCP);
  // UDP：绑着的、连上的
  const int U1 = socket(AF_INET, SOCK_DGRAM, 0);
  {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(U1, (struct sockaddr *)&a, sizeof a);
  }
  name_fd("U1", U1), name_port(IPPROTO_UDP, "U1", U1);
  const int U2 = socket(AF_INET, SOCK_DGRAM, 0);
  {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port_of(U1)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    connect(U2, (struct sockaddr *)&a, sizeof a);
    if (send(U2, "hello", 5, 0) != 5) printf("udp send=%s\n", strerror(errno));
  }
  name_fd("U2", U2), name_port(IPPROTO_UDP, "U2", U2);
  usleep(50000);
  dump_inet_diag("D3 SOCK_DIAG udp", IPPROTO_UDP);
  // Unix：路径上听着的、连上去的、接进来的（对面写了 4 个字节）、抽象名字的数据报
  char path[100];
  if ((size_t)snprintf(path, sizeof path, "%s/s1", argv[1]) >= sizeof path) return 3;
  const int X1 = socket(AF_UNIX, SOCK_STREAM, 0);
  {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    bind(X1, (struct sockaddr *)&a, sizeof a);
    listen(X1, 3);
  }
  name_fd("X1", X1);
  const int X2 = socket(AF_UNIX, SOCK_STREAM, 0);
  {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    connect(X2, (struct sockaddr *)&a, sizeof a);
  }
  name_fd("X2", X2);
  const int X3 = accept(X1, NULL, NULL);
  name_fd("X3", X3);
  if (write(X2, "wxyz", 4) != 4) printf("unix write=%s\n", strerror(errno));
  const int X4 = socket(AF_UNIX, SOCK_DGRAM, 0);
  {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path + 1, "pn2-dgram");
    bind(X4, (struct sockaddr *)&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen("pn2-dgram")));
  }
  name_fd("X4", X4);
  dump_unix_diag("D4 SOCK_DIAG unix");
  printf("完\n");
  return 0;
}

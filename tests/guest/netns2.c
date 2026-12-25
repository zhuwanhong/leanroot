// 网络命名空间剩下那几个边角：
// V IPV6_V6ONLY：只收 v6 的「任意」跟 v4 的同一个端口各绑各的、v4 连不上它；双栈的 v4 绑不上、v4 连得上（对面报 ::ffff:127.0.0.1）；绑了以后改 EINVAL。
// U UDP 先 connect 到没人用的端口：发出去以后下一下 ECONNREFUSED（SO_ERROR 也是它、读一次清掉）；那边后来才有人绑：发得到、回得来。没 connect 的照旧不报。
// T TIME_WAIT 占着端口：先关的那一头（连出去的、接进来的都算）留下的端口不带 SO_REUSEADDR 绑不上，带了看两头是不是都带了。
// L lo 放下来以后连 127.0.0.1：SYN 发不出去 —— 不是马上失败，照常等（非阻塞的 EINPROGRESS、poll 等不到；SO_SNDTIMEO 到了 EINPROGRESS；TCP_SYNCNT=1 的三秒后 ETIMEDOUT）。
// S 里面建的监听 socket 用 SCM_RIGHTS 交给从没进过别的网络命名空间的进程：它 accept 出来的、getsockname / getpeername 报的是里面的地址。
// 原来：lo 下来当场 ETIMEDOUT；TIME_WAIT 不占端口；UDP 那条照旧发进黑洞、收不到 ECONNREFUSED、后来绑的也收不到；leanroot S 报宿主上的地址。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。用法：netns2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *E(int r) { return r < 0 ? strerror(errno) : "0"; }
static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}
static void lo_set(int up) {
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  ioctl(s, SIOCGIFFLAGS, &r);
  if (up) r.ifr_flags |= IFF_UP;
  else r.ifr_flags &= ~IFF_UP;
  ioctl(s, SIOCSIFFLAGS, &r);
  close(s);
}
static struct sockaddr_in v4(const char *a, int port) {
  struct sockaddr_in s;
  memset(&s, 0, sizeof s);
  s.sin_family = AF_INET, s.sin_port = htons((unsigned short)port);
  inet_pton(AF_INET, a, &s.sin_addr);
  return s;
}
static struct sockaddr_in6 v6(const char *a, int port) {
  struct sockaddr_in6 s;
  memset(&s, 0, sizeof s);
  s.sin6_family = AF_INET6, s.sin6_port = htons((unsigned short)port);
  inet_pton(AF_INET6, a, &s.sin6_addr);
  return s;
}
static int B4(int fd, const char *a, int port) {
  struct sockaddr_in s = v4(a, port);
  return bind(fd, (struct sockaddr *)&s, sizeof s);
}
static int C4(int fd, const char *a, int port) {
  struct sockaddr_in s = v4(a, port);
  return connect(fd, (struct sockaddr *)&s, sizeof s);
}
static int reuse(int fd) {
  const int one = 1;
  return setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
}
static int port_of(int fd) {
  struct sockaddr_storage a;
  socklen_t l = sizeof a;
  if (getsockname(fd, (struct sockaddr *)&a, &l)) return -1;
  return ntohs(a.ss_family == AF_INET ? ((struct sockaddr_in *)&a)->sin_port : ((struct sockaddr_in6 *)&a)->sin6_port);
}
static const char *addr_str(const struct sockaddr_storage *a, char *b, size_t n) {
  char t[64] = "?";
  int p = 0;
  if (a->ss_family == AF_INET) {
    inet_ntop(AF_INET, &((const struct sockaddr_in *)a)->sin_addr, t, sizeof t);
    p = ntohs(((const struct sockaddr_in *)a)->sin_port);
  } else if (a->ss_family == AF_INET6) {
    inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)a)->sin6_addr, t, sizeof t);
    p = ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
  }
  snprintf(b, n, "%s:%d", t, p);
  return b;
}
static const char *name_s(int fd, int peer, char *b, size_t n) {
  struct sockaddr_storage a;
  socklen_t l = sizeof a;
  memset(&a, 0, sizeof a);
  if ((peer ? getpeername : getsockname)(fd, (struct sockaddr *)&a, &l)) return strerror(errno);
  return addr_str(&a, b, n);
}
// 一条 TCP：L 听着（port），C 连上、S accept 出来；first 先关（'c' 连出去的那一头、's' 接进来的那一头），另一头读到头再关
static void tcp_close_first(int L, int C, char first) {
  const int S = accept(L, NULL, NULL);
  char b[8];
  if (first == 'c') {
    close(C);
    while (read(S, b, sizeof b) > 0) {}
    close(S);
  } else {
    close(S);
    while (read(C, b, sizeof b) > 0) {}
    close(C);
  }
  usleep(100000);
}
static int lst4(const char *a, int port, int ru) {
  const int L = socket(AF_INET, SOCK_STREAM, 0);
  if (ru) reuse(L);
  if (B4(L, a, port) || listen(L, 8)) printf("lst %d=%s\n", port, strerror(errno));
  return L;
}

static void part_v6only(void) {
  const int a = socket(AF_INET6, SOCK_STREAM, 0), one = 1;
  int v = -1;
  socklen_t l = sizeof v;
  const int sr = setsockopt(a, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
  getsockopt(a, IPPROTO_IPV6, IPV6_V6ONLY, &v, &l);
  struct sockaddr_in6 any6 = v6("::", 40111);
  const int br = bind(a, (struct sockaddr *)&any6, sizeof any6), lr = listen(a, 8);
  const int b = socket(AF_INET, SOCK_STREAM, 0);
  const int b4 = B4(b, "0.0.0.0", 40111);
  printf("V1 只收 v6 的：设=%s 读回=%d 绑 [::]:40111=%s listen=%s 同一个端口 v4 的「任意」绑=%s\n", E(sr), v, E(br), E(lr), E(b4));
  close(b);
  const int c = socket(AF_INET, SOCK_STREAM, 0);
  const int c4 = C4(c, "127.0.0.1", 40111);
  printf("V2 v4 连它=%s", c4 ? strerror(errno) : "0");
  close(c);
  const int d = socket(AF_INET6, SOCK_STREAM, 0);
  struct sockaddr_in6 lo6 = v6("::1", 40111);
  const int c6 = connect(d, (struct sockaddr *)&lo6, sizeof lo6);
  printf(" v6 连 [::1] =%s\n", E(c6));
  close(d);
  const int z = 0;
  printf("V3 绑了以后改回双栈=%s\n", E(setsockopt(a, IPPROTO_IPV6, IPV6_V6ONLY, &z, sizeof z)));
  close(a);
  // 双栈的（默认 bindv6only=0）
  const int e = socket(AF_INET6, SOCK_STREAM, 0);
  v = -1, l = sizeof v;
  getsockopt(e, IPPROTO_IPV6, IPV6_V6ONLY, &v, &l);
  struct sockaddr_in6 any6b = v6("::", 40112);
  const int br2 = bind(e, (struct sockaddr *)&any6b, sizeof any6b), lr2 = listen(e, 8);
  const int f = socket(AF_INET, SOCK_STREAM, 0);
  const int f4 = B4(f, "0.0.0.0", 40112);
  close(f);
  const int g = socket(AF_INET, SOCK_STREAM, 0);
  const int g4 = C4(g, "127.0.0.1", 40112);
  struct sockaddr_storage pa;
  socklen_t pl = sizeof pa;
  memset(&pa, 0, sizeof pa);
  const int h = g4 ? -1 : accept(e, (struct sockaddr *)&pa, &pl);
  char s1[80], s2[80];
  printf("V4 双栈的：默认=%d 绑 [::]:40112=%s listen=%s v4 的「任意」绑=%s v4 连=%s accept 报对面=%s 本地=%s\n", v, E(br2), E(lr2), E(f4), E(g4),
         h >= 0 ? (pa.ss_family == AF_INET6 && ntohs(((struct sockaddr_in6 *)&pa)->sin6_port) == port_of(g) ? "::ffff:127.0.0.1:<C>" : addr_str(&pa, s1, sizeof s1)) : "-",
         h >= 0 ? name_s(h, 0, s2, sizeof s2) : "-");
  if (h >= 0) close(h);
  close(g), close(e);
}

static void part_udp(void) {
  const int u1 = socket(AF_INET, SOCK_DGRAM, 0);
  B4(u1, "127.0.0.1", 0);
  const int cr = C4(u1, "127.0.0.1", 40121);
  const ssize_t s1 = send(u1, "a", 1, 0);
  usleep(100000);
  const ssize_t s2 = send(u1, "b", 1, 0);
  const int e2 = errno;
  const ssize_t s3 = send(u1, "c", 1, 0);
  usleep(100000);
  char b[16];
  const ssize_t r1 = recv(u1, b, sizeof b, MSG_DONTWAIT);
  const int e3 = errno;
  const ssize_t r2 = recv(u1, b, sizeof b, MSG_DONTWAIT);
  const int e4 = errno;
  printf("U1 先 connect 到没人的 40121=%s 发 a=%zd 再发 b=%s 再发 c=%zd 收=%s 再收=%s\n", E(cr), s1, s2 < 0 ? strerror(e2) : "成了", s3, r1 < 0 ? strerror(e3) : "收到了",
         r2 < 0 ? strerror(e4) : "收到了");
  const int u2 = socket(AF_INET, SOCK_DGRAM, 0);
  const int br = B4(u2, "127.0.0.1", 40121);
  const ssize_t s4 = send(u1, "d", 1, 0);
  struct sockaddr_storage from;
  socklen_t fl = sizeof from;
  memset(&from, 0, sizeof from);
  struct timeval tv = {1, 0};
  setsockopt(u2, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(u1, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  const ssize_t r3 = recvfrom(u2, b, sizeof b, 0, (struct sockaddr *)&from, &fl);
  const int fromok = from.ss_family == AF_INET && ntohs(((struct sockaddr_in *)&from)->sin_port) == port_of(u1);
  ssize_t s5 = -1, r4 = -1;
  if (r3 > 0) s5 = sendto(u2, "e", 1, 0, (struct sockaddr *)&from, fl);
  r4 = recv(u1, b + 8, 8, 0);
  printf("U2 那边后来才绑 40121=%s 发 d=%zd 那边收=%zd%s 从 u1=%s 回 e=%zd u1 收=%zd%s\n", E(br), s4, r3, r3 > 0 && b[0] == 'd' ? "(d)" : "", fromok ? "是" : "否", s5, r4,
         r4 > 0 && b[8] == 'e' ? "(e)" : "");
  close(u2);
  const ssize_t s6 = send(u1, "f", 1, 0);
  usleep(100000);
  int se = -1;
  socklen_t sl = sizeof se;
  getsockopt(u1, SOL_SOCKET, SO_ERROR, &se, &sl);
  int se2 = -1;
  sl = sizeof se2;
  getsockopt(u1, SOL_SOCKET, SO_ERROR, &se2, &sl);
  printf("U3 那边又关了：发 f=%zd SO_ERROR=%s 再读一次=%s\n", s6, se ? strerror(se) : "0", se2 ? strerror(se2) : "0");
  close(u1);
  const int u3 = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in t = v4("127.0.0.1", 40122);
  const ssize_t a1 = sendto(u3, "x", 1, 0, (struct sockaddr *)&t, sizeof t);
  usleep(100000);
  const ssize_t a2 = sendto(u3, "y", 1, 0, (struct sockaddr *)&t, sizeof t);
  const int ea = errno;
  printf("U4 没 connect 的发给没人的：头一回=%zd 第二回=%s\n", a1, a2 < 0 ? strerror(ea) : "成了");
  close(u3);
}

static void part_tw(void) {
  // T1 连出去的那一头先关：它绑的端口进 TIME_WAIT
  const int L = lst4("127.0.0.1", 40131, 0);
  int C = socket(AF_INET, SOCK_STREAM, 0);
  int r0 = B4(C, "127.0.0.1", 40132), r1 = C4(C, "127.0.0.1", 40131);
  tcp_close_first(L, C, 'c');
  int x = socket(AF_INET, SOCK_STREAM, 0);
  const int a = B4(x, "127.0.0.1", 40132);
  close(x);
  x = socket(AF_INET, SOCK_STREAM, 0);
  const int a2 = B4(x, "0.0.0.0", 40132);
  close(x);
  x = socket(AF_INET, SOCK_STREAM, 0);
  reuse(x);
  const int b = B4(x, "127.0.0.1", 40132);
  close(x);
  printf("T1 连出去的先关（没带 SO_REUSEADDR）绑=%s 连=%s 之后：再绑=%s 绑「任意」=%s 带 SO_REUSEADDR 绑=%s\n", E(r0), E(r1), E(a), E(a2), E(b));
  // T2 连出去的那一头带着 SO_REUSEADDR
  C = socket(AF_INET, SOCK_STREAM, 0);
  reuse(C);
  r0 = B4(C, "127.0.0.1", 40133), r1 = C4(C, "127.0.0.1", 40131);
  tcp_close_first(L, C, 'c');
  x = socket(AF_INET, SOCK_STREAM, 0);
  const int c = B4(x, "127.0.0.1", 40133);
  close(x);
  x = socket(AF_INET, SOCK_STREAM, 0);
  reuse(x);
  const int d = B4(x, "127.0.0.1", 40133);
  const int dl = d ? -1 : listen(x, 8);
  close(x);
  printf("T2 带着 SO_REUSEADDR 的先关 绑=%s 连=%s 之后：不带的绑=%s 带的绑=%s listen=%s\n", E(r0), E(r1), E(c), E(d), dl < 0 && d ? "-" : E(dl));
  close(L);
  // T3 接进来的那一头先关：监听的那个端口上留一个 TIME_WAIT（监听的带着 SO_REUSEADDR、听的是「任意」）
  int L3 = lst4("0.0.0.0", 40134, 1);
  C = socket(AF_INET, SOCK_STREAM, 0);
  r1 = C4(C, "127.0.0.1", 40134);
  tcp_close_first(L3, C, 's');
  close(L3);
  x = socket(AF_INET, SOCK_STREAM, 0);
  const int e = B4(x, "0.0.0.0", 40134);
  close(x);
  x = socket(AF_INET, SOCK_STREAM, 0);
  reuse(x);
  const int f = B4(x, "0.0.0.0", 40134);
  const int fl = f ? -1 : listen(x, 8);
  close(x);
  printf("T3 接进来的先关（监听的带 SO_REUSEADDR）连=%s 关了监听的之后：不带的绑=%s 带的绑=%s listen=%s\n", E(r1), E(e), E(f), f ? "-" : E(fl));
  // T4 同上，监听的没带 SO_REUSEADDR
  int L4 = lst4("0.0.0.0", 40135, 0);
  C = socket(AF_INET, SOCK_STREAM, 0);
  r1 = C4(C, "127.0.0.1", 40135);
  tcp_close_first(L4, C, 's');
  close(L4);
  x = socket(AF_INET, SOCK_STREAM, 0);
  const int g = B4(x, "0.0.0.0", 40135);
  close(x);
  x = socket(AF_INET, SOCK_STREAM, 0);
  reuse(x);
  const int h = B4(x, "0.0.0.0", 40135);
  close(x);
  printf("T4 接进来的先关（监听的没带）连=%s 关了监听的之后：不带的绑=%s 带的绑=%s\n", E(r1), E(g), E(h));
  // T5 两头都没 TIME_WAIT 的（绑了没连、监听了没人连）：关了马上就能再绑
  x = socket(AF_INET, SOCK_STREAM, 0);
  B4(x, "127.0.0.1", 40136);
  close(x);
  x = lst4("127.0.0.1", 40137, 0);
  close(x);
  int y = socket(AF_INET, SOCK_STREAM, 0);
  const int i1 = B4(y, "127.0.0.1", 40136);
  close(y);
  y = socket(AF_INET, SOCK_STREAM, 0);
  const int i2 = B4(y, "127.0.0.1", 40137);
  close(y);
  printf("T5 绑了没连的关了再绑=%s 监听着没人连的关了再绑=%s\n", E(i1), E(i2));
}

static void part_lodown(void) {
  const int L = lst4("127.0.0.1", 40141, 0);
  lo_set(0);
  // L1 非阻塞的
  int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  int r = C4(c, "127.0.0.1", 40141);
  const int e1 = errno;
  struct pollfd p = {c, POLLOUT, 0};
  const double t0 = now();
  const int pr = poll(&p, 1, 1000);
  const double dt = now() - t0;
  int se = -1;
  socklen_t sl = sizeof se;
  getsockopt(c, SOL_SOCKET, SO_ERROR, &se, &sl);
  struct tcp_info ti;
  socklen_t tl = sizeof ti;
  memset(&ti, 0, sizeof ti);
  getsockopt(c, IPPROTO_TCP, TCP_INFO, &ti, &tl);
  printf("L1 lo 放下来以后非阻塞连=%s poll 一秒=%d（等满了=%s） SO_ERROR=%s 状态=%d\n", r ? strerror(e1) : "0", pr, dt > 0.8 ? "是" : "否", se ? strerror(se) : "0", ti.tcpi_state);
  close(c);
  // L2 阻塞的、SO_SNDTIMEO 一秒
  c = socket(AF_INET, SOCK_STREAM, 0);
  struct timeval tv = {1, 0};
  setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  double t1 = now();
  r = C4(c, "127.0.0.1", 40141);
  const int e2 = errno;
  double d2 = now() - t1;
  printf("L2 阻塞的（SO_SNDTIMEO 一秒）连=%s 等了一秒左右=%s\n", r ? strerror(e2) : "0", d2 > 0.8 && d2 < 2.5 ? "是" : "否");
  close(c);
  // L3 TCP_SYNCNT=1：重发一回就放弃（1 + 2 秒）
  c = socket(AF_INET, SOCK_STREAM, 0);
  const int one = 1;
  const int sr = setsockopt(c, IPPROTO_TCP, TCP_SYNCNT, &one, sizeof one);
  t1 = now();
  r = C4(c, "127.0.0.1", 40141);
  const int e3 = errno;
  d2 = now() - t1;
  printf("L3 TCP_SYNCNT=1（设=%s）阻塞的连=%s 等了两三秒=%s\n", E(sr), r ? strerror(e3) : "0", d2 > 2 && d2 < 6 ? "是" : "否");
  close(c);
  lo_set(1);
  c = socket(AF_INET, SOCK_STREAM, 0);
  r = C4(c, "127.0.0.1", 40141);
  printf("L4 lo 起来以后再连=%s\n", E(r));
  close(c);
  close(L);
}

static int send_fd(int s, int fd) {
  char c = 'F';
  struct iovec io = {&c, 1};
  char ctl[CMSG_SPACE(sizeof(int))];
  memset(ctl, 0, sizeof ctl);
  struct msghdr m = {0};
  m.msg_iov = &io, m.msg_iovlen = 1, m.msg_control = ctl, m.msg_controllen = sizeof ctl;
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(h), &fd, sizeof fd);
  return (int)sendmsg(s, &m, 0);
}
static int recv_fd(int s) {
  char c;
  struct iovec io = {&c, 1};
  char ctl[CMSG_SPACE(sizeof(int))];
  struct msghdr m = {0};
  m.msg_iov = &io, m.msg_iovlen = 1, m.msg_control = ctl, m.msg_controllen = sizeof ctl;
  if (recvmsg(s, &m, 0) != 1) return -1;
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  if (!h || h->cmsg_type != SCM_RIGHTS) return -1;
  int fd;
  memcpy(&fd, CMSG_DATA(h), sizeof fd);
  return fd;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) return 1;
  fflush(stdout);
  const pid_t k = fork();
  if (k == 0) {  // 孩子：进新的网络命名空间
    close(sp[0]);
    if (unshare(CLONE_NEWNET)) {
      printf("unshare(CLONE_NEWNET)=%s\n", strerror(errno));
      _exit(1);
    }
    lo_set(1);
    part_v6only();
    part_udp();
    part_tw();
    part_lodown();
    // S：监听的交给父亲（它从没进过别的网络命名空间）；连上去、写两个字节
    const int L = lst4("0.0.0.0", 40151, 0);
    if (send_fd(sp[1], L) != 1) printf("send_fd=%s\n", strerror(errno));
    char go;
    if (read(sp[1], &go, 1) != 1) _exit(3);
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    const int r = C4(c, "127.0.0.1", 40151);
    const int cp = port_of(c);
    if (write(c, "hi", 2) != 2) printf("write=%s\n", strerror(errno));
    if (write(sp[1], &cp, sizeof cp) != sizeof cp) _exit(3);
    if (read(sp[1], &go, 1) != 1) _exit(3);
    printf("S0 孩子连=%s\n", E(r));
    close(c), close(L);
    // S3 / S4：一个没绑的交给父亲 —— 它在上面 listen（替它绑的是这个命名空间里的临时端口）；孩子连那个端口
    const int U = socket(AF_INET, SOCK_STREAM, 0);
    if (send_fd(sp[1], U) != 1) printf("send_fd=%s\n", strerror(errno));
    close(U);
    int up = 0;
    if (read(sp[1], &up, sizeof up) != sizeof up) _exit(3);
    const int c2 = socket(AF_INET, SOCK_STREAM, 0);
    const int r2 = up > 0 ? C4(c2, "127.0.0.1", up) : -1;
    printf("S5 孩子连父亲 listen 的那个端口=%s\n", up > 0 ? E(r2) : "没端口");
    if (write(sp[1], "g", 1) != 1) _exit(3);
    if (read(sp[1], &go, 1) != 1) _exit(3);
    close(c2);
    _exit(0);
  }
  close(sp[1]);
  const int L = recv_fd(sp[0]);
  char n1[80], n2[80], n3[80];
  printf("S1 父亲收到监听的=%s 它的本地地址=%s\n", L >= 0 ? "是" : "否", L >= 0 ? name_s(L, 0, n1, sizeof n1) : "-");
  if (write(sp[0], "g", 1) != 1) return 3;
  int cp = 0;
  if (read(sp[0], &cp, sizeof cp) != sizeof cp) return 3;
  struct sockaddr_storage pa;
  socklen_t pl = sizeof pa;
  memset(&pa, 0, sizeof pa);
  const int a = L >= 0 ? accept(L, (struct sockaddr *)&pa, &pl) : -1;
  char b[8] = {0};
  const ssize_t rr = a >= 0 ? read(a, b, 2) : -1;
  const int pport = pa.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&pa)->sin_port) : -1;
  char pv[64] = "?";
  if (pa.ss_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in *)&pa)->sin_addr, pv, sizeof pv);
  printf("S2 父亲 accept=%s 报对面=%s:%s 本地=%s getpeername 的端口是孩子那一头=%s 读=%zd(%s)\n", a >= 0 ? "成了" : strerror(errno), pv, pport == cp ? "<孩子>" : "别的",
         a >= 0 ? name_s(a, 0, n2, sizeof n2) : "-",
         a >= 0 && strstr(name_s(a, 1, n3, sizeof n3), ":") && atoi(strrchr(n3, ':') + 1) == cp ? "是" : "否", rr, b);
  if (write(sp[0], "g", 1) != 1) return 3;
  const int U = recv_fd(sp[0]);
  const int lr = U >= 0 ? listen(U, 8) : -1;
  const int up = lr == 0 ? port_of(U) : -1;
  char n4[80];
  const char *nm = U >= 0 ? name_s(U, 0, n4, sizeof n4) : "-";
  printf("S3 父亲在收到的没绑的上 listen=%s 绑在=%s 端口在临时端口那一段=%s\n", U >= 0 ? E(lr) : "没收到", !strncmp(nm, "0.0.0.0:", 8) ? "0.0.0.0:<临时>" : nm,
         up >= 32768 && up <= 60999 ? "是" : "否");
  {  // S4：在收到的 socket 上问网卡（那个 socket 所在的网络命名空间里的：只有 lo）
    struct ifconf ic;
    struct ifreq rq[16];
    memset(&ic, 0, sizeof ic);
    ic.ifc_len = sizeof rq, ic.ifc_req = rq;
    const int ir = U >= 0 ? ioctl(U, SIOCGIFCONF, &ic) : -1;
    unsigned idx = 0;
    struct ifreq q;
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, "lo");
    if (U >= 0 && ioctl(U, SIOCGIFINDEX, &q) == 0) idx = (unsigned)q.ifr_ifindex;
    printf("S4 在收到的 socket 上 SIOCGIFCONF=%s 有地址的网卡=%d lo 的号=%u\n", E(ir), ir == 0 ? (int)(ic.ifc_len / sizeof(struct ifreq)) : -1, idx);
  }
  if (write(sp[0], &up, sizeof up) != sizeof up) return 3;
  char g2;
  if (read(sp[0], &g2, 1) != 1) return 3;
  const int a2 = U >= 0 ? accept(U, NULL, NULL) : -1;
  printf("S6 父亲 accept 孩子那一条=%s\n", a2 >= 0 ? "成了" : strerror(errno));
  if (a2 >= 0) close(a2);
  if (U >= 0) close(U);
  if (write(sp[0], "g", 1) != 1) return 3;
  int st;
  waitpid(k, &st, 0);
  if (a >= 0) close(a);
  printf("完\n");
  return 0;
}

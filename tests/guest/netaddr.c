// 网络命名空间里 127.0.0.1 以外的本机地址、端口复用：lo 起来之后整个 127.0.0.0/8 都是本机的 ——
// 绑 127.0.0.2、127.1.2.3 照绑、getsockname 报绑的那个；同一个端口不同地址各绑各的；连哪个地址就到绑在哪个地址（或者「任意」）上的那个；
// 接进来的那一头本地地址是对面连的那个；没人绑的地址 ECONNREFUSED。SO_REUSEPORT：都设了、同一个用户的照绑（TCP 都能 listen、UDP 都能收），
// 有一个没设、或者不是同一个用户的 EADDRINUSE；SO_REUSEADDR：TCP 两个都设了能绑在一起、第二个 listen 的 EADDRINUSE。
// 原来：此前的网络命名空间模拟都只认 127.0.0.1（绑 127.0.0.2 落到 127.0.0.1 上、报的也是 127.0.0.1），SO_REUSEPORT 的第二个一律 EADDRINUSE。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。整个在一个新的网络命名空间里跑。
// 用法：netaddr <基目录>（得还不存在）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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
#include <sys/wait.h>
#include <unistd.h>

static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static const int P1 = 21001, P2 = 21002, P3 = 21003, PU = 21004, PR = 21005, PA = 21006, PU2 = 21007;

static struct sockaddr_in at(const char *ip, int port) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, ip, &a.sin_addr);
  return a;
}
static const char *show(const struct sockaddr_in *a, char *b, size_t n) {
  char ip[32];
  inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
  const int p = ntohs(a->sin_port);
  if (p == 0 || p == P1 || p == P2 || p == P3 || p == PU || p == PR || p == PA || p == PU2) snprintf(b, n, "%s:%d", ip, p);
  else snprintf(b, n, "%s:临时端口", ip);
  return b;
}
static const char *name_of(int s, int peer, char *b, size_t n) {
  struct sockaddr_in a;
  socklen_t l = sizeof a;
  memset(&a, 0, sizeof a);
  if ((peer ? getpeername(s, (void *)&a, &l) : getsockname(s, (void *)&a, &l)) != 0) {
    snprintf(b, n, "%s", strerror(errno));
    return b;
  }
  return show(&a, b, n);
}
// 绑：opt 1 = SO_REUSEADDR、2 = SO_REUSEPORT
static int sock_at(int type, const char *ip, int port, int opt, const char **res) {
  int s = socket(AF_INET, type, 0), one = 1;
  if (opt & 1) setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (opt & 2) setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
  struct sockaddr_in a = at(ip, port);
  const long r = bind(s, (void *)&a, sizeof a);
  *res = R(r);
  if (r) {
    close(s);
    return -1;
  }
  return s;
}
static int lo_up(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  ioctl(s, SIOCGIFFLAGS, &r);
  r.ifr_flags |= IFF_UP;
  int rc = ioctl(s, SIOCSIFFLAGS, &r);
  close(s);
  return rc;
}
// 连 ip:port；连上了回连出去的那一头（-1 = 没连上，*res 是错）
static int conn(const char *ip, int port, const char **res) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = at(ip, port);
  const long r = connect(s, (void *)&a, sizeof a);
  *res = R(r);
  if (r) {
    close(s);
    return -1;
  }
  return s;
}
// 哪一个监听的有连接排着（poll 一下）
static int pending(int l) {
  struct pollfd p = {l, POLLIN, 0};
  return poll(&p, 1, 200) == 1;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  if (unshare(CLONE_NEWNET)) {
    printf("unshare(CLONE_NEWNET)=%s\n", strerror(errno));
    return 1;
  }
  const char *r1, *r2, *r3, *r4;
  char b1[64], b2[64], b3[64], b4[64];
  // A1 lo 起来之前：127.0.0.1 照绑（内核只认这一个）、127.0.0.2 不行
  int x = sock_at(SOCK_STREAM, "127.0.0.1", 0, 0, &r1);
  int y = sock_at(SOCK_STREAM, "127.0.0.2", 0, 0, &r2);
  printf("A1 lo 起来之前 绑 127.0.0.1=%s 127.0.0.2=%s\n", r1, r2);
  if (x >= 0) close(x);
  if (y >= 0) close(y);
  if (lo_up()) printf("lo 起不来=%s\n", strerror(errno));

  // A2 lo 起来之后：127.0.0.2、127.1.2.3、127.255.255.254 照绑；同一个端口 127.0.0.1 和 127.0.0.2 各绑各的
  int l2 = sock_at(SOCK_STREAM, "127.0.0.2", P1, 0, &r1);
  int l1 = sock_at(SOCK_STREAM, "127.0.0.1", P1, 0, &r2);
  int l3 = sock_at(SOCK_STREAM, "127.1.2.3", P1, 0, &r3);
  int l4 = sock_at(SOCK_STREAM, "127.255.255.254", P2, 0, &r4);
  printf("A2 绑 127.0.0.2:%d=%s 127.0.0.1:%d=%s 127.1.2.3:%d=%s 127.255.255.254:%d=%s\n", P1, r1, P1, r2, P1, r3, P2, r4);
  printf("A2 getsockname %s %s %s %s\n", l2 >= 0 ? name_of(l2, 0, b1, sizeof b1) : "-", l1 >= 0 ? name_of(l1, 0, b2, sizeof b2) : "-",
         l3 >= 0 ? name_of(l3, 0, b3, sizeof b3) : "-", l4 >= 0 ? name_of(l4, 0, b4, sizeof b4) : "-");
  // 0.0.0.0 上同一个端口：别的地址绑着的时候 EADDRINUSE
  int lz = sock_at(SOCK_STREAM, "0.0.0.0", P1, 0, &r1);
  printf("A2 再绑 0.0.0.0:%d=%s\n", P1, r1);
  if (lz >= 0) close(lz);
  if (l1 >= 0) listen(l1, 4);
  if (l2 >= 0) listen(l2, 4);
  if (l3 >= 0) listen(l3, 4);

  // A3 连 127.0.0.2：到的是 127.0.0.2 上的那个；连出去那一头的本地地址、接进来那一头的两个地址
  int c = conn("127.0.0.2", P1, &r1);
  printf("A3 连 127.0.0.2:%d=%s 排着的：127.0.0.1 那个=%d 127.0.0.2 那个=%d 127.1.2.3 那个=%d\n", P1, r1, l1 >= 0 && pending(l1), l2 >= 0 && pending(l2), l3 >= 0 && pending(l3));
  if (c >= 0) {
    int a = accept(l2, NULL, NULL);
    printf("A3 连出去的 本地=%s 对面=%s；接进来的 本地=%s 对面=%s\n", name_of(c, 0, b1, sizeof b1), name_of(c, 1, b2, sizeof b2), a >= 0 ? name_of(a, 0, b3, sizeof b3) : "-",
           a >= 0 ? name_of(a, 1, b4, sizeof b4) : "-");
    if (a >= 0) close(a);
    close(c);
  }
  c = conn("127.1.2.3", P1, &r1);
  printf("A3 连 127.1.2.3:%d=%s 排着的：127.0.0.1 那个=%d 127.0.0.2 那个=%d 127.1.2.3 那个=%d\n", P1, r1, l1 >= 0 && pending(l1), l2 >= 0 && pending(l2), l3 >= 0 && pending(l3));
  if (c >= 0) {
    int a = accept(l3, NULL, NULL);
    printf("A3 连出去的 本地=%s；接进来的 本地=%s\n", name_of(c, 0, b1, sizeof b1), a >= 0 ? name_of(a, 0, b3, sizeof b3) : "-");
    if (a >= 0) close(a);
    close(c);
  }
  // A4 没人绑的地址
  c = conn("127.0.0.3", P1, &r1);
  printf("A4 连 127.0.0.3:%d=%s\n", P1, r1);
  if (c >= 0) close(c);

  // A5 「任意」上听的：连哪个 127.x 都到它；接进来的那一头本地地址是对面连的那个
  int la = sock_at(SOCK_STREAM, "0.0.0.0", PA, 0, &r1);
  if (la >= 0) listen(la, 4);
  c = conn("127.0.0.9", PA, &r2);
  printf("A5 绑 0.0.0.0:%d=%s 连 127.0.0.9=%s\n", PA, r1, r2);
  if (c >= 0) {
    int a = accept(la, NULL, NULL);
    printf("A5 连出去的 本地=%s 对面=%s；接进来的 本地=%s 对面=%s\n", name_of(c, 0, b1, sizeof b1), name_of(c, 1, b2, sizeof b2), a >= 0 ? name_of(a, 0, b3, sizeof b3) : "-",
           a >= 0 ? name_of(a, 1, b4, sizeof b4) : "-");
    if (a >= 0) close(a);
    close(c);
  }

  // A6 UDP：绑 127.0.0.2；没绑的往它发，收的那一头报的来源、发的那一头之后的 getsockname
  int u = sock_at(SOCK_DGRAM, "127.0.0.2", PU, 0, &r1);
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in to = at("127.0.0.2", PU);
  long sr = sendto(s, "hi", 2, 0, (void *)&to, sizeof to);
  printf("A6 UDP 绑 127.0.0.2:%d=%s 发=%s\n", PU, r1, R(sr));
  if (u >= 0) {
    char buf[8];
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    memset(&from, 0, sizeof from);
    long n = recvfrom(u, buf, sizeof buf, MSG_DONTWAIT, (void *)&from, &fl);
    printf("A6 收=%ld 来源=%s 发的那一头本地=%s\n", n, n >= 0 ? show(&from, b1, sizeof b1) : strerror(errno), name_of(s, 0, b2, sizeof b2));
  }
  close(s);
  // 往 127.0.0.3 发（没人收）：发得出去
  s = socket(AF_INET, SOCK_DGRAM, 0);
  to = at("127.0.0.3", PU);
  printf("A6 往 127.0.0.3:%d 发=%s\n", PU, R(sendto(s, "x", 1, 0, (void *)&to, sizeof to)));
  close(s);

  // A7 SO_REUSEPORT（TCP）：两个都设了照绑、都能 listen；第三个没设的 EADDRINUSE；别的用户设了的也 EADDRINUSE
  int p1 = sock_at(SOCK_STREAM, "127.0.0.1", PR, 2, &r1);
  int p2 = sock_at(SOCK_STREAM, "127.0.0.1", PR, 2, &r2);
  int p3 = sock_at(SOCK_STREAM, "127.0.0.1", PR, 0, &r3);
  printf("A7 SO_REUSEPORT 第一个=%s 第二个=%s 没设的=%s", r1, r2, r3);
  const char *ls1 = p1 >= 0 ? R(listen(p1, 4)) : "-";  // 分开写：参数的求值次序没有定
  const char *ls2 = p2 >= 0 ? R(listen(p2, 4)) : "-";
  printf(" listen=%s,%s\n", ls1, ls2);
  if (p3 >= 0) close(p3);
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(9);
    const char *rr;
    int q = sock_at(SOCK_STREAM, "127.0.0.1", PR, 2, &rr);
    printf("A7 别的用户（1000）也设了 SO_REUSEPORT=%s\n", rr);
    if (q >= 0) close(q);
    _exit(0);
  }
  waitpid(k, NULL, 0);
  // 连三次：都连得上，落在两个监听的上（合起来三个）
  int got = 0;
  for (int i = 0; i < 3; i++) {
    int cc = conn("127.0.0.1", PR, &r1);
    if (cc >= 0) close(cc);
  }
  for (int i = 0; i < 2; i++) {
    int l = i ? p2 : p1;
    if (l < 0) continue;
    fcntl(l, F_SETFL, O_NONBLOCK);
    int a;
    while ((a = accept(l, NULL, NULL)) >= 0) got++, close(a);
  }
  printf("A7 连三次 两个监听的一共接到=%d\n", got);
  // A8 SO_REUSEPORT（UDP）：两个都设了照绑
  int q1 = sock_at(SOCK_DGRAM, "127.0.0.1", PU2, 2, &r1);
  int q2 = sock_at(SOCK_DGRAM, "127.0.0.1", PU2, 2, &r2);
  int q3 = sock_at(SOCK_DGRAM, "127.0.0.1", PU2, 0, &r3);
  printf("A8 UDP SO_REUSEPORT 第一个=%s 第二个=%s 没设的=%s\n", r1, r2, r3);
  // A9 SO_REUSEADDR（TCP）：两个都设了、都没 listen 能绑在一起；第一个 listen 了，第二个 listen EADDRINUSE
  int a1 = sock_at(SOCK_STREAM, "127.0.0.1", P3, 1, &r1);
  int a2 = sock_at(SOCK_STREAM, "127.0.0.1", P3, 1, &r2);
  printf("A9 SO_REUSEADDR 两个都绑=%s,%s", r1, r2);
  const char *la1 = a1 >= 0 ? R(listen(a1, 4)) : "-";
  const char *la2 = a2 >= 0 ? R(listen(a2, 4)) : "-";
  printf(" listen=%s,%s\n", la1, la2);
  (void)q1, (void)q2, (void)q3, (void)l4;
  printf("完\n");
  return 0;
}

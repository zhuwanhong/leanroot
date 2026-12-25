// 网络命名空间：unshare(CLONE_NEWNET) 之后只有 lo、而且是 down 的（/proc/net/dev、if_nametoindex、SIOCGIFCONF）；
// lo 起来之前连 127.0.0.1 ENETUNREACH、bind / listen 照行；起来之后里面自己连得通、跟外面的端口各管各的（外面 bind 着的那个端口里面照样 bind 得上、
// 里面连不到外面的服务）；getsockname / getpeername / accept / recvfrom 报的都是 127.0.0.1；UDP 在里面收发；抽象 Unix 名字各管各的（两个方向）；
// 连外面的地址 ENETUNREACH；lo 起来之后才有 127.0.0.1（SIOCGIFADDR / SIOCGIFCONF），再放下来地址还在、发出去的数据报没了；
// SIOCGIFMTU / SIOCGIFNAME / SIOCGIFHWADDR、没有的网卡 ENODEV；外面的进程 setns 进去看得见里面的服务；降了权的 EPERM。
// 用法：netns <基目录>（得还不存在）
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
#define DO(v, x) const char *v = R(x)
static const int PORT = 47321, UPORT = 47322;
static struct sockaddr_in lo4(int port) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  return a;
}
static int listen_on(int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in a = lo4(port);
  if (bind(s, (void *)&a, sizeof a) || listen(s, 4)) {
    int e = errno;
    close(s);
    errno = e;
    return -1;
  }
  return s;
}
static long connect_to(int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = lo4(port);
  long r = connect(s, (void *)&a, sizeof a);
  int e = errno;
  close(s);
  errno = e;
  return r;
}
static long udp_send(int port) {  // 往 127.0.0.1:port 发一个数据报（没人收也算发出去了）
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = lo4(port);
  long r = sendto(s, "x", 1, 0, (void *)&a, sizeof a);
  int e = errno;
  close(s);
  errno = e;
  return r;
}
static int ifaces(void) {  // /proc/net/dev 里几块网卡
  FILE *f = fopen("/proc/net/dev", "r");
  if (!f) return -1;
  char line[512];
  int n = 0;
  while (fgets(line, sizeof line, f))
    if (strchr(line, ':')) n++;
  fclose(f);
  return n;
}
static int lo_up(int set) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  if (ioctl(s, SIOCGIFFLAGS, &r)) {
    close(s);
    return -2;
  }
  if (set) {
    r.ifr_flags |= IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &r)) {
      close(s);
      return -3;
    }
  }
  close(s);
  return (r.ifr_flags & IFF_UP) != 0;
}
static int ifconf_count(void) {  // SIOCGIFCONF：有地址的网卡几块
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq rs[16];
  struct ifconf c = {.ifc_len = sizeof rs, .ifc_req = rs};
  int n = ioctl(s, SIOCGIFCONF, &c) ? -1 : (int)(c.ifc_len / sizeof(struct ifreq));
  close(s);
  return n;
}
static const char *lo_addr(void) {  // SIOCGIFADDR：lo 的地址（没有：错误）
  static char b[64];
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  if (ioctl(s, SIOCGIFADDR, &r)) snprintf(b, sizeof b, "%s", strerror(errno));
  else inet_ntop(AF_INET, &((struct sockaddr_in *)&r.ifr_addr)->sin_addr, b, sizeof b);
  close(s);
  return b;
}
static const char *lo_misc(void) {  // MTU、1 号叫什么、硬件地址的种类、没有的网卡
  static char b[128];
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  int mtu = ioctl(s, SIOCGIFMTU, &r) ? -1 : r.ifr_mtu;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  int hw = ioctl(s, SIOCGIFHWADDR, &r) ? -1 : r.ifr_hwaddr.sa_family;
  memset(&r, 0, sizeof r);
  r.ifr_ifindex = 1;
  char n1[IFNAMSIZ + 1] = "";
  if (ioctl(s, SIOCGIFNAME, &r)) snprintf(n1, sizeof n1, "-");
  else snprintf(n1, sizeof n1, "%s", r.ifr_name);
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "eth9");
  const char *e9 = ioctl(s, SIOCGIFFLAGS, &r) ? strerror(errno) : "ok";
  close(s);
  snprintf(b, sizeof b, "mtu=%d 1 号=%s 硬件=%d eth9=%s", mtu, n1, hw, e9);
  return b;
}
static int lo_down(void) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq r;
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  int rc = ioctl(s, SIOCGIFFLAGS, &r);
  r.ifr_flags &= ~IFF_UP;
  if (!rc) rc = ioctl(s, SIOCSIFFLAGS, &r);
  memset(&r, 0, sizeof r);
  strcpy(r.ifr_name, "lo");
  if (!rc) rc = ioctl(s, SIOCGIFFLAGS, &r);
  close(s);
  return rc ? -1 : r.ifr_flags & 0xffff;
}
static const char *v4(const struct sockaddr_in *a, char *b, size_t n) {
  inet_ntop(AF_INET, &a->sin_addr, b, (socklen_t)n);
  return b;
}
static struct sockaddr_un abs_name(const char *nm, socklen_t *len) {
  struct sockaddr_un ua = {.sun_family = AF_UNIX};
  size_t k = strlen(nm);
  memcpy(ua.sun_path + 1, nm, k);
  *len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + k);
  return ua;
}
static int child(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    alarm(30);  // 哪一格卡住了（收不到的数据报、连不上的 accept）：这一步被 SIGALRM 杀掉、打一行 status，不把整趟拖死
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}

static void s1(void) {
  int outer = listen_on(PORT);  // 外面占着这个端口
  int au = socket(AF_UNIX, SOCK_STREAM, 0);
  socklen_t al;
  struct sockaddr_un ua = abs_name("netns-judge", &al);
  DO(ab, bind(au, (void *)&ua, al));
  listen(au, 4);
  int ao = socket(AF_UNIX, SOCK_STREAM, 0);
  socklen_t aol;
  struct sockaddr_un uo = abs_name("netns-judge-out", &aol);
  bind(ao, (void *)&uo, aol);
  listen(ao, 4);
  char a0[64] = "", a1[64] = "";
  readlink("/proc/self/ns/net", a0, sizeof a0 - 1);
  printf("N0 外面 listen=%s 抽象名字=%s 外面的网卡多于 1 块=%s\n", R(outer), ab, ifaces() > 1 ? "yes" : "no");
  DO(u, unshare(CLONE_NEWNET));
  readlink("/proc/self/ns/net", a1, sizeof a1 - 1);
  printf("N1 unshare=%s ns/net 换了=%s 网卡=%d lo 起着=%d if_nametoindex(lo)=%u eth0=%u 有地址的=%d lo 的地址=%s\n", u, strcmp(a0, a1) ? "yes" : "no", ifaces(),
         lo_up(0), if_nametoindex("lo"), if_nametoindex("eth0"), ifconf_count(), lo_addr());
  printf("N1 %s\n", lo_misc());
  DO(c0, connect_to(PORT));
  DO(s0, udp_send(UPORT));
  int l0 = listen_on(PORT);
  printf("N2 lo 起来之前：连外面那个端口=%s UDP 发=%s 自己 listen=%s\n", c0, s0, R(l0));
  if (l0 >= 0) close(l0);
  int up = lo_up(1);  // 先起来再数（printf 的参数谁先算没规定 —— 第一版在 x86_64 上先数了）
  printf("N3 把 lo 起来=%d 有地址的=%d lo 的地址=%s\n", up, ifconf_count(), lo_addr());
  int in = listen_on(PORT);
  int cs = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in t = lo4(PORT), me, peer, acc;
  DO(c1, connect(cs, (void *)&t, sizeof t));
  socklen_t ml = sizeof me, pl = sizeof peer, cl = sizeof acc;
  getsockname(cs, (void *)&me, &ml);
  getpeername(cs, (void *)&peer, &pl);
  int as = accept(in, (void *)&acc, &cl);
  char b1[32], b2[32], b3[32];
  printf("N3 里面 listen 同一个端口=%s 里面连自己=%s 自己是=%s 对方是=%s:%d accept 看见的=%s 端口对得上=%s\n", R(in), c1, v4(&me, b1, sizeof b1),
         v4(&peer, b2, sizeof b2), ntohs(peer.sin_port), v4(&acc, b3, sizeof b3), acc.sin_port == me.sin_port ? "yes" : "no");
  if (as >= 0) close(as);
  close(cs);
  if (in >= 0) close(in);
  DO(c2, connect_to(PORT));
  printf("N4 里面那个关了之后连（外面那个还在）=%s\n", c2);
  // UDP：里面收发
  int us = socket(AF_INET, SOCK_DGRAM, 0), uc = socket(AF_INET, SOCK_DGRAM, 0);
  struct timeval tv = {3, 0};  // 收不到就是收不到（3 秒），别一直等
  setsockopt(us, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  struct sockaddr_in ua4 = lo4(UPORT), from;
  DO(ub, bind(us, (void *)&ua4, sizeof ua4));
  DO(usd, sendto(uc, "ping", 4, 0, (void *)&ua4, sizeof ua4));
  char ubuf[8] = "";
  socklen_t fl = sizeof from;
  ssize_t un = recvfrom(us, ubuf, sizeof ubuf - 1, 0, (void *)&from, &fl);
  printf("N5 UDP bind=%s sendto=%s recvfrom=%zd 内容=%s 从=%s\n", ub, usd, un, un > 0 ? ubuf : "", v4(&from, b1, sizeof b1));
  close(us);
  close(uc);
  // 往回发：服务那头照 recvfrom 报的来源回信，客户那头收得到；客户自己的端口（getsockname）跟服务看见的一样 —— 临时端口两边对得上
  int es = socket(AF_INET, SOCK_DGRAM, 0), ec = socket(AF_INET, SOCK_DGRAM, 0);
  setsockopt(es, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(ec, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  struct sockaddr_in ea = lo4(UPORT + 1), src, mine, back;
  bind(es, (void *)&ea, sizeof ea);
  sendto(ec, "q", 1, 0, (void *)&ea, sizeof ea);
  char eb[4];
  socklen_t sl = sizeof src, ml2 = sizeof mine, bl = sizeof back;
  recvfrom(es, eb, sizeof eb, 0, (void *)&src, &sl);
  DO(er, sendto(es, "a", 1, 0, (void *)&src, sl));
  ssize_t en = recvfrom(ec, eb, sizeof eb, 0, (void *)&back, &bl);
  getsockname(ec, (void *)&mine, &ml2);
  printf("N6 UDP 回信=%s 收到=%zd 来源端口=%s 自己的端口跟服务看见的一样=%s\n", er, en, back.sin_port == ea.sin_port ? "对" : "不对",
         mine.sin_port == src.sin_port ? "yes" : "no");
  close(es);
  close(ec);
  // 没 bind 就 listen：内核替它挑一个端口、绑的是「任意」；连得上那个端口。bind 端口 0：报回来的端口发得到
  int nl = socket(AF_INET, SOCK_STREAM, 0);
  DO(lr, listen(nl, 4));
  struct sockaddr_in la;
  socklen_t lal = sizeof la;
  getsockname(nl, (void *)&la, &lal);
  DO(lc, connect_to(ntohs(la.sin_port)));
  int z = socket(AF_INET, SOCK_DGRAM, 0), zc = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in za = lo4(0), zg;
  socklen_t zl = sizeof zg;
  setsockopt(z, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  DO(zb, bind(z, (void *)&za, sizeof za));
  getsockname(z, (void *)&zg, &zl);
  sendto(zc, "z", 1, 0, (void *)&zg, sizeof zg);
  ssize_t zn = recv(z, eb, sizeof eb, 0);
  printf("N6 没 bind 就 listen=%s 绑的是=%s 有端口=%s 连它=%s；bind 端口 0=%s 报回来的端口发得到=%s\n", lr, v4(&la, b1, sizeof b1), la.sin_port ? "yes" : "no", lc, zb,
         zn == 1 ? "yes" : "no");
  close(nl);
  close(z);
  close(zc);
  // 抽象 Unix 名字：里面的跟外面的各管各的（两个方向）
  int bu = socket(AF_UNIX, SOCK_STREAM, 0);
  DO(ab2, bind(bu, (void *)&ua, al));
  listen(bu, 4);
  int cu = socket(AF_UNIX, SOCK_STREAM, 0);
  socklen_t ol;
  struct sockaddr_un only_out = abs_name("netns-judge-out", &ol);
  DO(cu1, connect(cu, (void *)&only_out, ol));
  close(cu);
  printf("N7 里面 bind 外面占着的抽象名字=%s 连只有外面有的抽象名字=%s\n", ab2, cu1);
  int ds = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in g = {.sin_family = AF_INET, .sin_port = htons(53)};
  inet_pton(AF_INET, "8.8.8.8", &g.sin_addr);
  DO(c3, connect(ds, (void *)&g, sizeof g));
  int ts = socket(AF_INET, SOCK_STREAM, 0);
  DO(c4, connect(ts, (void *)&g, sizeof g));
  printf("N8 连外面的地址：UDP connect=%s TCP connect=%s\n", c3, c4);
  // 再把 lo 放下来：地址还在；发出去的包没了（TCP 的 connect 会一直等到超时 —— 这里不试）
  int dfl = lo_down();
  int nconf = ifconf_count();
  DO(s5, udp_send(UPORT));
  int l5 = listen_on(PORT);
  printf("N11 lo 放下来=%#x 有地址的=%d lo 的地址=%s UDP 发=%s listen=%s\n", dfl, nconf, lo_addr(), s5, R(l5));
}
// 外面的进程 setns 进孩子的网络命名空间：看得见孩子在里面 listen 的那个
static void s9(void) {
  int pp[2], qq[2];
  if (pipe(pp) || pipe(qq)) return;
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    unshare(CLONE_NEWNET);
    lo_up(1);
    int l = listen_on(PORT);
    socklen_t al;
    struct sockaddr_un ua = abs_name("netns-judge-in", &al);
    int u = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(u, (void *)&ua, al);
    listen(u, 4);
    char x = l >= 0 ? 1 : 0;
    if (write(pp[1], &x, 1) != 1) _exit(1);
    if (read(qq[0], &x, 1) != 1) _exit(1);
    _exit(0);
  }
  char x;
  if (read(pp[0], &x, 1) != 1) return;
  socklen_t al;
  struct sockaddr_un ua = abs_name("netns-judge-in", &al);
  int u = socket(AF_UNIX, SOCK_STREAM, 0);
  DO(before, connect(u, (void *)&ua, al));
  close(u);
  DO(cb, connect_to(PORT));
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/ns/net", (int)k);
  int fd = open(p, O_RDONLY);
  DO(sn, setns(fd, CLONE_NEWNET));
  DO(ca, connect_to(PORT));
  u = socket(AF_UNIX, SOCK_STREAM, 0);
  DO(after, connect(u, (void *)&ua, al));
  close(u);
  printf("N9 外面：连孩子里面的服务=%s 抽象名字=%s setns 进去=%s 之后连=%s 抽象名字=%s\n", cb, before, sn, ca, after);
  if (write(qq[1], &x, 1) != 1) return;
  waitpid(k, NULL, 0);
}
static void s10(void) {
  if (setresuid(1000, 1000, 1000)) printf("as: %s\n", strerror(errno));
  DO(u, unshare(CLONE_NEWNET));
  printf("N10 降了权 unshare=%s\n", u);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  void (*steps[])(void) = {s1, s9, s10};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  return 0;
}

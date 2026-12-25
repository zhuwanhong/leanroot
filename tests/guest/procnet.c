// /proc/net/{tcp,tcp6,udp,udp6,unix}：netstat、lsof -i、ss（sock_diag 用不了的时候）读的就是这几个。
// 一行一个 socket：本地 / 对面地址（十六进制、照本机字节序）、状态、发 / 收队列、建它的那个的 uid、inode；unix 的是 Flags（监听着的 00010000）、Type、St、inode、路径。
// 原来：leanroot宿主不让 App 读（安卓 10 起 SELinux 挡 /proc/net —— EACCES），其他宿主根本没有这几个文件。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。整个在一个新的网络命名空间里跑（里面只有自己建的 socket）；
// 只比有意义的那几列（sl、计时器、引用数、内核指针那些不比），地址和端口换成名字、inode 换成是哪一个。
// 用法：procnet <基目录>（得还不存在）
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
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/sockios.h>

typedef struct {
  const char *name;
  unsigned long ino;
} Named;
static Named socks[64];
static int ns;
static const char *ptables[16];
static unsigned short ports[16];
static const char *pnames[16];
static int np;
static char base[256];

static unsigned long ino_of(int fd) {
  struct stat st;
  return fstat(fd, &st) ? 0 : (unsigned long)st.st_ino;
}
static void name_fd(const char *n, int fd) { socks[ns++] = (Named){n, ino_of(fd)}; }
static void name_port(const char *table, const char *n, unsigned short p) {
  if (p) ptables[np] = table, ports[np] = p, pnames[np++] = n;
}
static unsigned short port_of(int fd) {
  struct sockaddr_storage ss;
  socklen_t l = sizeof ss;
  if (getsockname(fd, (struct sockaddr *)&ss, &l)) return 0;
  return ntohs(ss.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&ss)->sin6_port : ((struct sockaddr_in *)&ss)->sin_port);
}
static const char *who_ino(unsigned long ino) {
  if (!ino) return "(0)";
  for (int i = 0; i < ns; i++)
    if (socks[i].ino == ino) return socks[i].name;
  return NULL;
}
static void port_str(const char *table, unsigned p, char *o, size_t n) {
  for (int i = 0; i < np; i++)
    if (strcmp(ptables[i], table) == 0 && ports[i] == p) {
      snprintf(o, n, "%s", pnames[i]);
      return;
    }
  snprintf(o, n, p ? (p >= 32768 ? "临时端口" : "%u") : "0", p);
}

static int tcp4(const char *ip, unsigned short port, int dgram) {
  int s = socket(AF_INET, dgram ? SOCK_DGRAM : SOCK_STREAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, ip, &a.sin_addr);
  if (bind(s, (struct sockaddr *)&a, sizeof a)) printf("bind %s=%s\n", ip, strerror(errno));
  return s;
}
static int tcp6(const char *ip, int dgram, int v6only) {
  int s = socket(AF_INET6, dgram ? SOCK_DGRAM : SOCK_STREAM, 0);
  if (s < 0) return -1;
  setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
  struct sockaddr_in6 a = {.sin6_family = AF_INET6};
  inet_pton(AF_INET6, ip, &a.sin6_addr);
  if (bind(s, (struct sockaddr *)&a, sizeof a)) printf("bind %s=%s\n", ip, strerror(errno));
  return s;
}
static void conn4(int s, unsigned short port) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (connect(s, (struct sockaddr *)&a, sizeof a)) printf("connect=%s\n", strerror(errno));
}
static int unix_sock(int type, const char *path, int abstract) {
  int s = socket(AF_UNIX, type, 0);
  if (!path) return s;
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  socklen_t l;
  if (abstract) {
    a.sun_path[0] = 0;
    strcpy(a.sun_path + 1, path);
    l = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(path);
  } else {
    strcpy(a.sun_path, path);
    l = sizeof a;
  }
  if (bind(s, (struct sockaddr *)&a, l)) printf("bind unix %s=%s\n", path, strerror(errno));
  return s;
}

// 一个 inet 文件：头一行照抄，每一行解出本地 / 对面 / 状态 / 队列 / uid / inode
static void dump_inet(const char *file, int v6) {
  char path[64];
  snprintf(path, sizeof path, "/proc/net/%s", file);
  FILE *f = fopen(path, "r");
  if (!f) {
    printf("%s 开=%s\n", path, strerror(errno));
    return;
  }
  char line[512];
  if (fgets(line, sizeof line, f)) printf("%s 头=%s", file, line);
  char out[64][400];
  int no = 0, other = 0;
  while (fgets(line, sizeof line, f)) {
    char la[64], ra[64];
    unsigned lp, rp, st, txq, rxq, uid;
    unsigned long ino;
    if (sscanf(line, " %*d: %63[0-9A-Fa-f]:%x %63[0-9A-Fa-f]:%x %x %x:%x %*x:%*x %*x %u %*d %lu", la, &lp, ra, &rp, &st, &txq, &rxq, &uid, &ino) != 9) {
      printf("%s 解不开：%s", file, line);
      continue;
    }
    const char *w = who_ino(ino);
    if (!w) {
      other++;
      continue;
    }
    char lt[64], rt[64], lps[32], rps[32];
    unsigned char b[16];
    for (int k = 0; k < (v6 ? 4 : 1); k++) {
      unsigned x;
      sscanf(la + 8 * k, "%8x", &x);
      memcpy(b + 4 * k, &x, 4);  // 内核照本机字节序把那几个字印出来
    }
    inet_ntop(v6 ? AF_INET6 : AF_INET, b, lt, sizeof lt);
    for (int k = 0; k < (v6 ? 4 : 1); k++) {
      unsigned x;
      sscanf(ra + 8 * k, "%8x", &x);
      memcpy(b + 4 * k, &x, 4);
    }
    inet_ntop(v6 ? AF_INET6 : AF_INET, b, rt, sizeof rt);
    port_str(file, lp, lps, sizeof lps);
    port_str(file, rp, rps, sizeof rps);
    if (no < 64) snprintf(out[no++], sizeof out[0], "  %s 本地=%s:%s 对面=%s:%s 状态=%02X 发=%u 收=%u uid=%u 十六进制位数=%zu", w, lt, lps, rt, rps, st, txq, rxq, uid, strlen(la));
  }
  fclose(f);
  // 内核按哈希桶的次序列：排一下再印
  for (int i = 0; i < no; i++)
    for (int j = i + 1; j < no; j++)
      if (strcmp(out[i], out[j]) > 0) {
        char t[400];
        memcpy(t, out[i], sizeof t), memcpy(out[i], out[j], sizeof t), memcpy(out[j], t, sizeof t);
      }
  for (int i = 0; i < no; i++) printf("%s %s\n", file, out[i]);
  printf("%s 别的 %d 条\n", file, other);
}
static void dump_unix(void) {
  FILE *f = fopen("/proc/net/unix", "r");
  if (!f) {
    printf("/proc/net/unix 开=%s\n", strerror(errno));
    return;
  }
  char line[512];
  if (fgets(line, sizeof line, f)) printf("unix 头=%s", line);
  char out[64][420];
  int no = 0, other = 0;
  while (fgets(line, sizeof line, f)) {
    unsigned proto, flags, type, st;
    unsigned long ino;
    char p[256] = "";
    if (sscanf(line, "%*[0-9a-fA-F]: %*x %x %x %x %x %lu %255[^\n]", &proto, &flags, &type, &st, &ino, p) < 5) {
      printf("unix 解不开：%s", line);
      continue;
    }
    const char *w = who_ino(ino);
    if (!w) {
      other++;
      continue;
    }
    char shown[280];
    const size_t bl = strlen(base);
    if (!strncmp(p, base, bl)) snprintf(shown, sizeof shown, "<目录>%s", p + bl);
    else snprintf(shown, sizeof shown, "%s", p);
    if (no < 64) snprintf(out[no++], sizeof out[0], "  %s Protocol=%x Flags=%08X Type=%04X St=%02X 路径=%s", w, proto, flags, type, st, shown);
  }
  fclose(f);
  for (int i = 0; i < no; i++)
    for (int j = i + 1; j < no; j++)
      if (strcmp(out[i], out[j]) > 0) {
        char t[420];
        memcpy(t, out[i], sizeof t), memcpy(out[i], out[j], sizeof t), memcpy(out[j], t, sizeof t);
      }
  for (int i = 0; i < no; i++) printf("unix%s\n", out[i]);
  printf("unix 别的 %d 条\n", other);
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
  int c = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq ifr = {0};
  strcpy(ifr.ifr_name, "lo");
  ioctl(c, SIOCGIFFLAGS, &ifr);
  ifr.ifr_flags |= IFF_UP;
  if (ioctl(c, SIOCSIFFLAGS, &ifr)) printf("lo up=%s\n", strerror(errno));
  close(c);

  // TCP（v4）：监听着的（backlog 7）、连上去的、接进来的（对面写了 5 个字节没读）
  int t1 = tcp4("127.0.0.1", 0, 0);
  listen(t1, 7);
  name_fd("T1 监听", t1), name_port("tcp", "端口T1", port_of(t1));
  int t2 = socket(AF_INET, SOCK_STREAM, 0);
  conn4(t2, port_of(t1));
  int t3 = accept(t1, NULL, NULL);
  name_fd("T2 连出去的", t2), name_fd("T3 接进来的", t3);
  if (write(t2, "hello", 5) != 5) printf("write 不对\n");
  struct pollfd pf = {t3, POLLIN, 0};
  poll(&pf, 1, 2000);
  for (int k = 0; k < 100; k++) {  // 等对面回了确认（发队列 = 还没确认的字节）
    int q = -1;
    if (ioctl(t2, SIOCOUTQ, &q) == 0 && q == 0) break;
    usleep(10000);
  }
  // 绑了没监听的
  int t4 = tcp4("127.0.0.1", 0, 0);
  name_fd("T4 绑了没监听", t4), name_port("tcp", "端口T4", port_of(t4));
  // 没绑的不在表里（内核：没进哈希表）
  int t5 = socket(AF_INET, SOCK_STREAM, 0);
  name_fd("T5 没绑", t5);
  // 绑在「任意」上监听的
  int t6 = tcp4("0.0.0.0", 0, 0);
  listen(t6, 300);
  name_fd("T6 任意地址监听", t6), name_port("tcp", "端口T6", port_of(t6));
  // 半关：连上、接进来，连出去的那一头 shutdown(SHUT_WR) —— 它 FIN_WAIT2、对面 CLOSE_WAIT（用 close 的话它没了描述符、inode 成 0）
  int t7 = socket(AF_INET, SOCK_STREAM, 0);
  conn4(t7, port_of(t1));
  int t8 = accept(t1, NULL, NULL);
  shutdown(t7, SHUT_WR);
  pf = (struct pollfd){t8, POLLIN, 0};
  poll(&pf, 1, 2000);
  usleep(50000);
  name_fd("T7 半关（自己关了写）", t7), name_fd("T8 半关（对面关了写）", t8);
  // TCP v6：::1 上监听的、:: 上监听的（双栈）。这台内核没有 IPv6 的照实印一句（宿主考卷那台没有、QEMU 那台有）
  int s61 = tcp6("::1", 0, 1);
  if (s61 < 0) printf("没有 IPv6：%s\n", strerror(errno));
  else {
    listen(s61, 3);
    name_fd("S1 v6 监听", s61), name_port("tcp6", "端口S1", port_of(s61));
    int s62 = tcp6("::", 0, 0);
    listen(s62, 5);
    name_fd("S2 v6 任意（双栈）", s62), name_port("tcp6", "端口S2", port_of(s62));
    int u3 = tcp6("::1", 1, 1);
    name_fd("U3 v6 绑着", u3), name_port("udp6", "端口U3", port_of(u3));
  }
  // UDP：绑着的（没连）、连上的、没绑的（不在表里）
  int u1 = tcp4("127.0.0.1", 0, 1);
  name_fd("U1 绑着", u1), name_port("udp", "端口U1", port_of(u1));
  int u2 = socket(AF_INET, SOCK_DGRAM, 0);
  conn4(u2, port_of(u1));
  name_fd("U2 连上的", u2);
  int u4 = socket(AF_INET, SOCK_DGRAM, 0);
  name_fd("U4 没绑", u4);
  // 另一个身份（1000）建的：uid 那一列
  int pp[2];
  if (pipe(pp)) return 1;
  int ready[2];
  if (pipe(ready)) return 1;
  pid_t kid = fork();
  if (kid == 0) {
    close(pp[0]), close(ready[1]);
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) printf("换身份不行\n");
    int k1 = tcp4("127.0.0.1", 0, 0);
    listen(k1, 2);
    int kx = unix_sock(SOCK_DGRAM, NULL, 0);
    unsigned long info[3] = {ino_of(k1), port_of(k1), ino_of(kx)};
    if (write(pp[1], info, sizeof info) != sizeof info) _exit(1);
    char ch;
    if (read(ready[0], &ch, 1) < 0) _exit(1);
    _exit(0);
  }
  close(pp[1]), close(ready[0]);
  unsigned long info[3];
  if (read(pp[0], info, sizeof info) != sizeof info) return 1;
  socks[ns++] = (Named){"K1 1000 建的监听", info[0]};
  name_port("tcp", "端口K1", (unsigned short)info[1]);
  socks[ns++] = (Named){"K2 1000 建的 unix 数据报", info[2]};

  // Unix：路径上监听的（backlog 4）、连上去的、接进来的；数据报绑着的；socketpair；抽象名字监听的；没绑的数据报
  char p1[300], p2[300];
  snprintf(p1, sizeof p1, "%s/s1", base);
  snprintf(p2, sizeof p2, "%s/d1", base);
  int x1 = unix_sock(SOCK_STREAM, p1, 0);
  listen(x1, 4);
  name_fd("X1 路径上监听", x1);
  int x2 = unix_sock(SOCK_STREAM, NULL, 0);
  struct sockaddr_un ua = {.sun_family = AF_UNIX};
  strcpy(ua.sun_path, p1);
  if (connect(x2, (struct sockaddr *)&ua, sizeof ua)) printf("connect unix=%s\n", strerror(errno));
  int x3 = accept(x1, NULL, NULL);
  name_fd("X2 连上去的", x2), name_fd("X3 接进来的", x3);
  int x4 = unix_sock(SOCK_DGRAM, p2, 0);
  name_fd("X4 数据报绑着", x4);
  int sp[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
  name_fd("X5 socketpair 一头", sp[0]), name_fd("X6 socketpair 另一头", sp[1]);
  // 抽象名字按网络命名空间各管各的（判据在自己那一个里）：用固定的名字，标准答案和别的趟逐字一样
  const char *an = "procnet-judge";
  int x7 = unix_sock(SOCK_STREAM, an, 1);
  listen(x7, 1);
  name_fd("X7 抽象名字监听", x7);
  int x8 = unix_sock(SOCK_SEQPACKET, NULL, 0);
  name_fd("X8 seqpacket 没绑", x8);

  dump_inet("tcp", 0);
  dump_inet("tcp6", 1);
  dump_inet("udp", 0);
  dump_inet("udp6", 1);
  dump_unix();
  // /proc/self/net/tcp 跟 /proc/net/tcp 是一个
  struct stat a, b;
  printf("N1 /proc/net 是链接=%s 指着=", lstat("/proc/net", &a) == 0 && S_ISLNK(a.st_mode) ? "yes" : "no");
  char lk[64] = "";
  if (readlink("/proc/net", lk, sizeof lk - 1) < 0) strcpy(lk, strerror(errno));
  printf("%s /proc/self/net/tcp 在=%s\n", lk, stat("/proc/self/net/tcp", &b) == 0 ? "yes" : "no");
  if (write(ready[1], "q", 1) != 1) return 1;
  waitpid(kid, NULL, 0);
  printf("完\n");
  return 0;
}

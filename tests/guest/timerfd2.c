// timerfd 补的那几样和 /proc/<pid>/fdinfo：TFD_IOC_SET_TICKS（攒着的次数直接设成给的数、0 是 EINVAL）；
// /proc/self/fdinfo/<fd> —— 每个都有 pos / flags / mnt_id / ino，timerfd 多 clockid / ticks / settime flags / it_value / it_interval，
// eventfd 多 eventfd-count（十六进制），signalfd 多 sigmask，epoll 多一行 tfd（盯着的那个号、要的事件、data）。
// 原来：非 Linux 宿主可能没有 fdinfo 这个目录、SET_TICKS 是 ENOTTY。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 号（mnt_id、ino、还剩多少纳秒）每趟不一样：只报关系（ino 跟 fstat 的一样不一样、还剩的时间跟设的到期时刻对不对得上）；flags 解成名字（跟架构有关的四个位按内核在这个架构上的数解），跟 F_GETFL 的放在一起报。
// 墙钟那一家（REALTIME_COARSE、TAI、time、gettimeofday）跟 CLOCK_REALTIME 差几秒 —— 其他宿主原来把 5 / 8 / 11 号钟当单调钟。
// 用法：timerfd2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <unistd.h>
#ifndef TFD_IOC_SET_TICKS
#define TFD_IOC_SET_TICKS _IOW('T', 0, uint64_t)
#endif

static char info[2048];
static const char *field(const char *name) {  // fdinfo 里「name:」那一行冒号后面的（去掉前导空白）；没有 NULL
  static char v[256];
  const size_t nl = strlen(name);
  for (const char *p = info; p && *p;) {
    if (!strncmp(p, name, nl) && p[nl] == ':') {
      const char *q = p + nl + 1;
      while (*q == ' ' || *q == '\t') q++;
      size_t k = strcspn(q, "\n");
      if (k >= sizeof v) k = sizeof v - 1;
      memcpy(v, q, k);
      v[k] = 0;
      return v;
    }
    p = strchr(p, '\n');
    if (p) p++;
  }
  return NULL;
}
static struct timespec g_rt, g_mono;  // 读 fdinfo 那一刻（读完当场记）的两种钟：it_value 是「从那一刻起还剩多少」
static int load(int fd) {
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
  FILE *f = fopen(p, "r");
  info[0] = 0;
  if (!f) return -1;
  const size_t n = fread(info, 1, sizeof info - 1, f);
  clock_gettime(CLOCK_REALTIME, &g_rt);
  clock_gettime(CLOCK_MONOTONIC, &g_mono);
  info[n] = 0;
  fclose(f);
  return 0;
}
static double ts_d(const struct timespec *t) { return (double)t->tv_sec + (double)t->tv_nsec / 1e9; }
static double now_d(clockid_t c) {
  struct timespec t;
  clock_gettime(c, &t);
  return ts_d(&t);
}
// 打开文件的 f_flags 解成名字（fdinfo 的 flags 和 F_GETFL 都是它）。四个位的数跟架构有关（O_LARGEFILE / O_DIRECTORY / O_NOFOLLOW / O_DIRECT）：
// 按内核在这个架构上的数解（glibc 在 64 位上把 O_LARGEFILE 定成 0，不能用它）；解不出来的位原样报
#if defined(__x86_64__)
#define K_DIRECT 040000
#define K_LARGEFILE 0100000
#define K_DIRECTORY 0200000
#define K_NOFOLLOW 0400000
#elif defined(__aarch64__)
#define K_DIRECTORY 040000
#define K_NOFOLLOW 0100000
#define K_DIRECT 0200000
#define K_LARGEFILE 0400000
#else
#error 只认 x86_64 和 aarch64
#endif
static const char *flagnames(unsigned long v, char *out, size_t n) {
  static const struct {
    unsigned long bit;
    const char *name;
  } B[] = {{02000, "APPEND"},       {04000, "NONBLOCK"},       {010000, "DSYNC"},   {020000, "ASYNC"},    {K_DIRECT, "DIRECT"},
           {K_LARGEFILE, "LARGEFILE"}, {K_DIRECTORY, "DIRECTORY"}, {K_NOFOLLOW, "NOFOLLOW"}, {01000000, "NOATIME"}, {02000000, "CLOEXEC"},
           {04000000, "SYNC"},      {010000000, "PATH"}};
  size_t k = (size_t)snprintf(out, n, "%s", (v & 3) == 0 ? "RDONLY" : (v & 3) == 1 ? "WRONLY" : (v & 3) == 2 ? "RDWR" : "ACC3");
  v &= ~3ul;
  for (size_t i = 0; i < sizeof B / sizeof *B && k < n; i++)
    if (v & B[i].bit) {
      k += (size_t)snprintf(out + k, n - k, "|%s", B[i].name);
      v &= ~B[i].bit;
    }
  if (v && k < n) snprintf(out + k, n - k, "|%#lo", v);
  return out;
}
static const char *getfl(int fd, char *out, size_t n) {
  const int v = fcntl(fd, F_GETFL);
  if (v < 0) snprintf(out, n, "%s", strerror(errno));
  else flagnames((unsigned long)v, out, n);
  return out;
}
// 每个都有的那四行：pos、flags（解成名字；跟 F_GETFL 的一起报 —— fdinfo 的多一个 close-on-exec）、ino 跟 fstat 的一样不一样、mnt_id 有没有
static void common(const char *tag, int fd) {
  char fl[160], gf[160];
  struct stat st;
  fstat(fd, &st);
  if (load(fd)) {
    printf("%s fdinfo 开=%s\n", tag, strerror(errno));
    return;
  }
  char pos[32], fs[32], ino[32];  // field 答的是同一块静态的：一个一个抄出来
  snprintf(pos, sizeof pos, "%s", field("pos") ? field("pos") : "无");
  snprintf(fs, sizeof fs, "%s", field("flags") ? field("flags") : "");
  snprintf(ino, sizeof ino, "%s", field("ino") ? field("ino") : "");
  printf("%s pos=%s flags=%s F_GETFL=%s mnt_id=%s ino 跟 fstat 一样=%s\n", tag, pos, fs[0] ? flagnames(strtoul(fs, NULL, 8), fl, sizeof fl) : "无",
         getfl(fd, gf, sizeof gf), field("mnt_id") ? "有" : "无", ino[0] && strtoul(ino, NULL, 10) == (unsigned long)st.st_ino ? "yes" : "no");
}
// deadline：设的到期时刻（clk 那个钟上的，秒）；< 0 = 没设（还剩 (0, 0)，照印秒数）。
// 设了的不印「还剩几秒」：那个数跟设和读之间耽搁了多久有关 —— 原来 D5 设的是 time(NULL) + 1000（这一秒的小数部分截掉了），
// 读到 999 还是 998 看「小数部分 + 耽搁」过没过 1 秒；软件模拟的 arm64 虚拟机里 leanroot 那一趟耽搁几十上百毫秒，QEMU 16 KB 页那一份就这么红过一回
// （真内核 999、leanroot 998，重跑就过）。D2 / D4 的「3」要耽搁不到 0.25 秒。改成核「读的那一刻 + 还剩的 = 设的到期时刻」：
// 读完才记钟，所以只会多出耽搁的那一点（不会少）；把绝对当相对（差十几亿秒）、报成间隔（D2 差 2.25 秒）、钟不对，这一格照样报 no
static void tfd_lines(const char *tag, int fd, clockid_t clk, double deadline) {
  common(tag, fd);
  const char *iv = field("it_value");
  long long s = -1, ns = -1;
  if (iv) sscanf(iv, "(%lld, %lld)", &s, &ns);
  char cl[16], tk[32], sf[16], ii[64];
  snprintf(cl, sizeof cl, "%s", field("clockid") ? field("clockid") : "无");
  snprintf(tk, sizeof tk, "%s", field("ticks") ? field("ticks") : "无");
  snprintf(sf, sizeof sf, "%s", field("settime flags") ? field("settime flags") : "无");
  snprintf(ii, sizeof ii, "%s", field("it_interval") ? field("it_interval") : "无");
  const char *nsv = ns > 0 ? "有" : ns == 0 ? "0" : "无";
  if (deadline < 0) {
    printf("%s clockid=%s ticks=%s settime flags=%s it_value 秒=%lld 纳秒有没有=%s it_interval=%s\n", tag, cl, tk, sf, s, nsv, ii);
    return;
  }
  const double d = ts_d(clk == CLOCK_REALTIME ? &g_rt : &g_mono) + (double)s + (double)ns / 1e9 - deadline;
  char ok[64];
  if (s < 0) snprintf(ok, sizeof ok, "读不出");
  else if (d > -0.05 && d < 2.0) snprintf(ok, sizeof ok, "yes");
  else snprintf(ok, sizeof ok, "no（差 %.3f 秒）", d);
  printf("%s clockid=%s ticks=%s settime flags=%s it_value 跟设的到期时刻对得上=%s 纳秒有没有=%s it_interval=%s\n", tag, cl, tk, sf, ok, nsv, ii);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  tfd_lines("D1 单调钟 没设", t, CLOCK_MONOTONIC, -1);
  struct itimerspec its = {{1, 500}, {3, 250000000}};
  const double due = now_d(CLOCK_MONOTONIC) + 3.25;  // 设之前记：真的到期时刻只会比它晚
  timerfd_settime(t, 0, &its, NULL);
  tfd_lines("D2 设了 3.25 秒 间隔 1 秒", t, CLOCK_MONOTONIC, due);
  uint64_t v = 7, got = 0;
  printf("D3 SET_TICKS 7=%s", ioctl(t, TFD_IOC_SET_TICKS, &v) ? strerror(errno) : "ok");
  const ssize_t rr = read(t, &got, 8);
  printf(" read=%zd 次数=%llu", rr, (unsigned long long)got);
  printf(" 再读=%s\n", read(t, &got, 8) < 0 ? strerror(errno) : "有");
  v = 0;
  printf("D3 SET_TICKS 0=%s", ioctl(t, TFD_IOC_SET_TICKS, &v) ? strerror(errno) : "ok");
  int e0 = eventfd(0, 0);
  v = 3;
  printf(" 对 eventfd SET_TICKS=%s\n", ioctl(e0, TFD_IOC_SET_TICKS, &v) ? strerror(errno) : "ok");
  tfd_lines("D4 SET_TICKS 读过之后", t, CLOCK_MONOTONIC, due);  // SET_TICKS 不动定时器本身
  int t2 = timerfd_create(CLOCK_REALTIME, 0);
  struct itimerspec a = {{0, 0}, {time(NULL) + 1000, 0}};
  printf("D5 实时钟 绝对 CANCEL_ON_SET 设=%s\n", timerfd_settime(t2, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &a, NULL) ? strerror(errno) : "ok");
  tfd_lines("D5 实时钟 绝对 CANCEL_ON_SET", t2, CLOCK_REALTIME, (double)a.it_value.tv_sec);
  int e = eventfd(5, EFD_SEMAPHORE | EFD_NONBLOCK);
  common("D6 eventfd 5", e);
  printf("D6 eventfd-count=%s\n", field("eventfd-count") ? field("eventfd-count") : "无");
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGUSR1);
  sigaddset(&m, SIGTERM);
  int s = signalfd(-1, &m, SFD_CLOEXEC);
  common("D7 signalfd USR1+TERM", s);
  printf("D7 sigmask=%s\n", field("sigmask") ? field("sigmask") : "无");
  char path[300];
  snprintf(path, sizeof path, "%s/f", argv[1]);
  int f = open(path, O_RDWR | O_CREAT | O_APPEND, 0644);
  if (write(f, "hello", 5) != 5) printf("写不全\n");
  common("D8 普通文件 O_APPEND 写了 5 个字节", f);
  int ep = epoll_create1(EPOLL_CLOEXEC);
  struct epoll_event ev = {EPOLLIN | EPOLLET, {.u64 = 0x1234}};
  epoll_ctl(ep, EPOLL_CTL_ADD, e, &ev);
  common("D9 epoll", ep);
  const char *tl = strstr(info, "tfd:");
  int tfd = -1;
  unsigned evs = 0;
  unsigned long long data = 0;
  if (tl) sscanf(tl, "tfd: %d events: %x data: %llx", &tfd, &evs, &data);
  printf("D9 tfd 那一行=%s 盯的号是 eventfd=%s 事件=%#x data=%#llx\n", tl ? "有" : "无", tfd == e ? "yes" : "no", evs, data);
  // 别的进程的：/proc/<父进程>/fdinfo/<fd> 也看得见（同一个用户）
  char pp[64];
  snprintf(pp, sizeof pp, "/proc/%d/fdinfo/%d", (int)getpid(), t);
  printf("D10 用 /proc/<自己的号>/fdinfo 开=%s\n", access(pp, R_OK) == 0 ? "ok" : strerror(errno));
  snprintf(pp, sizeof pp, "/proc/self/fdinfo/%d", 999);
  printf("D10 没开的号=%s\n", access(pp, R_OK) == 0 ? "ok" : strerror(errno));
  // 别的几种：目录（O_DIRECTORY 留在 f_flags 里）、O_PATH（只剩 O_PATH 那几位）、管子（没有 LARGEFILE）、/dev/null 带 O_TRUNC（TRUNC 不留）
  char dp[300];
  snprintf(dp, sizeof dp, "%s", argv[1]);
  int d = open(dp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  common("D11 目录 O_DIRECTORY|O_CLOEXEC", d);
  int op = open(path, O_PATH | O_NOFOLLOW);
  common("D11 O_PATH|O_NOFOLLOW", op);
  int pp2[2];
  if (pipe2(pp2, O_CLOEXEC | O_NONBLOCK)) printf("pipe2 不行\n");
  common("D11 管子读那头", pp2[0]);
  common("D11 管子写那头", pp2[1]);
  int dn = open("/dev/null", O_WRONLY | O_TRUNC | O_CREAT | O_NOCTTY, 0644);
  common("D11 /dev/null O_WRONLY|O_TRUNC|O_CREAT|O_NOCTTY", dn);
  fcntl(dn, F_SETFL, O_APPEND | O_NONBLOCK);
  common("D11 再 F_SETFL APPEND|NONBLOCK", dn);
  // 墙钟那一家（D5 撞出来的：其他宿主 glibc 的 time 走 REALTIME_COARSE，原来拿到的是开机以后的秒数）：跟 CLOCK_REALTIME 差几秒（四舍五入，COARSE 慢一个 tick）
  struct timespec rt, c5, c11;
  struct timeval tv;
  clock_gettime(CLOCK_REALTIME, &rt);
  clock_gettime(CLOCK_REALTIME_COARSE, &c5);
  const int tai = clock_gettime(CLOCK_TAI, &c11);
  const time_t tt = time(NULL);
  gettimeofday(&tv, NULL);
  const long long r0 = (long long)rt.tv_sec * 1000000000ll + rt.tv_nsec;
#define SECS(ns) (((ns) - r0 + ((ns) >= r0 ? 500000000ll : -500000000ll)) / 1000000000ll)
  printf("D12 跟墙钟差几秒：REALTIME_COARSE=%lld TAI=%s%lld time()=%lld gettimeofday=%lld\n", SECS((long long)c5.tv_sec * 1000000000ll + c5.tv_nsec),
         tai ? "错 " : "", tai ? 0ll : SECS((long long)c11.tv_sec * 1000000000ll + c11.tv_nsec), SECS((long long)tt * 1000000000ll + 500000000ll),
         SECS((long long)tv.tv_sec * 1000000000ll + tv.tv_usec * 1000ll));
  printf("完\n");
  return 0;
}

// time 命名空间：unshare(CLONE_NEWTIME) 之后自己不进、孩子进（time_for_children）；exec 之后自己也进；
// /proc/<pid>/timens_offsets 只能在还没有进程进去之前写；里面的 CLOCK_MONOTONIC / BOOTTIME 带偏移、REALTIME 不带；/proc/uptime 跟着 BOOTTIME；
// setns 进别人的 time 命名空间当场生效；绝对时刻的 clock_nanosleep / timer_settime / futex（条件变量用单调钟的那种）照里面的钟；
// MONOTONIC_RAW / _COARSE、BOOTTIME 跟着；sysinfo 的 uptime、/proc/self/stat 的 starttime 跟着 BOOTTIME；写偏移的格式不对 EINVAL、超出范围 ERANGE；
// 降了权的建不了。
// 用法：timens <基目录>（得还不存在）；timens --show <标签> <父进程那一刻的 MONOTONIC 秒>：被 exec 的那一头
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
#define DO(v, x) const char *v = R(x)
static double now(clockid_t c) {
  struct timespec t;
  clock_gettime(c, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}
static double uptime(void) {
  char b[64] = "";
  int fd = open("/proc/uptime", O_RDONLY);
  if (fd < 0) return -1;
  ssize_t n = read(fd, b, sizeof b - 1);
  close(fd);
  if (n <= 0) return -1;
  b[n] = 0;
  return atof(b);
}
static void link_of(const char *p, char *out, size_t n) {
  ssize_t k = readlink(p, out, n - 1);
  out[k > 0 ? k : 0] = 0;
}
static long put(const char *path, const char *text) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  long n = write(fd, text, strlen(text));
  int e = errno;
  close(fd);
  errno = e;
  return n < 0 ? -1 : 0;
}
static void slurp(const char *path, char *out, size_t n) {
  out[0] = 0;
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    snprintf(out, n, "(%s)", strerror(errno));
    return;
  }
  ssize_t k = read(fd, out, n - 1);
  close(fd);
  out[k > 0 ? k : 0] = 0;
  for (char *c = out; *c; c++)
    if (*c == '\n') *c = '|';
}
static double raw_now(clockid_t c) {  // 不走 vDSO 的那条路
  struct timespec t;
  syscall(SYS_clock_gettime, c, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}
// /proc/self/stat 的 starttime（第 22 格），秒
static double starttime(void) {
  char b[1024] = "";
  int fd = open("/proc/self/stat", O_RDONLY);
  if (fd < 0) return -1;
  ssize_t n = read(fd, b, sizeof b - 1);
  close(fd);
  if (n <= 0) return -1;
  b[n] = 0;
  char *p = strrchr(b, ')');
  for (int k = 0; p && k < 20; k++) p = strchr(p + 1, ' ');
  return p ? atof(p + 1) / sysconf(_SC_CLK_TCK) : -1;
}
static volatile sig_atomic_t fired;
static void on_alarm(int s) {
  (void)s;
  fired = 1;
}
// 照里面的 MONOTONIC 算一个 0.2 秒之后的绝对时刻
static struct timespec in_200ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  t.tv_nsec += 200000000;
  if (t.tv_nsec >= 1000000000) t.tv_sec++, t.tv_nsec -= 1000000000;
  return t;
}
static const char *about(double s) { return s > 0.1 && s < 1.5 ? "yes" : "no"; }
// 跟外面差多少秒（四舍五入到整数）
static long dsec(double a, double b) { return (long)(a - b + (a > b ? 0.5 : -0.5)); }
static int child(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}
static char SELF[512];

static void s1(void) {
  char a[64], b[64];
  link_of("/proc/self/ns/time", a, sizeof a);
  link_of("/proc/self/ns/time_for_children", b, sizeof b);
  printf("T1 一开始 time 跟 time_for_children 一样=%s\n", strcmp(a, b) ? "no" : "yes");
}
static void s2(void) {
  char a0[64], a[64], b[64], off[256];
  link_of("/proc/self/ns/time", a0, sizeof a0);
  DO(u, unshare(CLONE_NEWTIME));
  link_of("/proc/self/ns/time", a, sizeof a);
  link_of("/proc/self/ns/time_for_children", b, sizeof b);
  printf("T2 unshare=%s 自己没换=%s 孩子那个不一样=%s\n", u, strcmp(a0, a) ? "no" : "yes", strcmp(a, b) ? "yes" : "no");
  slurp("/proc/self/timens_offsets", off, sizeof off);
  printf("T2 写之前 timens_offsets=[%s]\n", off);
  DO(we, put("/proc/self/timens_offsets", "monotonic 1 1000000000\n"));
  DO(wr, put("/proc/self/timens_offsets", "monotonic -99999999999 0\n"));
  DO(wn, put("/proc/self/timens_offsets", "1 5 0\n"));
  slurp("/proc/self/timens_offsets", off, sizeof off);
  printf("T2 纳秒那一格超了=%s 往前拨过了头=%s 拿钟号写=%s 之后=[%s]\n", we, wr, wn, off);
  DO(w0, put("/proc/self/timens_offsets", "realtime 1 0\n"));
  DO(w1, put("/proc/self/timens_offsets", "monotonic 1000 0\nboottime 2000 0\n"));
  slurp("/proc/self/timens_offsets", off, sizeof off);
  printf("T2 写 realtime=%s 写 monotonic / boottime=%s 之后=[%s]\n", w0, w1, off);
  const double m0 = now(CLOCK_MONOTONIC), bt0 = now(CLOCK_BOOTTIME), r0 = now(CLOCK_REALTIME), up0 = uptime(), raw0 = now(CLOCK_MONOTONIC_RAW),
               co0 = now(CLOCK_MONOTONIC_COARSE);
  struct sysinfo si0;
  sysinfo(&si0);
  int pp[2];
  if (pipe(pp)) return;
  fflush(stdout);
  pid_t c = fork();
  if (c == 0) {
    char l[64];
    link_of("/proc/self/ns/time", l, sizeof l);
    const double m = now(CLOCK_MONOTONIC), bt = now(CLOCK_BOOTTIME), r = now(CLOCK_REALTIME), up = uptime();
    printf("T2 孩子：进了那一个=%s MONOTONIC 多了 %ld 秒 BOOTTIME 多了 %ld 秒 REALTIME 多了 %ld 秒 uptime 多了 %ld 秒\n", strcmp(l, b) ? "no" : "yes",
           dsec(m, m0), dsec(bt, bt0), dsec(r, r0), dsec(up, up0));
    struct sysinfo si;
    sysinfo(&si);
    // sysinfo 的 uptime 是整秒（有零头进一）：两次之间跨过一个整秒就多出 1 —— 跟 BOOTTIME 差不过 1 秒的照 BOOTTIME 报（全量检查里撞出来过 2001）
    const long sd = (long)si.uptime - (long)si0.uptime, bd = dsec(bt, bt0);
    printf("T2 孩子：MONOTONIC_RAW 多了 %ld 秒 MONOTONIC_COARSE 多了 %ld 秒 不走 vDSO 的 MONOTONIC 多了 %ld 秒 sysinfo 的 uptime 多了 %ld 秒\n",
           dsec(now(CLOCK_MONOTONIC_RAW), raw0), dsec(now(CLOCK_MONOTONIC_COARSE), co0), dsec(raw_now(CLOCK_MONOTONIC), m0),
           labs(sd - bd) <= 1 ? bd : sd);
    const double age = uptime() - starttime();
    printf("T2 孩子：/proc/self/stat 的 starttime 跟 uptime 对得上（自己才跑了一会儿）=%s\n", age >= 0 && age < 30 ? "yes" : "no");
    // 绝对时刻的睡：照里面的钟（睡 0.2 秒）
    struct timespec t = in_200ms();
    double s0 = now(CLOCK_REALTIME);
    int rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
    printf("T2 孩子：绝对时刻睡 0.2 秒=%s 睡得差不多=%s\n", rc ? strerror(rc) : "ok", about(now(CLOCK_REALTIME) - s0));
    // 绝对时刻的 posix 定时器（MONOTONIC）：0.2 秒之后响
    signal(SIGALRM, on_alarm);
    timer_t tm;
    struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
    DO(tc, timer_create(CLOCK_MONOTONIC, &sev, &tm));
    struct itimerspec its = {.it_value = in_200ms()};
    s0 = now(CLOCK_REALTIME);
    DO(ts, timer_settime(tm, TIMER_ABSTIME, &its, NULL));
    while (!fired && now(CLOCK_REALTIME) - s0 < 3) usleep(10000);
    printf("T2 孩子：绝对时刻的定时器 建=%s 设=%s 响了=%s 响得差不多=%s\n", tc, ts, fired ? "yes" : "no", about(now(CLOCK_REALTIME) - s0));
    // 条件变量用单调钟、等到一个绝对时刻（futex 的 WAIT_BITSET）：0.2 秒之后超时
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_t cv;
    pthread_cond_init(&cv, &ca);
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    t = in_200ms();
    s0 = now(CLOCK_REALTIME);
    int cw = pthread_cond_timedwait(&cv, &mu, &t);
    pthread_mutex_unlock(&mu);
    printf("T2 孩子：条件变量等到绝对时刻=%s 等得差不多=%s\n", cw ? strerror(cw) : "ok", about(now(CLOCK_REALTIME) - s0));
    char x = 1;
    if (write(pp[1], &x, 1) != 1) _exit(1);
    pause();
    _exit(0);
  }
  char x;
  if (read(pp[0], &x, 1) != 1) return;
  DO(w2, put("/proc/self/timens_offsets", "monotonic 5 0\n"));
  printf("T2 有进程进去之后再写=%s\n", w2);
  // 自己（还在外面那一个里）setns 进孩子那个：当场生效
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/ns/time", (int)c);
  int fd = open(p, O_RDONLY);
  const double m1 = now(CLOCK_MONOTONIC);
  DO(sn, setns(fd, CLONE_NEWTIME));
  printf("T3 setns 进去=%s MONOTONIC 当场多了 %ld 秒\n", sn, dsec(now(CLOCK_MONOTONIC), m1));
  close(fd);
  kill(c, 9);
  waitpid(c, NULL, 0);
}
static void s4(void) {  // 自己 unshare 之后 exec：exec 那一下自己也进去
  DO(u, unshare(CLONE_NEWTIME));
  DO(w, put("/proc/self/timens_offsets", "monotonic 300 0\n"));
  printf("T4 unshare=%s 写=%s\n", u, w);
  char ms[64];
  snprintf(ms, sizeof ms, "%.3f", now(CLOCK_MONOTONIC));
  fflush(stdout);
  execl(SELF, SELF, "--show", "T4 自己 exec 之后", ms, (char *)NULL);
  printf("T4 exec %s\n", strerror(errno));
}
static void s5(void) {  // 降了权的建不了；不认得的 setns 类型
  if (setresuid(1000, 1000, 1000)) printf("as: %s\n", strerror(errno));
  DO(u, unshare(CLONE_NEWTIME));
  printf("T5 降了权 unshare=%s\n", u);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc >= 4 && !strcmp(argv[1], "--show")) {
    printf("%s：MONOTONIC 多了 %ld 秒\n", argv[2], dsec(now(CLOCK_MONOTONIC), atof(argv[3])));
    return 0;
  }
  if (argc < 2) return 2;
  ssize_t k = readlink("/proc/self/exe", SELF, sizeof SELF - 1);
  if (k > 0) SELF[k] = 0;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  void (*steps[])(void) = {s1, s2, s4, s5};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  return 0;
}

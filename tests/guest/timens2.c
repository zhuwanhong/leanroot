// time 命名空间里 clock_gettime 的偏移跟着进程走：已经在一个 time 命名空间里的进程 unshare 出第二个、写别的偏移，
// fork 出来的孩子进第二个（地址空间是抄的 —— leanroot vDSO 里换上的那一段写着第一个的偏移，得改）；孩子 setns 回第一个、再 setns 回最初那一个，当场跟着变；
// 孩子的线程跟孩子一样；走 vDSO 的跟不走 vDSO 的（裸系统调用）一样；一连问一万次一直不往回走。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。用法：timens2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif
static long rnd(double v) { return (long)(v < 0 ? v - 0.5 : v + 0.5); } // 不用 libm（考卷编的时候不带 -lm）
static double now(clockid_t c) {
  struct timespec t;
  clock_gettime(c, &t);
  return (double)t.tv_sec + t.tv_nsec / 1e9;
}
static double raw(clockid_t c) {  // 不走 vDSO
  struct timespec t;
  syscall(SYS_clock_gettime, c, &t);
  return (double)t.tv_sec + t.tv_nsec / 1e9;
}
// fork 之前、最初那个命名空间里量的（各量各的：_RAW 跟 MONOTONIC 差着 NTP 调过的那一点）；过了多久照墙钟扣掉（REALTIME 不跟 time 命名空间）
static double M0, B0, R0, C0, W0;
static void show(const char *tag) {
  const double w = now(CLOCK_REALTIME) - W0;
  const long m = rnd(now(CLOCK_MONOTONIC) - M0 - w), b = rnd(now(CLOCK_BOOTTIME) - B0 - w);
  const long rm = rnd(raw(CLOCK_MONOTONIC) - M0 - w), rb = rnd(raw(CLOCK_BOOTTIME) - B0 - w);
  const long mr = rnd(now(CLOCK_MONOTONIC_RAW) - R0 - w), mc = rnd(now(CLOCK_MONOTONIC_COARSE) - C0 - w);
  printf("%s MONOTONIC 多了 %ld 秒 BOOTTIME 多了 %ld 秒 不走 vDSO 的 %ld / %ld 秒 _RAW %ld _COARSE %ld\n", tag, m, b, rm, rb, mr, mc);
}
static int wr(const char *s) {
  const int fd = open("/proc/self/timens_offsets", O_WRONLY);
  if (fd < 0) return -1;
  const int r = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : -1;
  close(fd);
  return r;
}
static void *th(void *a) {
  show((const char *)a);
  return NULL;
}
static int wait_ok(pid_t c) {
  int st = 0;
  waitpid(c, &st, 0);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  W0 = now(CLOCK_REALTIME), M0 = now(CLOCK_MONOTONIC), B0 = now(CLOCK_BOOTTIME), R0 = now(CLOCK_MONOTONIC_RAW), C0 = now(CLOCK_MONOTONIC_COARSE);
  char initp[64];
  snprintf(initp, sizeof initp, "/proc/%d/ns/time", (int)getpid());
  const int initfd = open(initp, O_RDONLY);  // 最初那一个（自己 unshare 之后还在里面）
  if (unshare(CLONE_NEWTIME)) {
    printf("unshare %s\n", strerror(errno));
    return 1;
  }
  printf("Z1 写第一个的偏移=%s\n", wr("monotonic 1000 0\nboottime 2000 0\n") ? strerror(errno) : "ok");
  fflush(stdout);
  int p[2];
  if (pipe(p)) return 1;
  const pid_t a = fork();
  if (a == 0) {  // A：在第一个里
    close(p[0]);
    show("Z1 A（第一个）");
    if (unshare(CLONE_NEWTIME)) printf("A unshare %s\n", strerror(errno));
    printf("Z2 A 写第二个的偏移=%s\n", wr("monotonic 5000 0\nboottime 7000 250000000\n") ? strerror(errno) : "ok");
    show("Z2 A unshare 以后自己还在第一个");
    char ap[64];
    snprintf(ap, sizeof ap, "/proc/%d/ns/time", (int)getpid());
    const int afd = open(ap, O_RDONLY);  // 第一个
    fflush(stdout);
    const pid_t b = fork();
    if (b == 0) {  // B：进第二个
      show("Z2 B（fork 出来进了第二个）");
      double last = 0;
      int back = 0;
      for (int i = 0; i < 10000; i++) {
        const double v = now(CLOCK_MONOTONIC);
        if (v < last) back++;
        last = v;
      }
      printf("Z2 B 一连问一万次往回走了 %d 次\n", back);
      pthread_t t;
      pthread_create(&t, NULL, th, (void *)"Z3 B 的线程");
      pthread_join(t, NULL);
      printf("Z4 B setns 回第一个=%s\n", setns(afd, CLONE_NEWTIME) ? strerror(errno) : "ok");
      show("Z4 B（第一个）");
      printf("Z5 B setns 回最初那一个=%s\n", setns(initfd, CLONE_NEWTIME) ? strerror(errno) : "ok");
      show("Z5 B（最初那一个）");
      fflush(stdout);
      const pid_t c = fork();
      if (c == 0) {
        show("Z6 B 在最初那一个里 fork 出来的");
        fflush(stdout);
        _exit(0);
      }
      printf("Z6 等=%s\n", wait_ok(c) ? "ok" : "失败");
      fflush(stdout);
      _exit(0);
    }
    printf("Z2 等 B=%s\n", wait_ok(b) ? "ok" : "失败");
    show("Z7 A 最后还在第一个");
    fflush(stdout);
    _exit(0);
  }
  close(p[1]);
  printf("Z7 等 A=%s\n", wait_ok(a) ? "ok" : "失败");
  show("Z8 自己还在最初那一个");
  printf("完\n");
  return 0;
}

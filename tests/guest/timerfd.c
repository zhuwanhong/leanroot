// timerfd：其他宿主原来整个没有（ENOSYS）。建（钟不认得 / 标志不对 EINVAL）、设（相对、绝对、周期、关掉、old_value）、
// 读（到期次数、没到期的非阻塞 EAGAIN、阻塞的等到点、缓冲区不到 8 字节 EINVAL）、gettime、poll / epoll 看得见、fork 之后两边共用、
// CLOCK_REALTIME / MONOTONIC / BOOTTIME、TFD_CLOEXEC / NONBLOCK。次数跟时间有关的只报「跟实际过去的时间对不对得上」（差不超过 1 —— 机器忙的时候睡得比说的久）。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。用法：timerfd <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static int64_t now_ns(int clk) {
  struct timespec ts;
  clock_gettime(clk, &ts);
  return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
static struct itimerspec its(long ms, long iv_ms) {
  struct itimerspec v = {{iv_ms / 1000, (iv_ms % 1000) * 1000000}, {ms / 1000, (ms % 1000) * 1000000}};
  return v;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  printf("T0 钟 99=%s 标志 1=%s REALTIME=%s BOOTTIME=%s\n", R(timerfd_create(99, 0)), R(timerfd_create(CLOCK_MONOTONIC, 1)),
         R(timerfd_create(CLOCK_REALTIME, 0)), R(timerfd_create(CLOCK_BOOTTIME, 0)));
  int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  printf("T1 建=%s 带 CLOEXEC=%s 带 NONBLOCK=%s\n", R(fd), (fcntl(fd, F_GETFD) & FD_CLOEXEC) ? "yes" : "no", (fcntl(fd, F_GETFL) & O_NONBLOCK) ? "yes" : "no");
  uint64_t n = 0;
  long r = read(fd, &n, sizeof n);
  printf("T1 没设就读=%s\n", R(r));
  struct itimerspec cur;
  timerfd_gettime(fd, &cur);
  printf("T1 没设 gettime：值=%ld.%09ld 间隔=%ld\n", (long)cur.it_value.tv_sec, cur.it_value.tv_nsec, (long)cur.it_interval.tv_sec);
  // 一次性的 50 毫秒：还没到读 EAGAIN、poll 不可读；到了读 1、poll 可读
  struct itimerspec v = its(50, 0), old;
  r = timerfd_settime(fd, 0, &v, &old);
  timerfd_gettime(fd, &cur);
  const long left = cur.it_value.tv_sec * 1000 + cur.it_value.tv_nsec / 1000000;
  printf("T2 设 50ms=%s 旧的是空的=%s 剩下 0..50ms=%s\n", R(r), old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0 ? "yes" : "no", left >= 0 && left <= 50 ? "yes" : "no");
  struct pollfd p = {fd, POLLIN, 0};
  printf("T2 还没到：读=%s poll=%d\n", R(read(fd, &n, sizeof n)), poll(&p, 1, 0));
  printf("T2 poll 等到点=%d", poll(&p, 1, 2000));
  r = read(fd, &n, sizeof n);
  printf(" 读=%s 次数=%llu 再读=%s\n", R(r), (unsigned long long)n, R(read(fd, &n, sizeof n)));
  timerfd_gettime(fd, &cur);
  printf("T2 一次性的到过了：gettime 值=%ld.%09ld\n", (long)cur.it_value.tv_sec, cur.it_value.tv_nsec);
  // 缓冲区不到 8 字节
  char small[4];
  printf("T3 读 4 字节=%s\n", R(read(fd, small, sizeof small)));
  // 周期 10ms：睡 105ms，次数在 8..14 之间；关掉之后读 EAGAIN、gettime 是 0
  v = its(10, 10);
  const int64_t t4 = now_ns(CLOCK_MONOTONIC);
  timerfd_settime(fd, 0, &v, NULL);
  usleep(105000);
  r = read(fd, &n, sizeof n);
  const int64_t want4 = (now_ns(CLOCK_MONOTONIC) - t4) / 10000000;
  printf("T4 周期 10ms 睡 105ms：读=%s 次数跟过去的时间对得上=%s 至少 8 次=%s\n", R(r), (int64_t)n >= want4 - 1 && (int64_t)n <= want4 + 1 ? "yes" : "no", n >= 8 ? "yes" : "no");
  v = its(0, 0);
  r = timerfd_settime(fd, 0, &v, &old);
  timerfd_gettime(fd, &cur);
  printf("T4 关掉=%s 旧的间隔=%ldms 之后读=%s gettime=%ld.%09ld\n", R(r), old.it_interval.tv_nsec / 1000000, R(read(fd, &n, sizeof n)), (long)cur.it_value.tv_sec,
         cur.it_value.tv_nsec);
  // 绝对时刻：已经过去的 → 当场到期 1 次；周期的绝对时刻在过去好几个周期 → 一次读出来好几次
  struct itimerspec a = {{0, 0}, {0, 0}};
  int64_t t0 = now_ns(CLOCK_MONOTONIC) - 1000000000;
  a.it_value.tv_sec = t0 / 1000000000, a.it_value.tv_nsec = t0 % 1000000000;
  r = timerfd_settime(fd, TFD_TIMER_ABSTIME, &a, NULL);
  poll(&p, 1, 1000);
  const long r5 = read(fd, &n, sizeof n);  // 跟打印分开（printf 的参数谁先算没规定）
  printf("T5 绝对时刻在 1 秒前=%s 读=%s 次数=%llu\n", R(r), R(r5), (unsigned long long)n);
  a.it_interval.tv_nsec = 100000000;  // 100ms，从 1 秒前开始：已经错过了 10 个左右
  timerfd_settime(fd, TFD_TIMER_ABSTIME, &a, NULL);
  poll(&p, 1, 1000);
  r = read(fd, &n, sizeof n);
  const int64_t want5 = (now_ns(CLOCK_MONOTONIC) - t0) / 100000000 + 1;
  printf("T5 周期 100ms、从 1 秒前开始：读=%s 次数跟过去的时间对得上=%s 至少 10 次=%s\n", R(r), (int64_t)n >= want5 - 1 && (int64_t)n <= want5 + 1 ? "yes" : "no", n >= 10 ? "yes" : "no");
  v = its(0, 0);
  timerfd_settime(fd, 0, &v, NULL);
  // 阻塞读：等到点
  int bfd = timerfd_create(CLOCK_REALTIME, 0);
  v = its(30, 0);
  timerfd_settime(bfd, 0, &v, NULL);
  const int64_t s0 = now_ns(CLOCK_MONOTONIC);
  r = read(bfd, &n, sizeof n);
  const int64_t waited = (now_ns(CLOCK_MONOTONIC) - s0) / 1000000;
  printf("T6 阻塞读 REALTIME 30ms：读=%s 次数=%llu 等了 20ms 以上=%s\n", R(r), (unsigned long long)n, waited >= 20 ? "yes" : "no");
  // epoll
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.u32 = 7}, got;
  epoll_ctl(ep, EPOLL_CTL_ADD, bfd, &ev);
  v = its(20, 0);
  timerfd_settime(bfd, 0, &v, NULL);
  const int k = epoll_wait(ep, &got, 1, 2000);
  printf("T7 epoll：就绪=%d 数据=%u", k, got.data.u32);
  r = read(bfd, &n, sizeof n);
  printf(" 读=%s 次数=%llu\n", R(r), (unsigned long long)n);
  // fork：两边共用一个（孩子读走了，父进程就读不到）
  v = its(20, 0);
  timerfd_settime(fd, 0, &v, NULL);
  poll(&p, 1, 1000);
  fflush(stdout);
  pid_t c = fork();
  if (c == 0) {
    r = read(fd, &n, sizeof n);
    printf("T8 孩子读=%s 次数=%llu\n", R(r), (unsigned long long)n);
    fflush(stdout);
    _exit(0);
  }
  waitpid(c, NULL, 0);
  printf("T8 孩子读走之后父进程读=%s\n", R(read(fd, &n, sizeof n)));
  // 设的值不对
  struct itimerspec bad = {{0, 0}, {0, 1000000000}};
  printf("T9 纳秒 10^9=%s 标志 4=%s 不是 timerfd 的=%s\n", R(timerfd_settime(fd, 0, &bad, NULL)), R(timerfd_settime(fd, 4, &v, NULL)),
         R(timerfd_settime(ep, 0, &v, NULL)));
  return 0;
}

// timerfd 的 TFD_TIMER_CANCEL_ON_SET：墙钟 + 绝对时刻 + CANCEL_ON_SET 设上的，有人拨了钟就记一次「拨过了」——
// 次数加一、等的醒；read 先报一次 ECANCELED（认领，之后照常 EAGAIN）；TFD_IOC_SET_TICKS、重新 settime 碰上也报 ECANCELED（同样认领，
// settime 照样设上）；单调钟、没带 ABSTIME 的、没带 CANCEL_ON_SET 的不受影响；设了 CANCEL_ON_SET 又停掉（值是 0）的照样受影响；阻塞着读的那一个醒来报 ECANCELED。
// 钟要外面来拨（判据自己不拨）：
//   tfdcancel wait   设好以后打「等拨钟」，最多等 20 秒外面拨一次钟，再报
//   tfdcancel set    把墙钟设成现在（拨一下、几乎不动 —— 要 CAP_SYS_TIME：虚拟机里的真 root 跑它）
// 标准答案：QEMU 虚拟机里真内核（wait 在后台、看见「等拨钟」以后 set）。
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>
#ifndef TFD_IOC_SET_TICKS
#define TFD_IOC_SET_TICKS _IOW('T', 0, uint64_t)
#endif

static const char *rd(int fd) {  // read 一次：几次 / 错误名
  static char b[64];
  uint64_t v = 0;
  const ssize_t r = read(fd, &v, 8);
  if (r == 8) snprintf(b, sizeof b, "%llu 次", (unsigned long long)v);
  else snprintf(b, sizeof b, "%s", r < 0 ? (errno == ECANCELED ? "ECANCELED" : errno == EAGAIN ? "EAGAIN" : strerror(errno)) : "短");
  return b;
}
static const char *ticks(int fd) {  // fdinfo 里的 ticks
  static char v[32];
  char p[64], buf[1024];
  snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
  FILE *f = fopen(p, "r");
  snprintf(v, sizeof v, "无");
  if (!f) return v;
  const size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = 0;
  const char *t = strstr(buf, "ticks: ");
  if (t) snprintf(v, sizeof v, "%llu", strtoull(t + 7, NULL, 10));
  return v;
}
static int mk(int clk, int nonblock, int flags, time_t at) {
  int fd = timerfd_create(clk, nonblock ? TFD_NONBLOCK : 0);
  struct itimerspec a = {{0, 0}, {at, 0}};
  if (timerfd_settime(fd, flags, &a, NULL)) printf("settime 不行：%s\n", strerror(errno));
  return fd;
}
static int g_e;
static char g_eres[64];
static void *blocked(void *x) {  // 阻塞着读的那一个
  (void)x;
  snprintf(g_eres, sizeof g_eres, "%s", rd(g_e));
  return NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (!strcmp(argv[1], "set")) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    if (clock_settime(CLOCK_REALTIME, &now)) {
      perror("clock_settime");
      return 1;
    }
    return 0;
  }
  const time_t now = time(NULL);
  struct timespec mono;
  clock_gettime(CLOCK_MONOTONIC, &mono);
  const int AB = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
  const int a = mk(CLOCK_REALTIME, 1, AB, now + 1000);   // 读的
  const int b = mk(CLOCK_REALTIME, 1, AB, now + 1000);   // SET_TICKS 的
  const int c = mk(CLOCK_REALTIME, 1, AB, now + 1000);   // 重新 settime 的
  const int n = mk(CLOCK_REALTIME, 1, TFD_TIMER_ABSTIME, now + 1000);  // 没带 CANCEL_ON_SET
  const int m = mk(CLOCK_MONOTONIC, 1, AB, mono.tv_sec + 1000);        // 单调钟
  const int r = mk(CLOCK_REALTIME, 1, TFD_TIMER_CANCEL_ON_SET, 1000);  // 没带 ABSTIME（相对的）
  const int p = mk(CLOCK_REALTIME, 1, AB, 0);                          // 带着 CANCEL_ON_SET 停掉的（值是 0）
  g_e = mk(CLOCK_REALTIME, 0, AB, now + 1000);                         // 阻塞着读的
  printf("C1 拨钟之前 read=%s ticks=%s", rd(a), ticks(a));
  printf(" 停掉的 read=%s\n", rd(p));
  pthread_t th;
  pthread_create(&th, NULL, blocked, NULL);
  usleep(300000);  // 让它进去等着
  printf("等拨钟\n");
  struct pollfd pf = {a, POLLIN, 0};
  const int pr = poll(&pf, 1, 20000);
  printf("C2 拨了以后 poll=%d 可读=%s\n", pr, pf.revents & POLLIN ? "yes" : "no");
  if (pr <= 0) return 1;
  usleep(100000);
  printf("C3 读的那个 ticks=%s", ticks(a));
  printf(" read=%s", rd(a));
  printf(" 再读=%s", rd(a));
  struct itimerspec g;
  timerfd_gettime(a, &g);
  printf(" 还设着=%s\n", g.it_value.tv_sec > 900 ? "yes" : "no");
  uint64_t v = 5;
  printf("C4 SET_TICKS 5=%s", ioctl(b, TFD_IOC_SET_TICKS, &v) ? (errno == ECANCELED ? "ECANCELED" : strerror(errno)) : "ok");
  printf(" 然后 read=%s", rd(b));
  printf(" 再 SET_TICKS 5=%s", ioctl(b, TFD_IOC_SET_TICKS, &v) ? strerror(errno) : "ok");
  printf(" read=%s\n", rd(b));
  struct itimerspec ns = {{0, 0}, {time(NULL) + 2000, 0}};
  printf("C5 重新 settime=%s", timerfd_settime(c, AB, &ns, NULL) ? (errno == ECANCELED ? "ECANCELED" : strerror(errno)) : "ok");
  timerfd_gettime(c, &g);
  printf(" 设上了没有=%s ticks=%s", g.it_value.tv_sec > 1900 ? "yes" : "no", ticks(c));
  printf(" read=%s", rd(c));
  printf(" 再 settime=%s\n", timerfd_settime(c, AB, &ns, NULL) ? strerror(errno) : "ok");
  printf("C6 没带 CANCEL_ON_SET 的 ticks=%s", ticks(n));
  printf(" read=%s", rd(n));
  printf(" 单调钟的 ticks=%s", ticks(m));
  printf(" read=%s", rd(m));
  printf(" 相对的 ticks=%s", ticks(r));
  printf(" read=%s\n", rd(r));
  printf("C7 停掉的 ticks=%s", ticks(p));
  printf(" read=%s", rd(p));
  printf(" 再读=%s\n", rd(p));
  pthread_join(th, NULL);
  printf("C8 阻塞着读的那个=%s\n", g_eres);
  printf("完\n");
  return 0;
}

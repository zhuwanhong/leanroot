// time 命名空间里的 clock_gettime 不停：unshare(CLONE_NEWTIME)、写偏移，fork 出来的孩子（进了那一个）一连问一万次 MONOTONIC，
// 看这期间自己让出 CPU 几次（getrusage 的 ru_nvcsw：被 ptrace 停下来一次就算一次）、偏移对不对。真内核走 vDSO：一次都不让。
// 原来leanroot seccomp 加速下每问一次停两下（两万次）；现在 vDSO 里换上的那一段带着暗号进真系统调用、过滤器放行（不停）、自己加偏移。
// 纯 ptrace 下本来每条系统调用都停 —— 这个程序只在 seccomp 加速的那几趟跟真 root 比（不进宿主中立共用的那张考卷）。用法：tnstop
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif
int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  struct timespec m0, w0;
  clock_gettime(CLOCK_MONOTONIC, &m0);
  clock_gettime(CLOCK_REALTIME, &w0);
  if (unshare(CLONE_NEWTIME)) {
    perror("unshare");
    return 1;
  }
  const int fd = open("/proc/self/timens_offsets", O_WRONLY);
  const char *s = "monotonic 3000 0\n";
  if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s)) {
    perror("timens_offsets");
    return 1;
  }
  close(fd);
  fflush(stdout);
  const pid_t c = fork();
  if (c == 0) {
    enum { N = 10000 };
    struct rusage a, b;
    struct timespec t, w;
    getrusage(RUSAGE_THREAD, &a);
    for (int i = 0; i < N; i++) clock_gettime(CLOCK_MONOTONIC, &t);
    getrusage(RUSAGE_THREAD, &b);
    clock_gettime(CLOCK_REALTIME, &w);
    const double off = (t.tv_sec - m0.tv_sec) + (t.tv_nsec - m0.tv_nsec) / 1e9 - ((w.tv_sec - w0.tv_sec) + (w.tv_nsec - w0.tv_nsec) / 1e9);
    printf("一万次 clock_gettime（time 命名空间里的 MONOTONIC）让出 CPU 不到一千次=%s 偏移是 3000 秒=%s\n", b.ru_nvcsw - a.ru_nvcsw < N / 10 ? "yes" : "no",
           off > 2999.5 && off < 3000.5 ? "yes" : "no");
    return 0;
  }
  int st = 0;
  waitpid(c, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

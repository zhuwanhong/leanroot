// 多线程的进程写刚开的 uid_map：一条线程开 /proc/<孩子>/uid_map，另一条线程早就在跑（不进系统调用地等着号），
// 一拿到号就往上写 —— 写的是格式错的（真内核 EINVAL）、再写一个对的（成）。leanroot 在 seccomp 加速下 write 平时不停：
// 那条早就放走了的线程得被叫停一下，不然它写进的是替身文件、回「成了」。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int g_fd = -1;
static volatile int g_r1 = 99, g_e1, g_r2 = 99, g_e2, g_done;

static void *writer(void *a) {
  (void)a;
  while (__atomic_load_n(&g_fd, __ATOMIC_ACQUIRE) < 0) { /* 不进系统调用地等 */
  }
  int fd = g_fd;
  g_r1 = (int)write(fd, "x y z\n", 6);
  g_e1 = errno;
  g_r2 = (int)write(fd, "0 0 1\n", 6);
  g_e2 = errno;
  __atomic_store_n(&g_done, 1, __ATOMIC_RELEASE);
  return NULL;
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  int p2c[2], c2p[2];
  if (pipe(p2c) || pipe(c2p)) return 1;
  pid_t c = fork();
  if (c == 0) {
    char ch;
    if (unshare(CLONE_NEWUSER) != 0) _exit(1);
    if (write(c2p[1], "r", 1) != 1) _exit(1);
    if (read(p2c[0], &ch, 1) < 0) {}
    _exit(0);
  }
  char ch;
  if (read(c2p[0], &ch, 1) != 1) return 1;
  for (int round = 0; round < 3; round++) {
    pthread_t th;
    g_fd = -1;
    g_done = 0;
    pthread_create(&th, NULL, writer, NULL);
    usleep(50000); /* 让它先跑起来、放走 */
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/%s", (int)c, round == 0 ? "uid_map" : round == 1 ? "gid_map" : "setgroups");
    int fd = open(path, O_WRONLY);
    __atomic_store_n(&g_fd, fd, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    printf("R%d %s：开=%s 别的线程写格式错的=%s 再写对的=%s\n", round, round == 0 ? "uid_map" : round == 1 ? "gid_map" : "setgroups", fd >= 0 ? "ok" : strerror(errno),
           g_r1 >= 0 ? "ok" : strerror(g_e1), g_r2 >= 0 ? "ok" : strerror(g_e2));
    close(fd);
  }
  if (write(p2c[1], "g", 1) != 1) return 1;
  waitpid(c, NULL, 0);
  return 0;
}

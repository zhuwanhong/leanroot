// exec 以后进程名（/proc/<pid>/comm）从那一刻起就是程序自己的：内核 exec 时设成「execve 给的那条路径的最后一段」
// （前 15 个字节；符号链接不解析；#! 脚本是脚本自己的名字）。父进程 fork 出孩子去 exec，紧接着一遍一遍读孩子的 comm，报 exec 以后见过哪几个名字。
// 原来：leanroot宿主上执行的是 loader，名字先是 loader 的，等它读完 ELF、映射好才改 —— 那几毫秒 ps 看见的是 loader。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。用法：execcomm <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long now_us(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (long long)t.tv_sec * 1000000ll + t.tv_nsec / 1000;
}
static int rd_comm(pid_t p, char *out, size_t n) {
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/comm", (int)p);
  const int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  const ssize_t k = read(fd, out, n - 1);
  close(fd);
  if (k <= 0) return -1;
  out[k] = 0;
  if (out[k - 1] == '\n') out[k - 1] = 0;
  return 0;
}
// fork 一个孩子 exec(path, argv)；fork 前先读好自己的名字（孩子 exec 之前就是它）。一直读到孩子退出（最多 2 秒）
static void watch(const char *tag, const char *path, char *const argv[]) {
  char mine[64];
  rd_comm(getpid(), mine, sizeof mine);
  int go[2];
  if (pipe(go)) return;
  fflush(stdout);
  const pid_t c = fork();
  if (c == 0) {
    char x;
    close(go[1]);
    if (read(go[0], &x, 1) < 0) _exit(1);
    execv(path, argv);
    _exit(127);
  }
  close(go[0]);
  char seen[8][64];
  int ns = 0;
  if (write(go[1], "x", 1) != 1) return;
  close(go[1]);
  const long long t0 = now_us();
  int st = 0;
  while (now_us() - t0 < 2000000) {
    char nm[64];
    if (rd_comm(c, nm, sizeof nm) == 0 && strcmp(nm, mine) != 0 && (ns == 0 || strcmp(seen[ns - 1], nm) != 0) && ns < 8) snprintf(seen[ns++], sizeof seen[0], "%s", nm);
    if (waitpid(c, &st, WNOHANG) == c) break;
  }
  printf("%s exec 以后见过的名字：", tag);
  for (int i = 0; i < ns; i++) printf("[%s]", seen[i]);
  printf(" 退出码=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc >= 2 && !strcmp(argv[1], "--sleep")) {  // exec 过来的那一个：待一会儿
    usleep(300000);
    return 0;
  }
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  char self[512];
  const ssize_t k = readlink("/proc/self/exe", self, sizeof self - 1);
  if (k <= 0) return 1;
  self[k] = 0;
  char longp[600], shortp[600], script[600];
  snprintf(longp, sizeof longp, "%s/a-very-long-program-name", argv[1]);
  snprintf(shortp, sizeof shortp, "%s/p", argv[1]);
  snprintf(script, sizeof script, "%s/script-with-long-name.sh", argv[1]);
  if (symlink(self, longp) || symlink(self, shortp)) {
    perror("symlink");
    return 1;
  }
  FILE *f = fopen(script, "w");
  fprintf(f, "#!/bin/sh\nsleep 0.3\n");
  fclose(f);
  chmod(script, 0755);
  char *a1[] = {longp, (char *)"--sleep", NULL};
  watch("C1 名字长的（a-very-long-program-name，经符号链接）", longp, a1);
  char *a2[] = {shortp, (char *)"--sleep", NULL};
  watch("C2 名字短的（p）", shortp, a2);
  char *a3[] = {script, NULL};
  watch("C3 #! 脚本（script-with-long-name.sh）", script, a3);
  char *a4[] = {(char *)"anything", (char *)"--sleep", NULL};
  watch("C4 argv[0] 跟路径不一样（照路径）", longp, a4);
  printf("完\n");
  return 0;
}

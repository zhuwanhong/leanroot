// 按进程记的那几张表有多大：signalfd 读出来的发件人、root 开着写的 setuid 文件。真内核没有「最多几个」这回事。
// 原来leanroot：signalfd 记在一张 64 格的环里（进程退出不清、fork 不抄）—— 一趟里一共建过 64 个以后最早那几个被挤掉，再读就是宿主的 uid；
// fork 出来的孩子读继承来的那个也没人翻；signalfd(fd, 新掩码) 每改一次掩码多装一层过滤器。
// root 开着写的 setuid 文件最多同时盯 32 个（多的那几个一写就去掉了 setuid），随便 chmod 一个文件就全放掉。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。用法：fdcap <基目录>（得还不存在；uid 1000 要进得去 —— 放 /tmp 底下）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int one_sfd(int fd, int sig) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, sig);
  return signalfd(fd, &m, SFD_CLOEXEC);
}
// 给自己发 sig、从 fd 读出来：报 ssi_uid、ssi_pid 是不是自己
static void self_read(const char *tag, int fd, int sig) {
  kill(getpid(), sig);
  struct signalfd_siginfo si;
  const ssize_t n = read(fd, &si, sizeof si);
  if (n != (ssize_t)sizeof si) {
    printf("%s 读=%zd errno=%d\n", tag, n, errno);
    return;
  }
  printf("%s ssi_signo=%u ssi_uid=%u ssi_pid 是自己=%s\n", tag, si.ssi_signo, si.ssi_uid, si.ssi_pid == (uint32_t)getpid() ? "是" : "不是");
}
static int filters(void) {  // /proc/self/status 的 Seccomp_filters（没有这一行的内核当 0）
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  int n = 0;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "Seccomp_filters:", 16)) n = atoi(line + 16);
  if (f) fclose(f);
  return n;
}
static int has_suid(const char *p) {
  struct stat st;
  return stat(p, &st) == 0 && (st.st_mode & S_ISUID);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  sigset_t all;
  sigemptyset(&all);
  sigaddset(&all, SIGUSR1);
  sigaddset(&all, SIGUSR2);
  sigaddset(&all, SIGRTMIN + 1);
  sigprocmask(SIG_BLOCK, &all, NULL);

  // S1 一个进程 80 个 signalfd，读第一个
  int fds[80];
  for (int i = 0; i < 80; i++) fds[i] = one_sfd(-1, SIGUSR1);
  self_read("S1 80 个里的第一个", fds[0], SIGUSR1);
  self_read("S1 80 个里的最后一个", fds[79], SIGUSR1);
  for (int i = 1; i < 80; i++) close(fds[i]);

  // S2 fork 出来的孩子读继承来的那个
  fflush(stdout);
  pid_t c = fork();
  if (c == 0) {
    self_read("S2 孩子读继承来的", fds[0], SIGUSR1);
    fflush(stdout);
    _exit(0);
  }
  waitpid(c, NULL, 0);

  // S3 守护进程那样：先建一个，之后 70 个别的进程各建一个、退出，再读最早那个
  for (int i = 0; i < 70; i++) {
    c = fork();
    if (c == 0) {
      const int x = one_sfd(-1, SIGUSR2);
      _exit(x >= 0 ? 0 : 1);
    }
    waitpid(c, NULL, 0);
  }
  self_read("S3 别的进程建过 70 个以后读最早那个", fds[0], SIGUSR1);

  // S4 signalfd(fd, 新掩码) 改 100 次：读还对；过滤器（Seccomp_filters）多了几层
  const int u = one_sfd(-1, SIGUSR2);
  const int f0 = filters();
  for (int i = 0; i < 100; i++) one_sfd(u, i % 2 ? SIGUSR2 : SIGRTMIN + 1);
  const int f1 = filters();
  self_read("S4 改了 100 次掩码以后读", u, SIGUSR2);
  printf("S4 改 100 次掩码多出来的过滤器=%d\n", f1 - f0);

  // S5 root 同时开着写 40 个 setuid 文件，挨个写一下：setuid 还在几个
  char p[600];
  int wf[40], kept = 0;
  for (int i = 0; i < 40; i++) {
    snprintf(p, sizeof p, "%s/s%02d", argv[1], i);
    const int fd = open(p, O_CREAT | O_WRONLY, 0755);
    if (fd >= 0) close(fd);
    chmod(p, 04755);
    wf[i] = open(p, O_WRONLY);
  }
  for (int i = 0; i < 40; i++)
    if (write(wf[i], "x", 1) != 1) printf("S5 写 %d 失败 errno=%d\n", i, errno);
  for (int i = 0; i < 40; i++) {
    snprintf(p, sizeof p, "%s/s%02d", argv[1], i);
    kept += has_suid(p);
  }
  printf("S5 40 个开着写的 setuid 文件写过以后 setuid 还在=%d 个（第一个=%s 最后一个=%s）\n", kept, has_suid((snprintf(p, sizeof p, "%s/s00", argv[1]), p)) ? "在" : "没了",
         has_suid((snprintf(p, sizeof p, "%s/s39", argv[1]), p)) ? "在" : "没了");

  // S6 chmod 别的文件以后再写：setuid 还在不在
  char other[600];
  snprintf(other, sizeof other, "%s/other", argv[1]);
  close(open(other, O_CREAT | O_WRONLY, 0644));
  chmod(other, 0600);
  for (int i = 0; i < 40; i++)
    if (write(wf[i], "y", 1) != 1) printf("S6 写 %d 失败\n", i);
  kept = 0;
  for (int i = 0; i < 40; i++) {
    snprintf(p, sizeof p, "%s/s%02d", argv[1], i);
    kept += has_suid(p);
  }
  printf("S6 chmod 了别的文件以后再写 setuid 还在=%d 个\n", kept);

  // S7 chmod 它自己：去掉 setuid 再写（以 chmod 为准：没了）；再 chmod 回 04755 接着写（root 写：还在）
  snprintf(p, sizeof p, "%s/s00", argv[1]);
  chmod(p, 0755);
  if (write(wf[0], "z", 1) != 1) printf("S7 写失败\n");
  printf("S7 chmod 0755 以后再写：setuid %s\n", has_suid(p) ? "在" : "没了");
  chmod(p, 04755);
  if (write(wf[0], "z", 1) != 1) printf("S7 写失败\n");
  printf("S7 又 chmod 04755 以后再写：setuid %s\n", has_suid(p) ? "在" : "没了");
  for (int i = 0; i < 40; i++) close(wf[i]);

  // S8 不是 root 的写：去掉（04777 的文件，孩子换成 uid 1000 写）
  snprintf(p, sizeof p, "%s/nr", argv[1]);
  close(open(p, O_CREAT | O_WRONLY, 0755));
  chmod(p, 04777);
  fflush(stdout);
  c = fork();
  if (c == 0) {
    if (setgid(1000) || setuid(1000)) _exit(3);
    const int fd = open(p, O_WRONLY);
    _exit(fd >= 0 && write(fd, "n", 1) == 1 ? 0 : 4);
  }
  int st = 0;
  waitpid(c, &st, 0);
  printf("S8 uid 1000 写过（退出码=%d）：setuid %s\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, has_suid(p) ? "在" : "没了");
  printf("完\n");
  return 0;
}

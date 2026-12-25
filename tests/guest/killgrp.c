// 发给一组、发给所有人的信号也照身份拦：kill(0)、kill(-组号) —— 组里发得了的才收到，一个都发不了 EPERM、组不在 ESRCH；
// kill(-1) —— 看得见的全部（那一层的 1 号和自己除外），发得了的才收到，发不了的不算错（一个都发不了也回 0），一个都没有 ESRCH；
// SIGCONT 发给同一个会话里的不看身份。收到的 si_pid / si_uid 是真发件人的。
// 原来：leanroot组和 -1 交给宿主内核（宿主上全是 App 那一个 uid —— 谁都发得了；最外面那一层的 kill(-1) 连 tracer 和 App 自己都打），
// pid 命名空间里的 kill(-1) 由 tracer 替它发（收件人看见的发件人是 tracer）；其他宿主 kill(-1) 一个都发不了的报 EPERM。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。整个在一个新的 pid 命名空间里跑 —— kill(-1) 打不到外面。
// 用法：killgrp <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
  const char *name;
  pid_t pid;
  int cmd, rep;  // 父 → 孩子、孩子 → 父
} Kid;
static Kid kids[8];
static int nk;

static volatile sig_atomic_t c1, c2, cc;
static volatile pid_t lpid;
static volatile uid_t luid;
static void h(int s, siginfo_t *si, void *u) {
  (void)u;
  if (s == SIGUSR1) c1++;
  else if (s == SIGUSR2) c2++;
  else cc++;
  lpid = si->si_pid, luid = si->si_uid;
}
static void rd(int fd, void *b, size_t n) {
  if (read(fd, b, n) != (ssize_t)n) _exit(9);
}
static void wr(int fd, const void *b, size_t n) {
  if (write(fd, b, n) != (ssize_t)n) _exit(9);
}

// 孩子：换成 uid、进组（pg：0 = 自己当组长，>0 = 那一组，<0 = 不动），然后听父进程的：'k' 发信号、'r' 报收到的、'z' 清零、'q' 退出
static void kid(const char *name, uid_t uid, pid_t pg) {
  int a[2], b[2];
  if (pipe(a) || pipe(b)) exit(1);
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    close(a[1]), close(b[0]);
    if (pg >= 0 && setpgid(0, pg)) printf("%s setpgid=%s\n", name, strerror(errno));
    if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) printf("%s 换成 %u 不行\n", name, (unsigned)uid);
    struct sigaction sa = {.sa_sigaction = h, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(SIGUSR1, &sa, NULL), sigaction(SIGUSR2, &sa, NULL), sigaction(SIGCONT, &sa, NULL);
    for (;;) {
      char c;
      rd(a[0], &c, 1);
      if (c == 'k') {
        int arg[2];
        rd(a[0], arg, sizeof arg);
        int r = kill(arg[0], arg[1]);
        int out[2] = {r, r ? errno : 0};
        wr(b[1], out, sizeof out);
      } else if (c == 'r') {
        int out[5] = {c1, c2, cc, lpid, (int)luid};
        wr(b[1], out, sizeof out);
      } else if (c == 'z') {
        c1 = c2 = cc = 0, lpid = 0, luid = (uid_t)-1;
        wr(b[1], "", 1);
      } else {
        _exit(0);
      }
    }
  }
  close(a[0]), close(b[1]);
  if (pg > 0) setpgid(p, pg);  // 父进程这边也设一下（谁先谁后都行）
  else if (pg == 0) setpgid(p, p);
  kids[nk++] = (Kid){name, p, a[1], b[0]};
}
static const char *who(pid_t p) {
  if (p == 0) return "0";
  if (p == getpid()) return "1号";
  for (int i = 0; i < nk; i++)
    if (kids[i].pid == p) return kids[i].name;
  return "别的";
}
static void sync_all(void) {  // 每个孩子清零（也确认上一步的信号都处理完了）
  for (int i = 0; i < nk; i++) {
    char c;
    wr(kids[i].cmd, "z", 1);
    rd(kids[i].rep, &c, 1);
  }
}
// k 号孩子 kill(target, sig)；然后挨个问收到没有
static void step(const char *tag, int k, int target, int sig) {
  sync_all();
  int arg[2] = {target, sig}, out[2];
  wr(kids[k].cmd, "k", 1);
  wr(kids[k].cmd, arg, sizeof arg);
  rd(kids[k].rep, out, sizeof out);
  printf("%s %s 发=%s |", tag, kids[k].name, out[0] ? strerror(out[1]) : "ok");
  for (int i = 0; i < nk; i++) {
    int r[5];
    wr(kids[i].cmd, "r", 1);
    rd(kids[i].rep, r, sizeof r);
    const int got = sig == SIGUSR1 ? r[0] : sig == SIGUSR2 ? r[1] : sig == SIGCONT ? r[2] : 0;
    if (got) printf(" %s:收到(从 %s，uid %d)", kids[i].name, who(r[3]), r[4]);
    else printf(" %s:-", kids[i].name);
  }
  printf("\n");
}

static int inside(void) {
  // 组 X：A（1000，组长）、B（1001）、C（root）、D（1000）；E（2000）、F（1000）各自一组
  kid("A", 1000, 0);
  const pid_t X = kids[0].pid;
  kid("B", 1001, X);
  kid("C", 0, X);
  kid("D", 1000, X);
  kid("E", 2000, 0);
  kid("F", 1000, 0);
  usleep(100000);
  step("K1 D 发给组 X", 3, -X, SIGUSR1);
  step("K2 E（不在组里、身份不对）发给组 X", 4, -X, SIGUSR1);
  step("K3 B 发给自己那一组", 1, 0, SIGUSR2);
  step("K3 B 探自己那一组（信号 0）", 1, 0, 0);
  step("K4 E 发给不在的组", 4, -30000, SIGUSR1);
  step("K5 A 发给所有人", 0, -1, SIGUSR2);
  step("K6 E 发给所有人（一个都发不了）", 4, -1, SIGUSR2);
  step("K7 C（root）发给所有人", 2, -1, SIGUSR1);
  step("K8 E 发 SIGCONT 给组 X（同一个会话）", 4, -X, SIGCONT);
  step("K9 B 发给 C（单个，身份不对）", 1, kids[2].pid, SIGUSR1);
  for (int i = 0; i < nk; i++) wr(kids[i].cmd, "q", 1);
  while (wait(NULL) > 0) {
  }
  // 1 号自己发 kill(-1)：孩子都走了 —— 看得见的只剩自己（不算）：ESRCH
  printf("K10 1 号发给所有人（只剩自己）=%s\n", kill(-1, SIGUSR1) ? strerror(errno) : "ok");
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  if (unshare(CLONE_NEWPID)) {
    printf("unshare(CLONE_NEWPID)=%s\n", strerror(errno));
    return 1;
  }
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) _exit(inside());
  int st;
  waitpid(p, &st, 0);
  printf("完 %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  return 0;
}

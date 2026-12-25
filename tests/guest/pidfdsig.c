// pidfd_send_signal 也照身份拦：跟 kill 同一套 —— 身份对得上、有 CAP_KILL、SIGCONT 发给同一个会话里的不看身份；
// 信号 0 一样查；进程没了 ESRCH。收到的 si_pid / si_uid 是真发件人的。
// 原来：leanroot交给宿主内核（宿主上全是 App 那一个 uid —— 谁都发得了）。非 Linux 宿主可能没有 pidfd（pidfd_open 回 ENOSYS），这份只给leanroot。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：pidfdsig <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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
static int pfd_open(pid_t p) { return (int)syscall(434 /* pidfd_open */, p, 0); }
static int pfd_send(int fd, int sig) { return (int)syscall(424 /* pidfd_send_signal */, fd, sig, NULL, 0); }

// 孩子：换成 uid（newsid：先 setsid），然后听父进程的：'p' 用 pidfd 发信号（目标是几号孩子、信号）、'r' 报收到的、'z' 清零、'q' 退出
static void kid(const char *name, uid_t uid, int newsid) {
  int a[2], b[2];
  if (pipe(a) || pipe(b)) exit(1);
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    close(a[1]), close(b[0]);
    if (newsid && setsid() < 0) printf("%s setsid=%s\n", name, strerror(errno));
    if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) printf("%s 换成 %u 不行\n", name, (unsigned)uid);
    struct sigaction sa = {.sa_sigaction = h, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(SIGUSR1, &sa, NULL), sigaction(SIGUSR2, &sa, NULL), sigaction(SIGCONT, &sa, NULL);
    for (;;) {
      char c;
      rd(a[0], &c, 1);
      if (c == 'p') {
        int arg[2];
        rd(a[0], arg, sizeof arg);
        int fd = pfd_open(arg[0]);
        int r = fd < 0 ? -1 : pfd_send(fd, arg[1]);
        int out[2] = {r, r ? errno : 0};
        if (fd >= 0) close(fd);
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
  kids[nk++] = (Kid){name, p, a[1], b[0]};
}
static const char *who(pid_t p) {
  if (p == 0) return "0";
  if (p == getpid()) return "主";
  for (int i = 0; i < nk; i++)
    if (kids[i].pid == p) return kids[i].name;
  return "别的";
}
static void sync_all(void) {
  for (int i = 0; i < nk; i++) {
    char c;
    wr(kids[i].cmd, "z", 1);
    rd(kids[i].rep, &c, 1);
  }
}
static void report(void) {
  for (int i = 0; i < nk; i++) {
    int r[5];
    wr(kids[i].cmd, "r", 1);
    rd(kids[i].rep, r, sizeof r);
    if (r[0] || r[1] || r[2]) printf(" %s:收到(%s%s%s，从 %s，uid %d)", kids[i].name, r[0] ? "USR1" : "", r[1] ? "USR2" : "", r[2] ? "CONT" : "", who(r[3]), r[4]);
  }
  printf("\n");
}
// k 号孩子用 pidfd 发给 to 号孩子
static void step(const char *tag, int k, int to, int sig) {
  sync_all();
  int arg[2] = {kids[to].pid, sig}, out[2];
  wr(kids[k].cmd, "p", 1);
  wr(kids[k].cmd, arg, sizeof arg);
  rd(kids[k].rep, out, sizeof out);
  printf("%s %s 发=%s |", tag, kids[k].name, out[0] ? strerror(out[1]) : "ok");
  report();
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  if (pfd_open(getpid()) < 0) {
    printf("pidfd_open=%s\n", strerror(errno));
    return 1;
  }
  kid("A", 1000, 0);
  kid("B", 1001, 0);
  kid("C", 1001, 1);  // 另一个会话
  kid("D", 1000, 0);
  usleep(100000);
  step("P1 A 发给 B（身份不对）", 0, 1, SIGUSR1);
  step("P2 A 发 SIGCONT 给 B（同一个会话）", 0, 1, SIGCONT);
  step("P3 A 发 SIGCONT 给 C（另一个会话）", 0, 2, SIGCONT);
  step("P4 A 发给 D（同一个 uid）", 0, 3, SIGUSR1);
  step("P5 A 探 B（信号 0）", 0, 1, 0);
  step("P6 C 发给 B（同一个 uid、另一个会话）", 2, 1, SIGUSR2);
  // 主（root）发给 C
  sync_all();
  int fd = pfd_open(kids[2].pid);
  printf("P7 主（root）发给 C 发=%s |", pfd_send(fd, SIGUSR2) ? strerror(errno) : "ok");
  report();
  // 进程没了：先开 pidfd，再让它退出、收尸
  wr(kids[3].cmd, "q", 1);
  int fdd = pfd_open(kids[3].pid);
  waitpid(kids[3].pid, NULL, 0);
  nk = 3;
  printf("P8 主发给已经退出的 D=%s\n", pfd_send(fdd, SIGUSR1) ? strerror(errno) : "ok");
  for (int i = 0; i < nk; i++) wr(kids[i].cmd, "q", 1);
  while (wait(NULL) > 0) {
  }
  printf("完\n");
  return 0;
}

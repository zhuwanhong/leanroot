// 发给一组的信号挂着的时候被 SIG_IGN 扔了，之后别人再发：收到的发件人是后来那个。
// 组 X 里 A（uid 1000）、C（root，挡着）；不在组里的 D、E（uid 1000）往组里发 —— 组里身份不齐，leanroot由 tracer 挑着替它发，
// 记一笔「替谁发给谁」、收件人收的时候换回真发件人。D 发 USR1、两个实时信号；A 挡着、挂着，改成 SIG_IGN 扔掉、再改回来；E 再发 USR1、一个实时信号；A 收。
// 原来：leanroot那一笔扔了也留着，E 发的那几个取到的是 D 那几笔（先来先取）—— 发件人报成 D。判据不抄数：宿主上真 root 跑一趟当标准答案。
// 用法：sigstale <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void rd(int fd, void *b, size_t n) {
  if (read(fd, b, n) != (ssize_t)n) _exit(9);
}
static void wr(int fd, const void *b, size_t n) {
  if (write(fd, b, n) != (ssize_t)n) _exit(9);
}
static void on(int s) { (void)s; }
typedef struct {
  pid_t pid;
  int cmd, rep;
} Kid;
// 孩子：换成 uid、进组（pg 0 自己当组长、>0 进那一组、<0 不动），USR1 和 RT+1 挡着、装处理函数。
// 'k' 发（参数：号、信号）、'p' 报挂着没有、'i' 改成 SIG_IGN 再改回处理函数、'w' sigtimedwait 收光（报信号、号、uid）、'q' 走
static Kid kid(uid_t uid, pid_t pg) {
  int a[2], b[2];
  if (pipe(a) || pipe(b)) exit(1);
  fflush(stdout);
  const pid_t p = fork();
  if (p == 0) {
    close(a[1]), close(b[0]);
    if (pg >= 0 && setpgid(0, pg)) _exit(8);
    const int R = SIGRTMIN + 1;
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1), sigaddset(&m, R);
    sigprocmask(SIG_BLOCK, &m, NULL);
    signal(SIGUSR1, on), signal(R, on);
    if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) _exit(7);
    for (;;) {
      char c;
      rd(a[0], &c, 1);
      if (c == 'k') {
        int arg[2];
        rd(a[0], arg, sizeof arg);
        const int r = kill(arg[0], arg[1]);
        wr(b[1], &r, sizeof r);
      } else if (c == 'p') {
        sigset_t s;
        sigpending(&s);
        int out[2] = {sigismember(&s, SIGUSR1), sigismember(&s, R)};
        wr(b[1], out, sizeof out);
      } else if (c == 'i') {
        signal(SIGUSR1, SIG_IGN), signal(R, SIG_IGN);
        signal(SIGUSR1, on), signal(R, on);
        const int z = 0;
        wr(b[1], &z, sizeof z);
      } else if (c == 'w') {
        int out[1 + 3 * 8] = {0};
        const struct timespec z = {0, 0};
        siginfo_t si;
        while (out[0] < 8 && sigtimedwait(&m, &si, &z) > 0) {
          out[1 + 3 * out[0]] = si.si_signo, out[2 + 3 * out[0]] = si.si_pid, out[3 + 3 * out[0]] = (int)si.si_uid;
          out[0]++;
        }
        wr(b[1], out, sizeof out);
      } else {
        _exit(0);
      }
    }
  }
  close(a[0]), close(b[1]);
  return (Kid){p, a[1], b[0]};
}
static int send_k(Kid *k, int to, int sig) {
  const char c = 'k';
  int arg[2] = {to, sig}, r;
  wr(k->cmd, &c, 1), wr(k->cmd, arg, sizeof arg), rd(k->rep, &r, sizeof r);
  return r;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  const int R = SIGRTMIN + 1;
  Kid A = kid(1000, 0);
  usleep(100000);  // A 先当上组长
  Kid C = kid(0, A.pid), D = kid(1000, -1), E = kid(1000, -1);
  usleep(100000);
  const int d1 = send_k(&D, -A.pid, SIGUSR1), d2 = send_k(&D, -A.pid, R), d3 = send_k(&D, -A.pid, R);
  char c = 'p';
  int pend[2];
  wr(A.cmd, &c, 1), rd(A.rep, pend, sizeof pend);
  printf("S1 D 发给组：USR1=%d 实时两个=%d,%d A 身上挂着 USR1=%d 实时=%d\n", d1, d2, d3, pend[0], pend[1]);
  int z;
  c = 'i', wr(A.cmd, &c, 1), rd(A.rep, &z, sizeof z);
  c = 'p', wr(A.cmd, &c, 1), rd(A.rep, pend, sizeof pend);
  printf("S2 A 改成 SIG_IGN 再改回来：还挂着 USR1=%d 实时=%d\n", pend[0], pend[1]);
  const int e1 = send_k(&E, -A.pid, SIGUSR1), e2 = send_k(&E, -A.pid, R);
  int got[1 + 3 * 8];
  c = 'w', wr(A.cmd, &c, 1), rd(A.rep, got, sizeof got);
  printf("S3 E 发给组：USR1=%d 实时=%d A 收到：", e1, e2);
  for (int i = 0; i < got[0]; i++) {
    const int pid = got[2 + 3 * i];
    printf("[%s 从 %s uid %d]", got[1 + 3 * i] == SIGUSR1 ? "USR1" : got[1 + 3 * i] == R ? "RT+1" : "别的", pid == E.pid ? "E" : pid == D.pid ? "D" : "别的",
           got[3 + 3 * i]);
  }
  printf("\n");
  Kid *all[4] = {&A, &C, &D, &E};
  for (int i = 0; i < 4; i++) {
    c = 'q';
    wr(all[i]->cmd, &c, 1);
    waitpid(all[i]->pid, NULL, 0);
  }
  printf("完\n");
  return 0;
}

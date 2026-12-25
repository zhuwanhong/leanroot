// 信号不经投递那一停收（sigwaitinfo / sigtimedwait、signalfd）时报的发件人：si_pid / si_uid 是真发件人的 —— 内核发的、tracer 替谁发的都一样。
// W1–W4 发给一组（组里身份不齐 —— leanroot由 tracer 挑着替它发）：sigtimedwait 收、signalfd 收、实时信号两个发件人排着队（先后）、
// 先用不要 info 的 sigtimedwait 收掉一个、再发一个看发件人对不对；W5 单个发（宿主直接投）：si_uid 是发件人的假身份，实时信号发三次排三个、普通信号发三次只挂一个
// （其他宿主原来实时信号也只挂一个）；W6 孩子换了 uid 退出：SIGCHLD 的 si_uid 是孩子的；
// W7 新的 pid 命名空间里 kill(-1)（那里由 tracer 替它发）：号照那一层。
// 原来：leanroot tracer 替发的那一笔只在投递那一停换回来 —— sigtimedwait / signalfd 收到的发件人是 tracer（号是宿主上 tracer 的、uid 是 App 那一个）；
// 最外面那一层的 sigtimedwait 连宿主直接投的 si_uid 也没翻（App 那一个 uid）。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：sigwho <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
  const char *name;
  pid_t pid;
  int cmd, rep;
} Kid;
static Kid kids[8];
static int nk;
static void rd(int fd, void *b, size_t n) {
  if (read(fd, b, n) != (ssize_t)n) _exit(9);
}
static void wr(int fd, const void *b, size_t n) {
  if (write(fd, b, n) != (ssize_t)n) _exit(9);
}
#define MAXG 4
typedef struct {
  int n;
  int sig[MAXG], code[MAXG], pid[MAXG], uid[MAXG], st[MAXG];
  int gpid;  // 'c'：孙子的号
} Got;

// 孩子：换成 uid、进组（pg：0 自己当组长、>0 那一组、<0 不动）；USR1 / USR2 / SIGRTMIN / SIGCHLD 全挡着、开一个 signalfd。
// 听父进程的：'k' 发、'w' sigtimedwait 收（带 info）、'n' sigtimedwait 收（info 是 NULL）、's' 读 signalfd、'c' 生一个换成 1002 的孩子等它的 SIGCHLD、'q' 走
static void kid(const char *name, uid_t uid, pid_t pg) {
  int a[2], b[2];
  if (pipe(a) || pipe(b)) exit(1);
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    close(a[1]), close(b[0]);
    if (pg >= 0 && setpgid(0, pg)) printf("%s setpgid=%s\n", name, strerror(errno));
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1), sigaddset(&m, SIGUSR2), sigaddset(&m, SIGRTMIN), sigaddset(&m, SIGCHLD);
    sigprocmask(SIG_BLOCK, &m, NULL);
    const int sfd = signalfd(-1, &m, SFD_NONBLOCK | SFD_CLOEXEC);
    if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) printf("%s 换成 %u 不行\n", name, (unsigned)uid);
    for (;;) {
      char c;
      rd(a[0], &c, 1);
      Got g;
      memset(&g, 0, sizeof g);
      if (c == 'k') {
        int arg[2];
        rd(a[0], arg, sizeof arg);
        const int r = kill(arg[0], arg[1]);
        int out[2] = {r, r ? errno : 0};
        wr(b[1], out, sizeof out);
        continue;
      }
      if (c == 'w' || c == 'n') {
        const struct timespec z = {0, 0};
        for (; g.n < MAXG; g.n++) {
          siginfo_t si;
          memset(&si, 0, sizeof si);
          const int s = sigtimedwait(&m, c == 'w' ? &si : NULL, &z);
          if (s <= 0) break;
          g.sig[g.n] = s, g.code[g.n] = c == 'w' ? si.si_code : 99, g.pid[g.n] = c == 'w' ? si.si_pid : -2, g.uid[g.n] = c == 'w' ? (int)si.si_uid : -2;
          g.st[g.n] = c == 'w' && s == SIGCHLD ? si.si_status : 0;
        }
      } else if (c == 's') {
        struct signalfd_siginfo ss;
        while (g.n < MAXG && read(sfd, &ss, sizeof ss) == (ssize_t)sizeof ss) {
          g.sig[g.n] = (int)ss.ssi_signo, g.code[g.n] = ss.ssi_code, g.pid[g.n] = (int)ss.ssi_pid, g.uid[g.n] = (int)ss.ssi_uid, g.st[g.n] = ss.ssi_signo == SIGCHLD ? ss.ssi_status : 0;
          g.n++;
        }
      } else if (c == 'c' || c == 'C') {  // 'c'：sigtimedwait 等；'C'：signalfd 等
        const pid_t gp = fork();
        if (gp == 0) {
          if (setresuid(1002, 1002, 1002)) _exit(1);
          _exit(7);
        }
        g.gpid = gp;
        if (c == 'c') {
          const struct timespec t5 = {5, 0};
          siginfo_t si;
          memset(&si, 0, sizeof si);
          const int s = sigtimedwait(&m, &si, &t5);
          if (s > 0) g.n = 1, g.sig[0] = s, g.code[0] = si.si_code, g.pid[0] = si.si_pid, g.uid[0] = (int)si.si_uid, g.st[0] = si.si_status;
        } else {
          struct signalfd_siginfo ss;
          for (int i = 0; i < 500 && g.n == 0; i++) {
            if (read(sfd, &ss, sizeof ss) == (ssize_t)sizeof ss) {
              g.n = 1, g.sig[0] = (int)ss.ssi_signo, g.code[0] = ss.ssi_code, g.pid[0] = (int)ss.ssi_pid, g.uid[0] = (int)ss.ssi_uid, g.st[0] = ss.ssi_status;
            } else {
              usleep(10000);
            }
          }
        }
        waitpid(gp, NULL, 0);
      } else {
        _exit(0);
      }
      wr(b[1], &g, sizeof g);
    }
  }
  close(a[0]), close(b[1]);
  if (pg > 0) setpgid(p, pg);
  else if (pg == 0) setpgid(p, p);
  kids[nk++] = (Kid){name, p, a[1], b[0]};
}
static const char *who(pid_t p, pid_t gpid) {
  static char b[32];
  if (p == 0) return "0";
  if (p == -2) return "（没要 info）";
  if (p == getpid()) return "父进程";
  if (gpid && p == gpid) return "孙子";
  for (int i = 0; i < nk; i++)
    if (kids[i].pid == p) return kids[i].name;
  snprintf(b, sizeof b, "别的");
  return b;
}
static const char *sname(int s) {
  return s == SIGUSR1 ? "USR1" : s == SIGUSR2 ? "USR2" : s == SIGRTMIN ? "RTMIN" : s == SIGCHLD ? "CHLD" : "?";
}
static void send_(int k, int target, int sig, const char *tag) {
  int arg[2] = {target, sig}, out[2];
  wr(kids[k].cmd, "k", 1);
  wr(kids[k].cmd, arg, sizeof arg);
  rd(kids[k].rep, out, sizeof out);
  printf("%s %s 发=%s\n", tag, kids[k].name, out[0] ? strerror(out[1]) : "ok");
}
static void fetch(const char *tag, char how) {
  printf("%s %s 收：", tag, how == 'w' ? "sigtimedwait" : how == 'n' ? "sigtimedwait（info 是 NULL）" : "signalfd");
  for (int i = 0; i < nk; i++) {
    Got g;
    wr(kids[i].cmd, &how, 1);
    rd(kids[i].rep, &g, sizeof g);
    printf(" %s:", kids[i].name);
    if (!g.n) printf("-");
    for (int j = 0; j < g.n; j++)
      if (g.code[j] == 99) printf("[%s]", sname(g.sig[j]));
      else printf("[%s 从 %s uid %d code %d]", sname(g.sig[j]), who(g.pid[j], 0), g.uid[j], g.code[j]);
  }
  printf("\n");
}
static void chld(const char *tag, int k, char how) {
  Got g;
  wr(kids[k].cmd, &how, 1);
  rd(kids[k].rep, &g, sizeof g);
  printf("%s %s %s 等孩子（换成 1002 退出、退出码 7）：", tag, kids[k].name, how == 'c' ? "sigtimedwait" : "signalfd");
  if (!g.n) printf("没等到\n");
  else printf("[%s 从 %s uid %d code %d status %d]\n", sname(g.sig[0]), who(g.pid[0], g.gpid), g.uid[0], g.code[0], g.st[0]);
}
static void quit_all(void) {
  for (int i = 0; i < nk; i++) wr(kids[i].cmd, "q", 1);
  while (wait(NULL) > 0) {
  }
  nk = 0;
}

static int inside(void) {  // 新的 pid 命名空间里：kill(-1)（打不到外面）
  kid("P", 1000, 0);
  kid("Q", 1000, 0);
  kid("S", 2000, 0);
  usleep(100000);
  send_(0, -1, SIGUSR1, "W7 P 发给所有人");
  fetch("W7", 'w');
  send_(0, -1, SIGUSR2, "W7 P 再发给所有人");
  fetch("W7", 's');
  quit_all();
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  // 自己一组：发给组的打不到外面。先 fork 一下 —— 自己可能是会话的头（其他宿主的考卷里判据就是第一个进程），会话的头 setpgid 一律 EPERM（真内核一样）
  fflush(stdout);
  const pid_t top = fork();
  if (top > 0) {
    int st;
    waitpid(top, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
  }
  if (setpgid(0, 0)) printf("setpgid=%s\n", strerror(errno));
  // 组 X：A（1000，组长）、B（1001）、C（root）、D（1000）；R（1000）自己一组
  kid("A", 1000, 0);
  const pid_t X = kids[0].pid;
  kid("B", 1001, X);
  kid("C", 0, X);
  kid("D", 1000, X);
  kid("R", 1000, 0);
  usleep(100000);
  send_(3, -X, SIGUSR1, "W1 D 发给组 X");
  fetch("W1", 'w');
  send_(3, -X, SIGUSR1, "W2 D 再发给组 X");
  fetch("W2", 's');
  send_(3, -X, SIGRTMIN, "W3 D 发实时信号给组 X");
  send_(0, -X, SIGRTMIN, "W3 A 也发");
  fetch("W3", 'w');
  send_(3, -X, SIGUSR2, "W4 D 发给组 X");
  fetch("W4", 'n');
  send_(0, -X, SIGUSR2, "W4 A 发给组 X");
  fetch("W4", 'w');
  send_(3, kids[4].pid, SIGUSR1, "W5 D 发给 R（单个）");
  fetch("W5", 'w');
  send_(0, kids[4].pid, SIGUSR2, "W5 A 发给 R（单个）");
  fetch("W5", 's');
  for (int i = 0; i < 3; i++) send_(3, kids[4].pid, SIGRTMIN, "W5 D 发实时信号给 R（三次）");
  for (int i = 0; i < 3; i++) send_(3, kids[4].pid, SIGUSR1, "W5 D 发 USR1 给 R（三次：普通信号挂着的时候再来不排队）");
  fetch("W5", 'w');
  chld("W6", 2, 'c');
  chld("W6", 2, 'C');
  quit_all();
  if (unshare(CLONE_NEWPID)) {
    printf("unshare(CLONE_NEWPID)=%s\n", strerror(errno));
    return 1;
  }
  fflush(stdout);
  const pid_t p = fork();
  if (p == 0) _exit(inside());
  int st;
  waitpid(p, &st, 0);
  printf("完 %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  return 0;
}

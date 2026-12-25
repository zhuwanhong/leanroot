// 信号带的身份：si_uid / ssi_uid 是发的那个的真 uid、si_pid 是它的号 —— 处理函数（SA_SIGINFO）和 signalfd 两条路各看一遍；
// root 发自己、降了权的（1000）发自己、root 发给降了权的孩子、换成 1000 的孩子退出时父进程收到的 SIGCHLD、sigqueue 带的值；
// 还有 SO_PEERCRED 的 uid / gid（root 建的 socketpair、1000 自己建的）。
// leanroot 原来报的是宿主上 App 那一个 uid（真 root 是 0）。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：siginfo <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int g_sig, g_uid, g_pid, g_code, g_val;
static void h(int s, siginfo_t *si, void *u) {
  (void)u;
  g_sig = s, g_uid = (int)si->si_uid, g_pid = si->si_pid, g_code = si->si_code, g_val = si->si_value.sival_int;
}
static void handle(int s) {
  struct sigaction sa = {.sa_sigaction = h, .sa_flags = SA_SIGINFO};
  sigaction(s, &sa, NULL);
}
static void via_sfd(const char *tag, int sig) {  // 屏蔽住、自己给自己发、从 signalfd 读
  sigset_t ss;
  sigemptyset(&ss);
  sigaddset(&ss, sig);
  sigprocmask(SIG_BLOCK, &ss, NULL);
  int fd = signalfd(-1, &ss, 0);
  kill(getpid(), sig);
  struct signalfd_siginfo fi;
  long n = read(fd, &fi, sizeof fi);
  printf("%s signalfd：读=%s ssi_uid=%u ssi_pid 是自己=%s ssi_code=%d\n", tag, n == sizeof fi ? "ok" : strerror(errno), fi.ssi_uid,
         fi.ssi_pid == (unsigned)getpid() ? "yes" : "no", fi.ssi_code);
  close(fd);
  sigprocmask(SIG_UNBLOCK, &ss, NULL);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  handle(SIGUSR1);
  kill(getpid(), SIGUSR1);
  printf("S1 root 发自己：si_uid=%d si_pid 是自己=%s si_code=%d\n", g_uid, g_pid == getpid() ? "yes" : "no", g_code);
  via_sfd("S1", SIGUSR2);
  union sigval v = {.sival_int = 42};
  g_val = 0;
  sigqueue(getpid(), SIGUSR1, v);
  printf("S2 sigqueue：si_uid=%d si_code=%d 值=%d\n", g_uid, g_code, g_val);
  // 降了权的发自己
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(9);
    g_uid = -1;
    kill(getpid(), SIGUSR1);
    printf("S3 1000 发自己：si_uid=%d\n", g_uid);
    via_sfd("S3", SIGUSR2);
    _exit(0);
  }
  waitpid(k, NULL, 0);
  // root 发给降了权的孩子
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  k = fork();
  if (k == 0) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(9);
    g_uid = -1;
    char c = 1;
    if (write(pp[1], &c, 1) != 1) _exit(8);
    while (g_uid == -1) usleep(1000);
    printf("S4 root 发给 1000 的孩子：si_uid=%d si_pid 是父进程=%s\n", g_uid, g_pid == getppid() ? "yes" : "no");
    _exit(0);
  }
  char c;
  if (read(pp[0], &c, 1) != 1) return 1;
  kill(k, SIGUSR1);
  waitpid(k, NULL, 0);
  // 换成 1000 的孩子退出：SIGCHLD 的 si_uid 是孩子的
  handle(SIGCHLD);
  g_uid = -1, g_sig = 0;
  fflush(stdout);
  k = fork();
  if (k == 0) {
    if (setresuid(1000, 1000, 1000)) _exit(9);
    _exit(5);
  }
  while (g_sig != SIGCHLD) usleep(1000);
  printf("S5 1000 的孩子退出：SIGCHLD si_uid=%d si_pid 是孩子=%s si_code=%d\n", g_uid, g_pid == k ? "yes" : "no", g_code);
  waitpid(k, NULL, 0);
  // SO_PEERCRED：socketpair 记的是建的那一刻的有效身份
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  struct ucred u;
  socklen_t ul = sizeof u;
  getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &u, &ul);
  printf("P1 root 建的 socketpair：SO_PEERCRED uid=%u gid=%u pid 是自己=%s\n", u.uid, u.gid, u.pid == getpid() ? "yes" : "no");
  fflush(stdout);
  k = fork();
  if (k == 0) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(9);
    ul = sizeof u;
    getsockopt(sv[1], SOL_SOCKET, SO_PEERCRED, &u, &ul);
    printf("P2 1000 看 root 建的：uid=%u gid=%u\n", u.uid, u.gid);
    int s2[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s2);
    ul = sizeof u;
    getsockopt(s2[0], SOL_SOCKET, SO_PEERCRED, &u, &ul);
    printf("P3 1000 自己建的：uid=%u gid=%u pid 是自己=%s\n", u.uid, u.gid, u.pid == getpid() ? "yes" : "no");
    _exit(0);
  }
  waitpid(k, NULL, 0);
  return 0;
}

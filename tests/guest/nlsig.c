// 出口补一条（netlink 的 close / 过滤器、signalfd 的过滤器）那一下来了信号。
//
// 场景：libuv 的 SIGCHLD 处理函数（锁管道里一个字节：进来读走、出去写回）刚读走那个字节，
// 就被 tracer 当成「补的那一条 close」、在它的出口把寄存器换回 socket 的出口 —— 线程从处理函数里被拽出来，字节没还、掩码停在「全挡」，
// 之后谁再碰那把锁都永远等。安卓上读网卡（os.networkInterfaces）走的就是这条路（SELinux 不让 App 用 netlink，leanroot 自己答）。
//
// 这里照 libuv 写一个那样的处理函数，一边不停 fork 立刻退出的孩子（SIGCHLD 一个接一个），一边不停开关 netlink socket；
// 每一轮核：进处理函数的次数 = 出来的次数、SIGCHLD 没被一直挡着、锁管道里的字节还在。锁管道是非阻塞的：字节没了当场报，不会把判据也卡死。
// 第一段撞的是 7（每开一个 netlink socket 都补一条 close）。6（signalfd 的过滤器）、8（netlink 的过滤器）按「进程 + fd 号」只装一次 ——
// 第二段 fd 都留着不关，每一轮都是新号，这两样也每一轮都走（只在 seccomp 加速下有；纯 ptrace 不装过滤器）。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int lockp[2];
static volatile sig_atomic_t in_n, out_n, lost;

static int check(const char *phase, int i) {
  sigset_t cur;
  sigprocmask(SIG_BLOCK, NULL, &cur);
  if (in_n != out_n || lost || sigismember(&cur, SIGCHLD)) {
    printf("被拽出来了（%s）：第 %d 轮 进=%d 出=%d 字节没了=%d SIGCHLD一直挡着=%d\n", phase, i, (int)in_n, (int)out_n, (int)lost, sigismember(&cur, SIGCHLD));
    return 1;
  }
  return 0;
}

static void on_chld(int s) {
  (void)s;
  in_n++;
  char c;
  if (read(lockp[0], &c, 1) != 1) { /* 拿锁：读走那个字节 */
    lost = 1;
    return;
  }
  /* 处理函数里也来一条 seccomp 加速下照样停的（带路径的）：6 / 8 补的是 seccomp（在过滤器里），处理函数里只有 read / write 的话那两个窗口碰巧撞不上 */
  (void)access("/", F_OK);
  if (write(lockp[1], &c, 1) != 1) lost = 2; /* 还锁 */
  out_n++;
}

int main(int argc, char **argv) {
  const int rounds = argc > 1 ? atoi(argv[1]) : 3000;
  if (pipe2(lockp, O_CLOEXEC | O_NONBLOCK) != 0 || write(lockp[1], "x", 1) != 1) return 2;
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_chld;
  sigfillset(&sa.sa_mask); /* 跟 libuv 一样：处理函数里什么都挡着 */
  sa.sa_flags = SA_RESTART;
  if (sigaction(SIGCHLD, &sa, NULL) != 0) return 2;
  int socks = 0;
  for (int i = 0; i < rounds; i++) {
    const pid_t p = fork();
    if (p == 0) _exit(0);
    if (p < 0) return 2;
    for (int k = 0; k < 4; k++) { /* 孩子退出的那一下多半落在这几个 socket 上 */
      const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
      if (fd >= 0) {
        close(fd);
        socks++;
      }
    }
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    if (check("开关 netlink", i)) return 1;
  }
  /* 第二段：每一轮一个新号的 netlink socket、一个新号的 signalfd，都不关 */
  const int fresh = rounds / 20 > 0 ? rounds / 20 : 1;
  sigset_t usr1;
  sigemptyset(&usr1);
  sigaddset(&usr1, SIGUSR1);
  sigprocmask(SIG_BLOCK, &usr1, NULL); /* signalfd 收的那个得先挡着（跟 SIGCHLD 没关系） */
  int kept = 0;
  for (int i = 0; i < fresh; i++) {
    const pid_t p = fork();
    if (p == 0) _exit(0);
    if (p < 0) return 2;
    if (socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) >= 0) kept++;
    if (signalfd(-1, &usr1, SFD_CLOEXEC) >= 0) kept++;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    if (check("新号的 netlink / signalfd", i)) return 1;
  }
  while (waitpid(-1, NULL, 0) > 0) {
  }
  char c;
  const int have = read(lockp[0], &c, 1) == 1;
  /* 只印每一趟都一样的（QEMU 那份考卷跟真 root 逐行比）：处理函数跑了几次每趟不一样，只说跑过没有 —— 一次都没跑过的话这一趟什么都没量到 */
  printf("轮数=%d socket=%d 新号=%d/%d 处理函数跑过=%d 锁还在=%d\n", rounds, socks, kept, fresh * 2, out_n > 0, have);
  return have && out_n > 0 && socks == rounds * 4 && kept == fresh * 2 ? 0 : 1;
}

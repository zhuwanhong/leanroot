// 挂着的信号碰上 SIG_IGN、排队排满：
// POSIX / 内核 do_sigaction：处理方式改成 SIG_IGN（或者改回 SIG_DFL、而默认动作就是忽略 —— CHLD / WINCH / URG / CONT）时，挂着的那个扔掉 ——
// 不管屏蔽没屏蔽、发给进程的还是发给哪条线程的、实时信号排着几个都扔；默认动作不是忽略的改回 SIG_DFL 不扔。
// 排满：每个用户挂着的信号数照收件人的 RLIMIT_SIGPENDING（软上限）；满了以后 sigqueue（SI_QUEUE）回 EAGAIN；kill 的实时信号照样挂上、
// 但说明丢了（取出来是 SI_USER、号 0）、已经挂着的那个号就什么都不加；普通信号 kill（SI_USER）不受限，tgkill（SI_TKILL）照样挂上、说明丢了。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案（排满那一段在 uid 4242 底下量）。用法：sigign <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t hits[65];
static void on(int s) { hits[s]++; }
static void handler(int s, void (*h)(int)) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = h;
  sigaction(s, &sa, NULL);
}
static int pending(int s) {
  sigset_t p;
  sigpending(&p);
  return sigismember(&p, s);
}
static void block(int s, int how) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, s);
  sigprocmask(how, &m, NULL);
}
static const char *YN(int v) { return v ? "yes" : "no"; }
static int qsig(int s, int v) {
  union sigval sv = {.sival_int = v};
  return sigqueue(getpid(), s, sv);
}

static pthread_barrier_t bar;
static int th_before, th_after;
static volatile pid_t th_tid;
static void *th(void *a) {
  (void)a;
  block(SIGUSR1, SIG_BLOCK);
  th_tid = gettid();
  pthread_barrier_wait(&bar);  // 1：屏蔽好了
  pthread_barrier_wait(&bar);  // 2：主线程发过来了
  th_before = pending(SIGUSR1);
  pthread_barrier_wait(&bar);  // 3：看过了
  pthread_barrier_wait(&bar);  // 4：主线程改成 SIG_IGN 了
  th_after = pending(SIGUSR1);
  return NULL;
}

// 取一个：报号、si_code、si_pid 是不是自己（不是自己的报 0 还是别的）
static void take(const char *tag, int s) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, s);
  siginfo_t si;
  struct timespec z = {0, 0};
  const int r = sigtimedwait(&m, &si, &z);
  if (r < 0) {
    printf("%s 没有\n", tag);
    return;
  }
  printf("%s si_code=%d si_pid=%s si_value=%d\n", tag, si.si_code, si.si_pid == getpid() ? "自己" : si.si_pid == 0 ? "0" : "别的",
         si.si_code == SI_QUEUE ? si.si_value.sival_int : -1);
}
static int drain(int s) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, s);
  struct timespec z = {0, 0};
  int n = 0;
  while (sigtimedwait(&m, NULL, &z) == s) n++;
  return n;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  const int R1 = SIGRTMIN + 1, R2 = SIGRTMIN + 2, R3 = SIGRTMIN + 3;

  // I1 发给进程的、发给自己这条线程的（同一个号），屏蔽着；改成 SIG_IGN
  handler(SIGUSR1, on);
  block(SIGUSR1, SIG_BLOCK);
  kill(getpid(), SIGUSR1);
  syscall(SYS_tgkill, getpid(), gettid(), SIGUSR1);
  const int b1 = pending(SIGUSR1);
  handler(SIGUSR1, SIG_IGN);
  const int a1 = pending(SIGUSR1);
  handler(SIGUSR1, on);
  block(SIGUSR1, SIG_UNBLOCK);
  printf("I1 屏蔽着挂上 USR1=%s 改成 SIG_IGN 以后还挂着=%s 改回来、放开以后跑了处理函数 %d 次\n", YN(b1), YN(a1), (int)hits[SIGUSR1]);

  // I2 默认动作是忽略的（WINCH、CHLD）改回 SIG_DFL：扔；默认动作不是忽略的（USR2）改回 SIG_DFL：不扔
  int ig[3];
  const int sg[3] = {SIGWINCH, SIGCHLD, SIGUSR2};
  for (int k = 0; k < 3; k++) {
    handler(sg[k], on);
    block(sg[k], SIG_BLOCK);
    kill(getpid(), sg[k]);
    handler(sg[k], SIG_DFL);
    ig[k] = pending(sg[k]);
    handler(sg[k], on);
    block(sg[k], SIG_UNBLOCK);
  }
  printf("I2 改回 SIG_DFL 以后还挂着：WINCH=%s CHLD=%s USR2=%s USR2 的处理函数跑了 %d 次\n", YN(ig[0]), YN(ig[1]), YN(ig[2]), (int)hits[SIGUSR2]);

  // I3 实时信号排着三个：改成 SIG_IGN 全扔
  handler(R1, on);
  block(R1, SIG_BLOCK);
  for (int k = 0; k < 3; k++) qsig(R1, k);
  const int b3 = pending(R1);
  handler(R1, SIG_IGN);
  const int a3 = pending(R1);
  handler(R1, on);
  block(R1, SIG_UNBLOCK);
  printf("I3 实时信号排着三个=%s 改成 SIG_IGN 以后还挂着=%s 改回来、放开以后跑了 %d 次\n", YN(b3), YN(a3), (int)hits[R1]);

  // I4 发给别的线程的、它屏蔽着：主线程改成 SIG_IGN，那条线程身上的也扔
  handler(SIGUSR1, on);
  pthread_barrier_init(&bar, NULL, 2);
  pthread_t t;
  pthread_create(&t, NULL, th, NULL);
  pthread_barrier_wait(&bar);
  syscall(SYS_tgkill, getpid(), th_tid, SIGUSR1);
  pthread_barrier_wait(&bar);
  pthread_barrier_wait(&bar);
  handler(SIGUSR1, SIG_IGN);
  pthread_barrier_wait(&bar);
  pthread_join(t, NULL);
  printf("I4 别的线程屏蔽着、发给它的 USR1：挂着=%s 主线程改成 SIG_IGN 以后它身上还挂着=%s\n", YN(th_before), YN(th_after));

  // Q 排满：RLIMIT_SIGPENDING 的软上限设成 64。挂着的数照真 uid 数整台机器上的 —— 在一个专门的 uid（4242）底下量（真 root 那趟的 uid 0 别的进程
  // 也许正挂着一个，量出来就少一个）
  fflush(stdout);
  const pid_t qz = fork();
  if (qz != 0) {
    waitpid(qz, NULL, 0);
    printf("完\n");
    return 0;
  }
  if (setresgid(4242, 4242, 4242) || setresuid(4242, 4242, 4242)) {
    printf("Q 换成 4242=%s\n", strerror(errno));
    _exit(1);
  }
  struct rlimit rl;
  getrlimit(RLIMIT_SIGPENDING, &rl);
  rl.rlim_cur = 64;
  const int sr = setrlimit(RLIMIT_SIGPENDING, &rl), se = errno;
  struct rlimit back;
  getrlimit(RLIMIT_SIGPENDING, &back);
  printf("Q0 设 RLIMIT_SIGPENDING 软上限 64=%s 读回来=%s\n", sr ? strerror(se) : "ok", back.rlim_cur == 64 ? "64" : "不是 64");
  sigset_t all;
  sigemptyset(&all);
  sigaddset(&all, R2), sigaddset(&all, R3), sigaddset(&all, SIGUSR1), sigaddset(&all, SIGUSR2), sigaddset(&all, SIGURG);
  sigprocmask(SIG_BLOCK, &all, NULL);
  handler(SIGUSR1, on), handler(SIGUSR2, on), handler(SIGURG, on);
  int n = 0, err = 0;
  for (int k = 0; k < 200; k++) {
    if (qsig(R2, k)) {
      err = errno;
      break;
    }
    n++;
  }
  printf("Q1 sigqueue 一个一个排：排进去 %d 个、下一个=%s\n", n, err ? strerror(err) : "没满");
  const int k1 = kill(getpid(), R3), k2 = kill(getpid(), R2);
  const int k3 = (int)syscall(SYS_tgkill, getpid(), gettid(), SIGUSR2), k4 = kill(getpid(), SIGUSR1);
  union sigval sv = {.sival_int = 7};
  const int k5 = sigqueue(getpid(), SIGURG, sv);
  const int e5 = errno;
  printf("Q2 满了以后：kill 没挂着的实时信号=%d kill 挂着的那个实时信号=%d tgkill USR2=%d kill USR1=%d sigqueue 普通信号 URG=%s\n", k1, k2, k3, k4,
         k5 ? strerror(e5) : "ok");
  printf("Q3 挂着的：RT+2=%s RT+3=%s USR1=%s USR2=%s URG=%s\n", YN(pending(R2)), YN(pending(R3)), YN(pending(SIGUSR1)), YN(pending(SIGUSR2)), YN(pending(SIGURG)));
  take("Q4 取 RT+3：", R3);
  take("Q4 取 USR2：", SIGUSR2);
  take("Q4 取 USR1：", SIGUSR1);
  take("Q4 取 URG：", SIGURG);
  take("Q4 取 RT+2 第一个：", R2);
  printf("Q4 RT+2 剩下的 %d 个\n", drain(R2));
  printf("Q5 取完了再 sigqueue=%s\n", qsig(R2, 99) ? strerror(errno) : "ok");
  take("Q5 取：", R2);
  // 孩子：上限跟着 fork 走，它自己的也算进同一个用户的数
  for (int k = 0; k < 60; k++) qsig(R2, k);
  fflush(stdout);
  const pid_t c = fork();
  if (c == 0) {
    struct rlimit cr;
    getrlimit(RLIMIT_SIGPENDING, &cr);
    int m = 0;
    for (int k = 0; k < 20; k++) {
      if (sigqueue(getpid(), R2, sv)) break;
      m++;
    }
    printf("Q6 孩子：上限=%llu 父进程挂着 60 个的时候自己排进去 %d 个\n", (unsigned long long)cr.rlim_cur, m);
    fflush(stdout);
    _exit(0);
  }
  waitpid(c, NULL, 0);
  printf("Q6 父进程取走 %d 个\n", drain(R2));
  fflush(stdout);
  _exit(0);
}

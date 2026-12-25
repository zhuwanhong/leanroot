// pid 命名空间里的 PI 锁、robust 锁：锁的那个字里存的是主人的线程号 —— 用户态写的是它在自己那一层的号（gettid），
// 内核按号找主人（FUTEX_LOCK_PI 挂到主人身上、线程死的时候看 robust 链表上哪些锁是它的）。原来：leanroot宿主内核按宿主的号认，
// 里面那一层的号对不上 —— 有人等着的 PI 锁、主人死了的 robust 锁出错。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。整个在新的 pid 命名空间里跑。
// 等的那几下一律带超时（坏了的话报 ETIMEDOUT，不挂住）。
// 用法：pidfutex <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *E(int r) { return r == 0 ? "ok" : strerror(r); }
static struct timespec in_ms(int ms) {
  struct timespec t;
  clock_gettime(CLOCK_REALTIME, &t);
  t.tv_nsec += (long)(ms % 1000) * 1000000l;
  t.tv_sec += ms / 1000 + t.tv_nsec / 1000000000l;
  t.tv_nsec %= 1000000000l;
  return t;
}
static void init_mutex(pthread_mutex_t *m, int pi, int robust, int shared) {
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  if (pi) pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT);
  if (robust) pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
  if (shared) pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
  pthread_mutex_init(m, &a);
  pthread_mutexattr_destroy(&a);
}

static volatile sig_atomic_t got_usr1;
static void on_usr1(int s) {
  (void)s;
  got_usr1++;
}
static pthread_mutex_t m1;
static volatile int a_tid, a_locked, a_release;
static void *hold_then_release(void *x) {
  (void)x;
  a_tid = (int)syscall(SYS_gettid);
  pthread_mutex_lock(&m1);
  a_locked = 1;
  while (!a_release) usleep(1000);
  usleep(100000);  // 等主线程真进了内核那边等着
  pthread_mutex_unlock(&m1);
  return NULL;
}
static void *lock_and_die(void *x) {
  pthread_mutex_t *m = x;
  a_tid = (int)syscall(SYS_gettid);
  pthread_mutex_lock(m);
  return NULL;  // 不放锁就走
}

static int inside(void) {
  // F1 PI 锁：A 拿着；主线程 trylock EBUSY、带超时的等 ETIMEDOUT；锁的字里的主人是 A 的号；A 放了以后主线程等到了
  init_mutex(&m1, 1, 0, 0);
  pthread_t a;
  pthread_create(&a, NULL, hold_then_release, NULL);
  while (!a_locked) usleep(1000);
  const unsigned word = *(volatile unsigned *)&m1;  // glibc / musl 的锁，第一个字就是 futex 那个字
  const char *tl = E(pthread_mutex_trylock(&m1));
  printf("F1 PI 锁 A 拿着：字里的主人是 A=%s trylock=%s 等 200 毫秒=", (word & 0x3fffffff) == (unsigned)a_tid ? "yes" : "no", tl);
  struct timespec t = in_ms(200);
  printf("%s\n", E(pthread_mutex_timedlock(&m1, &t)));
  a_release = 1;
  t = in_ms(3000);
  const int r = pthread_mutex_timedlock(&m1, &t);
  printf("F1 A 放了以后主线程等到=%s 字里的主人是自己=%s\n", E(r), (*(volatile unsigned *)&m1 & 0x3fffffff) == (unsigned)syscall(SYS_gettid) ? "yes" : "no");
  if (!r) pthread_mutex_unlock(&m1);
  pthread_join(a, NULL);

  // F2 robust 锁：A 拿着就退出了；主线程拿 EOWNERDEAD、consistent 之后能用
  static pthread_mutex_t m2;
  init_mutex(&m2, 0, 1, 0);
  pthread_create(&a, NULL, lock_and_die, &m2);
  pthread_join(a, NULL);
  t = in_ms(2000);
  int r2 = pthread_mutex_timedlock(&m2, &t);
  printf("F2 robust 锁 主人线程死了 主线程拿=%s", E(r2));
  if (r2 == EOWNERDEAD) {  // 分开写：参数的求值次序没有定
    const char *c = E(pthread_mutex_consistent(&m2));
    printf(" consistent=%s unlock=%s", c, E(pthread_mutex_unlock(&m2)));
  }
  printf("\n");

  // F3 robust + PI
  static pthread_mutex_t m3;
  init_mutex(&m3, 1, 1, 0);
  pthread_create(&a, NULL, lock_and_die, &m3);
  pthread_join(a, NULL);
  t = in_ms(2000);
  int r3 = pthread_mutex_timedlock(&m3, &t);
  printf("F3 robust PI 锁 主人线程死了 主线程拿=%s", E(r3));
  if (r3 == EOWNERDEAD) {  // 分开写：参数的求值次序没有定
    const char *c = E(pthread_mutex_consistent(&m3));
    printf(" consistent=%s unlock=%s", c, E(pthread_mutex_unlock(&m3)));
  }
  printf("\n");

  // F4 跨进程的 robust 锁（共享内存）：孩子拿着就退出了；父进程拿 EOWNERDEAD
  pthread_mutex_t *m4 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  init_mutex(m4, 0, 1, 1);
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    pthread_mutex_lock(m4);
    _exit(0);
  }
  waitpid(k, NULL, 0);
  t = in_ms(2000);
  int r4 = pthread_mutex_timedlock(m4, &t);
  printf("F4 跨进程 robust 锁 孩子死了 父进程拿=%s", E(r4));
  if (r4 == EOWNERDEAD) {  // 分开写：参数的求值次序没有定
    const char *c = E(pthread_mutex_consistent(m4));
    printf(" consistent=%s unlock=%s", c, E(pthread_mutex_unlock(m4)));
  }
  printf("\n");

  // F5 跨进程的 PI 锁：孩子拿着、父进程等；孩子放了父进程等到
  pthread_mutex_t *m5 = (pthread_mutex_t *)((char *)m4 + 256);
  volatile int *flag = (volatile int *)((char *)m4 + 1024);
  init_mutex(m5, 1, 0, 1);
  *flag = 0;
  fflush(stdout);
  k = fork();
  if (k == 0) {
    pthread_mutex_lock(m5);
    *flag = 1;
    while (*flag != 2) usleep(1000);
    usleep(100000);
    pthread_mutex_unlock(m5);
    _exit(0);
  }
  while (*flag != 1) usleep(1000);
  printf("F5 跨进程 PI 锁 孩子拿着：字里的主人是孩子=%s", (*(volatile unsigned *)m5 & 0x3fffffff) == (unsigned)k ? "yes" : "no");
  *flag = 2;
  t = in_ms(3000);
  int r5 = pthread_mutex_timedlock(m5, &t);
  printf(" 孩子放了父进程等到=%s\n", E(r5));
  if (!r5) pthread_mutex_unlock(m5);
  waitpid(k, NULL, 0);

  // F6 fork 出来的孩子里 raise：glibc 拿缓存的自己的线程号 tgkill（fork 那一下内核写进去的 —— CLONE_CHILD_SETTID）
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  k = fork();
  if (k == 0) {
    signal(SIGUSR1, on_usr1);
    int rr = raise(SIGUSR1);
    int out[2] = {rr, got_usr1};
    if (write(pp[1], out, sizeof out) != sizeof out) _exit(1);
    _exit(0);
  }
  int out[2] = {-9, -9};
  if (read(pp[0], out, sizeof out) != sizeof out) out[0] = -8;
  waitpid(k, NULL, 0);
  printf("F6 fork 出来的孩子 raise(SIGUSR1)=%d 收到=%d\n", out[0], out[1]);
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
    printf("unshare=%s\n", strerror(errno));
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

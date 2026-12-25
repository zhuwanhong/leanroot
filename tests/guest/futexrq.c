// pid 命名空间里的 FUTEX_WAIT_REQUEUE_PI / FUTEX_CMP_REQUEUE_PI：条件变量配 PI 锁的那一套（glibc 2.25 以前的 pthread_cond、
// 一些实时程序自己直接调）。锁的那个字里是主人在它那一层的线程号：内核按调的那个所在的 pid 命名空间认（find_get_task_by_vpid）。
// R1 主线程拿着 PI 锁 m；W 线程 WAIT_REQUEUE_PI 等在 cv 上；主线程 CMP_REQUEUE_PI 把它挪到 m 上（m 被主线程拿着：挪过去、不叫醒 —— 回 1）；
// R2 主线程 UNLOCK_PI：m 交给 W —— W 从 WAIT_REQUEUE_PI 回来是 0，字里的主人是 W 在这一层的号；W 放掉；
// R3 m 没人拿着时 CMP_REQUEUE_PI：内核直接让 W 拿到（回 1、W 回来是 0、主人是 W）。整个在一个新的 pid 命名空间里（1 号是孩子）。
// 原来：leanroot这两条不翻号 —— 内核按宿主的号找主人，ESRCH / EINVAL、W 回来字里是宿主号。判据不抄数：宿主上真 root 跑一趟当标准答案。用法：futexrq <基目录>
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static _Atomic uint32_t m, cv;
static long fx(_Atomic uint32_t *a, int op, uint32_t val, void *t, _Atomic uint32_t *a2, uint32_t v3) {
  return syscall(SYS_futex, a, op, val, t, a2, v3);
}
static const char *E(long r) { return r < 0 ? strerror(errno) : "0"; }
typedef struct {
  long rc;
  int err;
  uint32_t word_after;
  pid_t me;
} WRes;
static WRes wr;
static _Atomic int w_ready;
static void *waiter(void *arg) {
  (void)arg;
  wr.me = (pid_t)syscall(SYS_gettid);
  const uint32_t v = atomic_load(&cv);
  atomic_store(&w_ready, 1);
  wr.rc = fx(&cv, FUTEX_WAIT_REQUEUE_PI, v, NULL, &m, 0);
  wr.err = errno;
  wr.word_after = atomic_load(&m);
  if (wr.rc == 0 && (wr.word_after & FUTEX_TID_MASK) == (uint32_t)wr.me) {  // 拿到了：放掉（有人等的话走内核）
    uint32_t exp = (uint32_t)wr.me;
    if (!atomic_compare_exchange_strong(&m, &exp, 0)) fx(&m, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
  }
  return NULL;
}
static void wait_sleeping(pid_t tid) {  // 等 W 真睡进内核
  char p[64], b[256];
  snprintf(p, sizeof p, "/proc/self/task/%d/stat", (int)tid);
  for (int i = 0; i < 400; i++) {
    FILE *f = fopen(p, "r");
    if (f) {
      size_t n = fread(b, 1, sizeof b - 1, f);
      fclose(f);
      b[n] = 0;
      const char *r = strrchr(b, ')');
      if (r && r[2] == 'S') return;
    }
    usleep(5000);
  }
}
static void round_(int locked_by_main) {
  const pid_t me = (pid_t)syscall(SYS_gettid);
  atomic_store(&m, locked_by_main ? (uint32_t)me : 0);
  atomic_store(&cv, 7);
  atomic_store(&w_ready, 0);
  memset(&wr, 0, sizeof wr);
  pthread_t th;
  pthread_create(&th, NULL, waiter, NULL);
  while (!atomic_load(&w_ready)) usleep(1000);
  usleep(20000);
  wait_sleeping(wr.me ? wr.me : 0);
  atomic_store(&cv, 8);
  const long rq = fx(&cv, FUTEX_CMP_REQUEUE_PI, 1, (void *)(uintptr_t)INT_MAX, &m, 8);
  const int rqe = errno;
  if (locked_by_main) {
    usleep(20000);
    const uint32_t w = atomic_load(&m);
    printf("R1 主线程拿着 m：CMP_REQUEUE_PI=%s%ld m 的主人是主线程=%s 带着 WAITERS=%s\n", rq < 0 ? strerror(rqe) : "", rq < 0 ? 0L : rq,
           (w & FUTEX_TID_MASK) == (uint32_t)me ? "yes" : "no", (w & FUTEX_WAITERS) ? "yes" : "no");
    uint32_t exp = (uint32_t)me;
    const long ur = atomic_compare_exchange_strong(&m, &exp, 0) ? 0 : fx(&m, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
    pthread_join(th, NULL);
    printf("R2 主线程 UNLOCK_PI=%s W 回来=%s 那时字里的主人是 W=%s 放掉以后 m=%u\n", E(ur), wr.rc < 0 ? strerror(wr.err) : "0",
           (wr.word_after & FUTEX_TID_MASK) == (uint32_t)wr.me ? "yes" : "no", atomic_load(&m));
  } else {
    pthread_join(th, NULL);
    printf("R3 m 没人拿着：CMP_REQUEUE_PI=%s%ld W 回来=%s 那时字里的主人是 W=%s 放掉以后 m=%u\n", rq < 0 ? strerror(rqe) : "", rq < 0 ? 0L : rq,
           wr.rc < 0 ? strerror(wr.err) : "0", (wr.word_after & FUTEX_TID_MASK) == (uint32_t)wr.me ? "yes" : "no", atomic_load(&m));
  }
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
  const pid_t k = fork();
  if (k == 0) {
    printf("R0 孩子是 1 号=%s\n", getpid() == 1 ? "yes" : "no");
    round_(1);
    round_(0);
    _exit(0);
  }
  waitpid(k, NULL, 0);
  printf("完\n");
  return 0;
}

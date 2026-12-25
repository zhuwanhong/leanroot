// System V 信号量的判据程序：同一个二进制在真内核上跑一趟当标准答案，leanroot 里跑的逐行比（leanroot-host.test.mjs、test/qemu/）。
// 用法：svsem <键的底数> [nostop]（两趟用不同的键，免得互相撞上；nostop = 不跑「停下又继续」那一格 ——
//   leanroot 没有 PTRACE_SEIZE 的回退路径上停下 / 继续本来就不成立，手工验那条路时用）
// 每一行只打「跟哪台机器无关」的东西：不打 id、pid、时间的原值，只打它们之间的关系。
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

union semun {
  int val;
  struct semid_ds *buf;
  unsigned short *array;
  struct seminfo *__buf;
};

static void say(const char *fmt, ...) {
  char b[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof b - 1) n = sizeof b - 1;
  if (write(1, b, (size_t)n) != n) _exit(99);
}

static const char *E(long rc) {
  static char b[4][32];
  static int k;
  if (rc >= 0) {
    char *s = b[k++ & 3];
    snprintf(s, 32, "%ld", rc);
    return s;
  }
  switch (errno) {
    case EINVAL: return "EINVAL";
    case EEXIST: return "EEXIST";
    case ENOENT: return "ENOENT";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case ENOSPC: return "ENOSPC";
    case EIDRM: return "EIDRM";
    case ERANGE: return "ERANGE";
    case E2BIG: return "E2BIG";
    case EFBIG: return "EFBIG";
    case EAGAIN: return "EAGAIN";
    case EFAULT: return "EFAULT";
    case EINTR: return "EINTR";
    case ENOSYS: return "ENOSYS";
    case ENOMEM: return "ENOMEM";
  }
  char *s = b[k++ & 3];
  snprintf(s, 32, "errno=%d", errno);
  return s;
}

static const char *ok(long rc) { return rc == 0 ? "ok" : E(rc); }

/* 一步的 semop：直接发 SYS_semop —— glibc 的 semop 发的是 semtimedop（超时给 NULL），下面多步的那些走它；两个号都要有人走 */
static long op1(int id, int num, int op, int flg) {
  struct sembuf b = {(unsigned short)num, (short)op, (short)flg};
  return syscall(SYS_semop, id, &b, 1);
}
static long getval(int id, int num) { return semctl(id, num, GETVAL); }
static void msleep(int ms) {
  struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&ts, NULL);
}
/* 等到「卡在这一格上」的人数到 want（最多 5 秒） */
static int wait_cnt(int id, int num, int cmd, int want) {
  for (int i = 0; i < 1000; i++) {
    if (semctl(id, num, cmd) == want) return 1;
    msleep(5);
  }
  return 0;
}
static int reap(pid_t p) {
  int st = 0;
  if (waitpid(p, &st, 0) != p) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

/* /proc/sysvipc/<name> 里键是 key 的那一行（没有回 NULL）；*hdr_ok：第一行是不是内核那个表头。
   util-linux 的 ipcs 读的就是这几个文件 —— 里面得是这台 Linux 自己的那几项 */
static const char *proc_line(const char *name, key_t key, const char *hdr, int *hdr_ok) {
  static char line[512];
  char path[64];
  snprintf(path, sizeof path, "/proc/sysvipc/%s", name);
  FILE *f = fopen(path, "r");
  *hdr_ok = 0;
  if (!f) return NULL;
  int first = 1, found = 0;
  while (!found && fgets(line, sizeof line, f)) {
    if (first) {
      first = 0;
      *hdr_ok = !strcmp(line, hdr);
    } else if (atoi(line) == key) {
      found = 1;
    }
  }
  fclose(f);
  return found ? line : NULL;
}

static volatile sig_atomic_t g_hits;
static void on_sig(int s) {
  (void)s;
  g_hits++;
}

static void *thr_block(void *a) {
  long rc = op1(*(int *)a, 0, -1, 0);
  return (void *)(rc == 0 ? 0L : (long)errno);
}
static void *thr_undo(void *a) {
  op1(*(int *)a, 0, +1, SEM_UNDO);
  return NULL;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "--noop")) return 0; /* exec 之后跑的那一份：什么都不做就退出（欠的账在这时加回去） */
  key_t base = argc > 1 ? (key_t)atoi(argv[1]) : 0x53560000;
  int nostop = argc > 2 && !strcmp(argv[2], "nostop");
  union semun u;
  struct semid_ds ds;
  unsigned short arr[8];
  long rc;

  /* ── semget ── */
  int priv = semget(IPC_PRIVATE, 3, 0600);
  say("semget(PRIVATE, 3): %s\n", priv >= 0 ? "id" : E(-1));
  rc = semget(base + 1, 0, IPC_CREAT | 0600);
  say("semget(新键, 0 个, CREAT): %s\n", E(rc));
  int id = semget(base + 1, 3, IPC_CREAT | IPC_EXCL | 0600);
  say("semget(新键, 3, CREAT|EXCL): %s\n", id >= 0 ? "id" : E(-1));
  rc = semget(base + 1, 3, IPC_CREAT | IPC_EXCL | 0600);
  say("再来一次 CREAT|EXCL: %s\n", E(rc));
  rc = semget(base + 1, 5, 0);
  say("semget(已有的键, 要 5 个): %s\n", E(rc));
  rc = semget(base + 1, 2, 0);
  say("semget(已有的键, 要 2 个) 是同一个 id: %s\n", rc == id ? "yes" : rc < 0 ? E(rc) : "NO");
  rc = semget(base + 1, 0, 0);
  say("semget(已有的键, 0 个) 是同一个 id: %s\n", rc == id ? "yes" : rc < 0 ? E(rc) : "NO");
  rc = semget(base + 2, 1, 0);
  say("semget(没有的键, 不带 CREAT): %s\n", E(rc));
  rc = semget(base + 2, 32001, IPC_CREAT | 0600);
  say("semget(32001 个): %s\n", E(rc));
  rc = semget(base + 2, -1, IPC_CREAT | 0600);
  say("semget(-1 个): %s\n", E(rc));
  say("两个 id 不一样: %s\n", priv != id ? "yes" : "NO");

  /* ── semctl ── */
  say("刚建的值: %s %s %s\n", E(getval(id, 0)), E(getval(id, 1)), E(getval(id, 2)));
  memset(&ds, 0xff, sizeof ds);
  u.buf = &ds;
  rc = semctl(id, 0, IPC_STAT, u);
  say("IPC_STAT: %s nsems=%lu mode=%o key对=%d uid是我=%d cuid是我=%d otime=%s ctime=%s\n", ok(rc), (unsigned long)ds.sem_nsems, ds.sem_perm.mode & 0777,
      ds.sem_perm.__key == base + 1, ds.sem_perm.uid == geteuid(), ds.sem_perm.cuid == geteuid(), ds.sem_otime == 0 ? "0" : "非0", ds.sem_ctime != 0 ? "非0" : "0");
  u.val = 5;
  rc = semctl(id, 1, SETVAL, u);
  say("SETVAL(1, 5): %s → %s\n", ok(rc), E(getval(id, 1)));
  say("GETPID 是我: %d\n", semctl(id, 1, GETPID) == getpid());
  say("没动过的那一格 GETPID: %s\n", E(semctl(id, 0, GETPID)));
  u.val = 32768;
  rc = semctl(id, 1, SETVAL, u);
  say("SETVAL 32768: %s\n", E(rc));
  u.val = -1;
  rc = semctl(id, 1, SETVAL, u);
  say("SETVAL -1: %s\n", E(rc));
  u.val = 1;
  rc = semctl(id, 3, SETVAL, u);
  say("SETVAL 第 3 格（没有）: %s\n", E(rc));
  rc = semctl(id, -1, SETVAL, u);
  say("SETVAL 第 -1 格: %s\n", E(rc));
  u.val = 40000;
  rc = semctl(id + 12345678, 0, SETVAL, u);
  say("SETVAL 值太大 + id 也不对（先报哪个）: %s\n", E(rc));
  rc = semctl(id, 3, GETVAL);
  say("GETVAL 第 3 格: %s\n", E(rc));
  arr[0] = 1, arr[1] = 2, arr[2] = 3;
  u.array = arr;
  rc = semctl(id, 0, SETALL, u);
  memset(arr, 0, sizeof arr);
  long rc2 = semctl(id, 0, GETALL, u);
  say("SETALL {1,2,3}: %s；GETALL: %s → %u %u %u\n", ok(rc), ok(rc2), arr[0], arr[1], arr[2]);
  arr[0] = 1, arr[1] = 40000, arr[2] = 3;
  rc = semctl(id, 0, SETALL, u);
  say("SETALL 里有 40000: %s（值没动: %s %s %s）\n", E(rc), E(getval(id, 0)), E(getval(id, 1)), E(getval(id, 2)));
  say("GETNCNT / GETZCNT（没人等）: %s %s\n", E(semctl(id, 0, GETNCNT)), E(semctl(id, 0, GETZCNT)));
  u.buf = (struct semid_ds *)8;
  rc = semctl(id, 0, IPC_STAT, u);
  say("IPC_STAT 坏指针: %s\n", E(rc));
  rc = semctl(id, 0, IPC_SET, u);
  say("IPC_SET 坏指针: %s\n", E(rc));
  u.array = (unsigned short *)8;
  rc = semctl(id, 0, GETALL, u);
  say("GETALL 坏指针: %s\n", E(rc));
  rc = semctl(id, 0, SETALL, u);
  say("SETALL 坏指针: %s\n", E(rc));
  rc = semctl(id + 12345678, 0, IPC_SET, u);
  say("IPC_SET 坏指针 + id 也不对: %s\n", E(rc));
  rc = semctl(id, 0, 9999, u);
  say("semctl 没有的命令: %s\n", E(rc));
  rc = semctl(-1, 0, GETVAL);
  say("semctl id=-1: %s\n", E(rc));
  rc = semctl(id + 12345678, 0, GETVAL);
  say("semctl 不存在的 id: %s\n", E(rc));
  u.buf = &ds;
  semctl(id, 0, IPC_STAT, u);
  ds.sem_perm.mode = 0640;
  rc = semctl(id, 0, IPC_SET, u);
  memset(&ds, 0, sizeof ds);
  semctl(id, 0, IPC_STAT, u);
  say("IPC_SET mode=0640: %s → %o\n", ok(rc), ds.sem_perm.mode & 0777);
  {
    int hdr = 0, k = 0, sid = 0;
    unsigned perms = 0, n = 0, uid = 99999;
    const char *l = proc_line("sem", base + 1, "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n", &hdr);
    if (l) sscanf(l, "%d %d %o %u %u", &k, &sid, &perms, &n, &uid);
    say("/proc/sysvipc/sem：表头对=%d 有我们那一组=%d id对=%d perms=%o nsems=%u uid是我=%d\n", hdr, l != NULL, sid == id, perms, n, uid == geteuid());
  }
  {
    struct seminfo si;
    memset(&si, 0, sizeof si);
    u.__buf = &si;
    rc = semctl(0, 0, IPC_INFO, u);
    say("IPC_INFO: %s semmni=%d semmns=%d semmsl=%d semopm=%d semvmx=%d semume=%d semusz=%d semaem=%d semmnu=%d semmap=%d\n", rc >= 0 ? "ok" : E(rc), si.semmni,
        si.semmns, si.semmsl, si.semopm, si.semvmx, si.semume, si.semusz, si.semaem, si.semmnu, si.semmap);
    struct seminfo a, b;
    u.__buf = &a;
    semctl(0, 0, SEM_INFO, u);
    int extra = semget(IPC_PRIVATE, 4, 0600);
    u.__buf = &b;
    rc = semctl(0, 0, SEM_INFO, u);
    say("SEM_INFO: %s 多建一组 4 个的之后：组数 +%d、个数 +%d\n", rc >= 0 ? "ok" : E(rc), b.semusz - a.semusz, b.semaem - a.semaem);
    semctl(extra, 0, IPC_RMID);
    u.__buf = &b;
    semctl(0, 0, SEM_INFO, u);
    say("删掉之后：组数 +%d、个数 +%d\n", b.semusz - a.semusz, b.semaem - a.semaem);
  }
  {
    /* SEM_STAT：拿槽号问，回 id。挨个槽找我们那一组 */
    int found = 0;
    u.buf = &ds;
    for (int i = 0; i < 4096 && !found; i++) found = semctl(i, 0, SEM_STAT, u) == id;
    say("SEM_STAT 找得到我们那一组: %d nsems=%lu\n", found, found ? (unsigned long)ds.sem_nsems : 0ul);
  }

  /* ── semop：当场有结果的 ── */
  struct sembuf sb[4];
  rc = semop(id, sb, 0);
  say("semop 0 步: %s\n", E(rc));
  {
    struct sembuf *big = calloc(501, sizeof *big);
    rc = semop(id, big, 501);
    say("semop 501 步: %s\n", E(rc));
    rc = semop(id + 12345678, big, 501);
    say("semop 501 步 + id 不对: %s\n", E(rc));
    free(big);
  }
  rc = semop(id, (struct sembuf *)8, 1);
  say("semop 坏指针: %s\n", E(rc));
  rc = semop(id + 12345678, (struct sembuf *)8, 1);
  say("semop 坏指针 + id 不对: %s\n", E(rc));
  rc = op1(id, 3, 1, 0);
  say("semop 第 3 格（没有）: %s\n", E(rc));
  rc = op1(id + 12345678, 0, 1, 0);
  say("semop 不存在的 id: %s\n", E(rc));
  rc = op1(-1, 0, 1, 0);
  say("semop id=-1: %s\n", E(rc));
  u.val = 0;
  semctl(id, 0, SETVAL, u);
  rc = op1(id, 0, 3, 0);
  say("+3: %s → %s\n", ok(rc), E(getval(id, 0)));
  rc = op1(id, 0, -1, IPC_NOWAIT);
  say("-1 NOWAIT: %s → %s\n", ok(rc), E(getval(id, 0)));
  rc = op1(id, 0, -100, IPC_NOWAIT);
  say("-100 NOWAIT: %s → %s\n", E(rc), E(getval(id, 0)));
  rc = op1(id, 0, 0, IPC_NOWAIT);
  say("等 0 NOWAIT（现在是 2）: %s\n", E(rc));
  op1(id, 0, -2, 0);
  rc = op1(id, 0, 0, IPC_NOWAIT);
  say("等 0 NOWAIT（现在是 0）: %s\n", ok(rc));
  sb[0] = (struct sembuf){0, +1, 0};
  sb[1] = (struct sembuf){1, -100, IPC_NOWAIT};
  rc = semop(id, sb, 2);
  say("两步、第二步做不了: %s（第一步退回去了: %s）\n", E(rc), E(getval(id, 0)));
  sb[0] = (struct sembuf){0, +2, 0};
  sb[1] = (struct sembuf){0, -1, 0};
  sb[2] = (struct sembuf){2, +1, 0};
  rc = semop(id, sb, 3);
  say("同一格先 +2 再 -1、另一格 +1: %s → %s %s\n", ok(rc), E(getval(id, 0)), E(getval(id, 2)));
  sb[0] = (struct sembuf){0, -1, 0};
  sb[1] = (struct sembuf){0, -1, IPC_NOWAIT};
  rc = semop(id, sb, 2);
  say("同一格 -1 两次（只有 1）: %s → %s\n", E(rc), E(getval(id, 0)));
  rc = op1(id, 0, 32767, 0);
  say("+32767（已经是 1）: %s → %s\n", E(rc), E(getval(id, 0)));
  u.buf = &ds;
  semctl(id, 0, IPC_STAT, u);
  say("做过 semop 之后 otime: %s\n", ds.sem_otime ? "非0" : "0");
  say("GETPID 是我: %d\n", semctl(id, 2, GETPID) == getpid());

  /* ── semtimedop ── */
  {
    struct timespec t0, t1, ts = {0, 60 * 1000000L};
    u.val = 0;
    semctl(id, 0, SETVAL, u);
    struct sembuf b = {0, -1, 0};
    clock_gettime(CLOCK_MONOTONIC, &t0);
    rc = semtimedop(id, &b, 1, &ts);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    say("semtimedop 60ms 等不到: %s 等够了=%d 没等太久=%d\n", E(rc), ms >= 59, ms < 3000);
    ts = (struct timespec){0, 0};
    rc = semtimedop(id, &b, 1, &ts);
    say("semtimedop 超时 0: %s\n", E(rc));
    ts = (struct timespec){0, 1000000000L};
    rc = semtimedop(id, &b, 1, &ts);
    say("semtimedop 纳秒不对: %s\n", E(rc));
    ts = (struct timespec){-1, 0};
    rc = semtimedop(id, &b, 1, &ts);
    say("semtimedop 秒是负的: %s\n", E(rc));
    rc = semtimedop(id, &b, 1, (struct timespec *)8);
    say("semtimedop 超时是坏指针: %s\n", E(rc));
    ts = (struct timespec){0, 1000000000L};
    b.sem_op = 1;
    rc = semtimedop(id, &b, 1, &ts);
    say("semtimedop 纳秒不对、可那一步本来做得了: %s → %s\n", E(rc), E(getval(id, 0)));
  }

  /* ── 等：别的进程来放 ── */
  u.val = 0;
  semctl(id, 0, SETVAL, u);
  pid_t p = fork();
  if (!p) _exit(op1(id, 0, -1, 0) == 0 ? 0 : 100 + errno % 100);
  say("孩子卡在 -1 上：GETNCNT 到 1: %d GETZCNT: %s\n", wait_cnt(id, 0, GETNCNT, 1), E(semctl(id, 0, GETZCNT)));
  rc = op1(id, 0, +1, 0);
  int ex = reap(p);
  say("父 +1: %s；孩子回来: %d；值: %s；GETPID 是孩子: %d；GETNCNT: %s\n", ok(rc), ex, E(getval(id, 0)), semctl(id, 0, GETPID) == p, E(semctl(id, 0, GETNCNT)));

  u.val = 2;
  semctl(id, 0, SETVAL, u);
  p = fork();
  if (!p) _exit(op1(id, 0, 0, 0) == 0 ? 0 : 100 + errno % 100);
  say("孩子等它变 0：GETZCNT 到 1: %d GETNCNT: %s\n", wait_cnt(id, 0, GETZCNT, 1), E(semctl(id, 0, GETNCNT)));
  rc = op1(id, 0, -2, 0);
  say("父 -2: %s；孩子回来: %d\n", ok(rc), reap(p));

  /* 两个人各等 -1，一次放 2 */
  u.val = 0;
  semctl(id, 0, SETVAL, u);
  pid_t p1 = fork();
  if (!p1) _exit(op1(id, 0, -1, 0) == 0 ? 0 : 100 + errno % 100);
  pid_t p2 = fork();
  if (!p2) _exit(op1(id, 0, -1, 0) == 0 ? 0 : 100 + errno % 100);
  say("两个孩子都卡着: %d\n", wait_cnt(id, 0, GETNCNT, 2));
  rc = op1(id, 0, +2, 0);
  int e1 = reap(p1);
  int e2 = reap(p2);
  say("父 +2: %s；两个孩子: %d %d；值: %s\n", ok(rc), e1, e2, E(getval(id, 0)));

  /* 一个等 -2 的排在前头、只放 1：它不动；SETVAL 成 2 它才走 */
  p = fork();
  if (!p) _exit(op1(id, 0, -2, 0) == 0 ? 0 : 100 + errno % 100);
  wait_cnt(id, 0, GETNCNT, 1);
  op1(id, 0, +1, 0);
  msleep(60);
  say("要 2 个、只放了 1 个：还卡着: %d 值: %s\n", semctl(id, 0, GETNCNT) == 1, E(getval(id, 0)));
  u.val = 2;
  rc = semctl(id, 0, SETVAL, u);
  say("SETVAL 2: %s；孩子回来: %d；值: %s\n", ok(rc), reap(p), E(getval(id, 0)));

  /* 两步的：等第 0 格、同时要第 1 格 —— 卡在哪一格上算哪一格的 */
  u.val = 0;
  semctl(id, 0, SETVAL, u);
  semctl(id, 1, SETVAL, u);
  p = fork();
  if (!p) {
    struct sembuf b2[2] = {{1, -1, 0}, {0, -1, 0}};
    _exit(semop(id, b2, 2) == 0 ? 0 : 100 + errno % 100);
  }
  say("两步的卡在第 1 格: %d（第 0 格的 GETNCNT: %s）\n", wait_cnt(id, 1, GETNCNT, 1), E(semctl(id, 0, GETNCNT)));
  op1(id, 1, +1, 0);
  say("放了第 1 格：现在卡在第 0 格: %d（第 1 格的值没被拿走: %s）\n", wait_cnt(id, 0, GETNCNT, 1), E(getval(id, 1)));
  op1(id, 0, +1, 0);
  say("放了第 0 格：孩子回来: %d；值: %s %s\n", reap(p), E(getval(id, 0)), E(getval(id, 1)));

  /* semtimedop：没到点就等到了 */
  p = fork();
  if (!p) {
    struct timespec ts = {20, 0};
    struct sembuf b = {0, -1, 0};
    _exit(semtimedop(id, &b, 1, &ts) == 0 ? 0 : 100 + errno % 100);
  }
  wait_cnt(id, 0, GETNCNT, 1);
  op1(id, 0, +1, 0);
  say("semtimedop 20 秒、马上就放：孩子回来: %d\n", reap(p));

  /* ── 信号 ── */
  for (int restart = 0; restart < 2; restart++) {
    p = fork();
    if (!p) {
      struct sigaction sa;
      memset(&sa, 0, sizeof sa);
      sa.sa_handler = on_sig;
      sa.sa_flags = restart ? SA_RESTART : 0;
      sigaction(SIGUSR1, &sa, NULL);
      rc = op1(id, 0, -1, 0);
      int en = errno;
      /* 处理函数回来之后寄存器得是对的：再做一条系统调用、再看一眼局部变量 */
      say("  孩子（%s）：semop 回 %s，处理函数跑了 %d 次，id 还对: %d\n", restart ? "SA_RESTART" : "不带 SA_RESTART", rc < 0 && en == EINTR ? "EINTR" : rc == 0 ? "0" : "别的",
          (int)g_hits, getval(id, 0) == 0);
      _exit(0);
    }
    wait_cnt(id, 0, GETNCNT, 1);
    kill(p, SIGUSR1);
    ex = reap(p);
    say("有处理函数的信号打断等着的 semop：孩子退出码 %d；GETNCNT 回到: %s\n", ex, E(semctl(id, 0, GETNCNT)));
  }
  p = fork();
  if (!p) {
    signal(SIGUSR2, SIG_IGN);
    rc = op1(id, 0, -1, 0);
    say("  孩子：semop 回 %s\n", ok(rc));
    _exit(0);
  }
  wait_cnt(id, 0, GETNCNT, 1);
  kill(p, SIGUSR2);
  kill(p, SIGUSR2);
  msleep(80);
  say("被忽略的信号：还等着: %d\n", semctl(id, 0, GETNCNT) == 1);
  if (!nostop) {
    kill(p, SIGSTOP);
    msleep(40);
    kill(p, SIGCONT);
    msleep(40);
  }
  op1(id, 0, +1, 0);
  ex = reap(p);
  say("停下又继续（Linux 上等着的 semop 这时回 EINTR）、再放：孩子退出码 %d；值: %s\n", ex, E(getval(id, 0)));
  u.val = 0;
  semctl(id, 0, SETVAL, u);
  p = fork();
  if (!p) {
    signal(SIGTSTP, SIG_IGN); /* 被忽略的停止信号不算 */
    rc = op1(id, 0, -1, 0);
    say("  孩子：semop 回 %s\n", ok(rc));
    _exit(0);
  }
  wait_cnt(id, 0, GETNCNT, 1);
  if (!nostop) kill(p, SIGTSTP);
  msleep(60);
  say("被忽略的 SIGTSTP：还等着: %d\n", semctl(id, 0, GETNCNT) == 1);
  op1(id, 0, +1, 0);
  ex = reap(p);
  say("再放：孩子退出码 %d；值: %s\n", ex, E(getval(id, 0)));
  p = fork();
  if (!p) {
    op1(id, 0, -1, 0);
    _exit(0);
  }
  int was = wait_cnt(id, 0, GETNCNT, 1);
  kill(p, SIGTERM);
  ex = reap(p);
  say("等着的时候被 SIGTERM 杀掉：卡着=%d 退出=%d；GETNCNT 回到: %s\n", was, ex, E(semctl(id, 0, GETNCNT)));

  /* ── 线程 ── */
  {
    pthread_t th;
    void *res = (void *)-1L;
    pthread_create(&th, NULL, thr_block, &id);
    int got = wait_cnt(id, 0, GETNCNT, 1);
    op1(id, 0, +1, 0);
    pthread_join(th, &res);
    say("线程卡着、主线程放: %d 线程回来: %ld\n", got, (long)res);
  }

  /* ── SEM_UNDO ── */
  u.val = 5;
  semctl(id, 0, SETVAL, u);
  p = fork();
  if (!p) {
    op1(id, 0, +3, SEM_UNDO);
    op1(id, 0, -1, SEM_UNDO);
    op1(id, 1, +4, 0); /* 不带 UNDO 的留着 */
    _exit(getval(id, 0) == 7 ? 0 : 1);
  }
  ex = reap(p);
  say("孩子 +3、-1（都带 UNDO）之后退出：%d；值回到: %s；不带 UNDO 的那一格: %s\n", ex, E(getval(id, 0)), E(getval(id, 1)));
  p = fork();
  if (!p) {
    op1(id, 0, -5, SEM_UNDO);
    _exit(getval(id, 0) == 0 ? 0 : 1);
  }
  ex = reap(p);
  say("孩子 -5（UNDO）之后退出：%d；值回到: %s\n", ex, E(getval(id, 0)));
  p = fork();
  if (!p) {
    op1(id, 0, +2, SEM_UNDO);
    union semun v;
    v.val = 9;
    semctl(id, 0, SETVAL, v); /* SETVAL 把所有人对这一格欠的账清掉 */
    _exit(0);
  }
  reap(p);
  say("带 UNDO 的 +2 之后 SETVAL 9 再退出：值: %s\n", E(getval(id, 0)));
  p = fork();
  if (!p) {
    op1(id, 0, -9, SEM_UNDO); /* 欠 +9 */
    union semun v;
    v.val = 0;
    semctl(id, 1, SETVAL, v);
    op1(id, 0, 32767, 0); /* 值到 32767；退出时 +9 夹在 32767 */
    _exit(0);
  }
  reap(p);
  say("退出时加回去超过上限：夹在: %s\n", E(getval(id, 0)));
  u.val = 0;
  semctl(id, 0, SETVAL, u);
  p = fork();
  if (!p) { /* execve 之后账还在：exec 一个什么都不做的程序，它退出时才加回去 */
    op1(id, 0, +6, SEM_UNDO);
    execl(argv[0], "svsem", "--noop", (char *)NULL);
    _exit(77);
  }
  ex = reap(p);
  say("带 UNDO 的 +6 之后 exec、那个程序退出：%d；值: %s\n", ex, E(getval(id, 0)));
  {
    /* 线程退出不算「进程没了」：同一个进程的线程共用一份账 */
    pthread_t th;
    pthread_create(&th, NULL, thr_undo, &id);
    pthread_join(th, NULL);
    say("线程带 UNDO 的 +1、线程退出了：值: %s\n", E(getval(id, 0)));
    p = fork();
    if (!p) {
      pthread_t t2;
      pthread_create(&t2, NULL, thr_undo, &id);
      pthread_join(t2, NULL);
      _exit(getval(id, 0) == 2 ? 0 : 1);
    }
    ex = reap(p);
    say("孩子里的线程带 UNDO 的 +1、孩子退出：%d；值: %s\n", ex, E(getval(id, 0)));
  }
  /* 等着的人靠别人的 undo 醒：孩子 A 带 UNDO 拿走、B 卡着，A 退出 → B 走 */
  u.val = 1;
  semctl(id, 0, SETVAL, u);
  p1 = fork();
  if (!p1) {
    op1(id, 0, -1, SEM_UNDO);
    pause();
    _exit(0);
  }
  for (int i = 0; i < 1000 && getval(id, 0) != 0; i++) msleep(5);
  p2 = fork();
  if (!p2) _exit(op1(id, 0, -1, 0) == 0 ? 0 : 100 + errno % 100);
  wait_cnt(id, 0, GETNCNT, 1);
  kill(p1, SIGKILL);
  e1 = reap(p1);
  e2 = reap(p2);
  say("拿着的人被杀掉、欠的加回去、等着的人拿到：%d %d；值: %s\n", e1, e2, E(getval(id, 0)));

  /* ── IPC_RMID ── */
  p = fork();
  if (!p) {
    rc = op1(id, 0, -1, 0);
    _exit(rc < 0 && errno == EIDRM ? 0 : rc == 0 ? 1 : 100 + errno % 100);
  }
  wait_cnt(id, 0, GETNCNT, 1);
  rc = semctl(id, 0, IPC_RMID);
  say("等着的时候那一组被删：RMID %s；孩子拿到 EIDRM: %d\n", ok(rc), reap(p) == 0);
  rc = getval(id, 0);
  say("删掉之后 GETVAL: %s\n", E(rc));
  rc = op1(id, 0, 1, 0);
  say("删掉之后 semop: %s\n", E(rc));
  rc = semctl(id, 0, IPC_RMID);
  say("再删一次: %s\n", E(rc));
  rc = semget(base + 1, 3, 0);
  say("那个键没了: %s\n", E(rc));
  int id2 = semget(base + 1, 2, IPC_CREAT | 0600);
  say("同一个键再建：id 跟原来不一样: %d；值是 0: %d\n", id2 >= 0 && id2 != id, getval(id2, 0) == 0);
  semctl(id2, 0, IPC_RMID);
  rc = semctl(priv, 0, IPC_RMID);
  say("删私有的那组: %s\n", ok(rc));
  return 0;
}

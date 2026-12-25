// System V 共享内存（src/sysvshm.c）：跟宿主上原生跑的逐字比。
// 不印 id、键、时间、pid 这类两边本来就不一样的数，只印「对不对」和两边该一样的数（大小、权限位、挂着几个、errno）。
// 用法：sysv_shm <键的种子>（两边给同一个；键 = 种子，避开宿主上别的程序的段）
//       sysv_shm --exec-probe <id>（exec 之后自己核一眼：挂着的数）
#define _GNU_SOURCE
#include <errno.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *en(int e) {
  switch (e) {
    case 0: return "ok";
    case ENOENT: return "ENOENT";
    case EEXIST: return "EEXIST";
    case EINVAL: return "EINVAL";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case EIDRM: return "EIDRM";
    default: return "other";
  }
}

static unsigned long nattch(int id) {
  struct shmid_ds ds;
  if (shmctl(id, IPC_STAT, &ds) != 0) return (unsigned long)-1;
  return (unsigned long)ds.shm_nattch;
}

static int child_status(pid_t p) {
  int st;
  if (waitpid(p, &st, 0) != p) return -1000;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc == 3 && !strcmp(argv[1], "--exec-probe")) {
    printf("exec: nattch-after-exec=%lu\n", nattch(atoi(argv[2])));
    return 0;
  }
  if (argc < 2) return 2;
  key_t K = (key_t)atoi(argv[1]);
  long pg = sysconf(_SC_PAGESIZE);

  // 1. 建一段私有的、看 IPC_STAT
  int p = shmget(IPC_PRIVATE, 100, IPC_CREAT | 0600);
  struct shmid_ds ds;
  int st = shmctl(p, IPC_STAT, &ds);
  printf("private: ok=%d stat=%s size=%lu nattch=%lu mode=%o cpid-me=%d uid-me=%d key=%d\n", p >= 0, en(st ? errno : 0), (unsigned long)ds.shm_segsz,
         (unsigned long)ds.shm_nattch, ds.shm_perm.mode & 07777, ds.shm_cpid == getpid(), ds.shm_perm.uid == geteuid() && ds.shm_perm.cuid == geteuid(),
         (int)ds.shm_perm.__key);

  // 2. 按键找、建、重复建、要大了
  errno = 0;
  int r = shmget(K, 0, 0);
  printf("key-missing: %s\n", en(r < 0 ? errno : 0));
  int k = shmget(K, 3 * 4096, IPC_CREAT | IPC_EXCL | 0644);
  r = shmget(K, 0, IPC_CREAT | IPC_EXCL | 0644);
  int e1 = r < 0 ? errno : 0;
  r = shmget(K, 4 * 4096, 0);
  int e2 = r < 0 ? errno : 0;
  int same = shmget(K, 100, 0);
  printf("key: created=%d excl-again=%s bigger=%s smaller-same=%d\n", k >= 0, en(e1), en(e2), same == k);
  errno = 0;
  r = shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600);
  printf("size-zero: %s\n", en(r < 0 ? errno : 0));

  // 3. 挂上、写、fork：子进程看得见、它写的父进程看得见、子进程那边数到两个挂着的
  char *a = shmat(k, NULL, 0);
  printf("attach: ok=%d aligned=%d nattch=%lu\n", a != (void *)-1, ((unsigned long)a % (unsigned long)pg) == 0, nattch(k));
  strcpy(a, "from-parent");
  pid_t c = fork();
  if (c == 0) {
    int ok = !strcmp(a, "from-parent");
    unsigned long n = nattch(k);
    strcpy(a + 100, "from-child");
    _exit(ok && n == 2 ? 0 : 10 + (int)n);
  }
  // 先等子进程、再读（别写进同一个 printf 的参数里：参数的求值顺序 C 没规定 —— x86_64 上 nattch 先于 waitpid 求值，读到的是子进程还活着时的 2）
  int cs = child_status(c);
  printf("fork: child=%d parent-sees=%s nattch-after-exit=%lu\n", cs, a + 100, nattch(k));

  // 4. 子进程自己 shmdt 之后、exec 之后
  c = fork();
  if (c == 0) {
    int d = shmdt(a);
    _exit(d == 0 && nattch(k) == 1 ? 0 : 1);
  }
  cs = child_status(c);
  printf("child-shmdt: %d nattch=%lu\n", cs, nattch(k));
  c = fork();
  if (c == 0) {
    char ids[16];
    snprintf(ids, sizeof ids, "%d", k);
    // 先试 argv[0]：leanroot（leanroot）里 /proc/self/exe 由真内核解析、落到 loader 上。不行再退回 /proc/self/exe：
    // 宿主上降了权的子进程进不去 mkdtemp 出来的 0700 目录（argv[0] 在那下面），而 /proc/self/exe 不用走目录
    if (argv[0][0] == '/') execl(argv[0], "sysv_shm", "--exec-probe", ids, (char *)NULL);
    execl("/proc/self/exe", "sysv_shm", "--exec-probe", ids, (char *)NULL);
    _exit(99);
  }
  child_status(c);

  // 5. 跨进程的锁：放在段里的 POSIX 无名信号量（PostgreSQL 就是这么用的）+ 四个子进程各加一万次
  sem_t *sem = (sem_t *)(a + 1024);
  int *ctr = (int *)(a + 2048);
  sem_init(sem, 1, 0);
  *ctr = 0;
  c = fork();
  if (c == 0) {
    usleep(50000);
    strcpy(a + 200, "posted");
    sem_post(sem);
    _exit(0);
  }
  sem_wait(sem);
  printf("sem: after-wait=%s\n", a + 200);
  child_status(c);
  pid_t kids[4];
  for (int i = 0; i < 4; i++)
    if ((kids[i] = fork()) == 0) {
      for (int j = 0; j < 10000; j++) __atomic_fetch_add(ctr, 1, __ATOMIC_SEQ_CST);
      _exit(0);
    }
  for (int i = 0; i < 4; i++) child_status(kids[i]);
  printf("counter: %d\n", *ctr);

  // 6. 只读挂：写就 SIGSEGV
  c = fork();
  if (c == 0) {
    volatile char *ro = shmat(k, NULL, SHM_RDONLY);
    if (ro == (void *)-1) _exit(3);
    int ok = ro[0] == 'f';
    ro[0] = 'x';
    _exit(ok ? 4 : 5);
  }
  printf("rdonly: child=%d\n", child_status(c));

  // 7. 自己给地址：没对齐不许、SHM_RND 取整、盖到已有的映射上要 SHM_REMAP
  char *spot = mmap(NULL, 16 * 65536, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  char *want = (char *)(((unsigned long)spot + 65535) & ~65535ul) + 4 * 65536;
  munmap(spot, 16 * 65536);
  errno = 0;
  void *u = shmat(k, want + 100, 0);
  printf("addr-unaligned: %s\n", en(u == (void *)-1 ? errno : 0));
  void *rnd = shmat(k, want + 100, SHM_RND);
  printf("addr-rnd: at-want=%d sees=%s\n", rnd == want, (char *)rnd + 100);
  errno = 0;
  void *again = shmat(k, want, 0);
  int e3 = again == (void *)-1 ? errno : 0;
  void *remap = shmat(k, want, SHM_REMAP);
  printf("addr-taken: plain=%s remap-at-want=%d\n", en(e3), remap == want);
  shmdt(remap);
  shmdt(rnd);  // 同一个地址挂过两次：第二次 shmdt 时那里已经不是挂上来的了（Linux 也是这样：找不到就 EINVAL）
  errno = 0;
  r = shmdt(want + 4096);
  printf("shmdt-not-attached: %s\n", en(r ? errno : 0));
  printf("nattch-now: %lu\n", nattch(k));
  // 不经 shmdt：munmap 整段、MAP_FIXED 盖掉整段 —— 计数当场减，之后再 shmdt 那个地址找不到（EINVAL）
  char *mu = shmat(k, NULL, 0);
  unsigned long n_att = nattch(k);
  munmap(mu, 3 * 4096);
  unsigned long n_mun = nattch(k);
  errno = 0;
  r = shmdt(mu);
  int e4 = r ? errno : 0;
  char *fx = shmat(k, NULL, 0);
  unsigned long n_att2 = nattch(k);
  void *over = mmap(fx, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  unsigned long n_fix = nattch(k);
  printf("munmap: attached=%lu after-munmap=%lu shmdt-after=%s | map-fixed: attached=%lu after-fixed=%lu at-same=%d\n", n_att, n_mun, en(e4), n_att2,
         n_fix, over == fx);
  munmap(fx, 3 * 4096);

  // 8. IPC_SET 改权限
  shmctl(k, IPC_STAT, &ds);
  ds.shm_perm.mode = 0640;
  r = shmctl(k, IPC_SET, &ds);
  shmctl(k, IPC_STAT, &ds);
  printf("set: %s mode=%o\n", en(r ? errno : 0), ds.shm_perm.mode & 07777);

  // 9. 挂着的时候 IPC_RMID：标了删除、键作废（同一个键能再建一段新的）、旧 id 还挂得上；最后一个走了才真没
  r = shmctl(k, IPC_RMID, NULL);
  shmctl(k, IPC_STAT, &ds);
  printf("rmid: %s dest=%d key-cleared=%d nattch=%lu\n", en(r ? errno : 0), (ds.shm_perm.mode & SHM_DEST) != 0, ds.shm_perm.__key == IPC_PRIVATE,
         (unsigned long)ds.shm_nattch);
  int k2 = shmget(K, 4096, IPC_CREAT | IPC_EXCL | 0600);
  printf("rmid-key-reuse: created=%d different=%d\n", k2 >= 0, k2 != k);
  char *b = shmat(k, NULL, 0);
  printf("rmid-attach-again: ok=%d sees=%s nattch=%lu\n", b != (void *)-1, b != (void *)-1 ? b : "-", nattch(k));
  shmdt(b);
  shmdt(a);
  errno = 0;
  r = shmctl(k, IPC_STAT, &ds);
  printf("gone: %s\n", en(r ? errno : 0));

  // 10. 收拾：子进程挂着一段、IPC_RMID 之后子进程退出 —— 退出就摘、段没了
  int k3 = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
  c = fork();
  if (c == 0) {
    char *x = shmat(k3, NULL, 0);
    x[0] = 1;
    pause();
    _exit(0);
  }
  usleep(100000);
  unsigned long n1 = nattch(k3);
  shmctl(k3, IPC_RMID, NULL);
  unsigned long n2 = nattch(k3);
  kill(c, SIGKILL);
  child_status(c);
  errno = 0;
  r = shmctl(k3, IPC_STAT, &ds);
  printf("exit-detach: before=%lu after-rmid=%lu after-exit=%s\n", n1, n2, en(r ? errno : 0));
  shmctl(k2, IPC_RMID, NULL);
  shmctl(p, IPC_RMID, NULL);
  errno = 0;
  r = shmctl(p, IPC_STAT, &ds);
  printf("cleanup: %s\n", en(r ? errno : 0));
  return 0;
}

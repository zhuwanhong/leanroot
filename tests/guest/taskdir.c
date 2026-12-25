// /proc/<pid>/task/ 那一层和线程的名字：task/ 底下一条线程一个目录（名字是线程号）、里面的 stat / status / comm 是那条线程自己的；
// /proc/thread-self 指着 <pid>/task/<tid>；线程的名字一条一份 —— prctl(PR_SET_NAME) 改的是自己那条，写 /proc/self/task/<tid>/comm 改的是那一条
// （musl / glibc 的 pthread_setname_np 改别的线程就是这么写的），/proc/<pid>/comm 是主线程那一条的；写 comm 截到 15 个字节；别的进程的 comm 写不了（EINVAL）；
// 线程退出了 task/ 底下就没了它；status 的 Threads 跟着变。
// 其他宿主原来没有 task/ 这一层、/proc/thread-self 指着进程本身、名字一个进程一份（哪条线程改都改到进程上）、comm 是 0444。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：taskdir <基目录>（得还不存在）
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t tid(void) { return (pid_t)syscall(SYS_gettid); }
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

static char *slurp(const char *p, char *b, size_t n) {
  int fd = open(p, O_RDONLY);
  if (fd < 0) {
    snprintf(b, n, "（%s）", strerror(errno));
    return b;
  }
  ssize_t k = read(fd, b, n - 1);
  close(fd);
  b[k > 0 ? k : 0] = 0;
  if (k > 0 && b[k - 1] == '\n') b[k - 1] = 0;
  return b;
}
static const char *put(const char *p, const char *s) {
  int fd = open(p, O_WRONLY);
  if (fd < 0) return strerror(errno);
  ssize_t k = write(fd, s, strlen(s));
  int e = errno;
  close(fd);
  return k < 0 ? strerror(e) : "ok";
}
// task/ 底下的号，排好（跟 want 比）
static int list_task(const char *dir, int *out, int cap) {
  DIR *d = opendir(dir);
  if (!d) return -1;
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)))
    if (e->d_name[0] >= '0' && e->d_name[0] <= '9' && n < cap) out[n++] = atoi(e->d_name);
  closedir(d);
  qsort(out, (size_t)n, sizeof *out, cmp);
  return n;
}
static int same_set(const int *a, int na, int *b, int nb) {
  if (nb < 0) return 0;
  qsort(b, (size_t)nb, sizeof *b, cmp);
  if (na != nb) return 0;
  for (int i = 0; i < na; i++)
    if (a[i] != b[i]) return 0;
  return 1;
}
// stat 第 2、3 格（名字、状态）和第 1 格是不是 want
static void stat_of(const char *p, pid_t want, char *name, size_t nn, char *state, int *ok) {
  char b[1024];
  slurp(p, b, sizeof b);
  char *l = strchr(b, '('), *r = strrchr(b, ')');
  *ok = 0;
  name[0] = 0, *state = '?';
  if (!l || !r) return;
  *ok = atoi(b) == want;
  snprintf(name, nn, "%.*s", (int)(r - l - 1), l + 1);
  *state = r[2];
}
static int threads_line(const char *p) {
  char b[4096];
  slurp(p, b, sizeof b);
  char *t = strstr(b, "\nThreads:");
  return t ? atoi(t + 9) : -1;
}

static pthread_barrier_t bar;
static pid_t tids[3];
static volatile int stop;
static void *worker(void *a) {
  int i = (int)(long)a;
  tids[i] = tid();
  pthread_barrier_wait(&bar);
  while (!stop) usleep(1000);
  return NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  prctl(PR_SET_NAME, "tmain");
  char b[512], p[256], q[256];
  const pid_t me = getpid();

  // T1 单线程：task/ 底下只有自己；thread-self 指着 <pid>/task/<tid>
  int got[16];
  int n = list_task("/proc/self/task", got, 16);
  printf("T1 单线程 task/ 底下=%d 个 是自己=%s\n", n, n == 1 && got[0] == me ? "yes" : "no");
  ssize_t k = readlink("/proc/thread-self", b, sizeof b - 1);
  b[k > 0 ? k : 0] = 0;
  snprintf(q, sizeof q, "%d/task/%d", (int)me, (int)tid());
  printf("T1 /proc/thread-self 指着 <pid>/task/<tid>=%s\n", !strcmp(b, q) ? "yes" : b);
  struct stat st;
  snprintf(p, sizeof p, "/proc/self/task/%d", (int)me);
  memset(&st, 0, sizeof st);
  const int sd = stat(p, &st);
  printf("T1 task/<tid> 是目录=%s 权限=%o\n", sd == 0 && S_ISDIR(st.st_mode) ? "yes" : "no", (unsigned)(st.st_mode & 07777));
  snprintf(p, sizeof p, "/proc/self/task/%d/comm", (int)me);
  memset(&st, 0, sizeof st);
  stat(p, &st);
  const unsigned m1 = st.st_mode & 07777;
  memset(&st, 0, sizeof st);
  stat("/proc/self/comm", &st);
  printf("T1 task/<tid>/comm=%s 权限=%o；/proc/self/comm 权限=%o\n", slurp(p, b, sizeof b), m1, (unsigned)(st.st_mode & 07777));

  // T2 三条线程：task/ 底下四个、正好是这几个号；status 的 Threads=4；各自的 stat 第 1 格是自己的号
  pthread_barrier_init(&bar, NULL, 4);
  pthread_t th[3];
  for (long i = 0; i < 3; i++) pthread_create(&th[i], NULL, worker, (void *)i);
  pthread_barrier_wait(&bar);
  int want[4] = {me, tids[0], tids[1], tids[2]};
  qsort(want, 4, sizeof *want, cmp);
  n = list_task("/proc/self/task", got, 16);
  printf("T2 四条线程 task/ 底下=%d 个 号对得上=%s Threads=%d\n", n, same_set(want, 4, got, n) ? "yes" : "no", threads_line("/proc/self/status"));
  char nm[64], stt;
  int ok;
  snprintf(p, sizeof p, "/proc/self/task/%d/stat", (int)tids[0]);
  stat_of(p, tids[0], nm, sizeof nm, &stt, &ok);
  printf("T2 线程 0 的 stat：号是它自己=%s 名字=%s\n", ok ? "yes" : "no", nm);
  snprintf(p, sizeof p, "/proc/%d/task/%d/status", (int)me, (int)tids[1]);
  slurp(p, b, sizeof b);
  char *pl = strstr(b, "\nPid:"), *tg = strstr(b, "\nTgid:");
  printf("T2 线程 1 的 status：Pid 是它自己=%s Tgid 是进程=%s\n", pl && atoi(pl + 5) == tids[1] ? "yes" : "no", tg && atoi(tg + 6) == me ? "yes" : "no");

  // T3 名字一条一份：pthread_setname_np 改线程 0（写 /proc/self/task/<tid>/comm）、prctl 改主线程
  const int rc = pthread_setname_np(th[0], "worker0");
  printf("T3 pthread_setname_np(线程 0)=%s\n", rc ? strerror(rc) : "ok");
  snprintf(p, sizeof p, "/proc/self/task/%d/comm", (int)tids[0]);
  printf("T3 线程 0 的 comm=%s", slurp(p, b, sizeof b));
  snprintf(p, sizeof p, "/proc/self/task/%d/comm", (int)tids[1]);
  printf(" 线程 1 的 comm=%s /proc/self/comm=%s\n", slurp(p, b, sizeof b), slurp("/proc/self/comm", q, sizeof q));
  char rn[32] = {0};
  pthread_getname_np(th[0], rn, sizeof rn);
  printf("T3 pthread_getname_np(线程 0)=%s\n", rn);
  snprintf(p, sizeof p, "/proc/self/task/%d/stat", (int)tids[0]);
  stat_of(p, tids[0], nm, sizeof nm, &stt, &ok);
  printf("T3 线程 0 的 stat 里的名字=%s\n", nm);
  // 写 comm：截到 15 个字节；PR_GET_NAME 跟着
  printf("T4 写 /proc/self/comm（19 个字节）=%s", put("/proc/self/comm", "0123456789abcdefXYZ"));
  char pn[17] = {0};
  prctl(PR_GET_NAME, pn);
  printf(" 读回=%s PR_GET_NAME=%s\n", slurp("/proc/self/comm", b, sizeof b), pn);
  snprintf(p, sizeof p, "/proc/self/task/%d/stat", (int)me);
  stat_of(p, me, nm, sizeof nm, &stt, &ok);
  printf("T4 主线程 task 里的 stat 名字=%s；/proc/self/stat 的=", nm);
  stat_of("/proc/self/stat", me, nm, sizeof nm, &stt, &ok);
  printf("%s\n", nm);

  // T5 线程 2 退出：task/ 底下少了它、Threads=3
  stop = 1;
  for (int i = 0; i < 3; i++) pthread_join(th[i], NULL);
  // pthread_join 在内核清掉线程号那个字（CLONE_CHILD_CLEARTID）的时候就回来了，线程真从组里摘掉还要晚一点（真内核也是）——
  // 慢的机器上（QEMU 模拟的 aarch64）这时候 task/ 底下还看得见（2026-11-20那一趟 QEMU 量到的）。等它真没了，最多 2 秒
  for (int k = 0; k < 200 && (n = list_task("/proc/self/task", got, 16)) != 1; k++) usleep(10000);
  printf("T5 线程都退出了 task/ 底下=%d 个 是自己=%s Threads=%d\n", n, n == 1 && got[0] == me ? "yes" : "no", threads_line("/proc/self/status"));

  // T6 别的进程：孩子的 task/ 列得出来；写孩子的 comm（root）EINVAL；孩子 exec 之后名字是程序名
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  pid_t c = fork();
  if (c == 0) {
    char x;
    if (read(pp[0], &x, 1) < 0) _exit(1);
    execl("/bin/sleep", "sleep", "2", (char *)NULL);
    _exit(127);
  }
  snprintf(p, sizeof p, "/proc/%d/task", (int)c);
  n = list_task(p, got, 16);
  snprintf(q, sizeof q, "/proc/%d/comm", (int)c);
  printf("T6 孩子 task/ 底下=%d 个 是它=%s fork 出来的名字=%s", n, n == 1 && got[0] == c ? "yes" : "no", slurp(q, b, sizeof b));
  printf(" 写孩子的 comm=%s\n", put(q, "other"));
  if (write(pp[1], "x", 1) != 1) return 1;
  // 等它 exec 完（名字成了 sleep；最多 3 秒）—— 真内核 exec 那一刻就改了；leanroot 先是 loader 的名字、loader 起来以后自己改，
  // 慢的机器上（QEMU 模拟的 CPU）要一会儿
  for (int i = 0; i < 300 && strcmp(slurp(q, b, sizeof b), "sleep") != 0; i++) usleep(10000);
  printf("T6 孩子 exec 之后的名字=%s\n", slurp(q, b, sizeof b));
  kill(c, SIGKILL);
  waitpid(c, NULL, 0);
  printf("完\n");
  return 0;
}

// /proc/<pid>/task/<tid>/ 底下有什么、跟进程那一层一不一样。内核 tid_base_stuff：进程那一层有的这一层差不多都有
// （cmdline、mounts、uid_map、exe、fd、ns …），只有 timens_offsets 这种按进程算的没有。内容：fd、ns、cmdline、mounts 这些跟进程那一层一样；
// stat 里的 utime / stime 是这条线程自己的（cutime / cstime 是整个进程的）、挂着的信号（第 31 格）和屏蔽字（第 32 格）是这条线程自己的
// （只报低 31 位）；status 的 SigPnd / SigBlk 是这条线程的、ShdPnd 是整个进程的、Pid 是线程号、Tgid 是进程号。
// 原来：其他宿主 task/<tid>/ 底下只有 stat、status、comm、sched、children，CPU 时间是整个进程的。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：taskdir2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pthread_barrier_t bar;
static volatile pid_t spin_tid, idle_tid;
static volatile int stop;
static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}
static void *spinner(void *a) {
  (void)a;
  spin_tid = gettid();
  const double t0 = now();
  volatile unsigned long x = 0;
  while (now() - t0 < 0.6) x++;  // 烧 0.6 秒 CPU
  pthread_barrier_wait(&bar);    // 1：烧完了
  pthread_barrier_wait(&bar);    // 2：主线程看完了
  return NULL;
}
static void *idler(void *a) {
  (void)a;
  idle_tid = gettid();
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGUSR2);
  pthread_sigmask(SIG_BLOCK, &m, NULL);  // 这条线程挡着 USR2（主线程不挡）
  pthread_barrier_wait(&bar);
  pthread_barrier_wait(&bar);
  return NULL;
}
static char *slurp(const char *p, size_t *len) {
  const int fd = open(p, O_RDONLY);
  if (fd < 0) return NULL;
  size_t cap = 4096, n = 0;
  char *b = malloc(cap);
  for (;;) {
    if (n == cap) b = realloc(b, cap *= 2);
    const ssize_t k = read(fd, b + n, cap - n);
    if (k <= 0) break;
    n += (size_t)k;
  }
  close(fd);
  b = realloc(b, n + 1);
  b[n] = 0;
  if (len) *len = n;
  return b;
}
static int same_file(const char *a, const char *b) {
  size_t la, lb;
  char *x = slurp(a, &la), *y = slurp(b, &lb);
  const int r = x && y && la == lb && !memcmp(x, y, la);
  free(x), free(y);
  return r;
}
static int same_link(const char *a, const char *b) {
  char x[512], y[512];
  const ssize_t la = readlink(a, x, sizeof x - 1), lb = readlink(b, y, sizeof y - 1);
  if (la < 0 || lb < 0) return 0;
  x[la] = 0, y[lb] = 0;
  return !strcmp(x, y);
}
static int same_dir(const char *a, const char *b) {  // 名字一样（排好序比）、链接指着的一样
  char la[4096] = "", lb[4096] = "";
  const char *ds[2] = {a, b};
  char *outs[2] = {la, lb};
  for (int k = 0; k < 2; k++) {
    struct dirent **v;
    const int n = scandir(ds[k], &v, NULL, alphasort);
    if (n < 0) return 0;
    for (int i = 0; i < n; i++) {
      if (v[i]->d_name[0] != '.') {
        char p[600], t[512];
        snprintf(p, sizeof p, "%s/%s", ds[k], v[i]->d_name);
        const ssize_t l = readlink(p, t, sizeof t - 1);
        t[l > 0 ? l : 0] = 0;
        snprintf(outs[k] + strlen(outs[k]), 4096 - strlen(outs[k]), "%s>%s;", v[i]->d_name, t);
      }
      free(v[i]);
    }
    free(v);
  }
  return !strcmp(la, lb);
}
// stat 的第 k 格（从 1 数；第 2 格是括号里的名字）
static unsigned long long stat_field(const char *p, int k) {
  char *b = slurp(p, NULL);
  if (!b) return ~0ull;
  if (k == 1) {
    const unsigned long long v1 = strtoull(b, NULL, 10);
    free(b);
    return v1;
  }
  const char *s = strrchr(b, ')');
  unsigned long long v = ~0ull;
  int f = 2;
  for (const char *q = s ? s + 1 : b; *q && f < k; q++)
    if (*q == ' ') {
      if (++f == k) v = strtoull(q + 1, NULL, 10);
    }
  free(b);
  return v;
}
static char *status_line(const char *p, const char *key, char *out, size_t n) {
  char *b = slurp(p, NULL);
  out[0] = 0;
  for (char *l = b ? strtok(b, "\n") : NULL; l; l = strtok(NULL, "\n"))
    if (!strncmp(l, key, strlen(key))) {
      snprintf(out, n, "%s", l + strlen(key) + 1);
      break;
    }
  free(b);
  return out;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  pthread_barrier_init(&bar, NULL, 3);
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGUSR1);
  sigprocmask(SIG_BLOCK, &m, NULL);  // 主线程挡着 USR1（新线程跟着挡）
  int p[2];
  if (pipe(p)) return 1;  // fd 表里多一个管道（没路径的那种）
  pthread_t a, b;
  pthread_create(&a, NULL, spinner, NULL);
  pthread_create(&b, NULL, idler, NULL);
  pthread_barrier_wait(&bar);
  syscall(SYS_tgkill, getpid(), idle_tid, SIGUSR1);  // 发给那条闲着的线程（它挡着）
  kill(getpid(), SIGUSR1);                          // 发给整个进程
  syscall(SYS_tgkill, getpid(), gettid(), SIGUSR1);  // 发给主线程自己
  const pid_t me = getpid();
  char T[64], S[64], P[64];
  snprintf(T, sizeof T, "/proc/%d/task/%d", me, (int)idle_tid);
  snprintf(S, sizeof S, "/proc/%d/task/%d", me, (int)spin_tid);
  snprintf(P, sizeof P, "/proc/%d", me);

  // T1 有没有
  static const char *const names[] = {"stat", "status", "cmdline", "comm", "statm", "mounts", "mountinfo", "uid_map", "gid_map", "setgroups", "projid_map",
                                      "cgroup", "sched", "children", "exe", "cwd", "root", "fd", "fdinfo", "ns", "net", "timens_offsets", NULL};
  printf("T1 task/<tid>/ 底下：");
  for (int i = 0; names[i]; i++) {
    char q[128];
    struct stat st;
    snprintf(q, sizeof q, "%s/%s", T, names[i]);
    printf("%s=%s ", names[i], lstat(q, &st) ? "无" : S_ISLNK(st.st_mode) ? "链接" : S_ISDIR(st.st_mode) ? "目录" : "文件");
  }
  printf("\n");
  // T2 跟进程那一层一样的
  printf("T2 跟进程那一层一样：");
  static const char *const files[] = {"cmdline", "statm", "mounts", "mountinfo", "uid_map", "gid_map", "setgroups", "projid_map", "cgroup", NULL};
  for (int i = 0; files[i]; i++) {
    char x[128], y[128];
    snprintf(x, sizeof x, "%s/%s", T, files[i]), snprintf(y, sizeof y, "%s/%s", P, files[i]);
    printf("%s=%s ", files[i], same_file(x, y) ? "yes" : "no");
  }
  static const char *const links[] = {"exe", "cwd", "root", NULL};
  for (int i = 0; links[i]; i++) {
    char x[128], y[128];
    snprintf(x, sizeof x, "%s/%s", T, links[i]), snprintf(y, sizeof y, "%s/%s", P, links[i]);
    printf("%s=%s ", links[i], same_link(x, y) ? "yes" : "no");
  }
  static const char *const dirs[] = {"fd", "ns", NULL};
  for (int i = 0; dirs[i]; i++) {
    char x[128], y[128];
    snprintf(x, sizeof x, "%s/%s", T, dirs[i]), snprintf(y, sizeof y, "%s/%s", P, dirs[i]);
    printf("%s=%s ", dirs[i], same_dir(x, y) ? "yes" : "no");
  }
  printf("\n");
  // T3 经 task/<tid>/ 开：管道的 fd（没路径）、ns（setns 认它）
  {
    char q[128];
    snprintf(q, sizeof q, "%s/fd/%d", T, p[1]);
    const int w = open(q, O_WRONLY);
    const int wr = w >= 0 && write(w, "x", 1) == 1;
    char c = 0;
    const int rd = read(p[0], &c, 1) == 1 && c == 'x';
    printf("T3 经 task/<tid>/fd 开管道写一个字节=%s 另一头读到=%s", w >= 0 ? (wr ? "ok" : "写不了") : strerror(errno), rd ? "yes" : "no");
    if (w >= 0) close(w);
    snprintf(q, sizeof q, "%s/ns/uts", T);
    const int nf = open(q, O_RDONLY);
    printf(" 开 task/<tid>/ns/uts=%s setns=%s\n", nf >= 0 ? "ok" : strerror(errno), nf >= 0 && !setns(nf, CLONE_NEWUTS) ? "ok" : strerror(errno));
    if (nf >= 0) close(nf);
  }
  // T4 CPU 时间：烧过的那条线程自己的 utime + stime 多、闲着的那条少；整个进程的不少于烧过的那条；cutime 一样
  {
    char x[128];
    snprintf(x, sizeof x, "%s/stat", S);
    const unsigned long long su = stat_field(x, 14) + stat_field(x, 15);
    snprintf(x, sizeof x, "%s/stat", T);
    const unsigned long long iu = stat_field(x, 14) + stat_field(x, 15);
    snprintf(x, sizeof x, "%s/stat", P);
    const unsigned long long pu = stat_field(x, 14) + stat_field(x, 15);
    printf("T4 烧了 0.6 秒的那条线程 utime+stime≥40 个 tick=%s 闲着的那条≤10=%s 整个进程≥烧了的那条=%s\n", su >= 40 && su != ~0ull ? "yes" : "no",
           iu <= 10 ? "yes" : "no", pu + 2 >= su && pu != ~0ull ? "yes" : "no");  // 进程那一份跟线程那一份内核各自按比例摊、各自取整：差一两个 tick 算一样
  }
  // T5 号、线程数、挂着的、屏蔽的
  {
    char x[128], v[128];
    snprintf(x, sizeof x, "%s/stat", T);
    printf("T5 闲着那条的 stat：号是线程号=%s 线程数=%llu 挂着的=%llx 屏蔽的=%llx\n", stat_field(x, 1) == (unsigned long long)idle_tid ? "yes" : "no", stat_field(x, 20),
           stat_field(x, 31), stat_field(x, 32));
    snprintf(x, sizeof x, "%s/stat", P);
    printf("T5 进程那一层的 stat：挂着的=%llx 屏蔽的=%llx\n", stat_field(x, 31), stat_field(x, 32));
    char v1[64], v2[64], v3[64], v4[64], v5[64], v6[64];
    snprintf(x, sizeof x, "%s/status", T);
    status_line(x, "Pid:", v1, sizeof v1), status_line(x, "Tgid:", v2, sizeof v2), status_line(x, "Threads:", v3, sizeof v3);
    status_line(x, "SigPnd:", v4, sizeof v4), status_line(x, "ShdPnd:", v5, sizeof v5), status_line(x, "SigBlk:", v6, sizeof v6);
    printf("T5 闲着那条的 status：Pid 是线程号=%s Tgid 是进程号=%s Threads=%s SigPnd=%s ShdPnd=%s SigBlk=%s\n", atoi(v1) == idle_tid ? "yes" : "no",
           atoi(v2) == me ? "yes" : "no", v3, v4, v5, v6);
    snprintf(x, sizeof x, "%s/status", P);
    status_line(x, "SigPnd:", v4, sizeof v4), status_line(x, "ShdPnd:", v5, sizeof v5), status_line(x, "SigBlk:", v6, sizeof v6);
    printf("T5 进程那一层的 status：SigPnd=%s ShdPnd=%s SigBlk=%s\n", v4, v5, v6);
    (void)v;
  }
  pthread_barrier_wait(&bar);
  pthread_join(a, NULL), pthread_join(b, NULL);
  printf("完\n");
  return 0;
}

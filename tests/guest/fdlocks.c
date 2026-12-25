// 匿名 inode、钟的分辨率、fdinfo 的 inotify / lock 行、/proc/locks：
// F1 eventfd / timerfd / signalfd / epoll / inotify 的 fstat —— 内核里共用 anon_inodefs 的一个 inode（号相同、不是 0、设备 0:<小号>、0600、属主 0:0）、链接名；
// F2 clock_getres —— 两个 COARSE 是一个 tick（毫秒级），别的 1 纳秒；
// F3 inotify 的 fdinfo —— 一个 watch 一行、新加的在前，mask 只留用户那几位（IN_ONLYDIR / IN_DONT_FOLLOW / IN_MASK_ADD 不留、IN_ONESHOT / IN_EXCL_UNLINK 留），
//    ino / sdev 跟 stat 对得上，rm_watch 以后那一行没了；
// F4 fdinfo 的 lock 行 —— flock 记在打开的文件上、POSIX 锁只在经它上锁的那个 fd 上报、OFD 锁的进程号 -1；
// F5 /proc/locks 里自己（和孩子）的那几行（排好序比：真内核按 CPU 分着记，先后不一定）。
// 原来：其他宿主这几个 fstat 的号是 0、COARSE 报 1 纳秒、fdinfo 里没有 inotify / lock 行、根本没有 /proc/locks。
// 号（inode、设备号、进程号）每趟不一样：只报关系（对得上没有、是自己还是孩子）。用法：fdlocks <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char info[8192];
static int load(int fd) {
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
  FILE *f = fopen(p, "r");
  info[0] = 0;
  if (!f) return -1;
  const size_t n = fread(info, 1, sizeof info - 1, f);
  info[n] = 0;
  fclose(f);
  return 0;
}
static struct stat lst;  // 上锁的那个文件
static pid_t kid;
// 一行锁（/proc/locks 的，或者 fdinfo 里「lock:\t」后面那一截）解开、号换成关系
static int norm(const char *l, char *out, size_t n) {
  char kind[16], rw[16], s[24], e[24];
  int pid;
  unsigned ma, mi;
  unsigned long ino;
  if (sscanf(l, "%*d: %15s ADVISORY %15s %d %x:%x:%lu %23s %23s", kind, rw, &pid, &ma, &mi, &ino, s, e) != 8) return -1;
  const int ours = ino == (unsigned long)lst.st_ino && ma == major(lst.st_dev) && mi == minor(lst.st_dev);
  if (!ours) return -1;
  snprintf(out, n, "%s %s %s %s %s", kind, rw, pid == getpid() ? "自己" : pid == kid ? "孩子" : pid == -1 ? "-1" : "别的", s, e);
  return 0;
}
static void fd_locks(const char *tag, int fd) {
  load(fd);
  printf("%s", tag);
  int k = 0;
  for (char *p = info; (p = strstr(p, "lock:\t")); p++) {
    char o[128];
    printf(norm(p + 6, o, sizeof o) ? " [对不上：%.40s]" : " [%s]", norm(p + 6, o, sizeof o) ? p + 6 : o);
    k++;
  }
  printf(" 共 %d 行\n", k);
}
static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
static void proc_locks(const char *tag) {
  FILE *f = fopen("/proc/locks", "r");
  if (!f) {
    printf("%s /proc/locks 开=%s\n", tag, strerror(errno));
    return;
  }
  char line[256], *v[64];
  int k = 0;
  while (fgets(line, sizeof line, f) && k < 64) {
    char o[128];
    if (strstr(line, "->")) continue;  // 等着的那几行不比
    if (norm(line, o, sizeof o) == 0) v[k++] = strdup(o);
  }
  fclose(f);
  qsort(v, (size_t)k, sizeof *v, cmp);
  printf("%s 自己这个文件上的 %d 行：", tag, k);
  for (int i = 0; i < k; i++) {
    printf(" [%s]", v[i]);
    free(v[i]);
  }
  printf("\n");
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  // F1
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGUSR1);
  const char *nm[5] = {"eventfd", "timerfd", "signalfd", "epoll", "inotify"};
  int fds[5] = {eventfd(0, 0), timerfd_create(CLOCK_MONOTONIC, 0), signalfd(-1, &m, 0), epoll_create1(0), inotify_init1(0)};
  struct stat st0;
  fstat(fds[0], &st0);
  for (int i = 0; i < 5; i++) {
    struct stat st;
    fstat(fds[i], &st);
    char p[64], l[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fds[i]);
    const ssize_t k = readlink(p, l, sizeof l - 1);
    l[k > 0 ? k : 0] = 0;
    printf("F1 %s ino 跟 eventfd 的一样=%s 不是 0=%s 主号=%u 次号不是 0=%s mode=%o nlink=%lu uid=%u gid=%u size=%ld blksize=%ld blocks=%ld 链接=%s\n", nm[i],
           st.st_ino == st0.st_ino ? "yes" : "no", st.st_ino ? "yes" : "no", major(st.st_dev), minor(st.st_dev) ? "yes" : "no", st.st_mode, (unsigned long)st.st_nlink,
           st.st_uid, st.st_gid, (long)st.st_size, (long)st.st_blksize, (long)st.st_blocks, l);
  }
  // F2
  static const struct {
    int id;
    const char *n;
  } C[] = {{CLOCK_REALTIME, "REALTIME"}, {CLOCK_MONOTONIC, "MONOTONIC"}, {CLOCK_PROCESS_CPUTIME_ID, "PROCESS_CPUTIME"}, {CLOCK_THREAD_CPUTIME_ID, "THREAD_CPUTIME"},
           {CLOCK_MONOTONIC_RAW, "MONOTONIC_RAW"}, {CLOCK_REALTIME_COARSE, "REALTIME_COARSE"}, {CLOCK_MONOTONIC_COARSE, "MONOTONIC_COARSE"}, {CLOCK_BOOTTIME, "BOOTTIME"},
           {CLOCK_TAI, "TAI"}};
  printf("F2");
  for (unsigned i = 0; i < sizeof C / sizeof *C; i++) {
    struct timespec r = {0, 0};
    const int e = clock_getres(C[i].id, &r);
    const long long ns = (long long)r.tv_sec * 1000000000ll + r.tv_nsec;
    printf(" %s=%s", C[i].n, e ? strerror(errno) : ns == 1 ? "1 纳秒" : ns >= 1000000 && ns <= 10000000 ? "毫秒级" : "别的");
  }
  printf("\n");
  // F3
  char a[300], b[300], sub[300], lk[300];
  snprintf(a, sizeof a, "%s/a", argv[1]);
  snprintf(b, sizeof b, "%s/b", argv[1]);
  snprintf(sub, sizeof sub, "%s/sub", argv[1]);
  snprintf(lk, sizeof lk, "%s/lk", argv[1]);
  close(open(a, O_CREAT | O_WRONLY, 0644));
  close(open(b, O_CREAT | O_WRONLY, 0644));
  mkdir(sub, 0755);
  const int in = fds[4];
  const int w1 = inotify_add_watch(in, a, IN_MODIFY | IN_CLOSE_WRITE);
  const int w2 = inotify_add_watch(in, sub, IN_CREATE | IN_DELETE | IN_ONLYDIR);
  const int w3 = inotify_add_watch(in, argv[1], IN_ALL_EVENTS | IN_EXCL_UNLINK);
  const int w4 = inotify_add_watch(in, b, IN_ONESHOT | IN_OPEN | IN_DONT_FOLLOW);
  const int w5 = inotify_add_watch(in, a, IN_MASK_ADD | IN_ATTRIB);
  printf("F3 wd=%d %d %d %d 再加一次 a=%d\n", w1, w2, w3, w4, w5);
  const char *paths[4] = {a, b, sub, argv[1]}, *pn[4] = {"a", "b", "sub", "基目录"};
  for (int round = 0; round < 2; round++) {
    load(in);
    int k = 0;
    for (char *p = info; (p = strstr(p, "inotify wd:")); p++) {
      unsigned wd, mask, ign;
      unsigned long ino, sdev;
      if (sscanf(p, "inotify wd:%x ino:%lx sdev:%lx mask:%x ignored_mask:%x", &wd, &ino, &sdev, &mask, &ign) != 5) continue;
      const char *who = "?";
      int devok = 0;
      for (int i = 0; i < 4; i++) {
        struct stat s;
        if (stat(paths[i], &s) == 0 && s.st_ino == ino) {
          who = pn[i];
          devok = sdev == ((unsigned long)major(s.st_dev) << 20 | minor(s.st_dev));
        }
      }
      char *nl = strchr(p, '\n');
      const int fh = nl ? memmem(p, (size_t)(nl - p), "f_handle:", 9) != NULL : strstr(p, "f_handle:") != NULL;
      printf("F3 第 %d 趟 wd=%x 盯的=%s sdev 对得上=%s mask=%x ignored_mask=%x f_handle 有=%s\n", round + 1, wd, who, devok ? "yes" : "no", mask, ign, fh ? "yes" : "no");
      k++;
    }
    printf("F3 第 %d 趟 一共 %d 行\n", round + 1, k);
    if (round == 0) printf("F3 rm_watch(sub)=%d\n", inotify_rm_watch(in, w2));
  }
  // F4 / F5
  const int f1 = open(lk, O_CREAT | O_RDWR, 0644), f2 = open(lk, O_RDWR), f3 = open(lk, O_RDWR), f4 = open(lk, O_RDWR);
  fstat(f1, &lst);
  printf("F4 flock=%d", flock(f1, LOCK_EX));
  struct flock p1 = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 10, .l_len = 10};
  printf(" POSIX 写 [10,19]=%d", fcntl(f2, F_SETLK, &p1));
  struct flock p2 = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 40, .l_len = 0};
  printf(" POSIX 读 [40,EOF)=%d", fcntl(f2, F_SETLK, &p2));
  struct flock o1 = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 100, .l_len = 0};
  printf(" OFD 读 [100,EOF)=%d\n", fcntl(f3, F_OFD_SETLK, &o1));
  int pp[2], qq[2];
  if (pipe(pp) || pipe(qq)) return 1;
  kid = fork();
  if (kid == 0) {
    const int cf = open(lk, O_RDWR);
    struct flock c1 = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 20, .l_len = 10};
    const char r = fcntl(cf, F_SETLK, &c1) == 0 ? 'y' : 'n';
    if (write(pp[1], &r, 1) != 1) _exit(1);
    char c;
    if (read(qq[0], &c, 1) < 0) _exit(1);
    _exit(0);
  }
  char r = 0;
  if (read(pp[0], &r, 1) != 1) return 1;
  printf("F4 孩子上 POSIX 写 [20,29]=%s\n", r == 'y' ? "ok" : "不行");
  fd_locks("F4 fd1（flock 的那个）", f1);
  fd_locks("F4 fd2（上 POSIX 锁的那个）", f2);
  fd_locks("F4 fd3（OFD）", f3);
  fd_locks("F4 fd4（同一个文件、没上锁）", f4);
  proc_locks("F5 /proc/locks");
  flock(f1, LOCK_UN);
  struct flock un = {.l_type = F_UNLCK, .l_whence = SEEK_SET, .l_start = 10, .l_len = 5};
  fcntl(f2, F_SETLK, &un);
  proc_locks("F5 放了 flock、POSIX 放掉 [10,14] 以后");
  if (write(qq[1], "x", 1) != 1) return 1;
  waitpid(kid, NULL, 0);
  proc_locks("F5 孩子退出以后");
  close(f2);
  proc_locks("F5 关了 fd2 以后（POSIX 锁跟着放）");
  printf("完\n");
  return 0;
}

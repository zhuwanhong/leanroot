// 文件锁剩下那几样：
// W /proc/locks 里正在等锁的那几行（「-> 」开头，跟在挡着它的那一行后面）：flock、POSIX（F_SETLKW）、OFD（F_OFD_SETLKW）各一个在等；
// L 租约（F_SETLEASE / F_GETLEASE）：读租约、写租约（文件被别人开着写 / 自己有两个开着的 EAGAIN、不是属主 EACCES）、/proc/locks 里的 LEASE 那一行、
//   别人来开：持有的收到 SIGIO（F_SETSIG 换成别的信号也照收）、F_GETLEASE 报降成什么、来开的那个等到放掉才开得成（O_NONBLOCK 的 EWOULDBLOCK）；
//   写租约碰上只读的打开降成读租约、碰上写的打开降成没有。原来：非 Linux 宿主可能没有租约（EINVAL）；/proc/locks 都没有「->」那几行。
// /proc/locks 只印这个判据自己的那几行（按 inode 挑），号换成 <A>/<B>/…、设备号印「设备」。判据不抄数：宿主上真 root 跑一趟当标准答案。用法：locks2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char base[90];
static pid_t who[8];
static const char *whoname[8];
static int nwho;
static void name_pid(pid_t p, const char *n) { who[nwho] = p, whoname[nwho++] = n; }
static const char *pidname(long p) {
  if (p == -1) return "-1";  // OFD 锁不属于哪个进程
  for (int i = 0; i < nwho; i++)
    if (who[i] == p) return whoname[i];
  return "别的";
}
static const char *LT(int t) { return t == F_RDLCK ? "读" : t == F_WRLCK ? "写" : t == F_UNLCK ? "没有" : "?"; }
static char *path(const char *n) {
  static char b[4][200];
  static int k;
  char *o = b[k++ % 4];
  snprintf(o, 200, "%s/%s", base, n);
  return o;
}
// /proc/locks 里这几个 inode 的行（等着的「->」那几行跟着它挡着的那一行，打断租约的那个是「<none>:0」—— 也跟着）：
// 照原样印，只把行号换成这几行里的第几组、进程号换名字、「设备:inode」换成「设备:文件名」，空格和箭头原样
// /proc/locks 的次序不定：内核按 CPU 一个一个列（每个 CPU 一张表，锁记在设它那一刻所在的 CPU 上）—— 换了 CPU 设的两把会对调。
// 这里一把（连同等它的 -> 那几行）一组，各组照文件名、再照内容排好再印，组号照排好的次序
typedef struct {
  char name[16];
  char line[8][600];
  int n;
} Grp;
static int grp_cmp(const void *a, const void *b) {
  const Grp *x = a, *y = b;
  const int c = strcmp(x->name, y->name);
  return c ? c : strcmp(x->line[0], y->line[0]);
}
static void show(const char *tag, const unsigned long *inos, const char **names, int n) {
  FILE *f = fopen("/proc/locks", "r");
  if (!f) {
    printf("%s /proc/locks=%s\n", tag, strerror(errno));
    return;
  }
  static Grp g[32];
  int ng = 0;
  char line[512];
  long cur = -1;
  while (fgets(line, sizeof line, f)) {
    line[strcspn(line, "\n")] = 0;
    char *colon = strchr(line, ':');
    if (!colon) continue;
    const long id = strtol(line, NULL, 10);
    char *rest = colon + 1;
    // 拆成词（记位置）：[->] 种类 方式 读写 号 设备 起 止
    char *tok[10];
    int nt = 0;
    for (char *q = rest; *q && nt < 10;) {
      while (*q == ' ') q++;
      if (!*q) break;
      tok[nt++] = q;
      while (*q && *q != ' ') q++;
    }
    const int arrow = nt > 0 && !strncmp(tok[0], "->", 2);
    if (nt != 7 + arrow) continue;
    char *pidt = tok[3 + arrow], *devt = tok[4 + arrow];
    const char *cdev = strrchr(devt, ':');
    char *devend = strchr(devt, ' ');
    char devs[64];
    snprintf(devs, sizeof devs, "%.*s", devend ? (int)(devend - devt) : (int)strlen(devt), devt);
    const unsigned long ino = cdev ? strtoul(cdev + 1, NULL, 10) : 0;
    int m = -1;
    for (int i = 0; i < n; i++)
      if (inos[i] == ino && ino) m = i;
    if (!arrow) {
      if (m < 0 || ng >= 32) {
        cur = -1;
        continue;
      }
      cur = id;
      memset(&g[ng], 0, sizeof g[ng]);
      snprintf(g[ng].name, sizeof g[ng].name, "%s", names[m]);
      ng++;
    } else if (cur != id) {
      continue;
    }
    Grp *gg = &g[ng - 1];
    if (gg->n >= 8) continue;
    char pidbuf[32];
    snprintf(pidbuf, sizeof pidbuf, "%.*s", (int)strcspn(pidt, " "), pidt);
    snprintf(gg->line[gg->n++], sizeof gg->line[0], "%.*s%s %s%s%s", (int)(pidt - rest), rest, pidname(strtol(pidbuf, NULL, 10)),
             m >= 0 ? "设备:" : !strcmp(devs, "<none>:0") ? "<none>:0" : "别的设备", m >= 0 ? names[m] : "", devend ? devend : "");
  }
  fclose(f);
  qsort(g, (size_t)ng, sizeof g[0], grp_cmp);
  for (int i = 0; i < ng; i++)
    for (int j = 0; j < g[i].n; j++) printf("%s 第%d组:%s\n", tag, i + 1, g[i].line[j]);
  if (!ng) printf("%s （没有）\n", tag);
}
static unsigned long ino_of(const char *p) {
  struct stat st;
  return stat(p, &st) ? 0 : (unsigned long)st.st_ino;
}
static volatile sig_atomic_t got_sig;
// 读完孩子写进管子的那一行（收租约打断的信号没带 SA_RESTART：读到一半被打断就接着读）
static void rd_line(int fd, char *buf, size_t cap) {
  size_t n = 0;
  for (;;) {
    const ssize_t k = read(fd, buf + n, cap - 1 - n);
    if (k > 0) n += (size_t)k;
    else if (k < 0 && errno == EINTR) continue;
    else break;
  }
  buf[n] = 0;
}
static void on_sig(int s) { got_sig = s; }

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  snprintf(base, sizeof base, "%s", argv[1]);
  name_pid(getpid(), "<主>");
  // W：三个文件，主进程拿着锁，三个孩子各在一个上面等
  const char *fn[3] = {"wf", "wp", "wo"};
  unsigned long ino[3];
  int fd[3];
  for (int i = 0; i < 3; i++) {
    fd[i] = open(path(fn[i]), O_RDWR | O_CREAT, 0644);
    ino[i] = ino_of(path(fn[i]));
  }
  flock(fd[0], LOCK_EX);
  struct flock pl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
  fcntl(fd[1], F_SETLK, &pl);
  struct flock ol = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 5, .l_len = 0};
  fcntl(fd[2], F_OFD_SETLK, &ol);
  // A：flock 读（等主进程的写）；A2：flock 写（跟 A 也冲突 —— 内核把它挂在 A 底下，第二层）；B、B2：POSIX 读的两段（互不冲突，都挂在主进程那把下）；C：OFD 写
  pid_t kid[5];
  const char *kn[5] = {"<A>", "<A2>", "<B>", "<B2>", "<C>"};
  const int which[5] = {0, 0, 1, 1, 2};
  for (int i = 0; i < 5; i++) {
    fflush(stdout);
    kid[i] = fork();
    if (kid[i] == 0) {
      const int f = open(path(fn[which[i]]), O_RDWR);
      if (i == 0) flock(f, LOCK_SH);
      if (i == 1) flock(f, LOCK_EX);
      if (i == 2 || i == 3) {
        struct flock l = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 2 + i, .l_len = 3};
        fcntl(f, F_SETLKW, &l);
      }
      if (i == 4) {
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 8};
        fcntl(f, F_OFD_SETLKW, &l);
      }
      _exit(0);
    }
    name_pid(kid[i], kn[i]);
    usleep(100000);  // 一个一个排上（等的先后就是挂上去的先后）
  }
  usleep(200000);
  show("W1", ino, fn, 3);
  flock(fd[0], LOCK_UN);
  pl.l_type = F_UNLCK, fcntl(fd[1], F_SETLK, &pl);
  ol.l_type = F_UNLCK, fcntl(fd[2], F_OFD_SETLK, &ol);
  for (int i = 0; i < 5; i++) waitpid(kid[i], NULL, 0);
  show("W2 放了以后", ino, fn, 3);
  for (int i = 0; i < 3; i++) close(fd[i]);

  // L：租约
  const char *ln[2] = {"lr", "lw"};
  unsigned long lino[2];
  int a = open(path("lr"), O_RDONLY | O_CREAT, 0644);
  lino[0] = ino_of(path("lr"));
  int r1 = fcntl(a, F_SETLEASE, F_RDLCK), e1 = errno;
  printf("L1 只读开的设读租约=%s F_GETLEASE=%s\n", r1 ? strerror(e1) : "0", LT(fcntl(a, F_GETLEASE)));
  int b = open(path("lw"), O_RDWR | O_CREAT, 0644);
  lino[1] = ino_of(path("lw"));
  int c = open(path("lw"), O_RDONLY);
  int r2 = fcntl(b, F_SETLEASE, F_WRLCK), e2 = errno;
  close(c);
  int r3 = fcntl(b, F_SETLEASE, F_WRLCK), e3 = errno;
  printf("L2 自己还开着一个只读的设写租约=%s 关了以后=%s F_GETLEASE=%s\n", r2 ? strerror(e2) : "0", r3 ? strerror(e3) : "0", LT(fcntl(b, F_GETLEASE)));
  show("L3", lino, ln, 2);
  // 不是属主：1000 开 root 的文件设租约
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    if (setresuid(1000, 1000, 1000)) _exit(7);
    const int f = open(path("lr"), O_RDONLY);
    const int r = fcntl(f, F_SETLEASE, F_RDLCK);
    printf("L4 不是属主（1000）设读租约=%s\n", r ? strerror(errno) : "0");
    fflush(stdout);
    _exit(0);
  }
  waitpid(k, NULL, 0);
  // 别人来开：读租约碰上开着写的、写租约碰上只读的
  struct sigaction sa = {0};
  sa.sa_handler = on_sig;
  sigaction(SIGIO, &sa, NULL);
  sigaction(SIGUSR2, &sa, NULL);
  fcntl(b, F_SETSIG, SIGUSR2);
  got_sig = 0;
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  k = fork();
  if (k == 0) {  // 来开的那个：结果写进管子，父亲按顺序印
    close(pp[0]);
    struct timespec t0, t1;
    const int nb = open(path("lw"), O_RDONLY | O_NONBLOCK);
    const int enb = errno;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    const int f = open(path("lw"), O_RDONLY);
    const int ef = errno;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const double dt = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    char out[256];
    snprintf(out, sizeof out, "L6 来开的那个：非阻塞的=%s 阻塞的=%s 等到持有的放了才开成=%s\n", nb >= 0 ? "开成了" : strerror(enb), f >= 0 ? "开成了" : strerror(ef),
             dt > 0.15 && dt < 10 ? "是" : "否");
    if (write(pp[1], out, strlen(out)) < 0) _exit(9);
    _exit(0);
  }
  close(pp[1]);
  name_pid(k, "<D>");
  for (int i = 0; i < 100 && !got_sig; i++) usleep(10000);
  usleep(200000);
  printf("L5 写租约：别人只读开 收到信号=%s F_GETLEASE=%s\n", got_sig == SIGUSR2 ? "SIGUSR2（F_SETSIG 的）" : got_sig ? "别的" : "没有", LT(fcntl(b, F_GETLEASE)));
  show("L5", lino, ln, 2);
  const int dr = fcntl(b, F_SETLEASE, F_RDLCK);
  const int edr = errno;
  const int ur = fcntl(b, F_SETLEASE, F_UNLCK);
  printf("L5 降成读租约（自己开着写）=%s 放掉=%s F_GETLEASE=%s\n", dr ? strerror(edr) : "0", ur ? strerror(errno) : "0", LT(fcntl(b, F_GETLEASE)));
  char buf[300];
  rd_line(pp[0], buf, sizeof buf);
  printf("%s", buf);
  close(pp[0]);
  while (waitpid(k, NULL, 0) < 0 && errno == EINTR) {}
  got_sig = 0;
  if (pipe(pp)) return 1;
  fflush(stdout);
  k = fork();
  if (k == 0) {
    close(pp[0]);
    const int f = open(path("lr"), O_WRONLY | O_NONBLOCK);
    char out[160];
    snprintf(out, sizeof out, "L7 读租约：别人非阻塞开着写=%s\n", f >= 0 ? "开成了" : strerror(errno));
    if (write(pp[1], out, strlen(out)) < 0) _exit(9);
    _exit(0);
  }
  close(pp[1]);
  rd_line(pp[0], buf, sizeof buf);
  printf("%s", buf);
  close(pp[0]);
  waitpid(k, NULL, 0);
  for (int i = 0; i < 50 && !got_sig; i++) usleep(10000);
  printf("L7 持有的收到信号=%s F_GETLEASE=%s\n", got_sig == SIGIO ? "SIGIO" : got_sig ? "别的" : "没有", LT(fcntl(a, F_GETLEASE)));
  show("L7", lino, ln, 2);
  fcntl(a, F_SETLEASE, F_UNLCK), fcntl(b, F_SETLEASE, F_UNLCK);
  printf("L8 放了以后 F_GETLEASE=%s,%s\n", LT(fcntl(a, F_GETLEASE)), LT(fcntl(b, F_GETLEASE)));
  show("L8", lino, ln, 2);
  close(a), close(b);
  printf("完\n");
  return 0;
}

// pid 命名空间：unshare(CLONE_NEWPID) 之后自己不进、下一个孩子是里面的 1 号（getpid / getppid / gettid、
// 孙子和它的线程的号、wait4 报回的号、getpgid / getsid / setsid）；里面重挂 /proc 只看得见里面的（/proc/self、NSpid、stat 那几格）；
// kill 外面的 ESRCH；孤儿交给里面的 1 号、1 号收得了它；1 号不收没装处理函数的信号（SIGTERM、SIGKILL 都不收），装了的收、si_pid 是里面的号；
// SIGCHLD 的 si_pid 是里面的号；外面看 1 号是另一个号、NSpid 两层；1 号退了里面剩下的全被杀、再往里 fork ENOMEM；
// unshare 过的线程建不了线程（EINVAL）、再 unshare 一次 EINVAL；clone(CLONE_NEWPID)；setns 只管孩子、进不了不是自己下面的；降了权的 EPERM。
// 判据不抄数：同一个二进制在宿主上真 root（私有挂载命名空间里）跑一趟当标准答案。用法：pidns <基目录>（得还不存在）
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
#define DO(v, x) const char *v = R(x)
static void link_of(const char *p, char *out, size_t n) {
  ssize_t k = readlink(p, out, n - 1);
  out[k > 0 ? k : 0] = 0;
}
// /proc/<pid>/status 里 NSpid 那一行有几个号、最后一个是几
static void nspid(const char *tag, const char *pid) {
  char p[64], line[256];
  snprintf(p, sizeof p, "/proc/%s/status", pid);
  FILE *f = fopen(p, "r");
  if (!f) {
    printf("%s NSpid %s\n", tag, strerror(errno));
    return;
  }
  int n = 0, last = -1;
  while (fgets(line, sizeof line, f))
    if (!strncmp(line, "NSpid:", 6)) {
      char *s = line + 6, *e;
      for (long v; (v = strtol(s, &e, 10)), e != s; s = e) n++, last = (int)v;
    }
  fclose(f);
  printf("%s NSpid 几层=%d 最后一个=%d\n", tag, n, last);
}
// /proc/<pid>/stat 的 pid、ppid、pgrp、session（rel：外面看的，只打跟 base / up 的关系 —— 外面的号每趟不一样）
static void statf_rel(const char *tag, const char *pid, int base, int up);
static void statf(const char *tag, const char *pid) { statf_rel(tag, pid, 0, 0); }
static void statf_rel(const char *tag, const char *pid, int base, int up) {
  char p[64], b[1024] = "";
  snprintf(p, sizeof p, "/proc/%s/stat", pid);
  int fd = open(p, O_RDONLY);
  if (fd < 0) {
    printf("%s stat %s\n", tag, strerror(errno));
    return;
  }
  ssize_t k = read(fd, b, sizeof b - 1);
  close(fd);
  b[k > 0 ? k : 0] = 0;
  int pp = -1, pg = -1, se = -1;
  char *rp = strrchr(b, ')');
  if (rp) sscanf(rp + 2, "%*c %d %d %d", &pp, &pg, &se);
  if (base)
    printf("%s stat pid 是外面 fork 回的那个=%s ppid 是外面那个=%s pgrp / session 是它自己=%s\n", tag, atoi(b) == base ? "yes" : "no", pp == up ? "yes" : "no",
           pg == base && se == base ? "yes" : "no");
  else
    printf("%s stat pid=%d ppid=%d pgrp=%d session=%d\n", tag, atoi(b), pp, pg, se);
}
static int procs(void) {  // /proc 里有几个进程目录
  DIR *d = opendir("/proc");
  int n = 0;
  struct dirent *e;
  while (d && (e = readdir(d)))
    if (e->d_name[0] >= '1' && e->d_name[0] <= '9') n++;
  if (d) closedir(d);
  return n;
}
static int child(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}
static void *thr_body(void *a) {
  *(int *)a = (int)syscall(SYS_gettid);
  pause();
  return NULL;
}
static volatile sig_atomic_t got_sig, got_pid, chld_pid;
static void on_usr1(int s, siginfo_t *si, void *u) {
  (void)u;
  got_sig = s;
  got_pid = si->si_pid;
}
static void on_chld(int s, siginfo_t *si, void *u) {
  (void)s, (void)u;
  chld_pid = si->si_pid;
}

static void in_init(int me_outer, int pfd, int gofd, int zfd) {  // 里面的 1 号（pfd：告诉外面「快退了」；gofd：等外面看完；zfd：留给要被杀的那个的写端）
  printf("P2 1 号：getpid=%d getppid=%d gettid=%d getpgid=%d getsid=%d\n", (int)getpid(), (int)getppid(), (int)syscall(SYS_gettid), (int)getpgid(0),
         (int)getsid(0));
  DO(ss, setsid());
  printf("P2 1 号：setsid=%s 之后 getpgid=%d getsid=%d\n", ss, (int)getpgid(0), (int)getsid(0));
  unshare(CLONE_NEWNS);  // 自己的挂载命名空间（外面那个还要看外面的 /proc）
  mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
  DO(m, mount("proc", "/proc", "proc", 0, NULL));
  char s[64];
  link_of("/proc/self", s, sizeof s);
  printf("P2 1 号：重挂 /proc=%s 里面看得见几个=%d /proc/self=%s\n", m, procs(), s);
  nspid("P2 1 号", "self");
  statf("P2 1 号", "1");
  char op[32];
  snprintf(op, sizeof op, "%d", me_outer);
  struct stat st;
  DO(so, stat((snprintf(s, sizeof s, "/proc/%s", op), s), &st));
  DO(kk, kill(me_outer, 0));
  printf("P2 1 号：/proc 里找外面那个=%s kill 外面那个=%s kill 自己 0=%s\n", so, kk, R(kill(1, 0)));
  // SIGCHLD 的 si_pid、孙子和它的线程的号、wait4 报回的号
  struct sigaction sa = {.sa_sigaction = on_chld, .sa_flags = SA_SIGINFO};
  sigaction(SIGCHLD, &sa, NULL);
  int pp[2];
  if (pipe(pp)) return;
  fflush(stdout);
  pid_t g = fork();
  if (g == 0) {
    int tid = 0;
    pthread_t th;
    pthread_create(&th, NULL, thr_body, &tid);
    while (!__atomic_load_n(&tid, __ATOMIC_SEQ_CST)) usleep(1000);
    DO(pk, pthread_kill(th, 0) ? (errno = pthread_kill(th, 0), -1) : 0);
    printf("P3 孙子：getpid=%d getppid=%d 线程的 tid=%d pthread_kill 它=%s getpgid=%d\n", (int)getpid(), (int)getppid(), tid, pk, (int)getpgid(0));
    statf("P3 孙子", "self");
    fflush(stdout);
    pid_t o = fork();  // 孤儿：孙子先走，它交给里面的 1 号
    if (o == 0) {
      usleep(200000);
      printf("P4 孤儿：getpid=%d getppid=%d\n", (int)getpid(), (int)getppid());
      fflush(stdout);
      _exit(0);
    }
    _exit(3);
  }
  int wst = 0;
  pid_t w = waitpid(g, &wst, 0);
  printf("P3 1 号：fork 回的=%d waitpid 回的=%d 退出码=%d SIGCHLD 的 si_pid=%d\n", (int)g, (int)w, WEXITSTATUS(wst), (int)chld_pid);
  pid_t w2 = waitpid(-1, &wst, 0);
  printf("P4 1 号：收了孤儿=%d\n", (int)w2);
  // 1 号不收没装处理函数的信号（里面的人发的）；装了的收、si_pid 是发的那个的里面的号
  signal(SIGCHLD, SIG_DFL);
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    DO(t, kill(1, SIGTERM));
    DO(kl, kill(1, SIGKILL));
    usleep(100000);
    DO(u, kill(1, SIGUSR1));
    printf("P5 里面的人给 1 号：SIGTERM=%s SIGKILL=%s SIGUSR1=%s\n", t, kl, u);
    fflush(stdout);
    _exit(0);
  }
  struct sigaction su = {.sa_sigaction = on_usr1, .sa_flags = SA_SIGINFO};
  sigaction(SIGUSR1, &su, NULL);
  while (waitpid(k, NULL, 0) < 0 && errno == EINTR) {  // SIGUSR1 打断了等（没带 SA_RESTART）：接着等 —— 不然这一行跟孩子那一行谁先谁后看运气（QEMU 上撞出来过）
  }
  for (int i = 0; i < 100 && !got_sig; i++) usleep(10000);
  printf("P5 1 号：还活着=yes 收到 SIGUSR1=%s si_pid=%d（发的那个是 %d）\n", got_sig == SIGUSR1 ? "yes" : "no", (int)got_pid, (int)k);
  fflush(stdout);
  // 1 号退了：里面剩下的全被杀（它拿着 zfd 的写端：外面读到 EOF 就是它没了）
  pid_t z = fork();
  if (z == 0) {
    pause();
    _exit(0);
  }
  close(zfd);
  char x = 1;
  if (write(pfd, &x, 1) != 1) _exit(1);
  if (read(gofd, &x, 1) != 1) _exit(1);
  (void)pp;
  _exit(7);
}

static void s1(void) {
  char a[64], b[64], c[64];
  link_of("/proc/self/ns/pid", a, sizeof a);
  DO(u, unshare(CLONE_NEWPID | CLONE_NEWNS));
  link_of("/proc/self/ns/pid", b, sizeof b);
  link_of("/proc/self/ns/pid_for_children", c, sizeof c);
  const int me = getpid();
  printf("P1 unshare=%s 自己没换=%s 孩子那个不一样=%s 自己的号没变=%s\n", u, strcmp(a, b) ? "no" : "yes", strcmp(b, c) ? "yes" : "no",
         getpid() == me ? "yes" : "no");
  DO(u2, unshare(CLONE_NEWPID));
  pthread_t th;
  int tid = 0;
  int pc = pthread_create(&th, NULL, thr_body, &tid);
  printf("P1 再 unshare 一次=%s 建线程=%s\n", u2, pc ? strerror(pc) : "ok");
  int pp[2], go[2], zp[2];
  if (pipe(pp) || pipe(go) || pipe(zp)) return;
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    close(pp[0]);
    close(go[1]);
    close(zp[0]);
    in_init(me, pp[1], go[0], zp[1]);
    _exit(0);
  }
  close(pp[1]);
  close(go[0]);
  close(zp[1]);
  char x, sp[32];
  if (read(pp[0], &x, 1) != 1) return;
  snprintf(sp, sizeof sp, "%d", (int)k);
  nspid("P6 外面看 1 号", sp);
  statf_rel("P6 外面看 1 号", sp, (int)k, me);
  if (write(go[1], &x, 1) != 1) return;
  int st = 0;
  waitpid(k, &st, 0);
  printf("P6 外面：1 号在外面的号不是 1=%s 退出码=%d\n", k != 1 ? "yes" : "no", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  alarm(5);
  ssize_t zr = read(zp[0], &x, 1);
  alarm(0);
  printf("P6 外面：里面那个 pause 着的也没了=%s\n", zr == 0 ? "yes" : "no");
  // 1 号退了之后再往那个命名空间 fork
  pid_t q = fork();
  if (q == 0) _exit(0);
  printf("P6 1 号退了之后再 fork=%s\n", q < 0 ? strerror(errno) : "ok");
  if (q > 0) waitpid(q, NULL, 0);
}
static void s7(void) {  // clone(CLONE_NEWPID)、setns 只管孩子
  const int me = getpid();
  fflush(stdout);
  pid_t a = (pid_t)syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
  if (a == 0) {
    printf("P7 clone(CLONE_NEWPID) 的孩子：getpid=%d getppid=%d\n", (int)getpid(), (int)getppid());
    fflush(stdout);
    pause();
    _exit(0);
  }
  usleep(100000);
  char p[64], before[64], after[64], self[64];
  snprintf(p, sizeof p, "/proc/%d/ns/pid", (int)a);
  link_of("/proc/self/ns/pid", self, sizeof self);
  int fd = open(p, O_RDONLY);
  DO(sn, setns(fd, CLONE_NEWPID));
  link_of("/proc/self/ns/pid", before, sizeof before);
  link_of("/proc/self/ns/pid_for_children", after, sizeof after);
  printf("P7 setns 进去=%s 自己没换=%s 孩子那个换了=%s\n", sn, strcmp(self, before) ? "no" : "yes", strcmp(before, after) ? "yes" : "no");
  fflush(stdout);
  pid_t b = fork();
  if (b == 0) {
    printf("P7 setns 之后的孩子：getpid=%d getppid=%d\n", (int)getpid(), (int)getppid());
    fflush(stdout);
    // 往上（外面那一个）setns：不是自己下面的 EINVAL
    char upp[64];
    snprintf(upp, sizeof upp, "/proc/%d/ns/pid", me);
    int up = open(upp, O_RDONLY);
    DO(u, setns(up, CLONE_NEWPID));
    printf("P7 里面的往外面那个 setns=%s\n", u);
    fflush(stdout);
    _exit(0);
  }
  waitpid(b, NULL, 0);
  close(fd);
  kill(a, SIGKILL);
  waitpid(a, NULL, 0);
}
static void s8(void) {
  if (setresuid(1000, 1000, 1000)) printf("as: %s\n", strerror(errno));
  DO(u, unshare(CLONE_NEWPID));
  printf("P8 降了权 unshare=%s\n", u);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  void (*steps[])(void) = {s1, s7, s8};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  return 0;
}

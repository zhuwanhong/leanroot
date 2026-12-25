// 文件权限照身份拦：降了权的（uid 1000）读写别人的文件、在别人的目录里建 / 删 / 改名、进没有 x 的目录、执行没有 x 的文件；
// 属主那三位、属组那三位优先（属主是自己、属主位没有 r 的就是不许读，哪怕「别人」那三位有）；粘滞位目录里删别人的 EPERM；
// root 的 CAP_DAC_OVERRIDE（读写 0000 的行、执行谁都没有 x 的不行）；fsuid；access 照真 uid；utimes / truncate；kill 别人的进程 EPERM；
// no_new_privs（没设的时候降了权的装 seccomp 过滤器 EACCES）；写一下 setuid 的文件 setuid 位没了（root 写的不去）。
// 系统自带的、谁都没建过的（/etc/passwd、/etc/shadow、/root：两边的权限位一样）归 root。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：perm <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static char W[256];
static const char *J(const char *rel) {
  static char o[8][400];
  static int k;
  char *p = o[k++ & 7];
  snprintf(p, 400, "%s/%s", W, rel);
  return p;
}
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
#define DO(v, x) const char *v = R(x)
static long op(const char *rel, int fl) {  // 开一下（成了关掉）
  int fd = open(J(rel), fl, 0644);
  if (fd < 0) return -1;
  close(fd);
  return 0;
}
static long op_abs(const char *path, int fl) {  // 同上，绝对路径（系统自带的那几个）；建成了的删掉
  int fd = open(path, fl, 0644);
  if (fd < 0) return -1;
  close(fd);
  if (fl & O_CREAT) unlink(path);
  return 0;
}
static void mk(const char *rel, int mode, uid_t u, gid_t g) {
  close(open(J(rel), O_CREAT | O_WRONLY, 0600));
  if (chown(J(rel), u, g) || chmod(J(rel), mode)) printf("mk %s: %s\n", rel, strerror(errno));
}
static void mkd(const char *rel, int mode, uid_t u, gid_t g) {
  mkdir(J(rel), 0700);
  if (chown(J(rel), u, g) || chmod(J(rel), mode)) printf("mkd %s: %s\n", rel, strerror(errno));
}
static void mks(const char *rel, int mode, const char *body) {  // 一个小脚本
  int fd = open(J(rel), O_CREAT | O_WRONLY | O_TRUNC, 0700);
  if (fd >= 0) {
    if (write(fd, body, strlen(body)) < 0) {
    }
    close(fd);
  }
  chmod(J(rel), mode);
}
static const char *run(const char *rel) {  // fork + exec，回退出码或者 exec 的错（轮着用几块，一个 printf 里能调好几次）
  static char bs[8][64];
  static int bk;
  char *b = bs[bk++ & 7];
  int p[2];
  if (pipe2(p, O_CLOEXEC)) return "pipe";
  pid_t k = fork();
  if (k == 0) {
    char *av[] = {(char *)J(rel), NULL};
    execv(J(rel), av);
    int e = errno;
    if (write(p[1], &e, sizeof e) < 0) {
    }
    _exit(127);
  }
  close(p[1]);
  int e = 0, st = 0;
  ssize_t n = read(p[0], &e, sizeof e);
  close(p[0]);
  waitpid(k, &st, 0);
  if (n == sizeof e) snprintf(b, 64, "%s", strerror(e));
  else snprintf(b, 64, "exit %d", WEXITSTATUS(st));
  return b;
}
static int child(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    alarm(30);
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}
static void as(uid_t u, gid_t g, int ngr, const gid_t *gr) {
  if (setgroups(ngr, gr) || setresgid(g, g, g) || setresuid(u, u, u)) printf("as %u: %s\n", u, strerror(errno));
}

// 降了权的（1000:1000，附加组 2000）
static void s_user(void) {
  gid_t gr[1] = {2000};
  as(1000, 1000, 1, gr);
  DO(a1, op("r600", O_RDONLY));
  DO(a2, op("r644", O_RDONLY));
  DO(a3, op("r644", O_WRONLY));
  DO(a4, op("r644", O_RDONLY | O_TRUNC));
  DO(a5, op("r000", O_RDONLY));
  printf("P1 读 root 的 0600=%s 0644 读=%s 写=%s 带 O_TRUNC=%s 0000=%s\n", a1, a2, a3, a4, a5);
  DO(b1, access(J("r644"), R_OK));
  DO(b2, access(J("r644"), W_OK));
  DO(b3, access(J("r600"), F_OK));
  DO(b4, access(J("x755"), X_OK));
  DO(b5, access(J("r644"), X_OK));
  printf("P1 access：0644 R=%s W=%s 0600 F=%s 0755 X=%s 0644 X=%s\n", b1, b2, b3, b4, b5);
  // 属主 / 属组那三位优先
  DO(c1, op("own044", O_RDONLY));
  DO(c2, op("grp604", O_RDONLY));
  DO(c3, op("grp640", O_RDONLY));
  DO(c4, op("sup640", O_RDONLY));
  DO(c5, op("grp640", O_WRONLY));
  printf("P2 自己的 0044=%s 自己组的 0604=%s 自己组的 0640 读=%s 附加组的 0640=%s 写=%s\n", c1, c2, c3, c4, c5);
  // 目录：没有 x 进不去、没有 r 列不了、没有 w 建不了
  struct stat st;
  DO(d1, stat(J("d700/f"), &st));
  DO(d2, op("d700/f", O_RDONLY));
  DO(d3, op("d700", O_RDONLY | O_DIRECTORY));
  DO(d4, op("d711/f", O_RDONLY));
  DO(d5, op("d711", O_RDONLY | O_DIRECTORY));
  DO(d6, chdir(J("d700")));
  DO(d7, chdir(J("d711")));
  if (chdir("/")) {
  }
  printf("P3 0700 的目录：stat 里面的=%s 开里面的=%s 列它=%s；0711 的：开里面的=%s 列它=%s；chdir 0700=%s 0711=%s\n", d1, d2, d3, d4, d5, d6, d7);
  DO(e1, op("d755/new", O_CREAT | O_WRONLY));
  DO(e2, mkdir(J("d755/nd"), 0755));
  DO(e3, unlink(J("d755/f")));
  DO(e4, rename(J("d755/f"), J("mine/f")));
  DO(e5, symlink("x", J("d755/sl")));
  DO(e6, op("mine/new", O_CREAT | O_WRONLY));
  DO(e7, mkfifo(J("d755/fifo"), 0644));
  printf("P4 别人的 0755 目录里：建=%s mkdir=%s 删=%s 改名出来=%s 符号链接=%s mkfifo=%s；自己的目录里建=%s\n", e1, e2, e3, e4, e5, e7, e6);
  // 粘滞位
  close(open(J("st/mine"), O_CREAT | O_WRONLY, 0644));
  DO(f1, unlink(J("st/root")));
  DO(f2, rename(J("st/root"), J("st/x")));
  DO(f3, unlink(J("st/mine")));
  DO(f4, unlink(J("st/other")));
  DO(f5, rename(J("st/mine2"), J("st/root")));
  printf("P5 粘滞位目录：删 root 的=%s 改它的名=%s 删自己的=%s 删 1001 的=%s 改名盖住 root 的=%s\n", f1, f2, f3, f4, f5);
  // 执行
  const char *x1 = run("x755"), *x2 = run("r644"), *x3 = run("x700"), *x4 = run("mine644");
  printf("P6 执行：0755 的=%s 0644 的=%s root 的 0700=%s 自己的 0644=%s\n", x1, x2, x3, x4);
  // 别人的文件：utimes / truncate / chmod
  DO(g1, utimes(J("r644"), NULL));
  struct timeval tv[2] = {{1000, 0}, {1000, 0}};
  DO(g2, utimes(J("r644"), tv));
  DO(g3, utimes(J("w666"), NULL));
  DO(g4, utimes(J("w666"), tv));
  DO(g5, truncate(J("r644"), 0));
  DO(g6, truncate(J("w666"), 0));
  printf("P7 别人的 0644：utimes(NULL)=%s 给时刻=%s；别人的 0666：utimes(NULL)=%s 给时刻=%s；truncate 0644=%s 0666=%s\n", g1, g2, g3, g4, g5, g6);
  // 写一下自己的 setuid 文件：setuid 位没了
  int fd = open(J("suid"), O_WRONLY);
  if (fd >= 0) {
    if (write(fd, "x", 1) < 0) {
    }
    close(fd);
  }
  stat(J("suid"), &st);
  printf("P8 自己写自己的 04755=%04o\n", st.st_mode & 07777);
  // 系统自带的、谁都没建过的：真 Linux 上是 root 解出来的、归 root。此前实现谁问都答「是你的」—— 1000 照样读 /etc/shadow、列 /root
  struct stat ps;
  const int pst = stat("/etc/passwd", &ps);
  DO(sys1, op_abs("/etc/passwd", O_RDONLY));
  DO(sys2, op_abs("/etc/passwd", O_WRONLY));
  DO(sys3, op_abs("/etc/shadow", O_RDONLY));
  DO(sys4, op_abs("/root", O_RDONLY | O_DIRECTORY));
  DO(sys5, op_abs("/etc/leanroot-perm-probe", O_WRONLY | O_CREAT | O_EXCL));
  if (pst == 0) printf("P9 系统自带的：/etc/passwd 属主=%u:%u 读=%s 写=%s；/etc/shadow 读=%s；列 /root=%s；在 /etc 里建=%s\n", (unsigned)ps.st_uid, (unsigned)ps.st_gid, sys1, sys2, sys3, sys4, sys5);
  else printf("P9 stat /etc/passwd: %s\n", strerror(errno));
}
// root：CAP_DAC_OVERRIDE；fsuid；access 照真 uid
static void s_root(void) {
  DO(a1, op("r000", O_RDWR));
  const char *x1 = run("r644"), *x2 = run("x100");
  printf("R1 root：开 0000 读写=%s 执行 0644=%s 执行 0100=%s\n", a1, x1, x2);
  setfsuid(1000);
  DO(b1, op("r600", O_RDONLY));
  DO(b2, op("grp640", O_RDONLY));
  setfsuid(0);
  DO(b3, op("r600", O_RDONLY));
  printf("R2 fsuid 换成 1000：读 root 的 0600=%s 读 0640（组 1000，fsgid 还是 0）=%s 换回来=%s\n", b1, b2, b3);
  // 只换有效 uid：access 照真的那个
  if (setresuid(0, 1000, 0)) printf("seteuid: %s\n", strerror(errno));
  DO(c1, access(J("r600"), R_OK));
  DO(c2, op("r600", O_RDONLY));
  DO(c3, syscall(SYS_faccessat2, AT_FDCWD, J("r600"), R_OK, AT_EACCESS));
  if (setresuid(0, 0, 0)) printf("back: %s\n", strerror(errno));
  printf("R3 有效 uid 1000、真的 0：access=%s open=%s faccessat2(AT_EACCESS)=%s\n", c1, c2, c3);
  int fd = open(J("rsuid"), O_WRONLY);
  if (fd >= 0) {
    if (write(fd, "x", 1) < 0) {
    }
    close(fd);
  }
  struct stat st;
  stat(J("rsuid"), &st);
  printf("R4 root 写 04755=%04o\n", st.st_mode & 07777);
}
// kill：别人的进程 EPERM
static void s_kill(void) {
  int pp[2];
  if (pipe(pp)) return;
  pid_t r = fork();
  if (r == 0) {  // root 的那个
    close(pp[0]);
    pause();
    _exit(0);
  }
  pid_t m = fork();
  if (m == 0) {  // 1000 的那个
    as(1000, 1000, 0, NULL);
    pause();
    _exit(0);
  }
  pid_t o = fork();
  if (o == 0) {  // 1001 的那个，真 uid 1001、有效 0 不行 —— 只有 1001
    as(1001, 1001, 0, NULL);
    pause();
    _exit(0);
  }
  usleep(100000);
  pid_t k = fork();
  if (k == 0) {
    as(1000, 1000, 0, NULL);
    DO(a, kill(r, 0));
    DO(b, kill(r, SIGTERM));
    DO(c, kill(m, 0));
    DO(d, kill(o, SIGTERM));
    DO(e, kill(m, SIGTERM));
    printf("K1 1000 给 root 的：探=%s 发=%s；给自己的探=%s；给 1001 的=%s；给自己的发=%s\n", a, b, c, d, e);
    fflush(stdout);
    _exit(0);
  }
  waitpid(k, NULL, 0);
  kill(r, SIGKILL);
  kill(o, SIGKILL);
  kill(m, SIGKILL);
  waitpid(r, NULL, 0);
  waitpid(o, NULL, 0);
  waitpid(m, NULL, 0);
}
// no_new_privs
static void s_nnp(void) {
  as(1000, 1000, 0, NULL);
  struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
  struct sock_fprog p = {1, f};
  int g0 = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
  DO(a, syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p));
  DO(a2, prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p));
  DO(b, prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
  int g1 = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
  DO(c, syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p));
  DO(d, prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0));
  printf("N1 降了权：一开始 no_new_privs=%d 装过滤器=%s prctl 装=%s 设上=%s 之后=%d 再装=%s 清掉=%s\n", g0, a, a2, b, g1, c, d);
}
static void s_nnp_root(void) {
  struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
  struct sock_fprog p = {1, f};
  int g0 = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
  DO(a, syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p));
  printf("N2 root：一开始 no_new_privs=%d 装过滤器=%s\n", g0, a);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  snprintf(W, sizeof W, "%s", argv[1]);
  umask(022);
  if (mkdir(W, 0755)) {
    perror("mkdir");
    return 1;
  }
  mk("r600", 0600, 0, 0);
  mk("r644", 0644, 0, 0);
  mk("r000", 0000, 0, 0);
  mk("w666", 0666, 0, 0);
  mk("own044", 0044, 1000, 1000);
  mk("grp604", 0604, 0, 1000);
  mk("grp640", 0640, 0, 1000);
  mk("sup640", 0640, 0, 2000);
  mks("x755", 0755, "#!/bin/sh\nexit 3\n");
  mks("x700", 0700, "#!/bin/sh\nexit 4\n");
  mks("x100", 0100, "#!/bin/sh\nexit 5\n");
  mks("mine644", 0644, "#!/bin/sh\nexit 6\n");
  if (chown(J("mine644"), 1000, 1000)) printf("chown mine644: %s\n", strerror(errno));
  mk("suid", 04755, 1000, 1000);
  mk("rsuid", 04755, 0, 0);
  mkd("d700", 0700, 0, 0);
  mkd("d711", 0711, 0, 0);
  mkd("d755", 0755, 0, 0);
  mkd("mine", 0755, 1000, 1000);
  mkd("st", 01777, 0, 0);
  mk("d700/f", 0644, 0, 0);
  mk("d711/f", 0644, 0, 0);
  mk("d755/f", 0644, 0, 0);
  mk("st/root", 0644, 0, 0);
  mk("st/other", 0666, 1001, 1001);
  mk("st/mine2", 0644, 1000, 1000);
  void (*steps[])(void) = {s_user, s_root, s_kill, s_nnp, s_nnp_root};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  return 0;
}

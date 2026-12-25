// 扩展属性：user.* 的设、读、列、删（路径的、l 的、f 的）；只问大小、缓冲区不够 ERANGE；XATTR_CREATE /
// XATTR_REPLACE；不认得的名字空间 EOPNOTSUPP、空名字 ERANGE；符号链接、FIFO 上的 user.* 不许；trusted.* 只有 root 看得见、设得了；
// 列表里看不见我们自己存的东西（属主、映射过去的那些 —— 在宿主上用 user.leanroot.* 存）。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案（这一份要最外面那一层的 root：trusted.* 看的是它）。
// 降了权的那几格：自己的东西放在 /tmp/xaw.<pid>/（0777）。用法：xattr <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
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
// 列表（排好序、只打 user. / trusted. / security. 开头的）
static void lst(const char *tag, const char *rel, int follow) {
  char l[4096], *names[64];
  ssize_t n = follow ? listxattr(J(rel), l, sizeof l) : llistxattr(J(rel), l, sizeof l);
  if (n < 0) {
    printf("%s %s list %s\n", tag, rel, strerror(errno));
    return;
  }
  int k = 0;
  for (ssize_t i = 0; i < n && k < 64; i += (ssize_t)strlen(l + i) + 1)
    if (!strncmp(l + i, "user.", 5) || !strncmp(l + i, "trusted.", 8) || !strncmp(l + i, "security.", 9)) names[k++] = l + i;
  for (int i = 1; i < k; i++)
    for (int j = i; j > 0 && strcmp(names[j - 1], names[j]) > 0; j--) {
      char *x = names[j];
      names[j] = names[j - 1];
      names[j - 1] = x;
    }
  printf("%s %s list", tag, rel);
  for (int i = 0; i < k; i++) printf(" %s", names[i]);
  printf("\n");
}
static void get(const char *tag, const char *rel, const char *name) {
  char v[256];
  ssize_t n = getxattr(J(rel), name, v, sizeof v - 1);
  if (n < 0) printf("%s %s %s %s\n", tag, rel, name, strerror(errno));
  else {
    v[n] = 0;
    printf("%s %s %s =%s\n", tag, rel, name, v);
  }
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

static void s1(void) {  // 普通文件、目录：设、读、列、只问大小、不够大、CREATE / REPLACE、删
  close(open(J("f"), O_CREAT | O_WRONLY, 0666));
  chmod(J("f"), 0666);
  mkdir(J("d"), 0777);
  chmod(J("d"), 0777);
  DO(a, setxattr(J("f"), "user.a", "1", 1, 0));
  DO(b, setxattr(J("f"), "user.b", "two", 3, 0));
  DO(c, setxattr(J("d"), "user.dir", "x", 1, 0));
  printf("1 set %s %s %s\n", a, b, c);
  lst("1", "f", 1);
  lst("1", "d", 1);
  get("1", "f", "user.b");
  printf("1 size %zd\n", getxattr(J("f"), "user.b", NULL, 0));
  char small[2];
  DO(d, getxattr(J("f"), "user.b", small, sizeof small));
  char l[4];
  DO(e, listxattr(J("f"), l, sizeof l));
  printf("1 small-get %s small-list %s list-size %zd\n", d, e, listxattr(J("f"), NULL, 0) >= 14 ? (ssize_t)14 : (ssize_t)-1);
  DO(g, setxattr(J("f"), "user.a", "3", 1, XATTR_CREATE));
  DO(h, setxattr(J("f"), "user.zz", "3", 1, XATTR_REPLACE));
  DO(i, setxattr(J("f"), "user.a", "33", 2, XATTR_REPLACE));
  DO(j, setxattr(J("f"), "user.a", "1", 1, 4));
  printf("1 create-existing %s replace-missing %s replace %s bad-flag %s\n", g, h, i, j);
  get("1", "f", "user.a");
  DO(k, removexattr(J("f"), "user.b"));
  DO(m, removexattr(J("f"), "user.b"));
  printf("1 remove %s again %s\n", k, m);
  get("1", "f", "user.b");
  lst("1", "f", 1);
}
static void s2(void) {  // 名字：不认得的名字空间、空的、太长的
  char longn[300];
  memset(longn, 'x', sizeof longn - 1);
  memcpy(longn, "user.", 5);
  longn[sizeof longn - 1] = 0;
  DO(a, setxattr(J("f"), "foo.bar", "1", 1, 0));
  DO(b, getxattr(J("f"), "foo.bar", NULL, 0));
  DO(c, setxattr(J("f"), "", "1", 1, 0));
  DO(d, setxattr(J("f"), longn, "1", 1, 0));
  DO(e, getxattr(J("f"), "user.nope", NULL, 0));
  printf("2 bad-ns %s %s empty %s long %s missing %s\n", a, b, c, d, e);
}
static void s3(void) {  // 符号链接、FIFO 上的 user.*：设 EPERM、读 ENODATA；跟着链接的那一个设在目标上
  symlink("f", J("l"));
  mkfifo(J("p"), 0666);
  DO(a, lsetxattr(J("l"), "user.l", "1", 1, 0));
  DO(b, lgetxattr(J("l"), "user.a", NULL, 0));
  DO(c, setxattr(J("p"), "user.p", "1", 1, 0));
  DO(d, setxattr(J("l"), "user.via", "v", 1, 0));
  printf("3 lset-link %s lget-link %s set-fifo %s set-via-link %s\n", a, b, c, d);
  get("3", "f", "user.via");
  lst("3", "l", 0);
}
static void s4(void) {  // 描述符上的
  int fd = open(J("f"), O_RDONLY);
  DO(a, fsetxattr(fd, "user.fd", "f", 1, 0));
  char v[16];
  ssize_t n = fgetxattr(fd, "user.fd", v, sizeof v);
  char l[512];
  ssize_t ln = flistxattr(fd, l, sizeof l);
  DO(b, fremovexattr(fd, "user.fd"));
  printf("4 fset %s fget %zd flist %s fremove %s\n", a, n, ln > 0 ? "ok" : strerror(errno), b);
  close(fd);
}
static void s5(void) {  // trusted.*：root 设得了、看得见
  DO(a, setxattr(J("f"), "trusted.t", "secret", 6, 0));
  printf("5 set-trusted %s\n", a);
  get("5", "f", "trusted.t");
  lst("5", "f", 1);
}
static void s5u(void) {  // 降了权的：看不见 trusted.*、设不了
  if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) printf("as: %s\n", strerror(errno));
  get("5u", "f", "trusted.t");
  lst("5u", "f", 1);
  DO(a, setxattr(J("f"), "trusted.u", "1", 1, 0));
  DO(b, removexattr(J("f"), "trusted.t"));
  printf("5u set-trusted %s remove-trusted %s\n", a, b);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  snprintf(W, sizeof W, "/tmp/xaw.%d", (int)getpid());
  if (mkdir(W, 0777) || chmod(W, 0777)) {
    perror("mkdir W");
    return 1;
  }
  void (*steps[])(void) = {s1, s2, s3, s4, s5, s5u};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  unlink(J("f"));
  unlink(J("l"));
  unlink(J("p"));
  rmdir(J("d"));
  rmdir(W);
  return 0;
}

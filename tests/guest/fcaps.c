// 文件能力：setcap 那一个扩展属性（security.capability）—— 设、读、列、删；谁能设（CAP_SETFCAP）；
// 普通用户 exec 带能力的程序拿到那几样（带 effective 的生效、不带的只进 permitted）；要的不在限定集里又带 effective 的 exec 不了；
// nosuid 的挂载上不算；chown 之后它没了；用户命名空间里设的记成那一层的 root（v3），外面读到的是 v3、外面的人 exec 不算。
// 判据不抄数：同一个二进制在宿主上真 root（满能力的那一层）跑一趟当标准答案。降了权的那几格：自己放在 /tmp/fcapw.<pid>/（0777）。
// 用法：fcaps <基目录>（得还不存在）；fcaps --show <标签>：被 exec 的那一头，打印自己的能力
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

struct chdr {
  uint32_t version;
  int pid;
};
struct cdata {
  uint32_t eff, prm, inh;
};
#define BIT(c) (1ull << (c))
enum { C_CHOWN = 0, C_KILL = 5, C_BIND = 10, C_RAW = 13 };
static char W[256], SELF[300], X[300];
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
#define DO(v, x) const char *v = R(x)
static void show(const char *tag) {
  struct chdr h = {0x20080522u, 0};
  struct cdata d[2];
  memset(d, 0, sizeof d);
  syscall(SYS_capget, &h, d);
  printf("%s uid=%d eff=%llx prm=%llx\n", tag, (int)geteuid(), (unsigned long long)(d[0].eff | (uint64_t)d[1].eff << 32),
         (unsigned long long)(d[0].prm | (uint64_t)d[1].prm << 32));
}
static void run(const char *tag, const char *prog) {  // 孩子 exec prog --show tag
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) {
    execl(prog, prog, "--show", tag, (char *)NULL);
    printf("%s exec %s\n", tag, strerror(errno));
    fflush(stdout);
    _exit(1);
  }
  waitpid(p, NULL, 0);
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
static void as1000(void) {
  if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) printf("as: %s\n", strerror(errno));
}
// security.capability 的值：v2（20 字节）/ v3（24 字节，带 rootid）
static size_t mk(unsigned char *b, int rev, int eff, uint64_t prm, uint64_t inh, uint32_t rootid) {
  uint32_t w[6] = {(uint32_t)(rev << 24) | (eff ? 1u : 0u), (uint32_t)prm, (uint32_t)inh, (uint32_t)(prm >> 32), (uint32_t)(inh >> 32), rootid};
  memcpy(b, w, 24);
  return rev == 3 ? 24 : rev == 2 ? 20 : 12;
}
static void hex(const char *tag, const char *path) {
  unsigned char b[64];
  ssize_t n = getxattr(path, "security.capability", b, sizeof b);
  if (n < 0) {
    printf("%s get %s\n", tag, strerror(errno));
    return;
  }
  printf("%s get %zd", tag, n);
  for (ssize_t i = 0; i < n; i += 4) {
    uint32_t v;
    memcpy(&v, b + i, 4);
    printf(" %x", v);
  }
  printf("\n");
}
static void listed(const char *tag, const char *path) {
  char l[4096];
  ssize_t n = listxattr(path, l, sizeof l);
  int has = 0;
  for (ssize_t i = 0; i < n; i += (ssize_t)strlen(l + i) + 1) has |= !strcmp(l + i, "security.capability");
  printf("%s list %s cap=%d\n", tag, n < 0 ? strerror(errno) : "ok", has);
}
static void cp(const char *from, const char *to) {
  int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
  char buf[65536];
  ssize_t k;
  while (in >= 0 && out >= 0 && (k = read(in, buf, sizeof buf)) > 0)
    if (write(out, buf, (size_t)k) != k) break;
  close(in);
  close(out);
  chmod(to, 0755);
}

static void s1(void) {  // root 设一份带 effective 的：读、列；普通用户 exec 拿到那几样
  unsigned char b[24];
  size_t n = mk(b, 2, 1, BIT(C_BIND) | BIT(C_CHOWN), 0, 0);
  DO(a, setxattr(X, "security.capability", b, n, 0));
  printf("1 set %s\n", a);
  hex("1", X);
  listed("1", X);
}
static void s1u(void) {
  as1000();
  run("1u", X);
  run("1u-plain", SELF);  // 没带能力的那一份：什么都没有
}
static void s2(void) {  // 不带 effective：进 permitted，不生效
  unsigned char b[24];
  size_t n = mk(b, 2, 0, BIT(C_BIND), 0, 0);
  DO(a, setxattr(X, "security.capability", b, n, 0));
  printf("2 set %s\n", a);
  as1000();
  run("2u", X);
}
static void s3(void) {  // root exec：照旧什么都有（文件能力不减）
  run("3root", X);
}
static void s4(void) {  // 普通用户设不了、删不了；坏的头 EINVAL；v1 的头
  unsigned char b[24];
  size_t n = mk(b, 2, 1, BIT(C_KILL), 0, 0);
  DO(e, setxattr(X, "security.capability", b, 7, 0));
  DO(f, setxattr(X, "security.capability", b, 12, 0));
  printf("4 short %s v2-as-12 %s\n", e, f);
  mk(b, 1, 1, BIT(C_KILL), 0, 0);
  DO(g, setxattr(X, "security.capability", b, 12, 0));
  printf("4 v1 %s\n", g);
  hex("4v1", X);
  mk(b, 2, 1, BIT(C_BIND), 0, 0);
  setxattr(X, "security.capability", b, 20, 0);
  as1000();
  DO(a, setxattr(X, "security.capability", b, n, 0));
  DO(c, removexattr(X, "security.capability"));
  printf("4u set %s remove %s\n", a, c);
  hex("4u", X);
}
static void s5(void) {  // 要的不在限定集里、又带 effective：exec 不了
  prctl(PR_CAPBSET_DROP, C_BIND, 0, 0, 0);
  as1000();
  run("5u", X);
}
static void s6(void) {  // nosuid 的挂载上：不算
  char m[300];
  snprintf(m, sizeof m, "%s/m", W);
  DO(a, mount(W, m, NULL, MS_BIND, NULL));
  DO(b, mount(NULL, m, NULL, MS_REMOUNT | MS_BIND | MS_NOSUID, NULL));
  printf("6 bind %s nosuid %s\n", a, b);
  char via[400];
  snprintf(via, sizeof via, "%s/capx", m);
  pid_t p = fork();
  if (p == 0) {
    as1000();
    run("6u", via);
    _exit(0);
  }
  waitpid(p, NULL, 0);
  umount(m);
}
static void s7(void) {  // 删掉、再设、chown 之后没了
  DO(a, removexattr(X, "security.capability"));
  hex("7", X);
  unsigned char b[24];
  size_t n = mk(b, 2, 1, BIT(C_BIND), 0, 0);
  setxattr(X, "security.capability", b, n, 0);
  DO(c, chown(X, 0, 0));
  printf("7 remove %s chown %s\n", a, c);
  hex("7c", X);
}
static void s8(void) {  // 用户命名空间里设：记成那一层的 root（v3、rootid = 外面的 1000）；里面读是 v2，外面读是 v3；外面的人 exec 不算
  unsigned char b[24];
  chown(X, 1000, 1000);
  int pp[2], qq[2];
  if (pipe(pp) || pipe(qq)) return;
  pid_t c = fork();
  if (c == 0) {
    char x = 0;
    DO(u, unshare(CLONE_NEWUSER));
    if (write(pp[1], &x, 1) != 1 || read(qq[0], &x, 1) != 1) _exit(1);
    size_t n = mk(b, 2, 1, BIT(C_BIND), 0, 0);
    DO(a, setxattr(X, "security.capability", b, n, 0));
    printf("8in unshare %s set %s uid=%d\n", u, a, (int)geteuid());
    hex("8in", X);
    run("8in-exec", X);
    fflush(stdout);
    _exit(0);
  }
  char x;
  if (read(pp[0], &x, 1) != 1) return;
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/uid_map", (int)c);
  int fd = open(p, O_WRONLY);
  if (fd < 0 || write(fd, "0 1000 1\n", 9) < 0) printf("8 uid_map %s\n", strerror(errno));
  close(fd);
  snprintf(p, sizeof p, "/proc/%d/setgroups", (int)c);
  fd = open(p, O_WRONLY);
  if (fd < 0 || write(fd, "deny", 4) < 0) printf("8 setgroups %s\n", strerror(errno));
  close(fd);
  snprintf(p, sizeof p, "/proc/%d/gid_map", (int)c);
  fd = open(p, O_WRONLY);
  if (fd < 0 || write(fd, "0 1000 1\n", 9) < 0) printf("8 gid_map %s\n", strerror(errno));
  close(fd);
  if (write(qq[1], &x, 1) != 1) return;
  waitpid(c, NULL, 0);
  hex("8out", X);
  pid_t d = fork();
  if (d == 0) {
    as1000();
    run("8out-exec", X);
    _exit(0);
  }
  waitpid(d, NULL, 0);
}

// 宿主这一层的 root 缺几位（容器里的 root 常没有 CAP_SYS_RESOURCE）：先进一层新的用户命名空间（0..65535 原样映射、私有的挂载命名空间、
// 自己的 UTS）再跑 —— 里面的 root 是满的，跟模拟实现（一开始就是满的、不走这里）比的才是同一件事。孩子接着往下跑，这一头等它
static void full_root(void) {
  int full = 1;
  for (int c = 0; c <= 40; c++)
    if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) != 1) full = 0;
  if (full || geteuid() != 0) return;
  int pp[2], qq[2];
  if (pipe(pp) || pipe(qq)) return;
  fflush(stdout);
  pid_t c = fork();
  if (c == 0) {
    char x = 0;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS) || write(pp[1], &x, 1) != 1 || read(qq[0], &x, 1) != 1) _exit(97);
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    if (setresgid(0, 0, 0) || setresuid(0, 0, 0)) _exit(98);
    return;
  }
  char x;
  if (read(pp[0], &x, 1) != 1) _exit(99);
  const char *files[2] = {"uid_map", "gid_map"};
  for (int i = 0; i < 2; i++) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", (int)c, files[i]);
    int fd = open(p, O_WRONLY);
    if (fd < 0 || write(fd, "0 0 65536\n", 10) != 10) _exit(99);
    close(fd);
  }
  if (write(qq[1], &x, 1) != 1) _exit(99);
  int st = 0;
  waitpid(c, &st, 0);
  _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 1);
}
static const char *has_caps(const char *p) {  // 文件能力还在不在
  return getxattr(p, "security.capability", NULL, 0) >= 0 ? "还在" : strerror(errno);
}
static void s9(void) {  // 写了就没了（谁写都去掉 —— 内核 file_remove_privs；写 0 个字节不算）、O_TRUNC 开、truncate 也去掉；只读开着读、光带着写开不算
  char y[300];
  snprintf(y, sizeof y, "%s/w", W);
  int fd = open(y, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  if (write(fd, "abc", 3) != 3) printf("9 write: %s\n", strerror(errno));
  close(fd);
  unsigned char b[24];
  size_t n = mk(b, 2, 1, BIT(C_BIND), 0, 0);
  setxattr(y, "security.capability", b, n, 0);
  char c;
  fd = open(y, O_RDONLY);
  if (read(fd, &c, 1) != 1) printf("9 read: %s\n", strerror(errno));
  close(fd);
  printf("9 只读开着读了：%s\n", has_caps(y));
  fd = open(y, O_WRONLY | O_APPEND);
  printf("9 带着写开：%s\n", has_caps(y));
  if (write(fd, "", 0) != 0) printf("9 write0: %s\n", strerror(errno));
  printf("9 写 0 个字节：%s\n", has_caps(y));
  if (write(fd, "x", 1) != 1) printf("9 write1: %s\n", strerror(errno));
  printf("9 写 1 个字节：%s\n", has_caps(y));
  close(fd);
  setxattr(y, "security.capability", b, n, 0);
  close(open(y, O_WRONLY | O_TRUNC));
  printf("9 O_TRUNC 开：%s\n", has_caps(y));
  setxattr(y, "security.capability", b, n, 0);
  printf("9 再设上：%s\n", has_caps(y));  // 一行一个（printf 的参数谁先算没规定）
  printf("9 truncate=%s\n", truncate(y, 1) ? strerror(errno) : "ok");
  printf("9 truncate 之后：%s\n", has_caps(y));
  unlink(y);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc >= 3 && !strcmp(argv[1], "--show")) {
    show(argv[2]);
    return 0;
  }
  if (argc < 2) return 2;
  full_root();
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  snprintf(W, sizeof W, "/tmp/fcapw.%d", (int)getpid());
  snprintf(SELF, sizeof SELF, "%s/plain", W);
  snprintf(X, sizeof X, "%s/capx", W);
  char m[300];
  snprintf(m, sizeof m, "%s/m", W);
  if (mkdir(W, 0777) || chmod(W, 0777) || mkdir(m, 0755)) {
    perror("mkdir W");
    return 1;
  }
  cp("/proc/self/exe", SELF);
  cp("/proc/self/exe", X);
  void (*steps[])(void) = {s1, s1u, s2, s3, s4, s5, s6, s7, s8, s9};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  unlink(SELF);
  unlink(X);
  rmdir(m);
  rmdir(W);
  return 0;
}

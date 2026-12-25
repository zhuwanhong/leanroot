// 文件的属主：chown 了的、新建的记得住（谁建的归谁、setgid 目录底下跟目录的组）、stat / lstat / fstat 报它；
// 降了权的 chown / chgrp / chmod 照属主判（别人的文件 EPERM、组不在的 EPERM、setgid 位悄悄去掉）；chown 之后 setuid / setgid 位去掉；
// 符号链接、FIFO、套接字也算；改名、硬链接照旧是同一个属主；用户命名空间里翻不出来的报 65534。
// 判据不抄数：同一个二进制在宿主上真 root（满能力的那一层）跑一趟当标准答案。只碰自己建的文件（没建过的那些两边本来就不一样：
// 模拟那边「没记过的是你的」）。降了权的那几格要进得去：自己的东西放在 /tmp/ownw.<pid>/（0777）。
// 用法：own <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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
// 属主、属组、权限位（lstat：不跟链接）
static void own(const char *tag, const char *rel, int follow) {
  struct stat st;
  int r = follow ? stat(J(rel), &st) : lstat(J(rel), &st);
  if (r) printf("%s %s %s\n", tag, rel, strerror(errno));
  else printf("%s %s %u:%u %04o\n", tag, rel, st.st_uid, st.st_gid, st.st_mode & 07777);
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
static void as(uid_t u, gid_t g) {
  if (setgroups(0, NULL) || setresgid(g, g, g) || setresuid(u, u, u)) printf("as %u: %s\n", u, strerror(errno));
}

static void s1(void) {  // root 建的归 root；chown 了记得住；降了权的看见的是记下的，不是「自己的」
  close(open(J("f"), O_CREAT | O_WRONLY, 0644));
  close(open(J("g"), O_CREAT | O_WRONLY, 0644));
  own("1", "f", 1);
  DO(a, chown(J("f"), 1000, 1000));
  printf("1 chown %s\n", a);
  own("1", "f", 1);
  own("1", "g", 1);
}
static void s1u(void) {
  as(1000, 1000);
  own("1u", "f", 1);
  own("1u", "g", 1);
  DO(a, chown(J("g"), 1000, -1));
  DO(b, chown(J("f"), 2000, -1));
  DO(c, chown(J("f"), 1000, -1));
  DO(d, chown(J("f"), -1, 1000));
  DO(e, chown(J("f"), -1, 50));
  DO(f, chown(J("f"), -1, -1));
  DO(g, chown(J("g"), -1, -1));
  printf("1u chown-other %s give-away %s self %s chgrp-own %s chgrp-not-in %s noop %s noop-other %s\n", a, b, c, d, e, f, g);
}
static void s1g(void) {  // 在那个组里（附加组）：chgrp 到它行
  gid_t gs[1] = {50};
  if (setgroups(1, gs) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) printf("1g as: %s\n", strerror(errno));
  DO(a, chown(J("f"), -1, 50));
  printf("1g chgrp-in %s\n", a);
  own("1g", "f", 1);
}
static void s2(void) {  // 降了权的建的东西归它：文件、目录、符号链接、FIFO、套接字、mknod 的 FIFO
  as(1000, 1000);
  close(open(J("u-f"), O_CREAT | O_EXCL | O_WRONLY, 0644));
  DO(a, mkdir(J("u-d"), 0755));
  DO(b, symlink("u-f", J("u-l")));
  DO(c, mkfifo(J("u-p"), 0644));
  DO(d, mknod(J("u-n"), S_IFIFO | 0600, 0));
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un sa = {.sun_family = AF_UNIX};
  snprintf(sa.sun_path, sizeof sa.sun_path, "%s", J("u-s"));
  DO(e, bind(s, (struct sockaddr *)&sa, sizeof sa));
  close(s);
  printf("2 mkdir %s symlink %s mkfifo %s mknod %s bind %s\n", a, b, c, d, e);
  own("2", "u-f", 0);
  own("2", "u-d", 0);
  own("2", "u-l", 0);
  own("2", "u-p", 0);
  own("2", "u-n", 0);
  own("2", "u-s", 0);
  int fd = open(J("u-o"), O_CREAT | O_WRONLY, 0600);
  struct stat st;
  fstat(fd, &st);
  printf("2 fstat-new %u:%u\n", st.st_uid, st.st_gid);
  close(fd);
}
static void s3(void) {  // setgid 目录：底下新建的跟目录的组；新建的目录也带 setgid
  DO(a, mkdir(J("sg"), 0777));
  DO(b, chown(J("sg"), 0, 77));
  DO(c, chmod(J("sg"), 02777));
  printf("3 %s %s %s\n", a, b, c);
  own("3", "sg", 1);
}
static void s3u(void) {
  as(1000, 1000);
  close(open(J("sg/x"), O_CREAT | O_WRONLY, 0644));
  DO(a, mkdir(J("sg/y"), 0755));
  printf("3u mkdir %s\n", a);
  own("3u", "sg/x", 1);
  own("3u", "sg/y", 1);
  // 不在那个组里的人 chmod g+s 自己的文件：setgid 位悄悄去掉（不报错）
  DO(b, chmod(J("sg/x"), 02755));
  printf("3u chmod-sgid %s\n", b);
  own("3u", "sg/x", 1);
}
static void s4(void) {  // chown 之后 setuid / setgid 位去掉（root 也一样；目录不动）
  close(open(J("su"), O_CREAT | O_WRONLY, 0755));
  close(open(J("sg2"), O_CREAT | O_WRONLY, 0755));
  chmod(J("su"), 06755);
  chmod(J("sg2"), 02745);  // setgid、没有组执行位：root 改属主不去掉它（在不在组里看能力）
  own("4", "su", 1);
  DO(a, chown(J("su"), -1, -1));
  DO(b, chown(J("sg2"), 0, 0));
  printf("4 chown %s %s\n", a, b);
  own("4", "su", 1);
  own("4", "sg2", 1);
  DO(c, chown(J("sg"), 0, 77));
  printf("4 dir %s\n", c);
  own("4", "sg", 1);
}
static void s5(void) {  // chmod：别人的文件 EPERM、自己的行；fchmod 一样
  as(1000, 1000);
  DO(a, chmod(J("g"), 0600));
  DO(b, chmod(J("u-f"), 0600));
  int fd = open(J("g"), O_RDONLY);
  DO(c, fchmod(fd, 0600));
  close(fd);
  printf("5 chmod-other %s chmod-own %s fchmod-other %s\n", a, b, c);
  own("5", "g", 1);
  own("5", "u-f", 1);
}
static void s6(void) {  // 符号链接：lchown 改的是链接自己，chown 跟过去改目标；fchown 也行
  symlink("g", J("lnk"));
  DO(a, lchown(J("lnk"), 3000, 3000));
  own("6", "lnk", 0);
  own("6", "g", 1);
  DO(b, chown(J("lnk"), 4000, 4000));
  own("6", "lnk", 0);
  own("6", "g", 1);
  int fd = open(J("g"), O_RDONLY);
  DO(c, fchown(fd, 0, 0));
  close(fd);
  DO(d, fchownat(AT_FDCWD, J("lnk"), 5000, 5000, AT_SYMLINK_NOFOLLOW));
  printf("6 lchown %s chown %s fchown %s fchownat-nofollow %s\n", a, b, c, d);
  own("6", "g", 1);
  own("6", "lnk", 0);
}
static void s7(void) {  // 改名、硬链接：还是那个属主
  close(open(J("r1"), O_CREAT | O_WRONLY, 0644));
  chown(J("r1"), 1234, 4321);
  DO(a, rename(J("r1"), J("r2")));
  DO(b, link(J("r2"), J("r3")));
  DO(c, chown(J("r3"), 2345, 5432));
  printf("7 rename %s link %s chown %s\n", a, b, c);
  own("7", "r2", 1);
  own("7", "r3", 1);
  // 删掉再建一个同名的：新的那个归新建的人，不是老的那个
  unlink(J("r2"));
  unlink(J("r3"));
  close(open(J("r2"), O_CREAT | O_WRONLY, 0644));
  own("7", "r2", 1);
}
static void s8(void) {  // 用户命名空间里：外面的数翻不出来的报 65534
  DO(a, unshare(CLONE_NEWUSER));
  printf("8 unshare %s\n", a);
  own("8", "f", 1);
  own("8", "g", 1);
  // 新建的：自己是 65534（没写 uid_map 的那一层里的人），外面记的是建它的那个真 uid（这里是 0）
  DO(b, close(open(J("ns-f"), O_CREAT | O_WRONLY, 0644)));
  printf("8 create %s\n", b);
  own("8", "ns-f", 1);
}
static void s8o(void) { own("8o", "ns-f", 1); }

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  umask(022);
  snprintf(W, sizeof W, "/tmp/ownw.%d", (int)getpid());
  if (mkdir(W, 0777) || chmod(W, 0777)) {
    perror("mkdir W");
    return 1;
  }
  void (*steps[])(void) = {s1, s1u, s1g, s2, s3, s3u, s4, s5, s6, s7, s8, s8o};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  const char *rm[] = {"f", "g", "u-f", "u-l", "u-p", "u-n", "u-s", "u-o", "sg/x", "su", "sg2", "lnk", "r2", "ns-f"};
  for (size_t i = 0; i < sizeof rm / sizeof *rm; i++) unlink(J(rm[i]));
  rmdir(J("sg/y"));
  rmdir(J("sg"));
  rmdir(J("u-d"));
  rmdir(W);
  return 0;
}

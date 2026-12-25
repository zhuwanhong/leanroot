// 用户命名空间（二）：外面的 root 替孩子写 uid_map / gid_map、从外面看孩子的 status 和表、setns 进别人的
// 用户命名空间（nsenter -U）、clone(CLONE_NEWUSER)、一层套一层、exec 之后能力重算、setuid 离开那一层的 0 能力就没了、
// 锁住的挂载那几种（proc 挂不了、整个文件系统 remount 不了、不带 MS_REC 的 bind、搬、卸）、外面的 setgroups / uid_map。
// 判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案。只打关系和小数，不打 ns 的号。
// 用法：userns2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

static char B[512];
static const char *J(const char *rel) {
  static char o[8][700];
  static int k;
  char *p = o[k++ & 7];
  snprintf(p, 700, "%s/%s", B, rel);
  return p;
}
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static const char *YN(int c) { return c ? "yes" : "no"; }
static int is_mp(const char *dir) {
  struct stat a, b;
  char up[720];
  snprintf(up, sizeof up, "%s/..", dir);
  return stat(dir, &a) == 0 && stat(up, &b) == 0 && a.st_dev != b.st_dev;
}
// /proc/self/mountinfo 里有没有挂载点是 mp 的一行（同一个文件系统 bind 出来的，st_dev 认不出来）
static int in_mi(const char *mp) {
  FILE *f = fopen("/proc/self/mountinfo", "r");
  if (!f) return -1;
  char line[4096];
  int hit = 0;
  while (fgets(line, sizeof line, f)) {
    char *save = NULL, *tok = strtok_r(line, " \n", &save);
    for (int i = 0; tok && i < 4; i++) tok = strtok_r(NULL, " \n", &save);
    if (tok && !strcmp(tok, mp)) hit = 1;
  }
  fclose(f);
  return hit;
}
static long put(const char *path, const char *text) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  long n = write(fd, text, strlen(text));
  int e = errno;
  close(fd);
  errno = e;
  return n < 0 ? -1 : 0;
}
static void slurp(const char *path, char *out, size_t n) {
  out[0] = 0;
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    snprintf(out, n, "(%s)", strerror(errno));
    return;
  }
  char raw[512];
  ssize_t k = read(fd, raw, sizeof raw - 1);
  close(fd);
  if (k < 0) k = 0;
  raw[k] = 0;
  size_t w = 0;
  int sp = 1;
  for (ssize_t i = 0; i < k && w + 1 < n; i++) {
    int ws = raw[i] == ' ' || raw[i] == '\n' || raw[i] == '\t';
    if (ws) {
      if (!sp) out[w++] = ' ';
      sp = 1;
    } else {
      out[w++] = raw[i];
      sp = 0;
    }
  }
  while (w && out[w - 1] == ' ') w--;
  out[w] = 0;
}
// /proc/<pid>/status 的 Uid: 那一行（四个数，空白压成一个空格）
static void uid_line(const char *pid, char *out, size_t n) {
  char p[64], line[256];
  snprintf(p, sizeof p, "/proc/%s/status", pid);
  out[0] = 0;
  FILE *f = fopen(p, "r");
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "Uid:", 4)) {
      char *s = line + 4;
      size_t w = 0;
      int sp = 1;
      for (; *s && w + 1 < n; s++) {
        int ws = *s == ' ' || *s == '\t' || *s == '\n';
        if (ws) {
          if (!sp) out[w++] = ' ';
          sp = 1;
        } else {
          out[w++] = *s;
          sp = 0;
        }
      }
      while (w && out[w - 1] == ' ') w--;
      out[w] = 0;
      break;
    }
  if (f) fclose(f);
}
#define DO(label, expr)          \
  do {                           \
    long v_ = (long)(expr);      \
    const char *s_ = R(v_);      \
    printf("%s=%s", label, s_);  \
  } while (0)
#define IS(label, cond)              \
  do {                               \
    int c_ = (cond);                 \
    printf("%s=%s", label, YN(c_));  \
  } while (0)

static int sync_rd(int fd) {
  char ch;
  return read(fd, &ch, 1) == 1 ? 0 : -1;
}
static void sync_wr(int fd) {
  if (write(fd, "x", 1) != 1) _exit(7);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 2 && !strcmp(argv[1], "--after-exec")) {
    // N5 的后半：exec 之后（那一层里 0 没映射）能力全没了
    snprintf(B, sizeof B, "%s", argv[2]);
    DO(" exec 之后 unshare(CLONE_NEWNS)", unshare(CLONE_NEWNS));
    IS(" getuid 还是 1000", getuid() == 1000);
    printf("\n");
    return 0;
  }
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/userns2");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  const char *dirs[] = {"x", "y", "s2", "s2/c", "mv", "b1", "b2", "pr", "sh", "sh/t", "w"};
  for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) mkdir(J(dirs[i]), 0755);
  chmod(J("w"), 0777);
  char buf[256], pid[16];

  // N8：最外面那一层自己的表和 setgroups
  slurp("/proc/self/setgroups", buf, sizeof buf);
  printf("N8 最外面 setgroups=[%s]", buf);
  DO(" 写 allow", put("/proc/self/setgroups", "allow\n"));
  DO(" 写 deny", put("/proc/self/setgroups", "deny\n"));
  slurp("/proc/self/uid_map", buf, sizeof buf);
  printf(" uid_map=[%s]", buf);
  DO(" 再写 uid_map", put("/proc/self/uid_map", "0 0 1\n"));
  printf("\n");

  // 外面的准备：x 挂一个 tmpfs（外面挂的整个文件系统）、s2 自己 bind 自己、s2/c 挂一个、sh 是 shared 的
  DO("A0 外面 tmpfs x", mount("x", J("x"), "tmpfs", 0, NULL));
  DO(" bind s2", mount(J("s2"), J("s2"), NULL, MS_BIND, NULL));
  DO(" tmpfs s2/c", mount("x", J("s2/c"), "tmpfs", 0, NULL));
  DO(" bind sh", mount(J("sh"), J("sh"), NULL, MS_BIND, NULL));
  DO(" sh make-shared", mount(NULL, J("sh"), NULL, MS_SHARED, NULL));
  printf("\n");

  // N1：孩子 A unshare(CLONE_NEWUSER)；外面的 root 替它写表（不用先 deny setgroups —— 外面有能力）
  int a2p[2], p2a[2];
  if (pipe(a2p) || pipe(p2a)) return 1;
  pid_t a = fork();
  if (a == 0) {
    /* 先进基目录、下面建文件用相对路径：setuid 之后它是外面的 1000，走不过上面的目录（考卷的基目录在 mkdtemp 出来的 0700 目录底下） */
    if (chdir(B) != 0) _exit(1);
    if (unshare(CLONE_NEWUSER) != 0) _exit(1);
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);  // 表写好了
    IS("  A：getuid 还是 65534（自己的 0 没映射到那一层的 0）", getuid() == 65534);
    DO(" setuid(0)", setuid(0));
    IS(" getuid 是 0", getuid() == 0);
    IS(" getgid 是 65534", getgid() == 65534);
    DO(" setgid(0)", setgid(0));
    IS(" getgid 是 0", getgid() == 0);
    uid_line("self", buf, sizeof buf);
    printf(" 自己看 status Uid=[%s]", buf);
    slurp("/proc/self/uid_map", buf, sizeof buf);
    printf(" 自己看 uid_map=[%s]", buf);
    char pp[64];
    snprintf(pp, sizeof pp, "/proc/%d/uid_map", (int)getppid());
    slurp(pp, buf, sizeof buf);
    printf(" 看外面的 uid_map=[%s]", buf);
    struct stat st;
    /* 只比自己建的：不记文件的属主（stat 一律答「是你的」—— 照问的那个的 fsuid 在它那一层里翻），别人的文件对不上真机 */
    int nf = open("w/f", O_CREAT | O_WRONLY, 0644);
    IS(" 自己建的文件属主是 0", nf >= 0 && fstat(nf, &st) == 0 && st.st_uid == 0 && st.st_gid == 0);
    if (nf >= 0) close(nf);
    printf("\n");
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);  // 等外面看完、setns 那几个做完
    _exit(0);
  }
  if (sync_rd(a2p[0])) return 1;
  snprintf(pid, sizeof pid, "%d", (int)a);
  char path[96];
  snprintf(path, sizeof path, "/proc/%s/uid_map", pid);
  slurp(path, buf, sizeof buf);
  printf("N1 外面看 A 的 uid_map 是空的=%s", YN(buf[0] == 0));
  DO(" 外面写 A 的 uid_map（0 1000 1）", put(path, "0 1000 1\n"));
  snprintf(path, sizeof path, "/proc/%s/gid_map", pid);
  DO(" 外面写 A 的 gid_map（0 1000 1，没 deny）", put(path, "0 1000 1\n"));
  snprintf(path, sizeof path, "/proc/%s/uid_map", pid);
  slurp(path, buf, sizeof buf);
  printf(" 外面看 uid_map=[%s]\n", buf);
  sync_wr(p2a[1]);
  if (sync_rd(a2p[0])) return 1;
  uid_line(pid, buf, sizeof buf);
  printf("N1' 外面看 A 的 status Uid=[%s]\n", buf);

  // N2：setns 进 A 的那一层（nsenter -U）
  snprintf(path, sizeof path, "/proc/%s/ns/user", pid);
  pid_t b = fork();
  if (b == 0) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    DO("N2 外面的 root setns 进 A 的", setns(fd, CLONE_NEWUSER));
    IS(" getuid 是 65534（外面的 0 在那一层没映射）", getuid() == 65534);
    DO(" 再 setns 一次（同一个）", setns(fd, CLONE_NEWUSER));
    DO(" mount（挂载命名空间还归外面）", mount("x", J("y"), "tmpfs", 0, NULL));
    DO(" unshare(CLONE_NEWNS)", unshare(CLONE_NEWNS));
    DO(" 再 mount", mount("x", J("y"), "tmpfs", 0, NULL));
    printf("\n");
    _exit(0);
  }
  waitpid(b, NULL, 0);
  pid_t c = fork();
  if (c == 0) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (setgid(1000) || setuid(1000)) _exit(9);
    DO("N2' 降了权的（uid 1000，A 那一层不是它建的）setns", setns(fd, CLONE_NEWUSER));
    int self = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC);
    DO(" setns 进自己现在这一层", setns(self, CLONE_NEWUSER));
    printf("\n");
    _exit(0);
  }
  waitpid(c, NULL, 0);
  sync_wr(p2a[1]);
  waitpid(a, NULL, 0);

  // N3：clone(CLONE_NEWUSER | CLONE_NEWNS)；带 CLONE_FS 的 EINVAL
  errno = 0;
  long cr = syscall(SYS_clone, CLONE_NEWUSER | CLONE_FS | SIGCHLD, 0, 0, 0, 0);
  if (cr == 0) _exit(0);
  printf("N3 clone(CLONE_NEWUSER|CLONE_FS)=%s", R(cr));
  cr = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWNS | SIGCHLD, 0, 0, 0, 0);
  if (cr == 0) {
    IS(" 孩子 getuid 是 65534", getuid() == 65534);
    DO(" 孩子 mount tmpfs", mount("x", J("y"), "tmpfs", 0, NULL));
    IS(" y 是挂载点", is_mp(J("y")));
    DO(" 孩子卸 s2（锁住）", umount(J("s2")));
    printf("\n");
    _exit(0);
  }
  if (cr > 0) waitpid((pid_t)cr, NULL, 0);
  else printf(" clone(CLONE_NEWUSER|CLONE_NEWNS)=%s\n", R(cr));
  IS("N3' 外面 y 不是挂载点", !is_mp(J("y")));
  printf("\n");

  // N4：一层套一层；没映射的不许再往下建
  pid_t d = fork();
  if (d == 0) {
    DO("N4 unshare 一层", unshare(CLONE_NEWUSER));
    DO(" 没映射再 unshare 一层", unshare(CLONE_NEWUSER));
    DO(" 映射自己（0 0 1）", put("/proc/self/uid_map", "0 0 1\n"));
    DO(" gid 没映射再 unshare", unshare(CLONE_NEWUSER));
    DO(" setgroups deny", put("/proc/self/setgroups", "deny\n"));
    DO(" gid_map（0 0 1）", put("/proc/self/gid_map", "0 0 1\n"));
    DO(" 再 unshare 一层", unshare(CLONE_NEWUSER));
    slurp("/proc/self/setgroups", buf, sizeof buf);
    printf(" 新的一层 setgroups 抄上一层的=[%s]", buf);
    IS(" getuid 是 65534", getuid() == 65534);
    DO(" 映射（5 0 1）", put("/proc/self/uid_map", "5 0 1\n"));
    IS(" getuid 是 5", getuid() == 5);
    slurp("/proc/self/uid_map", buf, sizeof buf);
    printf(" uid_map=[%s]", buf);
    char pp[64];
    snprintf(pp, sizeof pp, "/proc/%d/uid_map", (int)getppid());
    slurp(pp, buf, sizeof buf);
    printf(" 看最外面的=[%s]\n", buf);
    _exit(0);
  }
  waitpid(d, NULL, 0);

  // N5：那一层里 0 没映射（1000 0 1）：exec 之前有能力，exec 之后没了
  pid_t e = fork();
  if (e == 0) {
    DO("N5 unshare", unshare(CLONE_NEWUSER));
    DO(" 映射（1000 0 1）", put("/proc/self/uid_map", "1000 0 1\n"));
    IS(" getuid 是 1000", getuid() == 1000);
    DO(" exec 之前 unshare(CLONE_NEWNS)", unshare(CLONE_NEWNS));
    char self[600];
    ssize_t k = readlink("/proc/self/exe", self, sizeof self - 1);
    if (k <= 0) _exit(1);
    self[k] = 0;
    execl(self, self, "--after-exec", B, (char *)NULL);
    printf(" exec=%s\n", strerror(errno));
    _exit(1);
  }
  waitpid(e, NULL, 0);

  // N6：外面的 root 替孩子写两行；孩子 setuid 离开那一层的 0：能力就没了，回不去
  if (pipe(a2p) || pipe(p2a)) return 1;
  pid_t f6 = fork();
  if (f6 == 0) {
    if (unshare(CLONE_NEWUSER) != 0) _exit(1);
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);
    IS("  F：getuid 是 0", getuid() == 0);
    DO(" setuid(20)（没映射）", setuid(20));
    DO(" setuid(1)", setuid(1));
    IS(" getuid 是 1", getuid() == 1);
    DO(" setuid(0)（回不去）", setuid(0));
    DO(" unshare(CLONE_NEWNS)（能力没了）", unshare(CLONE_NEWNS));
    printf("\n");
    _exit(0);
  }
  if (sync_rd(a2p[0])) return 1;
  snprintf(path, sizeof path, "/proc/%d/uid_map", (int)f6);
  DO("N6 外面写两行（0 0 1 / 1 1000 10）", put(path, "0 0 1\n1 1000 10\n"));
  printf("\n");
  sync_wr(p2a[1]);
  waitpid(f6, NULL, 0);

  // N7：锁住的挂载那几种（unshare -U -m，映射自己）
  pid_t g = fork();
  if (g == 0) {
    if (unshare(CLONE_NEWUSER) != 0 || put("/proc/self/uid_map", "0 0 1\n") != 0 || unshare(CLONE_NEWNS) != 0) _exit(1);
    DO("N7 mount proc", mount("proc", J("pr"), "proc", 0, NULL));
    DO(" 外面挂的 tmpfs 整个 remount 只读", mount(NULL, J("x"), NULL, MS_REMOUNT | MS_RDONLY, NULL));
    DO(" 只这一层 remount 只读", mount(NULL, J("x"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
    DO(" 自己挂 tmpfs y", mount("x", J("y"), "tmpfs", 0, NULL));
    DO(" 整个 remount y 只读", mount(NULL, J("y"), NULL, MS_REMOUNT | MS_RDONLY, NULL));
    printf("\n");
    DO("N7' bind s2（下面锁着 c，不带 MS_REC）", mount(J("s2"), J("b1"), NULL, MS_BIND, NULL));
    DO(" 带 MS_REC", mount(J("s2"), J("b2"), NULL, MS_BIND | MS_REC, NULL));
    IS(" b2/c 是挂载点", is_mp(J("b2/c")));
    DO(" 卸 b2/c（跟着复制的、还锁着）", umount(J("b2/c")));
    DO(" 卸 b2（自己 bind 的）-l", umount2(J("b2"), MNT_DETACH));
    DO(" 搬 s2", mount(J("s2"), J("mv"), NULL, MS_MOVE, NULL));
    DO(" umount -l s2", umount2(J("s2"), MNT_DETACH));
    printf("\n");
    _exit(0);
  }
  waitpid(g, NULL, 0);

  // N9：传过来的那一棵（外面在 shared 的 sh 下面 rbind 一棵带孩子的）：顶上那层卸得掉，下面的锁着
  if (pipe(a2p) || pipe(p2a)) return 1;
  mkdir(J("s2/c/u"), 0755);
  pid_t h = fork();
  if (h == 0) {
    if (unshare(CLONE_NEWUSER) != 0 || put("/proc/self/uid_map", "0 0 1\n") != 0 || unshare(CLONE_NEWNS) != 0) _exit(1);
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);
    IS("  H：传过来的 sh/t 在 mountinfo 里", in_mi(J("sh/t")) == 1);
    IS(" sh/t/c 是挂载点", is_mp(J("sh/t/c")));
    DO(" 卸 sh/t/c（锁着）", umount(J("sh/t/c")));
    DO(" sh/t remount 读写之外加 nosuid（选项没锁）", mount(NULL, J("sh/t"), NULL, MS_REMOUNT | MS_BIND | MS_NOSUID, NULL));
    DO(" 卸 sh/t（下面还挂着）", umount(J("sh/t")));
    DO(" umount -l sh/t", umount2(J("sh/t"), MNT_DETACH));
    printf("\n");
    _exit(0);
  }
  if (sync_rd(a2p[0])) return 1;
  DO("N9 外面 s2 rbind 到 sh/t", mount(J("s2"), J("sh/t"), NULL, MS_BIND | MS_REC, NULL));
  printf("\n");
  sync_wr(p2a[1]);
  waitpid(h, NULL, 0);
  umount2(J("sh/t"), MNT_DETACH);
  umount2(J("sh"), MNT_DETACH);
  umount2(J("s2"), MNT_DETACH);
  umount2(J("x"), MNT_DETACH);
  return 0;
}

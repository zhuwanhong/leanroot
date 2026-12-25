// 挂载的几个边角：
//   · 传到「被盖住的位置」：收的那一层在同一个位置上已经挂着东西 —— 传过来的那份垫在它下面（上面那层卸了才露出来）；
//     那个位置在一层更深的挂载底下 —— 传过来的那份挂在看不见的地方（盖着的那层卸了才露出来）。mountinfo 里两种都列。
//   · mountinfo 的 propagate_from：slave 的上级那一组在读的人的根底下看不见、再上一级看得见，就列「从哪一组传过来」。
//   · 映射着的文件算「开着」：共享可写映射算开着写（remount 只读 EBUSY），任何映射都让 umount EBUSY；正在跑的程序也是。
// 照内核的公开说明（Documentation/filesystems/sharedsubtree.rst、mount(2)、umount(2)）。判据不抄数：同一个二进制在宿主上**真 root**跑一趟当标准答案 ——
// 那一趟在 `unshare -m --propagation private` 里。只打关系，不打号。用法：mhidden <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char B[512];
static const char *J(const char *rel) {
  static char o[16][700];
  static int k;
  char *p = o[k++ & 15];
  snprintf(p, 700, "%s/%s", B, rel);
  return p;
}
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static const char *YN(int c) { return c ? "yes" : "no"; }
#define DO(label, expr)             \
  do {                              \
    long v_ = (long)(expr);         \
    const char *s_ = R(v_);         \
    printf("%s=%s", label, s_);     \
  } while (0)
#define IS(label, cond)             \
  do {                              \
    int c_ = (cond);                \
    printf("%s=%s", label, YN(c_)); \
  } while (0)
static int is_mp(const char *dir) {
  struct stat a, b;
  char up[720];
  snprintf(up, sizeof up, "%s/..", dir);
  return stat(dir, &a) == 0 && stat(up, &b) == 0 && a.st_dev != b.st_dev;
}
static int there(const char *p) { return access(p, F_OK) == 0; }
static long tmpfs(const char *at) { return mount("x", at, "tmpfs", 0, NULL); }
static void touch(const char *p) { close(open(p, O_CREAT | O_WRONLY, 0644)); }
// mountinfo 里挂载点是 mp 的那几行：数几行；tag 不是 NULL 时看最后那一行的可选字段里有没有它
static int mi(const char *mp, const char *tag) {
  FILE *f = fopen("/proc/self/mountinfo", "r");
  if (!f) return -1;
  char line[4096];
  int n = 0, hit = 0;
  while (fgets(line, sizeof line, f)) {
    char copy[4096];
    strcpy(copy, line);
    char *save = NULL, *tok = strtok_r(copy, " \n", &save);
    for (int i = 0; tok && i < 4; i++) tok = strtok_r(NULL, " \n", &save);
    if (!tok || strcmp(tok, mp) != 0) continue;
    n++;
    char *sep = strstr(line, " - ");
    if (sep) *sep = 0;
    if (tag) hit = strstr(line, tag) != NULL;
  }
  fclose(f);
  return tag ? hit : n;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "--sleep")) { /* M4：从 tmpfs 里跑起来的那个自己 */
    pause();
    return 0;
  }
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/mhidden");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  const char *dirs[] = {"s", "v", "w", "t", "pf", "pf/root", "pf/root/a", "pf/root/c", "pf/b"};
  for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) mkdir(J(dirs[i]), 0755);
  DO("H0 bind s 到自己", mount(J("s"), J("s"), NULL, MS_BIND, NULL));
  DO(" make-shared", mount(NULL, J("s"), NULL, MS_SHARED, NULL));
  mkdir(J("s/y"), 0755);
  mkdir(J("s/d"), 0755);
  mkdir(J("s/d/e"), 0755);
  DO(" bind s→v", mount(J("s"), J("v"), NULL, MS_BIND, NULL));
  DO(" v make-slave", mount(NULL, J("v"), NULL, MS_SLAVE, NULL));
  DO(" bind s→w", mount(J("s"), J("w"), NULL, MS_BIND, NULL));
  DO(" w make-slave", mount(NULL, J("w"), NULL, MS_SLAVE, NULL));
  printf("\n");
  /* H1：v/y 上我自己先挂了一个；s/y 上挂的传到 v/y —— 垫在我那个下面 */
  DO("H1 v/y 上我自己挂", tmpfs(J("v/y")));
  touch(J("v/y/mine"));
  DO(" s/y 上挂", tmpfs(J("s/y")));
  touch(J("s/y/new"));
  IS(" v/y 上看见的还是我那个", there(J("v/y/mine")) && !there(J("v/y/new")));
  printf(" mountinfo 里 v/y 有几行=%d", mi(J("v/y"), NULL));
  DO(" 卸 v/y（上面那层）", umount(J("v/y")));
  IS(" 露出来的是传过来的", there(J("v/y/new")) && !there(J("v/y/mine")));
  IS(" v/y 还是挂载点", is_mp(J("v/y")));
  printf("\n");
  /* H2：w/d 上我自己挂了一个；s/d/e 上挂的传到 w —— w/d/e 在我那个底下，看不见 */
  DO("H2 w/d 上我自己挂", tmpfs(J("w/d")));
  DO(" s/d/e 上挂", tmpfs(J("s/d/e")));
  touch(J("s/d/e/deep"));
  IS(" w/d/e 看不见", !there(J("w/d/e")));
  printf(" mountinfo 里 w/d/e 有几行=%d", mi(J("w/d/e"), NULL));
  DO(" 卸 w/d", umount(J("w/d")));
  IS(" w/d/e 露出来了", there(J("w/d/e/deep")) && is_mp(J("w/d/e")));
  DO(" 卸 s/d/e（传过去的跟着卸）", umount(J("s/d/e")));
  IS(" w/d/e 也卸了", !is_mp(J("w/d/e")));
  printf("\n");
  /* P：propagate_from —— c 是 G2 的下级；G2 里只有 b（在根外面）；G2 是 G1 的下级，G1 里有 a（在根里面） */
  DO("P1 a shared", mount(J("pf/root/a"), J("pf/root/a"), NULL, MS_BIND, NULL) || mount(NULL, J("pf/root/a"), NULL, MS_SHARED, NULL));
  DO(" b 是 a 的下级、自己又 shared", mount(J("pf/root/a"), J("pf/b"), NULL, MS_BIND, NULL) || mount(NULL, J("pf/b"), NULL, MS_SLAVE, NULL) ||
                                    mount(NULL, J("pf/b"), NULL, MS_SHARED, NULL));
  DO(" c 是 b 那一组的下级", mount(J("pf/b"), J("pf/root/c"), NULL, MS_BIND, NULL) || mount(NULL, J("pf/root/c"), NULL, MS_SLAVE, NULL));
  IS(" 外面看：c 有 master:", mi(J("pf/root/c"), "master:") == 1);
  IS(" 没有 propagate_from:", mi(J("pf/root/c"), "propagate_from:") == 0);
  mkdir(J("pf/root/proc"), 0755); /* 根里得有 /proc 才读得到 mountinfo（按读的那个进程的根列） */
  DO(" 根里挂 proc", mount("proc", J("pf/root/proc"), "proc", 0, NULL));
  printf("\n");
  pid_t ch = fork();
  if (ch == 0) {
    if (chroot(J("pf/root")) != 0 || chdir("/") != 0) _exit(1);
    IS("P2 根里看（b 在根外面）：c 有 master:", mi("/c", "master:") == 1);
    IS(" 有 propagate_from:", mi("/c", "propagate_from:") == 1);
    IS(" a 还是 shared:", mi("/a", "shared:") == 1);
    printf("\n");
    _exit(0);
  }
  waitpid(ch, NULL, 0);
  /* M：映射着的文件 */
  DO("M1 t 挂 tmpfs", tmpfs(J("t")));
  int fd = open(J("t/f"), O_CREAT | O_RDWR, 0644);
  if (ftruncate(fd, 4096) != 0) return 1;
  void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  IS(" 共享可写映射着、描述符关了", m != MAP_FAILED);
  DO(" remount,bind 只读", mount(NULL, J("t"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
  DO(" remount 只读（整个）", mount(NULL, J("t"), NULL, MS_REMOUNT | MS_RDONLY, NULL));
  DO(" 卸 t", umount(J("t")));
  munmap(m, 4096);
  DO(" 解了映射：remount,bind 只读", mount(NULL, J("t"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
  printf("\n");
  fd = open(J("t/f"), O_RDONLY);
  m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
  close(fd);
  DO("M2 只读映射着：t 回读写", mount(NULL, J("t"), NULL, MS_REMOUNT | MS_BIND, NULL));
  DO(" 再 remount,bind 只读", mount(NULL, J("t"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
  DO(" 卸 t", umount(J("t")));
  munmap(m, 4096);
  fd = open(J("t/f"), O_RDONLY);
  m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  close(fd);
  DO(" 私有可写映射着：卸 t", umount(J("t")));
  munmap(m, 4096);
  DO(" 解了映射：卸 t", umount(J("t")));
  printf("\n");
  /* M4：正在跑的程序在 t 上 */
  DO("M4 t 挂 tmpfs", tmpfs(J("t")));
  {
    int in = open("/proc/self/exe", O_RDONLY), out = open(J("t/prog"), O_CREAT | O_WRONLY, 0755);
    char buf[65536];
    ssize_t n;
    while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof buf)) > 0)
      if (write(out, buf, (size_t)n) != n) break;
    close(in);
    close(out);
  }
  int pp[2];
  if (pipe(pp) != 0) return 1;
  pid_t r = fork();
  if (r == 0) {
    close(pp[0]);
    fcntl(pp[1], F_SETFD, FD_CLOEXEC); /* exec 成了写端就关了：父进程读到结尾 = 它已经在跑 */
    execl(J("t/prog"), "prog", "--sleep", (char *)NULL);
    _exit(127);
  }
  close(pp[1]);
  char c1;
  if (read(pp[0], &c1, 1) < 0) {}
  close(pp[0]);
  DO(" t 里的程序在跑：卸 t", umount(J("t")));
  kill(r, SIGKILL);
  waitpid(r, NULL, 0);
  DO(" 它退了：卸 t", umount(J("t")));
  printf("\n");
  umount2(J("pf/root/proc"), MNT_DETACH);
  umount2(J("pf/root/c"), MNT_DETACH);
  umount2(J("pf/b"), MNT_DETACH);
  umount2(J("pf/root/a"), MNT_DETACH);
  umount2(J("v"), MNT_DETACH);
  umount2(J("w"), MNT_DETACH);
  umount2(J("s"), MNT_DETACH);
  return 0;
}

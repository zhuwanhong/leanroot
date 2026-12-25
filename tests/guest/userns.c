// 用户命名空间：unshare(CLONE_NEWUSER) 之后身份是「没映射」（65534）、uid_map / gid_map / setgroups 的规矩、
// 只有自己那个用户命名空间拥有的挂载命名空间里才能 mount、**跟着新的用户命名空间抄出来的挂载命名空间里 shared 的变成 slave、
// 抄过来的挂载锁住**（单独卸 EINVAL、只读去不掉 EPERM）。判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案。
// 只打关系，不打号。用法：userns <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <grp.h>
#include <sys/stat.h>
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
static long put(const char *path, const char *text) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  long n = write(fd, text, strlen(text));
  int e = errno;
  close(fd);
  errno = e;
  return n < 0 ? -1 : 0;
}
// 读一个 /proc 文件、空白压成一个空格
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
static int mi_has(const char *mp, const char *tag) {
  FILE *f = fopen("/proc/self/mountinfo", "r");
  if (!f) return -1;
  char line[4096];
  int hit = -1;
  while (fgets(line, sizeof line, f)) {
    char copy[4096];
    strcpy(copy, line);
    char *save = NULL, *tok = strtok_r(copy, " \n", &save);
    for (int i = 0; tok && i < 4; i++) tok = strtok_r(NULL, " \n", &save);
    if (!tok || strcmp(tok, mp) != 0) continue;
    char *sep = strstr(line, " - ");
    if (sep) *sep = 0;
    hit = strstr(line, tag) != NULL;
  }
  fclose(f);
  return hit;
}
// 先做、再印：同一个 printf 里的几个参数谁先算是没定的（mount 跟「是不是挂载点」的先后会反过来）
#define DO(label, expr)                  \
  do {                                   \
    long v_ = (long)(expr);              \
    const char *s_ = R(v_);              \
    printf("%s=%s", label, s_);          \
  } while (0)
#define IS(label, cond)                  \
  do {                                   \
    int c_ = (cond);                     \
    printf("%s=%s", label, YN(c_));      \
  } while (0)
static void *idle(void *a) {
  (void)a;
  pause();
  return NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/userns");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  mkdir(J("s"), 0755);
  mkdir(J("r"), 0755);
  mkdir(J("s/a"), 0755);
  mkdir(J("s/b"), 0755);
  mkdir(J("m"), 0755);
  char me[64], tmp[256];
  {
    ssize_t k = readlink("/proc/self/ns/user", me, sizeof me - 1);
    me[k > 0 ? k : 0] = 0;
  }
  // 外面：s 是 shared 的挂载点、r 是只读的 bind
  DO("A1 外面：s 自己 bind 自己", mount(J("s"), J("s"), NULL, MS_BIND, NULL));
  DO(" make-shared", mount(NULL, J("s"), NULL, MS_SHARED, NULL));
  DO(" bind r", mount(J("r"), J("r"), NULL, MS_BIND, NULL));
  DO(" r 只读", mount(NULL, J("r"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
  printf("\n");
  int go[2], ready[2], back[2];
  if (pipe(go) || pipe(ready) || pipe(back)) return 1;
  pid_t c = fork();
  if (c == 0) {
    char ch;
    DO("U1 unshare(CLONE_NEWUSER)", unshare(CLONE_NEWUSER));
    IS(" getuid 是 65534", getuid() == 65534);
    IS(" getgid 是 65534", getgid() == 65534);
    char u[64];
    ssize_t k = readlink("/proc/self/ns/user", u, sizeof u - 1);
    u[k > 0 ? k : 0] = 0;
    IS(" ns/user 跟外面不一样", strcmp(u, me) != 0 && !strncmp(u, "user:[", 6));
    slurp("/proc/self/uid_map", tmp, sizeof tmp);
    IS(" uid_map 是空的", tmp[0] == 0);
    printf("\n");
    DO("U2 没映射就 mount", mount("x", J("m"), "tmpfs", 0, NULL));
    DO(" uid_map 映射别人（0 1000 1）", put("/proc/self/uid_map", "0 1000 1\n"));
    DO(" 两行", put("/proc/self/uid_map", "0 0 1\n1 1 1\n"));
    DO(" 映射自己（0 0 1）", put("/proc/self/uid_map", "0 0 1\n"));
    DO(" 再写一次", put("/proc/self/uid_map", "0 0 1\n"));
    IS(" getuid 是 0", getuid() == 0);
    printf("\n");
    slurp("/proc/self/uid_map", tmp, sizeof tmp);
    printf("U3 uid_map=[%s]", tmp);
    DO(" 没 deny 就写 gid_map", put("/proc/self/gid_map", "0 0 1\n"));
    DO(" setgroups deny", put("/proc/self/setgroups", "deny\n"));
    slurp("/proc/self/setgroups", tmp, sizeof tmp);
    printf(" setgroups=[%s]", tmp);
    DO(" gid_map", put("/proc/self/gid_map", "0 0 1\n"));
    IS(" getgid 是 0", getgid() == 0);
    gid_t g0 = 0;
    DO(" setgroups(2)", setgroups(1, &g0));
    printf("\n");
    struct stat st;
    IS("U4 / 的属主（映射过的 0）是 0", stat("/", &st) == 0 && st.st_uid == 0);
    DO(" chown 给没映射的 1000", chown(J("m"), 1000, 1000));
    DO(" 用户命名空间里 mount（挂载命名空间还是外面的）", mount("x", J("m"), "tmpfs", 0, NULL));
    printf("\n");
    DO("U5 unshare(CLONE_NEWNS)", unshare(CLONE_NEWNS));
    DO(" mount tmpfs", mount("x", J("m"), "tmpfs", 0, NULL));
    IS(" m 是挂载点", is_mp(J("m")));
    IS(" s 成了 slave", mi_has(J("s"), "master:") == 1);
    IS(" s 不 shared 了", mi_has(J("s"), "shared:") == 0);
    printf("\n");
    DO("U6 卸抄过来的 s（锁住了）", umount(J("s")));
    DO(" r 回读写（锁住的只读）", mount(NULL, J("r"), NULL, MS_REMOUNT | MS_BIND, NULL));
    DO(" r 照旧只读（不变）", mount(NULL, J("r"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
    DO(" 卸自己挂的 m", umount(J("m")));
    printf("\n");
    if (write(ready[1], "r", 1) != 1) _exit(1);
    if (read(go[0], &ch, 1) < 0) {}
    IS("U7 外面挂的 s/a 我这边看得见", is_mp(J("s/a")));
    DO(" 我挂 s/b", mount("x", J("s/b"), "tmpfs", 0, NULL));
    printf("\n");
    if (write(back[1], "b", 1) != 1) _exit(1);
    if (read(go[0], &ch, 1) < 0) {}
    _exit(0);
  }
  char ch;
  if (read(ready[0], &ch, 1) != 1) return 1;
  DO("U7' 外面挂 s/a", mount("x", J("s/a"), "tmpfs", 0, NULL));
  printf("\n");
  if (write(go[1], "g", 1) != 1) return 1;
  if (read(back[0], &ch, 1) != 1) return 1;
  IS("U8 孩子挂的 s/b 外面看不见", !is_mp(J("s/b")));
  printf("\n");
  if (write(go[1], "g", 1) != 1) return 1;
  int stt = 0;
  waitpid(c, &stt, 0);
  // 降了权的也可以（不用特权）；多线程的不许、chroot 过的不许
  pid_t e = fork();
  if (e == 0) {
    /* 先进基目录、下面用相对路径：降了权以后走不过上面的目录（考卷的基目录在 mkdtemp 出来的 0700 目录底下）—— 那是文件权限的事，不是这里要量的 */
    if (chdir(B) != 0) _exit(8);
    if (setgid(1000) || setuid(1000)) _exit(9);
    prctl(PR_SET_DUMPABLE, 1); /* setuid 之后不可转储：/proc/self 下面的文件归 root，写 uid_map 会 EACCES —— 跟用户命名空间无关 */
    DO("U9 降了权的 unshare(CLONE_NEWUSER)", unshare(CLONE_NEWUSER));
    IS(" 之后 getuid 是 65534", getuid() == 65534);
    DO(" 映射自己（0 1000 1）", put("/proc/self/uid_map", "0 1000 1\n"));
    IS(" getuid 是 0", getuid() == 0);
    DO(" 再 unshare(CLONE_NEWNS)", unshare(CLONE_NEWNS));
    DO(" mount tmpfs", mount("x", "m", "tmpfs", 0, NULL));
    printf("\n");
    _exit(0);
  }
  waitpid(e, NULL, 0);
  pid_t d = fork();
  if (d == 0) {
    if (chroot(B) != 0) _exit(1);
    DO("U10 chroot 过的", unshare(CLONE_NEWUSER));
    _exit(0);
  }
  waitpid(d, NULL, 0);
  pthread_t th;
  pthread_create(&th, NULL, idle, NULL);
  DO(" 有两条线程", unshare(CLONE_NEWUSER));
  printf("\n");
  umount(J("s/a"));
  umount(J("s"));
  umount(J("r"));
  return 0;
}

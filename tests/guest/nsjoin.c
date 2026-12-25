// setns 进别的进程的挂载命名空间：/proc/<pid>/ns/mnt 认得出是哪个命名空间（readlink、stat 的 st_ino），
// open 之后 setns(fd, CLONE_NEWNS) 进去 —— nsenter -m 就是这么做的。判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案，逐行比。
// 只打关系（一样 / 不一样），不打号。用法：nsjoin <基目录>（得还不存在）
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
static int link_of(const char *p, char *out, size_t n) {
  ssize_t k = readlink(p, out, n - 1);
  if (k < 0) return -1;
  out[k] = 0;
  return 0;
}
static int ino_of(const char *p, ino_t *ino) {
  struct stat st;
  if (stat(p, &st) != 0) return -1;
  *ino = st.st_ino;
  return 0;
}
static void *idle(void *a) {
  (void)a;
  pause();
  return NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/nsjoin");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  mkdir(J("x"), 0755);
  char self[64], other[64], p[64];
  printf("S1 readlink /proc/self/ns/mnt 像 mnt:[数]=%s\n",
         YN(link_of("/proc/self/ns/mnt", self, sizeof self) == 0 && !strncmp(self, "mnt:[", 5) && self[strlen(self) - 1] == ']'));
  /* 孩子：自己的命名空间里挂一个 tmpfs，然后等着 */
  int go[2], ready[2];
  if (pipe(go) || pipe(ready)) return 1;
  pid_t a = fork();
  if (a == 0) {
    close(go[1]);
    close(ready[0]);
    if (unshare(CLONE_NEWNS) != 0 || mount("x", J("x"), "tmpfs", 0, NULL) != 0) _exit(1);
    if (write(ready[1], "r", 1) != 1) _exit(1);
    char ch;
    if (read(go[0], &ch, 1) < 0) {}
    _exit(0);
  }
  close(go[0]);
  close(ready[1]);
  char ch;
  if (read(ready[0], &ch, 1) != 1) {
    printf("孩子没起来\n");
    return 1;
  }
  /* 另一个孩子：跟我同一个命名空间 */
  pid_t same = fork();
  if (same == 0) {
    pause();
    _exit(0);
  }
  snprintf(p, sizeof p, "/proc/%d/ns/mnt", (int)a);
  link_of(p, other, sizeof other);
  printf("S2 孩子的跟我的 readlink 不一样=%s", YN(strcmp(self, other) != 0));
  char sp[64], sl[64];
  snprintf(sp, sizeof sp, "/proc/%d/ns/mnt", (int)same);
  link_of(sp, sl, sizeof sl);
  printf(" 同一个命名空间的跟我一样=%s", YN(strcmp(self, sl) == 0));
  ino_t i1 = 0, i2 = 0, i3 = 0;
  ino_of("/proc/self/ns/mnt", &i1);
  ino_of(p, &i2);
  ino_of(sp, &i3);
  printf(" stat 的 st_ino：跟孩子不一样=%s 跟同一个的一样=%s", YN(i1 != i2), YN(i1 == i3));
  char num[32];
  snprintf(num, sizeof num, "mnt:[%lu]", (unsigned long)i1);
  printf(" readlink 里的数就是 st_ino=%s\n", YN(strcmp(num, self) == 0));
  kill(same, SIGKILL);
  waitpid(same, NULL, 0);

  /* 进孩子那个 */
  int mine = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
  int theirs = open(p, O_RDONLY | O_CLOEXEC);
  printf("S3 open 两个=%s %s", R(mine), R(theirs));
  printf(" 进之前 x 是挂载点=%s", YN(is_mp(J("x"))));
  if (chdir(B) != 0) return 1;
  printf(" setns 类型不对（CLONE_NEWNET）=%s", R(setns(theirs, CLONE_NEWNET)));
  int notns = open(B, O_RDONLY | O_DIRECTORY);
  printf(" setns 不是命名空间的描述符=%s", R(setns(notns, CLONE_NEWNS)));
  close(notns);
  printf(" setns(CLONE_NEWNS)=%s", R(setns(theirs, CLONE_NEWNS)));
  printf(" 进去之后 x 是挂载点=%s", YN(is_mp(J("x"))));
  char cwd[600];
  printf(" 当前目录成了根=%s", YN(getcwd(cwd, sizeof cwd) && !strcmp(cwd, "/")));
  link_of("/proc/self/ns/mnt", other, sizeof other);
  printf(" 现在的 readlink 跟孩子的一样=%s\n", YN(link_of(p, sp, sizeof sp) == 0 && !strcmp(other, sp)));
  /* 孩子走了：命名空间还在（我拿着），x 照样挂着 */
  if (write(go[1], "g", 1) != 1) return 1;
  waitpid(a, NULL, 0);
  printf("S4 孩子走了 x 还挂着=%s", YN(is_mp(J("x"))));
  printf(" setns 回原来那个（类型给 0）=%s", R(setns(mine, 0)));
  printf(" x 不是挂载点了=%s\n", YN(!is_mp(J("x"))));
  /* 多线程的进程不许换挂载命名空间（共用着根和当前目录）：EINVAL */
  pthread_t th;
  pthread_create(&th, NULL, idle, NULL);
  printf("S5 有两条线程时 setns=%s\n", R(setns(mine, CLONE_NEWNS)));
  /* 降了权：EPERM */
  pid_t d = fork();
  if (d == 0) {
    if (setgid(1000) || setuid(1000)) _exit(9);
    printf("S6 降了权 setns=%s\n", R(setns(mine, CLONE_NEWNS)));
    _exit(0);
  }
  waitpid(d, NULL, 0);
  close(mine);
  close(theirs);
  return 0;
}

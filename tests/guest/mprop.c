// 挂载传播：shared 的同一组互相传（挂、卸都传），slave 只收不发，private 不传，unbindable 不许 bind；
// 跨命名空间也传（unshare 之后，原来 shared 的那几层在两边是同一组）；mountinfo 里的 shared:N / master:N。
// 照内核的公开说明（Documentation/filesystems/sharedsubtree.rst）。判据不抄数：同一个二进制在宿主上**真 root**跑一趟当标准答案 ——
// 那一趟在 `unshare -m --propagation private` 里：起点全是 private，下面每一层的传播属性都是程序自己设的。只打关系，不打号。
// 用法：mprop <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
static int is_mp(const char *dir) {
  struct stat a, b;
  char up[720];
  snprintf(up, sizeof up, "%s/..", dir);
  return stat(dir, &a) == 0 && stat(up, &b) == 0 && a.st_dev != b.st_dev;
}
static long tmpfs(const char *at) { return mount("x", at, "tmpfs", 0, NULL); }
/* /proc/self/mountinfo 里挂载点是 mp 的那一行（最后一行：叠着的取最上面）的可选字段里有没有 tag（"shared:" / "master:"） */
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

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/mprop");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  const char *dirs[] = {"s", "p", "v", "q", "u", "u2", "r"};
  for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) mkdir(J(dirs[i]), 0755);
  /* s：自己 bind 到自己（成了一个挂载点），设成 shared */
  printf("P1 bind s 到自己=%s", R(mount(J("s"), J("s"), NULL, MS_BIND, NULL)));
  printf(" make-shared=%s", R(mount(NULL, J("s"), NULL, MS_SHARED, NULL)));
  printf(" mountinfo 里 shared:=%s master:=%s\n", YN(mi_has(J("s"), "shared:") == 1), YN(mi_has(J("s"), "master:") == 1));
  mkdir(J("s/a"), 0755);
  mkdir(J("s/b"), 0755);
  mkdir(J("s/c"), 0755);
  mkdir(J("s/d"), 0755);
  /* p：bind 一个 shared 的 → 跟 s 同一组 */
  printf("P2 bind s→p=%s", R(mount(J("s"), J("p"), NULL, MS_BIND, NULL)));
  printf(" p 是 shared=%s", YN(mi_has(J("p"), "shared:") == 1));
  printf(" s 下面挂 a=%s", R(tmpfs(J("s/a"))));
  printf(" p/a 也挂上了=%s", YN(is_mp(J("p/a"))));
  printf(" p 下面挂 b=%s", R(tmpfs(J("p/b"))));
  printf(" s/b 也挂上了=%s\n", YN(is_mp(J("s/b"))));
  /* v：bind 了再设成 slave → 收 s 的、不往回发 */
  printf("P3 bind s→v=%s", R(mount(J("s"), J("v"), NULL, MS_BIND, NULL)));
  printf(" make-slave=%s", R(mount(NULL, J("v"), NULL, MS_SLAVE, NULL)));
  printf(" v 有 master:=%s shared:=%s", YN(mi_has(J("v"), "master:") == 1), YN(mi_has(J("v"), "shared:") == 1));
  printf(" s 下面挂 c=%s", R(tmpfs(J("s/c"))));
  printf(" v/c 也挂上了=%s", YN(is_mp(J("v/c"))));
  printf(" v 下面挂 d=%s", R(tmpfs(J("v/d"))));
  printf(" s/d 没挂上=%s\n", YN(!is_mp(J("s/d"))));
  /* q：bind 了再设成 private → 什么都不传 */
  printf("P4 bind s→q=%s", R(mount(J("s"), J("q"), NULL, MS_BIND, NULL)));
  printf(" make-private=%s", R(mount(NULL, J("q"), NULL, MS_PRIVATE, NULL)));
  mkdir(J("s/e"), 0755);
  printf(" s 下面挂 e=%s", R(tmpfs(J("s/e"))));
  printf(" q/e 没挂上=%s", YN(!is_mp(J("q/e"))));
  printf(" p/e、v/e 挂上了=%s %s\n", YN(is_mp(J("p/e"))), YN(is_mp(J("v/e"))));
  /* 卸也传 */
  printf("P5 卸 s/a=%s", R(umount(J("s/a"))));
  printf(" p/a 也卸了=%s", YN(!is_mp(J("p/a"))));
  printf(" v/a 也卸了=%s", YN(!is_mp(J("v/a"))));
  printf(" 卸 v/c（slave 自己卸）=%s", R(umount(J("v/c"))));
  printf(" s/c 还挂着=%s\n", YN(is_mp(J("s/c"))));
  /* unbindable */
  printf("P6 bind u 到自己=%s", R(mount(J("u"), J("u"), NULL, MS_BIND, NULL)));
  printf(" make-unbindable=%s", R(mount(NULL, J("u"), NULL, MS_UNBINDABLE, NULL)));
  printf(" 再 bind 它=%s\n", R(mount(J("u"), J("u2"), NULL, MS_BIND, NULL)));
  /* 跨命名空间：孩子 unshare（不改传播属性），s 那一组在两边是同一组 */
  int go[2], ready[2], back[2];
  if (pipe(go) || pipe(ready) || pipe(back)) return 1;
  mkdir(J("s/n1"), 0755);
  mkdir(J("s/n2"), 0755);
  pid_t c = fork();
  if (c == 0) {
    char ch;
    if (unshare(CLONE_NEWNS) != 0) _exit(1);
    if (write(ready[1], "r", 1) != 1) _exit(1);
    if (read(go[0], &ch, 1) < 0) {}
    printf("  孩子：外面挂的 s/n1 我这边也挂上了=%s", YN(is_mp(J("s/n1"))));
    printf(" 我挂 s/n2=%s\n", R(tmpfs(J("s/n2"))));
    if (write(back[1], "b", 1) != 1) _exit(1);
    if (read(go[0], &ch, 1) < 0) {}
    _exit(0);
  }
  char ch;
  if (read(ready[0], &ch, 1) != 1) return 1;
  printf("P7 孩子 unshare 了；我挂 s/n1=%s\n", R(tmpfs(J("s/n1"))));
  if (write(go[1], "g", 1) != 1) return 1;
  if (read(back[0], &ch, 1) != 1) return 1;
  printf("P8 孩子挂的 s/n2 我这边也挂上了=%s\n", YN(is_mp(J("s/n2"))));
  if (write(go[1], "g", 1) != 1) return 1;
  waitpid(c, NULL, 0);
  /* make-rprivate：整棵都不传了 */
  printf("P9 s make-rprivate=%s", R(mount(NULL, J("s"), NULL, MS_PRIVATE | MS_REC, NULL)));
  printf(" s 不 shared 了=%s", YN(mi_has(J("s"), "shared:") == 0));
  mkdir(J("s/f"), 0755);
  printf(" 挂 s/f=%s", R(tmpfs(J("s/f"))));
  printf(" p/f 没挂上=%s\n", YN(!is_mp(J("p/f"))));
  return 0;
}

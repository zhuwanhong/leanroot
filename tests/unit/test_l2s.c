/* l2s.c 的单元测试：真文件系统（mkdtemp），验记账的每一步语义。 */
#define _GNU_SOURCE /* O_TMPFILE */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "l2s.h"

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else { printf("✗ %s\n", what); fails++; }
}

static char tmp[256], l2s[300], meta[300];
static lr_l2s_t s;

static void write_file(const char *p, const char *content) {
  FILE *f = fopen(p, "w");
  fputs(content, f);
  fclose(f);
}
static char *read_file(const char *p) {
  static char buf[1024];
  FILE *f = fopen(p, "r");
  if (!f) return NULL;
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = '\0';
  return buf;
}
static int is_symlink(const char *p) {
  /* 本机嵌套 leanroot 对符号链接的 lstat 会 EPERM：readlink 两边都可靠 */
  char b[4096];
  return readlink(p, b, sizeof b - 1) >= 0;
}

int main(void) {
  snprintf(tmp, sizeof tmp, "%s/l2stest-XXXXXX", getenv("TMPDIR") ?: "/tmp");
  if (!mkdtemp(tmp)) { perror("mkdtemp"); return 1; }
  snprintf(l2s, sizeof l2s, "%s/l2s", tmp);
  snprintf(meta, sizeof meta, "%s/meta", tmp);
  mkdir(l2s, 0700);
  mkdir(meta, 0700);
  s.l2s = l2s;
  s.meta = meta;
  char a[400], b[400], c[400];
  snprintf(a, sizeof a, "%s/a", tmp);
  snprintf(b, sizeof b, "%s/b", tmp);
  snprintf(c, sizeof c, "%s/c", tmp);

  /* 1. 普通文件 → 两个 l2s 链接 */
  write_file(a, "hello\n");
  chmod(a, 0644);
  int handled = 0;
  ok(lr_l2s_make_link(&s, a, b, 0, &handled) == 0 && handled == 1, "link(a,b) 接管");
  ok(is_symlink(a) && is_symlink(b), "a、b 都变成符号链接");
  ok(!strcmp(read_file(a), "hello\n"), "内容还在（经链接读得到）");
  struct stat sa, sb;
  ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_mode == (S_IFREG | 0644) && sa.st_nlink == 2,
     "stat 报普通文件、权限位原样（0644，不是 0600）、nlink=2"); /* git 本地克隆核 mode */
  ok(lr_l2s_fake_stat(&s, b, &sb) == 1 && sb.st_ino == sa.st_ino && sb.st_dev == sa.st_dev && sb.st_size == 6 && sa.st_size == 6,
     "两个名字报同一个 inode、大小是真文件的（6，不是符号链接目标路径的长度）");

  /* 2. 再链一条 → nlink=3 */
  ok(lr_l2s_make_link(&s, b, c, 0, &handled) == 0 && handled == 1, "link(b,c) 接管");
  ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_nlink == 3, "nlink=3");

  /* 3. 已存在 → EEXIST */
  ok(lr_l2s_make_link(&s, a, b, 0, &handled) == -17 && handled == 1, "link 到已存在 → EEXIST");

  /* 4. 真符号链接不接管（内核照常硬链） */
  char real[400], lnk[400], n2[400];
  snprintf(real, sizeof real, "%s/real", tmp);
  snprintf(lnk, sizeof lnk, "%s/lnk", tmp);
  snprintf(n2, sizeof n2, "%s/n2", tmp);
  write_file(real, "x");
  ok(symlink("real", lnk) == 0, "建测试符号链接");
  ok(lr_l2s_make_link(&s, lnk, n2, 0, &handled) == 0 && handled == 0, "真的符号链接不接管");
  unlink(n2);

  /* 5. unlink 计数：3 → 2 → 1 → 0 清场 */
  ok(lr_l2s_unlink(&s, c, &handled) == 0 && handled == 1, "unlink(c)");
  ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_nlink == 2, "nlink=2");
  ok(lr_l2s_unlink(&s, b, &handled) == 0 && handled == 1, "unlink(b)");
  ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_nlink == 1, "nlink=1");
  ok(lr_l2s_unlink(&s, a, &handled) == 0 && handled == 1, "unlink(a)");
  struct stat st;
  ok(lstat(a, &st) != 0, "最后一个链接没了之后 a 不在");
  /* l2s 目录里真文件和旁证都收掉了 */
  {
    char glob[400];
    snprintf(glob, sizeof glob, "ls %s | wc -l", l2s);
    FILE *p = popen(glob, "r");
    int n = -1;
    if (p) { if (fscanf(p, "%d", &n) != 1) n = -1; pclose(p); }
    ok(n == 0, "l2s 目录清空");
    snprintf(glob, sizeof glob, "ls %s | wc -l", meta);
    p = popen(glob, "r");
    n = -1;
    if (p) { if (fscanf(p, "%d", &n) != 1) n = -1; pclose(p); }
    ok(n == 0, "meta 目录清空");
  }

  /* 6. 不是 l2s 链接的 unlink 不接管 */
  write_file(real, "y");
  ok(lr_l2s_unlink(&s, real, &handled) == 0 && handled == 0, "普通文件 unlink 不接管");
  unlink(real);

  /* 6.5 rename 覆盖：两个链接时覆盖一个 → nlink 从 2 到 1；
     只有一个时覆盖 → 真文件和旁证清场 */
  write_file(a, "v1");
  ok(lr_l2s_make_link(&s, a, b, 0, &handled) == 0 && handled == 1, "再建一对");
  ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_nlink == 2, "覆盖前 nlink=2");
  {
    char t[4096];
    ssize_t tl = readlink(b, t, sizeof t - 1);
    ok(tl > 0, "拿到 b 的 target");
    t[tl] = 0;
    ok(lr_l2s_drop_target(&s, t) == 0, "drop_target（覆盖 b）");
    ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_nlink == 1, "覆盖后 nlink=1");
    ok(lr_l2s_drop_target(&s, t) == 0, "drop_target（覆盖最后一个）");
    /* 真文件和旁证没了；a 的链接还在但断了 */
    struct stat st2;
    ok(stat(t, &st2) != 0, "真文件收掉");
    ok(is_symlink(a), "a 的链接还在（断链交给内核的语义）");
    unlink(a);
  }

  /* 7. target_in */
  ok(lr_l2s_target_in(&s, l2s) == 1, "l2s 本身算");
  {
    char t[400];
    snprintf(t, sizeof t, "%s/x", l2s);
    ok(lr_l2s_target_in(&s, t) == 1, "l2s 里的文件算");
  }
  ok(lr_l2s_target_in(&s, "/other/thing") == 0, "别的路径不算");
  ok(lr_l2s_target_in(&s, "relative") == 0, "相对路径不算");

  /* 8. 给开着的描述符起名字（linkat(/proc/<pid>/fd/N, …, AT_SYMLINK_FOLLOW)，apk-tools 3 的写法）。
     这个进程自己就是「tracee」：/proc/self/fd/N 指的正是它自己的描述符。 */
  {
    char fdp[64], named[400], other[400];
    snprintf(named, sizeof named, "%s/named", tmp);
    snprintf(other, sizeof other, "%s/other", tmp);
    /* 8.1 O_TMPFILE：没有名字的文件 → 复制成一个新文件，不是硬链接 */
    int t = open(tmp, O_RDWR | O_TMPFILE, 0640);
    ok(t >= 0, "O_TMPFILE 开得出来（这台机器的 /tmp 支持）");
    if (t >= 0) {
      ok(write(t, "tmpfile\n", 8) == 8, "往没有名字的文件里写");
      fchmod(t, 0640);
      struct stat a, b;
      fstat(t, &a);
      snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", t);
      ok(lr_l2s_link_fd(&s, fdp, named, &handled) == 0 && handled == 1, "没有名字的文件：接管、起名字成功");
      ok(!is_symlink(named) && stat(named, &b) == 0 && S_ISREG(b.st_mode), "新名字是个普通文件（不是 l2s 链接）");
      ok(b.st_ino != a.st_ino, "是一份拷贝，不是硬链接（安卓上硬链接建不了）");
      ok((b.st_mode & 07777) == 0640, "权限位照原样（不吃 tracer 的 umask）");
      const char *got = read_file(named);
      ok(got && !strcmp(got, "tmpfile\n"), "内容一字不差");
      ok(lseek(t, 0, SEEK_CUR) == 8, "tracee 那个描述符的读写位置没被动过");
      ok(lr_l2s_link_fd(&s, fdp, named, &handled) == -EEXIST && handled == 1, "同一个名字再起一次 → EEXIST");
      close(t);
      unlink(named);
    }
    /* 8.2 还有名字的文件：等于再起一个名字 → 走 l2s（两个都变成链接） */
    write_file(a, "named\n");
    int f = open(a, O_RDONLY);
    snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", f);
    ok(lr_l2s_link_fd(&s, fdp, named, &handled) == 0 && handled == 1, "有名字的文件：接管");
    ok(is_symlink(a) && is_symlink(named), "两个名字都成了 l2s 链接");
    ok(lr_l2s_fake_stat(&s, named, &sa) == 1 && sa.st_nlink == 2, "nlink=2");
    close(f);
    /* 8.3 经 l2s 链接打开的（描述符背后是 l2s 里的真文件）→ new 也指过去，计数 +1 */
    f = open(a, O_RDONLY);
    snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", f);
    ok(lr_l2s_link_fd(&s, fdp, other, &handled) == 0 && handled == 1 && is_symlink(other), "开着的是 l2s 真文件：new 也指过去");
    ok(lr_l2s_fake_stat(&s, a, &sa) == 1 && sa.st_nlink == 3, "nlink=3");
    close(f);
    lr_l2s_unlink(&s, other, &handled);
    lr_l2s_unlink(&s, named, &handled);
    lr_l2s_unlink(&s, a, &handled);
    /* 8.4 不是普通文件（管道）→ 不接管，交给内核 */
    int pp[2];
    ok(pipe(pp) == 0, "建管道");
    snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", pp[0]);
    ok(lr_l2s_link_fd(&s, fdp, named, &handled) == 0 && handled == 0, "管道不接管");
    close(pp[0]);
    close(pp[1]);
    /* 8.5 描述符不存在 → 不接管 */
    ok(lr_l2s_link_fd(&s, "/proc/self/fd/987654", named, &handled) == 0 && handled == 0, "不存在的描述符不接管");
  }

  printf(fails ? "\n%d 条不过\n" : "\n全过\n", fails);
  return fails ? 1 : 0;
}

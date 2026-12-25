/* 回归探针：模拟挂载一开（g_rec_on），leanroot 的「描述符的账」开始按 (dev, ino) 记开 / chdir 那一刻的路径。
   目录改名、删掉之后账不改，inode 还会被新目录复用，rec_find 又会退到别的进程的记录上 ——
   所以**相对路径的基准目录必须实时问内核**（/proc/<pid>/cwd、/proc/<pid>/fd/<n>），账只能拿来在别名绑定里挑前缀。
   89e9b11 照账答：继承当前目录（或目录描述符）的子进程落到了「改名前的旧名字」或「已经删掉的目录」上。

   用法：stalebase [目录] [inode 复用那格最多翻几次，默认 20000]（目录默认 /tmp/stalebase）。
    三格全对印一行 PASS；哪格不对印 FAIL …，退出码 1；inode 复用那格在这台文件系统上等不到，印 PASS (inode-reused 没验到 …)。
   在真内核上（不经 leanroot）跑也该是 PASS —— 那就是这几格要的答案。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails = 0;
static int skipped = 0; /* 在这台的文件系统上验不到的格（inode 不复用的 tmpfs 等）：不算过也不算挂，如实印出来 */

static void fail(const char *what, const char *detail) {
  printf("FAIL %s: %s\n", what, detail ? detail : "");
  fails++;
}

static void join(char *out, size_t n, const char *base, const char *name) {
  snprintf(out, n, "%s/%s", base, name);
}

/* 子进程（继承当前目录，自己没 chdir 过）：用相对路径建一个文件。建成回 0；建不成把 errno 写进 err（调用方填） */
static int child_creates_rel(const char *name, int *err) {
  int pfd[2];
  if (pipe(pfd) != 0) return -1;
  pid_t c = fork();
  if (c == 0) {
    close(pfd[0]);
    int fd = open(name, O_CREAT | O_WRONLY, 0644);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    if (write(pfd[1], &e, sizeof e) != (ssize_t)sizeof e) _exit(3);
    _exit(0);
  }
  close(pfd[1]);
  int e = -1;
  ssize_t got = read(pfd[0], &e, sizeof e);
  close(pfd[0]);
  int st = 0;
  waitpid(c, &st, 0);
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || got != (ssize_t)sizeof e) return -1;
  if (err) *err = e;
  return e == 0 ? 0 : 1;
}

/* 子进程（继承一个目录描述符）：openat(fd, name, O_CREAT) */
static int child_creates_at(int dfd, const char *name, int *err) {
  int pfd[2];
  if (pipe(pfd) != 0) return -1;
  pid_t c = fork();
  if (c == 0) {
    close(pfd[0]);
    int fd = openat(dfd, name, O_CREAT | O_WRONLY, 0644);
    int e = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    if (write(pfd[1], &e, sizeof e) != (ssize_t)sizeof e) _exit(3);
    _exit(0);
  }
  close(pfd[1]);
  int e = -1;
  ssize_t got = read(pfd[0], &e, sizeof e);
  close(pfd[0]);
  int st = 0;
  waitpid(c, &st, 0);
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || got != (ssize_t)sizeof e) return -1;
  if (err) *err = e;
  return e == 0 ? 0 : 1;
}

/* 一、当前目录改名：账上记的是旧名字，继承它的子进程不能落到旧名字上 */
static void case_cwd_renamed(const char *base) {
  char d[4096], d2[4096];
  join(d, sizeof d, base, "ren");
  join(d2, sizeof d2, base, "ren2");
  if (mkdir(d, 0755) != 0) { fail("cwd-renamed: mkdir", strerror(errno)); return; }
  if (chdir(d) != 0) { fail("cwd-renamed: chdir", strerror(errno)); return; }
  if (rename(d, d2) != 0) { fail("cwd-renamed: rename", strerror(errno)); return; }
  int e = 0;
  int rc = child_creates_rel("x", &e);
  struct stat st;
  if (rc < 0) fail("cwd-renamed: 子进程没跑成", NULL);
  else if (rc > 0) fail("cwd-renamed: 子进程的相对路径落到了改名前的旧目录", strerror(e));
  else if (stat("x", &st) != 0) fail("cwd-renamed: 文件不在改名后的目录里", strerror(errno));
  if (chdir(base) != 0) fail("cwd-renamed: chdir 回去", strerror(errno));
}

/* 二、目录描述符改名：账上记的是旧名字，继承这个描述符的子进程不能落到旧名字上 */
static void case_dirfd_renamed(const char *base) {
  char d[4096], d2[4096], f[4096];
  join(d, sizeof d, base, "fdren");
  join(d2, sizeof d2, base, "fdren2");
  join(f, sizeof f, d2, "y");
  if (mkdir(d, 0755) != 0) { fail("dirfd-renamed: mkdir", strerror(errno)); return; }
  int dfd = open(d, O_RDONLY | O_DIRECTORY);
  if (dfd < 0) { fail("dirfd-renamed: open", strerror(errno)); return; }
  if (rename(d, d2) != 0) { fail("dirfd-renamed: rename", strerror(errno)); close(dfd); return; }
  int e = 0;
  int rc = child_creates_at(dfd, "y", &e);
  struct stat st;
  if (rc < 0) fail("dirfd-renamed: 子进程没跑成", NULL);
  else if (rc > 0) fail("dirfd-renamed: openat 落到了改名前的旧目录", strerror(e));
  else if (stat(f, &st) != 0) fail("dirfd-renamed: 文件不在改名后的目录里", strerror(errno));
  close(dfd);
}

/* 三、删掉再复用 inode：别的进程 chdir 进 A 再退出（账上留一条 A），A 删掉，新目录 B 拿到同一个 inode 号；
   继承 B 的子进程不能落到已经删掉的 A 上 */
static void case_inode_reused(const char *base, long max_iter) {
  char a[4096], b[4096], ax[4096];
  join(a, sizeof a, base, "ino_a");
  join(b, sizeof b, base, "ino_b");
  join(ax, sizeof ax, a, "z");
  if (mkdir(a, 0755) != 0) { fail("inode-reused: mkdir a", strerror(errno)); return; }
  struct stat st;
  if (stat(a, &st) != 0) { fail("inode-reused: stat a", strerror(errno)); return; }
  ino_t ino_a = st.st_ino;
  pid_t q = fork();
  if (q == 0) _exit(chdir(a) == 0 ? 0 : 3);
  int stq = 0;
  waitpid(q, &stq, 0);
  if (!WIFEXITED(stq) || WEXITSTATUS(stq) != 0) { fail("inode-reused: 那个子进程没 chdir 成", NULL); return; }
  if (rmdir(a) != 0) { fail("inode-reused: rmdir a", strerror(errno)); return; }
  int found = 0;
  for (long i = 0; i < max_iter; i++) {
    if (mkdir(b, 0755) != 0) { fail("inode-reused: mkdir b", strerror(errno)); return; }
    if (stat(b, &st) != 0) { fail("inode-reused: stat b", strerror(errno)); return; }
    if (st.st_ino == ino_a) { found = 1; break; }
    if (rmdir(b) != 0) { fail("inode-reused: rmdir b", strerror(errno)); return; }
  }
  if (!found) {
    /* tmpfs 的 inode 号只增不复用，翻多少次都等不到；ptrace 跑在 QEMU 里一次要几十毫秒，翻几万次会超时。
       没等到就是「这一格没验到」：印出来、不假装过（调用方要严格就不给上限、在会复用 inode 的文件系统上跑）。 */
    unlink(b);
    rmdir(b);
    skipped++;
    return;
  }
  if (chdir(b) != 0) { fail("inode-reused: chdir b", strerror(errno)); return; }
  int e = 0;
  int rc = child_creates_rel("z", &e);
  if (rc < 0) fail("inode-reused: 子进程没跑成", NULL);
  else if (rc > 0) fail("inode-reused: 子进程的相对路径落到了已经删掉的旧目录", strerror(e));
  else {
    if (stat("z", &st) != 0) fail("inode-reused: 文件不在新目录里", strerror(errno));
    if (stat(ax, &st) == 0) fail("inode-reused: 文件跑进了旧目录的名字底下", NULL);
  }
  if (chdir(base) != 0) fail("inode-reused: chdir 回去", strerror(errno));
}

int main(int argc, char **argv) {
  const char *base = argc > 1 ? argv[1] : "/tmp/stalebase";
  /* 第二个参数：inode 复用那一格最多翻几次目录（默认 2 万；QEMU 里给小一点）。翻不到算「没验到」 */
  long max_iter = argc > 2 ? atol(argv[2]) : 20000;
  if (max_iter <= 0) max_iter = 20000;
  char mnt[4096];
  if (mkdir(base, 0755) != 0 && errno != EEXIST) { printf("FAIL mkdir %s: %s\n", base, strerror(errno)); return 1; }
  join(mnt, sizeof mnt, base, "mnt");
  if (mkdir(mnt, 0755) != 0 && errno != EEXIST) { printf("FAIL mkdir %s: %s\n", mnt, strerror(errno)); return 1; }
  /* 这一趟的第一次模拟挂载：账从这一刻起记（没挂上的话后面几格照样跑，只是验不到「账开了」那一层） */
  if (mount("tmpfs", mnt, "tmpfs", 0, NULL) != 0) fail("mount（账没开，后面几格验不到它）", strerror(errno));
  if (chdir(base) != 0) { printf("FAIL chdir %s: %s\n", base, strerror(errno)); return 1; }
  case_cwd_renamed(base);
  case_dirfd_renamed(base);
  case_inode_reused(base, max_iter);
  if (umount(mnt) != 0) fail("umount", strerror(errno));
  if (fails) { printf("FAIL (%d)\n", fails); return 1; }
  if (skipped) printf("PASS (inode-reused 没验到：这个文件系统的 inode 不复用)\n");
  else printf("PASS\n");
  return 0;
}

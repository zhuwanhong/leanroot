#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails = 0;

static void check_eq(const char *what, const char *got, const char *want) {
  if (!got || strcmp(got, want) != 0) {
    printf("FAIL %s: got=[%s] want=[%s]\n", what, got ? got : "(null)", want);
    fails++;
  }
}

static void check_cond(const char *what, int ok, int err) {
  if (!ok) {
    printf("FAIL %s: errno=%d (%s)\n", what, err, strerror(err));
    fails++;
  }
}

static int readlink_str(const char *path, char *buf, size_t n) {
  ssize_t k = readlink(path, buf, n - 1);
  if (k < 0) return -1;
  buf[k] = '\0';
  return 0;
}

int main(void) {
  char buf[4096], rbuf[4096];

  /* 1. Initial -w /work: getcwd, raw SYS_getcwd return len (NUL-inclusive), /proc/self/cwd */
  check_eq("init getcwd", getcwd(buf, sizeof buf), "/work");
  long raw = syscall(SYS_getcwd, buf, sizeof buf);
  check_cond("init raw getcwd rc", raw == (long)(strlen("/work") + 1), errno);
  check_eq("init raw getcwd buf", buf, "/work");
  check_cond("init readlink cwd", readlink_str("/proc/self/cwd", rbuf, sizeof rbuf) == 0, errno);
  check_eq("init /proc/self/cwd", rbuf, "/work");

  /* 8. Small buffer -ERANGE vs exact guest length (host /tmp/ba-host is longer than /work!) */
  errno = 0;
  long sr = syscall(SYS_getcwd, buf, 4);
  check_cond("small getcwd(4) returns -1 ERANGE", sr == -1 && errno == ERANGE, errno);
  errno = 0;
  sr = syscall(SYS_getcwd, buf, 6);
  check_cond("exact guest getcwd(6) succeeds", sr == 6, errno);
  check_eq("exact guest getcwd(6) buf", buf, "/work");

  /* 2. Exact git submodule reproduction: depth 7 under /work -> 7 '../' -> depth 9 under /root/projects/demo */
  const char *mod_dir = "/work/.git/worktrees/wt01/modules/third_party/submod";
  const char *wt_sub_rel = "../../../../../../../root/projects/demo/.worktrees/wt01/third_party/submod";
  const char *wt_sub_abs = "/root/projects/demo/.worktrees/wt01/third_party/submod";
  check_cond("chdir mod_dir", chdir(mod_dir) == 0, errno);
  check_eq("mod_dir getcwd", getcwd(buf, sizeof buf), mod_dir);
  check_cond("mod_dir readlink cwd", readlink_str("/proc/self/cwd", rbuf, sizeof rbuf) == 0, errno);
  check_eq("mod_dir /proc/self/cwd", rbuf, mod_dir);
  check_cond("chdir 7 ../ to wt_sub", chdir(wt_sub_rel) == 0, errno);
  check_eq("wt_sub getcwd", getcwd(buf, sizeof buf), wt_sub_abs);

  /* 3. open(".") + chdir + fchdir + openat(dirfd, ...) + readlink("/proc/self/fd/N") */
  const char *deep = "/work/sub/deep";
  check_cond("chdir deep", chdir(deep) == 0, errno);
  int fd = open(".", O_RDONLY | O_DIRECTORY);
  check_cond("open . in deep", fd >= 0, errno);
  char fdlink[64];
  snprintf(fdlink, sizeof fdlink, "/proc/self/fd/%d", fd);
  check_cond("readlink fd", readlink_str(fdlink, rbuf, sizeof rbuf) == 0, errno);
  check_eq("readlink fd == /work/sub/deep", rbuf, deep);

  check_cond("chdir /tmp", chdir("/tmp") == 0, errno);
  check_eq("/tmp getcwd", getcwd(buf, sizeof buf), "/tmp");
  check_cond("fchdir(fd)", fchdir(fd) == 0, errno);
  check_eq("after fchdir getcwd", getcwd(buf, sizeof buf), deep);

  int mfd = openat(fd, "../../../root/projects/demo/marker", O_RDONLY);
  check_cond("openat via aliased dirfd", mfd >= 0, errno);
  if (mfd >= 0) {
    char mb[64];
    ssize_t mn = read(mfd, mb, sizeof mb - 1);
    close(mfd);
    mb[mn > 0 ? mn : 0] = '\0';
    check_eq("marker via openat", mb, "ok\n");
  }

  /* 7. Magic link /proc/self/cwd/../../../root/projects/demo/marker */
  int magic_fd = open("/proc/self/cwd/../../../root/projects/demo/marker", O_RDONLY);
  check_cond("open via /proc/self/cwd magic link", magic_fd >= 0, errno);
  if (magic_fd >= 0) {
    char mb[64];
    ssize_t mn = read(magic_fd, mb, sizeof mb - 1);
    close(magic_fd);
    mb[mn > 0 ? mn : 0] = '\0';
    check_eq("marker via magic link", mb, "ok\n");
  }

  /* 4. dup(fd) + fchdir(dupfd) */
  int dfd = dup(fd);
  check_cond("dup(fd)", dfd >= 0, errno);
  check_cond("chdir /tmp before dup fchdir", chdir("/tmp") == 0, errno);
  check_cond("fchdir(dupfd)", fchdir(dfd) == 0, errno);
  check_eq("after dup fchdir getcwd", getcwd(buf, sizeof buf), deep);
  close(dfd);

  /* 5. Rename-safety: cwd stays under /work and reflects new name immediately */
  check_cond("chdir /work/ren_a", chdir("/work/ren_a") == 0, errno);
  check_eq("ren_a getcwd", getcwd(buf, sizeof buf), "/work/ren_a");
  check_cond("rename ren_a -> ren_b", rename("/work/ren_a", "/work/ren_b") == 0, errno);
  check_eq("after rename getcwd", getcwd(buf, sizeof buf), "/work/ren_b");
  check_cond("rename ren_b -> ren_a (restore)", rename("/work/ren_b", "/work/ren_a") == 0, errno);

  /* 6. fork inheritance of cwd preference and aliased dirfd */
  check_cond("chdir /work/sub before fork", chdir("/work/sub") == 0, errno);
  pid_t pid = fork();
  check_cond("fork", pid >= 0, errno);
  if (pid == 0) {
    int cfail = 0;
    if (!getcwd(buf, sizeof buf) || strcmp(buf, "/work/sub") != 0) cfail |= 1;
    if (chdir("/tmp") != 0) cfail |= 2;
    if (fchdir(fd) != 0) cfail |= 4;
    if (!getcwd(buf, sizeof buf) || strcmp(buf, deep) != 0) cfail |= 8;
    if (chdir("/tmp") != 0) cfail |= 16;
    _exit(cfail);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  check_cond("child exited 0", WIFEXITED(st) && WEXITSTATUS(st) == 0, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  check_eq("parent cwd unchanged after child chdir", getcwd(buf, sizeof buf), "/work/sub");

  close(fd);
  if (fails == 0) {
    printf("PASS\n");
    return 0;
  }
  printf("FAIL count=%d\n", fails);
  return 1;
}

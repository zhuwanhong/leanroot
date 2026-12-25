// 路径的最后一段、几个带 flags 的系统调用的语义：同一个二进制原生跑一趟、leanroot 里跑一趟，逐行一样。
// 参数：<工作目录>（会建；里面的东西先清掉）。每行「名字: 结果」。
//
// 2026-11-19 之前 leanroot 在这些地方跟内核不一样（实测，每一条都是「翻译的时候一律跟了最后一段的符号链接」或者没管那个 flags）：
//   O_CREAT|O_EXCL、mkdir、mknod 撞上悬空的符号链接：内核 EEXIST，leanroot 在链接**指向**的地方建出了东西、回成功；
//   O_NOFOLLOW：内核 ELOOP（带 O_PATH 是打开链接本身），leanroot 打开了它指向的文件；
//   faccessat2(AT_SYMLINK_NOFOLLOW) 问悬空的链接：内核 0，leanroot ENOENT；
//   /proc/<自己的 pid>/cwd/名字、/proc/<pid>/fd/<n>/名字：内核找得到，leanroot ENOENT；
//   execveat(fd, "", AT_EMPTY_PATH)（fexecve）、execveat(目录 fd, "相对路径")：内核能执行，leanroot ENOENT；
//   openat2 的 RESOLVE_BENEATH / IN_ROOT / NO_SYMLINKS：leanroot 下一律 EXDEV / 不拦 / ENOENT。
// 只有 io_uring_setup 那一行是故意不一样的：leanroot 回 ENOSYS（见 syscalls.c），考卷单独认它。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void show(const char *name, long rc) { printf("%s: %s\n", name, rc >= 0 ? "ok" : strerrorname_np(errno)); }
static void made(const char *what) { printf("  链接指向的地方被建出来了: %s\n", access(what, F_OK) == 0 ? "YES" : "no"); }

int main(int argc, char **argv) {
  if (argc > 2 && !strcmp(argv[1], "--reexec")) { /* 下面「把自己再跑一遍」跑起来的那一份 */
    printf("execve(/proc/self/exe)（把自己再跑一遍）: ok，带过来的参数 %s\n", argv[2]);
    return 0;
  }
  const char *d = argc > 1 ? argv[1] : "/tmp/semp";
  char p[512], q[512];
  int fd;
  setvbuf(stdout, NULL, _IONBF, 0); /* 下面有 fork：不缓冲，免得孩子把父进程没写出去的再写一遍 */
  mkdir(d, 0755);
  if (chdir(d)) { perror("chdir"); return 1; }
  if (system("rm -rf ./* 2>/dev/null")) {}

  /* ── 名字已经是个（悬空的）符号链接：建东西的那几个不许跟过去 ── */
  if (symlink("nowhere", "dl")) {}
  fd = open("dl", O_CREAT | O_EXCL | O_WRONLY, 0644);
  show("open(O_CREAT|O_EXCL) 撞上悬空链接", fd);
  if (fd >= 0) close(fd);
  made("nowhere");
  unlink("nowhere");
  if (symlink("nodir", "dl2")) {}
  show("mkdir 撞上悬空链接", mkdir("dl2", 0755));
  made("nodir");
  rmdir("nodir");
  if (symlink("nofifo", "dl3")) {}
  show("mknod(FIFO) 撞上悬空链接", mknod("dl3", S_IFIFO | 0644, 0));
  made("nofifo");
  unlink("nofifo");
  fd = open("dl", O_CREAT | O_WRONLY, 0644); /* 不带 O_EXCL：照常跟过去、在那儿建 */
  show("open(O_CREAT) 不带 O_EXCL 撞上悬空链接", fd);
  if (fd >= 0) close(fd);
  made("nowhere");

  /* ── O_NOFOLLOW ── */
  fd = open("real", O_CREAT | O_WRONLY, 0644);
  if (fd >= 0 && write(fd, "hello", 5)) {}
  close(fd);
  if (symlink("real", "sl")) {}
  fd = open("sl", O_RDONLY | O_NOFOLLOW);
  show("open(O_NOFOLLOW) 开符号链接", fd);
  if (fd >= 0) close(fd);
  fd = open("sl", O_PATH | O_NOFOLLOW);
  if (fd >= 0) {
    struct stat st;
    fstat(fd, &st);
    printf("open(O_PATH|O_NOFOLLOW): ok 开到的是%s\n", S_ISLNK(st.st_mode) ? "链接本身" : S_ISREG(st.st_mode) ? "它指向的文件" : "别的");
    close(fd);
  } else show("open(O_PATH|O_NOFOLLOW)", fd);
  mkdir("rd", 0755);
  if (symlink("rd", "sld")) {}
  fd = open("sld", O_RDONLY | O_NOFOLLOW | O_DIRECTORY);
  show("open(O_NOFOLLOW|O_DIRECTORY) 开指向目录的链接", fd);
  if (fd >= 0) close(fd);
  snprintf(p, sizeof p, "%s/sl", d);
  fd = open(p, O_RDONLY | O_NOFOLLOW);
  show("open(O_NOFOLLOW) 绝对路径", fd);
  if (fd >= 0) close(fd);
  fd = open("real", O_RDONLY | O_NOFOLLOW);
  show("open(O_NOFOLLOW) 开普通文件", fd);
  if (fd >= 0) close(fd);
  if (link("real", "hard") == 0) { /* 硬链接（-l 下是指进 l2s 仓库的符号链接，客体眼里是普通文件）：带 O_NOFOLLOW 照样打得开 */
    fd = open("hard", O_RDONLY | O_NOFOLLOW);
    show("open(O_NOFOLLOW) 开硬链接出来的名字", fd);
    if (fd >= 0) close(fd);
    fd = open("real", O_RDONLY | O_NOFOLLOW);
    show("open(O_NOFOLLOW) 开被硬链接过的原名", fd);
    if (fd >= 0) close(fd);
    fd = open("hard", O_CREAT | O_EXCL | O_WRONLY, 0644);
    show("open(O_CREAT|O_EXCL) 撞上硬链接出来的名字", fd);
    if (fd >= 0) close(fd);
  } else show("link", -1);

  /* ── 带 flags 的那几个 ── */
  show("faccessat2(AT_SYMLINK_NOFOLLOW) 问悬空链接", syscall(SYS_faccessat2, AT_FDCWD, "dl3", F_OK, AT_SYMLINK_NOFOLLOW));
  show("faccessat2 不带 flags 问悬空链接", syscall(SYS_faccessat2, AT_FDCWD, "dl3", F_OK, 0));
  {
    struct stat a, b;
    stat("real", &a);
    struct timespec ts[2] = {{1000, 0}, {1000, 0}};
    long rc = utimensat(AT_FDCWD, "sl", ts, AT_SYMLINK_NOFOLLOW);
    stat("real", &b);
    printf("utimensat(AT_SYMLINK_NOFOLLOW): %s 目标的时间%s\n", rc == 0 ? "ok" : strerrorname_np(errno), a.st_mtime == b.st_mtime ? "没动" : "被改了");
  }
  {
    long rc = syscall(425 /* io_uring_setup */, 4, NULL);
    printf("io_uring_setup(4, NULL): %s\n", rc >= 0 ? "ok" : strerrorname_np(errno));
  }

  /* ── /proc/<数字 pid>/cwd、root、fd/<n> 后面接路径 ── */
  snprintf(p, sizeof p, "/proc/%d/cwd/real", getpid());
  fd = open(p, O_RDONLY);
  show("open /proc/<pid>/cwd/名字", fd);
  if (fd >= 0) close(fd);
  snprintf(p, sizeof p, "/proc/%d/root%s/real", getpid(), d);
  fd = open(p, O_RDONLY);
  show("open /proc/<pid>/root/…/名字", fd);
  if (fd >= 0) close(fd);
  {
    int dfd = open(".", O_RDONLY | O_DIRECTORY);
    snprintf(p, sizeof p, "/proc/%d/fd/%d/real", getpid(), dfd);
    fd = open(p, O_RDONLY);
    show("open /proc/<pid>/fd/<n>/名字", fd);
    if (fd >= 0) close(fd);
    snprintf(p, sizeof p, "/proc/self/fd/%d/real", dfd);
    fd = open(p, O_RDONLY);
    show("open /proc/self/fd/<n>/名字", fd);
    if (fd >= 0) close(fd);
    struct stat st;
    snprintf(p, sizeof p, "/proc/%d/cwd", getpid());
    printf("stat /proc/<pid>/cwd: %s\n", stat(p, &st) == 0 && S_ISDIR(st.st_mode) ? "是个目录" : "不对");
    close(dfd);
  }

  /* ── execveat ── */
  {
    pid_t c = fork();
    if (c == 0) {
      int xfd = open("/bin/true", O_RDONLY | O_CLOEXEC);
      char *av[] = {"true", NULL}, *ev[] = {NULL};
      syscall(SYS_execveat, xfd, "", av, ev, AT_EMPTY_PATH);
      printf("execveat(fd, \"\", AT_EMPTY_PATH)（fexecve）: %s\n", strerrorname_np(errno));
      _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) printf("execveat(fd, \"\", AT_EMPTY_PATH)（fexecve）: ok\n");
    else if (!WIFEXITED(st) || WEXITSTATUS(st) != 99) printf("execveat(fd, \"\", AT_EMPTY_PATH)（fexecve）: 退出状态 %#x\n", st);
  }
  {
    pid_t c = fork();
    if (c == 0) {
      int dfd = open("/bin", O_RDONLY | O_DIRECTORY);
      char *av[] = {"true", NULL}, *ev[] = {NULL};
      syscall(SYS_execveat, dfd, "true", av, ev, 0);
      printf("execveat(目录 fd, 相对路径): %s\n", strerrorname_np(errno));
      _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) printf("execveat(目录 fd, 相对路径): ok\n");
  }
  {
    pid_t c = fork();
    if (c == 0) {
      char *av[] = {"sl2", NULL}, *ev[] = {NULL};
      if (symlink("/bin/true", "sl2")) {}
      syscall(SYS_execveat, AT_FDCWD, "sl2", av, ev, AT_SYMLINK_NOFOLLOW);
      printf("execveat(AT_SYMLINK_NOFOLLOW) 执行符号链接: %s\n", strerrorname_np(errno));
      _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) printf("execveat(AT_SYMLINK_NOFOLLOW) 执行符号链接: ok\n");
  }
  { /* execve("/proc/self/exe")：busybox 的 applet、Go / Rust 的工具常这样把自己再跑一遍。leanroot 里那个链接在内核眼里指的是 loader */
    pid_t c = fork();
    if (c == 0) {
      char *av[] = {"again", "--reexec", "x1", NULL}, *ev[] = {NULL};
      execve("/proc/self/exe", av, ev);
      printf("execve(/proc/self/exe)（把自己再跑一遍）: %s\n", strerrorname_np(errno));
      _exit(99);
    }
    int st;
    waitpid(c, &st, 0);
    if (!WIFEXITED(st) || (WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 99)) printf("execve(/proc/self/exe)（把自己再跑一遍）: 退出状态 %#x\n", st);
    char pp[64];
    snprintf(pp, sizeof pp, "/proc/%d/exe", (int)getpid());
    c = fork(); /* 用进程号写的那种：父进程的 exe（也是这个程序） */
    if (c == 0) {
      char *av[] = {"again", "--reexec", "x2", NULL}, *ev[] = {NULL};
      execve(pp, av, ev);
      printf("execve(/proc/<父进程>/exe): %s\n", strerrorname_np(errno));
      _exit(99);
    }
    waitpid(c, &st, 0);
  }

  /* ── openat2 的 RESOLVE_* ── */
  {
    int dfd = open(".", O_RDONLY | O_DIRECTORY);
    struct open_how how = { .flags = O_RDONLY, .resolve = RESOLVE_BENEATH };
    fd = syscall(SYS_openat2, dfd, "real", &how, sizeof how);
    show("openat2 BENEATH 普通的", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "rd/../real", &how, sizeof how);
    show("openat2 BENEATH 带 .. 但没出去", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "../../etc/passwd", &how, sizeof how);
    show("openat2 BENEATH 用 .. 爬出去", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "/etc/passwd", &how, sizeof how);
    show("openat2 BENEATH 给绝对路径", fd);
    if (fd >= 0) close(fd);
    if (symlink("/etc/passwd", "abs")) {}
    fd = syscall(SYS_openat2, dfd, "abs", &how, sizeof how);
    show("openat2 BENEATH 经绝对的符号链接", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "sl", &how, sizeof how);
    show("openat2 BENEATH 经相对的符号链接", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "hard", &how, sizeof how);
    show("openat2 BENEATH 开硬链接出来的名字", fd);
    if (fd >= 0) close(fd);
    how.resolve = RESOLVE_NO_SYMLINKS;
    fd = syscall(SYS_openat2, dfd, "sl", &how, sizeof how);
    show("openat2 NO_SYMLINKS 开符号链接", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "sld/../real", &how, sizeof how);
    show("openat2 NO_SYMLINKS 中间段是符号链接", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "real", &how, sizeof how);
    show("openat2 NO_SYMLINKS 普通的", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "hard", &how, sizeof how);
    show("openat2 NO_SYMLINKS 开硬链接出来的名字", fd);
    if (fd >= 0) close(fd);
    how.resolve = RESOLVE_IN_ROOT;
    fd = syscall(SYS_openat2, dfd, "/real", &how, sizeof how);
    show("openat2 IN_ROOT 给绝对路径（从 dirfd 算）", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "../../../real", &how, sizeof how);
    show("openat2 IN_ROOT 的 .. 停在 dirfd 上", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "abs", &how, sizeof how);
    show("openat2 IN_ROOT 经绝对的符号链接（从 dirfd 算，那儿没有 etc）", fd);
    if (fd >= 0) close(fd);
    how.resolve = RESOLVE_NO_XDEV;
    fd = syscall(SYS_openat2, dfd, "real", &how, sizeof how);
    show("openat2 NO_XDEV 同一个挂载里", fd);
    if (fd >= 0) close(fd);
    fd = syscall(SYS_openat2, dfd, "/proc/self/status", &how, sizeof how);
    show("openat2 NO_XDEV 跨进 /proc", fd);
    if (fd >= 0) close(fd);
    how.resolve = 0;
    fd = syscall(SYS_openat2, dfd, "real", &how, sizeof how);
    show("openat2 不带 resolve", fd);
    if (fd >= 0) close(fd);
    how.flags = O_RDONLY | O_NOFOLLOW;
    fd = syscall(SYS_openat2, dfd, "sl", &how, sizeof how);
    show("openat2 O_NOFOLLOW 开符号链接", fd);
    if (fd >= 0) close(fd);
    how.flags = O_WRONLY | O_CREAT | O_EXCL;
    how.mode = 0644;
    fd = syscall(SYS_openat2, dfd, "dl3", &how, sizeof how);
    show("openat2 O_CREAT|O_EXCL 撞上悬空链接", fd);
    if (fd >= 0) close(fd);
    close(dfd);
  }

  /* ── 相对路径、中间一段是绝对的符号链接：硬链接照样建得出来、数得对 ── */
  mkdir("sub", 0755);
  fd = open("sub/f", O_CREAT | O_WRONLY, 0644);
  if (fd >= 0 && write(fd, "sub-f", 5)) {}
  close(fd);
  snprintf(q, sizeof q, "%s/sub", d);
  if (symlink(q, "abs2sub")) {}
  show("link 经绝对链接的目录", link("abs2sub/f", "hl1"));
  {
    char b[16] = {0};
    struct stat st;
    fd = open("hl1", O_RDONLY);
    if (fd >= 0) { if (read(fd, b, 15)) {} close(fd); }
    printf("  hl1 的内容: %s\n", b[0] ? b : "(读不到)");
    if (stat("sub/f", &st) == 0) printf("  sub/f 的链接数: %ld\n", (long)st.st_nlink);
    show("unlink 经绝对链接的目录", unlink("abs2sub/f"));
    if (stat("hl1", &st) == 0) printf("  hl1 的链接数: %ld\n", (long)st.st_nlink);
    else printf("  hl1 没了: %s\n", strerrorname_np(errno));
  }
  {
    /* linkat 带 AT_SYMLINK_FOLLOW：跟的是 guest 里那个链接指的东西 */
    if (symlink("real", "to-real")) {}
    show("linkat(AT_SYMLINK_FOLLOW) 经符号链接", linkat(AT_FDCWD, "to-real", AT_FDCWD, "hl2", AT_SYMLINK_FOLLOW));
    struct stat st;
    if (lstat("hl2", &st) == 0) printf("  hl2 是%s\n", S_ISREG(st.st_mode) ? "普通文件" : S_ISLNK(st.st_mode) ? "符号链接" : "别的");
  }
  return 0;
}

/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* End-to-end guest probe verifying P0 /proc, namespace, mount, and bind features.
 *
 * Usage:
 *   p0_proc_ns <expected_release> <ro_dir> [full|plain]
 *
 * In "full" mode (default), expects leanroot with -0 -s -k <expected_release>
 * and a read-only bind mount at <ro_dir> containing a regular file named "file".
 * In "plain" mode, runs without -0 to verify -k and read-only bind enforcement
 * (including fchown/fchmod returning EROFS).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02ULL
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH 0x08ULL
#endif
#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT 0x10ULL
#endif
#ifndef NS_GET_PARENT
#define NS_GET_PARENT 0xb702UL
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif

struct lr_open_how {
  uint64_t flags;
  uint64_t mode;
  uint64_t resolve;
};

static int g_fails = 0;

static void check(int cond, const char *label) {
  if (cond) {
    printf("PASS: %s\n", label);
  } else {
    printf("FAIL: %s (errno=%d: %s)\n", label, errno, strerror(errno));
    g_fails++;
  }
}

static long sys_openat2(int dirfd, const char *path, uint64_t flags, uint64_t resolve) {
  struct lr_open_how how = { .flags = flags, .mode = 0, .resolve = resolve };
  return syscall(SYS_openat2, dirfd, path, &how, sizeof(how));
}

static char *read_fd_all(int fd, size_t *out_len) {
  size_t cap = 4096, n = 0;
  char *buf = malloc(cap);
  if (!buf) return NULL;
  for (;;) {
    if (n + 1 >= cap) {
      size_t nc = cap * 2;
      char *nb = realloc(buf, nc);
      if (!nb) {
        free(buf);
        return NULL;
      }
      buf = nb;
      cap = nc;
    }
    ssize_t got = read(fd, buf + n, cap - n - 1);
    if (got < 0) {
      if (errno == EINTR) continue;
      free(buf);
      return NULL;
    }
    if (got == 0) break;
    n += (size_t)got;
  }
  buf[n] = '\0';
  if (out_len) *out_len = n;
  return buf;
}

static char *read_path_all(const char *path, size_t *out_len) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return NULL;
  char *s = read_fd_all(fd, out_len);
  close(fd);
  return s;
}

static int write_str(const char *path, const char *s) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  ssize_t w = write(fd, s, strlen(s));
  int err = errno;
  close(fd);
  if (w < 0) {
    errno = err;
    return -1;
  }
  return 0;
}

static int version_matches_release(const char *ver, const char *rel) {
  static const char prefix[] = "Linux version ";
  if (!ver || strncmp(ver, prefix, sizeof(prefix) - 1) != 0) return 0;
  const char *p = ver + sizeof(prefix) - 1;
  size_t rlen = strlen(rel);
  return strncmp(p, rel, rlen) == 0 && (p[rlen] == ' ' || p[rlen] == '\n' || p[rlen] == '\0');
}

static int is_mountpoint(const char *dir) {
  struct stat a, b;
  char parent[512];
  if (snprintf(parent, sizeof(parent), "%s/..", dir) >= (int)sizeof(parent)) return 0;
  return stat(dir, &a) == 0 && stat(parent, &b) == 0 && a.st_dev != b.st_dev;
}

static void test_system_binds(void) {
  struct stat st;
  check(stat("/dev", &st) == 0 && S_ISDIR(st.st_mode), "system bind /dev accessible");
  check(stat("/proc", &st) == 0 && S_ISDIR(st.st_mode), "system bind /proc accessible");
  check(stat("/sys", &st) == 0 && S_ISDIR(st.st_mode), "system bind /sys accessible");
}

static void test_kernel_release(const char *rel) {
  struct utsname u;
  check(uname(&u) == 0 && strcmp(u.release, rel) == 0, "uname release matches -k");

  char *osr = read_path_all("/proc/sys/kernel/osrelease", NULL);
  char want[128];
  snprintf(want, sizeof(want), "%s\n", rel);
  check(osr && strcmp(osr, want) == 0, "openat /proc/sys/kernel/osrelease matches -k");
  free(osr);

  long fd2 = sys_openat2(AT_FDCWD, "/proc/sys/kernel/osrelease", O_RDONLY, 0);
  char *osr2 = fd2 >= 0 ? read_fd_all((int)fd2, NULL) : NULL;
  if (fd2 >= 0) close((int)fd2);
  check(osr2 && strcmp(osr2, want) == 0, "openat2 /proc/sys/kernel/osrelease matches -k");
  free(osr2);

  char *ver = read_path_all("/proc/version", NULL);
  check(version_matches_release(ver, rel), "openat /proc/version matches -k");
  free(ver);

  fd2 = sys_openat2(AT_FDCWD, "/proc/version", O_RDONLY, 0);
  char *ver2 = fd2 >= 0 ? read_fd_all((int)fd2, NULL) : NULL;
  if (fd2 >= 0) close((int)fd2);
  check(version_matches_release(ver2, rel), "openat2 /proc/version matches -k");
  free(ver2);

  errno = 0;
  int wfd = open("/proc/sys/kernel/osrelease", O_WRONLY);
  int werr = errno;
  if (wfd >= 0) close(wfd);
  errno = werr;
  check(wfd < 0 && werr == EACCES, "open /proc/sys/kernel/osrelease O_WRONLY fails with EACCES");
}

static void test_ro_bind(const char *ro_dir, int fake_root) {
  char fpath[512], npath[512];
  snprintf(fpath, sizeof(fpath), "%s/file", ro_dir);
  snprintf(npath, sizeof(npath), "%s/newfile", ro_dir);

  char *data = read_path_all(fpath, NULL);
  check(data != NULL, "read file on read-only bind succeeds");
  free(data);

  errno = 0;
  int fd = open(fpath, O_WRONLY);
  if (fd >= 0) close(fd);
  check(fd < 0 && errno == EROFS, "open O_WRONLY on read-only bind fails with EROFS");

  errno = 0;
  fd = open(npath, O_CREAT | O_WRONLY, 0644);
  if (fd >= 0) close(fd);
  check(fd < 0 && errno == EROFS, "open O_CREAT on read-only bind fails with EROFS");

  errno = 0;
  check(unlink(fpath) == -1 && errno == EROFS, "unlink on read-only bind fails with EROFS");

  errno = 0;
  check(chmod(fpath, 0600) == -1 && errno == EROFS, "chmod on read-only bind fails with EROFS");

  int rfd = open(fpath, O_RDONLY);
  check(rfd >= 0, "open O_RDONLY for fchmod/fchown succeeds");
  if (rfd >= 0) {
    errno = 0;
    check(fchmod(rfd, 0600) == -1 && errno == EROFS, "fchmod on read-only bind fails with EROFS");
    errno = 0;
    check(fchown(rfd, fake_root ? 0 : getuid(), fake_root ? 0 : getgid()) == -1 && errno == EROFS,
          "fchown on read-only bind fails with EROFS");
    close(rfd);
  }

  errno = 0;
  check(chown(fpath, fake_root ? 0 : getuid(), fake_root ? 0 : getgid()) == -1 && errno == EROFS,
        "chown on read-only bind fails with EROFS");

  char *mounts = read_path_all("/proc/self/mounts", NULL);
  char needle[600];
  snprintf(needle, sizeof(needle), " %s leanroot ro,", ro_dir);
  check(mounts && strstr(mounts, needle) != NULL, "/proc/self/mounts lists read-only bind with ro");
  free(mounts);
}

static void test_openat2_proc(void) {
  long fd = sys_openat2(AT_FDCWD, "/proc/self/status", O_RDONLY, 0);
  char *st = fd >= 0 ? read_fd_all((int)fd, NULL) : NULL;
  if (fd >= 0) close((int)fd);
  check(st && strstr(st, "Uid:\t0\t0\t0\t0\n") && strstr(st, "TracerPid:\t0\n"),
        "openat2 /proc/self/status reports emulated uid 0 and TracerPid 0");
  free(st);

  size_t clen = 0;
  fd = sys_openat2(AT_FDCWD, "/proc/self/cmdline", O_RDONLY, 0);
  char *cl = fd >= 0 ? read_fd_all((int)fd, &clen) : NULL;
  if (fd >= 0) close((int)fd);
  check(cl && clen > 0 && strstr(cl, "p0_proc_ns") != NULL,
        "openat2 /proc/self/cmdline contains guest argv[0]");
  free(cl);

  fd = sys_openat2(AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
  char *mp = fd >= 0 ? read_fd_all((int)fd, NULL) : NULL;
  if (fd >= 0) close((int)fd);
  check(mp && !strstr(mp, "leanroot-loader") && strstr(mp, "p0_proc_ns") != NULL,
        "openat2 /proc/self/maps rewrites loader to guest exe");
  free(mp);

  fd = sys_openat2(AT_FDCWD, "/proc/self/smaps", O_RDONLY, 0);
  char *smp = fd >= 0 ? read_fd_all((int)fd, NULL) : NULL;
  if (fd >= 0) close((int)fd);
  check(smp && !strstr(smp, "leanroot-loader") && strstr(smp, "p0_proc_ns") != NULL,
        "openat2 /proc/self/smaps rewrites loader to guest exe");
  free(smp);

  fd = sys_openat2(AT_FDCWD, "/proc/self/mounts", O_RDONLY, 0);
  char *mnts = fd >= 0 ? read_fd_all((int)fd, NULL) : NULL;
  if (fd >= 0) close((int)fd);
  check(mnts && strlen(mnts) > 0, "openat2 /proc/self/mounts succeeds");
  free(mnts);

  int pfd = open("/proc", O_RDONLY | O_DIRECTORY);
  check(pfd >= 0, "open /proc directory");
  if (pfd >= 0) {
    errno = 0;
    long bad = sys_openat2(pfd, "/proc/self/status", O_RDONLY, RESOLVE_BENEATH);
    if (bad >= 0) close((int)bad);
    check(bad < 0 && errno == EXDEV, "openat2 RESOLVE_BENEATH rejects absolute /proc/self/status with EXDEV");

    long okfd = sys_openat2(pfd, "/self/status", O_RDONLY, RESOLVE_IN_ROOT);
    char *st2 = okfd >= 0 ? read_fd_all((int)okfd, NULL) : NULL;
    if (okfd >= 0) close((int)okfd);
    check(st2 && strstr(st2, "Uid:\t0\t0\t0\t0\n") && strstr(st2, "TracerPid:\t0\n"),
          "openat2 RESOLVE_IN_ROOT /self/status returns rewritten status");
    free(st2);
    close(pfd);
  }

  errno = 0;
  long mfd = sys_openat2(AT_FDCWD, "/proc/self/exe", O_RDONLY, RESOLVE_NO_MAGICLINKS);
  if (mfd >= 0) close((int)mfd);
  check(mfd < 0 && errno == ELOOP, "openat2 RESOLVE_NO_MAGICLINKS on /proc/self/exe fails with ELOOP");
}

static void test_cross_pid_maps(void) {
  pid_t child = fork();
  if (child < 0) {
    check(0, "fork child for cross-PID maps test");
    return;
  }
  if (child == 0) {
    execl("/bin/sleep", "sleep", "5", (char *)NULL);
    _exit(127);
  }

  char pcmd[64], pexe[64], pmaps[64], psmaps[64], pdir[64];
  snprintf(pcmd, sizeof(pcmd), "/proc/%d/cmdline", (int)child);
  snprintf(pexe, sizeof(pexe), "/proc/%d/exe", (int)child);
  snprintf(pmaps, sizeof(pmaps), "/proc/%d/maps", (int)child);
  snprintf(psmaps, sizeof(psmaps), "/proc/%d/smaps", (int)child);
  snprintf(pdir, sizeof(pdir), "/proc/%d", (int)child);

  for (int i = 0; i < 200; i++) {
    size_t n = 0;
    char *c = read_path_all(pcmd, &n);
    int ready = c && n > 0 && strcmp(c, "sleep") == 0;
    free(c);
    if (ready) break;
    usleep(5000);
  }

  char cexe[512];
  ssize_t el = readlink(pexe, cexe, sizeof(cexe) - 1);
  if (el > 0) cexe[el] = '\0';
  else cexe[0] = '\0';
  check(el > 0 && !strstr(cexe, "p0_proc_ns"), "child /proc/<pid>/exe resolves to child binary");

  char *maps = read_path_all(pmaps, NULL);
  check(maps && !strstr(maps, "leanroot-loader") && !strstr(maps, "p0_proc_ns") &&
        cexe[0] && strstr(maps, cexe) != NULL,
        "cross-PID /proc/<child>/maps rewrites loader to child exe");
  free(maps);

  char *smaps = read_path_all(psmaps, NULL);
  check(smaps && !strstr(smaps, "leanroot-loader") && !strstr(smaps, "p0_proc_ns") &&
        cexe[0] && strstr(smaps, cexe) != NULL,
        "cross-PID /proc/<child>/smaps rewrites loader to child exe");
  free(smaps);

  int cfd = open(pdir, O_RDONLY | O_DIRECTORY);
  if (cfd >= 0) {
    int sfd = openat(cfd, "smaps", O_RDONLY);
    char *rsmaps = sfd >= 0 ? read_fd_all(sfd, NULL) : NULL;
    if (sfd >= 0) close(sfd);
    close(cfd);
    check(rsmaps && !strstr(rsmaps, "leanroot-loader") && !strstr(rsmaps, "p0_proc_ns") &&
          cexe[0] && strstr(rsmaps, cexe) != NULL,
          "relative openat(/proc/<child>, \"smaps\") rewrites loader to child exe");
    free(rsmaps);
  } else {
    check(0, "open /proc/<child> directory");
  }

  kill(child, SIGKILL);
  waitpid(child, NULL, 0);
}

static void test_userns_pidns_mount_proc(void) {
  char base[] = "/tmp/lr-p0-proc-XXXXXX";
  if (!mkdtemp(base)) {
    check(0, "mkdtemp for userns+pidns proc mount test");
    return;
  }

  /* Case 1: userns + mountns without pidns must still reject mount("proc") with EPERM. */
  pid_t c1 = fork();
  if (c1 == 0) {
    int ok = 0;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 &&
        write_str("/proc/self/uid_map", "0 0 1\n") == 0 &&
        write_str("/proc/self/setgroups", "deny") == 0 &&
        write_str("/proc/self/gid_map", "0 0 1\n") == 0) {
      errno = 0;
      if (mount("proc", base, "proc", 0, NULL) == -1 && errno == EPERM) ok = 1;
    }
    _exit(ok ? 0 : 1);
  }
  int st = 0;
  waitpid(c1, &st, 0);
  check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
        "mount -t proc in userns without pidns fails with EPERM");

  /* Case 2: userns + pidns + mountns allows pid 1 in child to mount proc. */
  pid_t c2 = fork();
  if (c2 == 0) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS) != 0) _exit(10);
    if (write_str("/proc/self/uid_map", "0 0 1\n") != 0) _exit(11);
    if (write_str("/proc/self/setgroups", "deny") != 0) _exit(12);
    if (write_str("/proc/self/gid_map", "0 0 1\n") != 0) _exit(13);
    pid_t inner = fork();
    if (inner < 0) _exit(14);
    if (inner == 0) {
      if (getpid() != 1) _exit(20);
      if (mount("proc", base, "proc", 0, NULL) != 0) _exit(21);
      if (mount("proc", "/proc", "proc", 0, NULL) != 0) _exit(22);
      char link[64];
      ssize_t n = readlink("/proc/self", link, sizeof(link) - 1);
      if (n <= 0) _exit(23);
      link[n] = '\0';
      if (strcmp(link, "1") != 0) _exit(24);
      size_t clen = 0;
      char *cmd = read_path_all("/proc/1/cmdline", &clen);
      int cmd_ok = cmd && clen > 0 && strstr(cmd, "p0_proc_ns") != NULL;
      free(cmd);
      if (!cmd_ok) _exit(25);
      char *maps = read_path_all("/proc/1/maps", NULL);
      int maps_ok = maps && !strstr(maps, "leanroot-loader") && strstr(maps, "p0_proc_ns") != NULL;
      free(maps);
      if (!maps_ok) _exit(26);
      _exit(0);
    }
    int ist = 0;
    waitpid(inner, &ist, 0);
    _exit(WIFEXITED(ist) ? WEXITSTATUS(ist) : 99);
  }
  st = 0;
  waitpid(c2, &st, 0);
  check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
        "mount -t proc succeeds inside owning userns+pidns (self=1, cmdline, maps)");

  rmdir(base);
}

static void test_setns_pidfd_and_ns_parent(void) {
  char base[] = "/tmp/lr-p0-ns-XXXXXX";
  if (!mkdtemp(base)) {
    check(0, "mkdtemp for setns(pidfd) test");
    return;
  }
  char mp[512];
  snprintf(mp, sizeof(mp), "%s/mp", base);
  mkdir(mp, 0755);

  struct stat my_pidns_st;
  check(stat("/proc/self/ns/pid", &my_pidns_st) == 0, "stat /proc/self/ns/pid");

  struct {
    pid_t inner_pid;
    unsigned char parent_denied;
  } msg = { 0, 0 };

  int ready[2], go[2];
  if (pipe(ready) != 0 || pipe(go) != 0) {
    check(0, "pipe setup for setns(pidfd) test");
    return;
  }

  int ns_flags = CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET;
  pid_t child = fork();
  if (child == 0) {
    close(ready[0]);
    close(go[1]);
    if (unshare(ns_flags) != 0) _exit(10);
    if (write_str("/proc/self/uid_map", "0 0 1\n") != 0) _exit(11);
    if (write_str("/proc/self/setgroups", "deny") != 0) _exit(12);
    if (write_str("/proc/self/gid_map", "0 0 1\n") != 0) _exit(13);
    if (sethostname("p0-child", 8) != 0) _exit(13);
    if (mount("tmpfs", mp, "tmpfs", 0, NULL) != 0) _exit(14);
    int inner_ready[2];
    if (pipe(inner_ready) != 0) _exit(15);
    pid_t inner = fork();
    if (inner < 0) _exit(16);
    if (inner == 0) {
      close(ready[1]);
      close(inner_ready[0]);
      int pns = open("/proc/self/ns/pid", O_RDONLY);
      int rc = -1, err = 0;
      if (pns >= 0) {
        errno = 0;
        rc = ioctl(pns, NS_GET_PARENT);
        err = errno;
        if (rc >= 0) close(rc);
        close(pns);
      }
      unsigned char ok = (rc < 0 && err == EPERM) ? 1 : 0;
      if (write(inner_ready[1], &ok, 1) != 1) _exit(17);
      close(inner_ready[1]);
      char ch;
      if (read(go[0], &ch, 1) < 0) _exit(18);
      _exit(0);
    }
    close(inner_ready[1]);
    unsigned char ok = 0;
    if (read(inner_ready[0], &ok, 1) == 1) {
      msg.inner_pid = inner;
      msg.parent_denied = ok;
      if (write(ready[1], &msg, sizeof(msg)) != (ssize_t)sizeof(msg)) _exit(19);
    }
    close(inner_ready[0]);
    close(ready[1]);
    int ist = 0;
    waitpid(inner, &ist, 0);
    _exit(WIFEXITED(ist) ? WEXITSTATUS(ist) : 18);
  }
  close(ready[1]);
  close(go[0]);

  ssize_t rg = read(ready[0], &msg, sizeof(msg));
  close(ready[0]);
  check(rg == (ssize_t)sizeof(msg) && msg.parent_denied == 1,
        "child NS_GET_PARENT on /proc/self/ns/pid fails with EPERM");

  /* inner resides in the child PID namespace so pidfd targets that namespace directly. */
  pid_t inner_pid = (rg == (ssize_t)sizeof(msg)) ? msg.inner_pid : 0;
  check(inner_pid > 0, "received inner PID 1 process ID from child");

  if (inner_pid > 0) {
    /* NS_GET_PARENT on child's /proc/<inner>/ns/pid from parent returns parent's pidns. */
    char cpns_path[64];
    snprintf(cpns_path, sizeof(cpns_path), "/proc/%d/ns/pid", (int)inner_pid);
    int cpns = open(cpns_path, O_RDONLY);
    int parent_ns = cpns >= 0 ? ioctl(cpns, NS_GET_PARENT) : -1;
    struct stat got_st;
    int match = parent_ns >= 0 && fstat(parent_ns, &got_st) == 0 && got_st.st_ino == my_pidns_st.st_ino;
    if (parent_ns >= 0) close(parent_ns);
    if (cpns >= 0) close(cpns);
    check(match, "parent NS_GET_PARENT on child pidns matches parent /proc/self/ns/pid");

    int uns_fd = open("/proc/self/ns/uts", O_RDONLY);
    errno = 0;
    int bad_p = uns_fd >= 0 ? ioctl(uns_fd, NS_GET_PARENT) : -1;
    if (bad_p >= 0) close(bad_p);
    if (uns_fd >= 0) close(uns_fd);
    check(bad_p < 0 && errno == EINVAL, "NS_GET_PARENT on /proc/self/ns/uts fails with EINVAL");

    int pidfd = (int)syscall(SYS_pidfd_open, inner_pid, 0);
    int self_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    check(pidfd >= 0 && self_pidfd >= 0, "pidfd_open on inner and self succeed");

    if (pidfd >= 0 && self_pidfd >= 0) {
      errno = 0;
      check(setns(pidfd, 0) == -1 && errno == EINVAL, "setns(pidfd, 0) fails with EINVAL");
      errno = 0;
      check(setns(pidfd, 1) == -1 && errno == EINVAL, "setns(pidfd, 1) fails with EINVAL");
      errno = 0;
      check(setns(self_pidfd, CLONE_NEWUSER) == -1 && errno == EINVAL,
            "setns(self_pidfd, CLONE_NEWUSER) fails with EINVAL");

      /* Unprivileged process must fail atomically with EPERM (hostname unchanged). */
      pid_t unpriv = fork();
      if (unpriv == 0) {
        char before[128] = "", after[128] = "";
        gethostname(before, sizeof(before) - 1);
        if (setresgid(1000, 1000, 1000) != 0 || setresuid(1000, 1000, 1000) != 0) _exit(10);
        errno = 0;
        int rc = setns(pidfd, CLONE_NEWUTS | CLONE_NEWIPC);
        int err = errno;
        gethostname(after, sizeof(after) - 1);
        _exit((rc == -1 && err == EPERM && strcmp(before, after) == 0) ? 0 : 11);
      }
      int ust = 0;
      waitpid(unpriv, &ust, 0);
      check(WIFEXITED(ust) && WEXITSTATUS(ust) == 0,
            "unprivileged setns(pidfd, UTS|IPC) fails atomically with EPERM");

      /* Privileged sibling joins all 6 namespaces via pidfd. */
      pid_t joiner = fork();
      if (joiner == 0) {
        if (setns(pidfd, ns_flags) != 0) _exit(20);
        char hn[128] = "";
        if (gethostname(hn, sizeof(hn) - 1) != 0 || strcmp(hn, "p0-child") != 0) _exit(21);
        if (!is_mountpoint(mp)) _exit(22);
        pid_t gk = fork();
        if (gk < 0) _exit(23);
        if (gk == 0) {
          _exit(getpid() == 2 ? 0 : 24);
        }
        int gst = 0;
        waitpid(gk, &gst, 0);
        _exit(WIFEXITED(gst) ? WEXITSTATUS(gst) : 25);
      }
      int jst = 0;
      waitpid(joiner, &jst, 0);
      check(WIFEXITED(jst) && WEXITSTATUS(jst) == 0,
            "privileged setns(pidfd, all 6 ns) joins hostname, tmpfs mount, and pidns");
    }
    if (pidfd >= 0) close(pidfd);
    if (self_pidfd >= 0) close(self_pidfd);
  }

  check(write(go[1], "q", 1) == 1, "signal child to exit");
  close(go[1]);
  waitpid(child, NULL, 0);
  rmdir(mp);
  rmdir(base);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 3) {
    fprintf(stderr, "usage: %s <expected_release> <ro_dir> [full|plain]\n", argv[0]);
    return 2;
  }
  const char *rel = argv[1];
  const char *ro_dir = argv[2];
  int full = (argc < 4 || strcmp(argv[3], "plain") != 0);

  test_system_binds();
  test_kernel_release(rel);
  test_ro_bind(ro_dir, full);
  if (full) {
    test_openat2_proc();
    test_cross_pid_maps();
    test_userns_pidns_mount_proc();
    test_setns_pidfd_and_ns_parent();
  }

  if (g_fails) {
    printf("FAILED: %d check(s)\n", g_fails);
    return 1;
  }
  printf("ALL P0 CHECKS PASSED\n");
  return 0;
}

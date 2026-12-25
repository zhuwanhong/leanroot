// _GNU_SOURCE：O_PATH 在 glibc 上要它（考卷编宿主那份；musl / bionic 默认就有）。要在第一个系统头之前。
#define _GNU_SOURCE
#include "cow.h"
#include "env.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

/* 设计、为什么，见 cow.h 文件头。这里只有做法。 */

int lr_cow_init(lr_cow_t *c, const char *l2s_dir) {
  c->dir = NULL;
  c->len = 0;
  if (!l2s_dir || !l2s_dir[0]) return -1;
  size_t n = strlen(l2s_dir) + 6;
  c->dir = malloc(n);
  if (!c->dir) return -1;
  snprintf(c->dir, n, "%s/.cow", l2s_dir);
  c->len = strlen(c->dir);
  return 0;
}

void lr_cow_free(lr_cow_t *c) {
  free(c->dir);
  c->dir = NULL;
  c->len = 0;
}

int lr_cow_target_in(const lr_cow_t *c, const char *target) {
  if (!c->dir || target[0] != '/') return 0;
  if (strncmp(target, c->dir, c->len) != 0 || target[c->len] != '/') return 0;
  const char *name = target + c->len + 1;
  /* 下面一层、不是我们自己的锁 / 临时文件 */
  return name[0] && name[0] != '.' && !strchr(name, '/');
}

int lr_cow_link_of(const lr_cow_t *c, const char *host, char *tgt, size_t tlen) {
  if (!c->dir || strncmp(host, "/proc/", 6) == 0) return 0;
  ssize_t n = readlink(host, tgt, tlen - 1);
  if (n <= 0) return 0;
  tgt[n] = '\0';
  return lr_cow_target_in(c, tgt);
}

mode_t lr_cow_mode(const char *tgt) {
  const char *dot = strrchr(tgt, '.');
  const char *slash = strrchr(tgt, '/');
  if (!dot || (slash && dot < slash) || !dot[1]) return 0644;
  mode_t m = 0;
  for (const char *p = dot + 1; *p; p++) {
    if (*p < '0' || *p > '7') return 0644;
    m = (mode_t)(m * 8 + (mode_t)(*p - '0'));
    if (m > 07777) return 0644;
  }
  return m;
}

int lr_cow_fake_stat(const lr_cow_t *c, const char *host, struct stat *st) {
  char tgt[4096];
  if (!lr_cow_link_of(c, host, tgt, sizeof tgt)) return 0;
  if (stat(tgt, st) != 0) return 0;
  st->st_mode = S_IFREG | (lr_cow_mode(tgt) & 07777);
  st->st_nlink = 1;
  return 1;
}

/* ── 小工具 ─────────────────────────────────────────────────────────── */

static unsigned long long rnd64(void) {
  unsigned long long v = 0;
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    if (read(fd, &v, sizeof v) != (ssize_t)sizeof v) v = 0;
    close(fd);
  }
  if (!v) {
    static unsigned long long k;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    v = ((unsigned long long)ts.tv_nsec << 20) ^ ((unsigned long long)getpid() << 40) ^ (unsigned long long)ts.tv_sec ^ ++k;
  }
  return v;
}

/* path 所在目录里一个不存在的临时名字（`<目录>/.cow-<tag>-<随机>`）。 */
static int ts_eq(struct timespec a, struct timespec b) {
  return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static int same_reg_stat(const struct stat *a, const struct stat *b) {
  return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
         (a->st_mode & 07777) == (b->st_mode & 07777) && ts_eq(a->st_mtim, b->st_mtim) && ts_eq(a->st_ctim, b->st_ctim);
}

/* RENAME_EXCHANGE 之后内核会改换下来那份的 ctime，所以这里只核 dev/ino/mode/size/mtime（写入、改权限、替换文件都会动其中至少一项）。 */
static int same_reg_after_exchange(const struct stat *a, const struct stat *b) {
  return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
         (a->st_mode & 07777) == (b->st_mode & 07777) && ts_eq(a->st_mtim, b->st_mtim);
}

/* in 的全部内容写进 out。 */
static int copy_fd(int in, int out) {
  char buf[65536];
  off_t off = 0;
  for (;;) {
    ssize_t n = pread(in, buf, sizeof buf, off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return 0;
    for (ssize_t w = 0; w < n;) {
      ssize_t m = write(out, buf + w, (size_t)(n - w));
      if (m > 0) w += m;
      else if (m < 0 && errno == EINTR) continue;
      else return m < 0 ? -errno : -EIO;
    }
    off += n;
  }
}

static int mkdir_p(const char *dir) {
  char p[4096];
  size_t n = strlen(dir);
  if (n >= sizeof p) return -ENAMETOOLONG;
  memcpy(p, dir, n + 1);
  for (size_t i = 1; i <= n; i++) {
    if (p[i] == '/' || p[i] == '\0') {
      char ch = p[i];
      p[i] = '\0';
      if (mkdir(p, 0700) != 0 && errno != EEXIST) return -errno;
      p[i] = ch;
    }
  }
  return 0;
}

/* 仓库锁：lock_name 是 `.gc.lock` 或 `.adopt.lock`。锁顺序永远先 gc_lock 再 adopt_lock，绝不反序。 */
static int lock_file(const lr_cow_t *c, const char *lock_name, int how) {
  int r = mkdir_p(c->dir);
  if (r < 0) return r;
  char p[4096];
  snprintf(p, sizeof p, "%s/%s", c->dir, lock_name);
  int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0) return -errno;
  while (flock(fd, how) != 0) {
    if (errno != EINTR) {
      int e = errno;
      close(fd);
      return -e;
    }
  }
  return fd;
}

static int gc_lock(const lr_cow_t *c, int how) { return lock_file(c, ".gc.lock", how); }
static int adopt_lock(const lr_cow_t *c) { return lock_file(c, ".adopt.lock", LOCK_EX); }

/* ── 拆开 ─────────────────────────────────────────────────────────── */

/* ★ **拷好的那份怎么换上去**（2026-11-06，评审核实的竞态）：
   flock 只挡得住「两个进程同时拆同一个名字」—— 别人用 rename 盖上去（`sed -i`、编辑器的原子保存）、删了再建（git checkout）
   都不经过拆开、不拿这把锁。原来最后一步是无条件的 `rename(拷贝, 名字)`：复核之后、换上去之前（整份拷贝那么长）别人刚换进来的新文件
   会被我们拷的旧内容盖掉 —— 对方已经成功返回、甚至读回来过的写**悄悄没了**；对方删掉的文件会被复活。
   现在用 `renameat2(RENAME_EXCHANGE)` 原子地对换，再看换下来的是不是还是那个共享链接：是 → 成了；不是 → 换回去、丢掉拷贝，
   原来那个系统调用照常落在对方的文件上（跟没有写时复制时一样）；名字没了（ENOENT）→ 丢掉拷贝，不复活。
   临时文件、对换、清理都相对父目录的描述符做：拷贝期间父目录被改名，也不会在新目录里留下一个 `.cow-brk-*`。

   **用不了 RENAME_EXCHANGE 时退回普通 rename**（窗口照旧在，跟原来一样）：老内核（< 3.15，ENOSYS）、不认这个标志的文件系统（EINVAL）、
   被某层 seccomp 拦掉。bionic 给 App 的 seccomp 白名单从安卓 8.0 起就放 renameat2（8.0 / 8.1 / 9 / 10 的 SECCOMP_WHITELIST*.TXT 里
   「Useful new syscalls which we don't yet use in bionic」那一段；11 起它进了 SYSCALLS.TXT）—— 但厂商会给 App 另加过滤器
   （docs/ARCHITECTURE.md「系统 seccomp 的 SIGSYS」：ColorOS 对 getpid 就是 TRAP），而 TRAP 对 tracer 自己是一个 SIGSYS、默认动作是整个进程死掉。
   所以第一次要用时先探一次：临时装一个 SIGSYS 处理函数，拿一定失败的参数（两个空路径）调一下，只认 ENOENT 为「能用」，再把处理函数恢复。 */

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif
#ifndef __NR_renameat2
#if defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define __NR_renameat2 276
#elif defined(__x86_64__)
#define __NR_renameat2 316
#endif
#endif

static long renameat2_raw(int odir, const char *o, int ndir, const char *n, unsigned flags) {
#ifdef __NR_renameat2
  return syscall(__NR_renameat2, odir, o, ndir, n, flags);
#else
  (void)odir, (void)o, (void)ndir, (void)n, (void)flags;
  errno = ENOSYS;
  return -1;
#endif
}

static volatile sig_atomic_t sigsys_seen;
static void on_sigsys(int sig) {
  (void)sig;
  sigsys_seen = 1;
}

/* renameat2 这个号在这个进程里调得调不了（问一次、记住）。tracer、`--cow-*` 子命令都是单线程，静态变量够用。 */
static int exchange_usable(void) {
  static int known = -1;
  if (known >= 0) return known;
  known = 0;
  struct sigaction sa, old;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_sigsys;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGSYS, &sa, &old) != 0) return known;
  /* 被屏蔽着的 SIGSYS 内核照样强塞（并把处理换回默认 = 死），探之前先放开 */
  sigset_t un, mask;
  sigemptyset(&un);
  sigaddset(&un, SIGSYS);
  sigprocmask(SIG_UNBLOCK, &un, &mask);
  sigsys_seen = 0;
  errno = 0;
  long r = renameat2_raw(AT_FDCWD, "", AT_FDCWD, "", RENAME_EXCHANGE);
  int e = errno;
  sigprocmask(SIG_SETMASK, &mask, NULL);
  sigaction(SIGSYS, &old, NULL);
  /* 真的进了内核才会回 ENOENT（空路径）；ENOSYS、seccomp 回的别的 errno、TRAP（SIGSYS）都算用不了 */
  known = !sigsys_seen && r == -1 && e == ENOENT;
  return known;
}

/* dfd 里的 name 是指向仓库的链接吗（同 lr_cow_link_of，相对目录描述符）。 */
static int link_at(const lr_cow_t *c, int dfd, const char *name, char *tgt, size_t tlen) {
  ssize_t n = readlinkat(dfd, name, tgt, tlen - 1);
  if (n <= 0) return 0;
  tgt[n] = '\0';
  return lr_cow_target_in(c, tgt);
}

/* RENAME_EXCHANGE 换下来的东西不对：换回去、丢掉我们的临时项。 */
static void exchange_rollback(int dfd, const char *tmp, const char *name, const struct stat *mine) {
  if (renameat2_raw(dfd, tmp, dfd, name, RENAME_EXCHANGE) == 0) {
    struct stat s;
    if (fstatat(dfd, tmp, &s, AT_SYMLINK_NOFOLLOW) == 0 && s.st_dev == mine->st_dev && s.st_ino == mine->st_ino) {
      unlinkat(dfd, tmp, 0);
    } else {
      /* 两次对换之间又有人往这个名字上换了一份（我们的临时项被他盖掉了）：他的更新，放回原名 */
      renameat(dfd, tmp, dfd, name);
    }
  } else if (errno == ENOENT) {
    unlinkat(dfd, tmp, 0); /* 两次对换之间名字被删了：他那份也按删了算 */
  } else {
    renameat(dfd, tmp, dfd, name); /* 换不回去：至少让他那份回到原名（我们的临时项被它盖掉） */
  }
}

/* 拷好的 tmp 换到 name 上 —— **只在 name 还是那个共享链接（指 tgt）时**。mine = tmp 那份拷贝的 dev/ino。0 / -errno。 */
static int swap_in(const lr_cow_t *c, int dfd, const char *tmp, const char *name, const char *tgt, const struct stat *mine) {
  if (exchange_usable()) {
    if (renameat2_raw(dfd, tmp, dfd, name, RENAME_EXCHANGE) == 0) {
      char was[4096];
      if (link_at(c, dfd, tmp, was, sizeof was) && strcmp(was, tgt) == 0) {
        unlinkat(dfd, tmp, 0); /* 换下来的就是那个链接：成了 */
        return 0;
      }
      /* 换下来的不是它：复核之后，别人把这个名字换成了他自己的（rename 盖上去、删了再建、换成目录）。换回去、丢掉我们的拷贝 */
      exchange_rollback(dfd, tmp, name, mine);
      return 0;
    }
    int e = errno;
    if (e == ENOENT) {
      unlinkat(dfd, tmp, 0); /* 名字被删了：不复活 —— 原来的系统调用照常（没有 O_CREAT 就 ENOENT，有就建一个新的） */
      return 0;
    }
    if (e != ENOSYS && e != EINVAL && e != EOPNOTSUPP && e != EPERM) {
      unlinkat(dfd, tmp, 0);
      return -e;
    }
    /* 这个文件系统 / 这一层不认 RENAME_EXCHANGE：退回普通 rename（下面） */
  }
  if (renameat(dfd, tmp, dfd, name) != 0) {
    int e = errno;
    unlinkat(dfd, tmp, 0);
    return -e;
  }
  return 0;
}

/* 拆开 / 拷一份的时候扩展属性跟着内容走（user.* 那些：客体自己设的、我们记的属主和文件能力 user.leanroot.*）—— 原来只拷内容：
   记过属主的文件一拆就成了「没记过」（2026-11-20 起没记过的归 root）、客体设的属性也丢了。宿主自己的（security.* 之类）不拷 */
static void copy_user_xattrs(int in, int out) {
  char names[4096];
  const ssize_t n = flistxattr(in, names, sizeof names);
  for (ssize_t i = 0; i < n; i += (ssize_t)strlen(names + i) + 1) {
    if (strncmp(names + i, "user.", 5)) continue;
    char v[4096];
    const ssize_t k = fgetxattr(in, names + i, v, sizeof v);
    if (k >= 0) (void)fsetxattr(out, names + i, v, (size_t)k, 0);
  }
}

int lr_cow_break(const lr_cow_t *c, const char *host) {
  char tgt[4096];
  if (strncmp(host, "/proc/", 6) == 0) {
    /* /proc/<pid>/fd/N 指着仓库里那份：那是一个开着的描述符，盖不掉（也不该写）—— 交给内核（只读的真文件回 EACCES） */
    return 0;
  }
  if (!lr_cow_link_of(c, host, tgt, sizeof tgt)) return 0;
  const char *slash = strrchr(host, '/');
  if (!slash || !slash[1]) return 0;
  const char *name = slash + 1;
  char dir[4096];
  size_t dl = slash == host ? 1 : (size_t)(slash - host);
  if (dl >= sizeof dir) return -ENAMETOOLONG;
  memcpy(dir, host, dl);
  dir[dl] = '\0';
  int in = open(tgt, O_RDONLY | O_CLOEXEC);
  if (in < 0) return -errno;
  while (flock(in, LOCK_EX) != 0) {
    if (errno != EINTR) {
      int e = errno;
      close(in);
      return -e;
    }
  }
  int dfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    int e = errno;
    close(in);
    return e == ENOENT ? 0 : -e; /* 等锁的时候父目录没了：原来的系统调用自己会 ENOENT */
  }
  /* 等锁的时候别的进程可能已经拆了这个名字（它现在是个普通文件，或者指着别处）：那就什么都不做 */
  char again[4096];
  if (!link_at(c, dfd, name, again, sizeof again) || strcmp(again, tgt) != 0) {
    close(dfd);
    close(in);
    return 0;
  }
  struct stat st;
  if (fstat(in, &st) != 0) {
    int e = errno;
    close(dfd);
    close(in);
    return -e;
  }
  char tmp[64];
  snprintf(tmp, sizeof tmp, ".cow-brk-%d-%016llx", (int)getpid(), rnd64());
  int out = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (out < 0) {
    int e = errno;
    close(dfd);
    close(in);
    return -e;
  }
  struct stat mine;
  int rc = fstat(out, &mine) == 0 ? copy_fd(in, out) : -errno;
  if (rc == 0) copy_user_xattrs(in, out);
  if (rc == 0 && fchmod(out, lr_cow_mode(tgt) & 07777) != 0) rc = -errno;
  if (rc == 0) {
    struct timespec ts[2] = { st.st_atim, st.st_mtim };
    futimens(out, ts); /* 时间照原来的（git 的索引按它认「没改过」）；失败不挡 */
  }
  if (close(out) != 0 && rc == 0) rc = -errno;
  if (rc == 0) rc = swap_in(c, dfd, tmp, name, tgt, &mine);
  else unlinkat(dfd, tmp, 0);
  close(dfd);
  close(in); /* 关描述符就放了锁 */
  return rc;
}

/* ── 克隆 ─────────────────────────────────────────────────────────── */

/* 一个普通文件收进仓库：名字 <随机>.<权限>。持 adopt_lock，若已收容则返回已有目标（*adopted = 0）；
   若 expected 非空，核对 dev/ino/size/mtime/ctime 未变后再收容（变了回 -EAGAIN）。
   先在它旁边放一个指过去的临时链接、再把真内容 rename 进仓库、再把临时链接改名盖回原位 ——
   全部相对父目录 dfd 做，深目录不截断。 */
static int adopt_at(const lr_cow_t *c, int dfd, const char *name, const struct stat *expected, char *entry, size_t elen, int *adopted) {
  if (adopted) *adopted = 0;
  int alk = adopt_lock(c);
  if (alk < 0) return alk;
  struct stat cur;
  if (fstatat(dfd, name, &cur, AT_SYMLINK_NOFOLLOW) != 0) {
    int e = errno;
    close(alk);
    return -e;
  }
  if (S_ISLNK(cur.st_mode)) {
    int hit = !expected && link_at(c, dfd, name, entry, elen);
    close(alk);
    return hit ? 0 : -EAGAIN;
  }
  if (!S_ISREG(cur.st_mode) || (expected && !same_reg_stat(&cur, expected))) {
    close(alk);
    return -EAGAIN;
  }
  mode_t m = cur.st_mode & 07777;
  int n = snprintf(entry, elen, "%s/%016llx.%o", c->dir, rnd64(), (unsigned)m);
  if (n <= 0 || (size_t)n >= elen) {
    close(alk);
    return -ENAMETOOLONG;
  }
  char ln[64];
  snprintf(ln, sizeof ln, ".cow-ln-%d-%016llx", (int)getpid(), rnd64());
  if (symlinkat(entry, dfd, ln) != 0) {
    int e = errno;
    close(alk);
    return -e;
  }
  if (renameat(dfd, name, AT_FDCWD, entry) != 0) {
    int e = errno;
    unlinkat(dfd, ln, 0);
    close(alk);
    return -e;
  }
  chmod(entry, (m & 0777) & ~0222); /* 安全网：真文件只读 */
  if (renameat(dfd, ln, dfd, name) != 0) {
    int e = errno;
    /* 尽力搬回去 */
    chmod(entry, m);
    renameat(AT_FDCWD, entry, dfd, name);
    unlinkat(dfd, ln, 0);
    close(alk);
    return -e;
  }
  if (adopted) *adopted = 1;
  close(alk);
  return 0;
}

/* 把 from（跟链接）的内容拷成一个新的普通文件 to（权限照 from）。 */
static int copy_file(const char *from, const char *to) {
  int in = open(from, O_RDONLY | O_CLOEXEC);
  if (in < 0) return -errno;
  struct stat st;
  if (fstat(in, &st) != 0) {
    int e = errno;
    close(in);
    return -e;
  }
  int out = open(to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, st.st_mode & 0777);
  if (out < 0) {
    int e = errno;
    close(in);
    return -e;
  }
  int rc = copy_fd(in, out);
  if (rc == 0) copy_user_xattrs(in, out);
  if (close(out) != 0 && rc == 0) rc = -errno;
  close(in);
  if (rc != 0) unlink(to);
  return rc;
}

static int clone_dir(const lr_cow_t *c, const char *src, const char *dst, int top, int depth,
                     const char *const *skip, int nskip) {
  if (depth > 64) return -ELOOP;
  DIR *d = opendir(src);
  if (!d) return -errno;
  int rc = 0;
  struct dirent *de;
  while (rc == 0 && (de = readdir(d)) != NULL) {
    const char *n = de->d_name;
    if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0) continue;
    if (strncmp(n, ".cow-", 5) == 0) continue;
    if (top && skip && nskip > 0) {
      int matched = 0;
      for (int i = 0; i < nskip; i++) {
        if (skip[i] && strcmp(n, skip[i]) == 0) { matched = 1; break; }
      }
      if (matched) continue;
    }
    char s[4096], t[4096];
    if (snprintf(s, sizeof s, "%s/%s", src, n) >= (int)sizeof s || snprintf(t, sizeof t, "%s/%s", dst, n) >= (int)sizeof t) {
      rc = -ENAMETOOLONG;
      break;
    }
    struct stat st;
    if (lstat(s, &st) != 0) {
      rc = -errno;
      break;
    }
    if (S_ISDIR(st.st_mode)) {
      if (mkdir(t, st.st_mode & 07777) != 0 && errno != EEXIST) rc = -errno;
      else rc = clone_dir(c, s, t, 0, depth + 1, NULL, 0);
    } else if (S_ISLNK(st.st_mode)) {
      char l[4096];
      ssize_t ln = readlink(s, l, sizeof l - 1);
      if (ln < 0) rc = -errno;
      else {
        l[ln] = '\0';
        size_t l2 = c->len - 5; /* c->dir = <l2s>/.cow */
        if (strncmp(l, c->dir, l2) == 0 && l[l2] == '/' && !lr_cow_target_in(c, l)) rc = copy_file(l, t);
        else if (symlink(l, t) != 0) rc = -errno;
      }
    } else if (S_ISREG(st.st_mode)) {
      char entry[4096];
      rc = adopt_at(c, dirfd(d), n, NULL, entry, sizeof entry, NULL);
      if (rc == 0 && symlink(entry, t) != 0) rc = -errno;
    }
  }
  closedir(d);
  return rc;
}

int lr_cow_clone_tree_skip(const lr_cow_t *c, const char *src, const char *dst,
                           const char *const *skip, int nskip) {
  int lk = gc_lock(c, LOCK_SH);
  if (lk < 0) return lk;
  struct stat a, b;
  int rc = 0;
  if (stat(src, &a) != 0 || stat(c->dir, &b) != 0) rc = -errno;
  else if (a.st_dev != b.st_dev) rc = -EXDEV;
  if (rc == 0) rc = clone_dir(c, src, dst, 1, 0, skip, nskip);
  close(lk);
  return rc;
}

int lr_cow_clone_tree(const lr_cow_t *c, const char *src, const char *dst) {
  return lr_cow_clone_tree_skip(c, src, dst, NULL, 0);
}

/* ── 清理 ─────────────────────────────────────────────────────────── */

typedef struct {
  char **v;
  size_t n, cap;
} names_t;

static int names_add(names_t *s, const char *name) {
  if (s->n == s->cap) {
    size_t nc = s->cap ? s->cap * 2 : 1024;
    char **nv = realloc(s->v, nc * sizeof *nv);
    if (!nv) return -ENOMEM;
    s->v = nv;
    s->cap = nc;
  }
  s->v[s->n] = strdup(name);
  if (!s->v[s->n]) return -ENOMEM;
  s->n++;
  return 0;
}
static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* 名字是不是我们自己的临时文件：`.cow-<小写字母>-<pid>-<16 位十六进制>`（上面 tmp_near、lr_cow_break 起的）—— 是的话 *pid 填那个进程号。
   模板目录 `.cow-base` 之类不是这个形状。 */
static int cow_tmp_name(const char *n, long *pid) {
  if (strncmp(n, ".cow-", 5) != 0) return 0;
  const char *p = n + 5;
  if (*p < 'a' || *p > 'z') return 0;
  while (*p >= 'a' && *p <= 'z') p++;
  if (*p++ != '-') return 0;
  if (*p < '0' || *p > '9') return 0;
  char *end = NULL;
  long v = strtol(p, &end, 10);
  if (!end || *end != '-' || v <= 0) return 0;
  p = end + 1;
  for (int i = 0; i < 16; i++, p++)
    if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return 0;
  if (*p) return 0;
  *pid = v;
  return 1;
}

static size_t dir_len_trimmed(const char *dir) {
  size_t len = strlen(dir);
  while (len > 1 && dir[len - 1] == '/') len--;
  return len;
}

static const char *l2s_entry_of(const char *l2s_dir, size_t l2s_len, const char *target) {
  if (!l2s_dir || target[0] != '/') return NULL;
  const char *name = NULL;
  if (l2s_len == 1 && l2s_dir[0] == '/') {
    name = target + 1;
  } else {
    if (strncmp(target, l2s_dir, l2s_len) != 0 || target[l2s_len] != '/') return NULL;
    name = target + l2s_len + 1;
  }
  if (strncmp(name, ".l2s.", 5) != 0 || !name[5] || strchr(name, '/')) return NULL;
  return name;
}

/* 扫一棵树，把指向仓库的链接指的那份记下来。按描述符往下走（openat / fdopendir / readlinkat）：路径多长都不怕（深的 node_modules）。
   ★ **看不全就整个不删**（返回 -errno）：一个打不开的目录（guest 里 `chmod 000` 过的，App 不是 root、真打不开）、太深 ——
   里面的链接收不到，它们指的内容就会被当成没人用删掉，而那是**数据丢了**；不删只是多占一点地方。
   唯一放过的是扫到一半那个目录被删了 / 挪走了 / 换成了链接（ENOENT / ENOTDIR / ELOOP；挪走的那一种交给 `lr_cow_gc` 的第二遍）。
   **不跳过 `.git`**：谁把一个文件 `mv` 进 .git 里，它指的那份照样有人用。不跟符号链接（目录链接只读它指哪儿）。 */
static int collect_at(const lr_cow_t *c, const char *l2s_dir, size_t l2s_len, int dfd, names_t *cow_refs, names_t *l2s_refs, int depth) {
  if (depth > 256) {
    close(dfd);
    return -ELOOP;
  }
  DIR *d = fdopendir(dfd);
  if (!d) {
    int e = errno;
    close(dfd);
    return -e;
  }
  int rc = 0;
  struct dirent *de;
  while (rc == 0 && (de = readdir(d)) != NULL) {
    const char *n = de->d_name;
    if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0) continue;
    unsigned char ty = de->d_type;
    if (ty == DT_UNKNOWN) {
      struct stat st;
      if (fstatat(dirfd(d), n, &st, AT_SYMLINK_NOFOLLOW) != 0) continue; /* 刚被删了 */
      ty = S_ISDIR(st.st_mode) ? DT_DIR : S_ISLNK(st.st_mode) ? DT_LNK : DT_REG;
    }
    /* 拆开 / 收进仓库到一半时断电、被杀留下的临时文件（2026-11-19；原来不清，一直留在项目目录里）：名字里记着建它的那个进程号，
       那个进程已经不在了就删。还在的（正在拆的另一个 leanroot）、不归我们管的号（kill 回 EPERM：号被别的 App 的进程占了）不碰。
       删的是文件 / 链接本身，不看它指着什么 —— 它指着的那份内容要是没别人用，下面照常当「没人指」收掉。 */
    long tpid = 0;
    if (ty != DT_DIR && cow_tmp_name(n, &tpid) && tpid != (long)getpid() && kill((pid_t)tpid, 0) != 0 && errno == ESRCH) {
      unlinkat(dirfd(d), n, 0);
      continue;
    }
    if (ty == DT_DIR) {
      int sub = openat(dirfd(d), n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (sub < 0) {
        if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP) continue;
        rc = -errno;
        break;
      }
      rc = collect_at(c, l2s_dir, l2s_len, sub, cow_refs, l2s_refs, depth + 1);
    } else if (ty == DT_LNK) {
      char t[4096];
      ssize_t tl = readlinkat(dirfd(d), n, t, sizeof t - 1);
      if (tl > 0) {
        t[tl] = '\0';
        if (lr_cow_target_in(c, t)) rc = names_add(cow_refs, t + c->len + 1);
        else if (l2s_refs) {
          const char *ln = l2s_entry_of(l2s_dir, l2s_len, t);
          if (ln) rc = names_add(l2s_refs, ln);
        }
      }
    }
  }
  closedir(d);
  return rc;
}
static int collect(const lr_cow_t *c, const char *l2s_dir, size_t l2s_len, const char *root, names_t *cow_refs, names_t *l2s_refs) {
  int fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return -errno;
  return collect_at(c, l2s_dir, l2s_len, fd, cow_refs, l2s_refs, 0);
}

static void names_free(names_t *s) {
  for (size_t i = 0; i < s->n; i++) free(s->v[i]);
  free(s->v);
  s->v = NULL;
  s->n = s->cap = 0;
}

/* 扫一遍所有 roots，排好序（bsearch 用）。 */
static int scan(const lr_cow_t *c, const char *l2s_dir, size_t l2s_len, const char *const *roots, int nroots, names_t *cow_refs, names_t *l2s_refs) {
  int rc = 0;
  for (int i = 0; rc == 0 && i < nroots; i++) rc = collect(c, l2s_dir, l2s_len, roots[i], cow_refs, l2s_refs);
  if (rc == 0) {
    if (cow_refs->n > 1) qsort(cow_refs->v, cow_refs->n, sizeof *cow_refs->v, cmp_str);
    if (l2s_refs && l2s_refs->n > 1) qsort(l2s_refs->v, l2s_refs->n, sizeof *l2s_refs->v, cmp_str);
  }
  return rc;
}
static int referenced(const names_t *s, const char *name) {
  return bsearch(&name, s->v, s->n, sizeof *s->v, cmp_str) != NULL;
}

typedef struct {
  char *name;
  dev_t dev;
  ino_t ino;
  int has_meta;
  ino_t meta_ino;
  struct timespec meta_mtim;
} l2s_snap_item_t;

typedef struct {
  l2s_snap_item_t *v;
  size_t n, cap;
} l2s_snap_t;

static int l2s_snap_add(l2s_snap_t *s, const char *name, const l2s_snap_item_t *meta) {
  if (s->n == s->cap) {
    size_t nc = s->cap ? s->cap * 2 : 256;
    l2s_snap_item_t *nv = realloc(s->v, nc * sizeof *nv);
    if (!nv) return -ENOMEM;
    s->v = nv;
    s->cap = nc;
  }
  char *cp = strdup(name);
  if (!cp) return -ENOMEM;
  s->v[s->n] = *meta;
  s->v[s->n].name = cp;
  s->n++;
  return 0;
}

static void l2s_snap_free(l2s_snap_t *s) {
  for (size_t i = 0; i < s->n; i++) free(s->v[i].name);
  free(s->v);
  s->v = NULL;
  s->n = s->cap = 0;
}

static int snapshot_l2s(const lr_l2s_t *l2s, size_t l2s_len, l2s_snap_t *out) {
  DIR *d = opendir(l2s->l2s);
  if (!d) return errno == ENOENT ? 0 : -errno;
  int rc = 0;
  struct dirent *de;
  while (rc == 0 && (de = readdir(d)) != NULL) {
    const char *n = de->d_name;
    if (strncmp(n, ".l2s.", 5) != 0 || !n[5]) continue;
    char p[4096];
    if (snprintf(p, sizeof p, "%.*s/%s", (int)l2s_len, l2s->l2s, n) >= (int)sizeof p) continue;
    struct stat st;
    if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode)) continue;
    l2s_snap_item_t item = { 0 };
    item.dev = st.st_dev;
    item.ino = st.st_ino;
    char mp[4096];
    if (snprintf(mp, sizeof mp, "%s/%s.count", l2s->meta, n) < (int)sizeof mp) {
      struct stat mst;
      if (lstat(mp, &mst) == 0 && S_ISREG(mst.st_mode)) {
        item.has_meta = 1;
        item.meta_ino = mst.st_ino;
        item.meta_mtim = mst.st_mtim;
      }
    }
    rc = l2s_snap_add(out, n, &item);
  }
  closedir(d);
  return rc;
}

static void sweep_orphan_l2s_counts(const lr_l2s_t *l2s, size_t l2s_len) {
  DIR *d = opendir(l2s->meta);
  if (!d) return;
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    const char *n = de->d_name;
    size_t nl = strlen(n);
    /* 只碰 `.l2s.<stem>.count`，绝不碰 `.lock` */
    if (strncmp(n, ".l2s.", 5) != 0 || nl < 12 || strcmp(n + nl - 6, ".count") != 0) continue;
    size_t stem_len = nl - 6;
    char lp[4096], mp[4096];
    if (snprintf(lp, sizeof lp, "%.*s/%.*s", (int)l2s_len, l2s->l2s, (int)stem_len, n) >= (int)sizeof lp) continue;
    if (snprintf(mp, sizeof mp, "%s/%s", l2s->meta, n) >= (int)sizeof mp) continue;
    struct stat st;
    if (lstat(lp, &st) != 0 && errno == ENOENT) unlink(mp);
  }
  closedir(d);
}

/* ★ **扫两遍，两遍都没人指的才删**。扫的时候 guest 里（或 App 自己）可能正在 `mv`：一个链接（或一整个目录）从还没扫到的地方
   挪进已经扫过的地方，这一遍就看不见它 —— 只扫一遍的话它指的内容会被删掉，那个文件就成了悬空的链接。
   挪一次只骗得过一遍；第二遍从头再扫，它已经待在新位置上了。要两遍都看漏，得在两遍里各赶上一次方向正好的挪动 ——
   这一点没有证明到零（没拦 rename），照实写在 SESSION-COW 第 5 节。克隆在这期间进不来（`.gc.lock` 的排他锁）。
   当 l2s 不为 NULL 时，锁序永远为 gc_lock -> lr_l2s_lock（l2s.c 绝不拿 gc_lock），只在扫前快照与最终删除时短暂持 lr_l2s_lock。 */
int lr_cow_gc_l2s(const lr_cow_t *c, const lr_l2s_t *l2s, const char *const *roots, int nroots, long *removed_cow, long *removed_l2s) {
  if (removed_cow) *removed_cow = 0;
  if (removed_l2s) *removed_l2s = 0;
  if (l2s && (!l2s->l2s || !l2s->l2s[0] || !l2s->meta || !l2s->meta[0])) return -EINVAL;
  for (int i = 0; i < nroots; i++) {
    struct stat st;
    /* 一个 root 都看不了就不删：那下面的链接收不到，它们指的内容会被当成没人用 */
    if (stat(roots[i], &st) != 0 || !S_ISDIR(st.st_mode)) return -ENOENT;
  }
  int lk = gc_lock(c, LOCK_EX);
  if (lk < 0) return lk;
  size_t l2s_len = l2s ? dir_len_trimmed(l2s->l2s) : 0;
  const char *l2s_dir = l2s ? l2s->l2s : NULL;

  names_t first = { 0 }, cand = { 0 }, second = { 0 };
  names_t l2s_first = { 0 }, l2s_second = { 0 };
  l2s_snap_t l2s_init = { 0 }, l2s_cand = { 0 };
  int rc = 0;

  if (l2s) {
    int l2s_lk = lr_l2s_lock(l2s);
    if (l2s_lk < 0) rc = -EIO;
    else {
      rc = snapshot_l2s(l2s, l2s_len, &l2s_init);
      lr_l2s_unlock(l2s_lk);
    }
  }
  if (rc == 0) rc = scan(c, l2s_dir, l2s_len, roots, nroots, &first, l2s ? &l2s_first : NULL);
  if (rc == 0) {
    DIR *d = opendir(c->dir);
    if (!d) rc = -errno;
    else {
      struct dirent *de;
      while (rc == 0 && (de = readdir(d)) != NULL) {
        const char *n = de->d_name;
        if (n[0] == '.') continue; /* 锁、临时文件、. 和 .. */
        if (!referenced(&first, n)) rc = names_add(&cand, n);
      }
      closedir(d);
    }
  }
  if (rc == 0 && l2s) {
    for (size_t i = 0; rc == 0 && i < l2s_init.n; i++) {
      if (!referenced(&l2s_first, l2s_init.v[i].name)) rc = l2s_snap_add(&l2s_cand, l2s_init.v[i].name, &l2s_init.v[i]);
    }
  }
  if (rc == 0 && (cand.n > 0 || l2s_cand.n > 0)) {
    rc = scan(c, l2s_dir, l2s_len, roots, nroots, &second, l2s ? &l2s_second : NULL);
  }
  if (rc == 0) {
    for (size_t i = 0; i < cand.n; i++) {
      if (referenced(&second, cand.v[i])) continue;
      char p[4096];
      if (snprintf(p, sizeof p, "%s/%s", c->dir, cand.v[i]) >= (int)sizeof p) continue;
      if (unlink(p) == 0 && removed_cow) (*removed_cow)++;
    }
    if (l2s) {
      int l2s_lk = lr_l2s_lock(l2s);
      if (l2s_lk < 0) {
        rc = -EIO;
      } else {
        for (size_t i = 0; i < l2s_cand.n; i++) {
          const l2s_snap_item_t *it = &l2s_cand.v[i];
          if (referenced(&l2s_second, it->name)) continue;
          char p[4096], mp[4096];
          if (snprintf(p, sizeof p, "%.*s/%s", (int)l2s_len, l2s->l2s, it->name) >= (int)sizeof p) continue;
          if (snprintf(mp, sizeof mp, "%s/%s.count", l2s->meta, it->name) >= (int)sizeof mp) continue;
          struct stat st;
          if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode) || st.st_dev != it->dev || st.st_ino != it->ino) continue;
          struct stat mst;
          if (it->has_meta) {
            if (lstat(mp, &mst) != 0 || !S_ISREG(mst.st_mode) || mst.st_ino != it->meta_ino || !ts_eq(mst.st_mtim, it->meta_mtim)) continue;
          } else {
            if (lstat(mp, &mst) == 0 || errno != ENOENT) continue;
          }
          if (unlink(p) == 0) {
            if (removed_l2s) (*removed_l2s)++;
            unlink(mp);
          }
        }
        sweep_orphan_l2s_counts(l2s, l2s_len);
        lr_l2s_unlock(l2s_lk);
      }
    }
  }
  names_free(&first);
  names_free(&cand);
  names_free(&second);
  names_free(&l2s_first);
  names_free(&l2s_second);
  l2s_snap_free(&l2s_init);
  l2s_snap_free(&l2s_cand);
  close(lk);
  return rc;
}

int lr_cow_gc(const lr_cow_t *c, const char *const *roots, int nroots, long *removed) {
  return lr_cow_gc_l2s(c, NULL, roots, nroots, removed, NULL);
}

/* ── 事后去重 ───────────────────────────────────────────────────────── */

static volatile sig_atomic_t dedup_stop;
static void on_dedup_stop(int sig) {
  (void)sig;
  dedup_stop = 1;
}

static int in_skip(const char *name, const char *const *skip, int nskip) {
  for (int i = 0; i < nskip; i++) {
    if (skip[i] && strcmp(name, skip[i]) == 0) return 1;
  }
  return 0;
}

static int has_user_xattr_fd(int fd) {
  char names[4096];
  ssize_t n = flistxattr(fd, names, sizeof names);
  if (n < 0) {
    if (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS) return 0;
    return 1; /* ERANGE 或未知错误：保守跳过 */
  }
  for (ssize_t i = 0; i < n; i += (ssize_t)strlen(names + i) + 1) {
    if (strncmp(names + i, "user.", 5) == 0) return 1;
  }
  return 0;
}

/* 逐字节比较两个已打开的普通文件：相等 1，不等 0，被信号中断或读错 < 0。 */
static int cmp_fds(int a, int b) {
  char ba[65536], bb[65536];
  off_t off = 0;
  for (;;) {
    if (dedup_stop) return -EINTR;
    ssize_t na = pread(a, ba, sizeof ba, off);
    if (na < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (na == 0) {
      ssize_t nb = pread(b, bb, 1, off);
      if (nb < 0) {
        if (errno == EINTR) continue;
        return -errno;
      }
      return nb == 0 ? 1 : 0;
    }
    ssize_t got = 0;
    while (got < na) {
      if (dedup_stop) return -EINTR;
      ssize_t nb = pread(b, bb + got, (size_t)(na - got), off + got);
      if (nb < 0) {
        if (errno == EINTR) continue;
        return -errno;
      }
      if (nb == 0) return 0;
      got += nb;
    }
    if (memcmp(ba, bb, (size_t)na) != 0) return 0;
    off += na;
  }
}

static int make_dedup_tmp_link(int dfd, const char *ref_tgt, char *tmp, size_t tlen, struct stat *mine) {
  snprintf(tmp, tlen, ".cow-ded-%d-%016llx", (int)getpid(), rnd64());
  if (symlinkat(ref_tgt, dfd, tmp) != 0) return -errno;
  if (fstatat(dfd, tmp, mine, AT_SYMLINK_NOFOLLOW) != 0) {
    int e = errno;
    unlinkat(dfd, tmp, 0);
    return -e;
  }
  return 0;
}

/* 把临时链接 tmp 换到 name 上（只在 name 还是 expected 那个普通文件时）：换成了 1，并发改掉/删掉 0，错 -errno。 */
static int swap_dedup_reg(int dfd, const char *tmp, const char *name, const struct stat *expected, const struct stat *mine) {
  if (exchange_usable()) {
    if (renameat2_raw(dfd, tmp, dfd, name, RENAME_EXCHANGE) == 0) {
      struct stat was;
      if (fstatat(dfd, tmp, &was, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(was.st_mode) && same_reg_after_exchange(&was, expected)) {
        unlinkat(dfd, tmp, 0);
        return 1;
      }
      exchange_rollback(dfd, tmp, name, mine);
      return 0;
    }
    int e = errno;
    if (e == ENOENT) {
      unlinkat(dfd, tmp, 0);
      return 0;
    }
    if (e != ENOSYS && e != EINVAL && e != EOPNOTSUPP && e != EPERM) {
      unlinkat(dfd, tmp, 0);
      return -e;
    }
  }
  struct stat cur;
  if (fstatat(dfd, name, &cur, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(cur.st_mode) || !same_reg_stat(&cur, expected)) {
    unlinkat(dfd, tmp, 0);
    return 0;
  }
  if (renameat(dfd, tmp, dfd, name) != 0) {
    int e = errno;
    unlinkat(dfd, tmp, 0);
    return e == ENOENT ? 0 : -e;
  }
  return 1;
}

/* 把临时链接 tmp 换到 name 上（只在 name 还是指向 old_tgt 的共享链接时）：换成了 1，并发改掉/删掉 0，错 -errno。 */
static int swap_dedup_link(const lr_cow_t *c, int dfd, const char *tmp, const char *name, const char *old_tgt, const struct stat *mine) {
  if (exchange_usable()) {
    if (renameat2_raw(dfd, tmp, dfd, name, RENAME_EXCHANGE) == 0) {
      char was[4096];
      if (link_at(c, dfd, tmp, was, sizeof was) && strcmp(was, old_tgt) == 0) {
        unlinkat(dfd, tmp, 0);
        return 1;
      }
      exchange_rollback(dfd, tmp, name, mine);
      return 0;
    }
    int e = errno;
    if (e == ENOENT) {
      unlinkat(dfd, tmp, 0);
      return 0;
    }
    if (e != ENOSYS && e != EINVAL && e != EOPNOTSUPP && e != EPERM) {
      unlinkat(dfd, tmp, 0);
      return -e;
    }
  }
  char cur[4096];
  if (!link_at(c, dfd, name, cur, sizeof cur) || strcmp(cur, old_tgt) != 0) {
    unlinkat(dfd, tmp, 0);
    return 0;
  }
  if (renameat(dfd, tmp, dfd, name) != 0) {
    int e = errno;
    unlinkat(dfd, tmp, 0);
    return e == ENOENT ? 0 : -e;
  }
  return 1;
}

/* 消费 ref_dfd 和 dst_dfd（都会由这里关掉）。 */
static int dedup_dir_at(const lr_cow_t *c, int ref_dfd, int dst_dfd, int top, int depth, off_t min_size, const char *const *skip, int nskip, lr_cow_dedup_stats_t *stats) {
  if (depth > 256) {
    close(ref_dfd);
    close(dst_dfd);
    return 0;
  }
  DIR *d = fdopendir(dst_dfd);
  if (!d) {
    close(ref_dfd);
    close(dst_dfd);
    return 0;
  }
  int rc = 0;
  struct dirent *de;
  while (rc == 0 && (de = readdir(d)) != NULL) {
    if (dedup_stop) {
      stats->stopped = 1;
      break;
    }
    const char *n = de->d_name;
    if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0) continue;
    if (strncmp(n, ".cow-", 5) == 0) continue;
    if (top && strcmp(n, ".git") == 0) continue;
    if (in_skip(n, skip, nskip)) continue;

    struct stat dst_lst;
    if (fstatat(dst_dfd, n, &dst_lst, AT_SYMLINK_NOFOLLOW) != 0) continue;

    if (S_ISDIR(dst_lst.st_mode)) {
      int ref_sub = openat(ref_dfd, n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      int dst_sub = openat(dst_dfd, n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (ref_sub < 0 || dst_sub < 0) {
        if (ref_sub >= 0) close(ref_sub);
        if (dst_sub >= 0) close(dst_sub);
        continue;
      }
      struct stat rs, ds;
      if (fstat(ref_sub, &rs) != 0 || fstat(dst_sub, &ds) != 0 || (rs.st_dev == ds.st_dev && rs.st_ino == ds.st_ino)) {
        close(ref_sub);
        close(dst_sub);
        continue;
      }
      rc = dedup_dir_at(c, ref_sub, dst_sub, 0, depth + 1, min_size, skip, nskip, stats);
    } else if (S_ISREG(dst_lst.st_mode)) {
      if (dst_lst.st_nlink > 1 || dst_lst.st_size < min_size) {
        stats->skipped++;
        continue;
      }
      struct stat ref_lst;
      if (fstatat(ref_dfd, n, &ref_lst, AT_SYMLINK_NOFOLLOW) != 0) {
        stats->skipped++;
        continue;
      }
      char ref_tgt[4096];
      int ref_fd = -1;
      struct stat ref_st;
      mode_t ref_mode = 0;
      int ref_is_link = 0;
      if (S_ISLNK(ref_lst.st_mode)) {
        if (!link_at(c, ref_dfd, n, ref_tgt, sizeof ref_tgt)) {
          stats->skipped++;
          continue;
        }
        ref_mode = lr_cow_mode(ref_tgt) & 07777;
        if ((dst_lst.st_mode & 07777) != ref_mode) {
          stats->skipped++;
          continue;
        }
        ref_fd = open(ref_tgt, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (ref_fd < 0) {
          stats->skipped++;
          continue;
        }
        if (fstat(ref_fd, &ref_st) != 0 || !S_ISREG(ref_st.st_mode) || ref_st.st_size != dst_lst.st_size) {
          close(ref_fd);
          stats->skipped++;
          continue;
        }
        ref_is_link = 1;
      } else if (S_ISREG(ref_lst.st_mode)) {
        if (ref_lst.st_nlink > 1 || (dst_lst.st_mode & 07777) != (ref_lst.st_mode & 07777) || ref_lst.st_size != dst_lst.st_size) {
          stats->skipped++;
          continue;
        }
        ref_fd = openat(ref_dfd, n, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (ref_fd < 0) {
          stats->skipped++;
          continue;
        }
        if (fstat(ref_fd, &ref_st) != 0 || !S_ISREG(ref_st.st_mode) || ref_st.st_nlink > 1 ||
            ref_st.st_size != dst_lst.st_size || (ref_st.st_mode & 07777) != (dst_lst.st_mode & 07777)) {
          close(ref_fd);
          stats->skipped++;
          continue;
        }
        ref_mode = ref_st.st_mode & 07777;
      } else {
        stats->skipped++;
        continue;
      }

      int dst_fd = openat(dst_dfd, n, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (dst_fd < 0) {
        close(ref_fd);
        stats->skipped++;
        continue;
      }
      struct stat dst_st;
      if (fstat(dst_fd, &dst_st) != 0 || !S_ISREG(dst_st.st_mode) || dst_st.st_nlink > 1 ||
          dst_st.st_size != ref_st.st_size || (dst_st.st_mode & 07777) != ref_mode ||
          (dst_st.st_dev == ref_st.st_dev && dst_st.st_ino == ref_st.st_ino) ||
          has_user_xattr_fd(dst_fd) || has_user_xattr_fd(ref_fd)) {
        close(dst_fd);
        close(ref_fd);
        stats->skipped++;
        continue;
      }
      int eq = cmp_fds(ref_fd, dst_fd);
      if (dedup_stop) {
        close(dst_fd);
        close(ref_fd);
        stats->stopped = 1;
        break;
      }
      if (eq != 1) {
        close(dst_fd);
        close(ref_fd);
        stats->skipped++;
        continue;
      }
      struct stat dst_st2;
      if (fstat(dst_fd, &dst_st2) != 0 || !same_reg_stat(&dst_st, &dst_st2)) {
        close(dst_fd);
        close(ref_fd);
        stats->skipped++;
        continue;
      }
      close(dst_fd);

      if (!ref_is_link) {
        struct stat ref_st2;
        int ok_ref = fstat(ref_fd, &ref_st2) == 0 && same_reg_stat(&ref_st, &ref_st2);
        close(ref_fd);
        if (!ok_ref) {
          stats->skipped++;
          continue;
        }
        int was_adopted = 0;
        if (adopt_at(c, ref_dfd, n, &ref_st, ref_tgt, sizeof ref_tgt, &was_adopted) < 0) {
          stats->skipped++;
          continue;
        }
        if (was_adopted) stats->adopted++;
      } else {
        close(ref_fd);
      }

      char tmp[64];
      struct stat mine;
      if (make_dedup_tmp_link(dst_dfd, ref_tgt, tmp, sizeof tmp, &mine) < 0) {
        stats->skipped++;
        continue;
      }
      int sr = swap_dedup_reg(dst_dfd, tmp, n, &dst_st, &mine);
      if (sr == 1) {
        stats->linked++;
        stats->saved += (long long)dst_st.st_size;
      } else {
        stats->skipped++;
      }
    } else if (S_ISLNK(dst_lst.st_mode)) {
      char dst_tgt[4096], ref_tgt[4096];
      if (!link_at(c, dst_dfd, n, dst_tgt, sizeof dst_tgt) || !link_at(c, ref_dfd, n, ref_tgt, sizeof ref_tgt)) {
        stats->skipped++;
        continue;
      }
      if (strcmp(dst_tgt, ref_tgt) == 0 || (lr_cow_mode(dst_tgt) & 07777) != (lr_cow_mode(ref_tgt) & 07777)) {
        stats->skipped++;
        continue;
      }
      int ref_fd = open(ref_tgt, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      int dst_fd = open(dst_tgt, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (ref_fd < 0 || dst_fd < 0) {
        if (ref_fd >= 0) close(ref_fd);
        if (dst_fd >= 0) close(dst_fd);
        stats->skipped++;
        continue;
      }
      struct stat ref_st, dst_st;
      if (fstat(ref_fd, &ref_st) != 0 || fstat(dst_fd, &dst_st) != 0 || !S_ISREG(ref_st.st_mode) || !S_ISREG(dst_st.st_mode) ||
          ref_st.st_size != dst_st.st_size || dst_st.st_size < min_size ||
          has_user_xattr_fd(dst_fd) || has_user_xattr_fd(ref_fd)) {
        close(ref_fd);
        close(dst_fd);
        stats->skipped++;
        continue;
      }
      int eq = cmp_fds(ref_fd, dst_fd);
      close(ref_fd);
      close(dst_fd);
      if (dedup_stop) {
        stats->stopped = 1;
        break;
      }
      if (eq != 1) {
        stats->skipped++;
        continue;
      }
      char tmp[64];
      struct stat mine;
      if (make_dedup_tmp_link(dst_dfd, ref_tgt, tmp, sizeof tmp, &mine) < 0) {
        stats->skipped++;
        continue;
      }
      int sr = swap_dedup_link(c, dst_dfd, tmp, n, dst_tgt, &mine);
      if (sr == 1) stats->relinked++;
      else stats->skipped++;
    }
  }
  closedir(d);
  close(ref_dfd);
  return rc;
}

int lr_cow_dedup_tree(const lr_cow_t *c, const char *ref, const char *dst, off_t min_size, const char *const *skip, int nskip, lr_cow_dedup_stats_t *stats) {
  lr_cow_dedup_stats_t local = { 0 };
  if (!stats) stats = &local;
  else memset(stats, 0, sizeof *stats);

  int lk = gc_lock(c, LOCK_SH);
  if (lk < 0) return lk;

  int ref_fd = open(ref, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (ref_fd < 0) {
    int e = errno;
    close(lk);
    return -e;
  }
  int dst_fd = open(dst, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dst_fd < 0) {
    int e = errno;
    close(ref_fd);
    close(lk);
    return -e;
  }
  struct stat rs, ds, cs;
  int rc = 0;
  if (fstat(ref_fd, &rs) != 0 || fstat(dst_fd, &ds) != 0 || stat(c->dir, &cs) != 0) rc = -errno;
  else if (rs.st_dev != cs.st_dev || ds.st_dev != cs.st_dev) rc = -EXDEV;

  if (rc != 0 || (rs.st_dev == ds.st_dev && rs.st_ino == ds.st_ino)) {
    close(ref_fd);
    close(dst_fd);
    close(lk);
    return rc;
  }
  rc = dedup_dir_at(c, ref_fd, dst_fd, 1, 0, min_size, skip, nskip, stats);
  close(lk);
  return rc;
}

/* ── 宿主上直接跑的那几个子命令 ───────────────────────────────────── */

int lr_cow_main(int argc, char **argv) {
  const char *tmp = lr_getenv("LEANROOT_TMP_DIR", "PROOT_TMP_DIR");
  const char *tmp_eff = (tmp && tmp[0]) ? tmp : "/tmp";
  const char *l2s = lr_getenv("LEANROOT_L2S_DIR", "PROOT_L2S_DIR");
  char def[4096];
  if (!l2s || !l2s[0]) {
    snprintf(def, sizeof def, "%s/.l2s", tmp_eff);
    l2s = def;
  }
  char meta[4096];
  snprintf(meta, sizeof meta, "%s/.l2s-meta", tmp_eff);
  lr_l2s_t l2s_cfg = { strdup(l2s), strdup(meta) };
  lr_cow_t c;
  if (!l2s_cfg.l2s || !l2s_cfg.meta || lr_cow_init(&c, l2s) != 0) {
    free(l2s_cfg.l2s);
    free(l2s_cfg.meta);
    fprintf(stderr, "leanroot: no cow store\n");
    return 2;
  }
  const char *op = argv[1];
  int rc = 0;
  if (strcmp(op, "--cow-clone") == 0) {
    const char *skips[32];
    int nskips = 0;
    int i = 2;
    while (i < argc && strcmp(argv[i], "--skip") == 0) {
      if (i + 1 >= argc || nskips >= (int)(sizeof skips / sizeof skips[0])) {
        fprintf(stderr, "usage: leanroot --cow-clone [--skip NAME]... SRC DST\n");
        free(l2s_cfg.l2s);
        free(l2s_cfg.meta);
        lr_cow_free(&c);
        return 2;
      }
      skips[nskips++] = argv[i + 1];
      i += 2;
    }
    if (argc - i != 2) {
      fprintf(stderr, "usage: leanroot --cow-clone [--skip NAME]... SRC DST\n");
      free(l2s_cfg.l2s);
      free(l2s_cfg.meta);
      lr_cow_free(&c);
      return 2;
    }
    rc = lr_cow_clone_tree_skip(&c, argv[i], argv[i + 1], skips, nskips);
    if (rc < 0) fprintf(stderr, "leanroot: cow clone %s -> %s: %s\n", argv[i], argv[i + 1], strerror(-rc));
  } else if (strcmp(op, "--cow-break") == 0 && argc >= 3) {
    for (int i = 2; i < argc && rc == 0; i++) {
      rc = lr_cow_break(&c, argv[i]);
      if (rc < 0) fprintf(stderr, "leanroot: cow break %s: %s\n", argv[i], strerror(-rc));
    }
  } else if (strcmp(op, "--cow-gc") == 0) {
    int with_l2s = 0;
    int argi = 2;
    if (argi < argc && strcmp(argv[argi], "--l2s") == 0) {
      with_l2s = 1;
      argi++;
    }
    if (argi >= argc) {
      fprintf(stderr, "usage: leanroot --cow-clone [--skip NAME]... SRC DST | --cow-break PATH... | --cow-gc [--l2s] ROOT... | --cow-dedup [--min-size N] [--skip NAME]... REF DST\n");
      free(l2s_cfg.l2s);
      free(l2s_cfg.meta);
      lr_cow_free(&c);
      return 2;
    }
    long removed = 0, removed_l2s = 0;
    if (with_l2s) {
      rc = lr_cow_gc_l2s(&c, &l2s_cfg, (const char *const *)(argv + argi), argc - argi, &removed, &removed_l2s);
      if (rc < 0) fprintf(stderr, "leanroot: cow gc: %s\n", strerror(-rc));
      else printf("removed %ld l2s %ld\n", removed, removed_l2s);
    } else {
      rc = lr_cow_gc(&c, (const char *const *)(argv + argi), argc - argi, &removed);
      if (rc < 0) fprintf(stderr, "leanroot: cow gc: %s\n", strerror(-rc));
      else printf("removed %ld\n", removed);
    }
  } else if (strcmp(op, "--cow-dedup") == 0) {
    off_t min_size = 0;
    const char *skips[32];
    int nskips = 0;
    int i = 2;
    while (i < argc && strncmp(argv[i], "--", 2) == 0) {
      if (strcmp(argv[i], "--min-size") == 0 && i + 1 < argc) {
        char *end = NULL;
        long long v = strtoll(argv[i + 1], &end, 10);
        if (!argv[i + 1][0] || !end || *end || v < 0) {
          fprintf(stderr, "leanroot: invalid --min-size: %s\n", argv[i + 1]);
          free(l2s_cfg.l2s);
          free(l2s_cfg.meta);
          lr_cow_free(&c);
          return 2;
        }
        min_size = (off_t)v;
        i += 2;
      } else if (strcmp(argv[i], "--skip") == 0 && i + 1 < argc) {
        if (nskips >= (int)(sizeof skips / sizeof skips[0])) {
          fprintf(stderr, "leanroot: too many --skip entries\n");
          free(l2s_cfg.l2s);
          free(l2s_cfg.meta);
          lr_cow_free(&c);
          return 2;
        }
        skips[nskips++] = argv[i + 1];
        i += 2;
      } else {
        break;
      }
    }
    if (argc - i != 2) {
      fprintf(stderr, "usage: leanroot --cow-dedup [--min-size N] [--skip NAME]... REF DST\n");
      free(l2s_cfg.l2s);
      free(l2s_cfg.meta);
      lr_cow_free(&c);
      return 2;
    }
    dedup_stop = 0;
    struct sigaction sa, old_term, old_int;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_dedup_stop;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, &old_term);
    sigaction(SIGINT, &sa, &old_int);
    lr_cow_dedup_stats_t st;
    rc = lr_cow_dedup_tree(&c, argv[i], argv[i + 1], min_size, skips, nskips, &st);
    sigaction(SIGTERM, &old_term, NULL);
    sigaction(SIGINT, &old_int, NULL);
    if (rc < 0) fprintf(stderr, "leanroot: cow dedup %s -> %s: %s\n", argv[i], argv[i + 1], strerror(-rc));
    else printf("linked %ld relinked %ld adopted %ld skipped %ld saved %lld stopped %d\n", st.linked, st.relinked, st.adopted, st.skipped, st.saved, st.stopped);
  } else {
    fprintf(stderr, "usage: leanroot --cow-clone [--skip NAME]... SRC DST | --cow-break PATH... | --cow-gc [--l2s] ROOT... | --cow-dedup [--min-size N] [--skip NAME]... REF DST\n");
    free(l2s_cfg.l2s);
    free(l2s_cfg.meta);
    lr_cow_free(&c);
    return 2;
  }
  free(l2s_cfg.l2s);
  free(l2s_cfg.meta);
  lr_cow_free(&c);
  return rc < 0 ? 1 : 0;
}

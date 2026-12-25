#include "l2s.h"
#include "procfd.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * 记账的锁。每条 guest 命令是它自己的一个 leanroot（终端的一个标签、agent 的一条 run_command、后台服务），
 * 它们共用同一个 l2s 仓库和同一个旁证目录。原来没有锁：
 *   · 取名字（alloc_name）是「lstat 看没有 → rename 进去」：两个 leanroot 同时给两个同名的文件做第一条硬链接，
 *     挑到同一个 `.l2s.<名字>.<n>`，后一个 rename 把前一个的内容盖掉 —— 丢一个文件、两组链接指着同一份；
 *   · 计数是「读出来 → 加减一 → 写回去」：同时 ln / rm 同一份内容，丢一次更新，之后删到「最后一个」时把还有人指着的真文件删掉。
 * 现在动账的四个操作（建链接、给描述符起名字、删链接、rename 盖掉之后的收尾）整个包在 `<旁证目录>/.lock` 的排他 flock 里。
 * 只读的那几个（stat 造假、getdents）不拿锁：读到一半的数只会让那一次 stat 的 nlink 差一，不会丢东西。
 * 锁拿不到（旁证目录建不出来之类）就照原来不带锁地做 —— 不因为一把锁让 ln 失败。
 */
int lr_l2s_lock(const lr_l2s_t *s) {
  if (!s || !s->meta || !s->meta[0]) return -1;
  mkdir(s->meta, 0700);
  size_t n = strlen(s->meta) + 8;
  char *p = malloc(n);
  if (!p) return -1;
  snprintf(p, n, "%s/.lock", s->meta);
  int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  free(p);
  if (fd < 0) return -1;
  while (flock(fd, LOCK_EX) != 0) {
    if (errno != EINTR) { close(fd); return -1; }
  }
  return fd;
}

void lr_l2s_unlock(int fd) {
  if (fd >= 0) close(fd); /* 关掉就放了 */
}

/*
 * 探测一律 readlink 优先、不依赖 lstat：
 *   · Under nested ptrace environments, lstat on a symlink may return EPERM;
 *     真机 App 是原生跑的没有这层，云容器也没有；但 readlink 两个环境
 *     都可靠，用它当「这是不是符号链接」的判据两边都稳。
 *   · 文件类型用 stat（跟随）：对普通文件就是它自己；对符号链接
 *     先被 readlink 分支拦下，到不了这儿。
 */

/* ── 小工具 ─────────────────────────────────────────────────────────── */

static int has_prefix(const char *s, const char *pre, size_t pre_len) {
  if (pre_len == 0) return 1;
  if (strncmp(s, pre, pre_len) != 0) return 0;
  return s[pre_len] == '\0' || s[pre_len] == '/';
}

int lr_l2s_target_in(const lr_l2s_t *s, const char *target) {
  size_t n = strlen(s->l2s);
  if (target[0] != '/' || !has_prefix(target, s->l2s, n)) return 0;
  /* `<l2s>/.cow/` 是写时复制的共享仓库（cow.h）：那里的链接不是 l2s 记的账 —— 这里认了它，删最后一个「硬链接」时
     会连那份内容一起删掉，而别的会话副本还在用它 */
  return strncmp(target + n, "/.cow/", 6) != 0;
}

static const char *base_of(const char *p) {
  const char *b = strrchr(p, '/');
  return b ? b + 1 : p;
}

/* 旁证文件路径：<meta>/<真文件名字>.count */
static char *meta_path(const lr_l2s_t *s, const char *target) {
  const char *b = base_of(target);
  size_t n = strlen(s->meta) + 1 + strlen(b) + 7;
  char *p = malloc(n);
  if (!p) return NULL;
  snprintf(p, n, "%s/%s.count", s->meta, b);
  return p;
}

static long count_of(const lr_l2s_t *s, const char *target) {
  char *mp = meta_path(s, target);
  if (!mp) return 1;
  FILE *f = fopen(mp, "r");
  free(mp);
  if (!f) return 1; /* 没有旁证就当 1：至少还能把真文件收掉 */
  long n = 1;
  if (fscanf(f, "%ld", &n) != 1 || n < 1) n = 1;
  fclose(f);
  return n;
}

static int write_count(const lr_l2s_t *s, const char *target, long n) {
  char *mp = meta_path(s, target);
  if (!mp) return -1;
  FILE *f = fopen(mp, "w");
  free(mp);
  if (!f) return -1;
  fprintf(f, "%ld\n", n);
  fclose(f);
  return 0;
}

/* host 是指向 l2s 的符号链接吗？是的话 target 填真文件路径、返回 1。 */
static int l2s_link_of(const lr_l2s_t *s, const char *host, char *target, size_t tlen) {
  ssize_t tl = readlink(host, target, tlen - 1);
  if (tl < 0) return 0;
  target[tl] = '\0';
  return lr_l2s_target_in(s, target);
}

/* 在 l2s 里挑一个不存在的名字：.l2s.<basename>.<n>。 */
static char *alloc_name(const lr_l2s_t *s, const char *old_host) {
  const char *b = base_of(old_host);
  for (long n = 1; n < 100000; n++) {
    size_t need = strlen(s->l2s) + 1 + strlen(b) + 32;
    char *p = malloc(need);
    if (!p) return NULL;
    snprintf(p, need, "%s/.l2s.%s.%ld", s->l2s, b, n);
    struct stat st;
    if (lstat(p, &st) != 0) return p;
    free(p);
  }
  return NULL;
}

/* EXDEV 回退：rename 跨不了文件系统就拷贝 + 删。 */
static int move_in(const char *src, const char *dst) {
  if (rename(src, dst) == 0) {
    /* 权限位原样留着（rename 本来就不动它）。原来照参考实现 chmod 成 0600 —— git（2.39 起）本地克隆用硬链接时
       核「链接出来的跟源文件 mode / inode / 大小 / 属主一样」，0444 的对象变成 0600 就报
       `hardlink different from source`，本地 `git clone` 一个都克隆不了。 */
    return 0;
  }
  if (errno != EXDEV) return -1;
  struct stat st;
  if (stat(src, &st) != 0) return -1;
  int in = open(src, O_RDONLY | O_CLOEXEC);
  if (in < 0) return -1;
  int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (out < 0) {
    int e = errno;
    close(in);
    errno = e;
    return -1;
  }
  char buf[65536];
  ssize_t n;
  int fail = 0;
  while ((n = read(in, buf, sizeof buf)) > 0) {
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(out, buf + off, (size_t)(n - off));
      if (w <= 0) { fail = 1; break; }
      off += w;
    }
    if (fail) break;
  }
  int rerrno = n < 0 || fail ? EIO : 0;
  /* 跟 rename 那条一样留着原来的权限位（文件是 tracer 用 0600 建的，tracer 的 umask 不该替 guest 定） */
  if (!rerrno && fchmod(out, st.st_mode & 07777) != 0) rerrno = errno;
  close(in);
  close(out);
  if (rerrno) { unlink(dst); errno = rerrno; return -1; }
  if (unlink(src) != 0) { int e = errno; unlink(dst); errno = e; return -1; }
  return 0;
}

/* new 已经有东西了吗（readlink 管符号链接含断链，stat 管普通文件）。有 → linkat 该报 EEXIST。 */
static int taken(const char *new_host) {
  char probe[4096];
  if (readlink(new_host, probe, sizeof probe - 1) >= 0) return 1;
  struct stat nst;
  return stat(new_host, &nst) == 0;
}

/* new 指向 l2s 里的真文件 tgt，计数 +1。 */
static int add_link_to(const lr_l2s_t *s, const char *tgt, const char *new_host) {
  long n = count_of(s, tgt);
  if (symlink(tgt, new_host) != 0) return -errno;
  if (write_count(s, tgt, n + 1) != 0) {
    unlink(new_host);
    return -EIO;
  }
  return 0;
}

/* ── 三个操作 ───────────────────────────────────────────────────────── */

static int make_link_locked(const lr_l2s_t *s, const char *old_host, const char *new_host,
                            int follow_old, int *handled) {
  /* AT_SYMLINK_FOLLOW 在这里不影响结果：l2s 链接跟它自己的真内容，
     普通文件也无所谓跟不跟 —— 参数留着让调用方说清意图。 */
  (void)follow_old;
  *handled = 0;

  if (taken(new_host)) { *handled = 1; return -EEXIST; }

  /* old 是指向 l2s 的链接：new 指到同一个真文件，计数 +1 */
  char tgt[4096];
  if (l2s_link_of(s, old_host, tgt, sizeof tgt)) {
    *handled = 1;
    return add_link_to(s, tgt, new_host);
  }
  /* old 是任何符号链接（不是我们的）：内核照常硬链它自己 */
  {
    char p2[4096];
    if (readlink(old_host, p2, sizeof p2 - 1) >= 0) return 0;
  }

  /* 普通文件：真内容挪进 l2s，old、new 各指过去 */
  struct stat ost;
  if (stat(old_host, &ost) != 0) return 0; /* 不存在：内核报 ENOENT */
  if (!S_ISREG(ost.st_mode)) return 0; /* 目录之类：内核报它该报的 */

  char *real = alloc_name(s, old_host);
  if (!real) return 0; /* 名字取不出来就别接管（内核照常硬链） */
  *handled = 1;
  mkdir(s->meta, 0700);
  if (move_in(old_host, real) != 0) { free(real); return -errno; }
  if (symlink(real, old_host) != 0) {
    int e = errno;
    rename(real, old_host); /* 尽力搬回去 */
    free(real);
    return -e;
  }
  if (symlink(real, new_host) != 0) {
    int e = errno;
    unlink(old_host);
    rename(real, old_host);
    free(real);
    return -e;
  }
  if (write_count(s, real, 2) != 0) {
    /* 计数没记上：链接照旧成立，stat 当 1 —— 别因为旁证失败把用户文件搞丢 */
  }
  free(real);
  return 0;
}

int lr_l2s_make_link(const lr_l2s_t *s, const char *old_host, const char *new_host,
                     int follow_old, int *handled) {
  int lk = lr_l2s_lock(s);
  int rc = make_link_locked(s, old_host, new_host, follow_old, handled);
  lr_l2s_unlock(lk);
  return rc;
}

static int l2s_lock_cb(void *ctx) {
  return lr_l2s_lock((const lr_l2s_t *)ctx);
}

static void l2s_unlock_cb(int lk) {
  lr_l2s_unlock(lk);
}

static int l2s_is_target_cb(void *ctx, const char *host_path) {
  return lr_l2s_target_in((const lr_l2s_t *)ctx, host_path);
}

static int l2s_add_link_cb(void *ctx, const char *store_target, const char *new_path) {
  return add_link_to((const lr_l2s_t *)ctx, store_target, new_path);
}

static int l2s_make_link_locked_cb(void *ctx, const char *existing_path, const char *new_path, int *handled) {
  return make_link_locked((const lr_l2s_t *)ctx, existing_path, new_path, 1, handled);
}

int lr_l2s_link_fd(const lr_l2s_t *s, const char *fd_host, const char *new_host, int *handled) {
  static const lr_procfd_link_ops_t ops = {
    l2s_lock_cb,
    l2s_unlock_cb,
    l2s_is_target_cb,
    l2s_add_link_cb,
    l2s_make_link_locked_cb,
  };
  return lr_procfd_link_fd(&ops, (void *)s, fd_host, new_host, handled);
}

static int unlink_locked(const lr_l2s_t *s, const char *host, int *handled) {
  *handled = 0;
  char tgt[4096];
  if (!l2s_link_of(s, host, tgt, sizeof tgt)) return 0;
  *handled = 1;
  long n = count_of(s, tgt);
  if (n > 1) {
    if (unlink(host) != 0) return -errno;
    if (write_count(s, tgt, n - 1) != 0) return -EIO;
    return 0;
  }
  /* 最后一个：链接、真文件、旁证一起收 */
  if (unlink(host) != 0) return -errno;
  unlink(tgt); /* 失败也往下走：旁证还是要收 */
  char *mp = meta_path(s, tgt);
  if (mp) { unlink(mp); free(mp); }
  return 0;
}

int lr_l2s_unlink(const lr_l2s_t *s, const char *host, int *handled) {
  /* 不是 l2s 链接的（绝大多数 unlink）不拿锁：先看一眼 */
  char probe[4096];
  if (!l2s_link_of(s, host, probe, sizeof probe)) { *handled = 0; return 0; }
  int lk = lr_l2s_lock(s);
  int rc = unlink_locked(s, host, handled);
  lr_l2s_unlock(lk);
  return rc;
}

int lr_l2s_lookup(const lr_l2s_t *s, const char *host, char *tgt, size_t tlen, uint64_t *nlink) {
  if (!l2s_link_of(s, host, tgt, tlen)) return 0;
  *nlink = (uint64_t)count_of(s, tgt);
  return 1;
}

int lr_l2s_fake_stat(const lr_l2s_t *s, const char *host, struct stat *st) {
  char tgt[4096];
  uint64_t nlink;
  if (!lr_l2s_lookup(s, host, tgt, sizeof tgt, &nlink)) return 0;
  if (stat(tgt, st) != 0) return 0;
  st->st_mode = S_IFREG | (st->st_mode & 07777);
  st->st_nlink = (nlink_t)nlink;
  return 1;
}

int lr_l2s_drop_target(const lr_l2s_t *s, const char *target) {
  if (!lr_l2s_target_in(s, target)) return 0;
  int lk = lr_l2s_lock(s);
  int rc = 0;
  long n = count_of(s, target);
  if (n > 1) {
    rc = write_count(s, target, n - 1);
  } else {
    /* 最后一个引用没了（被 rename 覆盖）：收真文件和旁证。 */
    unlink(target);
    char *mp = meta_path(s, target);
    if (mp) { unlink(mp); free(mp); }
  }
  lr_l2s_unlock(lk);
  return rc;
}

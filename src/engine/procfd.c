/* SPDX-License-Identifier: Apache-2.0 OR MIT */

#if !defined(_GNU_SOURCE)
#if !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L)
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "procfd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef PATH_MAX
#define LR_PROCFD_PATH_BUF_SIZE (PATH_MAX + 64)
#else
#define LR_PROCFD_PATH_BUF_SIZE 4160
#endif

static int neg_errno(int err) {
  return (err > 0) ? -err : -EIO;
}

static int parse_decimal_int(const char *s, const char **endp, int min_val,
                             int *out_val) {
  if (!s || *s < '0' || *s > '9') {
    return 0;
  }

  int val = 0;
  const char *p = s;
  while (*p >= '0' && *p <= '9') {
    int digit = *p - '0';
    if (val > (INT_MAX - digit) / 10) {
      return 0;
    }
    val = val * 10 + digit;
    p++;
  }

  if (val < min_val) {
    return 0;
  }

  if (endp != NULL) {
    *endp = p;
  }
  if (out_val != NULL) {
    *out_val = val;
  }
  return 1;
}

static int stat_retry(const char *path, struct stat *st) {
  int rc;
  do {
    rc = stat(path, st);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

static int lstat_retry(const char *path, struct stat *st) {
  int rc;
  do {
    rc = lstat(path, st);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

static int fstat_retry(int fd, struct stat *st) {
  int rc;
  do {
    rc = fstat(fd, st);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

static ssize_t readlink_safe(const char *path, char *buf, size_t buf_size) {
  if (!path || !buf || buf_size < 2) {
    return -1;
  }

  ssize_t n;
  do {
    n = readlink(path, buf, buf_size - 1);
  } while (n < 0 && errno == EINTR);

  if (n < 0 || (size_t)n >= buf_size - 1) {
    return -1;
  }

  buf[n] = '\0';
  return n;
}

static int is_path_occupied(const char *path) {
  struct stat st;
  if (lstat_retry(path, &st) == 0) {
    return 1;
  }

  char probe[16];
  ssize_t n;
  do {
    n = readlink(path, probe, sizeof(probe));
  } while (n < 0 && errno == EINTR);
  return (n >= 0) ? 1 : 0;
}

static int materialize_unlinked_fd(int src_fd, mode_t src_mode,
                                   const char *new_path) {
  int dst_fd;
  do {
    dst_fd = open(new_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                  (mode_t)0600);
  } while (dst_fd < 0 && errno == EINTR);
  if (dst_fd < 0) {
    return neg_errno(errno);
  }

  unsigned char buf[16384];
  off_t off = 0;
  const off_t half_max = (off_t)1 << (sizeof(off_t) * CHAR_BIT - 2);
  const off_t max_off = (half_max - 1) + half_max;
  int rc = 0;

  for (;;) {
    ssize_t r;
    do {
      r = pread(src_fd, buf, sizeof(buf), off);
    } while (r < 0 && errno == EINTR);

    if (r < 0) {
      rc = neg_errno(errno);
      goto fail_unlink;
    }
    if (r == 0) {
      break;
    }

    size_t written_total = 0;
    while (written_total < (size_t)r) {
      ssize_t w;
      do {
        w = write(dst_fd, buf + written_total, (size_t)r - written_total);
      } while (w < 0 && errno == EINTR);

      if (w < 0) {
        rc = neg_errno(errno);
        goto fail_unlink;
      }
      if (w == 0) {
        rc = -EIO;
        goto fail_unlink;
      }
      written_total += (size_t)w;
    }

    if ((off_t)r > max_off - off) {
      rc = -EOVERFLOW;
      goto fail_unlink;
    }
    off += (off_t)r;
  }

  mode_t mode = src_mode & (mode_t)07777;
  int ch_rc;
  do {
    ch_rc = fchmod(dst_fd, mode);
  } while (ch_rc < 0 && errno == EINTR);
  if (ch_rc < 0) {
    rc = neg_errno(errno);
    goto fail_unlink;
  }

  if (close(dst_fd) != 0) {
    rc = neg_errno(errno);
    dst_fd = -1;
    goto fail_unlink;
  }
  return 0;

fail_unlink:
  if (dst_fd >= 0) {
    (void)close(dst_fd);
  }
  (void)unlink(new_path);
  return rc;
}

int lr_proc_fd_parse(const char *path, long *out_who, int *out_fd) {
  static const char k_proc_prefix[] = "/proc/";
  static const char k_self_fd[] = "self/fd/";
  static const char k_thread_self_fd[] = "thread-self/fd/";
  static const char k_fd_sep[] = "/fd/";

  if (!path) {
    return 0;
  }

  if (strncmp(path, k_proc_prefix, sizeof(k_proc_prefix) - 1) != 0) {
    return 0;
  }

  const char *p = path + (sizeof(k_proc_prefix) - 1);
  long who = 0;

  if (strncmp(p, k_self_fd, sizeof(k_self_fd) - 1) == 0) {
    who = LR_PROC_SELF;
    p += sizeof(k_self_fd) - 1;
  } else if (strncmp(p, k_thread_self_fd, sizeof(k_thread_self_fd) - 1) == 0) {
    who = LR_PROC_THREAD_SELF;
    p += sizeof(k_thread_self_fd) - 1;
  } else {
    int pid_val = 0;
    const char *after_pid = NULL;
    if (!parse_decimal_int(p, &after_pid, 1, &pid_val)) {
      return 0;
    }
    if (strncmp(after_pid, k_fd_sep, sizeof(k_fd_sep) - 1) != 0) {
      return 0;
    }
    who = (long)pid_val;
    p = after_pid + (sizeof(k_fd_sep) - 1);
  }

  int fd_val = 0;
  const char *after_fd = NULL;
  if (!parse_decimal_int(p, &after_fd, 0, &fd_val)) {
    return 0;
  }
  if (*after_fd != '\0') {
    return 0;
  }

  if (out_who != NULL) {
    *out_who = who;
  }
  if (out_fd != NULL) {
    *out_fd = fd_val;
  }
  return 1;
}

char *lr_procfd_self_path(int fd) {
  if (fd < 0) {
    return NULL;
  }

  int needed = snprintf(NULL, 0, "/proc/self/fd/%d", fd);
  if (needed < 0) {
    return NULL;
  }

  size_t len = (size_t)needed + 1;
  char *out = (char *)malloc(len);
  if (!out) {
    return NULL;
  }

  int written = snprintf(out, len, "/proc/self/fd/%d", fd);
  if (written != needed) {
    free(out);
    return NULL;
  }
  return out;
}

char *lr_procfd_for_tracee(const char *path, pid_t tracee_tid, pid_t tracee_tgid) {
  long who = 0;
  int fd = -1;
  if (!lr_proc_fd_parse(path, &who, &fd)) {
    return NULL;
  }

  pid_t target_pid;
  if (who == LR_PROC_THREAD_SELF) {
    target_pid = tracee_tid;
  } else if (who == LR_PROC_SELF) {
    target_pid = (tracee_tgid > 0) ? tracee_tgid : tracee_tid;
  } else {
    target_pid = (pid_t)who;
    if (target_pid <= 0) {
      target_pid = tracee_tid;
    }
  }

  if (target_pid <= 0) {
    return NULL;
  }

  int needed = snprintf(NULL, 0, "/proc/%ld/fd/%d", (long)target_pid, fd);
  if (needed < 0) {
    return NULL;
  }

  size_t len = (size_t)needed + 1;
  char *out = (char *)malloc(len);
  if (!out) {
    return NULL;
  }

  int written = snprintf(out, len, "/proc/%ld/fd/%d", (long)target_pid, fd);
  if (written != needed) {
    free(out);
    return NULL;
  }
  return out;
}

int lr_procfd_link_fd(const lr_procfd_link_ops_t *ops, void *ctx,
                      const char *tracer_fd_path, const char *new_path,
                      int *handled) {
  if (handled != NULL) {
    *handled = 0;
  }
  if (!ops || !tracer_fd_path || !new_path) {
    return 0;
  }

  int lk = -1;
  int locked = 0;
  if (ops->lock != NULL) {
    lk = ops->lock(ctx);
    locked = 1;
  }

  int rc = 0;
  int src_fd;
  do {
    src_fd = open(tracer_fd_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  } while (src_fd < 0 && errno == EINTR);
  if (src_fd < 0) {
    rc = 0;
    goto out;
  }

  struct stat st;
  if (fstat_retry(src_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    (void)close(src_fd);
    rc = 0;
    goto out;
  }

  if (st.st_nlink == 0) {
    if (handled != NULL) {
      *handled = 1;
    }
    rc = materialize_unlinked_fd(src_fd, st.st_mode, new_path);
    (void)close(src_fd);
    goto out;
  }

  (void)close(src_fd);

  char target[LR_PROCFD_PATH_BUF_SIZE];
  ssize_t n = readlink_safe(tracer_fd_path, target, sizeof(target));
  if (n <= 0 || target[0] != '/') {
    rc = 0;
    goto out;
  }

  if (ops->is_store_target != NULL && ops->is_store_target(ctx, target)) {
    if (handled != NULL) {
      *handled = 1;
    }
    if (is_path_occupied(new_path)) {
      rc = -EEXIST;
      goto out;
    }
    if (ops->link_store_target != NULL) {
      rc = ops->link_store_target(ctx, target, new_path);
    } else {
      rc = -ENOSYS;
    }
    goto out;
  }

  if (ops->link_named_file != NULL) {
    int local_handled = 0;
    rc = ops->link_named_file(ctx, target, new_path,
                              handled != NULL ? handled : &local_handled);
    goto out;
  }

  rc = 0;

out:
  if (locked && ops->unlock != NULL) {
    ops->unlock(lk);
  }
  return rc;
}

char *lr_procfd_resolve_exec(const char *host_path, pid_t tracee_tid,
                             pid_t tracee_tgid, lr_procfd_alias_fn lookup_alias,
                             void *alias_ctx) {
  char *tracer_fd_path = lr_procfd_for_tracee(host_path, tracee_tid, tracee_tgid);
  if (!tracer_fd_path) {
    return NULL;
  }

  int fd = -1;
  if (!lr_proc_fd_parse(host_path, NULL, &fd)) {
    free(tracer_fd_path);
    return NULL;
  }

  char target[LR_PROCFD_PATH_BUF_SIZE];
  ssize_t n = readlink_safe(tracer_fd_path, target, sizeof(target));
  if (n > 0 && target[0] == '/') {
    struct stat st_fd;
    struct stat st_tgt;
    if (stat_retry(tracer_fd_path, &st_fd) == 0 &&
        stat_retry(target, &st_tgt) == 0 &&
        st_fd.st_dev == st_tgt.st_dev &&
        st_fd.st_ino == st_tgt.st_ino) {
      if (lookup_alias != NULL) {
        const char *alias = lookup_alias(alias_ctx, fd, target);
        if (alias != NULL) {
          struct stat st_alias;
          if (stat_retry(alias, &st_alias) == 0 &&
              st_alias.st_dev == st_fd.st_dev &&
              st_alias.st_ino == st_fd.st_ino) {
            char *resolved = strdup(alias);
            free(tracer_fd_path);
            return resolved;
          }
        }
      }
      char *resolved = strdup(target);
      free(tracer_fd_path);
      return resolved;
    }
  }

  return tracer_fd_path;
}

/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Unit tests for clean-room procfd module. */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "procfd.h"

static int fails = 0;

static void ok(int cond, const char *what) {
  if (cond) {
    printf("✓ %s\n", what);
  } else {
    printf("✗ %s\n", what);
    fails++;
  }
}

typedef struct {
  int locks;
  int unlocks;
  int last_fd;
  int store_match;
  int store_links;
  int named_links;
  char store_prefix[256];
} mock_ctx_t;

static int mock_lock(void *ctx) {
  mock_ctx_t *m = (mock_ctx_t *)ctx;
  m->locks++;
  m->last_fd = 42;
  return 42;
}

static mock_ctx_t *g_active_ctx = NULL;
static void mock_unlock_tracked(int lk) {
  if (g_active_ctx && lk == 42) {
    g_active_ctx->unlocks++;
  }
}

static int mock_is_store(void *ctx, const char *p) {
  mock_ctx_t *m = (mock_ctx_t *)ctx;
  if (!m->store_match || !m->store_prefix[0]) return 0;
  return strncmp(p, m->store_prefix, strlen(m->store_prefix)) == 0;
}

static int mock_link_store(void *ctx, const char *tgt, const char *np) {
  mock_ctx_t *m = (mock_ctx_t *)ctx;
  m->store_links++;
  return symlink(tgt, np) == 0 ? 0 : -errno;
}

static int mock_link_named(void *ctx, const char *existing, const char *np, int *handled) {
  mock_ctx_t *m = (mock_ctx_t *)ctx;
  (void)existing;
  (void)np;
  m->named_links++;
  if (handled) *handled = 1;
  return 0;
}

typedef struct {
  const char *alias_path;
} alias_ctx_t;

static const char *mock_alias(void *ctx, int fd, const char *resolved) {
  (void)fd;
  (void)resolved;
  return ((alias_ctx_t *)ctx)->alias_path;
}

int main(void) {
  /* 1. lr_proc_fd_parse */
  {
    static const struct {
      const char *in;
      int expect_ok;
      long expect_who;
      int expect_fd;
    } cases[] = {
      { "/proc/self/fd/7", 1, LR_PROC_SELF, 7 },
      { "/proc/thread-self/fd/12", 1, LR_PROC_THREAD_SELF, 12 },
      { "/proc/4321/fd/0", 1, 4321, 0 },
      { "/proc/self/fd/7/x", 0, 0, 0 },
      { "/proc/self/fd/", 0, 0, 0 },
      { "/proc/self/fd/-1", 0, 0, 0 },
      { "/proc/self/fd/+1", 0, 0, 0 },
      { "/proc/self/fdinfo/7", 0, 0, 0 },
      { "/proc/self/exe", 0, 0, 0 },
      { "/proc/0/fd/3", 0, 0, 0 },
      { "/proc/12a/fd/3", 0, 0, 0 },
      { "/proc/selfish/fd/3", 0, 0, 0 },
      { "/rf/proc/self/fd/7", 0, 0, 0 },
      { "/proc/self/fd/99999999999", 0, 0, 0 },
      { "/proc/99999999999/fd/1", 0, 0, 0 },
      { NULL, 0, 0, 0 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      long who = -77;
      int fd = -77;
      int got = lr_proc_fd_parse(cases[i].in, &who, &fd);
      int good = (got == cases[i].expect_ok) &&
                 (!got ? (who == -77 && fd == -77)
                       : (who == cases[i].expect_who && fd == cases[i].expect_fd));
      ok(good, cases[i].in ? cases[i].in : "(null)");
    }
    ok(lr_proc_fd_parse("/proc/self/fd/9", NULL, NULL) == 1, "parse allows NULL outputs");
  }

  /* 2. lr_procfd_self_path */
  {
    char *p = lr_procfd_self_path(15);
    ok(p != NULL && strcmp(p, "/proc/self/fd/15") == 0, "self_path(15)");
    free(p);
    ok(lr_procfd_self_path(-1) == NULL, "self_path(-1) rejected");
  }

  /* 3. lr_procfd_for_tracee */
  {
    char *s = lr_procfd_for_tracee("/proc/self/fd/5", 102, 100);
    ok(s != NULL && strcmp(s, "/proc/100/fd/5") == 0, "for_tracee self -> tgid");
    free(s);
    s = lr_procfd_for_tracee("/proc/self/fd/5", 102, 0);
    ok(s != NULL && strcmp(s, "/proc/102/fd/5") == 0, "for_tracee self fallback -> tid");
    free(s);
    s = lr_procfd_for_tracee("/proc/thread-self/fd/6", 102, 100);
    ok(s != NULL && strcmp(s, "/proc/102/fd/6") == 0, "for_tracee thread-self -> tid");
    free(s);
    s = lr_procfd_for_tracee("/proc/555/fd/9", 102, 100);
    ok(s != NULL && strcmp(s, "/proc/555/fd/9") == 0, "for_tracee numeric pid preserved");
    free(s);
    ok(lr_procfd_for_tracee("/tmp/not-proc", 102, 100) == NULL, "for_tracee rejects non-proc");
  }

  char tmp[] = "/tmp/lr-procfd-XXXXXX";
  if (!mkdtemp(tmp)) {
    perror("mkdtemp");
    return 1;
  }

  mock_ctx_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  g_active_ctx = &ctx;
  lr_procfd_link_ops_t ops = {
    mock_lock,
    mock_unlock_tracked,
    mock_is_store,
    mock_link_store,
    mock_link_named,
  };

  /* 4. O_TMPFILE materialization, mode, offset preservation, EEXIST on file & dangling symlink */
  {
    int tfd = open(tmp, O_RDWR | O_TMPFILE, 0640);
    ok(tfd >= 0, "open O_TMPFILE");
    if (tfd >= 0) {
      ok(write(tfd, "hello-procfd", 12) == 12, "write O_TMPFILE");
      ok(fchmod(tfd, 0640) == 0, "fchmod O_TMPFILE");
      char fdp[64], dst[300], dangling[300];
      snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", tfd);
      snprintf(dst, sizeof(dst), "%s/mat", tmp);
      snprintf(dangling, sizeof(dangling), "%s/dangling", tmp);

      int handled = -1;
      int rc = lr_procfd_link_fd(&ops, &ctx, fdp, dst, &handled);
      struct stat st, orig;
      ok(rc == 0 && handled == 1, "link_fd O_TMPFILE succeeded");
      ok(stat(dst, &st) == 0 && fstat(tfd, &orig) == 0 && st.st_ino != orig.st_ino, "O_TMPFILE materialized copy");
      ok((st.st_mode & 07777) == 0640, "O_TMPFILE mode preserved");
      ok(lseek(tfd, 0, SEEK_CUR) == 12, "O_TMPFILE offset untouched");

      char buf[32] = { 0 };
      int rfd = open(dst, O_RDONLY);
      ok(rfd >= 0 && read(rfd, buf, 12) == 12 && strcmp(buf, "hello-procfd") == 0, "O_TMPFILE content exact");
      if (rfd >= 0) close(rfd);

      rc = lr_procfd_link_fd(&ops, &ctx, fdp, dst, &handled);
      ok(rc == -EEXIST && handled == 1, "link_fd O_TMPFILE existing file -> -EEXIST");

      ok(symlink("/nonexistent/target", dangling) == 0, "create dangling symlink");
      rc = lr_procfd_link_fd(&ops, &ctx, fdp, dangling, &handled);
      ok(rc == -EEXIST && handled == 1, "link_fd O_TMPFILE dangling symlink -> -EEXIST");
      unlink(dangling);
      unlink(dst);
      close(tfd);
    }
  }

  /* 5. Named file callback and store backing target callback + occupied check */
  {
    char src[300], dst[300], fdp[64], dangling[300];
    snprintf(src, sizeof(src), "%s/srcfile", tmp);
    snprintf(dst, sizeof(dst), "%s/dstlink", tmp);
    snprintf(dangling, sizeof(dangling), "%s/dst-dangling", tmp);
    int fd = open(src, O_RDWR | O_CREAT | O_TRUNC, 0644);
    ok(fd >= 0 && write(fd, "abc", 3) == 3, "create named file");
    snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", fd);

    int handled = 0;
    int rc = lr_procfd_link_fd(&ops, &ctx, fdp, dst, &handled);
    ok(rc == 0 && handled == 1 && ctx.named_links == 1, "named file delegates to link_named_file");

    ctx.store_match = 1;
    snprintf(ctx.store_prefix, sizeof(ctx.store_prefix), "%s/", tmp);
    rc = lr_procfd_link_fd(&ops, &ctx, fdp, dst, &handled);
    ok(rc == 0 && handled == 1 && ctx.store_links == 1, "store target delegates to link_store_target");

    rc = lr_procfd_link_fd(&ops, &ctx, fdp, dst, &handled);
    ok(rc == -EEXIST && handled == 1, "store target existing dst -> -EEXIST");

    ok(symlink("/no/such/file", dangling) == 0, "create dangling symlink for store test");
    rc = lr_procfd_link_fd(&ops, &ctx, fdp, dangling, &handled);
    ok(rc == -EEXIST && handled == 1, "store target dangling dst -> -EEXIST");
    unlink(dangling);
    unlink(dst);

    /* 6. Pipe and invalid fd rejected */
    int pp[2];
    ok(pipe(pp) == 0, "create pipe");
    char pfdp[64];
    snprintf(pfdp, sizeof(pfdp), "/proc/self/fd/%d", pp[0]);
    rc = lr_procfd_link_fd(&ops, &ctx, pfdp, dst, &handled);
    ok(rc == 0 && handled == 0, "pipe rejected");
    close(pp[0]);
    close(pp[1]);

    rc = lr_procfd_link_fd(&ops, &ctx, "/proc/self/fd/999999", dst, &handled);
    ok(rc == 0 && handled == 0, "invalid fd rejected");

    ok(ctx.locks == ctx.unlocks && ctx.locks > 0, "lock/unlock strictly paired");

    /* 7. lr_procfd_resolve_exec */
    char *r = lr_procfd_resolve_exec(fdp, getpid(), getpid(), NULL, NULL);
    ok(r != NULL && strcmp(r, src) == 0, "resolve_exec returns verified named path");
    free(r);

    char alias_ok[300], alias_bad[300];
    snprintf(alias_ok, sizeof(alias_ok), "%s/alias-ok", tmp);
    snprintf(alias_bad, sizeof(alias_bad), "%s/alias-bad", tmp);
    ok(symlink(src, alias_ok) == 0, "create matching alias symlink");
    int bfd = open(alias_bad, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (bfd >= 0) close(bfd);

    alias_ctx_t ac_ok = { alias_ok };
    r = lr_procfd_resolve_exec(fdp, getpid(), getpid(), mock_alias, &ac_ok);
    ok(r != NULL && strcmp(r, alias_ok) == 0, "resolve_exec prefers verified alias");
    free(r);

    alias_ctx_t ac_bad = { alias_bad };
    r = lr_procfd_resolve_exec(fdp, getpid(), getpid(), mock_alias, &ac_bad);
    ok(r != NULL && strcmp(r, src) == 0, "resolve_exec rejects mismatched alias dev/ino");
    free(r);

    unlink(alias_bad);
    unlink(alias_ok);
    unlink(src);

    /* Unlinked file falls back to /proc/<pid>/fd/<n> */
    r = lr_procfd_resolve_exec(fdp, getpid(), getpid(), NULL, NULL);
    char want_fd[64];
    snprintf(want_fd, sizeof(want_fd), "/proc/%d/fd/%d", (int)getpid(), fd);
    ok(r != NULL && strcmp(r, want_fd) == 0, "resolve_exec falls back for unlinked file");
    free(r);
    close(fd);

    ok(lr_procfd_resolve_exec("/bin/sh", getpid(), getpid(), NULL, NULL) == NULL, "resolve_exec returns NULL for non-proc path");
  }

  char cmd[128];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp);
  if (system(cmd) != 0) { /* ignore */ }

  return fails ? 1 : 0;
}

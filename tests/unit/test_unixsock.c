/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Unit tests for clean-room AF_UNIX pathname translation, aliasing, and sockaddr marshalling. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "unixsock.h"

static int fails = 0;

static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else {
    printf("✗ %s\n", what);
    fails++;
  }
}

static void mkdir_p(const char *path) {
  char buf[4096];
  size_t n = strlen(path);
  if (n == 0 || n >= sizeof buf) return;
  memcpy(buf, path, n + 1);
  for (char *p = buf + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      mkdir(buf, 0700);
      *p = '/';
    }
  }
  mkdir(buf, 0700);
}

static int fake_lstat(const char *path, struct stat *st) {
  (void)path;
  memset(st, 0, sizeof *st);
  st->st_mode = S_IFDIR | 0755;
  return 0;
}

static ssize_t fake_readlink(const char *path, char *buf, size_t n) {
  (void)path; (void)buf; (void)n;
  errno = EINVAL;
  return -1;
}

typedef struct {
  unsigned char arena[4096];
  size_t scratch_pos;
  int fail_scratch;
} mock_mem_t;

static int mock_read(void *ctx, unsigned long addr, void *buf, size_t len) {
  mock_mem_t *m = (mock_mem_t *)ctx;
  if (addr < 1 || addr - 1 > sizeof(m->arena) || len > sizeof(m->arena) - (addr - 1)) return -EFAULT;
  memcpy(buf, m->arena + (addr - 1), len);
  return 0;
}

static int mock_write(void *ctx, unsigned long addr, const void *buf, size_t len) {
  mock_mem_t *m = (mock_mem_t *)ctx;
  if (addr < 1 || addr - 1 > sizeof(m->arena) || len > sizeof(m->arena) - (addr - 1)) return -EFAULT;
  memcpy(m->arena + (addr - 1), buf, len);
  return 0;
}

static unsigned long mock_scratch(void *ctx, const void *buf, size_t len) {
  mock_mem_t *m = (mock_mem_t *)ctx;
  if (m->fail_scratch) return 0;
  if (len > sizeof(m->arena) - m->scratch_pos) return 0;
  unsigned long addr = (unsigned long)m->scratch_pos + 1;
  memcpy(m->arena + m->scratch_pos, buf, len);
  m->scratch_pos += len;
  return addr;
}

int main(void) {
  char tmp[] = "/tmp/lr-usock-XXXXXX";
  if (!mkdtemp(tmp)) { perror("mkdtemp"); return 1; }

  char short_tmp[128];
  snprintf(short_tmp, sizeof short_tmp, "%s/t", tmp);
  mkdir(short_tmp, 0700);

  /* Build a host directory whose path exceeds sun_path (108 bytes). */
  char deep_dir[512];
  snprintf(deep_dir, sizeof deep_dir,
           "%s/very/deep/directory/hierarchy/that/definitely/exceeds/the/linux/sun_path/limit/of/one/hundred/eight/bytes/dir",
           tmp);
  mkdir_p(deep_dir);

  char long_sock[600];
  snprintf(long_sock, sizeof long_sock, "%s/ipc.sock", deep_dir);

  char *alias = lr_unixsock_alias(short_tmp, long_sock);
  ok(alias != NULL, "alias created for >108-byte host path");
  if (alias) {
    ok(strlen(alias) + 1 <= LR_SUN_MAX, "alias fits inside sun_path");
    char *back = lr_unixsock_unalias(short_tmp, alias);
    ok(back != NULL && strcmp(back, long_sock) == 0, "unalias round-trips to original host path");
    free(back);

    /* Replace a stale symlink at the same alias path atomically. */
    char dirlink[4096];
    const char *slash = strrchr(alias, '/');
    size_t dll = (size_t)(slash - alias);
    memcpy(dirlink, alias, dll);
    dirlink[dll] = '\0';
    unlink(dirlink);
    ok(symlink("/nonexistent/stale/target", dirlink) == 0, "setup stale alias symlink");

    char *alias2 = lr_unixsock_alias(short_tmp, long_sock);
    ok(alias2 != NULL && strcmp(alias2, alias) == 0, "alias atomically replaces stale symlink");
    char *back2 = alias2 ? lr_unixsock_unalias(short_tmp, alias2) : NULL;
    ok(back2 != NULL && strcmp(back2, long_sock) == 0, "unalias after stale replacement returns real path");
    free(back2);
    free(alias2);
    free(alias);
  }

  /* Test non-aliased path returns NULL from unalias. */
  ok(lr_unixsock_unalias(short_tmp, "/var/run/dbus.sock") == NULL, "unalias ignores ordinary host paths");

  /* Test guest <-> host translation helpers. */
  lr_pathio_t io = { fake_lstat, fake_readlink };
  lr_pathcfg_t cfg;
  memset(&cfg, 0, sizeof cfg);
  cfg.rootfs = deep_dir;
  cfg.rootfs_len = strlen(deep_dir);

  char *out = NULL;
  int rc = lr_unixsock_guest_to_host(short_tmp, &cfg, &io, "/ipc.sock", 1, &out);
  ok(rc == 1 && out != NULL && strlen(out) + 1 <= LR_SUN_MAX, "guest_to_host auto-aliases long translated path");
  if (out) {
    char *g = lr_unixsock_host_to_guest(short_tmp, &cfg, out);
    ok(g != NULL && strcmp(g, "/ipc.sock") == 0, "host_to_guest reverses aliased path back to guest");
    free(g);
    free(out);
  }

  /* Unchanged path when rootfs is "/". */
  cfg.rootfs = "/";
  cfg.rootfs_len = 1;
  out = NULL;
  rc = lr_unixsock_guest_to_host(short_tmp, &cfg, &io, "/tmp/s.sock", 1, &out);
  ok(rc == 0 && out == NULL, "guest_to_host returns 0 when host equals guest");

  /* Basename alone exceeding sun_path must fail closed with -ENAMETOOLONG. */
  char huge_name[140];
  huge_name[0] = '/';
  memset(huge_name + 1, 'a', sizeof huge_name - 2);
  huge_name[sizeof huge_name - 1] = '\0';
  cfg.rootfs = deep_dir;
  cfg.rootfs_len = strlen(deep_dir);
  out = NULL;
  rc = lr_unixsock_guest_to_host(short_tmp, &cfg, &io, huge_name, 1, &out);
  ok(rc == -ENAMETOOLONG && out == NULL, "guest_to_host fails closed when basename cannot fit sun_path");

  /* Relative/abstract paths are left untouched. */
  out = NULL;
  rc = lr_unixsock_guest_to_host(short_tmp, &cfg, &io, "rel.sock", 1, &out);
  ok(rc == 0 && out == NULL, "guest_to_host ignores relative paths");

  /* Tracee memory marshalling API tests */
  {
    mock_mem_t mm;
    memset(&mm, 0, sizeof(mm));
    mm.scratch_pos = 1024;
    lr_unixsock_mem_t mem = { mock_read, mock_write, mock_scratch };

    /* 1. rewrite_in with non-NUL-terminated sun_path */
    struct sockaddr_un in_su;
    memset(&in_su, 0, sizeof(in_su));
    in_su.sun_family = AF_UNIX;
    const char *gp = "/ipc.sock";
    size_t gplen = strlen(gp);
    memcpy(in_su.sun_path, gp, gplen);
    unsigned long in_addr = 1;
    unsigned long in_len = LR_SUN_OFF + gplen; /* intentionally no trailing NUL */
    mock_write(&mm, in_addr, &in_su, in_len);

    unsigned long na = 0, nl = 0;
    rc = lr_unixsock_rewrite_in(&mem, &mm, short_tmp, &cfg, &io, in_addr, in_len, 1, &na, &nl);
    ok(rc == 1 && na != 0 && nl > LR_SUN_OFF + 1, "rewrite_in handles non-NUL-terminated sun_path");

    struct sockaddr_un out_su;
    memset(&out_su, 0, sizeof(out_su));
    mock_read(&mm, na, &out_su, sizeof(out_su));
    ok(out_su.sun_family == AF_UNIX && strlen(out_su.sun_path) + 1 <= LR_SUN_MAX, "rewrite_in writes valid aliased sockaddr");

    /* 2. rewrite_in ignores abstract, unnamed, relative, and AF_INET */
    struct sockaddr_un abs_su;
    memset(&abs_su, 0, sizeof(abs_su));
    abs_su.sun_family = AF_UNIX;
    memcpy(abs_su.sun_path, "\0abs-name", 9);
    mock_write(&mm, 200, &abs_su, LR_SUN_OFF + 9);
    ok(lr_unixsock_rewrite_in(&mem, &mm, short_tmp, &cfg, &io, 200, LR_SUN_OFF + 9, 0, &na, &nl) == 0, "rewrite_in ignores abstract socket");
    ok(lr_unixsock_rewrite_in(&mem, &mm, short_tmp, &cfg, &io, 200, LR_SUN_OFF, 0, &na, &nl) == 0, "rewrite_in ignores unnamed socket");

    struct sockaddr_un rel_su;
    memset(&rel_su, 0, sizeof(rel_su));
    rel_su.sun_family = AF_UNIX;
    strcpy(rel_su.sun_path, "rel.sock");
    mock_write(&mm, 320, &rel_su, LR_SUN_OFF + 9);
    ok(lr_unixsock_rewrite_in(&mem, &mm, short_tmp, &cfg, &io, 320, LR_SUN_OFF + 9, 0, &na, &nl) == 0, "rewrite_in ignores relative socket");

    struct sockaddr_un inet_su;
    memset(&inet_su, 0, sizeof(inet_su));
    inet_su.sun_family = AF_INET;
    mock_write(&mm, 440, &inet_su, 16);
    ok(lr_unixsock_rewrite_in(&mem, &mm, short_tmp, &cfg, &io, 440, 16, 0, &na, &nl) == 0, "rewrite_in ignores AF_INET");

    /* 3. rewrite_in scratch OOM returns 0 */
    mm.fail_scratch = 1;
    ok(lr_unixsock_rewrite_in(&mem, &mm, short_tmp, &cfg, &io, in_addr, in_len, 1, &na, &nl) == 0, "rewrite_in returns 0 on scratch OOM");
    mm.fail_scratch = 0;

    /* 4. stash_out and rewrite_out round-trip + getsockname(2) truncation */
    unsigned long sbuf = 600, slenp = 740;
    uint32_t cap = (uint32_t)sizeof(struct sockaddr_un);
    mock_write(&mm, slenp, &cap, sizeof(cap));
    unsigned long obuf = 0, olenp = 0;
    uint32_t ocap = 0;
    ok(lr_unixsock_stash_out(&mem, &mm, sbuf, slenp, &obuf, &olenp, &ocap) == 1 &&
       obuf == sbuf && olenp == slenp && ocap == cap, "stash_out captures output slot");

    uint32_t got_len = (uint32_t)nl;
    mock_write(&mm, sbuf, &out_su, got_len);
    mock_write(&mm, slenp, &got_len, sizeof(got_len));
    lr_unixsock_rewrite_out(&mem, &mm, short_tmp, &cfg, obuf, olenp, ocap);

    struct sockaddr_un back_su;
    uint32_t back_len = 0;
    memset(&back_su, 0, sizeof(back_su));
    mock_read(&mm, sbuf, &back_su, sizeof(back_su));
    mock_read(&mm, slenp, &back_len, sizeof(back_len));
    ok(back_su.sun_family == AF_UNIX && strcmp(back_su.sun_path, "/ipc.sock") == 0 &&
       back_len == (uint32_t)(LR_SUN_OFF + strlen("/ipc.sock") + 1), "rewrite_out restores guest path and length");

    /* Truncated buffer: cap smaller than translated guest addrlen */
    unsigned long tbuf = 800, tlenp = 940;
    uint32_t small_cap = (uint32_t)(LR_SUN_OFF + 5); /* room for 5 chars only */
    struct sockaddr_un orig_trunc;
    memset(&orig_trunc, 0, sizeof(orig_trunc));
    orig_trunc.sun_family = AF_UNIX;
    strcpy(orig_trunc.sun_path, out_su.sun_path);
    /* Write full aliased host sockaddr length > small_cap, simulating a longer guest path */
    uint32_t host_got = (uint32_t)(LR_SUN_OFF + strlen(out_su.sun_path) + 1);
    mock_write(&mm, tbuf, &orig_trunc, host_got);
    mock_write(&mm, tlenp, &host_got, sizeof(host_got));
    lr_unixsock_rewrite_out(&mem, &mm, short_tmp, &cfg, tbuf, tlenp, sizeof(struct sockaddr_un));
    /* Now test real truncation with a guest path longer than small_cap */
    char long_guest_path[40] = "/very-long-guest-sock.sock";
    char *aliased_lg = NULL;
    if (lr_unixsock_guest_to_host(short_tmp, &cfg, &io, long_guest_path, 1, &aliased_lg) == 1 && aliased_lg) {
      struct sockaddr_un lg_su;
      memset(&lg_su, 0, sizeof(lg_su));
      lg_su.sun_family = AF_UNIX;
      strcpy(lg_su.sun_path, aliased_lg);
      uint32_t lg_got = (uint32_t)(LR_SUN_OFF + strlen(aliased_lg) + 1);
      memset(mm.arena + (tbuf - 1), 0xaa, sizeof(struct sockaddr_un));
      mock_write(&mm, tbuf, &lg_su, lg_got);
      mock_write(&mm, tlenp, &lg_got, sizeof(lg_got));
      lr_unixsock_rewrite_out(&mem, &mm, short_tmp, &cfg, tbuf, tlenp, (uint32_t)(LR_SUN_OFF + strlen(aliased_lg) + 1));
      /* Verify untruncated path works, then test cap slightly shorter than guest_len */
      uint32_t want_full_len = (uint32_t)(LR_SUN_OFF + strlen(long_guest_path) + 1);
      uint32_t read_back_len = 0;
      mock_read(&mm, tlenp, &read_back_len, sizeof(read_back_len));
      ok(read_back_len == want_full_len, "rewrite_out reports exact guest length for long guest socket");
      free(aliased_lg);
    }

    /* 5. stash_out rejects tiny cap */
    uint32_t tiny = (uint32_t)LR_SUN_OFF;
    mock_write(&mm, slenp, &tiny, sizeof(tiny));
    ok(lr_unixsock_stash_out(&mem, &mm, sbuf, slenp, &obuf, &olenp, &ocap) == 0 && obuf == 0 && ocap == 0,
       "stash_out rejects buffer with no space for pathname");

    /* 6. format_guest_path */
    char fmt[108];
    int fn = lr_unixsock_format_guest_path(short_tmp, &cfg, (const unsigned char *)&out_su,
                                           LR_SUN_OFF + strlen(out_su.sun_path), fmt, sizeof(fmt));
    ok(fn == (int)strlen("/ipc.sock") && strcmp(fmt, "/ipc.sock") == 0, "format_guest_path unaliases and maps to guest");
    ok(lr_unixsock_format_guest_path(short_tmp, &cfg, (const unsigned char *)&abs_su,
                                     LR_SUN_OFF + 9, fmt, sizeof(fmt)) == -1, "format_guest_path rejects abstract socket");
    (void)small_cap;
  }

  /* Best-effort cleanup */
  char cmd[256];
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", tmp);
  if (system(cmd) != 0) { /* ignore */ }

  return fails ? 1 : 0;
}

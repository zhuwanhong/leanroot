/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "unixsock.h"

#include <errno.h>
#include <limits.h>
#if !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Compact private alias subdirectory and fixed-length RFC 4648 lowercase base32 token
 * encoding 65 bits of SipHash-2-4-128 (2 + 13 = 15 chars combined; 18 bytes with slashes). */
#define LR_UNIXSOCK_SUBDIR "us"
#define LR_UNIXSOCK_TOKEN_LEN 13U

static uint64_t rotl64(uint64_t x, unsigned int n) {
  return (x << n) | (x >> (64U - n));
}

static uint64_t load_le64(const unsigned char *p) {
  return ((uint64_t)p[0]) |
         ((uint64_t)p[1] << 8) |
         ((uint64_t)p[2] << 16) |
         ((uint64_t)p[3] << 24) |
         ((uint64_t)p[4] << 32) |
         ((uint64_t)p[5] << 40) |
         ((uint64_t)p[6] << 48) |
         ((uint64_t)p[7] << 56);
}

#define LR_SIPROUND(v0, v1, v2, v3) \
  do {                              \
    (v0) += (v1);                   \
    (v1) = rotl64((v1), 13U);       \
    (v1) ^= (v0);                   \
    (v0) = rotl64((v0), 32U);       \
    (v2) += (v3);                   \
    (v3) = rotl64((v3), 16U);       \
    (v3) ^= (v2);                   \
    (v0) += (v3);                   \
    (v3) = rotl64((v3), 21U);       \
    (v3) ^= (v0);                   \
    (v2) += (v1);                   \
    (v1) = rotl64((v1), 17U);       \
    (v1) ^= (v2);                   \
    (v2) = rotl64((v2), 32U);       \
  } while (0)

static void siphash24_128(const unsigned char *in, size_t len,
                          uint64_t *out_h0, uint64_t *out_h1) {
  /* Fixed domain-separation key for deterministic alias directory tokens. */
  const uint64_t k0 = 0x6c7275736f636b30ULL;
  const uint64_t k1 = 0x6c7275736f636b31ULL;

  uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
  uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xeeULL;
  uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
  uint64_t v3 = 0x7465646279746573ULL ^ k1;

  size_t full_blocks = len / 8U;
  for (size_t i = 0; i < full_blocks; i++) {
    uint64_t m = load_le64(in + i * 8U);
    v3 ^= m;
    LR_SIPROUND(v0, v1, v2, v3);
    LR_SIPROUND(v0, v1, v2, v3);
    v0 ^= m;
  }

  const unsigned char *tail = in + full_blocks * 8U;
  size_t rem = len & 7U;
  uint64_t b = ((uint64_t)(len & 0xffU)) << 56;
  for (size_t j = 0; j < rem; j++) {
    b |= ((uint64_t)tail[j]) << (j * 8U);
  }

  v3 ^= b;
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  v0 ^= b;

  v2 ^= 0xeeULL;
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  *out_h0 = v0 ^ v1 ^ v2 ^ v3;

  v1 ^= 0xddULL;
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  LR_SIPROUND(v0, v1, v2, v3);
  *out_h1 = v0 ^ v1 ^ v2 ^ v3;
}

static void format_dir_token(const char *parent, size_t parent_len,
                             char out[LR_UNIXSOCK_TOKEN_LEN + 1U]) {
  static const char k_b32[] = "abcdefghijklmnopqrstuvwxyz234567";
  uint64_t h0 = 0;
  uint64_t h1 = 0;
  siphash24_128((const unsigned char *)parent, parent_len, &h0, &h1);

  for (size_t i = 0; i < 12U; i++) {
    out[i] = k_b32[(h0 >> (i * 5U)) & 0x1fU];
  }
  unsigned int last = (unsigned int)(((h0 >> 60U) & 0x0fU) | ((h1 & 1U) << 4U));
  out[12] = k_b32[last];
  out[13] = '\0';
}

static int is_b32_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
}

static uint32_t next_tmp_seq(void) {
#if !defined(__STDC_NO_ATOMICS__)
  static _Atomic uint32_t seq;
  return atomic_fetch_add_explicit(&seq, (uint32_t)1, memory_order_relaxed);
#else
  static uint32_t seq;
  return seq++;
#endif
}

static char *build_subdir_path(const char *tmp_dir, size_t *out_len) {
  if (!tmp_dir || !tmp_dir[0]) {
    return NULL;
  }

  size_t tlen = strlen(tmp_dir);
  while (tlen > 1U && tmp_dir[tlen - 1U] == '/') {
    tlen--;
  }

  int is_root = (tlen == 1U && tmp_dir[0] == '/');
  size_t prefix_len = is_root ? 0U : tlen;
  const size_t sub_len = sizeof(LR_UNIXSOCK_SUBDIR) - 1U;

  if (prefix_len > SIZE_MAX - 2U - sub_len) {
    return NULL;
  }
  size_t total = prefix_len + 1U + sub_len;

  char *buf = (char *)malloc(total + 1U);
  if (!buf) {
    return NULL;
  }

  if (prefix_len > 0U) {
    memcpy(buf, tmp_dir, prefix_len);
  }
  buf[prefix_len] = '/';
  memcpy(buf + prefix_len + 1U, LR_UNIXSOCK_SUBDIR, sub_len);
  buf[total] = '\0';

  if (out_len) {
    *out_len = total;
  }
  return buf;
}

static char *readlink_alloc(const char *path) {
  size_t cap = 256U;
  const size_t max_cap = (size_t)1 << 20;

  for (;;) {
    char *buf = (char *)malloc(cap);
    if (!buf) {
      return NULL;
    }

    ssize_t n;
    do {
      n = readlink(path, buf, cap);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
      int saved_errno = errno;
      free(buf);
      errno = saved_errno;
      return NULL;
    }
    if ((size_t)n < cap) {
      buf[n] = '\0';
      return buf;
    }

    free(buf);
    if (cap >= max_cap) {
      errno = ENAMETOOLONG;
      return NULL;
    }
    cap *= 2U;
  }
}

static int ensure_dir(const char *subdir) {
  int rc;
  do {
    rc = mkdir(subdir, 0700);
  } while (rc < 0 && errno == EINTR);

  if (rc == 0) {
    return 0;
  }
  if (errno != EEXIST) {
    return -1;
  }

  struct stat st;
  do {
    rc = lstat(subdir, &st);
  } while (rc < 0 && errno == EINTR);

  if (rc != 0 || !S_ISDIR(st.st_mode)) {
    return -1;
  }
  return 0;
}

static int ensure_symlink_atomic(const char *subdir, size_t subdir_len,
                                 const char *link_path, const char *target) {
  char *existing = readlink_alloc(link_path);
  if (existing) {
    int match = (strcmp(existing, target) == 0);
    free(existing);
    if (match) {
      return 0;
    }
  }

  char tmp_name[64];
  if (subdir_len > SIZE_MAX - 1U - sizeof(tmp_name)) {
    return -1;
  }
  char *tmp_link = (char *)malloc(subdir_len + 1U + sizeof(tmp_name));
  if (!tmp_link) {
    return -1;
  }

  unsigned long pid_val = (unsigned long)getpid();
  unsigned long seq_val = (unsigned long)next_tmp_seq();

  for (unsigned long attempt = 0; attempt < 64UL; attempt++) {
    int n = snprintf(tmp_name, sizeof(tmp_name), ".t.%lx.%lx.%lx",
                     pid_val, seq_val, attempt);
    if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
      free(tmp_link);
      return -1;
    }

    memcpy(tmp_link, subdir, subdir_len);
    tmp_link[subdir_len] = '/';
    memcpy(tmp_link + subdir_len + 1U, tmp_name, (size_t)n + 1U);

    int rc;
    do {
      rc = symlink(target, tmp_link);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
      if (errno == EEXIST) {
        continue;
      }
      free(tmp_link);
      return -1;
    }

    do {
      rc = rename(tmp_link, link_path);
    } while (rc < 0 && errno == EINTR);

    if (rc == 0) {
      free(tmp_link);
      return 0;
    }

    int saved_errno = errno;
    int urc;
    do {
      urc = unlink(tmp_link);
    } while (urc < 0 && errno == EINTR);
    (void)urc;
    errno = saved_errno;
    free(tmp_link);
    return -1;
  }

  free(tmp_link);
  errno = EEXIST;
  return -1;
}

char *lr_unixsock_alias(const char *tmp_dir, const char *host_path) {
  if (!tmp_dir || !tmp_dir[0] || !host_path || host_path[0] != '/') {
    return NULL;
  }

  const char *slash = strrchr(host_path, '/');
  if (!slash || slash == host_path || slash[1] == '\0') {
    return NULL;
  }

  size_t parent_len = (size_t)(slash - host_path);
  while (parent_len > 1U && host_path[parent_len - 1U] == '/') {
    parent_len--;
  }
  if (parent_len <= 1U) {
    return NULL;
  }

  const char *base = slash + 1;
  size_t base_len = strlen(base);

  size_t subdir_len = 0;
  char *subdir = build_subdir_path(tmp_dir, &subdir_len);
  if (!subdir) {
    return NULL;
  }

  /* Verify "<subdir>/<token>/<basename>\0" fits within LR_SUN_MAX. */
  const size_t overhead = 1U + LR_UNIXSOCK_TOKEN_LEN + 1U;
  if (subdir_len >= LR_SUN_MAX || base_len >= LR_SUN_MAX ||
      subdir_len + overhead >= LR_SUN_MAX ||
      base_len >= LR_SUN_MAX - subdir_len - overhead) {
    free(subdir);
    return NULL;
  }

  size_t link_len = subdir_len + 1U + LR_UNIXSOCK_TOKEN_LEN;
  size_t full_len = link_len + 1U + base_len;

  char token[LR_UNIXSOCK_TOKEN_LEN + 1U];
  format_dir_token(host_path, parent_len, token);

  char *parent_dir = (char *)malloc(parent_len + 1U);
  char *link_path = (char *)malloc(link_len + 1U);
  char *result = (char *)malloc(full_len + 1U);
  if (!parent_dir || !link_path || !result) {
    free(result);
    free(link_path);
    free(parent_dir);
    free(subdir);
    return NULL;
  }

  memcpy(parent_dir, host_path, parent_len);
  parent_dir[parent_len] = '\0';

  memcpy(link_path, subdir, subdir_len);
  link_path[subdir_len] = '/';
  memcpy(link_path + subdir_len + 1U, token, LR_UNIXSOCK_TOKEN_LEN);
  link_path[link_len] = '\0';

  memcpy(result, link_path, link_len);
  result[link_len] = '/';
  memcpy(result + link_len + 1U, base, base_len);
  result[full_len] = '\0';

  if (ensure_dir(subdir) != 0 ||
      ensure_symlink_atomic(subdir, subdir_len, link_path, parent_dir) != 0) {
    free(result);
    result = NULL;
  }

  free(link_path);
  free(parent_dir);
  free(subdir);
  return result;
}

char *lr_unixsock_unalias(const char *tmp_dir, const char *host_path) {
  if (!tmp_dir || !tmp_dir[0] || !host_path || !host_path[0]) {
    return NULL;
  }

  size_t subdir_len = 0;
  char *subdir = build_subdir_path(tmp_dir, &subdir_len);
  if (!subdir) {
    return NULL;
  }

  if (strncmp(host_path, subdir, subdir_len) != 0 ||
      host_path[subdir_len] != '/') {
    free(subdir);
    return NULL;
  }

  const char *tok = host_path + subdir_len + 1U;
  const char *slash = strchr(tok, '/');
  if (!slash || (size_t)(slash - tok) != LR_UNIXSOCK_TOKEN_LEN) {
    free(subdir);
    return NULL;
  }

  for (size_t i = 0; i < LR_UNIXSOCK_TOKEN_LEN; i++) {
    if (!is_b32_char(tok[i])) {
      free(subdir);
      return NULL;
    }
  }

  const char *base = slash + 1;
  if (base[0] == '\0' || strchr(base, '/') != NULL) {
    free(subdir);
    return NULL;
  }

  size_t link_len = (size_t)(slash - host_path);
  char *link_path = (char *)malloc(link_len + 1U);
  if (!link_path) {
    free(subdir);
    return NULL;
  }
  memcpy(link_path, host_path, link_len);
  link_path[link_len] = '\0';

  char *real_parent = readlink_alloc(link_path);
  free(link_path);
  free(subdir);

  if (!real_parent || real_parent[0] != '/') {
    free(real_parent);
    return NULL;
  }

  size_t plen = strlen(real_parent);
  while (plen > 1U && real_parent[plen - 1U] == '/') {
    plen--;
  }

  size_t base_len = strlen(base);
  int is_root = (plen == 1U && real_parent[0] == '/');
  size_t prefix_len = is_root ? 0U : plen;
  if (base_len > SIZE_MAX - 2U || prefix_len > SIZE_MAX - 2U - base_len) {
    free(real_parent);
    return NULL;
  }
  size_t out_len = prefix_len + 1U + base_len;

  char *out = (char *)malloc(out_len + 1U);
  if (!out) {
    free(real_parent);
    return NULL;
  }

  if (prefix_len > 0U) {
    memcpy(out, real_parent, prefix_len);
  }
  out[prefix_len] = '/';
  memcpy(out + prefix_len + 1U, base, base_len);
  out[out_len] = '\0';

  free(real_parent);
  return out;
}

int lr_unixsock_guest_to_host(const char *tmp_dir, const lr_pathcfg_t *cfg,
                              const lr_pathio_t *io, const char *guest_path,
                              int nofollow_last, char **out_path) {
  if (!out_path) {
    return -EINVAL;
  }
  *out_path = NULL;

  if (!cfg || !io || !guest_path || guest_path[0] != '/') {
    return 0;
  }

  char *resolved = lr_resolve(cfg, io, guest_path, nofollow_last);
  if (!resolved) {
    return -ENAMETOOLONG;
  }

  if (strcmp(resolved, guest_path) == 0) {
    free(resolved);
    return 0;
  }

  if (strlen(resolved) >= LR_SUN_MAX) {
    char *aliased = lr_unixsock_alias(tmp_dir, resolved);
    free(resolved);
    if (!aliased) {
      return -ENAMETOOLONG;
    }
    resolved = aliased;
  }

  *out_path = resolved;
  return 1;
}

char *lr_unixsock_host_to_guest(const char *tmp_dir, const lr_pathcfg_t *cfg,
                                const char *host_path) {
  if (!cfg || !host_path || host_path[0] != '/') {
    return NULL;
  }

  char *expanded = lr_unixsock_unalias(tmp_dir, host_path);
  char *guest = lr_host_to_guest(cfg, expanded ? expanded : host_path);
  free(expanded);

  if (!guest) {
    return NULL;
  }
  if (strlen(guest) >= LR_SUN_MAX) {
    free(guest);
    return NULL;
  }
  return guest;
}

int lr_unixsock_rewrite_in(const lr_unixsock_mem_t *mem, void *mem_ctx,
                           const char *tmp_dir, const lr_pathcfg_t *cfg,
                           const lr_pathio_t *io, unsigned long addr,
                           unsigned long len, int is_bind,
                           unsigned long *out_addr, unsigned long *out_len) {
  if (!mem || !mem->read_mem || !mem->scratch_put || !out_addr || !out_len) {
    return 0;
  }
  if (!addr || len <= LR_SUN_OFF + 1U || len > sizeof(struct sockaddr_un)) {
    return 0;
  }

  struct sockaddr_un su;
  memset(&su, 0, sizeof(su));
  if (mem->read_mem(mem_ctx, addr, &su, (size_t)len) != 0) {
    return 0;
  }

  if (su.sun_family != AF_UNIX || su.sun_path[0] != '/') {
    return 0;
  }

  size_t path_cap = (size_t)len - LR_SUN_OFF;
  size_t guest_len = strnlen(su.sun_path, path_cap);
  char guest_buf[LR_SUN_MAX + 1U];
  memcpy(guest_buf, su.sun_path, guest_len);
  guest_buf[guest_len] = '\0';

  char *host_path = NULL;
  int rc = lr_unixsock_guest_to_host(tmp_dir, cfg, io, guest_buf,
                                     is_bind != 0, &host_path);
  if (rc <= 0) {
    return rc;
  }

  size_t host_len = strlen(host_path);
  if (host_len >= LR_SUN_MAX) {
    free(host_path);
    return -ENAMETOOLONG;
  }

  struct sockaddr_un new_su;
  memset(&new_su, 0, sizeof(new_su));
  new_su.sun_family = AF_UNIX;
  memcpy(new_su.sun_path, host_path, host_len + 1U);

  unsigned long scratch_addr = mem->scratch_put(mem_ctx, &new_su, sizeof(new_su));
  free(host_path);
  if (scratch_addr == 0) {
    return 0;
  }

  *out_addr = scratch_addr;
  *out_len = (unsigned long)(LR_SUN_OFF + host_len + 1U);
  return 1;
}

int lr_unixsock_stash_out(const lr_unixsock_mem_t *mem, void *mem_ctx,
                          unsigned long buf, unsigned long lenp,
                          unsigned long *out_buf, unsigned long *out_lenp,
                          uint32_t *out_cap) {
  if (out_buf) {
    *out_buf = 0;
  }
  if (out_lenp) {
    *out_lenp = 0;
  }
  if (out_cap) {
    *out_cap = 0;
  }

  if (!mem || !mem->read_mem || !buf || !lenp ||
      !out_buf || !out_lenp || !out_cap) {
    return 0;
  }

  uint32_t cap = 0;
  if (mem->read_mem(mem_ctx, lenp, &cap, sizeof(cap)) != 0) {
    return 0;
  }
  if ((size_t)cap <= LR_SUN_OFF + 1U) {
    return 0;
  }

  *out_buf = buf;
  *out_lenp = lenp;
  *out_cap = cap;
  return 1;
}

void lr_unixsock_rewrite_out(const lr_unixsock_mem_t *mem, void *mem_ctx,
                             const char *tmp_dir, const lr_pathcfg_t *cfg,
                             unsigned long buf, unsigned long lenp,
                             uint32_t cap) {
  if (!mem || !mem->read_mem || !mem->write_mem || !buf || !lenp) {
    return;
  }

  uint32_t got = 0;
  if (mem->read_mem(mem_ctx, lenp, &got, sizeof(got)) != 0) {
    return;
  }
  if ((size_t)got <= LR_SUN_OFF + 1U || (size_t)got > sizeof(struct sockaddr_un)) {
    return;
  }

  uint32_t avail = got < cap ? got : cap;
  if ((size_t)avail <= LR_SUN_OFF + 1U) {
    return;
  }

  struct sockaddr_un su;
  memset(&su, 0, sizeof(su));
  if (mem->read_mem(mem_ctx, buf, &su, (size_t)avail) != 0) {
    return;
  }

  if (su.sun_family != AF_UNIX || su.sun_path[0] != '/') {
    return;
  }

  size_t host_len = strnlen(su.sun_path, (size_t)avail - LR_SUN_OFF);
  char host_buf[LR_SUN_MAX + 1U];
  memcpy(host_buf, su.sun_path, host_len);
  host_buf[host_len] = '\0';

  char *guest_path = lr_unixsock_host_to_guest(tmp_dir, cfg, host_buf);
  if (!guest_path) {
    return;
  }

  if (strcmp(guest_path, host_buf) != 0) {
    size_t guest_len = strlen(guest_path);
    if (guest_len < LR_SUN_MAX) {
      struct sockaddr_un new_su;
      memset(&new_su, 0, sizeof(new_su));
      new_su.sun_family = AF_UNIX;
      memcpy(new_su.sun_path, guest_path, guest_len + 1U);

      uint32_t new_len = (uint32_t)(LR_SUN_OFF + guest_len + 1U);
      uint32_t write_len = new_len < cap ? new_len : cap;
      if (mem->write_mem(mem_ctx, buf, &new_su, (size_t)write_len) == 0) {
        (void)mem->write_mem(mem_ctx, lenp, &new_len, sizeof(new_len));
      }
    }
  }

  free(guest_path);
}

int lr_unixsock_format_guest_path(const char *tmp_dir, const lr_pathcfg_t *cfg,
                                  const unsigned char *sa_bytes, size_t sa_len,
                                  char *out, size_t out_cap) {
  if (!sa_bytes || !out || out_cap == 0 ||
      sa_len <= LR_SUN_OFF || sa_bytes[LR_SUN_OFF] == '\0') {
    return -1;
  }

  size_t raw_cap = sa_len - LR_SUN_OFF;
  if (raw_cap > LR_SUN_MAX) {
    raw_cap = LR_SUN_MAX;
  }

  size_t host_len = strnlen((const char *)(sa_bytes + LR_SUN_OFF), raw_cap);
  char host_buf[LR_SUN_MAX + 1U];
  memcpy(host_buf, sa_bytes + LR_SUN_OFF, host_len);
  host_buf[host_len] = '\0';

  char *expanded = lr_unixsock_unalias(tmp_dir, host_buf);
  const char *target = expanded ? expanded : host_buf;
  char *guest = (cfg && target[0] == '/') ? lr_host_to_guest(cfg, target) : NULL;

  const char *src = guest ? guest : host_buf;
  size_t src_len = strlen(src);
  size_t max_copy = out_cap - 1U;
  if (max_copy > (size_t)INT_MAX) {
    max_copy = (size_t)INT_MAX;
  }

  size_t n = src_len < max_copy ? src_len : max_copy;
  if (n > 0U) {
    memcpy(out, src, n);
  }
  out[n] = '\0';

  free(guest);
  free(expanded);
  return (int)n;
}

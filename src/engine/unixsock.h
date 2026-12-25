/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef LEANROOT_UNIXSOCK_H
#define LEANROOT_UNIXSOCK_H

#include <stddef.h>
#include <stdint.h>
#include <sys/un.h>

#include "path.h"

#define LR_SUN_OFF offsetof(struct sockaddr_un, sun_path)
#define LR_SUN_MAX sizeof(((struct sockaddr_un *)0)->sun_path)

/* Callback interface for reading/writing tracee memory and allocating tracee scratch space. */
typedef struct {
  int (*read_mem)(void *ctx, unsigned long addr, void *buf, size_t len);
  int (*write_mem)(void *ctx, unsigned long addr, const void *buf, size_t len);
  unsigned long (*scratch_put)(void *ctx, const void *buf, size_t len);
} lr_unixsock_mem_t;

char *lr_unixsock_alias(const char *tmp_dir, const char *host_path);

char *lr_unixsock_unalias(const char *tmp_dir, const char *host_path);

int lr_unixsock_guest_to_host(const char *tmp_dir, const lr_pathcfg_t *cfg,
                              const lr_pathio_t *io, const char *guest_path,
                              int nofollow_last, char **out_path);

char *lr_unixsock_host_to_guest(const char *tmp_dir, const lr_pathcfg_t *cfg,
                                const char *host_path);

int lr_unixsock_rewrite_in(const lr_unixsock_mem_t *mem, void *mem_ctx,
                           const char *tmp_dir, const lr_pathcfg_t *cfg,
                           const lr_pathio_t *io, unsigned long addr,
                           unsigned long len, int is_bind,
                           unsigned long *out_addr, unsigned long *out_len);

int lr_unixsock_stash_out(const lr_unixsock_mem_t *mem, void *mem_ctx,
                          unsigned long buf, unsigned long lenp,
                          unsigned long *out_buf, unsigned long *out_lenp,
                          uint32_t *out_cap);

void lr_unixsock_rewrite_out(const lr_unixsock_mem_t *mem, void *mem_ctx,
                             const char *tmp_dir, const lr_pathcfg_t *cfg,
                             unsigned long buf, unsigned long lenp,
                             uint32_t cap);

int lr_unixsock_format_guest_path(const char *tmp_dir, const lr_pathcfg_t *cfg,
                                  const unsigned char *sa_bytes, size_t sa_len,
                                  char *out, size_t out_cap);

#endif /* LEANROOT_UNIXSOCK_H */

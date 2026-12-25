/* SPDX-License-Identifier: Apache-2.0 OR MIT */

#ifndef LEANROOT_PROCFD_H
#define LEANROOT_PROCFD_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LR_PROC_SELF 0L
#define LR_PROC_THREAD_SELF (-1L)

typedef struct {
  /* Optional concurrency lock/unlock callbacks around backing-store mutations.
   * If lock is non-NULL, lock(ctx) returns an opaque descriptor (or < 0 on failure)
   * which is passed to unlock(lock_fd) before returning. */
  int (*lock)(void *ctx);
  void (*unlock)(int lock_fd);

  /* Returns non-zero if host_path is already a regular backing file inside the
   * link-to-symlink backing directory. */
  int (*is_store_target)(void *ctx, const char *host_path);

  /* Creates a symlink at new_path pointing to store_target and increments the
   * store reference count. Returns 0 on success or -errno on failure. */
  int (*link_store_target)(void *ctx, const char *store_target, const char *new_path);

  /* Emulates a hardlink from an ordinary named regular file existing_path to
   * new_path (assuming AT_SYMLINK_FOLLOW). Sets *handled and returns 0 or -errno. */
  int (*link_named_file)(void *ctx, const char *existing_path, const char *new_path, int *handled);
} lr_procfd_link_ops_t;

typedef const char *(*lr_procfd_alias_fn)(void *ctx, int fd, const char *resolved_host_path);

int lr_proc_fd_parse(const char *path, long *out_who, int *out_fd);

char *lr_procfd_self_path(int fd);

char *lr_procfd_for_tracee(const char *path, pid_t tracee_tid, pid_t tracee_tgid);

int lr_procfd_link_fd(const lr_procfd_link_ops_t *ops, void *ctx,
                      const char *tracer_fd_path, const char *new_path,
                      int *handled);

char *lr_procfd_resolve_exec(const char *host_path, pid_t tracee_tid,
                             pid_t tracee_tgid, lr_procfd_alias_fn lookup_alias,
                             void *alias_ctx);

#ifdef __cplusplus
}
#endif

#endif /* LEANROOT_PROCFD_H */

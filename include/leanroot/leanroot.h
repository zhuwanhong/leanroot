/* Public C API for libleanroot.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * leanroot is a zero-dependency Linux ptrace + seccomp userspace chroot,
 * bind-mount, namespace, and file-level copy-on-write engine.
 */
#ifndef LEANROOT_H
#define LEANROOT_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LEANROOT_VERSION_MAJOR 0
#define LEANROOT_VERSION_MINOR 1
#define LEANROOT_VERSION_PATCH 0
#define LEANROOT_VERSION_STRING "0.1.0"

/* Opaque runtime configuration object. */
typedef struct lr_config lr_config_t;

/* Statistics returned by lr_cow_dedup. */
typedef struct lr_cow_dedup_result {
  long linked;
  long relinked;
  long adopted;
  long skipped;
  long long saved;
  int stopped;
} lr_cow_dedup_result_t;

/* Return the library version string (e.g. "0.1.0"). */
const char *lr_version(void);

/* Allocate a zero-initialized configuration object. Returns NULL on OOM. */
lr_config_t *lr_config_new(void);

/* Free a configuration object and all strings owned by it. */
void lr_config_free(lr_config_t *cfg);

/* Set the guest root filesystem path (required). Returns 0 or -errno. */
int lr_config_set_rootfs(lr_config_t *cfg, const char *rootfs);

/* Bind mount option flags for lr_config_add_bind_flags(). */
#define LR_BIND_NO_DEREF (1u << 0)
#define LR_BIND_READONLY (1u << 1)

/* Add a bind mount from host_path to guest_path (if guest_path is NULL, uses host_path).
 * If no_deref is non-zero, do not dereference a trailing symlink at guest_path.
 * Returns 0 or -errno. */
int lr_config_add_bind(lr_config_t *cfg, const char *host_path,
                       const char *guest_path, int no_deref);

/* Add a bind mount with option flags (bitwise OR of LR_BIND_*).
 * If guest_path is NULL or empty, uses host_path. Returns 0 or -errno. */
int lr_config_add_bind_flags(lr_config_t *cfg, const char *host_path,
                             const char *guest_path, unsigned flags);

/* Append the standard host system bind mounts (/dev, /proc, /sys).
 * Returns 0 or -errno. */
int lr_config_add_system_binds(lr_config_t *cfg);

/* Set the initial guest working directory (defaults to "/"). */
int lr_config_set_cwd(lr_config_t *cfg, const char *cwd);

/* Enable emulated credentials starting at uid:gid (0:0 simulates root). */
void lr_config_set_fake_id(lr_config_t *cfg, unsigned uid, unsigned gid);

/* Enable or disable link2symlink emulation (for filesystems without hard links). */
void lr_config_set_link2symlink(lr_config_t *cfg, int enabled);

/* Override the kernel release reported by uname(2), /proc/sys/kernel/osrelease,
 * and /proc/version. */
int lr_config_set_kernel_release(lr_config_t *cfg, const char *release);

/* Set the user-mode emulator command (e.g. "qemu-aarch64-static") used to run
 * foreign-architecture ELF binaries. Pass NULL to disable. */
int lr_config_set_qemu(lr_config_t *cfg, const char *qemu_cmd);

/* Set the Unix domain socket path of an IPC/UTS sidecar daemon started with
 * "leanroot --ipc-daemon <socket>". Pass NULL to disable. */
int lr_config_set_ipc_socket(lr_config_t *cfg, const char *socket_path);

/* Set the host path to leanroot-loader (required on Android W^X environments). */
int lr_config_set_loader(lr_config_t *cfg, const char *loader_path);

/* Set the host directory for temporary files and link2symlink metadata. */
int lr_config_set_tmp_dir(lr_config_t *cfg, const char *tmp_dir);

/* Set the host directory for link2symlink and copy-on-write backing storage. */
int lr_config_set_l2s_dir(lr_config_t *cfg, const char *l2s_dir);

/* Set diagnostic verbosity level (0 = quiet, 1..3 = progressively more verbose). */
void lr_config_set_verbose(lr_config_t *cfg, int level);

/* Enable or disable seccomp-bpf syscall tracing acceleration (default: enabled). */
void lr_config_set_seccomp(lr_config_t *cfg, int enabled);

/* Set the guest command and arguments (argv[0..argc-1], argc >= 1). */
int lr_config_set_command(lr_config_t *cfg, int argc, const char *const *argv);

/* Run the configured guest command synchronously under leanroot.
 * Returns the guest exit code (0..255), or 1 on configuration/setup error. */
int lr_run(const lr_config_t *cfg);

/* File-level copy-on-write store operations (backed by <l2s_dir>/.cow). */
int lr_cow_clone_path(const char *l2s_dir, const char *src, const char *dst,
                      const char *const *skip_names, int nskip);
int lr_cow_break_path(const char *l2s_dir, const char *path);
int lr_cow_gc_paths(const char *l2s_dir, const char *meta_dir,
                    const char *const *roots, int nroots,
                    long *removed_cow, long *removed_l2s);
int lr_cow_dedup_path(const char *l2s_dir, const char *ref, const char *dst,
                      off_t min_size, const char *const *skip_names, int nskip,
                      lr_cow_dedup_result_t *result);

#ifdef __cplusplus
}
#endif

#endif

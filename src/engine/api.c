/* Public C API implementation for libleanroot.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#include "leanroot/leanroot.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli_internal.h"
#include "cow.h"
#include "l2s.h"
#include "tracer.h"

struct lr_config {
  lr_cli_t cli;
  char *loader_path;
  char *tmp_dir;
  char *l2s_dir;
  int seccomp_set;
  int seccomp_on;
};

const char *lr_version(void) {
  return LEANROOT_VERSION_STRING;
}

static int dup_into(char **dst, const char *src) {
  if (!src) {
    free(*dst);
    *dst = NULL;
    return 0;
  }
  char *copy = strdup(src);
  if (!copy) return -ENOMEM;
  free(*dst);
  *dst = copy;
  return 0;
}

lr_config_t *lr_config_new(void) {
  lr_config_t *cfg = calloc(1, sizeof *cfg);
  if (!cfg) return NULL;
  cfg->cli.verbose = -1;
  cfg->seccomp_on = 1;
  return cfg;
}

void lr_config_free(lr_config_t *cfg) {
  if (!cfg) return;
  for (size_t i = 0; i < cfg->cli.nbind; i++) {
    free(cfg->cli.binds[i].host);
    free(cfg->cli.binds[i].guest);
  }
  free(cfg->cli.binds);
  free(cfg->cli.rootfs);
  free(cfg->cli.cwd);
  free(cfg->cli.kernel_release);
  free(cfg->cli.qemu);
  free(cfg->cli.ipc_socket);
  if (cfg->cli.cmd) {
    for (size_t i = 0; i < cfg->cli.ncmd; i++) free(cfg->cli.cmd[i]);
    free(cfg->cli.cmd);
  }
  free(cfg->loader_path);
  free(cfg->tmp_dir);
  free(cfg->l2s_dir);
  free(cfg);
}

int lr_config_set_rootfs(lr_config_t *cfg, const char *rootfs) {
  if (!cfg || !rootfs || !rootfs[0]) return -EINVAL;
  return dup_into(&cfg->cli.rootfs, rootfs);
}

int lr_config_add_bind_flags(lr_config_t *cfg, const char *host_path,
                             const char *guest_path, unsigned flags) {
  if (!cfg || !host_path || !host_path[0]) return -EINVAL;
  if (flags & ~(LR_BIND_NO_DEREF | LR_BIND_READONLY)) return -EINVAL;
  const char *gp = (guest_path && guest_path[0]) ? guest_path : host_path;
  lr_binding_t *nb = realloc(cfg->cli.binds, (cfg->cli.nbind + 1) * sizeof *nb);
  if (!nb) return -ENOMEM;
  cfg->cli.binds = nb;
  lr_binding_t *b = &cfg->cli.binds[cfg->cli.nbind];
  memset(b, 0, sizeof *b);
  b->host = strdup(host_path);
  b->guest = strdup(gp);
  if (!b->host || !b->guest) {
    free(b->host);
    free(b->guest);
    return -ENOMEM;
  }
  b->host_len = strlen(b->host);
  b->guest_len = strlen(b->guest);
  b->no_deref = (flags & LR_BIND_NO_DEREF) ? 1 : 0;
  b->readonly = (flags & LR_BIND_READONLY) ? 1 : 0;
  cfg->cli.nbind++;
  return 0;
}

int lr_config_add_bind(lr_config_t *cfg, const char *host_path,
                       const char *guest_path, int no_deref) {
  return lr_config_add_bind_flags(cfg, host_path, guest_path,
                                  no_deref ? LR_BIND_NO_DEREF : 0);
}

int lr_config_add_system_binds(lr_config_t *cfg) {
  static const char *const paths[] = { "/dev", "/proc", "/sys" };
  if (!cfg) return -EINVAL;
  for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
    int rc = lr_config_add_bind_flags(cfg, paths[i], NULL, 0);
    if (rc != 0) return rc;
  }
  return 0;
}

int lr_config_set_cwd(lr_config_t *cfg, const char *cwd) {
  if (!cfg || !cwd || !cwd[0]) return -EINVAL;
  return dup_into(&cfg->cli.cwd, cwd);
}

void lr_config_set_fake_id(lr_config_t *cfg, unsigned uid, unsigned gid) {
  if (!cfg) return;
  cfg->cli.fake_root = 1;
  cfg->cli.fake_uid = uid;
  cfg->cli.fake_gid = gid;
}

void lr_config_set_link2symlink(lr_config_t *cfg, int enabled) {
  if (!cfg) return;
  cfg->cli.link2symlink = enabled ? 1 : 0;
}

int lr_config_set_kernel_release(lr_config_t *cfg, const char *release) {
  if (!cfg) return -EINVAL;
  if (release && (!release[0] || strlen(release) > 64)) return -EINVAL;
  return dup_into(&cfg->cli.kernel_release, release);
}

int lr_config_set_qemu(lr_config_t *cfg, const char *qemu_cmd) {
  if (!cfg) return -EINVAL;
  if (qemu_cmd && !qemu_cmd[0]) return -EINVAL;
  return dup_into(&cfg->cli.qemu, qemu_cmd);
}

int lr_config_set_ipc_socket(lr_config_t *cfg, const char *socket_path) {
  if (!cfg) return -EINVAL;
  if (socket_path && !socket_path[0]) return -EINVAL;
  return dup_into(&cfg->cli.ipc_socket, socket_path);
}

int lr_config_set_loader(lr_config_t *cfg, const char *loader_path) {
  if (!cfg) return -EINVAL;
  return dup_into(&cfg->loader_path, loader_path);
}

int lr_config_set_tmp_dir(lr_config_t *cfg, const char *tmp_dir) {
  if (!cfg) return -EINVAL;
  return dup_into(&cfg->tmp_dir, tmp_dir);
}

int lr_config_set_l2s_dir(lr_config_t *cfg, const char *l2s_dir) {
  if (!cfg) return -EINVAL;
  return dup_into(&cfg->l2s_dir, l2s_dir);
}

void lr_config_set_verbose(lr_config_t *cfg, int level) {
  if (!cfg) return;
  cfg->cli.verbose = level;
}

void lr_config_set_seccomp(lr_config_t *cfg, int enabled) {
  if (!cfg) return;
  cfg->seccomp_set = 1;
  cfg->seccomp_on = enabled ? 1 : 0;
}

int lr_config_set_command(lr_config_t *cfg, int argc, const char *const *argv) {
  if (!cfg || argc <= 0 || !argv) return -EINVAL;
  char **cmd = calloc((size_t)argc + 1, sizeof(char *));
  if (!cmd) return -ENOMEM;
  for (int i = 0; i < argc; i++) {
    if (!argv[i]) {
      for (int j = 0; j < i; j++) free(cmd[j]);
      free(cmd);
      return -EINVAL;
    }
    cmd[i] = strdup(argv[i]);
    if (!cmd[i]) {
      for (int j = 0; j < i; j++) free(cmd[j]);
      free(cmd);
      return -ENOMEM;
    }
  }
  if (cfg->cli.cmd) {
    for (size_t i = 0; i < cfg->cli.ncmd; i++) free(cfg->cli.cmd[i]);
    free(cfg->cli.cmd);
  }
  cfg->cli.cmd = cmd;
  cfg->cli.ncmd = (size_t)argc;
  return 0;
}

int lr_run(const lr_config_t *cfg) {
  if (!cfg || !cfg->cli.rootfs || !cfg->cli.cmd || cfg->cli.ncmd == 0) return 1;

  lr_cli_t *cli = calloc(1, sizeof *cli);
  if (!cli) return 1;
  cli->fake_root = cfg->cli.fake_root;
  cli->fake_uid = cfg->cli.fake_uid;
  cli->fake_gid = cfg->cli.fake_gid;
  cli->link2symlink = cfg->cli.link2symlink;
  cli->verbose = cfg->cli.verbose;
  cli->rootfs = strdup(cfg->cli.rootfs);
  cli->cwd = strdup(cfg->cli.cwd ? cfg->cli.cwd : "/");
  cli->kernel_release = cfg->cli.kernel_release ? strdup(cfg->cli.kernel_release) : NULL;
  cli->qemu = cfg->cli.qemu ? strdup(cfg->cli.qemu) : NULL;
  cli->ipc_socket = cfg->cli.ipc_socket ? strdup(cfg->cli.ipc_socket) : NULL;
  cli->nbind = cfg->cli.nbind;
  cli->ncmd = cfg->cli.ncmd;

  if (!cli->rootfs || !cli->cwd ||
      (cfg->cli.kernel_release && !cli->kernel_release) ||
      (cfg->cli.qemu && !cli->qemu) ||
      (cfg->cli.ipc_socket && !cli->ipc_socket)) goto oom;
  if (cli->nbind > 0) {
    cli->binds = calloc(cli->nbind, sizeof *cli->binds);
    if (!cli->binds) goto oom;
    for (size_t i = 0; i < cli->nbind; i++) {
      cli->binds[i].host = strdup(cfg->cli.binds[i].host);
      cli->binds[i].guest = strdup(cfg->cli.binds[i].guest);
      if (!cli->binds[i].host || !cli->binds[i].guest) goto oom;
      cli->binds[i].host_len = strlen(cli->binds[i].host);
      cli->binds[i].guest_len = strlen(cli->binds[i].guest);
      cli->binds[i].no_deref = cfg->cli.binds[i].no_deref;
      cli->binds[i].readonly = cfg->cli.binds[i].readonly;
    }
  }
  cli->cmd = calloc(cli->ncmd + 1, sizeof(char *));
  if (!cli->cmd) goto oom;
  for (size_t i = 0; i < cli->ncmd; i++) {
    cli->cmd[i] = strdup(cfg->cli.cmd[i]);
    if (!cli->cmd[i]) goto oom;
  }

  lr_tracer_t t;
  int force_sc = cfg->seccomp_set ? (cfg->seccomp_on ? 1 : 0) : -1;
  if (lr_tracer_init_with(&t, cli, cfg->loader_path, cfg->tmp_dir, cfg->l2s_dir, force_sc) != 0) {
    lr_cli_free(cli);
    return 1;
  }

  int rc = lr_tracer_run(&t);
  lr_tracer_free(&t);
  lr_cli_free(cli);
  return rc;

oom:
  lr_cli_free(cli);
  return 1;
}

int lr_cow_clone_path(const char *l2s_dir, const char *src, const char *dst,
                      const char *const *skip_names, int nskip) {
  if (!l2s_dir || !src || !dst) return -EINVAL;
  lr_cow_t c;
  if (lr_cow_init(&c, l2s_dir) != 0) return -ENOMEM;
  int rc = lr_cow_clone_tree_skip(&c, src, dst, skip_names, nskip);
  lr_cow_free(&c);
  return rc;
}

int lr_cow_break_path(const char *l2s_dir, const char *path) {
  if (!l2s_dir || !path) return -EINVAL;
  lr_cow_t c;
  if (lr_cow_init(&c, l2s_dir) != 0) return -ENOMEM;
  int rc = lr_cow_break(&c, path);
  lr_cow_free(&c);
  return rc;
}

int lr_cow_gc_paths(const char *l2s_dir, const char *meta_dir,
                    const char *const *roots, int nroots,
                    long *removed_cow, long *removed_l2s) {
  if (!l2s_dir || !roots || nroots <= 0) return -EINVAL;
  lr_cow_t c;
  if (lr_cow_init(&c, l2s_dir) != 0) return -ENOMEM;
  int rc;
  if (meta_dir && meta_dir[0]) {
    lr_l2s_t l2s = { (char *)l2s_dir, (char *)meta_dir };
    rc = lr_cow_gc_l2s(&c, &l2s, roots, nroots, removed_cow, removed_l2s);
  } else {
    rc = lr_cow_gc(&c, roots, nroots, removed_cow);
  }
  lr_cow_free(&c);
  return rc;
}

int lr_cow_dedup_path(const char *l2s_dir, const char *ref, const char *dst,
                      off_t min_size, const char *const *skip_names, int nskip,
                      lr_cow_dedup_result_t *result) {
  if (!l2s_dir || !ref || !dst) return -EINVAL;
  lr_cow_t c;
  if (lr_cow_init(&c, l2s_dir) != 0) return -ENOMEM;
  lr_cow_dedup_stats_t st;
  memset(&st, 0, sizeof st);
  int rc = lr_cow_dedup_tree(&c, ref, dst, min_size, skip_names, nskip, &st);
  lr_cow_free(&c);
  if (result) {
    result->linked = st.linked;
    result->relinked = st.relinked;
    result->adopted = st.adopted;
    result->skipped = st.skipped;
    result->saved = st.saved;
    result->stopped = st.stopped;
  }
  return rc;
}

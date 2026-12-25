/* Unit tests for the public libleanroot C API. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "leanroot/leanroot.h"

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else {
    printf("✗ %s\n", what);
    fails++;
  }
}

static void write_file(const char *path, const char *data, mode_t mode) {
  FILE *f = fopen(path, "w");
  if (!f) return;
  fputs(data, f);
  fclose(f);
  chmod(path, mode);
}

int main(void) {
  ok(strcmp(lr_version(), LEANROOT_VERSION_STRING) == 0, "lr_version matches header constant");

  lr_config_t *cfg = lr_config_new();
  ok(cfg != NULL, "lr_config_new succeeds");
  if (cfg) {
    ok(lr_config_set_rootfs(cfg, "") == -EINVAL, "empty rootfs rejected");
    ok(lr_config_set_rootfs(cfg, "/tmp") == 0, "set_rootfs succeeds");
    ok(lr_config_add_bind(cfg, "", "/x", 0) == -EINVAL, "empty bind host rejected");
    ok(lr_config_add_bind(cfg, "/dev", NULL, 0) == 0, "add_bind with NULL guest uses host");
    ok(lr_config_add_bind_flags(cfg, "/etc", "/ro_etc", LR_BIND_READONLY | LR_BIND_NO_DEREF) == 0,
       "add_bind_flags accepts LR_BIND_READONLY | LR_BIND_NO_DEREF");
    ok(lr_config_add_bind_flags(cfg, "/etc", "/bad", 0x80u) == -EINVAL,
       "add_bind_flags rejects unknown flags");
    ok(lr_config_add_system_binds(cfg) == 0, "add_system_binds succeeds");
    ok(lr_config_add_system_binds(NULL) == -EINVAL, "add_system_binds(NULL) rejected");
    ok(lr_config_set_cwd(cfg, "/") == 0, "set_cwd succeeds");
    lr_config_set_fake_id(cfg, 0, 0);
    lr_config_set_link2symlink(cfg, 1);
    ok(lr_config_set_kernel_release(cfg, "6.12.0-test") == 0, "set_kernel_release succeeds");
    ok(lr_config_set_kernel_release(cfg, "") == -EINVAL, "empty kernel_release rejected");
    ok(lr_config_set_qemu(cfg, "/bin/true") == 0, "set_qemu succeeds");
    ok(lr_config_set_qemu(cfg, "") == -EINVAL, "empty qemu rejected");
    ok(lr_config_set_qemu(cfg, NULL) == 0, "set_qemu(NULL) clears emulator");
    ok(lr_config_set_ipc_socket(cfg, "/tmp/lr.sock") == 0, "set_ipc_socket succeeds");
    ok(lr_config_set_ipc_socket(cfg, "") == -EINVAL, "empty ipc_socket rejected");
    ok(lr_config_set_ipc_socket(cfg, NULL) == 0, "set_ipc_socket(NULL) clears socket");
    ok(lr_config_set_loader(cfg, "/nonexistent/loader") == 0, "set_loader succeeds");
    ok(lr_config_set_tmp_dir(cfg, "/tmp") == 0, "set_tmp_dir succeeds");
    ok(lr_config_set_l2s_dir(cfg, "/tmp/l2s") == 0, "set_l2s_dir succeeds");
    lr_config_set_verbose(cfg, 0);
    lr_config_set_seccomp(cfg, 1);
    ok(lr_config_set_command(cfg, 0, NULL) == -EINVAL, "empty command rejected");
    const char *argv[] = { "/nonexistent/prog", "--flag" };
    ok(lr_config_set_command(cfg, 2, argv) == 0, "set_command succeeds");
    /* Verify lr_run cleans up heap-allocated lr_cli_t without crashing on ENOENT (127). */
    int rc = lr_run(cfg);
    ok(rc == 127, "lr_run returns 127 for nonexistent program");
    lr_config_free(cfg);
  }
  lr_config_free(NULL);
  ok(lr_run(NULL) == 1, "lr_run(NULL) returns 1");

  /* Public COW store API round-trip: clone (skip / no-skip), break, dedup, gc. */
  char tmp[] = "/tmp/lr-api-XXXXXX";
  if (!mkdtemp(tmp)) return 1;
  char l2s[256], src[256], dst1[256], dst2[256], dst3[256], p[512];
  snprintf(l2s, sizeof l2s, "%s/l2s", tmp);
  snprintf(src, sizeof src, "%s/src", tmp);
  snprintf(dst1, sizeof dst1, "%s/dst1", tmp);
  snprintf(dst2, sizeof dst2, "%s/dst2", tmp);
  snprintf(dst3, sizeof dst3, "%s/dst3", tmp);
  mkdir(l2s, 0700);
  mkdir(src, 0755);
  mkdir(dst1, 0755);
  mkdir(dst2, 0755);
  mkdir(dst3, 0755);

  snprintf(p, sizeof p, "%s/hello.txt", src);
  write_file(p, "hello leanroot api\n", 0644);
  snprintf(p, sizeof p, "%s/.git", src);
  write_file(p, "gitdir: /example\n", 0644);

  const char *skips[] = { ".git" };
  ok(lr_cow_clone_path(l2s, src, dst1, skips, 1) == 0, "lr_cow_clone_path with --skip .git succeeds");
  snprintf(p, sizeof p, "%s/.git", dst1);
  ok(access(p, F_OK) != 0, "skipped .git absent in dst1");
  snprintf(p, sizeof p, "%s/hello.txt", dst1);
  ok(access(p, F_OK) == 0, "hello.txt present in dst1");

  ok(lr_cow_clone_path(l2s, src, dst2, NULL, 0) == 0, "lr_cow_clone_path without skip succeeds");
  snprintf(p, sizeof p, "%s/.git", dst2);
  ok(access(p, F_OK) == 0, ".git copied when skip_names is NULL");

  snprintf(p, sizeof p, "%s/hello.txt", dst1);
  ok(lr_cow_break_path(l2s, p) == 0, "lr_cow_break_path succeeds");
  struct stat st;
  ok(lstat(p, &st) == 0 && S_ISREG(st.st_mode), "broken file is a regular file");

  snprintf(p, sizeof p, "%s/hello.txt", dst3);
  write_file(p, "hello leanroot api\n", 0644);
  lr_cow_dedup_result_t dr;
  memset(&dr, 0, sizeof dr);
  ok(lr_cow_dedup_path(l2s, src, dst3, 0, skips, 1, &dr) == 0, "lr_cow_dedup_path succeeds");
  ok(dr.linked >= 1 || dr.relinked >= 1 || dr.adopted >= 1, "dedup linked identical file");

  const char *roots[] = { src, dst1, dst2, dst3 };
  long removed = -1;
  ok(lr_cow_gc_paths(l2s, NULL, roots, 4, &removed, NULL) == 0 && removed == 0, "lr_cow_gc_paths keeps referenced blobs");

  char cmd[320];
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", tmp);
  if (system(cmd) != 0) { /* ignore */ }

  return fails ? 1 : 0;
}

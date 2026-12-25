/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Guest probe for cross-architecture emulator dispatch (-q / --qemu). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_fail = 0;

static void check(int cond, const char *msg) {
  if (cond) {
    printf("PASS: %s\n", msg);
  } else {
    printf("FAIL: %s\n", msg);
    g_fail++;
  }
}

static void write_file(const char *path, const void *buf, size_t len, mode_t mode) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd < 0) {
    perror(path);
    g_fail++;
    return;
  }
  if (write(fd, buf, len) != (ssize_t)len) {
    perror("write");
    g_fail++;
  }
  fchmod(fd, mode);
  close(fd);
}

static void make_foreign_elf(const char *path) {
  unsigned char hdr[64];
  memset(hdr, 0, sizeof hdr);
  hdr[0] = 0x7f;
  hdr[1] = 'E';
  hdr[2] = 'L';
  hdr[3] = 'F';
  hdr[4] = 2; /* ELFCLASS64 */
  hdr[5] = 1; /* ELFDATA2LSB */
  hdr[6] = 1; /* EV_CURRENT */
#if defined(__x86_64__)
  unsigned short mach = 183; /* EM_AARCH64 */
#else
  unsigned short mach = 62;  /* EM_X86_64 */
#endif
  hdr[18] = (unsigned char)(mach & 0xff);
  hdr[19] = (unsigned char)((mach >> 8) & 0xff);
  write_file(path, hdr, sizeof hdr, 0755);
}

static int run_and_capture(const char *const argv[], int use_execveat,
                           char *out, size_t out_sz, int *out_rc, int *out_err) {
  int p[2];
  if (pipe(p) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    close(p[0]);
    close(p[1]);
    return -1;
  }
  if (pid == 0) {
    close(p[0]);
    dup2(p[1], STDOUT_FILENO);
    close(p[1]);
    if (use_execveat) {
      syscall(322 /* __NR_execveat */, AT_FDCWD, argv[0], argv, environ, 0);
    } else {
      execv(argv[0], (char *const *)argv);
    }
    _exit(128 + errno);
  }
  close(p[1]);
  size_t pos = 0;
  while (pos + 1 < out_sz) {
    ssize_t n = read(p[0], out + pos, out_sz - 1 - pos);
    if (n <= 0) break;
    pos += (size_t)n;
  }
  out[pos] = '\0';
  close(p[0]);
  int st = 0;
  waitpid(pid, &st, 0);
  if (WIFEXITED(st)) {
    int code = WEXITSTATUS(st);
    if (code > 128) {
      if (out_rc) *out_rc = -1;
      if (out_err) *out_err = code - 128;
    } else {
      if (out_rc) *out_rc = code;
      if (out_err) *out_err = 0;
    }
  } else {
    if (out_rc) *out_rc = -1;
    if (out_err) *out_err = 0;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s <noqemu|emu|qemu> [foreign_path]\n", argv[0]);
    return 2;
  }
  const char *mode = argv[1];
  if (strcmp(mode, "make") == 0) {
    if (argc < 3) return 2;
    make_foreign_elf(argv[2]);
    return g_fail ? 1 : 0;
  }
  if (strcmp(mode, "noqemu") == 0) {
    char fpath[] = "/tmp/lr_foreign_XXXXXX";
    int fd = mkstemp(fpath);
    if (fd < 0) return 1;
    close(fd);
    make_foreign_elf(fpath);
    const char *av[] = { fpath, NULL };
    char out[256];
    int rc = 0, err = 0;
    run_and_capture(av, 0, out, sizeof out, &rc, &err);
    check(rc == -1 && err == ENOEXEC, "foreign ELF without -q fails with ENOEXEC");
    unlink(fpath);
    return g_fail ? 1 : 0;
  }

  /* emu or qemu mode */
  int is_qemu = (strcmp(mode, "qemu") == 0);
  const char *foreign = argc >= 3 ? argv[2] : "/tmp/lr_p2_foreign.elf";
  make_foreign_elf(foreign);

  char shebang[256];
  snprintf(shebang, sizeof shebang, "/tmp/lr_p2_foreign_sh_%d", (int)getpid());
  char sb_body[512];
  snprintf(sb_body, sizeof sb_body, "#!%s --sbarg\n", foreign);
  write_file(shebang, sb_body, strlen(sb_body), 0755);

  char out[1024];
  int rc = 0, err = 0;

  /* 1. Direct execv of foreign ELF with custom argv[0] and args. */
  const char *av1[] = { "custom0", "alpha", "beta", NULL };
  char *dup_av1[] = { (char *)foreign, "alpha", "beta", NULL };
  (void)av1;
  {
    int p[2];
    if (pipe(p) == 0) {
      pid_t pid = fork();
      if (pid == 0) {
        close(p[0]);
        dup2(p[1], STDOUT_FILENO);
        close(p[1]);
        char *real_av[] = { (char *)"custom0", (char *)"alpha", (char *)"beta", NULL };
        execve(foreign, real_av, environ);
        _exit(128 + errno);
      }
      close(p[1]);
      size_t pos = 0;
      while (pos + 1 < sizeof out) {
        ssize_t n = read(p[0], out + pos, sizeof out - 1 - pos);
        if (n <= 0) break;
        pos += (size_t)n;
      }
      out[pos] = '\0';
      close(p[0]);
      int st = 0;
      waitpid(pid, &st, 0);
      rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
  }
  (void)dup_av1;
  check(rc == 0, "foreign execve returns 0");
  check(strstr(out, "TAG=ok") != NULL, "emulator received --tag=ok option");
  check(strstr(out, foreign) != NULL, "emulator received foreign binary path");
  check(strstr(out, "alpha") != NULL && strstr(out, "beta") != NULL,
        "emulator received guest arguments");
  if (is_qemu) {
    check(strstr(out, "ARG:-0") != NULL && strstr(out, "ARG:custom0") != NULL,
          "qemu-prefixed emulator received -0 custom0");
  } else {
    check(strstr(out, "ARG:-0") == NULL,
          "non-qemu emulator did not receive -0");
  }
  check(strstr(out, "CMDLINE:custom0|alpha|beta") != NULL,
        "guest /proc/self/cmdline excludes emulator flags");

  /* 2. execveat of foreign ELF */
  const char *av2[] = { foreign, "via_at", NULL };
  run_and_capture(av2, 1, out, sizeof out, &rc, &err);
  check(rc == 0 && strstr(out, "TAG=ok") != NULL && strstr(out, "via_at") != NULL,
        "execveat dispatches foreign ELF");

  /* 3. Shebang pointing to foreign interpreter */
  const char *av3[] = { shebang, "tail", NULL };
  run_and_capture(av3, 0, out, sizeof out, &rc, &err);
  check(rc == 0 && strstr(out, "TAG=ok") != NULL &&
            strstr(out, "--sbarg") != NULL && strstr(out, shebang) != NULL &&
            strstr(out, "tail") != NULL,
        "shebang targeting foreign interpreter expands correctly");

  /* 4. Native binary still executes directly without emulator */
  const char *av4[] = { "/bin/echo", "native-ok", NULL };
  run_and_capture(av4, 0, out, sizeof out, &rc, &err);
  check(rc == 0 && strstr(out, "native-ok") != NULL && strstr(out, "TAG=ok") == NULL,
        "native ELF bypasses emulator");

  unlink(shebang);
  return g_fail ? 1 : 0;
}

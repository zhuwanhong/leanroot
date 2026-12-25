/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _GNU_SOURCE
#include "qemu.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef EM_AARCH64
#define EM_AARCH64 183
#endif
#ifndef EM_X86_64
#define EM_X86_64 62
#endif
#ifndef EM_RISCV
#define EM_RISCV 243
#endif

uint16_t lr_elf_host_machine(void) {
#if defined(__aarch64__)
  return EM_AARCH64;
#elif defined(__x86_64__)
  return EM_X86_64;
#elif defined(__riscv) && (__riscv_xlen == 64)
  return EM_RISCV;
#else
  return EM_NONE;
#endif
}

int lr_elf_probe_header(const unsigned char *buf, size_t len,
                        uint16_t *out_machine, int *out_is_foreign) {
  if (!buf || len < 20) return -ENOEXEC;
  /* Compare byte-by-byte to avoid introducing an extra ELF magic sequence into .rodata. */
  if (buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F')
    return -ENOEXEC;
  const unsigned char ei_class = buf[4];
  const unsigned char ei_data = buf[5];
  if ((ei_class != ELFCLASS32 && ei_class != ELFCLASS64) ||
      (ei_data != ELFDATA2LSB && ei_data != ELFDATA2MSB))
    return -ENOEXEC;
  uint16_t machine = ei_data == ELFDATA2LSB
                         ? (uint16_t)((uint16_t)buf[18] | ((uint16_t)buf[19] << 8))
                         : (uint16_t)(((uint16_t)buf[18] << 8) | (uint16_t)buf[19]);
  if (out_machine) *out_machine = machine;
  if (out_is_foreign) {
    *out_is_foreign = (ei_class != ELFCLASS64 || ei_data != ELFDATA2LSB ||
                       machine != lr_elf_host_machine());
  }
  return 0;
}

void lr_qemu_free_argv(char **argv, size_t argc) {
  if (!argv) return;
  for (size_t i = 0; i < argc; i++) free(argv[i]);
  free(argv);
}

static int resolve_host_exec(const char *cmd, char **out_path) {
  *out_path = NULL;
  if (!cmd || !cmd[0]) return -EINVAL;
  if (strchr(cmd, '/')) {
    struct stat st;
    if (stat(cmd, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -EACCES;
    if (access(cmd, X_OK) != 0) return -errno;
    char *dup = strdup(cmd);
    if (!dup) return -ENOMEM;
    *out_path = dup;
    return 0;
  }
  const char *path_env = getenv("PATH");
  if (!path_env || !path_env[0]) path_env = "/usr/bin:/bin";
  int seen_eacces = 0;
  const char *p = path_env;
  for (;;) {
    const char *colon = strchr(p, ':');
    size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
    const char *dir = dlen ? p : ".";
    if (!dlen) dlen = 1;
    size_t clen = strlen(cmd);
    size_t need = dlen + 1 + clen + 1;
    char *cand = malloc(need);
    if (!cand) return -ENOMEM;
    memcpy(cand, dir, dlen);
    cand[dlen] = '/';
    memcpy(cand + dlen + 1, cmd, clen + 1);
    struct stat st;
    if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
      if (access(cand, X_OK) == 0) {
        *out_path = cand;
        return 0;
      }
      seen_eacces = 1;
    }
    free(cand);
    if (!colon) break;
    p = colon + 1;
  }
  return seen_eacces ? -EACCES : -ENOENT;
}

static int push_arg(char ***argv, size_t *argc, size_t *cap, char *tok) {
  if (*argc + 2 > *cap) {
    size_t ncap = *cap ? *cap * 2 : 8;
    char **nv = realloc(*argv, ncap * sizeof *nv);
    if (!nv) return -ENOMEM;
    *argv = nv;
    *cap = ncap;
  }
  (*argv)[(*argc)++] = tok;
  (*argv)[*argc] = NULL;
  return 0;
}

int lr_qemu_parse(const char *spec, char ***out_argv, size_t *out_argc,
                  char **out_host_path) {
  if (out_argv) *out_argv = NULL;
  if (out_argc) *out_argc = 0;
  if (out_host_path) *out_host_path = NULL;
  if (!spec || !spec[0]) return -EINVAL;

  char **argv = NULL;
  size_t argc = 0, cap = 0;
  const char *p = spec;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (!*p) break;
    size_t tcap = 64, tlen = 0;
    char *tok = malloc(tcap);
    if (!tok) { lr_qemu_free_argv(argv, argc); return -ENOMEM; }
    int quote = 0;
    while (*p) {
      char c = *p;
      if (!quote && (c == ' ' || c == '\t' || c == '\n' || c == '\r')) break;
      if (quote == 0 && (c == '\'' || c == '"')) {
        quote = c;
        p++;
        continue;
      }
      if (quote && c == quote) {
        quote = 0;
        p++;
        continue;
      }
      if (c == '\\' && quote != '\'' && p[1] != '\0') {
        p++;
        c = *p;
      }
      if (tlen + 2 > tcap) {
        tcap *= 2;
        char *nt = realloc(tok, tcap);
        if (!nt) { free(tok); lr_qemu_free_argv(argv, argc); return -ENOMEM; }
        tok = nt;
      }
      tok[tlen++] = c;
      p++;
    }
    if (quote) {
      free(tok);
      lr_qemu_free_argv(argv, argc);
      return -EINVAL;
    }
    tok[tlen] = '\0';
    if (push_arg(&argv, &argc, &cap, tok) != 0) {
      free(tok);
      lr_qemu_free_argv(argv, argc);
      return -ENOMEM;
    }
  }
  if (argc == 0 || !argv[0][0]) {
    lr_qemu_free_argv(argv, argc);
    return -EINVAL;
  }
  char *resolved = NULL;
  int rc = resolve_host_exec(argv[0], &resolved);
  if (rc != 0) {
    lr_qemu_free_argv(argv, argc);
    return rc;
  }
  if (out_argv) *out_argv = argv;
  else lr_qemu_free_argv(argv, argc);
  if (out_argc) *out_argc = argc;
  if (out_host_path) *out_host_path = resolved;
  else free(resolved);
  return 0;
}

int lr_qemu_is_qemu_binary(const char *path) {
  if (!path || !path[0]) return 0;
  const char *base = strrchr(path, '/');
  base = base ? base + 1 : path;
  return strncmp(base, "qemu", 4) == 0;
}

char *lr_host_elf_interp(const char *host_path) {
  if (!host_path || !host_path[0]) return NULL;
  int fd = open(host_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  Elf64_Ehdr eh;
  if (pread(fd, &eh, sizeof eh, 0) != (ssize_t)sizeof eh) {
    close(fd);
    return NULL;
  }
  if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' || eh.e_ident[2] != 'L' ||
      eh.e_ident[3] != 'F' || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
      eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 128) {
    close(fd);
    return NULL;
  }
  char *interp = NULL;
  for (uint16_t i = 0; i < eh.e_phnum; i++) {
    Elf64_Phdr ph;
    off_t off = (off_t)(eh.e_phoff + (uint64_t)i * sizeof ph);
    if (pread(fd, &ph, sizeof ph, off) != (ssize_t)sizeof ph) break;
    if (ph.p_type != PT_INTERP) continue;
    if (ph.p_filesz == 0 || ph.p_filesz > 4096) break;
    interp = malloc((size_t)ph.p_filesz + 1);
    if (!interp) break;
    if (pread(fd, interp, (size_t)ph.p_filesz, (off_t)ph.p_offset) != (ssize_t)ph.p_filesz) {
      free(interp);
      interp = NULL;
      break;
    }
    interp[ph.p_filesz] = '\0';
    break;
  }
  close(fd);
  return interp;
}

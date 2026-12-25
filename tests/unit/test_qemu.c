/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Unit tests for qemu.c ELF detection and emulator command parsing. */
#include <elf.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qemu.h"

#ifndef EM_AARCH64
#define EM_AARCH64 183
#endif
#ifndef EM_X86_64
#define EM_X86_64 62
#endif
#ifndef EM_RISCV
#define EM_RISCV 243
#endif

static int fails = 0;

static void ok(int cond, const char *what) {
  if (cond) printf("ok: %s\n", what);
  else {
    printf("FAIL: %s\n", what);
    fails++;
  }
}

static void make_elf_hdr(unsigned char hdr[64], unsigned char cls,
                         unsigned char data, uint16_t machine) {
  memset(hdr, 0, 64);
  hdr[0] = 0x7f;
  hdr[1] = 'E';
  hdr[2] = 'L';
  hdr[3] = 'F';
  hdr[4] = cls;
  hdr[5] = data;
  hdr[6] = 1;
  if (data == ELFDATA2LSB) {
    hdr[18] = (unsigned char)(machine & 0xff);
    hdr[19] = (unsigned char)((machine >> 8) & 0xff);
  } else {
    hdr[18] = (unsigned char)((machine >> 8) & 0xff);
    hdr[19] = (unsigned char)(machine & 0xff);
  }
}

int main(void) {
  unsigned char hdr[64];
  uint16_t host = lr_elf_host_machine();
  uint16_t mach = 0;
  int foreign = -1;

  ok(host != EM_NONE, "host ELF machine is known");

  make_elf_hdr(hdr, ELFCLASS64, ELFDATA2LSB, host);
  ok(lr_elf_probe_header(hdr, sizeof hdr, &mach, &foreign) == 0 &&
         mach == host && foreign == 0,
     "native ELF64 LE detected as non-foreign");

  uint16_t other = (host == EM_AARCH64) ? EM_X86_64 : EM_AARCH64;
  make_elf_hdr(hdr, ELFCLASS64, ELFDATA2LSB, other);
  ok(lr_elf_probe_header(hdr, sizeof hdr, &mach, &foreign) == 0 &&
         mach == other && foreign == 1,
     "other-arch ELF64 LE detected as foreign");

  make_elf_hdr(hdr, ELFCLASS64, ELFDATA2LSB, EM_RISCV);
  ok(lr_elf_probe_header(hdr, sizeof hdr, &mach, &foreign) == 0 &&
         mach == EM_RISCV && foreign == (host != EM_RISCV),
     "riscv64 ELF64 LE classified accurately");

  make_elf_hdr(hdr, ELFCLASS32, ELFDATA2LSB, host);
  ok(lr_elf_probe_header(hdr, sizeof hdr, &mach, &foreign) == 0 && foreign == 1,
     "ELF32 detected as foreign on 64-bit host");

  make_elf_hdr(hdr, ELFCLASS64, ELFDATA2MSB, host);
  ok(lr_elf_probe_header(hdr, sizeof hdr, &mach, &foreign) == 0 && foreign == 1,
     "big-endian ELF64 detected as foreign on LE host");

  memset(hdr, 'x', sizeof hdr);
  ok(lr_elf_probe_header(hdr, sizeof hdr, &mach, &foreign) == -ENOEXEC,
     "non-ELF rejected with -ENOEXEC");
  ok(lr_elf_probe_header(hdr, 10, &mach, &foreign) == -ENOEXEC,
     "short buffer rejected with -ENOEXEC");

  ok(lr_qemu_is_qemu_binary("/usr/bin/qemu-aarch64") == 1, "qemu-aarch64 recognized");
  ok(lr_qemu_is_qemu_binary("qemu-riscv64-static") == 1, "qemu-riscv64-static recognized");
  ok(lr_qemu_is_qemu_binary("/tmp/mock-emu") == 0, "non-qemu binary not flagged as qemu");
  ok(lr_qemu_is_qemu_binary(NULL) == 0, "NULL path returns 0");

  char **argv = NULL;
  size_t argc = 0;
  char *host_path = NULL;
  ok(lr_qemu_parse("/bin/echo -L '/opt/a b' \"c\\ d\" --flag", &argv, &argc, &host_path) == 0,
     "lr_qemu_parse handles single quotes, double quotes, and escapes");
  ok(argc == 5 && argv && strcmp(argv[0], "/bin/echo") == 0 &&
         strcmp(argv[1], "-L") == 0 && strcmp(argv[2], "/opt/a b") == 0 &&
         strcmp(argv[3], "c d") == 0 && strcmp(argv[4], "--flag") == 0 &&
         host_path && strcmp(host_path, "/bin/echo") == 0,
     "lr_qemu_parse splits arguments accurately");
  lr_qemu_free_argv(argv, argc);
  free(host_path);

  ok(lr_qemu_parse("echo hi", &argv, &argc, &host_path) == 0 && host_path && host_path[0] == '/',
     "lr_qemu_parse resolves command via PATH");
  lr_qemu_free_argv(argv, argc);
  free(host_path);

  ok(lr_qemu_parse("", &argv, &argc, &host_path) == -EINVAL, "empty spec rejected");
  ok(lr_qemu_parse("/bin/echo 'unterminated", &argv, &argc, &host_path) == -EINVAL,
     "unterminated quote rejected");
  ok(lr_qemu_parse("/nonexistent/leanroot-emu-missing", &argv, &argc, &host_path) == -ENOENT,
     "missing emulator rejected with -ENOENT");

  char *interp = lr_host_elf_interp("/bin/sh");
  ok(interp == NULL || interp[0] == '/', "lr_host_elf_interp returns absolute path or NULL");
  free(interp);

  return fails ? 1 : 0;
}

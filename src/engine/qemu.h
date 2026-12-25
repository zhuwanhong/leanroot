/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef LEANROOT_QEMU_H
#define LEANROOT_QEMU_H

#include <stddef.h>
#include <stdint.h>

/* Return the ELF e_machine value for the host architecture. */
uint16_t lr_elf_host_machine(void);

/* Inspect the first bytes of a file to detect ELF binaries and whether they
 * target a foreign architecture/class/endianness relative to the host.
 * Returns 0 for valid ELF headers or -ENOEXEC otherwise. */
int lr_elf_probe_header(const unsigned char *buf, size_t len,
                        uint16_t *out_machine, int *out_is_foreign);

/* Parse a user-mode emulator command string (supporting single/double quotes
 * and backslash escapes) and resolve argv[0] to an executable host path.
 * Returns 0 on success or -errno (-EINVAL, -ENOENT, -EACCES, -ENOMEM). */
int lr_qemu_parse(const char *spec, char ***out_argv, size_t *out_argc,
                  char **out_host_path);

void lr_qemu_free_argv(char **argv, size_t argc);

/* Return non-zero if the basename of path begins with "qemu". */
int lr_qemu_is_qemu_binary(const char *path);

/* Read PT_INTERP from a host Elf64 executable, returning a malloc'd path or
 * NULL if static or unreadable. */
char *lr_host_elf_interp(const char *host_path);

#endif

/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>

#include "gptrace.h"

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 1
#define PTRACE_O_TRACEFORK (1 << 1)
#define PTRACE_O_TRACEEXEC (1 << 4)
#define PTRACE_O_TRACEEXIT (1 << 6)
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20)
#endif
#ifndef PTRACE_O_SUSPEND_SECCOMP
#define PTRACE_O_SUSPEND_SECCOMP (1 << 21)
#endif

static int g_ok = 0, g_fail = 0;

static void check(int cond, const char *name) {
  if (cond) {
    g_ok++;
  } else {
    g_fail++;
    fprintf(stderr, "FAIL: %s\n", name);
  }
}

int main(void) {
  lr_creds_t root, u1, u2;
  lr_creds_init(&root);
  lr_creds_init(&u1);
  lr_creds_init(&u2);
  lr_creds_start(&root, 0, 0);
  lr_creds_start(&u1, 1000, 1000);
  lr_creds_start(&u2, 1001, 1001);

  /* Credential checks (ptrace(2) PTRACE_MODE_ATTACH semantics). */
  check(lr_gptrace_check_cred(&root, &u1, 1) == 0, "root attaches dumpable user");
  check(lr_gptrace_check_cred(&root, &u1, 0) == 0, "root attaches non-dumpable user");
  check(lr_gptrace_check_cred(&u1, &u1, 1) == 0, "same user attaches dumpable self-uid");
  check(lr_gptrace_check_cred(&u1, &u1, 0) == -EPERM, "same user denied non-dumpable");
  check(lr_gptrace_check_cred(&u1, &u2, 1) == -EPERM, "different user denied");
  check(lr_gptrace_check_cred(NULL, &u1, 1) == -EPERM, "null caller denied");

  /* Differing effective uid must be rejected without CAP_SYS_PTRACE. */
  lr_creds_t u1e;
  lr_creds_init(&u1e);
  lr_creds_start(&u1e, 1000, 1000);
  u1e.uid.e = 1002;
  check(lr_gptrace_check_cred(&u1, &u1e, 1) == -EPERM, "euid mismatch denied");

  /* Syscall info payload sizes per Linux UAPI struct ptrace_syscall_info. */
  check(lr_gptrace_syscall_info_size(0) == 24, "syscall_info NONE size 24");
  check(lr_gptrace_syscall_info_size(1) == 80, "syscall_info ENTRY size 80");
  check(lr_gptrace_syscall_info_size(2) == 33, "syscall_info EXIT size 33");
  check(lr_gptrace_syscall_info_size(3) == 88, "syscall_info SECCOMP size 88");
  check(lr_gptrace_syscall_info_size(99) == 24, "syscall_info unknown op defaults to 24");

  /* Valid PTRACE_O_* bitmask validation. */
  check(lr_gptrace_valid_options(0) == 1, "options 0 valid");
  check(lr_gptrace_valid_options(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                                 PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT |
                                 PTRACE_O_EXITKILL | PTRACE_O_SUSPEND_SECCOMP) == 1,
        "known options valid");
  check(lr_gptrace_valid_options(1ul << 30) == 0, "unknown option bit rejected");

  /* Lifecycle / query defaults with no active tracees. */
  lr_gptrace_free_all();
  check(lr_gptrace_any() == 0, "no active gptrace initially");
  check(lr_gptrace_is_traced(NULL) == 0, "null not traced");
  check(lr_gptrace_is_stopped(NULL) == 0, "null not stopped");
  check(lr_gptrace_tracer_of(NULL) == 0, "null tracer pid 0");
  check(lr_gptrace_wants_syscall(NULL) == 0, "null does not want syscall");
  check(lr_gptrace_wants_singlestep(NULL) == 0, "null does not want singlestep");
  check(lr_gptrace_wait_busy(NULL) == 0, "null wait not busy");

  lr_creds_free(&u1e);
  lr_creds_free(&u2);
  lr_creds_free(&u1);
  lr_creds_free(&root);

  printf("test_gptrace: %d ok, %d fail\n", g_ok, g_fail);
  return g_fail ? 1 : 0;
}

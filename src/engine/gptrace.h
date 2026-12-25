/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef LEANROOT_GPTRACE_H
#define LEANROOT_GPTRACE_H

/* Virtual guest-side ptrace(2) state machine and wait4/waitid multiplexer.
 * Allows debuggers and syscall tracers (such as gdb and strace) to run inside
 * leanroot without colliding with leanroot's outer ptrace session. */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "arch.h"
#include "leanroot/core/creds.h"
#include "tracee.h"
#include "tracer.h"

/* Pure-logic helpers (also exercised directly by unit tests). */
int lr_gptrace_check_cred(const lr_creds_t *caller, const lr_creds_t *target,
                          int target_dumpable);
size_t lr_gptrace_syscall_info_size(uint8_t op);
int lr_gptrace_valid_options(unsigned long opts);

/* Query and lifecycle helpers. */
int lr_gptrace_any(void);
void lr_gptrace_free_all(void);
int lr_gptrace_is_traced(const lr_tracee_t *e);
int lr_gptrace_is_stopped(const lr_tracee_t *e);
pid_t lr_gptrace_tracer_of(const lr_tracee_t *e);
int lr_gptrace_wants_syscall(const lr_tracee_t *e);
int lr_gptrace_wants_singlestep(const lr_tracee_t *e);
int lr_gptrace_wait_busy(const lr_tracee_t *e);
int lr_gptrace_interrupt_pending(const lr_tracee_t *e);
int lr_gptrace_check_interrupt(lr_tracer_t *t, lr_tracee_t *e);

/* Event-loop hooks called from tracer.c. */
int lr_gptrace_wait_stop(lr_tracer_t *t, lr_tracee_t *e, int event, int sig);
int lr_gptrace_on_syscall_enter(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r);
int lr_gptrace_on_syscall_exit(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r);
void lr_gptrace_on_exec_event(lr_tracer_t *t, lr_tracee_t *e, lr_tracee_t *former);
int lr_gptrace_on_exec_ready(lr_tracer_t *t, lr_tracee_t *e);
int lr_gptrace_on_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child,
                       unsigned int event, unsigned long clone_flags,
                       int *out_hold_child);
void lr_gptrace_init_stop(lr_tracer_t *t, lr_tracee_t *e);
int lr_gptrace_on_exit_event(lr_tracer_t *t, lr_tracee_t *e);
void lr_gptrace_on_death(lr_tracer_t *t, lr_tracee_t *e, int host_status);
void lr_gptrace_tracer_gone(lr_tracer_t *t, pid_t dead_pid);
int lr_gptrace_on_signal(lr_tracer_t *t, lr_tracee_t *e, int event, int sig);

/* Syscall hooks called from syscalls.c. */
int lr_gptrace_do_ptrace(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending);
int lr_gptrace_do_wait(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r,
                       int is_waitid, long *pending, int *needs_exit);
void lr_gptrace_wait_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r);

#endif

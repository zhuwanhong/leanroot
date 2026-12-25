/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _GNU_SOURCE
#include "gptrace.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "pidns.h"
#include "ptrace.h"
#include "sysvipc.h"
#include "sysvshm.h"

/* Linux UAPI ptrace constants (include/uapi/linux/ptrace.h). */
#ifndef PTRACE_TRACEME
#define PTRACE_TRACEME 0
#endif
#ifndef PTRACE_PEEKTEXT
#define PTRACE_PEEKTEXT 1
#endif
#ifndef PTRACE_PEEKDATA
#define PTRACE_PEEKDATA 2
#endif
#ifndef PTRACE_PEEKUSER
#define PTRACE_PEEKUSER 3
#endif
#ifndef PTRACE_POKETEXT
#define PTRACE_POKETEXT 4
#endif
#ifndef PTRACE_POKEDATA
#define PTRACE_POKEDATA 5
#endif
#ifndef PTRACE_POKEUSER
#define PTRACE_POKEUSER 6
#endif
#ifndef PTRACE_CONT
#define PTRACE_CONT 7
#endif
#ifndef PTRACE_KILL
#define PTRACE_KILL 8
#endif
#ifndef PTRACE_SINGLESTEP
#define PTRACE_SINGLESTEP 9
#endif
#ifndef PTRACE_GETREGS
#define PTRACE_GETREGS 12
#endif
#ifndef PTRACE_SETREGS
#define PTRACE_SETREGS 13
#endif
#ifndef PTRACE_GETFPREGS
#define PTRACE_GETFPREGS 14
#endif
#ifndef PTRACE_SETFPREGS
#define PTRACE_SETFPREGS 15
#endif
#ifndef PTRACE_ATTACH
#define PTRACE_ATTACH 16
#endif
#ifndef PTRACE_DETACH
#define PTRACE_DETACH 17
#endif
#ifndef PTRACE_SYSCALL
#define PTRACE_SYSCALL 24
#endif
#ifndef PTRACE_SETOPTIONS
#define PTRACE_SETOPTIONS 0x4200
#endif
#ifndef PTRACE_GETEVENTMSG
#define PTRACE_GETEVENTMSG 0x4201
#endif
#ifndef PTRACE_GETSIGINFO
#define PTRACE_GETSIGINFO 0x4202
#endif
#ifndef PTRACE_SETSIGINFO
#define PTRACE_SETSIGINFO 0x4203
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#endif
#ifndef PTRACE_SETREGSET
#define PTRACE_SETREGSET 0x4205
#endif
#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#ifndef PTRACE_LISTEN
#define PTRACE_LISTEN 0x4208
#endif
#ifndef PTRACE_GETSIGMASK
#define PTRACE_GETSIGMASK 0x420a
#endif
#ifndef PTRACE_SETSIGMASK
#define PTRACE_SETSIGMASK 0x420b
#endif
#ifndef PTRACE_GET_SYSCALL_INFO
#define PTRACE_GET_SYSCALL_INFO 0x420e
#endif

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 1
#define PTRACE_O_TRACEFORK (1 << 1)
#define PTRACE_O_TRACEVFORK (1 << 2)
#define PTRACE_O_TRACECLONE (1 << 3)
#define PTRACE_O_TRACEEXEC (1 << 4)
#define PTRACE_O_TRACEVFORKDONE (1 << 5)
#define PTRACE_O_TRACEEXIT (1 << 6)
#define PTRACE_O_TRACESECCOMP (1 << 7)
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20)
#endif
#ifndef PTRACE_O_SUSPEND_SECCOMP
#define PTRACE_O_SUSPEND_SECCOMP (1 << 21)
#endif
#define LR_PTRACE_O_MASK                                                       \
  (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |          \
   PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEVFORKDONE |        \
   PTRACE_O_TRACEEXIT | PTRACE_O_TRACESECCOMP | PTRACE_O_EXITKILL |            \
   PTRACE_O_SUSPEND_SECCOMP)

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

#ifndef CLONE_PTRACE
#define CLONE_PTRACE 0x00002000ul
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000ul
#endif

#ifndef __WALL
#define __WALL 0x40000000
#endif
#ifndef __WCLONE
#define __WCLONE 0x80000000
#endif
#ifndef WNOWAIT
#define WNOWAIT 0x01000000
#endif
#ifndef WEXITED
#define WEXITED 4
#endif
#ifndef WSTOPPED
#define WSTOPPED 2
#endif
#ifndef WCONTINUED
#define WCONTINUED 8
#endif

#if defined(__aarch64__)
#define LR_GP_AUDIT_ARCH (183u | 0x80000000u | 0x40000000u)
#elif defined(__x86_64__)
#define LR_GP_AUDIT_ARCH (62u | 0x80000000u | 0x40000000u)
#elif defined(__riscv) && (__riscv_xlen == 64)
#define LR_GP_AUDIT_ARCH (243u | 0x80000000u | 0x40000000u)
#endif

#define LR_SC_INFO_NONE 0
#define LR_SC_INFO_ENTRY 1
#define LR_SC_INFO_EXIT 2
#define LR_SC_INFO_SECCOMP 3

#define RC_RESTARTNOHAND (-514)
#define GPW_POLL_MS 20

enum gp_state { GP_RUNNING = 0, GP_STOPPED = 1 };
enum gp_mode { GP_CONT = 0, GP_SYSCALL = 1, GP_SINGLESTEP = 2, GP_LISTEN = 3 };
enum gpw_state { GPW_IDLE = 0, GPW_NOOP = 1, GPW_ENTRY = 2, GPW_SLEEP = 3, GPW_RESTART = 4 };

typedef struct lr_gptrace lr_gptrace_t;
struct lr_gptrace {
  pid_t tracer_pid;
  pid_t tracer_tgid;
  pid_t real_parent_tgid;
  int seized;
  unsigned long options;
  int state;
  int resume_mode;
  int stop_status;
  int stop_reported;
  int has_siginfo;
  siginfo_t stop_siginfo;
  unsigned long eventmsg;
  int in_guest_syscall;
  int deferred_sys_enter;
  int pending_exec_exit;
  int interrupt_pending;
  int attach_stop_pending;
  int host_still_stopped;
  int last_stop_event;
  int last_stop_sig;
  uint8_t sc_op;
  uint64_t sc_ip;
  uint64_t sc_sp;
  uint64_t sc_nr;
  uint64_t sc_args[6];
  int64_t sc_rval;
  uint8_t sc_is_error;
  uint32_t sc_ret_data;
};

struct lr_gp_wait {
  int state;
  int is_waitid;
  int idtype;
  pid_t pid;
  int options;
  unsigned long status_addr;
  unsigned long info_addr;
  unsigned long rusage_addr;
  lr_regs_t orig;
  unsigned long ts_addr;
};

typedef struct gp_zombie {
  struct gp_zombie *next;
  pid_t pid;
  pid_t tgid;
  pid_t tracer_tgid;
  pid_t real_parent_tgid;
  int is_leader;
  int status;
  uint32_t uid;
  int from_sig;
} gp_zombie_t;

static int g_gp_count = 0;
static gp_zombie_t *g_zombies = NULL;

static pid_t tg_of(const lr_tracee_t *e) {
  if (!e) return 0;
  if (e->tgid > 0) return e->tgid;
  pid_t g = lr_tgid_of(e->pid);
  return g > 0 ? g : e->pid;
}

static pid_t read_proc_ppid(pid_t pid) {
  char path[64], line[256];
  snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  pid_t ppid = 0;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "PPid:", 5) == 0) {
      ppid = (pid_t)strtol(line + 5, NULL, 10);
      break;
    }
  }
  fclose(f);
  return ppid;
}

static pid_t read_proc_pgid(pid_t pid) {
  char path[64], buf[512];
  snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = '\0';
  char *rp = strrchr(buf, ')');
  if (!rp) return 0;
  char st = 0;
  int ppid = 0, pgrp = 0;
  if (sscanf(rp + 1, " %c %d %d", &st, &ppid, &pgrp) == 3) return (pid_t)pgrp;
  return 0;
}

/* ── Pure-logic helpers ──────────────────────────────────────────────────── */

int lr_gptrace_check_cred(const lr_creds_t *caller, const lr_creds_t *target,
                          int target_dumpable) {
  if (!caller || !target) return -EPERM;
  if (lr_creds_ns_capable(caller, target->ns, LR_CAP_SYS_PTRACE)) return 0;
  if (!target_dumpable) return -EPERM;
  if (caller->uid.r == target->uid.r && caller->uid.e == target->uid.e &&
      caller->uid.s == target->uid.s && caller->gid.r == target->gid.r &&
      caller->gid.e == target->gid.e && caller->gid.s == target->gid.s)
    return 0;
  return -EPERM;
}

size_t lr_gptrace_syscall_info_size(uint8_t op) {
  switch (op) {
    case LR_SC_INFO_ENTRY: return 80;
    case LR_SC_INFO_EXIT: return 33;
    case LR_SC_INFO_SECCOMP: return 88;
    default: return 24;
  }
}

int lr_gptrace_valid_options(unsigned long opts) {
  return (opts & ~(unsigned long)LR_PTRACE_O_MASK) == 0;
}

/* ── Queries & lifecycle ─────────────────────────────────────────────────── */

int lr_gptrace_any(void) { return g_gp_count > 0 || g_zombies != NULL; }

void lr_gptrace_free_all(void) {
  while (g_zombies) {
    gp_zombie_t *z = g_zombies;
    g_zombies = z->next;
    free(z);
  }
  g_gp_count = 0;
}

int lr_gptrace_is_traced(const lr_tracee_t *e) { return e && e->gp != NULL; }

int lr_gptrace_is_stopped(const lr_tracee_t *e) {
  return e && e->gp && e->gp->state == GP_STOPPED;
}

pid_t lr_gptrace_tracer_of(const lr_tracee_t *e) {
  return (e && e->gp) ? e->gp->tracer_tgid : 0;
}

int lr_gptrace_wants_syscall(const lr_tracee_t *e) {
  return e && e->gp && e->gp->resume_mode == GP_SYSCALL &&
         !e->in_loader && !e->prelude && !lr_sysvshm_busy(e) &&
         !lr_sysvipc_busy(e);
}

int lr_gptrace_wants_singlestep(const lr_tracee_t *e) {
  return e && e->gp && e->gp->resume_mode == GP_SINGLESTEP &&
         !e->in_loader && !e->prelude && !lr_sysvshm_busy(e) &&
         !lr_sysvipc_busy(e);
}

int lr_gptrace_wait_busy(const lr_tracee_t *e) {
  return e && e->gp_wait && e->gp_wait->state != GPW_IDLE;
}

static lr_gptrace_t *gp_alloc(lr_tracee_t *target, pid_t tracer_pid,
                              pid_t tracer_tgid, pid_t real_parent_tgid,
                              int seized, unsigned long opts) {
  lr_gptrace_t *gp = calloc(1, sizeof *gp);
  if (!gp) return NULL;
  gp->tracer_pid = tracer_pid;
  gp->tracer_tgid = tracer_tgid;
  gp->real_parent_tgid = real_parent_tgid;
  gp->seized = seized;
  gp->options = opts;
  gp->state = GP_RUNNING;
  gp->resume_mode = GP_CONT;
  gp->stop_reported = 1;
  gp->sc_op = LR_SC_INFO_NONE;
  target->gp = gp;
  g_gp_count++;
  return gp;
}

static void gp_detach_struct(lr_tracee_t *target) {
  if (!target || !target->gp) return;
  free(target->gp);
  target->gp = NULL;
  if (g_gp_count > 0) g_gp_count--;
}

static void wake_tracer(lr_tracer_t *t, pid_t tracer_tgid) {
  if (tracer_tgid <= 0) return;
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
    if (q->exited || tg_of(q) != tracer_tgid) continue;
    if (q->gp_wait && (q->gp_wait->state == GPW_SLEEP || q->gp_wait->state == GPW_RESTART)) {
      if (t->seized && !q->stopped) ptrace(PTRACE_INTERRUPT, q->pid, NULL, NULL);
    }
  }
  kill(tracer_tgid, SIGCHLD);
}

static void gp_set_stop(lr_tracer_t *t, lr_tracee_t *e, int status,
                        int event, int sig, int has_si, const siginfo_t *si) {
  lr_gptrace_t *gp = e->gp;
  if (!gp) return;
  gp->state = GP_STOPPED;
  gp->stop_status = status;
  gp->stop_reported = 0;
  gp->last_stop_event = event;
  gp->last_stop_sig = sig;
  if (has_si && si) {
    gp->has_siginfo = 1;
    gp->stop_siginfo = *si;
  } else {
    gp->has_siginfo = 0;
    memset(&gp->stop_siginfo, 0, sizeof gp->stop_siginfo);
  }
  wake_tracer(t, gp->tracer_tgid);
}

static void capture_regs_sc(lr_gptrace_t *gp, const lr_regs_t *r, uint8_t op,
                            int has_exit, long rc) {
  gp->sc_op = op;
  gp->sc_ip = lr_ip(r);
  gp->sc_sp = lr_sp(r);
  if (op == LR_SC_INFO_ENTRY || op == LR_SC_INFO_SECCOMP) {
    gp->sc_nr = lr_syscall(r);
    for (int i = 0; i < 6; i++) gp->sc_args[i] = lr_arg(r, i);
  }
  if (has_exit) {
    gp->sc_rval = (int64_t)rc;
    gp->sc_is_error = ((unsigned long)rc >= (unsigned long)-4095UL) ? 1 : 0;
  }
}

/* ── Event-loop hooks ────────────────────────────────────────────────────── */

int lr_gptrace_on_syscall_enter(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r) {
  lr_gptrace_t *gp = e ? e->gp : NULL;
  if (!gp || gp->resume_mode != GP_SYSCALL) return 0;
  if (e->in_loader || e->prelude || lr_sysvshm_busy(e) || lr_sysvipc_busy(e)) return 0;
  gp->in_guest_syscall = 1;
  gp->deferred_sys_enter = 1;
  gp->eventmsg = 0;
  capture_regs_sc(gp, r, LR_SC_INFO_ENTRY, 0, 0);
  int stsig = (gp->options & PTRACE_O_TRACESYSGOOD) ? (SIGTRAP | 0x80) : SIGTRAP;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  si.si_signo = SIGTRAP;
  si.si_code = 0;
  si.si_pid = e->pid;
  gp_set_stop(t, e, (stsig << 8) | 0x7f, 0, stsig, 1, &si);
  return 1;
}

int lr_gptrace_on_syscall_exit(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r) {
  lr_gptrace_t *gp = e ? e->gp : NULL;
  if (!gp) return 0;
  if (e->in_loader || e->prelude) return 0;
  gp->deferred_sys_enter = 0;
  if (!gp->in_guest_syscall) return 0;
  gp->in_guest_syscall = 0;
  if (gp->resume_mode != GP_SYSCALL) return 0;
  long rc = lr_ret(r);
  capture_regs_sc(gp, r, LR_SC_INFO_EXIT, 1, rc);
  int stsig = (gp->options & PTRACE_O_TRACESYSGOOD) ? (SIGTRAP | 0x80) : SIGTRAP;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  si.si_signo = SIGTRAP;
  si.si_code = 0;
  si.si_pid = e->pid;
  gp_set_stop(t, e, (stsig << 8) | 0x7f, 0, stsig, 1, &si);
  return 1;
}

void lr_gptrace_on_exec_event(lr_tracer_t *t, lr_tracee_t *e, lr_tracee_t *former) {
  (void)t;
  if (former && former != e && former->gp) {
    if (e->gp) gp_detach_struct(e);
    e->gp = former->gp;
    former->gp = NULL;
    e->gp->eventmsg = (unsigned long)former->pid;
  } else if (e->gp) {
    e->gp->eventmsg = (unsigned long)e->pid;
  }
  if (e->gp) e->gp_enter_exec = 1;
}

int lr_gptrace_on_exec_ready(lr_tracer_t *t, lr_tracee_t *e) {
  e->gp_enter_exec = 0;
  lr_gptrace_t *gp = e->gp;
  if (!gp) return 0;

  /* Rewrite registers to exact post-execve entry state before stopping. */
  lr_regs_t r;
  memset(&r, 0, sizeof r);
  if (lr_getregs(e->pid, &r) == 0 && e->guest_entry && e->guest_sp) {
#if defined(LEANROOT_X86_64)
    r.rip = e->guest_entry;
    r.rsp = e->guest_sp;
    r.rax = 0;
    r.rdx = 0;
    r.orig_rax = __NR_execve;
#elif defined(LEANROOT_AARCH64)
    r.pc = e->guest_entry;
    r.sp = e->guest_sp;
    r.regs[0] = 0;
#elif defined(LEANROOT_RISCV64)
    r.pc = e->guest_entry;
    r.sp = e->guest_sp;
    r.a0 = 0;
#endif
    lr_setregs(e->pid, &r);
  }
  gp->deferred_sys_enter = 0;
  gp->sc_op = LR_SC_INFO_NONE;
  gp->sc_ip = lr_ip(&r);
  gp->sc_sp = lr_sp(&r);
  gp->pending_exec_exit = gp->in_guest_syscall ? 1 : 0;
  gp->in_guest_syscall = 0;
  if (gp->options & PTRACE_O_TRACEEXEC) {
    gp_set_stop(t, e, (PTRACE_EVENT_EXEC << 16) | (SIGTRAP << 8) | 0x7f,
                PTRACE_EVENT_EXEC, SIGTRAP, 0, NULL);
    return 1;
  }
  siginfo_t si;
  memset(&si, 0, sizeof si);
  si.si_signo = SIGTRAP;
  si.si_code = 0;
  si.si_pid = e->pid;
  gp_set_stop(t, e, (SIGTRAP << 8) | 0x7f, 0, SIGTRAP, 1, &si);
  return 1;
}

int lr_gptrace_on_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child,
                       unsigned int event, unsigned long clone_flags,
                       int *out_hold_child) {
  if (out_hold_child) *out_hold_child = 0;
  if (!parent || !parent->gp || !child) return 0;
  lr_gptrace_t *pgp = parent->gp;
  unsigned long want = 0;
  if (event == PTRACE_EVENT_FORK) want = PTRACE_O_TRACEFORK;
  else if (event == PTRACE_EVENT_VFORK) want = PTRACE_O_TRACEVFORK;
  else if (event == PTRACE_EVENT_CLONE) want = PTRACE_O_TRACECLONE;

  int trace_child = ((pgp->options & want) != 0) ||
                    (event == PTRACE_EVENT_CLONE && (clone_flags & CLONE_PTRACE));
  if (trace_child) {
    pid_t rparent = (event == PTRACE_EVENT_CLONE && (clone_flags & CLONE_THREAD))
                        ? pgp->real_parent_tgid
                        : tg_of(parent);
    lr_gptrace_t *cgp = gp_alloc(child, pgp->tracer_pid, pgp->tracer_tgid,
                                 rparent, pgp->seized, pgp->options);
    if (cgp && out_hold_child) *out_hold_child = 1;
  }
  if (pgp->options & want) {
    pgp->eventmsg = (unsigned long)child->pid;
    pgp->sc_op = LR_SC_INFO_NONE;
    gp_set_stop(t, parent, ((int)event << 16) | (SIGTRAP << 8) | 0x7f,
                (int)event, SIGTRAP, 0, NULL);
    return 1;
  }
  return 0;
}

void lr_gptrace_init_stop(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e || !e->gp) return;
  lr_gptrace_t *gp = e->gp;
  lr_regs_t r;
  memset(&r, 0, sizeof r);
  if (lr_getregs(e->pid, &r) == 0) {
    gp->sc_ip = lr_ip(&r);
    gp->sc_sp = lr_sp(&r);
  }
  gp->sc_op = LR_SC_INFO_NONE;
  if (gp->seized) {
    gp_set_stop(t, e, (PTRACE_EVENT_STOP << 16) | (SIGTRAP << 8) | 0x7f,
                PTRACE_EVENT_STOP, SIGTRAP, 0, NULL);
  } else {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = SIGSTOP;
    si.si_code = SI_USER;
    si.si_pid = gp->tracer_pid;
    gp_set_stop(t, e, (SIGSTOP << 8) | 0x7f, 0, SIGSTOP, 1, &si);
  }
}

int lr_gptrace_on_exit_event(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e || !e->gp || !(e->gp->options & PTRACE_O_TRACEEXIT)) return 0;
  unsigned long msg = 0;
  ptrace(PTRACE_GETEVENTMSG, e->pid, NULL, &msg);
  e->gp->eventmsg = msg;
  e->gp->sc_op = LR_SC_INFO_NONE;
  gp_set_stop(t, e, (PTRACE_EVENT_EXIT << 16) | (SIGTRAP << 8) | 0x7f,
              PTRACE_EVENT_EXIT, SIGTRAP, 0, NULL);
  return 1;
}

void lr_gptrace_on_death(lr_tracer_t *t, lr_tracee_t *e, int host_status) {
  if (!e || !e->gp) return;
  lr_gptrace_t *gp = e->gp;
  gp_zombie_t *z = calloc(1, sizeof *z);
  if (z) {
    z->pid = e->pid;
    z->tgid = tg_of(e);
    z->tracer_tgid = gp->tracer_tgid;
    z->real_parent_tgid = gp->real_parent_tgid;
    z->is_leader = (z->pid == z->tgid);
    z->status = host_status;
    z->uid = t->cli->fake_root ? e->cred.uid.r : (uint32_t)getuid();
    z->from_sig = WIFSIGNALED(host_status);
    z->next = g_zombies;
    g_zombies = z;
  }
  pid_t ttg = gp->tracer_tgid;
  gp_detach_struct(e);
  wake_tracer(t, ttg);
}

void lr_gptrace_tracer_gone(lr_tracer_t *t, pid_t dead_pid) {
  /* Drop unconsumed zombies belonging to this dead tracer. */
  gp_zombie_t **zp = &g_zombies;
  while (*zp) {
    if ((*zp)->tracer_tgid == dead_pid) {
      gp_zombie_t *d = *zp;
      *zp = d->next;
      free(d);
    } else {
      zp = &(*zp)->next;
    }
  }
  /* Handle any still-traced tracees (EXITKILL or detach & resume). */
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
    if (!q->gp || q->exited) continue;
    if (q->gp->tracer_pid != dead_pid && q->gp->tracer_tgid != dead_pid) continue;
    int kill_it = (q->gp->options & PTRACE_O_EXITKILL) != 0;
    int was_stopped = (q->gp->state == GP_STOPPED);
    gp_detach_struct(q);
    if (kill_it) {
      kill(q->pid, SIGKILL);
      if (was_stopped) lr_tracer_resume(t, q);
    } else if (was_stopped) {
      lr_tracer_resume(t, q);
    }
  }
}

int lr_gptrace_on_signal(lr_tracer_t *t, lr_tracee_t *e, int event, int sig) {
  lr_gptrace_t *gp = e ? e->gp : NULL;
  if (!gp) return 0;

  if (event == PTRACE_EVENT_STOP) {
    if (gp->interrupt_pending ||
        sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
      gp->interrupt_pending = 0;
      gp->sc_op = LR_SC_INFO_NONE;
      lr_regs_t r;
      if (lr_getregs(e->pid, &r) == 0) {
        gp->sc_ip = lr_ip(&r);
        gp->sc_sp = lr_sp(&r);
      }
      gp_set_stop(t, e, (PTRACE_EVENT_STOP << 16) | (sig << 8) | 0x7f,
                  PTRACE_EVENT_STOP, sig, 0, NULL);
      return 1;
    }
    return 0;
  }

  if (event != 0 || sig <= 0 || sig == (SIGTRAP | 0x80)) return 0;

  /* During loader/internal injection, let leanroot handle stops transparently. */
  if (e->in_loader || e->prelude || lr_sysvshm_busy(e) || lr_sysvipc_busy(e))
    return 0;

  gp->attach_stop_pending = 0;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  int have_si = (ptrace(PTRACE_GETSIGINFO, e->pid, NULL, &si) == 0);
  gp->sc_op = LR_SC_INFO_NONE;
  lr_regs_t r;
  if (lr_getregs(e->pid, &r) == 0) {
    gp->sc_ip = lr_ip(&r);
    gp->sc_sp = lr_sp(&r);
  }
  gp_set_stop(t, e, (sig << 8) | 0x7f, 0, sig, have_si, &si);
  return 1;
}

int lr_gptrace_interrupt_pending(const lr_tracee_t *e) {
  return e && e->gp && e->gp->interrupt_pending;
}

int lr_gptrace_check_interrupt(lr_tracer_t *t, lr_tracee_t *e) {
  lr_gptrace_t *gp = e ? e->gp : NULL;
  if (!gp || !gp->interrupt_pending) return 0;
  if (e->in_loader || e->prelude || lr_sysvshm_busy(e) || lr_sysvipc_busy(e))
    return 0;
  gp->interrupt_pending = 0;
  gp->sc_op = LR_SC_INFO_NONE;
  lr_regs_t r;
  memset(&r, 0, sizeof r);
  if (lr_getregs(e->pid, &r) == 0) {
    gp->sc_ip = lr_ip(&r);
    gp->sc_sp = lr_sp(&r);
  }
  gp_set_stop(t, e, (PTRACE_EVENT_STOP << 16) | (SIGTRAP << 8) | 0x7f,
              PTRACE_EVENT_STOP, SIGTRAP, 0, NULL);
  return 1;
}

/* ── ptrace(2) syscall emulation ─────────────────────────────────────────── */

static lr_tracee_t *find_target(lr_tracer_t *t, lr_tracee_t *caller, pid_t gpid) {
  pid_t h = (caller->pidns && t->cli->fake_root) ? lr_pidns_v2h(caller->pidns, (int)gpid) : gpid;
  if (h <= 0) return NULL;
  lr_tracee_t *e = lr_tracee_find(&t->tracees, h);
  return (e && !e->exited) ? e : NULL;
}

static long resume_target(lr_tracer_t *t, lr_tracee_t *target, int mode, int sig) {
  lr_gptrace_t *gp = target->gp;
  if (!gp || gp->state != GP_STOPPED) return -ESRCH;
  if (sig < 0 || sig > 64) return -EIO;
  if (mode == GP_LISTEN && (!gp->seized || gp->last_stop_event != PTRACE_EVENT_STOP))
    return -EIO;

  gp->resume_mode = mode;
  gp->state = GP_RUNNING;
  gp->stop_reported = 1;
  gp->host_still_stopped = 0;
  target->stopped = 0;

  if (gp->pending_exec_exit) {
    gp->pending_exec_exit = 0;
    if (mode == GP_SYSCALL) {
      lr_regs_t r;
      memset(&r, 0, sizeof r);
      lr_getregs(target->pid, &r);
      capture_regs_sc(gp, &r, LR_SC_INFO_EXIT, 1, 0);
      int stsig = (gp->options & PTRACE_O_TRACESYSGOOD) ? (SIGTRAP | 0x80) : SIGTRAP;
      siginfo_t si;
      memset(&si, 0, sizeof si);
      si.si_signo = SIGTRAP;
      si.si_pid = target->pid;
      gp_set_stop(t, target, (stsig << 8) | 0x7f, 0, stsig, 1, &si);
      return 0;
    }
  }

  if (gp->deferred_sys_enter) {
    gp->deferred_sys_enter = 0;
    lr_syscalls_set_current(t, target);
    lr_tracee_scratch_begin(target);
    int needs_exit = lr_syscall_enter(t, target);
    lr_tracee_scratch_end(target);
    (void)needs_exit;
    if (target->fx_parked) {
      target->fx_needs_exit = 1;
      target->fx_seccomp = 0;
      lr_pidns_fx_now(t, target);
      return 0;
    }
    target->in_syscall = 1;
    lr_invalidate_read_cache();
    if (ptrace(PTRACE_SYSCALL, target->pid, NULL, (void *)(long)sig) != 0)
      return -errno;
    return 0;
  }

  int deliver = sig;
  if (gp->last_stop_event == PTRACE_EVENT_STOP ||
      gp->last_stop_event == PTRACE_EVENT_FORK ||
      gp->last_stop_event == PTRACE_EVENT_VFORK ||
      gp->last_stop_event == PTRACE_EVENT_CLONE ||
      gp->last_stop_event == PTRACE_EVENT_EXEC ||
      gp->last_stop_event == PTRACE_EVENT_EXIT) {
    deliver = 0;
  }

  lr_invalidate_read_cache();
  if (mode == GP_LISTEN) {
    gp->host_still_stopped = (!t->seized || ptrace(PTRACE_LISTEN, target->pid, NULL, NULL) != 0) ? 1 : 0;
    return 0;
  }
  int req = PTRACE_CONT;
  if (mode == GP_SINGLESTEP && !target->in_loader && !target->prelude && !target->in_syscall)
    req = PTRACE_SINGLESTEP;
  else if (!t->seccomp_on || mode == GP_SYSCALL || target->in_syscall ||
           target->trace_all || target->sys_stop_next)
    req = PTRACE_SYSCALL;
  if (ptrace(req, target->pid, NULL, (void *)(long)deliver) != 0) return -errno;
  return 0;
}

static long do_ptrace_inner(lr_tracer_t *t, lr_tracee_t *caller, const lr_regs_t *r) {
  const long req = (long)lr_arg(r, 0);
  const pid_t gpid = (pid_t)(int)lr_arg(r, 1);
  const unsigned long addr = lr_arg(r, 2);
  const unsigned long data = lr_arg(r, 3);
  const pid_t ctg = tg_of(caller);

  if (req == PTRACE_TRACEME) {
    if (caller->gp) return -EPERM;
    pid_t ppid = read_proc_ppid(caller->pid);
    if (ppid <= 0) return -EPERM;
    lr_tracee_t *parent = lr_tracee_find(&t->tracees, ppid);
    if (!parent || parent->exited) return -EPERM;
    if (!gp_alloc(caller, ppid, tg_of(parent), tg_of(parent), 0, 0)) return -ENOMEM;
    return 0;
  }

  lr_tracee_t *target = find_target(t, caller, gpid);
  if (!target) return -ESRCH;

  if (req == PTRACE_ATTACH || req == PTRACE_SEIZE) {
    if (target == caller || tg_of(target) == ctg) return -EPERM;
    if (target->gp) return -EPERM;
    int perm = lr_gptrace_check_cred(&caller->cred, &target->cred, target->dumpable);
    if (perm != 0) return perm;
    if (req == PTRACE_SEIZE) {
      if (addr != 0) return -EIO;
      if (!lr_gptrace_valid_options(data)) return -EINVAL;
      if (!gp_alloc(target, caller->pid, ctg, read_proc_ppid(target->pid), 1, data))
        return -ENOMEM;
      return 0;
    }
    lr_gptrace_t *gp = gp_alloc(target, caller->pid, ctg, read_proc_ppid(target->pid), 0, 0);
    if (!gp) return -ENOMEM;
    gp->attach_stop_pending = 1;
    if (target->stopped) {
      target->stopped = 0;
      siginfo_t si;
      memset(&si, 0, sizeof si);
      si.si_signo = SIGSTOP;
      si.si_code = SI_USER;
      si.si_pid = caller->pid;
      gp_set_stop(t, target, (SIGSTOP << 8) | 0x7f, 0, SIGSTOP, 1, &si);
    } else {
      syscall(SYS_tgkill, tg_of(target), target->pid, SIGSTOP);
    }
    return 0;
  }

  lr_gptrace_t *gp = target->gp;
  if (!gp || gp->tracer_tgid != ctg) return -ESRCH;

  switch (req) {
    case PTRACE_INTERRUPT:
      if (!gp->seized) return -EIO;
      if (gp->state == GP_STOPPED || gp->host_still_stopped) {
        gp->host_still_stopped = 0;
        gp_set_stop(t, target, (PTRACE_EVENT_STOP << 16) | (SIGTRAP << 8) | 0x7f,
                    PTRACE_EVENT_STOP, SIGTRAP, 0, NULL);
        return 0;
      }
      gp->interrupt_pending = 1;
      if (t->seized) ptrace(PTRACE_INTERRUPT, target->pid, NULL, NULL);
      return 0;

    case PTRACE_LISTEN:
      return resume_target(t, target, GP_LISTEN, 0);

    case PTRACE_CONT:
      return resume_target(t, target, GP_CONT, (int)data);

    case PTRACE_SYSCALL:
      return resume_target(t, target, GP_SYSCALL, (int)data);

    case PTRACE_SINGLESTEP:
      return resume_target(t, target, GP_SINGLESTEP, (int)data);

    case PTRACE_DETACH: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      int sig = (int)data;
      if (sig < 0 || sig > 64) return -EIO;
      int def_ent = gp->deferred_sys_enter;
      gp_detach_struct(target);
      if (def_ent) {
        lr_syscalls_set_current(t, target);
        lr_tracee_scratch_begin(target);
        int needs_exit = lr_syscall_enter(t, target);
        lr_tracee_scratch_end(target);
        if (target->fx_parked) {
          target->fx_needs_exit = needs_exit;
          target->fx_seccomp = 0;
          lr_pidns_fx_now(t, target);
          return 0;
        }
        target->in_syscall = needs_exit ? 1 : 0;
      }
      lr_invalidate_read_cache();
      if (target->in_syscall || (t->seized == 0) || !t->seccomp_on || target->trace_all || target->sys_stop_next)
        ptrace(PTRACE_SYSCALL, target->pid, NULL, (void *)(long)sig);
      else
        ptrace(PTRACE_CONT, target->pid, NULL, (void *)(long)sig);
      return 0;
    }

    case PTRACE_KILL:
      if (gp->state == GP_STOPPED) return resume_target(t, target, GP_CONT, SIGKILL);
      kill(target->pid, SIGKILL);
      return 0;

    case PTRACE_SETOPTIONS:
      if (gp->state != GP_STOPPED) return -ESRCH;
      if (!lr_gptrace_valid_options(data)) return -EINVAL;
      gp->options = data;
      return 0;

    case PTRACE_GETEVENTMSG: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      unsigned long val = gp->eventmsg;
      if (caller->pidns && t->cli->fake_root &&
          (gp->last_stop_event == PTRACE_EVENT_FORK ||
           gp->last_stop_event == PTRACE_EVENT_VFORK ||
           gp->last_stop_event == PTRACE_EVENT_CLONE ||
           gp->last_stop_event == PTRACE_EVENT_EXEC)) {
        int vp = lr_pidns_h2v(caller->pidns, (pid_t)val);
        if (vp > 0) val = (unsigned long)vp;
      }
      if (lr_write_mem(caller->pid, data, &val, sizeof val) != 0) return -EFAULT;
      return 0;
    }

    case PTRACE_PEEKTEXT:
    case PTRACE_PEEKDATA: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      errno = 0;
      long word = ptrace(PTRACE_PEEKDATA, target->pid, (void *)addr, NULL);
      if (errno) return -errno;
      if (lr_write_mem(caller->pid, data, &word, sizeof word) != 0) return -EFAULT;
      return 0;
    }

    case PTRACE_POKETEXT:
    case PTRACE_POKEDATA: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      if (ptrace(PTRACE_POKEDATA, target->pid, (void *)addr, (void *)data) != 0)
        return -errno;
      lr_invalidate_read_cache();
      return 0;
    }

    case PTRACE_PEEKUSER: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      errno = 0;
      long word = ptrace(PTRACE_PEEKUSER, target->pid, (void *)addr, NULL);
      if (errno) return -errno;
      if (lr_write_mem(caller->pid, data, &word, sizeof word) != 0) return -EFAULT;
      return 0;
    }

    case PTRACE_POKEUSER: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      if (ptrace(PTRACE_POKEUSER, target->pid, (void *)addr, (void *)data) != 0)
        return -errno;
      return 0;
    }

    case PTRACE_GETREGS: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      lr_regs_t tr;
      memset(&tr, 0, sizeof tr);
      if (lr_getregs(target->pid, &tr) != 0) return -errno;
      if (lr_write_mem(caller->pid, data, &tr, sizeof tr) != 0) return -EFAULT;
      return 0;
    }

    case PTRACE_SETREGS: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      lr_regs_t tr;
      if (lr_read_mem(caller->pid, data, &tr, sizeof tr) != 0) return -EFAULT;
      if (lr_setregs(target->pid, &tr) != 0) return -errno;
      return 0;
    }

    case PTRACE_GETFPREGS: {
      if (gp->state != GP_STOPPED) return -ESRCH;
#if defined(LEANROOT_X86_64)
      unsigned char buf[512];
      memset(buf, 0, sizeof buf);
      if (ptrace(PTRACE_GETFPREGS, target->pid, NULL, buf) != 0) return -errno;
      if (lr_write_mem(caller->pid, data, buf, sizeof buf) != 0) return -EFAULT;
      return 0;
#else
      return -EIO;
#endif
    }

    case PTRACE_SETFPREGS: {
      if (gp->state != GP_STOPPED) return -ESRCH;
#if defined(LEANROOT_X86_64)
      unsigned char buf[512];
      if (lr_read_mem(caller->pid, data, buf, sizeof buf) != 0) return -EFAULT;
      if (ptrace(PTRACE_SETFPREGS, target->pid, NULL, buf) != 0) return -errno;
      return 0;
#else
      return -EIO;
#endif
    }

    case PTRACE_GETREGSET:
    case PTRACE_SETREGSET: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      struct iovec uiov;
      if (lr_read_mem(caller->pid, data, &uiov, sizeof uiov) != 0) return -EFAULT;
      if (uiov.iov_len > 65536) return -EINVAL;
      void *buf = malloc(uiov.iov_len ? uiov.iov_len : 1);
      if (!buf) return -ENOMEM;
      if (req == PTRACE_SETREGSET && uiov.iov_len > 0) {
        if (lr_read_mem(caller->pid, (unsigned long)uiov.iov_base, buf, uiov.iov_len) != 0) {
          free(buf);
          return -EFAULT;
        }
      }
      struct iovec liov = { buf, uiov.iov_len };
      long prc = (req == PTRACE_GETREGSET)
                     ? ptrace(PTRACE_GETREGSET, target->pid, (void *)addr, &liov)
                     : ptrace(PTRACE_SETREGSET, target->pid, (void *)addr, &liov);
      if (prc != 0) {
        int e = -errno;
        free(buf);
        return e;
      }
      if (req == PTRACE_GETREGSET && liov.iov_len > 0) {
        if (lr_write_mem(caller->pid, (unsigned long)uiov.iov_base, buf, liov.iov_len) != 0) {
          free(buf);
          return -EFAULT;
        }
      }
      free(buf);
      uiov.iov_len = liov.iov_len;
      if (lr_write_mem(caller->pid, data, &uiov, sizeof uiov) != 0) return -EFAULT;
      return 0;
    }

    case PTRACE_GETSIGINFO:
      if (gp->state != GP_STOPPED) return -ESRCH;
      if (!gp->has_siginfo) return -EINVAL;
      if (lr_write_mem(caller->pid, data, &gp->stop_siginfo, sizeof gp->stop_siginfo) != 0)
        return -EFAULT;
      return 0;

    case PTRACE_SETSIGINFO: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      siginfo_t si;
      if (lr_read_mem(caller->pid, data, &si, sizeof si) != 0) return -EFAULT;
      gp->stop_siginfo = si;
      gp->has_siginfo = 1;
      return 0;
    }

    case PTRACE_GETSIGMASK: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      uint64_t mask = 0;
      if (addr != sizeof mask) return -EINVAL;
      if (ptrace(PTRACE_GETSIGMASK, target->pid, (void *)addr, &mask) != 0) return -errno;
      if (lr_write_mem(caller->pid, data, &mask, sizeof mask) != 0) return -EFAULT;
      return 0;
    }

    case PTRACE_SETSIGMASK: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      uint64_t mask = 0;
      if (addr != sizeof mask) return -EINVAL;
      if (lr_read_mem(caller->pid, data, &mask, sizeof mask) != 0) return -EFAULT;
      if (ptrace(PTRACE_SETSIGMASK, target->pid, (void *)addr, &mask) != 0) return -errno;
      return 0;
    }

    case PTRACE_GET_SYSCALL_INFO: {
      if (gp->state != GP_STOPPED) return -ESRCH;
      uint8_t buf[88];
      memset(buf, 0, sizeof buf);
      size_t full = lr_gptrace_syscall_info_size(gp->sc_op);
      uint32_t arch = LR_GP_AUDIT_ARCH;
      buf[0] = gp->sc_op;
      memcpy(buf + 4, &arch, 4);
      memcpy(buf + 8, &gp->sc_ip, 8);
      memcpy(buf + 16, &gp->sc_sp, 8);
      if (gp->sc_op == LR_SC_INFO_ENTRY) {
        memcpy(buf + 24, &gp->sc_nr, 8);
        memcpy(buf + 32, gp->sc_args, sizeof gp->sc_args);
      } else if (gp->sc_op == LR_SC_INFO_EXIT) {
        memcpy(buf + 24, &gp->sc_rval, 8);
        buf[32] = gp->sc_is_error;
      } else if (gp->sc_op == LR_SC_INFO_SECCOMP) {
        memcpy(buf + 24, &gp->sc_nr, 8);
        memcpy(buf + 32, gp->sc_args, sizeof gp->sc_args);
        memcpy(buf + 80, &gp->sc_ret_data, 4);
      }
      size_t cp = addr < full ? (size_t)addr : full;
      if (cp > 0 && lr_write_mem(caller->pid, data, buf, cp) != 0) return -EFAULT;
      return (long)full;
    }

    default:
      return -EIO;
  }
}

int lr_gptrace_do_ptrace(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending) {
  long rc = do_ptrace_inner(t, e, r);
  lr_syscalls_set_current(t, e);
  *pending = rc;
  lr_set_syscall(r, __NR_getpid);
  lr_setregs(e->pid, r);
  return 1;
}

/* ── wait4 / waitid multiplexing ─────────────────────────────────────────── */

static int caller_has_guest_targets(lr_tracer_t *t, pid_t ctg) {
  for (gp_zombie_t *z = g_zombies; z; z = z->next)
    if (z->tracer_tgid == ctg) return 1;
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next)
    if (q->gp && !q->exited && q->gp->tracer_tgid == ctg)
      return 1;
  return 0;
}

static int pid_matches_filter(pid_t target_pid, pid_t caller_pid,
                              int is_waitid, int idtype, pid_t want_pid) {
  if (is_waitid) {
    if (idtype == P_ALL) return 1;
    if (idtype == P_PID) return target_pid == want_pid;
    if (idtype == P_PGID) return read_proc_pgid(target_pid) == want_pid;
    return 0;
  }
  if (want_pid == -1) return 1;
  if (want_pid > 0) return target_pid == want_pid;
  if (want_pid == 0) return read_proc_pgid(target_pid) == read_proc_pgid(caller_pid);
  return read_proc_pgid(target_pid) == -want_pid;
}

static int wait_wants_stop(int is_waitid, int options) {
  return is_waitid ? ((options & WSTOPPED) != 0) : 1;
}

static int wait_wants_exit(int is_waitid, int options) {
  return is_waitid ? ((options & WEXITED) != 0) : 1;
}

static int has_ready_wait(lr_tracer_t *t, lr_tracee_t *caller, const struct lr_gp_wait *w) {
  pid_t ctg = tg_of(caller);
  if (wait_wants_stop(w->is_waitid, w->options)) {
    for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
      lr_gptrace_t *gp = q->gp;
      if (!gp || q->exited || gp->tracer_tgid != ctg) continue;
      if (gp->state != GP_STOPPED || gp->stop_reported) continue;
      if (pid_matches_filter(q->pid, caller->pid, w->is_waitid, w->idtype, w->pid))
        return 1;
    }
  }
  if (wait_wants_exit(w->is_waitid, w->options)) {
    for (gp_zombie_t *z = g_zombies; z; z = z->next) {
      if (z->tracer_tgid != ctg) continue;
      if (pid_matches_filter(z->pid, caller->pid, w->is_waitid, w->idtype, w->pid))
        return 1;
    }
  }
  return 0;
}

static int fill_wait_result(lr_tracer_t *t, lr_tracee_t *caller, int is_waitid,
                            unsigned long status_addr, unsigned long info_addr,
                            unsigned long rusage_addr, pid_t hpid, int status,
                            uint32_t uid, int is_exit, long *out_rc) {
  pid_t gpid = (caller->pidns && t->cli->fake_root) ? lr_pidns_h2v(caller->pidns, hpid) : hpid;
  if (gpid <= 0) gpid = hpid;
  if (rusage_addr) {
    unsigned char z[144];
    memset(z, 0, sizeof z);
    if (lr_write_mem(caller->pid, rusage_addr, z, sizeof z) != 0) {
      *out_rc = -EFAULT;
      return 1;
    }
  }
  if (is_waitid) {
    if (info_addr) {
      siginfo_t si;
      memset(&si, 0, sizeof si);
      si.si_signo = SIGCHLD;
      si.si_pid = gpid;
      si.si_uid = uid;
      if (is_exit) {
        if (WIFEXITED(status)) {
          si.si_code = CLD_EXITED;
          si.si_status = WEXITSTATUS(status);
        } else {
#ifdef WCOREDUMP
          si.si_code = WCOREDUMP(status) ? CLD_DUMPED : CLD_KILLED;
#else
          si.si_code = CLD_KILLED;
#endif
          si.si_status = WTERMSIG(status);
        }
      } else {
        int ev = (status >> 16) & 0xff;
        if (ev == PTRACE_EVENT_STOP) {
          si.si_code = CLD_STOPPED;
          si.si_status = (status >> 8) & 0xff;
        } else {
          si.si_code = CLD_TRAPPED;
          si.si_status = (status >> 8) & 0xff;
        }
      }
      if (lr_write_mem(caller->pid, info_addr, &si, sizeof si) != 0) {
        *out_rc = -EFAULT;
        return 1;
      }
    }
    *out_rc = 0;
    return 1;
  }
  if (status_addr) {
    int wst = status;
    if (lr_write_mem(caller->pid, status_addr, &wst, sizeof wst) != 0) {
      *out_rc = -EFAULT;
      return 1;
    }
  }
  *out_rc = (long)gpid;
  return 1;
}

/* Returns: 0 = nothing ready, 1 = handled (*out_rc), 2 = host reap retarget (*out_reap_pid). */
static int try_match_wait(lr_tracer_t *t, lr_tracee_t *caller, int is_waitid,
                          int idtype, pid_t want_hpid, int options,
                          unsigned long status_addr, unsigned long info_addr,
                          unsigned long rusage_addr, long *out_rc,
                          pid_t *out_reap_pid) {
  pid_t ctg = tg_of(caller);
  if (out_reap_pid) *out_reap_pid = 0;

  if (wait_wants_stop(is_waitid, options)) {
    for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
      lr_gptrace_t *gp = q->gp;
      if (!gp || q->exited || gp->tracer_tgid != ctg) continue;
      if (gp->state != GP_STOPPED || gp->stop_reported) continue;
      if (!pid_matches_filter(q->pid, caller->pid, is_waitid, idtype, want_hpid)) continue;
      uint32_t uid = t->cli->fake_root ? q->cred.uid.r : (uint32_t)getuid();
      if (!(options & WNOWAIT)) gp->stop_reported = 1;
      return fill_wait_result(t, caller, is_waitid, status_addr, info_addr,
                              rusage_addr, q->pid, gp->stop_status, uid, 0, out_rc);
    }
  }

  if (wait_wants_exit(is_waitid, options)) {
    for (gp_zombie_t **zp = &g_zombies; *zp; zp = &(*zp)->next) {
      gp_zombie_t *z = *zp;
      if (z->tracer_tgid != ctg) continue;
      if (!pid_matches_filter(z->pid, caller->pid, is_waitid, idtype, want_hpid)) continue;
      if (z->is_leader && z->real_parent_tgid == ctg && !(options & WNOWAIT)) {
        /* Let the host kernel reap its real zombie once (no duplicate WIFEXITED). */
        pid_t rp = z->pid;
        *zp = z->next;
        free(z);
        if (out_reap_pid) *out_reap_pid = rp;
        return 2;
      }
      int st = z->status;
      uint32_t uid = z->uid;
      pid_t hp = z->pid;
      if (!(options & WNOWAIT)) {
        *zp = z->next;
        free(z);
      }
      return fill_wait_result(t, caller, is_waitid, status_addr, info_addr,
                              rusage_addr, hp, st, uid, 1, out_rc);
    }
  }

  return 0;
}

static int target_is_running_guest(lr_tracer_t *t, pid_t ctg, pid_t want_hpid) {
  if (want_hpid <= 0) return 0;
  lr_tracee_t *q = lr_tracee_find(&t->tracees, want_hpid);
  return q && !q->exited && q->gp && q->gp->tracer_tgid == ctg;
}

static int has_untraced_real_child(lr_tracer_t *t, pid_t ctg) {
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
    if (q->exited || q->gp) continue;
    if (q->pid != tg_of(q)) continue;
    if (read_proc_ppid(q->pid) == ctg) return 1;
  }
  return 0;
}

static int wait_sleep_inject(lr_tracer_t *t, lr_tracee_t *e) {
  struct lr_gp_wait *w = e->gp_wait;
  unsigned long ts = 0;
  if (!t->seized) {
    int64_t kts[2] = { 0, GPW_POLL_MS * 1000000LL };
    if (!w->ts_addr) {
      lr_tracee_scratch_begin(e);
      w->ts_addr = lr_tracee_scratch_put(e, kts, sizeof kts);
      if (!w->ts_addr) return -1;
    } else if (lr_write_mem(e->pid, w->ts_addr, kts, sizeof kts) != 0) {
      return -1;
    }
    ts = w->ts_addr;
  }
  lr_regs_t r = w->orig;
  lr_set_syscall(&r, __NR_ppoll);
  lr_set_arg(&r, 0, 0);
  lr_set_arg(&r, 1, 0);
  lr_set_arg(&r, 2, ts);
  lr_set_arg(&r, 3, 0);
  lr_set_arg(&r, 4, 8);
  lr_syscall_rewind(&r);
  lr_setregs(e->pid, &r);
  w->state = GPW_ENTRY;
  e->in_syscall = 1;
  ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
  return 0;
}

static void wait_settle(lr_tracee_t *e, long rc) {
  struct lr_gp_wait *w = e->gp_wait;
  lr_regs_t r = w->orig;
  lr_set_ret(&r, rc);
  lr_setregs(e->pid, &r);
  w->state = GPW_IDLE;
  e->in_syscall = 0;
}

static void prep_host_reap_regs(lr_tracer_t *t, lr_tracee_t *e, pid_t reap_pid) {
  struct lr_gp_wait *w = e->gp_wait;
  pid_t gpid = (e->pidns && t->cli->fake_root) ? lr_pidns_h2v(e->pidns, reap_pid) : reap_pid;
  if (gpid <= 0) gpid = reap_pid;
  lr_regs_t rr = w->orig;
  if (w->is_waitid) {
    lr_set_arg(&rr, 0, (unsigned long)P_PID);
    lr_set_arg(&rr, 1, (unsigned long)gpid);
    lr_set_arg(&rr, 3, (unsigned long)(w->options & ~WNOHANG));
  } else {
    lr_set_arg(&rr, 0, (unsigned long)gpid);
    lr_set_arg(&rr, 2, (unsigned long)(w->options & ~WNOHANG));
  }
  lr_set_syscall(&rr, lr_syscall(&w->orig));
  lr_syscall_rewind(&rr);
  lr_setregs(e->pid, &rr);
  w->state = GPW_IDLE;
  e->in_syscall = 0;
}

static int replay_host_reap(lr_tracer_t *t, lr_tracee_t *e, pid_t reap_pid) {
  prep_host_reap_regs(t, e, reap_pid);
  lr_tracer_resume(t, e);
  return -1;
}

int lr_gptrace_do_wait(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r,
                       int is_waitid, long *pending, int *needs_exit) {
  pid_t ctg = tg_of(e);
  if (!lr_gptrace_any() || !caller_has_guest_targets(t, ctg)) return 0;

  int idtype = is_waitid ? (int)lr_arg(r, 0) : 0;
  pid_t raw_pid = (pid_t)(int)lr_arg(r, is_waitid ? 1 : 0);
  unsigned long status_addr = is_waitid ? 0 : lr_arg(r, 1);
  unsigned long info_addr = is_waitid ? lr_arg(r, 2) : 0;
  int options = (int)lr_arg(r, is_waitid ? 3 : 2);
  unsigned long rusage_addr = lr_arg(r, is_waitid ? 4 : 3);

  pid_t want_hpid = raw_pid;
  if ((!is_waitid && raw_pid > 0) || (is_waitid && idtype == P_PID && raw_pid > 0)) {
    if (e->pidns && t->cli->fake_root) {
      pid_t hp = lr_pidns_v2h(e->pidns, (int)raw_pid);
      if (hp > 0) want_hpid = hp;
    }
    /* Fast pass-through if targeting a specific process not tracked by gptrace. */
    int mine = target_is_running_guest(t, ctg, want_hpid);
    if (!mine) {
      for (gp_zombie_t *z = g_zombies; z; z = z->next) {
        if (z->tracer_tgid == ctg && z->pid == want_hpid) {
          mine = 1;
          break;
        }
      }
    }
    if (!mine) return 0;
  }

  long rc = 0;
  pid_t reap_pid = 0;
  int m = try_match_wait(t, e, is_waitid, idtype, want_hpid, options,
                         status_addr, info_addr, rusage_addr, &rc, &reap_pid);
  if (m == 1) {
    *pending = rc;
    lr_set_syscall(r, __NR_getpid);
    lr_setregs(e->pid, r);
    *needs_exit = 1;
    return 1;
  }
  if (m == 2 && reap_pid > 0) {
    if (is_waitid) {
      lr_set_arg(r, 0, (unsigned long)P_PID);
      lr_set_arg(r, 1, (unsigned long)reap_pid);
      lr_set_arg(r, 3, (unsigned long)(options & ~WNOHANG));
    } else {
      lr_set_arg(r, 0, (unsigned long)reap_pid);
      lr_set_arg(r, 2, (unsigned long)(options & ~WNOHANG));
    }
    lr_setregs(e->pid, r);
    *needs_exit = 1;
    return 0;
  }

  if (options & WNOHANG) {
    if ((!is_waitid && want_hpid > 0) || (is_waitid && idtype == P_PID && want_hpid > 0) ||
        !has_untraced_real_child(t, ctg)) {
      *pending = 0;
      lr_set_syscall(r, __NR_getpid);
      lr_setregs(e->pid, r);
      *needs_exit = 1;
      return 1;
    }
    e->gp_wait_echild_zero = 1;
    e->gp_wait_is_id = is_waitid;
    *needs_exit = 1;
    return 0;
  }

  /* Blocking wait: replace with getpid and inject ppoll on the true syscall-exit stop. */
  if (!e->gp_wait) e->gp_wait = calloc(1, sizeof *e->gp_wait);
  if (!e->gp_wait) {
    *pending = -ENOMEM;
    lr_set_syscall(r, __NR_getpid);
    lr_setregs(e->pid, r);
    *needs_exit = 1;
    return 1;
  }
  struct lr_gp_wait *w = e->gp_wait;
  memset(w, 0, sizeof *w);
  w->is_waitid = is_waitid;
  w->idtype = idtype;
  w->pid = want_hpid;
  w->options = options;
  w->status_addr = status_addr;
  w->info_addr = info_addr;
  w->rusage_addr = rusage_addr;
  w->orig = *r;
  w->state = GPW_NOOP;
  lr_set_syscall(r, __NR_getpid);
  lr_setregs(e->pid, r);
  *needs_exit = 1;
  return 2;
}

void lr_gptrace_wait_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  (void)t;
  if (!e->gp_wait_echild_zero) return;
  e->gp_wait_echild_zero = 0;
  if (lr_ret(r) == -ECHILD) {
    lr_set_ret(r, 0);
    lr_setregs(e->pid, r);
  }
}

int lr_gptrace_wait_stop(lr_tracer_t *t, lr_tracee_t *e, int event, int sig) {
  struct lr_gp_wait *w = e->gp_wait;
  if (!w || w->state == GPW_IDLE) return -2;

  if (sig == (SIGTRAP | 0x80)) {
    lr_regs_t r;
    memset(&r, 0, sizeof r);
    lr_getregs(e->pid, &r);
    if (w->state == GPW_NOOP) {
      long rc = 0;
      pid_t reap_pid = 0;
      int m = try_match_wait(t, e, w->is_waitid, w->idtype, w->pid, w->options,
                             w->status_addr, w->info_addr, w->rusage_addr, &rc, &reap_pid);
      if (m == 1) {
        wait_settle(e, rc);
        return 0;
      }
      if (m == 2 && reap_pid > 0) return replay_host_reap(t, e, reap_pid);
      if (wait_sleep_inject(t, e) == 0) return -1;
      wait_settle(e, -ENOMEM);
      return 0;
    }
    if (w->state == GPW_ENTRY || w->state == GPW_RESTART) {
      if (lr_syscall(&r) != __NR_ppoll || lr_ip(&r) != lr_ip(&w->orig)) {
        w->state = GPW_IDLE;
        e->in_syscall = 0;
        if (t->seccomp_on) {
          ptrace(PTRACE_CONT, e->pid, NULL, NULL);
          return -1;
        }
        return -2;
      }
      if (has_ready_wait(t, e, w)) {
        lr_set_syscall(&r, __NR_getpid);
        lr_setregs(e->pid, &r);
        w->state = GPW_NOOP;
        ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
        return -1;
      }
      w->state = GPW_SLEEP;
      ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
      return -1;
    }
    if (w->state == GPW_SLEEP) {
      long prc = lr_ret(&r);
      long rc = 0;
      pid_t reap_pid = 0;
      int m = try_match_wait(t, e, w->is_waitid, w->idtype, w->pid, w->options,
                             w->status_addr, w->info_addr, w->rusage_addr, &rc, &reap_pid);
      if (m == 1) {
        wait_settle(e, rc);
        return 0;
      }
      if (m == 2 && reap_pid > 0) return replay_host_reap(t, e, reap_pid);
      if (prc == RC_RESTARTNOHAND) {
        w->state = GPW_RESTART;
        ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
        return -1;
      }
      if (prc == 0) {
        if (wait_sleep_inject(t, e) == 0) return -1;
        wait_settle(e, -ENOMEM);
        return 0;
      }
      wait_settle(e, prc < 0 ? prc : -EINTR);
      return 0;
    }
  }

  if (w->state == GPW_NOOP) return -2;

  if (event == PTRACE_EVENT_STOP && sig == SIGTRAP) {
    ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
    return -1;
  }

  if (event == 0 && sig > 0 && sig != SIGTRAP) {
    long rc = 0;
    pid_t reap_pid = 0;
    int m = try_match_wait(t, e, w->is_waitid, w->idtype, w->pid, w->options,
                           w->status_addr, w->info_addr, w->rusage_addr, &rc, &reap_pid);
    if (m == 1) {
      wait_settle(e, rc);
    } else if (m == 2 && reap_pid > 0) {
      prep_host_reap_regs(t, e, reap_pid);
    } else if (lr_sig_caught(e->pid, sig)) {
      wait_settle(e, -EINTR);
    }
    return -2;
  }
  return -2;
}

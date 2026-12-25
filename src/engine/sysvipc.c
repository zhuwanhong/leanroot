#define _GNU_SOURCE
#include "sysvipc.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "ipcd.h"
#include "leanroot/core/msgtab.h"
#include "ptrace.h"
#include "leanroot/core/semtab.h"
#include "leanroot/core/userns.h"

#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#define L_IPC_64 0x100
#define L_CLONE_SYSVSEM 0x00040000
#define RC_RESTARTNOHAND (-514) /* 内核内部的「没有处理函数就重来」；出口停上 ptrace 看得见 */
#define POLL_MS 20              /* 没有 PTRACE_INTERRUPT 的回退路径：隔这么久自己醒一次 */

enum { ST_IDLE = 0, ST_NOOP, ST_ENTRY, ST_SLEEP, ST_RESTART };
enum { K_RESULT = 1, K_SEMOP, K_MSGSND, K_MSGRCV };

typedef struct lr_remote_undo {
  int refs;
  uint64_t id;
} lr_remote_undo_t;

/* 一条线程手上的那件事（同时只有一件） */
struct lr_ipc_op {
  int state, kind;
  lr_regs_t orig;          /* 接管那一刻的寄存器：做完照它恢复，换上返回值 */
  long result;             /* K_RESULT：当场算出来的返回值 */
  lr_sem_waiter_t sw;      /* K_SEMOP */
  lr_sembuf_t *ops;
  lr_msg_waiter_t mw;      /* K_MSGSND / K_MSGRCV */
  unsigned long msgp;      /* K_MSGRCV：客体的缓冲、多大 */
  uint64_t bufsz;
  int remote;
  uint64_t remote_wait_id;
  int remote_done;
  long remote_rc;
  lr_msg_t *remote_got;
  int has_deadline;        /* semtimedop：到点的时刻（单调钟） */
  struct timespec deadline;
  unsigned long ts_addr;   /* 放 ppoll 那个超时的 scratch */
  const char *name;
};

static int64_t now_s(void) { return (int64_t)time(NULL); }

static void mono(struct timespec *ts) { clock_gettime(CLOCK_MONOTONIC, ts); }

static pid_t tgid_or_self(pid_t pid) {
  pid_t tg = lr_tgid_of(pid);
  return tg > 0 ? tg : pid;
}

/* 一个排着的人有结果了（semtab / msgtab 的回调）：把它从 ppoll 里叫出来。停在 group-stop 里扣着的不叫 —— 它续上之后
   那条 ppoll 重新进来的入口停上会看见 done。没有 seize 的回退路径叫不了：它自己隔 POLL_MS 回来看 */
static void kick(lr_tracer_t *t, lr_tracee_t *e) {
  if (e && t->seized && !e->stopped && !e->exited) ptrace(PTRACE_INTERRUPT, e->pid, NULL, NULL);
}
static void sem_wake(lr_sem_waiter_t *w, void *ctx) { kick(ctx, w->ctx); }
static void msg_wake(lr_msg_waiter_t *w, void *ctx) { kick(ctx, w->ctx); }

static lr_remote_undo_t *remote_undo_new(lr_tracer_t *t) {
  if (!t->ipcd) return NULL;
  uint64_t id = 0;
  if (lr_ipcd_sem_undo_new(t->ipcd, &id) != 0 || !id) return NULL;
  lr_remote_undo_t *u = calloc(1, sizeof *u);
  if (!u) {
    lr_ipcd_sem_undo_free(t->ipcd, id, 0);
    return NULL;
  }
  u->refs = 1;
  u->id = id;
  return u;
}

static void remote_undo_unref(lr_tracer_t *t, lr_tracee_t *e) {
  lr_remote_undo_t *u = (lr_remote_undo_t *)e->remote_sem_undo;
  if (!u) return;
  e->remote_sem_undo = NULL;
  if (--u->refs > 0) return;
  if (t->ipcd) lr_ipcd_sem_undo_free(t->ipcd, u->id, tgid_or_self(e->pid));
  free(u);
}

int lr_sysvipc_remote_waiters(const lr_tracer_t *t) {
  if (!t || !t->ipcd) return 0;
  int n = 0;
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next) {
    if (e->ipc_op && e->ipc_op->state != ST_IDLE && e->ipc_op->remote && e->ipc_op->remote_wait_id && !e->ipc_op->remote_done)
      n++;
  }
  return n;
}

static void on_remote_wake(const lr_ipcd_wake_t *w, void *ctx) {
  lr_tracer_t *t = (lr_tracer_t *)ctx;
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next) {
    struct lr_ipc_op *op = e->ipc_op;
    if (!op || !op->remote || op->remote_wait_id != w->wait_id || op->remote_done) continue;
    op->remote_done = 1;
    op->remote_rc = (long)w->rc;
    if (op->kind == K_MSGRCV && w->rc == 0) {
      lr_msg_t *m = lr_msg_new(w->msg_type, w->data_len);
      if (m) {
        if (w->data_len && w->data) memcpy(m->text, w->data, w->data_len);
        op->remote_got = m;
      } else {
        op->remote_rc = -ENOMEM;
      }
    }
    kick(t, e);
    break;
  }
}

void lr_sysvipc_poll_remote(lr_tracer_t *t) {
  if (!t || !t->ipcd) return;
  lr_ipcd_poll(t->ipcd, on_remote_wake, t);
}

int lr_sysvipc_init(lr_tracer_t *t) {
#ifdef LEANROOT_X86_64
  lr_sem_tab_init(&t->sem, 1, sem_wake, t);
#else
  lr_sem_tab_init(&t->sem, 0, sem_wake, t);
#endif
  lr_msg_tab_init(&t->msg, msg_wake, t);
  return 0;
}

/* 这条线程所在的 IPC 命名空间的信号量 / 消息队列表：最初那个是 t->sem / t->msg；后来建的头一回用到时建（同样的回调） */
static lr_ipcns_t *ipcns_ready(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e || !e->ipc || !e->ipc->priv) return NULL;
  lr_ipcns_t *x = e->ipc->priv;
  if (!x->sv_ready) {
#ifdef LEANROOT_X86_64
    lr_sem_tab_init(&x->sem, 1, sem_wake, t);
#else
    lr_sem_tab_init(&x->sem, 0, sem_wake, t);
#endif
    lr_msg_tab_init(&x->msg, msg_wake, t);
    x->sem.owner = x->msg.owner = e->ipc->owner; /* 权限照这个 IPC 命名空间归的那一层（ipcperm.h） */
    x->sv_ready = 1;
  }
  return x;
}
lr_sem_tab_t *lr_sem_tab_of(lr_tracer_t *t, lr_tracee_t *e) {
  lr_ipcns_t *x = ipcns_ready(t, e);
  return x ? &x->sem : &t->sem;
}
lr_msg_tab_t *lr_msg_tab_of(lr_tracer_t *t, lr_tracee_t *e) {
  lr_ipcns_t *x = ipcns_ready(t, e);
  return x ? &x->msg : &t->msg;
}

void lr_sysvipc_leave(lr_tracer_t *t, lr_tracee_t *e) {
  remote_undo_unref(t, e);
  if (!e->sem_undos) return;
  lr_sem_undos_unref(lr_sem_tab_of(t, e), e->sem_undos, tgid_or_self(e->pid), now_s());
  e->sem_undos = NULL;
}

void lr_sysvipc_free(lr_tracer_t *t) {
  lr_sem_tab_free(&t->sem);
  lr_msg_tab_free(&t->msg);
}

int lr_sysvipc_nr(unsigned long nr) {
  return nr == __NR_semget || nr == __NR_semop || nr == __NR_semtimedop || nr == __NR_semctl || nr == __NR_msgget ||
         nr == __NR_msgsnd || nr == __NR_msgrcv || nr == __NR_msgctl;
}

int lr_sysvipc_busy(const lr_tracee_t *e) { return e->ipc_op && e->ipc_op->state != ST_IDLE; }

/* ── 等的那一头 ───────────────────────────────────────────────────────── */

static int waiter_done(const struct lr_ipc_op *op) {
  if (op->remote) return op->remote_done;
  return op->kind == K_SEMOP ? op->sw.done : (op->kind == K_MSGSND || op->kind == K_MSGRCV) ? op->mw.done : 1;
}

/* 把一条消息拷给客体：类型（8 字节）+ 正文（最多 bufsz）。回拷了多少正文，或者 -EFAULT */
static long msg_out(lr_tracee_t *e, unsigned long msgp, uint64_t bufsz, const lr_msg_t *m) {
  size_t n = m->size < bufsz ? m->size : (size_t)bufsz;
  if (lr_write_mem(e->pid, msgp, &m->type, 8) != 0) return -EFAULT;
  if (n && lr_write_mem(e->pid, msgp + 8, m->text, n) != 0) return -EFAULT;
  return (long)n;
}

/* 有结果了：算出返回值、放掉这件事占着的东西 */
static long collect(lr_tracee_t *e) {
  struct lr_ipc_op *op = e->ipc_op;
  long rc = op->result;
  if (op->remote) {
    rc = op->remote_rc;
    if (op->kind == K_MSGRCV && rc == 0 && op->remote_got)
      rc = msg_out(e, op->msgp, op->bufsz, op->remote_got);
    free(op->remote_got);
    op->remote_got = NULL;
    free(op->ops);
    op->ops = NULL;
    op->remote_wait_id = 0;
    op->remote_done = 0;
    op->remote = 0;
    return rc;
  }
  if (op->kind == K_SEMOP) {
    rc = op->sw.result;
    free(op->ops);
    op->ops = NULL;
  } else if (op->kind == K_MSGSND) {
    rc = op->mw.result;
    free(op->mw.msg); /* 出错的话那条消息还在手上 */
    op->mw.msg = NULL;
  } else if (op->kind == K_MSGRCV) {
    rc = op->mw.result;
    if (rc == 0 && op->mw.got) rc = msg_out(e, op->msgp, op->bufsz, op->mw.got);
    free(op->mw.got);
    op->mw.got = NULL;
  }
  return rc;
}

/* 不等了（信号、超时、线程没了）：从队里拿掉。别人已经替它做完了的（done）不在队里，手上的东西照样放 */
static void drop(lr_tracer_t *t, lr_tracee_t *e) {
  struct lr_ipc_op *op = e->ipc_op;
  if (op->remote) {
    if (op->remote_wait_id && !op->remote_done && t->ipcd) {
      if (op->kind == K_SEMOP) lr_ipcd_sem_cancel(t->ipcd, op->remote_wait_id);
      else if (op->kind == K_MSGSND || op->kind == K_MSGRCV) lr_ipcd_msg_cancel(t->ipcd, op->remote_wait_id);
    }
    free(op->remote_got);
    op->remote_got = NULL;
    free(op->ops);
    op->ops = NULL;
    op->remote_wait_id = 0;
    op->remote_done = 0;
    op->remote = 0;
    return;
  }
  if (op->kind == K_SEMOP) {
    lr_sem_cancel(&op->sw);
    free(op->ops);
    op->ops = NULL;
  } else if (op->kind == K_MSGSND || op->kind == K_MSGRCV) {
    lr_msg_cancel(&op->mw);
    free(op->mw.msg);
    free(op->mw.got);
    op->mw.msg = op->mw.got = NULL;
  }
}

/* 这件事了了：寄存器恢复成接管那一刻的、换上返回值。调用方按平常的规矩放走它 */
static void settle(lr_tracer_t *t, lr_tracee_t *e, long result) {
  struct lr_ipc_op *op = e->ipc_op;
  lr_regs_t r = op->orig;
  lr_set_ret(&r, result);
  lr_setregs(e->pid, &r);
  op->state = ST_IDLE;
  e->in_syscall = 0;
  if (t->verbose >= 2) fprintf(stderr, "[tracer] pid %d: sysv %s -> %ld\n", e->pid, op->name ? op->name : "ipc", result);
}

/* 让它睡下：ppoll(NULL, 0, 超时, NULL, 8)，PC 退回那条 svc。回 0；要超时又没有 scratch 回 -1 */
static int sleep_inject(lr_tracer_t *t, lr_tracee_t *e) {
  struct lr_ipc_op *op = e->ipc_op;
  int64_t left_ns = -1; /* -1 = 一直睡 */
  if (op->has_deadline) {
    struct timespec now;
    mono(&now);
    left_ns = (int64_t)(op->deadline.tv_sec - now.tv_sec) * 1000000000 + (op->deadline.tv_nsec - now.tv_nsec);
    if (left_ns < 0) left_ns = 0;
  }
  if (!t->seized && (left_ns < 0 || left_ns > POLL_MS * 1000000LL)) left_ns = POLL_MS * 1000000LL;
  unsigned long ts = 0;
  if (left_ns >= 0) {
    int64_t kts[2] = {left_ns / 1000000000, left_ns % 1000000000}; /* struct __kernel_timespec */
    if (!op->ts_addr) {
      lr_tracee_scratch_begin(e);
      op->ts_addr = lr_tracee_scratch_put(e, kts, sizeof kts);
      if (!op->ts_addr) return -1;
    } else if (lr_write_mem(e->pid, op->ts_addr, kts, sizeof kts) != 0) {
      return -1;
    }
    ts = op->ts_addr;
  }
  lr_regs_t r = op->orig;
  lr_set_syscall(&r, __NR_ppoll);
  lr_set_arg(&r, 0, 0);
  lr_set_arg(&r, 1, 0);
  lr_set_arg(&r, 2, ts);
  lr_set_arg(&r, 3, 0);
  lr_set_arg(&r, 4, 8);
  lr_syscall_rewind(&r);
  lr_setregs(e->pid, &r);
  op->state = ST_ENTRY;
  e->in_syscall = 1; /* 等着的这段时间一律 PTRACE_SYSCALL 放它（tracee_resume 看这个）：ppoll 的入口 / 出口停都要 */
  ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
  return 0;
}

/* 开始等。回 -1（已经放走）；睡不下去（没有 scratch）的当场了结、回 0（调用方放走） */
static int wait_begin(lr_tracer_t *t, lr_tracee_t *e) {
  if (sleep_inject(t, e) == 0) return -1;
  drop(t, e);
  settle(t, e, -ENOMEM);
  return 0;
}

/* ── 接管 ─────────────────────────────────────────────────────────────── */

static struct lr_ipc_op *op_of(lr_tracee_t *e) {
  if (!e->ipc_op) e->ipc_op = calloc(1, sizeof *e->ipc_op);
  return e->ipc_op;
}

static size_t remote_sem_ctl_io(lr_tracer_t *t, const lr_creds_t *c, pid_t tg,
                                int id, int cmd, int *in) {
  *in = 0;
#ifdef LEANROOT_X86_64
  const size_t ds_sz = 104, nsems_off = 80;
#else
  const size_t ds_sz = 88, nsems_off = 64;
#endif
  switch (cmd) {
    case LR_IPC_INFO:
    case LR_SEM_INFO: return LR_SEMINFO_SIZE;
    case LR_IPC_STAT:
    case LR_SEM_STAT:
    case LR_SEM_STAT_ANY: return ds_sz;
    case LR_IPC_SET:
      *in = 1;
      return ds_sz;
    case LR_SEM_GETALL:
    case LR_SEM_SETALL: {
      uint8_t ds[LR_SEMDS_MAX];
      memset(ds, 0, sizeof ds);
      size_t out = 0;
      long rc = lr_ipcd_sem_ctl(t->ipcd, c, tg, id, 0, LR_IPC_STAT, 0, ds, 0, 1, &out);
      if (rc == 0 && out >= nsems_off + 8) {
        uint64_t nsems = 0;
        memcpy(&nsems, ds + nsems_off, 8);
        *in = (cmd == LR_SEM_SETALL);
        if (nsems <= LR_SEMMSL) return (size_t)nsems * 2;
      }
      *in = (cmd == LR_SEM_SETALL);
      return 0;
    }
    default: return 0;
  }
}

/* 回 0：当场有结果（*ret）；回 1：排上队了（e->ipc_op 里记着是哪一种） */
static int take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, long *ret) {
  unsigned long nr = lr_syscall(r);
  const lr_creds_t *c = &e->cred;
  struct lr_ipc_op *op = e->ipc_op;
  pid_t tg = tgid_or_self(e->pid);
  const int use_remote = (t->ipcd != NULL && !e->ipc);
  op->has_deadline = 0;
  op->ts_addr = 0;
  op->kind = K_RESULT;
  op->remote = 0;
  op->remote_wait_id = 0;
  op->remote_done = 0;
  op->remote_rc = 0;
  free(op->remote_got);
  op->remote_got = NULL;

  if (nr == __NR_semget) {
    op->name = "semget";
    *ret = use_remote
               ? lr_ipcd_sem_get(t->ipcd, c, (int32_t)lr_arg(r, 0), (int)lr_arg(r, 1), (int)lr_arg(r, 2))
               : lr_sem_get(lr_sem_tab_of(t, e), c, (int32_t)lr_arg(r, 0), (int)lr_arg(r, 1), (int)lr_arg(r, 2), now_s());
    return 0;
  }
  if (nr == __NR_semctl) {
    op->name = "semctl";
    int id = (int)lr_arg(r, 0), cmd = (int)lr_arg(r, 2) & ~L_IPC_64, in = 0, io_ok = 1;
    unsigned long arg = lr_arg(r, 3);
    size_t sz = use_remote ? remote_sem_ctl_io(t, c, tg, id, cmd, &in)
                           : lr_sem_ctl_io(lr_sem_tab_of(t, e), id, cmd, &in);
    size_t out = 0;
    uint8_t *io = malloc(sz ? sz : 1);
    if (!io) {
      *ret = -ENOMEM;
      return 0;
    }
    if (sz) memset(io, 0, sz);
    if (in && sz && lr_read_mem(e->pid, arg, io, sz) != 0) io_ok = 0;
    long rc = use_remote
                  ? lr_ipcd_sem_ctl(t->ipcd, c, tg, id, (int)lr_arg(r, 1), cmd, arg, io, in ? sz : 0, io_ok, &out)
                  : lr_sem_ctl(lr_sem_tab_of(t, e), c, tg, id, (int)lr_arg(r, 1), cmd, arg, io, io_ok, &out, now_s());
    if (rc >= 0 && out && lr_write_mem(e->pid, arg, io, out) != 0) rc = -EFAULT;
    free(io);
    *ret = rc;
    return 0;
  }
  if (nr == __NR_semop || nr == __NR_semtimedop) {
    op->name = nr == __NR_semop ? "semop" : "semtimedop";
    int id = (int)lr_arg(r, 0);
    unsigned nops = (unsigned)lr_arg(r, 2);
    unsigned long tsp = nr == __NR_semtimedop ? lr_arg(r, 3) : 0;
    int64_t kts[2] = {0, 0};
    /* 先后照内核：超时那个结构先读（EFAULT）；步数太多 E2BIG、没有 EINVAL；那几步读进来（EFAULT）；超时的数不对 EINVAL；再往下是表里的 */
    if (tsp && lr_read_mem(e->pid, tsp, kts, sizeof kts) != 0) {
      *ret = -EFAULT;
      return 0;
    }
    if (nops > LR_SEMOPM || nops < 1) {
      *ret = nops < 1 ? -EINVAL : -E2BIG;
      return 0;
    }
    lr_sembuf_t *ops = malloc(nops * sizeof *ops);
    if (!ops || lr_read_mem(e->pid, lr_arg(r, 1), ops, nops * sizeof *ops) != 0) {
      *ret = ops ? -EFAULT : -ENOMEM;
      free(ops);
      return 0;
    }
    if (id < 0 || (tsp && (kts[0] < 0 || kts[1] < 0 || kts[1] >= 1000000000))) {
      free(ops);
      *ret = -EINVAL;
      return 0;
    }
    long rc = 0;
    if (use_remote) {
      for (unsigned i = 0; i < nops && !e->remote_sem_undo; i++)
        if (ops[i].flg & LR_SEM_UNDO) e->remote_sem_undo = remote_undo_new(t);
      uint64_t uid = e->remote_sem_undo ? ((lr_remote_undo_t *)e->remote_sem_undo)->id : 0;
      uint64_t wid = 0;
      rc = lr_ipcd_sem_op(t->ipcd, c, tg, uid, id, ops, nops, &wid);
      free(ops);
      if (rc != LR_IPC_BLOCKED) {
        *ret = rc;
        return 0;
      }
      op->remote = 1;
      op->remote_wait_id = wid;
      op->kind = K_SEMOP;
    } else {
      for (unsigned i = 0; i < nops && !e->sem_undos; i++)
        if (ops[i].flg & LR_SEM_UNDO) e->sem_undos = lr_sem_undos_new(lr_sem_tab_of(t, e)); /* 第一次用到才建（线程之间共用的那份在 clone 时就建了） */
      rc = lr_sem_op(lr_sem_tab_of(t, e), c, tg, e->sem_undos, id, ops, nops, now_s(), &op->sw);
      if (rc != LR_IPC_BLOCKED) {
        free(ops);
        *ret = rc;
        return 0;
      }
      op->sw.ctx = e;
      op->ops = ops;
      op->kind = K_SEMOP;
    }
    if (tsp) {
      op->has_deadline = 1;
      mono(&op->deadline);
      op->deadline.tv_sec += (time_t)kts[0];
      op->deadline.tv_nsec += (long)kts[1];
      if (op->deadline.tv_nsec >= 1000000000) op->deadline.tv_nsec -= 1000000000, op->deadline.tv_sec++;
    }
    return 1;
  }
  if (nr == __NR_msgget) {
    op->name = "msgget";
    *ret = use_remote
               ? lr_ipcd_msg_get(t->ipcd, c, (int32_t)lr_arg(r, 0), (int)lr_arg(r, 1))
               : lr_msg_get(lr_msg_tab_of(t, e), c, (int32_t)lr_arg(r, 0), (int)lr_arg(r, 1), now_s());
    return 0;
  }
  if (nr == __NR_msgctl) {
    op->name = "msgctl";
    int cmd = (int)lr_arg(r, 1) & ~L_IPC_64, io_ok = 1;
    unsigned long buf = lr_arg(r, 2);
    uint8_t io[LR_MSQDS_SIZE];
    memset(io, 0, sizeof io);
    size_t in = lr_msg_ctl_in(cmd), out = 0;
    if (in && lr_read_mem(e->pid, buf, io, in) != 0) io_ok = 0;
    long rc = use_remote
                  ? lr_ipcd_msg_ctl(t->ipcd, c, (int)lr_arg(r, 0), cmd, io, io_ok, &out)
                  : lr_msg_ctl(lr_msg_tab_of(t, e), c, (int)lr_arg(r, 0), cmd, io, io_ok, &out, now_s());
    if (rc >= 0 && out && lr_write_mem(e->pid, buf, io, out) != 0) rc = -EFAULT;
    *ret = rc;
    return 0;
  }
  if (nr == __NR_msgsnd) {
    op->name = "msgsnd";
    int id = (int)lr_arg(r, 0);
    unsigned long msgp = lr_arg(r, 1);
    uint64_t sz = lr_arg(r, 2);
    int64_t type = 0;
    if (lr_read_mem(e->pid, msgp, &type, 8) != 0) { /* 内核先取类型（EFAULT），再查长度 / id / 类型（EINVAL），再拷正文（EFAULT） */
      *ret = -EFAULT;
      return 0;
    }
    if ((*ret = lr_msg_snd_check(id, sz, type)) != 0) return 0;
    lr_msg_t *m = lr_msg_new(type, (uint32_t)sz);
    if (!m || (sz && lr_read_mem(e->pid, msgp + 8, m->text, (size_t)sz) != 0)) {
      *ret = m ? -EFAULT : -ENOMEM;
      free(m);
      return 0;
    }
    if (use_remote) {
      uint64_t wid = 0;
      long rc = lr_ipcd_msg_snd(t->ipcd, c, tg, id, type, m->text, (uint32_t)sz, (int)lr_arg(r, 3), &wid);
      free(m);
      if (rc != LR_IPC_BLOCKED) {
        *ret = rc;
        return 0;
      }
      op->remote = 1;
      op->remote_wait_id = wid;
      op->kind = K_MSGSND;
      return 1;
    }
    long rc = lr_msg_snd(lr_msg_tab_of(t, e), c, tg, id, m, (int)lr_arg(r, 3), now_s(), &op->mw);
    if (rc != LR_IPC_BLOCKED) {
      if (rc < 0) free(m);
      *ret = rc;
      return 0;
    }
    op->mw.ctx = e;
    op->kind = K_MSGSND;
    return 1;
  }
  /* msgrcv */
  op->name = "msgrcv";
  lr_msg_t *m = NULL;
  if (use_remote) {
    uint64_t wid = 0;
    long rc = lr_ipcd_msg_rcv(t->ipcd, c, tg, (int)lr_arg(r, 0), (uint64_t)lr_arg(r, 2), (int64_t)lr_arg(r, 3), (int)lr_arg(r, 4), &wid, &m);
    if (rc == LR_IPC_BLOCKED) {
      op->remote = 1;
      op->remote_wait_id = wid;
      op->kind = K_MSGRCV;
      op->msgp = lr_arg(r, 1);
      op->bufsz = (uint64_t)lr_arg(r, 2);
      return 1;
    }
    if (rc == 0 && m) rc = msg_out(e, lr_arg(r, 1), (uint64_t)lr_arg(r, 2), m);
    free(m);
    *ret = rc;
    return 0;
  }
  long rc = lr_msg_rcv(lr_msg_tab_of(t, e), c, tg, (int)lr_arg(r, 0), (uint64_t)lr_arg(r, 2), (int64_t)lr_arg(r, 3), (int)lr_arg(r, 4), now_s(), &op->mw, &m);
  if (rc == LR_IPC_BLOCKED) {
    op->mw.ctx = e;
    op->kind = K_MSGRCV;
    op->msgp = lr_arg(r, 1);
    op->bufsz = (uint64_t)lr_arg(r, 2);
    return 1;
  }
  if (rc == 0 && m) rc = msg_out(e, lr_arg(r, 1), (uint64_t)lr_arg(r, 2), m);
  free(m);
  *ret = rc;
  return 0;
}

int lr_sysvipc_take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int at_entry, long *ret) {
  struct lr_ipc_op *op = op_of(e);
  if (!op) {
    *ret = -ENOMEM;
    return 0;
  }
  int blocked = take(t, e, r, ret);
  op->orig = *r;
  if (at_entry) { /* 纯 ptrace：调用方把这一条换成 getpid，它的出口停上填结果 / 开始等 */
    if (!blocked) op->result = *ret;
    op->state = ST_NOOP;
    return 1;
  }
  if (!blocked) {
    if (t->verbose >= 2) fprintf(stderr, "[tracer] pid %d: sysv %s -> %ld\n", e->pid, op->name, *ret);
    return 0;
  }
  if (wait_begin(t, e) == -1) return 2;
  *ret = -ENOMEM; /* 睡不下去：settle 已经把寄存器写好了，调用方照它原来的路再填一遍同一个数 */
  return 0;
}

/* ── 等着的那条线程的每一停 ───────────────────────────────────────────── */

/* 这个信号会把它停下吗（停止信号、没装处理函数、也没被忽略）。Linux 上等着的 semop 被停下再继续之后回 EINTR
   （内核那里是直接回 -EINTR，不是「没有处理函数就重来」；signal(7) 里那张单子）—— msgrcv / msgsnd 不是，它们接着等 */
static int stops_by_default(pid_t pid, int sig) {
  if (sig == SIGSTOP) return 1;
  if (sig != SIGTSTP && sig != SIGTTIN && sig != SIGTTOU) return 0;
  char path[64], line[256];
  snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  unsigned long long ign = 0;
  while (fgets(line, sizeof line, f))
    if (strncmp(line, "SigIgn:", 7) == 0) {
      ign = strtoull(line + 7, NULL, 16);
      break;
    }
  fclose(f);
  return !(ign & (1ull << (sig - 1)));
}

/* 不是我们那条 ppoll 的入口（不该有：能跑别的系统调用说明它没回到那条 svc 上）—— 不等了，这一停还给平常的规矩 */
static int abandon(lr_tracer_t *t, lr_tracee_t *e) {
  struct lr_ipc_op *op = e->ipc_op;
  if (t->verbose >= 1) fprintf(stderr, "leanroot warning: pid %d: sysv %s wait abandoned (unexpected syscall)\n", e->pid, op->name);
  drop(t, e);
  op->state = ST_IDLE;
  e->in_syscall = 0;
  if (t->seccomp_on) { /* 这是 PTRACE_SYSCALL 多出来的入口停：放走，该翻译的那条随后有它自己的 EVENT_SECCOMP */
    ptrace(PTRACE_CONT, e->pid, NULL, NULL);
    return -1;
  }
  return -2;
}

int lr_sysvipc_stop(lr_tracer_t *t, lr_tracee_t *e, int event, int sig) {
  struct lr_ipc_op *op = e->ipc_op;
  if (sig == (SIGTRAP | 0x80)) { /* 系统调用停 */
    lr_regs_t r;
    memset(&r, 0, sizeof r);
    lr_getregs(e->pid, &r);
    switch (op->state) {
      case ST_NOOP: /* 换成的那个 getpid 的出口：PC 在 svc 后面 */
        e->pending_ret = LR_NO_PENDING;
        if (op->kind == K_RESULT) {
          settle(t, e, op->result);
          return 0;
        }
        if (waiter_done(op)) { /* 入口和出口之间别人已经替它做完了 */
          settle(t, e, collect(e));
          return 0;
        }
        return wait_begin(t, e);
      case ST_ENTRY:
      case ST_RESTART: /* 那条 ppoll 的入口（头一回，或者被没有处理函数的信号打断之后内核重跑的） */
        if (lr_syscall(&r) != __NR_ppoll || lr_ip(&r) != lr_ip(&op->orig) || lr_arg(&r, 1) != 0) return abandon(t, e);
        if (waiter_done(op)) kick(t, e); /* 已经有结果了：别睡，马上出来（出口停上了结） */
        op->state = ST_SLEEP;
        ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
        return -1;
      case ST_SLEEP: { /* 那条 ppoll 的出口 */
        long rc = lr_ret(&r);
        if (waiter_done(op)) {
          settle(t, e, collect(e));
          return 0;
        }
        if (rc == RC_RESTARTNOHAND) { /* 有信号：有没有处理函数到下一停才知道，寄存器先不动 */
          op->state = ST_RESTART;
          ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
          return -1;
        }
        if (rc == 0) { /* ppoll 自己到点了 */
          struct timespec now;
          mono(&now);
          int due = op->has_deadline && (now.tv_sec > op->deadline.tv_sec || (now.tv_sec == op->deadline.tv_sec && now.tv_nsec >= op->deadline.tv_nsec));
          if (!due) return wait_begin(t, e); /* 回退路径的定时醒来、或者醒早了：接着睡 */
          drop(t, e);
          settle(t, e, -EAGAIN);
          return 0;
        }
        drop(t, e); /* ppoll 自己出了别的错（不该有）：把那个错交回去，别空转 */
        settle(t, e, rc < 0 ? rc : -EINTR);
        return 0;
      }
    }
    return -2;
  }
  if (op->state == ST_NOOP) return -2;
  if (event == 0 && sig > 0 && sig != SIGTRAP) {
    /* 一个信号要送进去。别人已经替它做完了：照做完算（寄存器恢复、填返回值），信号照平常的规矩送。
       有处理函数的：不等了、回 EINTR —— 处理函数存下的寄存器得是接管那一刻的那一份，不是我们那条 ppoll 的。
       没有处理函数的：不动，内核会把 ppoll 再跑一遍 */
    if (waiter_done(op)) {
      settle(t, e, collect(e));
    } else if (lr_sig_caught(e->pid, sig) || (op->kind == K_SEMOP && stops_by_default(e->pid, sig))) {
      drop(t, e);
      settle(t, e, -EINTR);
    }
    return -2;
  }
  return -2; /* PTRACE_INTERRUPT 的那一停、group-stop、退出事件……：平常的规矩（in_syscall 还是 1，会用 PTRACE_SYSCALL 放它） */
}

/* ── 两头 ─────────────────────────────────────────────────────────────── */

void lr_sysvipc_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, unsigned long flags) {
  remote_undo_unref(t, child);
  if (child->sem_undos) {
    lr_sem_undos_unref(lr_sem_tab_of(t, child), child->sem_undos, child->pid, now_s());
    child->sem_undos = NULL;
  }
  if (!(flags & L_CLONE_SYSVSEM)) return; /* fork / vfork：孩子的 undo 账是空的 */
  if (t->ipcd && !parent->ipc) {
    if (!parent->remote_sem_undo) parent->remote_sem_undo = remote_undo_new(t);
    if (parent->remote_sem_undo) {
      lr_remote_undo_t *u = (lr_remote_undo_t *)parent->remote_sem_undo;
      u->refs++;
      child->remote_sem_undo = u;
    }
    return;
  }
  if (!parent->sem_undos) parent->sem_undos = lr_sem_undos_new(lr_sem_tab_of(t, parent)); /* 线程：共用一份 —— 现在就建，不然以后各建各的 */
  if (parent->sem_undos) {
    parent->sem_undos->refs++;
    child->sem_undos = parent->sem_undos;
  }
}

void lr_sysvipc_gone(lr_tracer_t *t, lr_tracee_t *e) {
  if (e->ipc_op) {
    drop(t, e);
    free(e->ipc_op);
    e->ipc_op = NULL;
  }
  remote_undo_unref(t, e);
  if (e->sem_undos) {
    lr_sem_undos_unref(lr_sem_tab_of(t, e), e->sem_undos, tgid_or_self(e->pid), now_s()); /* 最后一个放手：欠的加回去 */
    e->sem_undos = NULL;
  }
}

#include "../../include/leanroot/core/msgtab.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../include/leanroot/core/shmtab.h" /* LR_IPC_PRIVATE / CREAT / EXCL / RMID / SET / STAT / INFO */

/* 回的是**宿主** errno 的负数（shmtab.c 文件头）：EINVAL EEXIST ENOENT EACCES EPERM ENOSPC ENOMEM EIDRM E2BIG EAGAIN ENOMSG EFAULT。 */

enum { SEARCH_ANY = 1, SEARCH_EQUAL, SEARCH_NOTEQUAL, SEARCH_LESSEQUAL, SEARCH_NUMBER };

void lr_msg_tab_init(lr_msg_tab_t *t, void (*wake)(lr_msg_waiter_t *, void *), void *ctx) {
  memset(t, 0, sizeof *t);
  t->wake = wake;
  t->ctx = ctx;
}

lr_msq_t *lr_msg_find(lr_msg_tab_t *t, int id, int *slot) {
  if (id < 0) return NULL;
  int i = lr_ipc_slot_of(id);
  if (i >= t->cap || lr_ipc_seq_of(id) > 0xffff) return NULL;
  lr_msq_t *q = t->q[i];
  if (!q || q->perm.seq != (uint16_t)lr_ipc_seq_of(id)) return NULL;
  if (slot) *slot = i;
  return q;
}

static int id_of(const lr_msg_tab_t *t, int slot) { return lr_ipc_id(t->q[slot]->perm.seq, slot); }

lr_msg_t *lr_msg_new(int64_t type, uint32_t size) {
  lr_msg_t *m = malloc(sizeof *m + size);
  if (!m) return NULL;
  m->next = NULL;
  m->type = type;
  m->size = size;
  return m;
}

/* ── 排队 ─────────────────────────────────────────────────────────────── */

static void w_add(lr_msq_t *q, lr_msg_waiter_t *w) {
  lr_msg_waiter_t **head = w->is_send ? &q->sq_head : &q->rq_head, **tail = w->is_send ? &q->sq_tail : &q->rq_tail;
  w->q = q;
  w->next = NULL;
  w->prev = *tail;
  if (*tail) (*tail)->next = w;
  else *head = w;
  *tail = w;
}

static void w_del(lr_msg_waiter_t *w) {
  lr_msq_t *q = w->q;
  if (!q) return;
  lr_msg_waiter_t **head = w->is_send ? &q->sq_head : &q->rq_head, **tail = w->is_send ? &q->sq_tail : &q->rq_tail;
  if (w->prev) w->prev->next = w->next;
  else *head = w->next;
  if (w->next) w->next->prev = w->prev;
  else *tail = w->prev;
  w->next = w->prev = NULL;
  w->q = NULL;
}

void lr_msg_cancel(lr_msg_waiter_t *w) { w_del(w); }

static void finish(lr_msg_tab_t *t, lr_msg_waiter_t *w, long result) {
  w_del(w);
  w->done = 1;
  w->result = result;
  if (t->wake) t->wake(w, t->ctx);
}

/* ── 挑消息 ───────────────────────────────────────────────────────────── */

static int convert_mode(int64_t *type, int flg) {
  if (flg & LR_MSG_COPY) return SEARCH_NUMBER;
  if (*type == 0) return SEARCH_ANY;
  if (*type < 0) {
    *type = *type == INT64_MIN ? INT64_MAX : -*type;
    return SEARCH_LESSEQUAL;
  }
  return (flg & LR_MSG_EXCEPT) ? SEARCH_NOTEQUAL : SEARCH_EQUAL;
}

static int testmsg(const lr_msg_t *m, int64_t type, int mode) {
  switch (mode) {
    case SEARCH_ANY:
    case SEARCH_NUMBER: return 1;
    case SEARCH_LESSEQUAL: return m->type <= type;
    case SEARCH_EQUAL: return m->type == type;
    case SEARCH_NOTEQUAL: return m->type != type;
  }
  return 0;
}

/* 找到的那条和它前面那条（摘的时候用）。LESSEQUAL：类型最小的那条里最靠前的 */
static lr_msg_t *find_msg(lr_msq_t *q, int64_t type, int mode, lr_msg_t **prev_out) {
  lr_msg_t *found = NULL, *found_prev = NULL, *prev = NULL;
  int64_t count = 0;
  for (lr_msg_t *m = q->head; m; prev = m, m = m->next) {
    if (!testmsg(m, type, mode)) continue;
    if (mode == SEARCH_LESSEQUAL && m->type != 1) {
      type = m->type - 1;
      found = m;
      found_prev = prev;
    } else if (mode == SEARCH_NUMBER) {
      if (type == count) {
        *prev_out = prev;
        return m;
      }
    } else {
      *prev_out = prev;
      return m;
    }
    count++;
  }
  *prev_out = found_prev;
  return found;
}

static int fits(const lr_msq_t *q, uint64_t size) { return size + q->cbytes <= q->qbytes && 1 + q->qnum <= q->qbytes; }

/* 一条消息进来了（发的人是 pid）：有人正等着要它就直接交过去，没有就排进队列 */
static void deliver(lr_msg_tab_t *t, lr_msq_t *q, lr_msg_t *m, int32_t pid, int64_t now) {
  q->lspid = pid;
  q->stime = now;
  for (lr_msg_waiter_t *w = q->rq_head, *next; w; w = next) {
    next = w->next;
    if (!testmsg(m, w->type, w->mode)) continue;
    if (w->maxsize < m->size) { /* 它的缓冲装不下：它得 E2BIG，消息接着找下一个人 */
      finish(t, w, -E2BIG);
      continue;
    }
    q->lrpid = w->pid;
    q->rtime = now;
    w->got = m;
    finish(t, w, 0);
    return;
  }
  m->next = NULL;
  if (q->tail) q->tail->next = m;
  else q->head = m;
  q->tail = m;
  q->cbytes += m->size;
  q->qnum++;
  t->bytes += m->size;
  t->hdrs++;
}

/* 腾出了地方（收走了一条、IPC_SET 把队列调大了）：排着的发送方里放得下的，替它放进去 */
static void senders_retry(lr_msg_tab_t *t, lr_msq_t *q, int64_t now) {
  for (lr_msg_waiter_t *w = q->sq_head, *next; w; w = next) {
    next = w->next;
    if (!fits(q, w->msg->size)) continue;
    lr_msg_t *m = w->msg;
    w->msg = NULL;
    deliver(t, q, m, w->pid, now);
    finish(t, w, 0);
  }
}

/* ── msgget ───────────────────────────────────────────────────────────── */

static int grow(lr_msg_tab_t *t) {
  int cap = t->cap ? t->cap * 2 : 16;
  if (cap > LR_MSGMNI) cap = LR_MSGMNI;
  lr_msq_t **q = realloc(t->q, (size_t)cap * sizeof *q);
  if (!q) return -1;
  t->q = q;
  uint16_t *seq = realloc(t->seq, (size_t)cap * sizeof *seq);
  if (!seq) return -1;
  t->seq = seq;
  for (int i = t->cap; i < cap; i++) t->q[i] = NULL, t->seq[i] = 0;
  t->cap = cap;
  return 0;
}

long lr_msg_get(lr_msg_tab_t *t, const lr_creds_t *c, int32_t key, int flg, int64_t now) {
  if (key != LR_IPC_PRIVATE) {
    for (int i = 0; i < t->cap; i++) {
      lr_msq_t *q = t->q[i];
      if (!q || q->perm.key != key) continue;
      if ((flg & LR_IPC_CREAT) && (flg & LR_IPC_EXCL)) return -EEXIST;
      if (!lr_ipc_may(c, t->owner, &q->perm, lr_ipc_want_of_flg(flg))) return -EACCES;
      return id_of(t, i);
    }
    if (!(flg & LR_IPC_CREAT)) return -ENOENT;
  }
  if (t->used >= LR_MSGMNI) return -ENOSPC;
  int slot = 0;
  while (slot < t->cap && t->q[slot]) slot++;
  if (slot == t->cap && grow(t) != 0) return -ENOMEM;
  lr_msq_t *q = calloc(1, sizeof *q);
  if (!q) return -ENOMEM;
  q->perm.key = key;
  q->perm.uid = q->perm.cuid = c->uid.e;
  q->perm.gid = q->perm.cgid = c->gid.e;
  q->perm.mode = (uint32_t)flg & 0777;
  q->perm.seq = t->seq[slot]++;
  q->qbytes = LR_MSGMNB;
  q->ctime = now;
  t->q[slot] = q;
  t->used++;
  return id_of(t, slot);
}

/* ── msgsnd / msgrcv ──────────────────────────────────────────────────── */

long lr_msg_snd_check(int id, uint64_t size, int64_t type) {
  if (size > LR_MSGMAX || (int64_t)size < 0 || id < 0) return -EINVAL;
  if (type < 1) return -EINVAL;
  return 0;
}

long lr_msg_snd(lr_msg_tab_t *t, const lr_creds_t *c, int32_t pid, int id, lr_msg_t *msg, int flg, int64_t now, lr_msg_waiter_t *w) {
  long rc = lr_msg_snd_check(id, msg->size, msg->type);
  if (rc) return rc;
  lr_msq_t *q = lr_msg_find(t, id, NULL);
  if (!q) return -EINVAL;
  if (!lr_ipc_may(c, t->owner, &q->perm, 2)) return -EACCES;
  if (fits(q, msg->size)) {
    deliver(t, q, msg, pid, now);
    return 0;
  }
  if (flg & LR_IPC_NOWAIT) return -EAGAIN;
  memset(w, 0, sizeof *w);
  w->is_send = 1;
  w->pid = pid;
  w->msg = msg;
  w_add(q, w);
  return LR_IPC_BLOCKED;
}

long lr_msg_rcv(lr_msg_tab_t *t, const lr_creds_t *c, int32_t pid, int id, uint64_t bufsz, int64_t type, int flg, int64_t now,
                lr_msg_waiter_t *w, lr_msg_t **out) {
  *out = NULL;
  if (id < 0 || (int64_t)bufsz < 0) return -EINVAL;
  if ((flg & LR_MSG_COPY) && ((flg & LR_MSG_EXCEPT) || !(flg & LR_IPC_NOWAIT))) return -EINVAL;
  int mode = convert_mode(&type, flg);
  lr_msq_t *q = lr_msg_find(t, id, NULL);
  if (!q) return -EINVAL;
  if (!lr_ipc_may(c, t->owner, &q->perm, 4)) return -EACCES;
  lr_msg_t *prev = NULL, *m = find_msg(q, type, mode, &prev);
  if (m) {
    if (bufsz < m->size && !(flg & LR_MSG_NOERROR)) return -E2BIG;
    if (flg & LR_MSG_COPY) { /* 一份拷贝，队列不动 */
      lr_msg_t *cp = lr_msg_new(m->type, m->size);
      if (!cp) return -ENOMEM;
      memcpy(cp->text, m->text, m->size);
      *out = cp;
      return 0;
    }
    if (prev) prev->next = m->next;
    else q->head = m->next;
    if (q->tail == m) q->tail = prev;
    m->next = NULL;
    q->qnum--;
    q->cbytes -= m->size;
    q->rtime = now;
    q->lrpid = pid;
    t->bytes -= m->size;
    t->hdrs--;
    senders_retry(t, q, now);
    *out = m;
    return 0;
  }
  if (flg & LR_IPC_NOWAIT) return -ENOMSG;
  memset(w, 0, sizeof *w);
  w->pid = pid;
  w->type = type;
  w->mode = mode;
  w->maxsize = (flg & LR_MSG_NOERROR) ? UINT64_MAX : bufsz;
  w_add(q, w);
  return LR_IPC_BLOCKED;
}

/* ── msgctl ───────────────────────────────────────────────────────────── */

/* struct msqid64_ds（120 字节）：msg_perm（48）+ stime rtime ctime cbytes qnum qbytes（各 8）+ lspid lrpid（各 4）+ 两格没用的 */
static void put_ds(uint8_t *o, const lr_msq_t *q) {
  memset(o, 0, LR_MSQDS_SIZE);
  lr_ipc_put_perm(o, &q->perm);
  memcpy(o + 48, &q->stime, 8);
  memcpy(o + 56, &q->rtime, 8);
  memcpy(o + 64, &q->ctime, 8);
  memcpy(o + 72, &q->cbytes, 8);
  memcpy(o + 80, &q->qnum, 8);
  memcpy(o + 88, &q->qbytes, 8);
  const int32_t ls = lr_ipc_pid_out(q->lspid), lr = lr_ipc_pid_out(q->lrpid); /* 照读的那一层 */
  memcpy(o + 96, &ls, 4);
  memcpy(o + 100, &lr, 4);
}

static int max_slot(const lr_msg_tab_t *t) {
  int hi = 0;
  for (int i = 0; i < t->cap; i++)
    if (t->q[i]) hi = i;
  return hi;
}

static void destroy(lr_msg_tab_t *t, int slot) {
  lr_msq_t *q = t->q[slot];
  while (q->rq_head) finish(t, q->rq_head, -EIDRM);
  while (q->sq_head) finish(t, q->sq_head, -EIDRM);
  while (q->head) {
    lr_msg_t *m = q->head;
    q->head = m->next;
    t->bytes -= m->size;
    t->hdrs--;
    free(m);
  }
  t->used--;
  free(q);
  t->q[slot] = NULL;
}

void lr_msg_tab_free(lr_msg_tab_t *t) {
  void (*wake)(lr_msg_waiter_t *, void *) = t->wake;
  t->wake = NULL;
  for (int i = 0; i < t->cap; i++)
    if (t->q[i]) destroy(t, i);
  t->wake = wake;
  free(t->q);
  free(t->seq);
  t->q = NULL;
  t->seq = NULL;
  t->cap = 0;
}

size_t lr_msg_ctl_in(int cmd) { return cmd == LR_IPC_SET ? LR_MSQDS_SIZE : 0; }

long lr_msg_ctl(lr_msg_tab_t *t, const lr_creds_t *c, int id, int cmd, uint8_t *io, int io_ok, size_t *out, int64_t now) {
  *out = 0;
  if (id < 0 || cmd < 0) return -EINVAL;
  int slot = -1;
  lr_msq_t *q = NULL;
  switch (cmd) {
    case LR_IPC_INFO:
    case LR_MSG_INFO: { /* struct msginfo：msgpool msgmap msgmax msgmnb msgmni msgssz msgtql（int）+ msgseg（unsigned short） */
      int32_t v[7] = {LR_MSGMNI * (LR_MSGMNB / 1024), LR_MSGMNB, LR_MSGMAX, LR_MSGMNB, LR_MSGMNI, 16 /* MSGSSZ */, LR_MSGMNB};
      if (cmd == LR_MSG_INFO) v[0] = t->used, v[1] = (int32_t)t->hdrs, v[6] = (int32_t)t->bytes; /* 几个队列、几条、多少字节 */
      uint16_t seg = 0xffff;
      memset(io, 0, LR_MSGINFO_SIZE);
      memcpy(io, v, sizeof v);
      memcpy(io + 28, &seg, 2);
      *out = LR_MSGINFO_SIZE;
      return max_slot(t);
    }
    case LR_IPC_STAT:
    case LR_MSG_STAT:
    case LR_MSG_STAT_ANY:
      if (cmd == LR_IPC_STAT) q = lr_msg_find(t, id, &slot);
      else if (id < t->cap && t->q[id]) q = t->q[id], slot = id; /* MSG_STAT 给的是槽号，回 id */
      if (!q) return -EINVAL;
      if (cmd != LR_MSG_STAT_ANY && !lr_ipc_may(c, t->owner, &q->perm, 4)) return -EACCES;
      put_ds(io, q);
      *out = LR_MSQDS_SIZE;
      return cmd == LR_IPC_STAT ? 0 : id_of(t, slot);
    case LR_IPC_SET: {
      if (!io_ok) return -EFAULT;
      q = lr_msg_find(t, id, &slot);
      if (!q) return -EINVAL;
      if (!lr_ipc_owner(c, t->owner, &q->perm)) return -EPERM;
      uint64_t qbytes;
      memcpy(&qbytes, io + 88, 8);
      if (qbytes > LR_MSGMNB && !lr_creds_ns_capable(c, NULL, LR_CAP_SYS_RESOURCE)) return -EPERM; /* 调到默认上限以上要 CAP_SYS_RESOURCE（最外面那一层的：内核 capable） */
      lr_ipc_set_perm(&q->perm, io);
      q->qbytes = qbytes;
      q->ctime = now;
      senders_retry(t, q, now);
      return 0;
    }
    case LR_IPC_RMID:
      q = lr_msg_find(t, id, &slot);
      if (!q) return -EINVAL;
      if (!lr_ipc_owner(c, t->owner, &q->perm)) return -EPERM;
      destroy(t, slot);
      return 0;
    default: return -EINVAL;
  }
}

/* ── /proc/sysvipc/msg ────────────────────────────────────────────────── */

char *lr_msg_proc_text(const lr_msg_tab_t *t) {
  size_t cap = 160 + (size_t)t->used * 176, n = 0;
  char *o = malloc(cap);
  if (!o) return NULL;
  n += (size_t)snprintf(o + n, cap - n, "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n");
  for (int i = 0; i < t->cap && n < cap; i++) {
    const lr_msq_t *q = t->q[i];
    if (!q) continue;
    n += (size_t)snprintf(o + n, cap - n, "%10d %10d  %4o  %10lu %10lu %5u %5u %5u %5u %5u %5u %10llu %10llu %10llu\n", q->perm.key, lr_ipc_id(q->perm.seq, i), q->perm.mode,
                          (unsigned long)q->cbytes, (unsigned long)q->qnum, (unsigned)lr_ipc_pid_out(q->lspid), (unsigned)lr_ipc_pid_out(q->lrpid), q->perm.uid, q->perm.gid, q->perm.cuid, q->perm.cgid,
                          (unsigned long long)q->stime, (unsigned long long)q->rtime, (unsigned long long)q->ctime);
  }
  return o;
}

#include "../../include/leanroot/core/semtab.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../include/leanroot/core/shmtab.h" /* LR_IPC_PRIVATE / CREAT / EXCL / RMID / SET / STAT / INFO */

/* 回的是**宿主** errno 的负数（shmtab.c 文件头说了为什么）：这里用到 EINVAL EEXIST ENOENT EACCES EPERM ENOSPC ENOMEM
   EIDRM ERANGE E2BIG EFBIG EAGAIN EFAULT。 */

void lr_sem_tab_init(lr_sem_tab_t *t, int x86_layout, void (*wake)(lr_sem_waiter_t *, void *), void *ctx) {
  memset(t, 0, sizeof *t);
  t->x86_layout = x86_layout;
  t->wake = wake;
  t->ctx = ctx;
}

lr_sem_set_t *lr_sem_find(lr_sem_tab_t *t, int id, int *slot) {
  if (id < 0) return NULL;
  int i = lr_ipc_slot_of(id);
  if (i >= t->cap || lr_ipc_seq_of(id) > 0xffff) return NULL;
  lr_sem_set_t *s = t->set[i];
  if (!s || s->perm.seq != (uint16_t)lr_ipc_seq_of(id)) return NULL;
  if (slot) *slot = i;
  return s;
}

static int id_of(const lr_sem_tab_t *t, int slot) { return lr_ipc_id(t->set[slot]->perm.seq, slot); }

/* ── 排队 ─────────────────────────────────────────────────────────────── */

static void q_add(lr_sem_set_t *s, lr_sem_waiter_t *w) {
  w->set = s;
  w->next = NULL;
  w->prev = s->q_tail;
  if (s->q_tail) s->q_tail->next = w;
  else s->q_head = w;
  s->q_tail = w;
}

static void q_del(lr_sem_waiter_t *w) {
  lr_sem_set_t *s = w->set;
  if (!s) return;
  if (w->prev) w->prev->next = w->next;
  else s->q_head = w->next;
  if (w->next) w->next->prev = w->prev;
  else s->q_tail = w->prev;
  w->next = w->prev = NULL;
  w->set = NULL;
}

void lr_sem_cancel(lr_sem_waiter_t *w) { q_del(w); }

/* ── undo 账 ──────────────────────────────────────────────────────────── */

lr_sem_undos_t *lr_sem_undos_new(lr_sem_tab_t *t) {
  lr_sem_undos_t *u = calloc(1, sizeof *u);
  if (!u) return NULL;
  u->refs = 1;
  u->next_all = t->all_undos;
  t->all_undos = u;
  return u;
}

static lr_sem_undo_t *undo_find(lr_sem_undos_t *u, int id) {
  for (lr_sem_undo_t *e = u ? u->head : NULL; e; e = e->next)
    if (e->id == id) return e;
  return NULL;
}

static lr_sem_undo_t *undo_get(lr_sem_undos_t *u, int id, uint32_t nsems) {
  lr_sem_undo_t *e = undo_find(u, id);
  if (e || !u) return e;
  e = calloc(1, sizeof *e);
  if (!e || !(e->adj = calloc(nsems ? nsems : 1, sizeof *e->adj))) {
    free(e);
    return NULL;
  }
  e->id = id;
  e->n = nsems;
  e->next = u->head;
  u->head = e;
  return e;
}

/* 这一组没了（IPC_RMID）：所有进程对它欠着的账都作废 */
static void undo_drop_set(lr_sem_tab_t *t, int id) {
  for (lr_sem_undos_t *u = t->all_undos; u; u = u->next_all)
    for (lr_sem_undo_t **pp = &u->head; *pp;) {
      lr_sem_undo_t *e = *pp;
      if (e->id != id) {
        pp = &e->next;
        continue;
      }
      *pp = e->next;
      free(e->adj);
      free(e);
    }
}

/* SETVAL / SETALL：这一格（semnum < 0 = 每一格）在所有进程的账上清零 */
static void undo_zero(lr_sem_tab_t *t, int id, int semnum) {
  for (lr_sem_undos_t *u = t->all_undos; u; u = u->next_all) {
    lr_sem_undo_t *e = undo_find(u, id);
    if (!e) continue;
    if (semnum < 0) memset(e->adj, 0, e->n * sizeof *e->adj);
    else if ((uint32_t)semnum < e->n) e->adj[semnum] = 0;
  }
}

/* ── 那几步：要么全做、要么一步不做（内核的 perform_atomic_semop_slow）────── */

/* 回 0（做了）、-errno、1（现在做不了；*blocking = 卡在第几步） */
static long try_ops(lr_sem_set_t *s, lr_sem_undo_t *un, const lr_sembuf_t *ops, uint32_t n, int32_t pid, uint32_t *blocking) {
  uint32_t i;
  long result;
  for (i = 0; i < n; i++) {
    struct lr_sem_one *cur = &s->sem[ops[i].num];
    int op = ops[i].op, v = cur->val;
    if (!op && v) goto would_block; /* 等它变成 0 */
    v += op;
    if (v < 0) goto would_block;
    if (v > LR_SEMVMX) {
      result = -ERANGE;
      goto undo;
    }
    if (ops[i].flg & LR_SEM_UNDO) {
      int a = (un ? un->adj[ops[i].num] : 0) - op;
      if (!un || a < -LR_SEMVMX - 1 || a > LR_SEMVMX) { /* 欠的账超出范围也是 ERANGE */
        result = un ? -ERANGE : -ENOMEM;
        goto undo;
      }
      un->adj[ops[i].num] = (int16_t)a;
    }
    cur->val = (uint16_t)v;
  }
  for (i = 0; i < n; i++) s->sem[ops[i].num].pid = pid;
  return 0;
would_block:
  *blocking = i;
  result = (ops[i].flg & LR_IPC_NOWAIT) ? -EAGAIN : 1;
undo:
  while (i-- > 0) {
    struct lr_sem_one *cur = &s->sem[ops[i].num];
    cur->val = (uint16_t)((int)cur->val - ops[i].op);
    if (ops[i].flg & LR_SEM_UNDO) un->adj[ops[i].num] = (int16_t)(un->adj[ops[i].num] + ops[i].op);
  }
  return result;
}

/* 这一组的值变了：排着的人从头挨个再试，能做的替它做掉（内核的 update_queue）。做成了一个会改值的就从头再来一遍
   （它可能让排在前面的人也能做了）。回：有没有人做成 */
static int update(lr_sem_tab_t *t, lr_sem_set_t *s, int id) {
  int any = 0;
  for (int again = 1; again;) {
    again = 0;
    for (lr_sem_waiter_t *w = s->q_head, *next; w; w = next) {
      next = w->next;
      long r = try_ops(s, undo_find(w->undos, id), w->ops, w->nops, w->pid, &w->blocking);
      if (r > 0) continue;
      q_del(w);
      w->done = 1;
      w->result = r;
      if (r == 0) any = 1;
      if (t->wake) t->wake(w, t->ctx);
      if (r == 0 && w->alter) {
        again = 1;
        break;
      }
    }
  }
  return any;
}

/* ── semget ───────────────────────────────────────────────────────────── */

static int grow(lr_sem_tab_t *t) {
  int cap = t->cap ? t->cap * 2 : 16;
  if (cap > LR_SEMMNI) cap = LR_SEMMNI;
  lr_sem_set_t **set = realloc(t->set, (size_t)cap * sizeof *set);
  if (!set) return -1;
  t->set = set;
  uint16_t *seq = realloc(t->seq, (size_t)cap * sizeof *seq);
  if (!seq) return -1;
  t->seq = seq;
  for (int i = t->cap; i < cap; i++) t->set[i] = NULL, t->seq[i] = 0;
  t->cap = cap;
  return 0;
}

long lr_sem_get(lr_sem_tab_t *t, const lr_creds_t *c, int32_t key, int nsems, int flg, int64_t now) {
  if (nsems < 0 || nsems > LR_SEMMSL) return -EINVAL;
  if (key != LR_IPC_PRIVATE) {
    for (int i = 0; i < t->cap; i++) {
      lr_sem_set_t *s = t->set[i];
      if (!s || s->perm.key != key) continue;
      if ((flg & LR_IPC_CREAT) && (flg & LR_IPC_EXCL)) return -EEXIST;
      if ((uint32_t)nsems > s->nsems) return -EINVAL;
      if (!lr_ipc_may(c, t->owner, &s->perm, lr_ipc_want_of_flg(flg))) return -EACCES;
      return id_of(t, i);
    }
    if (!(flg & LR_IPC_CREAT)) return -ENOENT;
  }
  if (!nsems) return -EINVAL;
  if (t->used_sems + (uint64_t)nsems > LR_SEMMNS || t->used >= LR_SEMMNI) return -ENOSPC;
  int slot = 0;
  while (slot < t->cap && t->set[slot]) slot++;
  if (slot == t->cap && grow(t) != 0) return -ENOMEM;
  lr_sem_set_t *s = calloc(1, sizeof *s);
  if (!s || !(s->sem = calloc((size_t)nsems, sizeof *s->sem))) {
    free(s);
    return -ENOMEM;
  }
  s->perm.key = key;
  s->perm.uid = s->perm.cuid = c->uid.e;
  s->perm.gid = s->perm.cgid = c->gid.e;
  s->perm.mode = (uint32_t)flg & 0777;
  s->perm.seq = t->seq[slot]++;
  s->nsems = (uint32_t)nsems;
  s->ctime = now;
  t->set[slot] = s;
  t->used++;
  t->used_sems += (uint64_t)nsems;
  return id_of(t, slot);
}

/* ── semop ────────────────────────────────────────────────────────────── */

long lr_sem_op(lr_sem_tab_t *t, const lr_creds_t *c, int32_t pid, lr_sem_undos_t *undos, int id, const lr_sembuf_t *ops, uint32_t nops,
               int64_t now, lr_sem_waiter_t *w) {
  if (nops < 1 || id < 0) return -EINVAL;
  if (nops > LR_SEMOPM) return -E2BIG;
  uint32_t max = 0;
  int alter = 0, has_undo = 0;
  for (uint32_t i = 0; i < nops; i++) {
    if (ops[i].num > max) max = ops[i].num;
    if (ops[i].flg & LR_SEM_UNDO) has_undo = 1;
    if (ops[i].op) alter = 1;
  }
  lr_sem_set_t *s = lr_sem_find(t, id, NULL);
  if (!s) return -EINVAL;
  if (max >= s->nsems) return -EFBIG;
  if (!lr_ipc_may(c, t->owner, &s->perm, alter ? 2 : 4)) return -EACCES;
  lr_sem_undo_t *un = NULL;
  if (has_undo && !(un = undo_get(undos, id, s->nsems))) return -ENOMEM;
  uint32_t blocking = 0;
  long r = try_ops(s, un, ops, nops, pid, &blocking);
  if (r == 0) {
    if (alter) update(t, s, id);
    s->otime = now;
    return 0;
  }
  if (r < 0) return r;
  memset(w, 0, sizeof *w);
  w->pid = pid;
  w->undos = undos;
  w->ops = ops;
  w->nops = nops;
  w->blocking = blocking;
  w->alter = alter;
  q_add(s, w);
  return LR_IPC_BLOCKED;
}

/* ── semctl ───────────────────────────────────────────────────────────── */

static size_t ds_size(const lr_sem_tab_t *t) { return t->x86_layout ? 104 : 88; }

/* struct semid64_ds：sem_perm（48 字节）+ otime ctime nsems。x86_64 自己那份在两个时间后面各多一格没用的 */
static void put_ds(const lr_sem_tab_t *t, uint8_t *o, const lr_sem_set_t *s) {
  memset(o, 0, ds_size(t));
  lr_ipc_put_perm(o, &s->perm);
  uint64_t n = s->nsems;
  memcpy(o + 48, &s->otime, 8);
  memcpy(o + (t->x86_layout ? 64 : 56), &s->ctime, 8);
  memcpy(o + (t->x86_layout ? 80 : 64), &n, 8);
}

static int max_slot(const lr_sem_tab_t *t) {
  int hi = 0;
  for (int i = 0; i < t->cap; i++)
    if (t->set[i]) hi = i;
  return hi;
}

static void destroy(lr_sem_tab_t *t, int slot) {
  lr_sem_set_t *s = t->set[slot];
  int id = id_of(t, slot);
  undo_drop_set(t, id);
  while (s->q_head) { /* 排着的人：EIDRM */
    lr_sem_waiter_t *w = s->q_head;
    q_del(w);
    w->done = 1;
    w->result = -EIDRM;
    if (t->wake) t->wake(w, t->ctx);
  }
  t->used--;
  t->used_sems -= s->nsems;
  free(s->sem);
  free(s);
  t->set[slot] = NULL;
}

void lr_sem_tab_free(lr_sem_tab_t *t) {
  void (*wake)(lr_sem_waiter_t *, void *) = t->wake;
  t->wake = NULL; /* 收场：不再叫谁 */
  for (int i = 0; i < t->cap; i++)
    if (t->set[i]) destroy(t, i);
  t->wake = wake;
  free(t->set);
  free(t->seq);
  t->set = NULL;
  t->seq = NULL;
  t->cap = 0;
  t->all_undos = NULL; /* 还没放手的账：不在链上了，放手的时候只放自己 */
}

size_t lr_sem_ctl_io(lr_sem_tab_t *t, int id, int cmd, int *in) {
  *in = 0;
  switch (cmd) {
    case LR_IPC_INFO:
    case LR_SEM_INFO: return LR_SEMINFO_SIZE;
    case LR_IPC_STAT:
    case LR_SEM_STAT:
    case LR_SEM_STAT_ANY: return ds_size(t);
    case LR_IPC_SET:
      *in = 1;
      return ds_size(t);
    case LR_SEM_GETALL:
    case LR_SEM_SETALL: {
      lr_sem_set_t *s = lr_sem_find(t, id, NULL);
      *in = cmd == LR_SEM_SETALL;
      return s ? (size_t)s->nsems * 2 : 0;
    }
    default: return 0;
  }
}

static int count_waiting(const lr_sem_set_t *s, int semnum, int zero) {
  int n = 0;
  for (const lr_sem_waiter_t *w = s->q_head; w; w = w->next) {
    const lr_sembuf_t *b = &w->ops[w->blocking];
    if (b->num == semnum && (zero ? b->op == 0 : b->op < 0)) n++;
  }
  return n;
}

long lr_sem_ctl(lr_sem_tab_t *t, const lr_creds_t *c, int32_t pid, int id, int semnum, int cmd, unsigned long arg, uint8_t *io, int io_ok,
                size_t *out, int64_t now) {
  *out = 0;
  if (id < 0) return -EINVAL;
  int slot = -1;
  lr_sem_set_t *s = NULL;
  switch (cmd) {
    case LR_IPC_INFO:
    case LR_SEM_INFO: { /* struct seminfo：semmap semmni semmns semmnu semmsl semopm semume semusz semvmx semaem */
      int32_t v[10] = {LR_SEMMNS, LR_SEMMNI, LR_SEMMNS, LR_SEMMNS, LR_SEMMSL, LR_SEMOPM, LR_SEMOPM, 20 /* SEMUSZ */, LR_SEMVMX, LR_SEMVMX};
      if (cmd == LR_SEM_INFO) v[7] = t->used, v[9] = (int32_t)t->used_sems; /* 现在有几组、一共几个 */
      memcpy(io, v, sizeof v);
      *out = sizeof v;
      return max_slot(t);
    }
    case LR_IPC_STAT:
    case LR_SEM_STAT:
    case LR_SEM_STAT_ANY:
      if (cmd == LR_IPC_STAT) s = lr_sem_find(t, id, &slot);
      else if (id < t->cap && t->set[id]) s = t->set[id], slot = id; /* SEM_STAT 给的是槽号，回 id */
      if (!s) return -EINVAL;
      if (cmd != LR_SEM_STAT_ANY && !lr_ipc_may(c, t->owner, &s->perm, 4)) return -EACCES;
      put_ds(t, io, s);
      *out = ds_size(t);
      return cmd == LR_IPC_STAT ? 0 : id_of(t, slot);
    case LR_IPC_SET:
      if (!io_ok) return -EFAULT; /* 内核先把那份结构拷进来 */
      s = lr_sem_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (!lr_ipc_owner(c, t->owner, &s->perm)) return -EPERM;
      lr_ipc_set_perm(&s->perm, io);
      s->ctime = now;
      return 0;
    case LR_IPC_RMID:
      s = lr_sem_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (!lr_ipc_owner(c, t->owner, &s->perm)) return -EPERM;
      destroy(t, slot);
      return 0;
    case LR_SEM_SETVAL: {
      int val = (int)arg;
      if (val > LR_SEMVMX || val < 0) return -ERANGE; /* 内核先看这个，再看 id */
      s = lr_sem_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (semnum < 0 || (uint32_t)semnum >= s->nsems) return -EINVAL;
      if (!lr_ipc_may(c, t->owner, &s->perm, 2)) return -EACCES;
      undo_zero(t, id, semnum);
      s->sem[semnum].val = (uint16_t)val;
      s->sem[semnum].pid = pid;
      s->ctime = now;
      if (update(t, s, id)) s->otime = now;
      return 0;
    }
    case LR_SEM_GETALL:
    case LR_SEM_SETALL:
    case LR_SEM_GETVAL:
    case LR_SEM_GETPID:
    case LR_SEM_GETNCNT:
    case LR_SEM_GETZCNT:
      s = lr_sem_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (!lr_ipc_may(c, t->owner, &s->perm, cmd == LR_SEM_SETALL ? 2 : 4)) return -EACCES;
      if (cmd == LR_SEM_GETALL) {
        for (uint32_t i = 0; i < s->nsems; i++) memcpy(io + 2 * i, &s->sem[i].val, 2);
        *out = (size_t)s->nsems * 2;
        return 0;
      }
      if (cmd == LR_SEM_SETALL) {
        if (!io_ok) return -EFAULT;
        for (uint32_t i = 0; i < s->nsems; i++) {
          uint16_t v;
          memcpy(&v, io + 2 * i, 2);
          if (v > LR_SEMVMX) return -ERANGE;
        }
        for (uint32_t i = 0; i < s->nsems; i++) {
          memcpy(&s->sem[i].val, io + 2 * i, 2);
          s->sem[i].pid = pid;
        }
        undo_zero(t, id, -1);
        s->ctime = now;
        if (update(t, s, id)) s->otime = now;
        return 0;
      }
      if (semnum < 0 || (uint32_t)semnum >= s->nsems) return -EINVAL;
      if (cmd == LR_SEM_GETVAL) return s->sem[semnum].val;
      if (cmd == LR_SEM_GETPID) return lr_ipc_pid_out(s->sem[semnum].pid); /* 照读的那一层 */
      return count_waiting(s, semnum, cmd == LR_SEM_GETZCNT);
    default: return -EINVAL;
  }
}

/* ── /proc/sysvipc/sem ────────────────────────────────────────────────── */

char *lr_sem_proc_text(const lr_sem_tab_t *t) {
  size_t cap = 128 + (size_t)t->used * 128, n = 0;
  char *o = malloc(cap);
  if (!o) return NULL;
  n += (size_t)snprintf(o + n, cap - n, "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n");
  for (int i = 0; i < t->cap && n < cap; i++) {
    const lr_sem_set_t *s = t->set[i];
    if (!s) continue;
    n += (size_t)snprintf(o + n, cap - n, "%10d %10d  %4o %10u %5u %5u %5u %5u %10llu %10llu\n", s->perm.key, lr_ipc_id(s->perm.seq, i), s->perm.mode, s->nsems,
                          s->perm.uid, s->perm.gid, s->perm.cuid, s->perm.cgid, (unsigned long long)s->otime, (unsigned long long)s->ctime);
  }
  return o;
}

/* ── 进程没了（内核的 exit_sem）───────────────────────────────────────── */

void lr_sem_undos_unref(lr_sem_tab_t *t, lr_sem_undos_t *u, int32_t pid, int64_t now) {
  if (!u || --u->refs > 0) return;
  int listed = 0;
  for (lr_sem_undos_t **pp = &t->all_undos; *pp; pp = &(*pp)->next_all)
    if (*pp == u) {
      *pp = u->next_all;
      listed = 1;
      break;
    }
  while (u->head) {
    lr_sem_undo_t *e = u->head;
    u->head = e->next;
    lr_sem_set_t *s = listed ? lr_sem_find(t, e->id, NULL) : NULL;
    if (s) {
      for (uint32_t i = 0; i < s->nsems && i < e->n; i++) {
        if (!e->adj[i]) continue;
        int v = (int)s->sem[i].val + e->adj[i];
        if (v < 0) v = 0; /* Linux 两头都夹住 */
        if (v > LR_SEMVMX) v = LR_SEMVMX;
        s->sem[i].val = (uint16_t)v;
        s->sem[i].pid = pid;
      }
      update(t, s, e->id);
      s->otime = now;
    }
    free(e->adj);
    free(e);
  }
  free(u);
}

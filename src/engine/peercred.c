/* Unix socket 的「对方是谁」—— 见 peercred.h。tracer 只有一条线程，不加锁。 */
#include "peercred.h"

#include <stdlib.h>
#include <string.h>

static int snap_set(lr_pcsnap_t *s, const lr_creds_t *c) {
  uint32_t *g = NULL;
  if (c->ngroups) {
    g = malloc((size_t)c->ngroups * sizeof *g);
    if (!g) return -1;
    memcpy(g, c->groups, (size_t)c->ngroups * sizeof *g);
  }
  free(s->groups);
  s->kuid = c->uid.e, s->kgid = c->gid.e, s->ngroups = c->ngroups, s->groups = g;
  return 0;
}

/* 按 inode：一圈 4096 格，满了盖最老的（问的时候从新往老找） */
enum { PC_PAIR = 1, PC_LISTENER = 2, PC_CLIENT = 3, PC_KNOWN = 4 /* 按名字配上了的（连的那一头、接出来的那一头）：s 就是答案 */ };
typedef struct {
  unsigned long ino;
  int role;
  lr_pcsnap_t s; /* PAIR / LISTENER 的答案 */
} ient_t;
#define PC_NINO 4096
static ient_t g_ino[PC_NINO];
static unsigned g_ino_next;

static ient_t *ino_add(unsigned long ino, int role) {
  ient_t *e = &g_ino[g_ino_next++ % PC_NINO];
  free(e->s.groups);
  memset(e, 0, sizeof *e);
  e->ino = ino, e->role = role;
  return e;
}
static const ient_t *ino_find(unsigned long ino) {
  if (!ino) return NULL;
  for (unsigned k = 1; k <= PC_NINO && k <= g_ino_next; k++) {
    const ient_t *e = &g_ino[(g_ino_next - k) % PC_NINO];
    if (e->ino == ino) return e;
  }
  return NULL;
}

/* 按线程组号：最近一次 listen / connect 时的身份。512 格，满了扔最久没动过的；进程退出了照留（对方退出了内核照报） */
typedef struct {
  pid_t tg;
  unsigned long stamp;
  int has_l, has_c;
  lr_pcsnap_t l, c;
} tent_t;
#define PC_NTG 512
static tent_t g_tg[PC_NTG];
static unsigned long g_stamp;

static tent_t *tg_get(pid_t tg, int create) {
  tent_t *old = &g_tg[0];
  for (int i = 0; i < PC_NTG; i++) {
    if (g_tg[i].tg == tg && tg > 0) return &g_tg[i];
    if (g_tg[i].stamp < old->stamp) old = &g_tg[i];
  }
  if (!create) return NULL;
  free(old->l.groups);
  free(old->c.groups);
  memset(old, 0, sizeof *old);
  old->tg = tg;
  return old;
}

void lr_pc_listen(pid_t tg, unsigned long ino, const lr_creds_t *c) {
  if (ino) snap_set(&ino_add(ino, PC_LISTENER)->s, c);
  tent_t *t = tg_get(tg, 1);
  if (t && snap_set(&t->l, c) == 0) t->has_l = 1, t->stamp = ++g_stamp;
}

void lr_pc_pair(unsigned long ino0, unsigned long ino1, const lr_creds_t *c) {
  if (ino0) snap_set(&ino_add(ino0, PC_PAIR)->s, c);
  if (ino1) snap_set(&ino_add(ino1, PC_PAIR)->s, c);
}

void lr_pc_connect(pid_t tg, unsigned long ino, const lr_creds_t *c) {
  if (ino) ino_add(ino, PC_CLIENT);
  tent_t *t = tg_get(tg, 1);
  if (t && snap_set(&t->c, c) == 0) t->has_c = 1, t->stamp = ++g_stamp;
}

/* 按名字：监听的那个 listen 那一刻的、连上来还没被 accept 的那几个 connect 那一刻的（先进先出） */
typedef struct qent {
  lr_pcsnap_t s;
  struct qent *next;
} qent_t;
typedef struct nent {
  char name[110];
  int len, has_l, nq;
  lr_pcsnap_t l;
  qent_t *head, *tail;
  unsigned long wait[16]; /* accept 的出口先到了、对面 connect 的出口还没到的（不同进程的停下来的先后 tracer 说不准）：先来先配 */
  int nwait;
  struct nent *next;
} nent_t;
static nent_t *g_names;
static int g_nnames;
static nent_t *name_get(const char *nm, int len, int create) {
  if (len <= 0 || len > (int)sizeof ((nent_t *)0)->name) return NULL;
  for (nent_t *n = g_names; n; n = n->next)
    if (n->len == len && !memcmp(n->name, nm, (size_t)len)) return n;
  if (!create || g_nnames >= 4096) return NULL;
  nent_t *n = calloc(1, sizeof *n);
  if (!n) return NULL;
  memcpy(n->name, nm, (size_t)len), n->len = len;
  n->next = g_names, g_names = n, g_nnames++;
  return n;
}
static void q_clear(nent_t *n) {
  while (n->head) {
    qent_t *q = n->head;
    n->head = q->next;
    free(q->s.groups);
    free(q);
  }
  n->tail = NULL, n->nq = 0;
}
void lr_pc_listen_named(const char *name, int len, const lr_creds_t *c) {
  nent_t *n = name_get(name, len, 1);
  if (!n) return;
  if (snap_set(&n->l, c) == 0) n->has_l = 1;
  q_clear(n); /* 新的一个监听的（同一个名字上原来那个的队不算了） */
  n->nwait = 0;
}
void lr_pc_connect_named(unsigned long ino, const lr_creds_t *c, const char *name, int len) {
  nent_t *n = name_get(name, len, 0);
  if (!n) return;
  if (ino && n->has_l) { /* 连的那一头：对面就是监听的那个（它 listen 那一刻的） */
    ient_t *e = ino_add(ino, PC_KNOWN); /* 清过的 */
    e->s.kuid = n->l.kuid, e->s.kgid = n->l.kgid;
    if (n->l.ngroups && (e->s.groups = malloc((size_t)n->l.ngroups * sizeof *e->s.groups))) {
      memcpy(e->s.groups, n->l.groups, (size_t)n->l.ngroups * sizeof *e->s.groups);
      e->s.ngroups = n->l.ngroups;
    }
  }
  if (n->nwait > 0) { /* 接出来的那个已经在等了 */
    ient_t *e = ino_add(n->wait[0], PC_KNOWN);
    memmove(n->wait, n->wait + 1, (size_t)--n->nwait * sizeof *n->wait);
    snap_set(&e->s, c);
    return;
  }
  if (n->nq >= 4096) return; /* 没人 accept 的排满了：不再记（内核那边 backlog 早满了） */
  qent_t *q = calloc(1, sizeof *q);
  if (!q || snap_set(&q->s, c) != 0) {
    free(q);
    return;
  }
  if (n->tail) n->tail->next = q;
  else n->head = q;
  n->tail = q, n->nq++;
}
void lr_pc_accepted(unsigned long ino, const char *name, int len) {
  nent_t *n = name_get(name, len, 0);
  if (!n || !ino) return;
  if (!n->head) {
    if (n->nwait < (int)(sizeof n->wait / sizeof *n->wait)) n->wait[n->nwait++] = ino;
    return;
  }
  qent_t *q = n->head;
  n->head = q->next;
  if (!n->head) n->tail = NULL;
  n->nq--;
  ient_t *e = ino_add(ino, PC_KNOWN);
  e->s = q->s; /* 搬过去（groups 一起） */
  free(q);
}

const lr_pcsnap_t *lr_pc_find(pid_t peer_tg, unsigned long ino) {
  const ient_t *e = ino_find(ino);
  if (e && (e->role == PC_PAIR || e->role == PC_LISTENER || e->role == PC_KNOWN)) return &e->s;
  const tent_t *t = peer_tg > 0 ? tg_get(peer_tg, 0) : NULL;
  if (!t) return NULL;
  if (e && e->role == PC_CLIENT) return t->has_l ? &t->l : NULL; /* 我是连别人的：对方是监听的那个 */
  return t->has_c ? &t->c : NULL;                                /* accept 出来的：对方是连上来的那个 */
}

void lr_pc_forget(pid_t tg) {
  tent_t *t = tg > 0 ? tg_get(tg, 0) : NULL;
  if (!t) return;
  free(t->l.groups);
  free(t->c.groups);
  memset(t, 0, sizeof *t);
}

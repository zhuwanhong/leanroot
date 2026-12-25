#include "tracee.h"
#include "leanroot/core/bpf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mounts.h"
#include "ptrace.h"

lr_tracee_t *lr_tracee_add(lr_tracees_t *t, pid_t pid, int is_main) {
  lr_tracee_t *e = calloc(1, sizeof *e);
  if (!e) return NULL;
  e->pid = pid;
  e->is_main = is_main;
  e->tgid = is_main ? pid : 0;
  e->dumpable = 1;
  e->pending_ret = LR_NO_PENDING;
  e->gd_fd = -1;
  e->st_fd = -1;
  e->rl_fd = -1;
  e->st_path = NULL;
  e->ren_ov = NULL;
  e->next = t->head;
  t->head = e;
  return e;
}

lr_tracee_t *lr_tracee_find(lr_tracees_t *t, pid_t pid) {
  for (lr_tracee_t *e = t->head; e; e = e->next)
    if (e->pid == pid) return e;
  return NULL;
}

static struct {
  pid_t pid;
  uint32_t uid, gid;
  uint32_t euid, egid; /* 有效的（SCM_CREDENTIALS、SO_PEERCRED 报的是这个） */
} g_ghost[64];
static unsigned g_nghost;
int lr_tracee_ghost(pid_t pid, uint32_t *kuid, uint32_t *kgid) {
  for (unsigned i = 0; i < sizeof g_ghost / sizeof *g_ghost; i++)
    if (g_ghost[i].pid == pid && pid > 0) {
      *kuid = g_ghost[i].uid, *kgid = g_ghost[i].gid;
      return 1;
    }
  return 0;
}
int lr_tracee_ghost_e(pid_t pid, uint32_t *kuid, uint32_t *kgid) {
  for (unsigned i = 0; i < sizeof g_ghost / sizeof *g_ghost; i++)
    if (g_ghost[i].pid == pid && pid > 0) {
      *kuid = g_ghost[i].euid, *kgid = g_ghost[i].egid;
      return 1;
    }
  return 0;
}

void lr_tracee_del(lr_tracees_t *t, pid_t pid) {
  lr_tracee_t **pp = &t->head;
  while (*pp) {
    if ((*pp)->pid == pid) {
      lr_tracee_t *dead = *pp;
      *pp = dead->next;
      {  /* 记一笔它的真 uid / gid（lr_tracee_ghost） */
        const unsigned k = g_nghost++ % (sizeof g_ghost / sizeof *g_ghost);
        g_ghost[k].pid = dead->pid, g_ghost[k].uid = dead->cred.uid.r, g_ghost[k].gid = dead->cred.gid.r;
        g_ghost[k].euid = dead->cred.uid.e, g_ghost[k].egid = dead->cred.gid.e;
      }
      free(dead->st_path);
      free(dead->ren_ov);
      free(dead->mm_cap);
      free(dead->guest_exe);
      free(dead->guest_cmdline);
      free(dead->guest_auxv);
      free(dead->gp);
      free(dead->gp_wait);
      free(dead->l2s_open_host);
      free(dead->l2s_open_target);
      lr_fsroot_unref(dead->fs);
      lr_mntns_unref(dead->ns);
      free(dead->stat_host);
      free(dead->st_mnt_sess);
      free(dead->own_new);
      free(dead->acl_chmod_host);
      free(dead->op_guest);
      free(dead->cwd_guest);
      free(dead->chdir_guest);
      free(dead->dir_open_guest);
      free(dead->fdfilt);
      lr_tracee_scratch_detach(dead);
      lr_creds_free(&dead->cred);
      if (dead->clone_cred) { lr_creds_free(dead->clone_cred); free(dead->clone_cred); }
      lr_nsobj_unref(dead->uts);
      lr_nsobj_unref(dead->tns);
      lr_nsobj_unref(dead->tnsc);
      lr_nsobj_unref(dead->pidns);
      lr_nsobj_unref(dead->pidns_c);
      lr_nsobj_unref(dead->clone_newpid);
      lr_nsobj_unref(dead->ipc);
      lr_nsobj_unref(dead->cgns);
      lr_nsobj_unref(dead->netns);
      lr_bpf_put(dead->sec_chain);
      lr_bpf_put(dead->sec_pending);
      if (dead->perm_fix) { chmod(dead->perm_fix, dead->perm_fix_mode); free(dead->perm_fix); }
      free(dead->net_caps);
      if (dead->idf_unlink) { unlink(dead->idf_unlink); free(dead->idf_unlink); }
      free(dead);
      return;
    }
    pp = &(*pp)->next;
  }
}

int lr_tracee_count(lr_tracees_t *t) {
  int n = 0;
  for (lr_tracee_t *e = t->head; e; e = e->next) n++;
  return n;
}

int lr_tracee_alive(lr_tracees_t *t) {
  for (lr_tracee_t *e = t->head; e; e = e->next)
    if (!e->exited) return 1;
  return 0;
}

/* ── scratch 区（见 tracee.h 的 lr_scratch_t）────────────────────────── */

static void scratch_unref(lr_scratch_t *s) {
  if (s && --s->refs <= 0) {
    free(s->live);
    free(s);
  }
}

/* 收回 owner 手上的段：all = 全部；否则只收 gen 不是 keep_gen 的（上一轮以前的）。 */
static void scratch_drop(lr_scratch_t *s, pid_t owner, int all, unsigned keep_gen) {
  if (!s) return;
  size_t w = 0;
  for (size_t i = 0; i < s->nlive; i++) {
    if (s->live[i].owner == owner && (all || s->live[i].gen != keep_gen)) continue;
    s->live[w++] = s->live[i];
  }
  s->nlive = w;
}

int lr_tracee_scratch_attach(lr_tracee_t *e, unsigned long base, size_t len) {
  lr_tracee_scratch_detach(e);
  if (len <= LR_SCRATCH_PIN) return -1;
  lr_scratch_t *s = calloc(1, sizeof *s);
  if (!s) return -1;
  s->base = base;
  s->len = len;
  s->refs = 1;
  e->scratch = s;
  return 0;
}

void lr_tracee_scratch_share(lr_tracee_t *child, const lr_tracee_t *parent) {
  lr_tracee_scratch_detach(child);
  if (!parent->scratch) return;
  child->scratch = parent->scratch;
  child->scratch->refs++;
}

void lr_tracee_scratch_detach(lr_tracee_t *e) {
  if (!e->scratch) return;
  scratch_drop(e->scratch, e->pid, 1, 0);
  scratch_unref(e->scratch);
  e->scratch = NULL;
}

void lr_tracee_scratch_begin(lr_tracee_t *e) {
  e->scratch_gen++;
  e->scratch_oom = 0;
  e->xlate_fail = 0;
}

void lr_tracee_scratch_end(lr_tracee_t *e) {
  scratch_drop(e->scratch, e->pid, 0, e->scratch_gen);
}

unsigned long lr_tracee_scratch(lr_tracee_t *e, size_t want) {
  lr_scratch_t *s = e->scratch;
  want = (want + 15) & ~(size_t)15;
  if (!s || want == 0 || want > s->len - LR_SCRATCH_PIN) goto oom;
  /* 首次适配：从低往高找第一个放得下的空当。单线程的进程翻来覆去用的就是区头那几页，
     不会把整块 1MB 都摸一遍（滚着用的话每个进程迟早占满 1MB 的物理内存）。 */
  unsigned long lo = s->base + LR_SCRATCH_PIN, end = s->base + s->len;
  size_t i = 0;
  for (; i < s->nlive; i++) {
    if (s->live[i].lo >= lo + want) break; /* [lo, 这一段) 放得下 */
    if (s->live[i].hi > lo) lo = s->live[i].hi;
  }
  if (lo + want > end) goto oom;
  if (s->nlive == s->cap) {
    size_t cap = s->cap ? s->cap * 2 : 16;
    struct lr_scratch_live *g = realloc(s->live, cap * sizeof *g);
    if (!g) goto oom;
    s->live = g;
    s->cap = cap;
  }
  memmove(&s->live[i + 1], &s->live[i], (s->nlive - i) * sizeof *s->live);
  s->live[i].lo = lo;
  s->live[i].hi = lo + want;
  s->live[i].owner = e->pid;
  s->live[i].gen = e->scratch_gen;
  s->nlive++;
  return lo;
oom:
  e->scratch_oom = 1;
  return 0;
}

unsigned long lr_tracee_scratch_put(lr_tracee_t *e, const void *buf, size_t len) {
  unsigned long a = lr_tracee_scratch(e, len);
  if (!a) return 0;
  if (lr_write_mem(e->pid, a, buf, len) != 0) {
    /* 区被 guest 自己 munmap / mprotect 掉了之类：这一段留在账上到这一轮结束，没关系 */
    e->scratch_oom = 1;
    return 0;
  }
  return a;
}

unsigned long lr_tracee_scratch_pin(lr_tracee_t *e, const char *s) {
  size_t n = strlen(s) + 1;
  if (!e->scratch || n > LR_SCRATCH_PIN) return 0;
  if (lr_write_mem(e->pid, e->scratch->base, s, n) != 0) return 0;
  return e->scratch->base;
}

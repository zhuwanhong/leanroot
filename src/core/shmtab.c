#include "../../include/leanroot/core/shmtab.h"
#include "../../include/leanroot/core/ipcperm.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 回的是**宿主** errno 的负数（ENOENT / EEXIST / EINVAL / EACCES / EPERM / ENOSPC / ENOMEM）：leanroot 的宿主就是 Linux、原样交给客体；
   非 Linux 宿主由调用方自行转换为 Linux 错误号。 */

#define SEQ_SHIFT 15 /* id = 序号 << 15 | 槽号（Linux 的 IPCMNI_SHIFT） */
#define SHMMIN 1
#define SHMMAX 0xFEFFFFFFFFFFFFFFull /* ULONG_MAX - 2^24（Linux 默认） */
#define SHMALL 0xFEFFFFFFFFFFFFFFull

void lr_shm_tab_init(lr_shm_tab_t *t, uint64_t page, void *(*make)(uint64_t, void *), void (*drop)(void *, void *), void *ctx) {
  memset(t, 0, sizeof *t);
  t->page = page;
  t->make = make;
  t->drop = drop;
  t->ctx = ctx;
}

static void destroy(lr_shm_tab_t *t, int slot) {
  lr_shm_seg_t *s = t->seg[slot];
  if (t->drop) t->drop(s->backing, t->ctx);
  free(s);
  t->seg[slot] = NULL;
  t->used--;
}

void lr_shm_tab_free(lr_shm_tab_t *t) {
  for (int i = 0; i < LR_SHMMNI; i++)
    if (t->seg[i]) destroy(t, i);
}

lr_shm_seg_t *lr_shm_find(lr_shm_tab_t *t, int id, int *slot) {
  if (id < 0 || (id & ((1 << SEQ_SHIFT) - 1)) >= LR_SHMMNI || (id >> SEQ_SHIFT) > 0xffff) return NULL;
  int i = id & ((1 << SEQ_SHIFT) - 1);
  lr_shm_seg_t *s = t->seg[i];
  if (!s || s->seq != (uint16_t)(id >> SEQ_SHIFT)) return NULL;
  if (slot) *slot = i;
  return s;
}

int lr_shm_id(const lr_shm_tab_t *t, int slot) { return (int)t->seg[slot]->seq << SEQ_SHIFT | slot; }

static int in_groups(const lr_creds_t *c, uint32_t g) {
  if (c->gid.e == g) return 1;
  for (uint32_t i = 0; i < c->ngroups; i++)
    if (c->groups[i] == g) return 1;
  return 0;
}

/* ipc/util.c 的 ipcperms：属主 / 创建者看高三位、同组看中间三位、别人看低三位 */
int lr_shm_may(const lr_creds_t *c, const struct lr_userns *owner, const lr_shm_seg_t *s, int want) {
  if (lr_creds_ns_capable(c, owner, LR_CAP_IPC_OWNER)) return 1; /* 在这个 IPC 命名空间归的那一层（ipcperm.h） */
  int granted = (c->uid.e == s->uid || c->uid.e == s->cuid)            ? (int)(s->mode >> 6)
                : (in_groups(c, s->gid) || in_groups(c, s->cgid)) ? (int)(s->mode >> 3)
                                                                   : (int)s->mode;
  return (want & ~granted & 7) == 0;
}

static int owner_or_root(const lr_creds_t *c, const struct lr_userns *owner, const lr_shm_seg_t *s) {
  return lr_creds_ns_capable(c, owner, LR_CAP_SYS_ADMIN) || c->uid.e == s->uid || c->uid.e == s->cuid;
}

static void maybe_destroy(lr_shm_tab_t *t, int slot) {
  lr_shm_seg_t *s = t->seg[slot];
  if (s && (s->mode & LR_SHM_DEST) && s->nattch == 0) destroy(t, slot);
}

long lr_shm_get(lr_shm_tab_t *t, const lr_creds_t *c, int32_t pid, int32_t key, uint64_t size, int flg, int64_t now) {
  if (key != LR_IPC_PRIVATE) {
    for (int i = 0; i < LR_SHMMNI; i++) {
      lr_shm_seg_t *s = t->seg[i];
      if (!s || s->key != key || (s->mode & LR_SHM_DEST)) continue;
      if ((flg & LR_IPC_CREAT) && (flg & LR_IPC_EXCL)) return -EEXIST;
      if (size > s->size) return -EINVAL;
      /* 要的权限是 flg 低 9 位三组的并（ipcperms 的 requested_mode） */
      if (!lr_shm_may(c, t->owner, s, ((flg >> 6) | (flg >> 3) | flg) & 7)) return -EACCES;
      return lr_shm_id(t, i);
    }
    if (!(flg & LR_IPC_CREAT)) return -ENOENT;
  }
  if (size < SHMMIN || size > SHMMAX) return -EINVAL;
  if (t->used >= LR_SHMMNI) return -ENOSPC;
  int slot = 0;
  while (t->seg[slot]) slot++;
  lr_shm_seg_t *s = calloc(1, sizeof *s);
  if (!s) return -ENOMEM;
  s->backing = t->make ? t->make((size + t->page - 1) / t->page * t->page, t->ctx) : NULL;
  if (t->make && !s->backing) {
    free(s);
    return -ENOMEM;
  }
  s->key = key;
  s->size = size;
  s->uid = s->cuid = c->uid.e;
  s->gid = s->cgid = c->gid.e;
  s->mode = (uint32_t)flg & 0777;
  s->seq = t->seq[slot]++;
  s->ctime = now;
  s->cpid = pid;
  t->seg[slot] = s;
  t->used++;
  return lr_shm_id(t, slot);
}

long lr_shm_at_check(lr_shm_tab_t *t, const lr_creds_t *c, int id, int flg, uint64_t *addr, lr_shm_seg_t **seg, uint64_t *len) {
  uint64_t lba = t->page; /* SHMLBA：aarch64、x86_64 上都是一页 */
  if (*addr && (*addr & (lba - 1))) {
    if (!(flg & LR_SHM_RND)) return -EINVAL;
    *addr &= ~(lba - 1);
    if (!*addr && (flg & LR_SHM_REMAP)) return -EINVAL; /* 取整之后是 0：Linux 不许 REMAP 到 0 */
  }
  lr_shm_seg_t *s = lr_shm_find(t, id, NULL);
  if (!s) return -EINVAL;
  if (!lr_shm_may(c, t->owner, s, (flg & LR_SHM_RDONLY) ? 4 : 6)) return -EACCES;
  *seg = s;
  *len = (s->size + t->page - 1) / t->page * t->page;
  return 0;
}

void lr_shm_attached(lr_shm_tab_t *t, int id, int32_t pid, int64_t now) {
  lr_shm_seg_t *s = lr_shm_find(t, id, NULL);
  if (!s) return;
  s->nattch++;
  s->atime = now;
  s->lpid = pid;
}

void lr_shm_detached(lr_shm_tab_t *t, int id, int32_t pid, int64_t now) {
  int slot;
  lr_shm_seg_t *s = lr_shm_find(t, id, &slot);
  if (!s) return;
  if (s->nattch) s->nattch--;
  s->dtime = now;
  if (pid) s->lpid = pid;
  maybe_destroy(t, slot);
}

void lr_shm_forked(lr_shm_tab_t *t, int id) {
  lr_shm_seg_t *s = lr_shm_find(t, id, NULL);
  if (s) s->nattch++;
}

size_t lr_shm_ctl_in(int cmd) { return cmd == LR_IPC_SET ? LR_SHMDS_SIZE : 0; }

/* struct shmid64_ds（asm-generic 64 位，112 字节）：shm_perm（ipc64_perm：key uid gid cuid cgid mode seq，48 字节）+ 段的那几格 */
static void put_ds(uint8_t *o, const lr_shm_seg_t *s) {
  memset(o, 0, LR_SHMDS_SIZE);
  memcpy(o + 0, &s->key, 4);
  memcpy(o + 4, &s->uid, 4);
  memcpy(o + 8, &s->gid, 4);
  memcpy(o + 12, &s->cuid, 4);
  memcpy(o + 16, &s->cgid, 4);
  memcpy(o + 20, &s->mode, 4);
  memcpy(o + 24, &s->seq, 2);
  memcpy(o + 48, &s->size, 8);
  memcpy(o + 56, &s->atime, 8);
  memcpy(o + 64, &s->dtime, 8);
  memcpy(o + 72, &s->ctime, 8);
  const int32_t cp = lr_ipc_pid_out(s->cpid), lp = lr_ipc_pid_out(s->lpid); /* 照读的那一层 */
  memcpy(o + 80, &cp, 4);
  memcpy(o + 84, &lp, 4);
  memcpy(o + 88, &s->nattch, 8);
}

static int max_slot(const lr_shm_tab_t *t) {
  int hi = 0;
  for (int i = 0; i < LR_SHMMNI; i++)
    if (t->seg[i]) hi = i;
  return hi;
}

long lr_shm_ctl(lr_shm_tab_t *t, const lr_creds_t *c, int id, int cmd, uint8_t io[LR_SHMDS_SIZE], size_t *out, int64_t now) {
  *out = 0;
  if (cmd < 0 || id < 0) return -EINVAL;
  int slot = -1;
  lr_shm_seg_t *s = NULL;
  switch (cmd) {
    case LR_IPC_INFO: { /* struct shminfo64：shmmax shmmin shmmni shmseg shmall + 4 格没用的（都是 unsigned long，72 字节） */
      uint64_t v[9] = {SHMMAX, SHMMIN, LR_SHMMNI, LR_SHMMNI, SHMALL, 0, 0, 0, 0};
      memcpy(io, v, sizeof v);
      *out = sizeof v;
      return max_slot(t);
    }
    case LR_SHM_INFO: { /* struct shm_info：used_ids（int，补齐到 8）+ shm_tot shm_rss shm_swp swap_attempts swap_successes（48 字节） */
      memset(io, 0, 48);
      int32_t used = t->used;
      uint64_t pages = 0;
      for (int i = 0; i < LR_SHMMNI; i++)
        if (t->seg[i]) pages += (t->seg[i]->size + t->page - 1) / t->page;
      memcpy(io, &used, 4);
      memcpy(io + 8, &pages, 8);  /* shm_tot（页数） */
      memcpy(io + 16, &pages, 8); /* shm_rss：驻留了多少没法知道，报上限 */
      *out = 48;
      return max_slot(t);
    }
    case LR_IPC_STAT:
    case LR_SHM_STAT:
    case LR_SHM_STAT_ANY:
      if (cmd == LR_IPC_STAT) s = lr_shm_find(t, id, &slot);
      else if (id < LR_SHMMNI && t->seg[id]) s = t->seg[id], slot = id; /* SHM_STAT 给的是槽号，回 id */
      if (!s) return -EINVAL;
      if (cmd != LR_SHM_STAT_ANY && !lr_shm_may(c, t->owner, s, 4)) return -EACCES;
      put_ds(io, s);
      *out = LR_SHMDS_SIZE;
      return cmd == LR_IPC_STAT ? 0 : lr_shm_id(t, slot);
    case LR_IPC_SET: {
      s = lr_shm_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (!owner_or_root(c, t->owner, s)) return -EPERM;
      uint32_t uid, gid, mode;
      memcpy(&uid, io + 4, 4);
      memcpy(&gid, io + 8, 4);
      memcpy(&mode, io + 20, 4);
      s->uid = uid;
      s->gid = gid;
      s->mode = (s->mode & ~0777u) | (mode & 0777u);
      s->ctime = now;
      return 0;
    }
    case LR_IPC_RMID:
      s = lr_shm_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (!owner_or_root(c, t->owner, s)) return -EPERM;
      s->mode |= LR_SHM_DEST;
      s->key = LR_IPC_PRIVATE; /* 键马上作废：再 shmget 同一个键是新的一段 */
      s->ctime = now;
      maybe_destroy(t, slot);
      return 0;
    case LR_SHM_LOCK:
    case LR_SHM_UNLOCK:
      s = lr_shm_find(t, id, &slot);
      if (!s) return -EINVAL;
      if (!owner_or_root(c, t->owner, s)) return -EPERM;
      if (cmd == LR_SHM_LOCK) s->mode |= LR_SHM_LOCKED; /* 只记一笔：锁不了页（移动设备上通常不支持） */
      else s->mode &= ~(uint32_t)LR_SHM_LOCKED;
      return 0;
    default: return -EINVAL;
  }
}

int32_t (*lr_ipc_pid_view)(int32_t pid); /* ipcperm.h */

/* ── /proc/sysvipc/shm ────────────────────────────────────────────────── */

char *lr_shm_proc_text(const lr_shm_tab_t *t) {
  size_t cap = 200 + (size_t)t->used * 224, n = 0;
  char *o = malloc(cap);
  if (!o) return NULL;
  n += (size_t)snprintf(o + n, cap - n,
                        "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n");
  for (int i = 0; i < LR_SHMMNI && n < cap; i++) {
    const lr_shm_seg_t *s = t->seg[i];
    if (!s) continue;
    n += (size_t)snprintf(o + n, cap - n, "%10d %10d  %4o %21lu %5u %5u  %5lu %5u %5u %5u %5u %10llu %10llu %10llu %21lu %21lu\n", s->key, lr_shm_id(t, i), s->mode,
                          (unsigned long)s->size, (unsigned)lr_ipc_pid_out(s->cpid), (unsigned)lr_ipc_pid_out(s->lpid), (unsigned long)s->nattch, s->uid, s->gid, s->cuid, s->cgid,
                          (unsigned long long)s->atime, (unsigned long long)s->dtime, (unsigned long long)s->ctime, 0ul, 0ul);
  }
  return o;
}

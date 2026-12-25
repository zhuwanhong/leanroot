#include "../../include/leanroot/core/creds.h"

#include <errno.h>
#include <stdarg.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* root 的那一份能力（内核 init_cred；新的一层用户命名空间里也是这样 —— set_cred_user_ns） */
static void caps_root(lr_creds_t *c) {
  c->cap_prm = c->cap_eff = c->cap_bnd = LR_CAP_FULL;
  c->cap_inh = c->cap_amb = 0;
  c->securebits = 0;
}

void lr_creds_init(lr_creds_t *c) {
  memset(c, 0, sizeof *c);
  caps_root(c);
}

void lr_creds_start(lr_creds_t *c, uint32_t uid, uint32_t gid) {
  c->uid = (lr_idset_t){uid, uid, uid, uid};
  c->gid = (lr_idset_t){gid, gid, gid, gid};
  caps_root(c);
  if (uid != 0) c->cap_prm = c->cap_eff = 0;
}

void lr_creds_free(lr_creds_t *c) {
  free(c->groups);
  c->groups = NULL;
  c->ngroups = 0;
  lr_userns_unref(c->ns);
  c->ns = NULL;
}

int lr_creds_copy(lr_creds_t *dst, const lr_creds_t *src) {
  lr_creds_free(dst);
  dst->uid = src->uid;
  dst->gid = src->gid;
  dst->ns = lr_userns_ref(src->ns);
  dst->cap_inh = src->cap_inh, dst->cap_prm = src->cap_prm, dst->cap_eff = src->cap_eff;
  dst->cap_bnd = src->cap_bnd, dst->cap_amb = src->cap_amb;
  dst->securebits = src->securebits;
  dst->nnp = src->nnp;
  if (src->ngroups == 0) return 0;
  dst->groups = malloc(src->ngroups * sizeof *dst->groups);
  if (!dst->groups) return -1;
  memcpy(dst->groups, src->groups, src->ngroups * sizeof *dst->groups);
  dst->ngroups = src->ngroups;
  return 0;
}

/* 这一层的 0 在最外面那一层是几（没映射：LR_NO_ID） */
static uint32_t root_of(const lr_creds_t *c) { return c->ns ? lr_userns_make_k(c->ns, LR_UNS_UID, 0) : 0; }

long lr_creds_exec(lr_creds_t *c, const lr_fcaps_t *fc, int *secure) {
  const uint32_t root = root_of(c);
  const int is_root_e = root != LR_NO_ID && c->uid.e == root, is_root_r = root != LR_NO_ID && c->uid.r == root;
  uint64_t prm = 0;
  int effective = 0;
  if (fc) {
    /* 文件能力（内核 bprm_caps_from_vfs_caps）：pP' = (限定集 & fP) | (pI & fI)；要的给不全、又带 effective 的不让跑 */
    effective = fc->eff;
    prm = (c->cap_bnd & fc->prm) | (c->cap_inh & fc->inh);
    if (effective && (fc->prm & LR_CAP_FULL & ~prm)) return -EPERM;
  }
  /* 那一层的 0（内核 handle_privileged_root；securebits 的 NOROOT 关掉它）。有文件能力的 setuid-root 程序不在这里 —— setuid 位本来就不认 */
  if (!(c->securebits & LR_SECBIT_NOROOT)) {
    if (is_root_e || is_root_r) prm = c->cap_bnd | c->cap_inh;
    if (is_root_e) effective = 1;
  }
  /* no_new_privs：拿不到原来 permitted 里没有的（内核 LSM_UNSAFE_NO_NEW_PRIVS 那一支） */
  if (c->nnp && (prm & ~c->cap_prm)) prm &= c->cap_prm;
  if (fc) c->cap_amb = 0; /* 有文件能力的：ambient 作废 */
  prm |= c->cap_amb;
  c->cap_prm = prm;
  c->cap_eff = effective ? prm : c->cap_amb;
  c->securebits &= ~LR_SECBIT_KEEP_CAPS;
  c->uid.s = c->uid.fs = c->uid.e;
  c->gid.s = c->gid.fs = c->gid.e;
  /* 提了权（内核 bprm->secureexec）：不是那一层真的 0、却拿到了 effective、或者 permitted 比 ambient 多 */
  if (secure) *secure = !is_root_r && (effective || (prm & ~c->cap_amb));
  return 0;
}

uint32_t lr_creds_show(const lr_creds_t *c, int which, uint32_t kid) { return lr_userns_from_k_munged(c->ns, which, kid); }

int lr_creds_capable(const lr_creds_t *c, int cap) { return cap >= 0 && cap <= LR_CAP_LAST && (c->cap_eff >> cap & 1); }

int lr_creds_ns_capable(const lr_creds_t *c, const lr_userns_t *target, int cap) {
  for (const lr_userns_t *ns = target;;) {
    if (ns == c->ns) return lr_creds_capable(c, cap);
    if (lr_userns_level(ns) <= lr_userns_level(c->ns)) return 0; /* 不在自己下面 */
    if (ns->parent == c->ns && ns->owner == c->uid.e) return 1; /* 自己下面那一格是自己（有效 uid）建的：那下面全归自己 */
    ns = ns->parent;
  }
}

/* uid 改了之后能力怎么变（内核 cap_task_fix_setuid / cap_emulate_setxuid；securebits 的 NO_SETUID_FIXUP 关掉它）：
   真的、有效的、保存的原来有一个是这一层的 0、现在一个都不是了 → permitted、effective 清掉（keepcaps 开着的留着），ambient 一律清掉；
   有效的离开 0 → effective 清掉；回到 0 → effective = permitted。fsuid 离开 / 回到 0：文件那几样（LR_CAP_FS_SET）跟着丢 / 拿回 */
static void fix_caps(lr_creds_t *c, const lr_idset_t *o, const lr_idset_t *n, int fs) {
  if (c->securebits & LR_SECBIT_NO_SETUID_FIXUP) return;
  const uint32_t root = root_of(c);
  if (root == LR_NO_ID) return;
  if (fs) {
    if (o->fs == root && n->fs != root) c->cap_eff &= ~LR_CAP_FS_SET;
    if (o->fs != root && n->fs == root) c->cap_eff |= c->cap_prm & LR_CAP_FS_SET;
    return;
  }
  const int was = o->r == root || o->e == root || o->s == root, is = n->r == root || n->e == root || n->s == root;
  if (was && !is) {
    if (!(c->securebits & LR_SECBIT_KEEP_CAPS)) c->cap_prm = c->cap_eff = 0;
    c->cap_amb = 0;
  }
  if (o->e == root && n->e != root) c->cap_eff = 0;
  if (o->e != root && n->e == root) c->cap_eff = c->cap_prm;
}

/* 这个值是不是 o 的真 / 有效 / 保存之一 */
static int one_of(const lr_idset_t *o, uint32_t v) {
  return v == o->r || v == o->e || v == o->s;
}

/*
 * 照内核 kernel/sys.c（__sys_setuid / __sys_setreuid / __sys_setresuid / __sys_setfsuid，gid 那几个同形）。
 * capable = 在自己那一层有能力（lr_creds_capable）：最外面那一层就是有效 uid 是 0 —— root 的 CAP_SETUID、CAP_SETGID 都跟着有效 uid 走
 * （有效 uid 离开 0 那一刻就没了）；里面那一层的看 caps。
 */
long lr_creds_setid(lr_creds_t *c, int which, int how, uint32_t a, uint32_t b, uint32_t d) {
  const int capable = lr_creds_capable(c, which == LR_ID_UID ? LR_CAP_SETUID : LR_CAP_SETGID);
  lr_idset_t *ids = which == LR_ID_UID ? &c->uid : &c->gid;
  const lr_idset_t o = *ids;
  lr_idset_t n = o;
  /* 自己那一层的数 → 最外面那一层的（LR_ID_UNCHANGED 就是 LR_NO_ID，翻过去还是它） */
  const uint32_t ka = lr_userns_make_k(c->ns, which, a), kb = lr_userns_make_k(c->ns, which, b), kd = lr_userns_make_k(c->ns, which, d);
  if (how == LR_SETFS) {
    /* 永远回原来那个（自己那一层里看的）；翻不出来什么都不改；改不改看权限 */
    const uint32_t old = lr_creds_show(c, which, o.fs);
    if (ka != LR_NO_ID && ka != o.fs && (capable || one_of(&o, ka))) {
      ids->fs = ka;
      if (which == LR_ID_UID) fix_caps(c, &o, ids, 1);
    }
    return (long)old;
  }
  if ((a != LR_ID_UNCHANGED && ka == LR_NO_ID) || (how != LR_SET && b != LR_ID_UNCHANGED && kb == LR_NO_ID) ||
      (how == LR_SETRES && d != LR_ID_UNCHANGED && kd == LR_NO_ID))
    return -EINVAL;
  a = ka, b = kb, d = kd;
  switch (how) {
    case LR_SET:
      if (a == LR_ID_UNCHANGED) return -EINVAL;
      if (capable) {
        n.r = n.s = a;
      } else if (a != o.r && a != o.s) {
        return -EPERM;
      }
      n.e = n.fs = a;
      break;
    case LR_SETRE:
      if (a != LR_ID_UNCHANGED) {
        if (!capable && a != o.r && a != o.e) return -EPERM;
        n.r = a;
      }
      if (b != LR_ID_UNCHANGED) {
        if (!capable && !one_of(&o, b)) return -EPERM;
        n.e = b;
      }
      /* 真的改了、或者有效的改成了不等于原来真的那个：保存的跟着有效的走 */
      if (a != LR_ID_UNCHANGED || (b != LR_ID_UNCHANGED && b != o.r)) n.s = n.e;
      n.fs = n.e;
      break;
    case LR_SETRES:
      if (!capable) {
        if (a != LR_ID_UNCHANGED && !one_of(&o, a)) return -EPERM;
        if (b != LR_ID_UNCHANGED && !one_of(&o, b)) return -EPERM;
        if (d != LR_ID_UNCHANGED && !one_of(&o, d)) return -EPERM;
      }
      if (a != LR_ID_UNCHANGED) n.r = a;
      if (b != LR_ID_UNCHANGED) n.e = b;
      if (d != LR_ID_UNCHANGED) n.s = d;
      n.fs = n.e;
      break;
    default:
      return -EINVAL;
  }
  *ids = n;
  if (which == LR_ID_UID) fix_caps(c, &o, &n, 0);
  return 0;
}

/* ── 文件的属主──────────────────────────────────────────── */

void lr_owner_encode(const lr_owner_t *o, unsigned char out[LR_OWNER_LEN]) {
  memcpy(out, "LRo1", 4);
  for (int i = 0; i < 4; i++) {
    out[4 + i] = (unsigned char)(o->uid >> (8 * i));
    out[8 + i] = (unsigned char)(o->gid >> (8 * i));
  }
}

int lr_owner_decode(const void *buf, long n, lr_owner_t *o) {
  const unsigned char *b = buf;
  if (n != LR_OWNER_LEN || memcmp(b, "LRo1", 4) != 0) return 0;
  o->uid = o->gid = 0;
  for (int i = 0; i < 4; i++) {
    o->uid |= (uint32_t)b[4 + i] << (8 * i);
    o->gid |= (uint32_t)b[8 + i] << (8 * i);
  }
  return 1;
}

/* 内存里那张表：开放寻址，(dev, ino) → 属主。线程安全（其他宿主好几条客体线程一起 stat） */
typedef struct {
  uint64_t dev, ino;
  lr_owner_t o;
  int used; /* 0 空、1 用着、2 删过 */
} own_slot_t;
static own_slot_t *g_own;
static size_t g_own_cap, g_own_n;
static pthread_mutex_t g_own_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t own_hash(uint64_t dev, uint64_t ino) { return (size_t)((ino * 0x9e3779b97f4a7c15ull) ^ (dev * 0xff51afd7ed558ccdull)); }
static own_slot_t *own_find(uint64_t dev, uint64_t ino, int insert) {
  if (!g_own_cap) return NULL;
  own_slot_t *tomb = NULL;
  for (size_t i = own_hash(dev, ino) & (g_own_cap - 1), k = 0; k < g_own_cap; i = (i + 1) & (g_own_cap - 1), k++) {
    own_slot_t *s = &g_own[i];
    if (s->used == 1 && s->dev == dev && s->ino == ino) return s;
    if (s->used == 2 && !tomb) tomb = s;
    if (s->used == 0) return insert ? (tomb ? tomb : s) : NULL;
  }
  return insert ? tomb : NULL;
}
void lr_owner_mem_set(uint64_t dev, uint64_t ino, const lr_owner_t *o) {
  pthread_mutex_lock(&g_own_lock);
  if ((g_own_n + 1) * 2 > g_own_cap) { /* 一半满了就翻倍（删过的那几格一起丢掉） */
    size_t nc = g_own_cap ? g_own_cap * 2 : 256;
    own_slot_t *old = g_own, *nv = calloc(nc, sizeof *nv);
    size_t oc = g_own_cap;
    if (nv) {
      g_own = nv, g_own_cap = nc, g_own_n = 0;
      for (size_t i = 0; i < oc; i++)
        if (old[i].used == 1) {
          *own_find(old[i].dev, old[i].ino, 1) = old[i];
          g_own_n++;
        }
      free(old);
    }
  }
  own_slot_t *s = own_find(dev, ino, 1);
  if (s) {
    if (s->used != 1) g_own_n++;
    *s = (own_slot_t){dev, ino, *o, 1};
  }
  pthread_mutex_unlock(&g_own_lock);
}
int lr_owner_mem_get(uint64_t dev, uint64_t ino, lr_owner_t *o) {
  pthread_mutex_lock(&g_own_lock);
  own_slot_t *s = own_find(dev, ino, 0);
  if (s) *o = s->o;
  pthread_mutex_unlock(&g_own_lock);
  return s != NULL;
}
void lr_owner_mem_forget(uint64_t dev, uint64_t ino) {
  pthread_mutex_lock(&g_own_lock);
  own_slot_t *s = own_find(dev, ino, 0);
  if (s) {
    s->used = 2;
    g_own_n--;
  }
  pthread_mutex_unlock(&g_own_lock);
}

/* 没记过的（rootfs 自带的、App 在宿主那边写的、老环境里的）归最外面那一层的 root —— 跟真 Linux 上 root 解出来、root 建的一样（原来谁问都答「是你的」：降了权的照样读写 /etc/shadow、/root） */
static lr_owner_t own_or_root(const lr_owner_t *o) { return o ? *o : (lr_owner_t){0, 0}; }

void lr_owner_show(const lr_creds_t *reader, const lr_owner_t *rec, uint32_t *uid, uint32_t *gid) {
  const lr_owner_t o = own_or_root(rec);
  *uid = lr_creds_show(reader, LR_ID_UID, o.uid);
  *gid = lr_creds_show(reader, LR_ID_GID, o.gid);
}

lr_owner_t lr_owner_new(const lr_creds_t *c, const lr_owner_t *dir, uint32_t dir_mode) {
  lr_owner_t o = {c->uid.fs, c->gid.fs};
  if (dir_mode & 02000) o.gid = own_or_root(dir).gid; /* setgid 的目录：跟目录的属组 */
  return o;
}
int lr_owner_is_default(const lr_owner_t *o) { return o->uid == 0 && o->gid == 0; }

static int in_group(const lr_creds_t *c, uint32_t g) { /* 内核 in_group_p：fsgid 或者附加组 */
  if (c->gid.fs == g) return 1;
  for (uint32_t i = 0; i < c->ngroups; i++)
    if (c->groups[i] == g) return 1;
  return 0;
}
/* 内核 capable_wrt_inode_uidgid：在自己那一层有 cap、文件的属主属组在这一层都翻得出来 */
static int capable_wrt(const lr_creds_t *c, const lr_owner_t *o, int cap) {
  return lr_creds_capable(c, cap) && lr_userns_from_k(c->ns, LR_UNS_UID, o->uid) != LR_NO_ID &&
         lr_userns_from_k(c->ns, LR_UNS_GID, o->gid) != LR_NO_ID;
}

long lr_owner_chown(const lr_creds_t *c, const lr_owner_t *cur, uint32_t uid, uint32_t gid, lr_owner_t *out) {
  const lr_owner_t o = own_or_root(cur);
  const uint32_t ku = lr_userns_make_k(c->ns, LR_UNS_UID, uid), kg = lr_userns_make_k(c->ns, LR_UNS_GID, gid);
  if ((uid != LR_ID_UNCHANGED && ku == LR_NO_ID) || (gid != LR_ID_UNCHANGED && kg == LR_NO_ID)) return -EINVAL;
  const int cap = capable_wrt(c, &o, LR_CAP_CHOWN), mine = o.uid == c->uid.fs;
  if (uid != LR_ID_UNCHANGED && !(mine && ku == o.uid) && !cap) return -EPERM;
  if (gid != LR_ID_UNCHANGED && !(mine && (kg == o.gid || in_group(c, kg))) && !cap) return -EPERM;
  out->uid = uid != LR_ID_UNCHANGED ? ku : o.uid;
  out->gid = gid != LR_ID_UNCHANGED ? kg : o.gid;
  return 0;
}

uint32_t lr_owner_chown_mode(const lr_creds_t *c, const lr_owner_t *cur, uint32_t mode) {
  if ((mode & 0170000) == 0040000) return mode; /* 目录不动 */
  const lr_owner_t o = own_or_root(cur);
  mode &= ~04000u;
  if ((mode & 02000) && ((mode & 0010) || !(in_group(c, o.gid) || capable_wrt(c, &o, LR_CAP_FSETID)))) mode &= ~02000u;
  return mode;
}

long lr_owner_chmod(const lr_creds_t *c, const lr_owner_t *cur, uint32_t *mode) {
  const lr_owner_t o = own_or_root(cur);
  if (o.uid != c->uid.fs && !capable_wrt(c, &o, LR_CAP_FOWNER)) return -EPERM; /* inode_owner_or_capable */
  if ((*mode & 02000) && !in_group(c, o.gid) && !capable_wrt(c, &o, LR_CAP_FSETID)) *mode &= ~02000u;
  return 0;
}

/* ── security.*、trusted.*、文件能力──────────────────────────── */

static int is_acl_name(const char *name) {
  return !strcmp(name, LR_ACL_XATTR_ACCESS) || !strcmp(name, LR_ACL_XATTR_DEFAULT);
}

int lr_xattr_host_name(const char *guest, char *host, size_t n) {
  if (!strncmp(guest, LR_XATTR_PRIV, sizeof LR_XATTR_PRIV - 1)) return -1;
  if (!strncmp(guest, "security.", 9) || !strncmp(guest, "trusted.", 8) || is_acl_name(guest)) {
    snprintf(host, n, "%s%s", LR_XATTR_MAPPED, guest);
    return 1;
  }
  if (strncmp(guest, "user.", 5) && strncmp(guest, "system.", 7)) return -2;
  snprintf(host, n, "%s", guest);
  return 0;
}

const char *lr_xattr_guest_name(const lr_creds_t *c, const char *host) {
  if (!strncmp(host, LR_XATTR_MAPPED, sizeof LR_XATTR_MAPPED - 1)) {
    const char *g = host + sizeof LR_XATTR_MAPPED - 1;
    return lr_xattr_may_read(c, g) ? g : NULL;
  }
  if (!strncmp(host, LR_XATTR_PRIV, sizeof LR_XATTR_PRIV - 1)) return NULL;
  if (!strncmp(host, "security.", 9) || !strncmp(host, "trusted.", 8) || is_acl_name(host)) return NULL;
  return host;
}

long lr_xattr_may_write(const lr_creds_t *c, const lr_owner_t *owner, const char *guest) {
  if (is_acl_name(guest)) {
    const lr_owner_t o = own_or_root(owner);
    return (o.uid == c->uid.fs || capable_wrt(c, &o, LR_CAP_FOWNER)) ? 0 : -EPERM;
  }
  if (!strcmp(guest, "security.capability")) {
    const lr_owner_t o = own_or_root(owner);
    return capable_wrt(c, &o, LR_CAP_SETFCAP) ? 0 : -EPERM;
  }
  return lr_creds_ns_capable(c, NULL, LR_CAP_SYS_ADMIN) ? 0 : -EPERM;
}

int lr_xattr_may_read(const lr_creds_t *c, const char *guest) {
  return strncmp(guest, "trusted.", 8) || lr_creds_ns_capable(c, NULL, LR_CAP_SYS_ADMIN);
}

static uint16_t le16(const unsigned char *b) { return (uint16_t)b[0] | (uint16_t)((uint16_t)b[1] << 8); }
static void put16(unsigned char *b, uint16_t v) {
  b[0] = (unsigned char)(v & 0xffu);
  b[1] = (unsigned char)((v >> 8) & 0xffu);
}
static uint32_t le32(const unsigned char *b) { return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }
static void put32(unsigned char *b, uint32_t v) {
  for (int i = 0; i < 4; i++) b[i] = (unsigned char)(v >> (8 * i));
}

long lr_acl_to_disk(const lr_creds_t *c, const lr_owner_t *owner, int is_default,
                    const void *in, size_t in_len, uint32_t cur_mode, uint32_t *new_mode,
                    unsigned char *out, size_t out_cap, int *out_remove) {
  if (out_remove) *out_remove = 0;
  if (!in || in_len < 4) return -EINVAL;
  const unsigned char *b = in;
  if (le32(b) != LR_ACL_XATTR_VERSION) return -EOPNOTSUPP;
  long rc = lr_xattr_may_write(c, owner, is_default ? LR_ACL_XATTR_DEFAULT : LR_ACL_XATTR_ACCESS);
  if (rc) return rc;
  if (in_len == 4) {
    if (!is_default) return -EINVAL;
    if (out_remove) *out_remove = 1;
    if (new_mode) *new_mode = cur_mode;
    return 0;
  }
  if ((in_len - 4) % 8 != 0) return -EINVAL;
  const size_t n = (in_len - 4) / 8;
  if (n < 3 || n > LR_ACL_MAX_ENTRIES) return -EINVAL;
  if (in_len > out_cap) return -ERANGE;

  put32(out, LR_ACL_XATTR_VERSION);
  int state = 0, has_ext = 0, saw_mask = 0;
  uint32_t prev_uid = 0, prev_gid = 0;
  int have_prev_uid = 0, have_prev_gid = 0;
  uint32_t uobj_perm = 0, gobj_perm = 0, mask_perm = 0, other_perm = 0;

  for (size_t i = 0; i < n; i++) {
    const unsigned char *e = b + 4 + i * 8;
    unsigned char *d = out + 4 + i * 8;
    const uint16_t tag = le16(e);
    const uint16_t perm = le16(e + 2);
    const uint32_t id = le32(e + 4);
    uint32_t out_id = id;
    if (perm & ~7u) return -EINVAL;
    switch (tag) {
      case LR_ACL_USER_OBJ:
        if (state != 0 || id != LR_ACL_UNDEFINED_ID) return -EINVAL;
        uobj_perm = perm;
        state = 1;
        break;
      case LR_ACL_USER: {
        if (state != 1 || id == LR_ACL_UNDEFINED_ID) return -EINVAL;
        const uint32_t kid = lr_userns_make_k(c->ns, LR_UNS_UID, id);
        if (kid == LR_NO_ID) return -EINVAL;
        if (have_prev_uid && kid <= prev_uid) return -EINVAL;
        prev_uid = kid;
        have_prev_uid = 1;
        out_id = kid;
        has_ext = 1;
        break;
      }
      case LR_ACL_GROUP_OBJ:
        if (state != 1 || id != LR_ACL_UNDEFINED_ID) return -EINVAL;
        gobj_perm = perm;
        state = 2;
        break;
      case LR_ACL_GROUP: {
        if (state != 2 || id == LR_ACL_UNDEFINED_ID) return -EINVAL;
        const uint32_t kgid = lr_userns_make_k(c->ns, LR_UNS_GID, id);
        if (kgid == LR_NO_ID) return -EINVAL;
        if (have_prev_gid && kgid <= prev_gid) return -EINVAL;
        prev_gid = kgid;
        have_prev_gid = 1;
        out_id = kgid;
        has_ext = 1;
        break;
      }
      case LR_ACL_MASK:
        if (state != 2 || id != LR_ACL_UNDEFINED_ID) return -EINVAL;
        mask_perm = perm;
        saw_mask = 1;
        state = 3;
        break;
      case LR_ACL_OTHER:
        if ((state != 2 && state != 3) || id != LR_ACL_UNDEFINED_ID) return -EINVAL;
        if (has_ext && !saw_mask) return -EINVAL;
        other_perm = perm;
        state = 4;
        break;
      default:
        return -EINVAL;
    }
    put16(d, tag);
    put16(d + 2, perm);
    put32(d + 4, out_id);
  }
  if (state != 4 || (has_ext && !saw_mask)) return -EINVAL;
  if (saw_mask) has_ext = 1;

  if (!is_default) {
    const lr_owner_t o = own_or_root(owner);
    uint32_t m = (cur_mode & ~0777u) | (uobj_perm << 6) | ((saw_mask ? mask_perm : gobj_perm) << 3) | other_perm;
    if ((m & 02000u) && !in_group(c, o.gid) && !capable_wrt(c, &o, LR_CAP_FSETID)) m &= ~02000u;
    if (new_mode) *new_mode = m;
    if (!has_ext) {
      if (out_remove) *out_remove = 1;
      return 0;
    }
  } else if (new_mode) {
    *new_mode = cur_mode;
  }
  return (long)in_len;
}

long lr_acl_from_disk(const lr_creds_t *c, const void *raw, size_t raw_len,
                      unsigned char *out, size_t out_cap) {
  if (!raw || raw_len < 4 || ((raw_len - 4) % 8 != 0)) return -EINVAL;
  const unsigned char *b = raw;
  if (le32(b) != LR_ACL_XATTR_VERSION) return -EINVAL;
  const size_t n = (raw_len - 4) / 8;
  if (n < 3 || n > LR_ACL_MAX_ENTRIES) return -EINVAL;
  if (raw_len > out_cap) return -ERANGE;
  put32(out, LR_ACL_XATTR_VERSION);
  for (size_t i = 0; i < n; i++) {
    const unsigned char *e = b + 4 + i * 8;
    unsigned char *d = out + 4 + i * 8;
    const uint16_t tag = le16(e);
    const uint16_t perm = le16(e + 2);
    uint32_t id = le32(e + 4);
    if (tag == LR_ACL_USER) {
      const uint32_t v = lr_userns_from_k(c->ns, LR_UNS_UID, id);
      id = v == LR_NO_ID ? 65534u : v;
    } else if (tag == LR_ACL_GROUP) {
      const uint32_t v = lr_userns_from_k(c->ns, LR_UNS_GID, id);
      id = v == LR_NO_ID ? 65534u : v;
    }
    put16(d, tag);
    put16(d + 2, perm);
    put32(d + 4, id);
  }
  return (long)raw_len;
}

long lr_acl_chmod(unsigned char *buf, size_t len, uint32_t mode) {
  if (!buf || len < 4 || ((len - 4) % 8 != 0) || le32(buf) != LR_ACL_XATTR_VERSION) return -EINVAL;
  const size_t n = (len - 4) / 8;
  if (n < 3 || n > LR_ACL_MAX_ENTRIES) return -EINVAL;
  int has_mask = 0;
  for (size_t i = 0; i < n; i++)
    if (le16(buf + 4 + i * 8) == LR_ACL_MASK) has_mask = 1;
  for (size_t i = 0; i < n; i++) {
    unsigned char *e = buf + 4 + i * 8;
    const uint16_t tag = le16(e);
    if (tag == LR_ACL_USER_OBJ) put16(e + 2, (uint16_t)((mode >> 6) & 7u));
    else if (tag == LR_ACL_MASK || (!has_mask && tag == LR_ACL_GROUP_OBJ)) put16(e + 2, (uint16_t)((mode >> 3) & 7u));
    else if (tag == LR_ACL_OTHER) put16(e + 2, (uint16_t)(mode & 7u));
  }
  return 0;
}

long lr_acl_inherit(const void *def_raw, size_t def_len, uint32_t create_mode, int is_dir,
                    uint32_t *out_mode, unsigned char *out_acc, size_t out_cap, int *out_has_ext) {
  (void)is_dir;
  if (out_has_ext) *out_has_ext = 0;
  if (!def_raw || def_len < 4 || ((def_len - 4) % 8 != 0)) return -EINVAL;
  const unsigned char *b = def_raw;
  if (le32(b) != LR_ACL_XATTR_VERSION) return -EINVAL;
  const size_t n = (def_len - 4) / 8;
  if (n < 3 || n > LR_ACL_MAX_ENTRIES) return -EINVAL;
  if (def_len > out_cap) return -ERANGE;
  memcpy(out_acc, b, def_len);

  int has_mask = 0, has_ext = 0;
  for (size_t i = 0; i < n; i++) {
    const uint16_t tag = le16(out_acc + 4 + i * 8);
    if (tag == LR_ACL_MASK) has_mask = 1, has_ext = 1;
    else if (tag == LR_ACL_USER || tag == LR_ACL_GROUP) has_ext = 1;
  }
  uint32_t uobj = (create_mode >> 6) & 7u;
  uint32_t grp = (create_mode >> 3) & 7u;
  uint32_t oth = create_mode & 7u;
  for (size_t i = 0; i < n; i++) {
    unsigned char *e = out_acc + 4 + i * 8;
    const uint16_t tag = le16(e);
    uint16_t perm = le16(e + 2);
    if (tag == LR_ACL_USER_OBJ) {
      perm &= (uint16_t)uobj;
      put16(e + 2, perm);
      uobj = perm;
    } else if (tag == LR_ACL_MASK || (!has_mask && tag == LR_ACL_GROUP_OBJ)) {
      perm &= (uint16_t)grp;
      put16(e + 2, perm);
      grp = perm;
    } else if (tag == LR_ACL_OTHER) {
      perm &= (uint16_t)oth;
      put16(e + 2, perm);
      oth = perm;
    }
  }
  if (out_mode) *out_mode = (create_mode & ~0777u) | (uobj << 6) | (grp << 3) | oth;
  if (out_has_ext) *out_has_ext = has_ext;
  return (long)def_len;
}
#define VFS_CAP_REV_MASK 0xff000000u
#define VFS_CAP_REV_1 0x01000000u
#define VFS_CAP_REV_2 0x02000000u
#define VFS_CAP_REV_3 0x03000000u
#define VFS_CAP_EFF 0x000001u

/* 一个 kuid 是不是 c 那一层、或者上面哪一层的 root（内核 rootid_owns_currentns） */
static int owns_currentns(const lr_creds_t *c, uint32_t kroot) {
  for (const lr_userns_t *ns = c->ns;; ns = ns->parent) {
    if (lr_userns_from_k(ns, LR_UNS_UID, kroot) == 0) return 1;
    if (!ns) return 0;
  }
}

long lr_fcaps_to_disk(const lr_creds_t *c, const lr_owner_t *owner, const void *v, size_t n, unsigned char out[24]) {
  const unsigned char *b = v;
  if (!v || n < 4) return -EINVAL;
  const uint32_t magic = le32(b), rev = magic & VFS_CAP_REV_MASK;
  if (!((n == 20 && rev == VFS_CAP_REV_2) || (n == 24 && rev == VFS_CAP_REV_3))) return -EINVAL;
  long rc = lr_xattr_may_write(c, owner, "security.capability");
  if (rc) return rc;
  if (n == 20 && lr_creds_ns_capable(c, NULL, LR_CAP_SETFCAP)) { /* 最外面那一层够格的：v2 原样 */
    memcpy(out, b, 20);
    return 20;
  }
  const uint32_t nsroot = n == 24 ? le32(b + 20) : 0;
  const uint32_t kroot = lr_userns_make_k(c->ns, LR_UNS_UID, nsroot); /* 设的那个那一层的 root（或者 v3 自己说的那个）在最外面是几 */
  if (kroot == LR_NO_ID) return -EINVAL;
  put32(out, VFS_CAP_REV_3 | (magic & VFS_CAP_EFF));
  memcpy(out + 4, b + 4, 16);
  put32(out + 20, kroot);
  return 24;
}

long lr_fcaps_from_disk(const lr_creds_t *c, const void *raw, size_t n, unsigned char out[24]) {
  const unsigned char *b = raw;
  if (n < 4) return -EINVAL;
  const uint32_t magic = le32(b), rev = magic & VFS_CAP_REV_MASK;
  uint32_t kroot;
  if (n == 20 && rev == VFS_CAP_REV_2) kroot = 0;
  else if (n == 24 && rev == VFS_CAP_REV_3) kroot = le32(b + 20);
  else return -EINVAL;
  const uint32_t mapped = lr_userns_from_k(c->ns, LR_UNS_UID, kroot);
  if (mapped != LR_NO_ID && mapped != 0) { /* 它那一层里有这个人、又不是 root：v3、rootid 照它那一层 */
    put32(out, VFS_CAP_REV_3 | (magic & VFS_CAP_EFF));
    memcpy(out + 4, b + 4, 16);
    put32(out + 20, mapped);
    return 24;
  }
  if (!owns_currentns(c, kroot)) return -EOVERFLOW;
  put32(out, VFS_CAP_REV_2 | (magic & VFS_CAP_EFF));
  memcpy(out + 4, b + 4, 16);
  return 20;
}

int lr_fcaps_for_exec(const lr_creds_t *c, const void *raw, size_t n, lr_fcaps_t *fc) {
  const unsigned char *b = raw;
  if (n < 4) return 0;
  const uint32_t magic = le32(b), rev = magic & VFS_CAP_REV_MASK;
  uint32_t kroot = 0;
  int words = 2;
  if (rev == VFS_CAP_REV_1 && n == 12) words = 1;
  else if (rev == VFS_CAP_REV_2 && n == 20) words = 2;
  else if (rev == VFS_CAP_REV_3 && n == 24) kroot = le32(b + 20);
  else return 0;
  if (!owns_currentns(c, kroot)) return 0; /* 别的那一层设的：在这里不算 */
  fc->prm = le32(b + 4);
  fc->inh = le32(b + 8);
  if (words == 2) {
    fc->prm |= (uint64_t)le32(b + 12) << 32;
    fc->inh |= (uint64_t)le32(b + 16) << 32;
  }
  fc->prm &= LR_CAP_FULL;
  fc->inh &= LR_CAP_FULL;
  fc->eff = (magic & VFS_CAP_EFF) != 0;
  return 1;
}

long lr_creds_chown(const lr_creds_t *c, uint32_t uid, uint32_t gid) {
  lr_owner_t out;
  return lr_owner_chown(c, NULL, uid, gid, &out);
}

int lr_creds_may_setgroups(const lr_creds_t *c) { return lr_creds_capable(c, LR_CAP_SETGID) && lr_userns_may_setgroups(c->ns); }

long lr_creds_setgroups(lr_creds_t *c, const uint32_t *list, size_t n) {
  if (!lr_creds_may_setgroups(c)) return -EPERM; /* 要 CAP_SETGID（内核先判这个，再判个数） */
  if (n > LR_NGROUPS_MAX) return -EINVAL;
  uint32_t *g = NULL;
  if (n) {
    g = malloc(n * sizeof *g);
    if (!g) return -ENOMEM;
    for (size_t i = 0; i < n; i++)
      if ((g[i] = lr_userns_make_k(c->ns, LR_UNS_GID, list[i])) == LR_NO_ID) {
        free(g);
        return -EINVAL;
      }
  }
  free(c->groups);
  c->groups = g;
  c->ngroups = (uint32_t)n;
  return 0;
}

long lr_creds_getgroups(const lr_creds_t *c, long size) {
  if (size < 0) return -EINVAL;
  if (size == 0) return (long)c->ngroups;
  if ((unsigned long)size < c->ngroups) return -EINVAL;
  return (long)c->ngroups;
}

/* ── 用户命名空间──────────────────────────────────────── */

long lr_creds_unshare_user(lr_creds_t *c, int chrooted) {
  if (lr_userns_level(c->ns) > 32) return -ENOSPC;
  if (chrooted) return -EPERM; /* 内核：根不在挂载命名空间的根上的不许（不然新的一层里有了能力就能 chroot 出去） */
  if (lr_userns_from_k(c->ns, LR_UNS_UID, c->uid.e) == LR_NO_ID || lr_userns_from_k(c->ns, LR_UNS_GID, c->gid.e) == LR_NO_ID) return -EPERM;
  int err = 0;
  lr_userns_t *ns = lr_userns_new(c->ns, c->uid.e, c->gid.e, lr_creds_capable(c, LR_CAP_SETFCAP), &err);
  if (!ns) return err;
  lr_userns_unref(c->ns);
  c->ns = ns;
  caps_root(c); /* 新的一层里什么都有、限定集也满了、securebits 清零（内核 set_cred_user_ns） */
  return 0;
}

long lr_creds_setns_user(lr_creds_t *c, lr_userns_t *target) {
  if (target == c->ns) return -EINVAL; /* 内核：不许靠重进自己这一层把丢了的能力找回来 */
  if (!lr_creds_ns_capable(c, target, LR_CAP_SYS_ADMIN)) return -EPERM;
  lr_userns_t *n = lr_userns_ref(target);
  lr_userns_unref(c->ns);
  c->ns = n;
  caps_root(c);
  return 0;
}

long lr_creds_may_open_idfile(const lr_creds_t *opener, const lr_creds_t *target, int setgroups) {
  if (opener->uid.fs != target->uid.e &&
      !(lr_creds_capable(opener, LR_CAP_DAC_OVERRIDE) && lr_userns_from_k(opener->ns, LR_UNS_UID, target->uid.e) != LR_NO_ID &&
        lr_userns_from_k(opener->ns, LR_UNS_GID, target->gid.e) != LR_NO_ID))
    return -EACCES;
  if (setgroups && !lr_creds_ns_capable(opener, target->ns, LR_CAP_SYS_ADMIN)) return -EACCES;
  return 0;
}

/* 只映射一个 id、就是开的人自己的那一个：谁都能写（内核 new_idmap_permitted 前半段）；别的要在上一层有能力（开的人、写的人都要） */
static int idmap_permitted(const lr_userns_t *ns, int which, const lr_creds_t *opener, const lr_creds_t *writer, const lr_idext_t *m, long n) {
  if (which == LR_ID_UID) {
    /* 映射上一层的 0（内核 verify_root_map）：自己 unshare 出来、写自己那一层的 —— 建的那一刻在上一层得有能力；
       替下面的写的 —— 开的人在上一层得有能力 */
    for (long i = 0; i < n; i++)
      if (m[i].lower == 0) {
        if (opener->ns == ns ? !ns->parent_could_setfcap : !lr_creds_ns_capable(opener, ns->parent, LR_CAP_SETFCAP)) return 0;
        break;
      }
  }
  if (n == 1 && m[0].count == 1 && ns->owner == opener->uid.e) {
    const uint32_t k = lr_userns_make_k(ns->parent, which, m[0].lower);
    if (which == LR_ID_UID && k == opener->uid.e) return 1;
    if (which == LR_ID_GID && !ns->setgroups_allowed && k == opener->gid.e) return 1;
  }
  const int cap = which == LR_ID_UID ? LR_CAP_SETUID : LR_CAP_SETGID;
  return lr_creds_ns_capable(writer, ns->parent, cap) && lr_creds_ns_capable(opener, ns->parent, cap);
}

long lr_creds_write_map(lr_userns_t *ns, int which, const lr_creds_t *opener, const lr_creds_t *writer, const char *buf, size_t n, long long off) {
  if (!ns) return -EPERM; /* 最外面那一层的表写不了 */
  if (opener->ns != ns && opener->ns != ns->parent) return -EPERM;
  if (off != 0 || n >= 4096) return -EINVAL;
  if (lr_userns_mapped(ns, which)) return -EPERM; /* 只许写一次 */
  if (which != LR_UNS_PROJID && !lr_creds_ns_capable(opener, ns, LR_CAP_SYS_ADMIN)) return -EPERM; /* projid_map 不看能力（内核的 cap_setid 是 -1） */
  lr_idext_t *m = malloc(LR_IDMAP_MAX * sizeof *m);
  if (!m) return -ENOMEM;
  long nr = lr_userns_parse_map(buf, n, m, LR_IDMAP_MAX), rc = nr;
  if (nr > 0) rc = which == LR_UNS_PROJID || idmap_permitted(ns, which, opener, writer, m, nr) ? lr_userns_install_map(ns, which, m, (size_t)nr) : -EPERM;
  free(m);
  return rc < 0 ? rc : (long)n;
}

/* ── 别的命名空间──────────────────────────────────────── */

int lr_creds_sees(const lr_creds_t *c, const lr_userns_t *owner) { return lr_userns_is_ancestor(c->ns, owner); }

long lr_creds_set_uts(const lr_creds_t *c, lr_nsobj_t *uts, int domain, const char *name, size_t len) {
  if (!lr_creds_ns_capable(c, uts ? uts->owner : NULL, LR_CAP_SYS_ADMIN)) return -EPERM; /* 内核先查能力、再查长度 */
  if (len > LR_UTS_LEN) return -EINVAL;
  if (!uts) return 0;
  char *dst = domain ? uts->domainname : uts->nodename;
  memcpy(dst, name, len);
  dst[len] = 0;
  return 0;
}

long lr_creds_setns_ok(const lr_creds_t *c, const lr_userns_t *owner) {
  return lr_creds_ns_capable(c, owner, LR_CAP_SYS_ADMIN) && lr_creds_capable(c, LR_CAP_SYS_ADMIN) ? 0 : -EPERM;
}

/* ── time 命名空间──────────────────────────────────────── */

long long lr_timens_off(const lr_nsobj_t *tns, int clk) {
  if (!tns) return 0;
  if (clk == 1 || clk == 4 || clk == 6) return tns->toff[0]; /* MONOTONIC、MONOTONIC_RAW、MONOTONIC_COARSE */
  if (clk == 7 || clk == 9) return tns->toff[1];             /* BOOTTIME、BOOTTIME_ALARM */
  return 0;
}

static void split_ns(long long v, long long *sec, long *nsec) {
  *sec = v / 1000000000ll;
  *nsec = (long)(v % 1000000000ll);
  if (*nsec < 0) *nsec += 1000000000l, (*sec)--;
}

size_t lr_timens_show(const lr_nsobj_t *tnsc, char *out, size_t n) {
  long long s0, s1;
  long n0, n1;
  split_ns(tnsc ? tnsc->toff[0] : 0, &s0, &n0);
  split_ns(tnsc ? tnsc->toff[1] : 0, &s1, &n1);
  int k = snprintf(out, n, "%-10s %10lld %9ld\n%-10s %10lld %9ld\n", "monotonic", s0, n0, "boottime", s1, n1);
  return k < 0 ? 0 : (size_t)k >= n ? n - 1 : (size_t)k;
}

#define LR_KTIME_SEC_MAX 9223372036ll /* KTIME_MAX / NSEC_PER_SEC */

long lr_timens_write(lr_nsobj_t *tnsc, const lr_creds_t *opener, const char *buf, size_t n, long long off, long long now_mono, long long now_boot) {
  if (off != 0 || n >= 4096) return -EINVAL;
  char kb[4096];
  memcpy(kb, buf, n);
  kb[n] = 0;
  struct {
    int clk;
    long long sec;
    unsigned long nsec;
  } o[2];
  int no = 0;
  size_t used = n;
  for (char *pos = kb, *next; pos; pos = next) {
    next = strchr(pos, '\n');
    if (next) {
      *next++ = 0;
      if (!*next) next = NULL;
    }
    char clock[10];
    if (sscanf(pos, "%9s %lld %lu", clock, &o[no].sec, &o[no].nsec) != 3 || o[no].nsec >= 1000000000ul) return -EINVAL;
    if (!strcmp(clock, "monotonic") || !strcmp(clock, "1")) o[no].clk = 1;
    else if (!strcmp(clock, "boottime") || !strcmp(clock, "7")) o[no].clk = 7;
    else return -EINVAL;
    if (++no == 2) {
      if (next) used = (size_t)(next - kb); /* 第三行起不看（内核回写了多少就到第二行为止） */
      break;
    }
  }
  if (!lr_creds_ns_capable(opener, tnsc ? tnsc->owner : NULL, 25 /* CAP_SYS_TIME */)) return -EPERM;
  for (int i = 0; i < no; i++) {
    if (o[i].sec > LR_KTIME_SEC_MAX || o[i].sec < -LR_KTIME_SEC_MAX) return -ERANGE;
    const long long now = o[i].clk == 1 ? now_mono : now_boot;
    long long ts = now / 1000000000ll + o[i].sec, tn = now % 1000000000ll + (long long)o[i].nsec;
    if (tn >= 1000000000ll) ts++;
    if (ts < 0 || ts > LR_KTIME_SEC_MAX / 2) return -ERANGE;
  }
  if (!tnsc || tnsc->tfrozen) return -EACCES; /* 最初那一个一开始就定死了 */
  for (int i = 0; i < no; i++) tnsc->toff[o[i].clk == 1 ? 0 : 1] = o[i].sec * 1000000000ll + (long long)o[i].nsec;
  return (long)used;
}

long lr_timens_setns_ok(const lr_creds_t *c, const lr_nsobj_t *tns) {
  return lr_creds_ns_capable(c, tns ? tns->owner : NULL, LR_CAP_SYS_ADMIN) && lr_creds_capable(c, LR_CAP_SYS_ADMIN) ? 0 : -EPERM;
}

/* ── 能力的系统调用──────────────────────────────────────── */

int lr_caps_u32s(uint32_t version) {
  switch (version) {
    case 0x19980330u: return 1; /* _LINUX_CAPABILITY_VERSION_1 */
    case 0x20071026u:           /* _2（废弃了，内核照 _3 办） */
    case LR_CAP_VERSION_3: return 2;
    default: return 0;
  }
}

long lr_creds_capset(lr_creds_t *c, uint64_t eff, uint64_t prm, uint64_t inh) {
  eff &= LR_CAP_FULL, prm &= LR_CAP_FULL, inh &= LR_CAP_FULL;
  /* 没有 CAP_SETPCAP 的：inheritable 只能加 permitted 里有的（内核 cap_inh_is_capped） */
  if (!lr_creds_capable(c, LR_CAP_SETPCAP) && (inh & ~(c->cap_inh | c->cap_prm))) return -EPERM;
  if (inh & ~(c->cap_inh | c->cap_bnd)) return -EPERM; /* 不出限定集 */
  if (prm & ~c->cap_prm) return -EPERM;               /* permitted 只能变少 */
  if (eff & ~prm) return -EPERM;                      /* effective 是新 permitted 的子集 */
  c->cap_eff = eff, c->cap_prm = prm, c->cap_inh = inh;
  c->cap_amb &= prm & inh;
  return 0;
}

enum {
  PR_GET_KEEPCAPS_ = 7, PR_SET_KEEPCAPS_ = 8, PR_CAPBSET_READ_ = 23, PR_CAPBSET_DROP_ = 24, PR_GET_SECUREBITS_ = 27,
  PR_SET_SECUREBITS_ = 28, PR_SET_NO_NEW_PRIVS_ = 38, PR_GET_NO_NEW_PRIVS_ = 39, PR_CAP_AMBIENT_ = 47,
};

long lr_creds_prctl(lr_creds_t *c, long op, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, int *handled) {
  *handled = 1;
  const int valid = a2 <= LR_CAP_LAST; /* cap_valid(a2) */
  switch (op) {
    case PR_GET_KEEPCAPS_: return (c->securebits & LR_SECBIT_KEEP_CAPS) != 0;
    case PR_SET_KEEPCAPS_:
      if (a2 > 1) return -EINVAL;
      if (c->securebits & LR_SECBIT_KEEP_CAPS_LOCKED) return -EPERM;
      if (a2) c->securebits |= LR_SECBIT_KEEP_CAPS;
      else c->securebits &= ~LR_SECBIT_KEEP_CAPS;
      return 0;
    case PR_CAPBSET_READ_:
      if (!valid) return -EINVAL;
      return (long)(c->cap_bnd >> a2 & 1);
    case PR_CAPBSET_DROP_: /* 内核 cap_prctl_drop：先看 CAP_SETPCAP、再看号 */
      if (!lr_creds_capable(c, LR_CAP_SETPCAP)) return -EPERM;
      if (!valid) return -EINVAL;
      c->cap_bnd &= ~LR_CAP_BIT(a2);
      return 0;
    case PR_GET_SECUREBITS_: return (long)c->securebits;
    case PR_SET_SECUREBITS_: {
      const uint32_t o = c->securebits;
      /* 锁住的那几样不许变、锁不许解、不认得的位不许设、要 CAP_SETPCAP（内核 cap_task_prctl 的 [1]–[4]） */
      if ((((o & LR_SECBIT_LOCKS) >> 1) & (o ^ a2)) || (o & LR_SECBIT_LOCKS & ~a2) || (a2 & ~(uint64_t)(LR_SECBIT_LOCKS | LR_SECBIT_ALL)) ||
          !lr_creds_capable(c, LR_CAP_SETPCAP))
        return -EPERM;
      c->securebits = (uint32_t)a2;
      return 0;
    }
    case PR_SET_NO_NEW_PRIVS_:
      if (a2 != 1 || a3 || a4 || a5) return -EINVAL;
      c->nnp = 1;
      return 0;
    case PR_GET_NO_NEW_PRIVS_:
      if (a2 || a3 || a4 || a5) return -EINVAL;
      return c->nnp;
    case PR_CAP_AMBIENT_: {
      if (a2 == 4) { /* PR_CAP_AMBIENT_CLEAR_ALL */
        if (a3 | a4 | a5) return -EINVAL;
        c->cap_amb = 0;
        return 0;
      }
      if (a3 > LR_CAP_LAST || a4 || a5) return -EINVAL;
      const uint64_t bit = LR_CAP_BIT(a3);
      if (a2 == 1) return (c->cap_amb & bit) != 0; /* IS_SET */
      if (a2 != 2 && a2 != 3) return -EINVAL;
      if (a2 == 2) { /* RAISE：permitted、inheritable 里都得有，securebits 没禁 */
        if (!(c->cap_prm & bit) || !(c->cap_inh & bit) || (c->securebits & LR_SECBIT_NO_CAP_AMBIENT_RAISE)) return -EPERM;
        c->cap_amb |= bit;
      } else {
        c->cap_amb &= ~bit;
      }
      return 0;
    }
    default:
      *handled = 0;
      return 0;
  }
}

size_t lr_creds_status_caps(const lr_creds_t *c, char *out, size_t n) {
  int k = snprintf(out, n, "CapInh:\t%016llx\nCapPrm:\t%016llx\nCapEff:\t%016llx\nCapBnd:\t%016llx\nCapAmb:\t%016llx\nNoNewPrivs:\t%d\n",
                   (unsigned long long)c->cap_inh, (unsigned long long)c->cap_prm, (unsigned long long)c->cap_eff,
                   (unsigned long long)c->cap_bnd, (unsigned long long)c->cap_amb, c->nnp);
  return k < 0 ? 0 : (size_t)k >= n ? n - 1 : (size_t)k;
}

/* ── pid 命名空间─────────────────────────────────────────────────────────────────── */
lr_nsobj_t *lr_pidns_new(lr_nsobj_t *active, lr_nsobj_t *children, lr_userns_t *owner, long *err) {
  if (children != active) { *err = -EINVAL; return NULL; } /* 内核 copy_pid_ns：「孩子进的」已经换过一次了 */
  const int level = lr_pidns_level(active) + 1;
  if (level > LR_PIDNS_MAX) { *err = -ENOSPC; return NULL; }
  lr_nsobj_t *n = lr_nsobj_new(LR_NS_PID, owner, NULL);
  if (!n) { *err = -ENOMEM; return NULL; }
  n->pparent = lr_nsobj_ref(active);
  n->plevel = level;
  n->pnext = 1;
  *err = 0;
  return n;
}
long lr_pidns_alloc(lr_nsobj_t *ns) {
  if (!ns) return -EINVAL;
  if (ns->pdead) return -ENOMEM;
  if (ns->pnext >= 4194304) ns->pnext = 300; /* pid_max 转回来从 RESERVED_PIDS 起（平台自己躲开还在用的号） */
  return ns->pnext++;
}
lr_nsobj_t *lr_pidns_at(lr_nsobj_t *ns, int level) {
  while (ns && ns->plevel > level) ns = ns->pparent;
  return ns && ns->plevel == level ? ns : NULL;
}
int lr_pidns_covers(const lr_nsobj_t *anc, const lr_nsobj_t *ns) {
  if (!anc) return 1;
  while (ns && ns->plevel > anc->plevel) ns = ns->pparent;
  return ns == anc;
}
long lr_pidns_setns_ok(const lr_creds_t *c, const lr_nsobj_t *active, const lr_nsobj_t *target) {
  if (!lr_creds_ns_capable(c, target ? target->owner : NULL, LR_CAP_SYS_ADMIN) || !lr_creds_capable(c, LR_CAP_SYS_ADMIN)) return -EPERM;
  if (lr_pidns_level(target) < lr_pidns_level(active) || !lr_pidns_covers(active, target)) return -EINVAL;
  return 0;
}
int lr_pidns_init_drops(int sig, int handler_dfl, int from_above) {
  if (!handler_dfl) return 0;
  return !(from_above && (sig == 9 || sig == 19));
}

/* ─── 网络命名空间──────────────────────────────────────────────── */
static uint32_t rd32be(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void wr32be(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v; }
static int sa_fam(const uint8_t *sa, size_t len) {
  if (len < 2) return -1;
  int f = sa[0] | sa[1] << 8;
  if (f == 2 && len >= 16) return 2;
  if (f == 10 && len >= 24) return 10;
  return -1;
}
static int is_mapped(const uint8_t *a16) {
  static const uint8_t pre[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  return !memcmp(a16, pre, 12);
}
int lr_netns_addr_kind(const uint8_t *sa, size_t len) {
  int f = sa_fam(sa, len);
  if (f == 2) {
    uint32_t a = rd32be(sa + 4);
    return a == 0 ? LR_NA_ANY : (a >> 24) == 127 ? LR_NA_LOOP : LR_NA_OTHER;
  }
  if (f != 10) return LR_NA_NONE;
  const uint8_t *a = sa + 8;
  static const uint8_t z[16];
  if (!memcmp(a, z, 16)) return LR_NA_ANY;
  if (!memcmp(a, z, 15) && a[15] == 1) return LR_NA_LOOP;
  if (is_mapped(a)) {
    uint32_t v = rd32be(a + 12);
    return v == 0 ? LR_NA_ANY : (v >> 24) == 127 ? LR_NA_LOOP : LR_NA_OTHER;
  }
  return LR_NA_OTHER;
}
int lr_netns_sa_v4(const uint8_t *sa, size_t len) {
  int f = sa_fam(sa, len);
  return f == 2 || (f == 10 && is_mapped(sa + 8));
}
uint16_t lr_netns_sa_port(const uint8_t *sa) { return (uint16_t)(sa[2] << 8 | sa[3]); }
void lr_netns_sa_set_port(uint8_t *sa, uint16_t port) { sa[2] = (uint8_t)(port >> 8), sa[3] = (uint8_t)port; }
/* 地址改成本机的那一个（非 Linux 宿主的 lo0 上可能只有 127.0.0.1：127.0.0.2 那些也落到它上面） */
static void sa_set_loop(uint8_t *sa, size_t len) {
  if (sa_fam(sa, len) == 2) {
    wr32be(sa + 4, 0x7f000001u);
  } else if (is_mapped(sa + 8)) {
    wr32be(sa + 20, 0x7f000001u);
  } else {
    memset(sa + 8, 0, 16);
    sa[23] = 1;
  }
}

/* ─── 网络命名空间里的网卡、地址、路由、事件（说明在 creds.h）────────────────────────── */
typedef struct lr_ndev {
  struct lr_ndev *next;
  const lr_nsobj_t *ns;
  int index, up, ever, mtu;
  uint8_t kind; /* LR_IFK_VETH, LR_IFK_DUMMY, or LR_IFK_BRIDGE. */
  int master;   /* Master bridge ifindex (0 if unenslaved). */
  char name[16];
  uint8_t hw[6];
  struct lr_ndev *peer;
  uint64_t st[4];
} lr_ndev_t;
typedef struct lr_ncfg {
  struct lr_ncfg *next;
  const lr_nsobj_t *ns;
  int next_idx, dying;
  uint8_t tex[32];  /* IPv4 routing tables created (256-bit mask). */
  uint8_t tex6[32]; /* IPv6 routing tables created (256-bit mask). */
  lr_naddr_t *a;
  size_t na, ca;
  lr_nroute_t *r;
  size_t nr, cr;
  lr_naddr6_t *a6;
  size_t na6, ca6;
  lr_nroute6_t *r6;
  size_t nr6, cr6;
  uint64_t lost[4]; /* lo packet/byte counters. */
  const lr_nsobj_t *nsid[16];
  int nnsid;
} lr_ncfg_t;
typedef struct lr_nevq {
  struct lr_nevq *next;
  lr_nev_t ev;
} lr_nevq_t;
static pthread_mutex_t g_ncfg = PTHREAD_MUTEX_INITIALIZER;
static lr_ncfg_t *g_ncfgs;
static lr_ndev_t *g_ndevs;
static lr_nevq_t *g_evh, **g_evt = &g_evh;
static int g_nevn;
static int g_nc_v6 = -1;
void lr_netcfg_set_v6(int v6) { g_nc_v6 = v6; }

static uint32_t pmask(int plen) { return plen <= 0 ? 0 : plen >= 32 ? 0xffffffffu : 0xffffffffu << (32 - plen); }
static int v6_zero(const uint8_t a[16]) {
  static const uint8_t z[16];
  return memcmp(a, z, 16) == 0;
}
static int v6_eq(const uint8_t a[16], const uint8_t b[16]) { return memcmp(a, b, 16) == 0; }
static int v6_cmp(const uint8_t a[16], const uint8_t b[16]) { return memcmp(a, b, 16); }
static int v6_mask_match(const uint8_t a[16], const uint8_t b[16], int plen) {
  if (plen <= 0) return 1;
  if (plen >= 128) return memcmp(a, b, 16) == 0;
  const int full = plen >> 3, rem = plen & 7;
  if (full && memcmp(a, b, (size_t)full) != 0) return 0;
  if (!rem) return 1;
  const uint8_t m = (uint8_t)(0xffu << (8 - rem));
  return ((a[full] ^ b[full]) & m) == 0;
}
static void v6_apply_mask(uint8_t out[16], const uint8_t in[16], int plen) {
  if (plen <= 0) { memset(out, 0, 16); return; }
  if (plen >= 128) { memcpy(out, in, 16); return; }
  const int full = plen >> 3, rem = plen & 7;
  memcpy(out, in, 16);
  if (rem) {
    out[full] &= (uint8_t)(0xffu << (8 - rem));
    if (full + 1 < 16) memset(out + full + 1, 0, (size_t)(15 - full));
  } else if (full < 16) {
    memset(out + full, 0, (size_t)(16 - full));
  }
}
static uint32_t nc_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t)(ts.tv_sec * 100 + ts.tv_nsec / 10000000);
}
static void nc_gone(lr_nsobj_t *ns);
static lr_ncfg_t *nc_find(const lr_nsobj_t *ns) {
  for (lr_ncfg_t *c = g_ncfgs; c; c = c->next)
    if (c->ns == ns) return c;
  return NULL;
}
static lr_ncfg_t *nc_get(const lr_nsobj_t *ns) {
  lr_ncfg_t *c = nc_find(ns);
  if (c || !ns) return c;
  c = calloc(1, sizeof *c);
  if (!c) return NULL;
  c->ns = ns, c->next_idx = 2;
  c->next = g_ncfgs;
  g_ncfgs = c;
  lr_nsobj_net_gone = nc_gone;
  return c;
}
static lr_ndev_t *dev_by_idx(const lr_nsobj_t *ns, int idx) {
  for (lr_ndev_t *d = g_ndevs; d; d = d->next)
    if (d->ns == ns && d->index == idx) return d;
  return NULL;
}
static lr_ndev_t *dev_by_name(const lr_nsobj_t *ns, const char *nm) {
  for (lr_ndev_t *d = g_ndevs; d; d = d->next)
    if (d->ns == ns && !strcmp(d->name, nm)) return d;
  return NULL;
}
static int dev_exists(const lr_nsobj_t *ns, int idx) { return idx == 1 || dev_by_idx(ns, idx) != NULL; }
static int dev_up(const lr_nsobj_t *ns, int idx) {
  if (idx == 1) return (__atomic_load_n(&ns->nlo, __ATOMIC_ACQUIRE) & LR_NLO_UP) != 0;
  const lr_ndev_t *d = dev_by_idx(ns, idx);
  return d && d->up;
}
static int dev_carrier_d(const lr_ndev_t *d) {
  if (!d || !d->up) return 0;
  if (d->kind == LR_IFK_DUMMY) return 1;
  if (d->kind == LR_IFK_VETH) return d->peer && d->peer->up;
  if (d->kind == LR_IFK_BRIDGE) {
    for (const lr_ndev_t *p = g_ndevs; p; p = p->next)
      if (p->ns == d->ns && p->master == d->index && p->kind != LR_IFK_BRIDGE && dev_carrier_d(p)) return 1;
    return 0;
  }
  return 0;
}
static int dev_carrier(const lr_nsobj_t *ns, int idx) {
  if (idx == 1) return 1;
  return dev_carrier_d(dev_by_idx(ns, idx));
}
static int nsid_of(lr_ncfg_t *c, const lr_nsobj_t *o) {
  for (int i = 0; i < c->nnsid; i++)
    if (c->nsid[i] == o) return i;
  if (c->nnsid >= 16) return -1;
  c->nsid[c->nnsid] = o;
  return c->nnsid++;
}
/* 那块网卡上第一个主地址（ioctl 的 SIOCGIFADDR 报它） */
static const lr_naddr_t *first_prim(const lr_ncfg_t *c, int idx) {
  for (size_t i = 0; c && i < c->na; i++)
    if (c->a[i].ifindex == idx && !(c->a[i].flags & 1)) return &c->a[i];
  return NULL;
}
static void lo_if(const lr_nsobj_t *ns, const lr_ncfg_t *c, lr_netif_t *f) {
  const int lo = ns ? __atomic_load_n(&ns->nlo, __ATOMIC_ACQUIRE) : LR_NLO_UP | LR_NLO_ADDR;
  memset(f, 0, sizeof *f);
  memcpy(f->name, "lo", 3);
  f->index = 1, f->flags = (lo & LR_NLO_UP) ? 0x49 : 0x8 /* UP|LOOPBACK|RUNNING / LOOPBACK */, f->mtu = 65536, f->hwfam = 772 /* ARPHRD_LOOPBACK */, f->txq = 1000;
  f->link_nsid = -1;
  const lr_naddr_t *p = first_prim(c, 1);
  if (p) f->addr = p->local, f->mask = pmask(p->plen);
  else if (!c && (lo & LR_NLO_ADDR)) f->addr = 0x7f000001u, f->mask = 0xff000000u;
  if (c) memcpy(f->st, c->lost, sizeof f->st);
}
static void veth_if(lr_ncfg_t *c, const lr_ndev_t *d, lr_netif_t *f) {
  memset(f, 0, sizeof *f);
  snprintf(f->name, sizeof f->name, "%s", d->name);
  const int carrier = dev_carrier_d(d);
  const int base_flags = d->kind == LR_IFK_DUMMY ? 0x82 /* BROADCAST|NOARP */ : 0x1002 /* BROADCAST|MULTICAST */;
  f->index = d->index, f->flags = base_flags | (d->up ? 1 : 0) | (carrier ? 0x40 : 0), f->mtu = d->mtu, f->hwfam = 1, f->txq = 1000;
  memcpy(f->hw, d->hw, 6);
  f->veth = d->kind ? d->kind : LR_IFK_VETH;
  f->ever = (uint8_t)d->ever;
  f->master = d->master;
  if (d->kind == LR_IFK_VETH) {
    f->link = d->peer ? d->peer->index : 0;
    f->link_nsid = d->peer && d->peer->ns != d->ns && c ? nsid_of(c, d->peer->ns) : -1;
  } else {
    f->link = 0;
    f->link_nsid = -1;
  }
  const lr_naddr_t *p = first_prim(c, d->index);
  if (p) f->addr = p->local, f->mask = pmask(p->plen);
  memcpy(f->st, d->st, sizeof f->st);
}
static int if_of(const lr_nsobj_t *ns, int idx, lr_netif_t *f) {
  lr_ncfg_t *c = nc_find(ns);
  if (idx == 1) {
    lo_if(ns, c, f);
    return 1;
  }
  const lr_ndev_t *d = dev_by_idx(ns, idx);
  if (!d) return 0;
  veth_if(c, d, f);
  return 1;
}
int lr_netns_ifs(const lr_nsobj_t *ns, lr_netif_t *out, int cap) {
  if (cap < 1) return 0;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = ns ? nc_find(ns) : NULL;
  lo_if(ns, c, &out[0]);
  int n = 1;
  if (ns) {
    for (int last = 1; n < cap;) { /* 照号从小到大 */
      const lr_ndev_t *b = NULL;
      for (const lr_ndev_t *d = g_ndevs; d; d = d->next)
        if (d->ns == ns && d->index > last && (!b || d->index < b->index)) b = d;
      if (!b) break;
      veth_if(c, b, &out[n++]);
      last = b->index;
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return n;
}
int lr_netcfg_index_of(const lr_nsobj_t *ns, const char *name) {
  if (!strcmp(name, "lo")) return 1;
  pthread_mutex_lock(&g_ncfg);
  const lr_ndev_t *d = dev_by_name(ns, name);
  const int i = d ? d->index : 0;
  pthread_mutex_unlock(&g_ncfg);
  return i;
}

/* ── 事件 ── */
static void ev_push(const lr_ncfg_t *c, lr_nev_t *e) {
  if (!c || c->dying) return; /* 没了的那个命名空间：没人收（号可能马上给了新的那个） */
  lr_nevq_t *q = malloc(sizeof *q);
  if (!q) return;
  q->next = NULL;
  q->ev = *e;
  *g_evt = q;
  g_evt = &q->next;
  __atomic_add_fetch(&g_nevn, 1, __ATOMIC_ACQ_REL);
}
static int rt_linkdown(const lr_nsobj_t *ns, const lr_nroute_t *r) { return r->oif > 1 && !dev_carrier(ns, r->oif); }
static void ev_link(lr_ncfg_t *c, int type, int idx, uint32_t change, uint32_t seq, uint32_t pid) {
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  if (!c || !if_of(c->ns, idx, &e.link)) return;
  e.ns = c->ns, e.type = type, e.group = 1, e.seq = seq, e.pid = pid, e.change = change;
  ev_push(c, &e);
}
static void ev_dev(lr_ncfg_t *c, int type, const lr_ndev_t *d, uint32_t change, uint32_t seq, uint32_t pid) { /* 照这个对象拍（DELLINK 的时候它已经不在表里了） */
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  if (!c) return;
  veth_if(c, d, &e.link);
  e.ns = c->ns, e.type = type, e.group = 1, e.seq = seq, e.pid = pid, e.change = change;
  ev_push(c, &e);
}
static void ev_addr(lr_ncfg_t *c, int type, const lr_naddr_t *a, uint32_t seq, uint32_t pid) {
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  e.ns = c->ns, e.type = type, e.group = 5, e.seq = seq, e.pid = pid, e.addr = *a;
  ev_push(c, &e);
}
static void ev_route(lr_ncfg_t *c, int type, const lr_nroute_t *r, uint32_t seq, uint32_t pid) {
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  e.ns = c->ns, e.type = type, e.group = 7, e.seq = seq, e.pid = pid, e.rt = *r;
  if (rt_linkdown(c->ns, r)) e.rt.flags |= 16;
  ev_push(c, &e);
}
static void ev_v6lo(lr_ncfg_t *c, int type, int route) {
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  e.ns = c->ns, e.type = type, e.group = route ? 11 : 9, e.v6lo = 1;
  ev_push(c, &e);
}
static int rt6_linkdown(const lr_nsobj_t *ns, const lr_nroute6_t *r) { return r->oif > 1 && !dev_carrier(ns, r->oif); }
static void ev_addr6(lr_ncfg_t *c, int type, const lr_naddr6_t *a, uint32_t seq, uint32_t pid) {
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  e.ns = c->ns, e.type = type, e.group = 9, e.seq = seq, e.pid = pid, e.is_v6 = 1, e.addr6 = *a;
  ev_push(c, &e);
}
static void ev_route6(lr_ncfg_t *c, int type, const lr_nroute6_t *r, uint32_t seq, uint32_t pid) {
  lr_nev_t e;
  memset(&e, 0, sizeof e);
  e.ns = c->ns, e.type = type, e.group = 11, e.seq = seq, e.pid = pid, e.is_v6 = 1, e.rt6 = *r;
  if (rt6_linkdown(c->ns, r)) e.rt6.flags |= 16;
  ev_push(c, &e);
}
static void bridge_carrier_notify(const lr_nsobj_t *ns, int br_idx, int old_carrier) {
  if (!br_idx) return;
  const int now = dev_carrier(ns, br_idx);
  if (now != old_carrier) ev_link(nc_find(ns), 16, br_idx, 0, 0, 0);
}
size_t lr_netcfg_take_events(lr_nev_t *out, size_t cap) {
  size_t k = 0;
  pthread_mutex_lock(&g_ncfg);
  while (g_evh && k < cap) {
    lr_nevq_t *q = g_evh;
    g_evh = q->next;
    if (!g_evh) g_evt = &g_evh;
    out[k++] = q->ev;
    free(q);
    __atomic_sub_fetch(&g_nevn, 1, __ATOMIC_ACQ_REL);
  }
  pthread_mutex_unlock(&g_ncfg);
  return k;
}
int lr_netcfg_events_pending(void) { return __atomic_load_n(&g_nevn, __ATOMIC_ACQUIRE) > 0; }

/* ── 路由表 ── */
static int rt_same(const lr_nroute_t *a, const lr_nroute_t *b) {
  return a->table == b->table && a->dst == b->dst && a->dlen == b->dlen && a->type == b->type && a->scope == b->scope && a->proto == b->proto &&
         a->prefsrc == b->prefsrc && a->oif == b->oif && a->gw == b->gw && a->prio == b->prio;
}
static int rt_push(lr_ncfg_t *c, const lr_nroute_t *r) {
  if (c->nr == c->cr) {
    const size_t nc = c->cr ? c->cr * 2 : 16;
    lr_nroute_t *x = realloc(c->r, nc * sizeof *x);
    if (!x) return -ENOMEM;
    c->r = x, c->cr = nc;
  }
  c->r[c->nr++] = *r;
  c->tex[r->table >> 3] |= (uint8_t)(1u << (r->table & 7));
  return 0;
}
static void rt_drop_at(lr_ncfg_t *c, size_t i) {
  memmove(&c->r[i], &c->r[i + 1], (c->nr - i - 1) * sizeof *c->r);
  c->nr--;
}
/* 内核自己加的（fib_magic：NLM_F_CREATE | NLM_F_APPEND —— 一模一样的已经有了就算了，不发事件） */
static void rt_add_k(lr_ncfg_t *c, lr_nroute_t r) {
  for (size_t i = 0; i < c->nr; i++)
    if (rt_same(&c->r[i], &r)) return;
  if (rt_push(c, &r) == 0) ev_route(c, 24, &r, 0, 0);
}
static void rt_del_k(lr_ncfg_t *c, int table, int type, uint32_t dst, int dlen, uint32_t prefsrc, int oif) {
  for (size_t i = 0; i < c->nr; i++) {
    const lr_nroute_t *x = &c->r[i];
    if (x->table != table || x->type != type || x->dst != dst || x->dlen != dlen || (prefsrc && x->prefsrc != prefsrc) || x->oif != oif) continue;
    const lr_nroute_t d = *x;
    rt_drop_at(c, i);
    ev_route(c, 25, &d, 0, 0);
    return;
  }
}
/* 网卡放下来（内核 fib_sync_down_dev + fib_flush）：从它出去的、scope 不是 host 的悄悄没了；all：网卡没了 —— 全没 */
static void rt_flush_dev(lr_ncfg_t *c, int idx, int all) {
  for (size_t i = 0; i < c->nr;)
    if (c->r[i].oif == idx && (all || c->r[i].scope != 254)) rt_drop_at(c, i);
    else i++;
}
static lr_nroute_t rt_mk(int table, int type, int scope, uint32_t dst, int dlen, uint32_t prefsrc, int oif) {
  lr_nroute_t r;
  memset(&r, 0, sizeof r);
  r.table = (uint8_t)table, r.type = (uint8_t)type, r.proto = 2 /* kernel */, r.scope = (uint8_t)scope, r.dst = dst, r.dlen = (uint8_t)dlen, r.prefsrc = prefsrc,
  r.oif = oif;
  return r;
}
/* 两张表合在一起最长前缀（内核没有自己加规则的时候 local 跟 main 是一棵树）；同样长 local 的先 */
static const lr_nroute_t *rt_find(const lr_ncfg_t *c, uint32_t dst) {
  const lr_nroute_t *best = NULL;
  for (size_t i = 0; c && i < c->nr; i++) {
    const lr_nroute_t *r = &c->r[i];
    if (r->table != 254 && r->table != 255) continue;
    if ((dst ^ r->dst) & pmask(r->dlen)) continue;
    if (!best || r->dlen > best->dlen || (r->dlen == best->dlen && r->table == 255 && best->table != 255)) best = r;
  }
  return best;
}
static int nc_local(const lr_ncfg_t *c, uint32_t a) {
  const lr_nroute_t *r = rt_find(c, a);
  return r && r->type == 2;
}
/* 来源地址（内核 inet_select_addr）：出口网卡上 scope 够的主地址（同网段的优先），没有的话别的网卡上 scope 不是 link 的 */
static uint32_t sel_addr(const lr_ncfg_t *c, int oif, uint32_t dst, int scope) {
  uint32_t addr = 0;
  for (size_t i = 0; i < c->na; i++) {
    const lr_naddr_t *a = &c->a[i];
    if (a->ifindex != oif || (a->flags & 1) || (a->scope < 254 ? a->scope : 254) > scope) continue;
    if (!dst || !((dst ^ a->address) & pmask(a->plen))) return a->local;
    if (!addr) addr = a->local;
  }
  if (addr) return addr;
  for (int pass = 0; pass < 2; pass++) /* lo 先 */
    for (size_t i = 0; i < c->na; i++) {
      const lr_naddr_t *a = &c->a[i];
      if ((pass == 0) != (a->ifindex == 1) || (a->flags & 1) || a->scope == 253 || (a->scope < 254 ? a->scope : 254) > scope) continue;
      return a->local;
    }
  return 0;
}

/* ── 地址 ── */
static const lr_naddr_t *prim_of(const lr_ncfg_t *c, const lr_naddr_t *a) {
  const uint32_t m = pmask(a->plen);
  for (size_t i = 0; i < c->na; i++) {
    const lr_naddr_t *p = &c->a[i];
    if (p != a && p->ifindex == a->ifindex && !(p->flags & 1) && p->plen == a->plen && !((p->address ^ a->address) & m)) return p;
  }
  return NULL;
}
static lr_nroute_t brd_rt(uint32_t dst, const lr_naddr_t *prim) { return rt_mk(255, 3, 253, dst, 32, prim->local, prim->ifindex); }
/* 内核 fib_add_ifaddr */
static void fib_add_ifa(lr_ncfg_t *c, const lr_naddr_t *a) {
  const lr_naddr_t *prim = a;
  if (a->flags & 1) {
    prim = prim_of(c, a);
    if (!prim) return;
  }
  const int lo = a->ifindex == 1;
  rt_add_k(c, rt_mk(255, 2, 254, a->local, 32, prim->local, a->ifindex));
  if (!dev_up(c->ns, a->ifindex)) return;
  if (a->bcast && a->bcast != 0xffffffffu) rt_add_k(c, brd_rt(a->bcast, prim));
  const uint32_t mask = pmask(a->plen), prefix = a->address & mask;
  if ((prefix >> 24) && !(a->flags & 1) && (prefix != a->local || a->plen < 32)) {
    rt_add_k(c, rt_mk(lo ? 255 : 254, lo ? 2 : 1, lo ? 254 : 253, prefix, a->plen, a->local, a->ifindex));
    if (a->plen < 31) rt_add_k(c, brd_rt(prefix | ~mask, a));
  }
}
/* 内核 fib_del_ifaddr（a 已经不在表里了；dead：整块网卡没了 —— 不看别的地址还用不用） */
static void fib_del_ifa(lr_ncfg_t *c, const lr_naddr_t *a, int dead) {
  const int lo = a->ifindex == 1;
  const uint32_t mask = pmask(a->plen), any = a->address & mask, brd = any | ~mask;
  const lr_naddr_t *prim = a;
  int subnet = 0, ok = 0;
  enum { LOCAL_OK = 1, BRD_OK = 2, BRD0_OK = 4, BRD1_OK = 8 };
  if (a->flags & 1) {
    prim = prim_of(c, a);
    if (!prim) return;
  } else {
    rt_del_k(c, lo ? 255 : 254, lo ? 2 : 1, any, a->plen, prim->local, a->ifindex);
    subnet = 1;
  }
  for (size_t i = 0; !dead && i < c->na; i++) {
    const lr_naddr_t *x = &c->a[i], *p1 = x;
    if (x->ifindex != a->ifindex) continue;
    if (x->flags & 1) {
      p1 = prim_of(c, x);
      if (!p1 || p1->local != prim->local) continue;
    } else if (prim->local != x->local) {
      continue;
    }
    if (x->local == a->local) ok |= LOCAL_OK;
    if (x->bcast == a->bcast) ok |= BRD_OK;
    if (brd == x->bcast) ok |= BRD1_OK;
    if (any == x->bcast) ok |= BRD0_OK;
    if (p1 == x && x->plen < 31) {
      const uint32_t m1 = pmask(x->plen), brd1 = x->address | ~m1, any1 = x->address & m1;
      if (any1 >> 24) {
        if (a->bcast == brd1 || a->bcast == any1) ok |= BRD_OK;
        if (brd == brd1 || brd == any1) ok |= BRD1_OK;
        if (any == brd1 || any == any1) ok |= BRD0_OK;
      }
    }
  }
  if (!(ok & BRD_OK) && a->bcast) rt_del_k(c, 255, 3, a->bcast, 32, prim->local, a->ifindex);
  if (subnet && a->plen < 31) {
    if (!(ok & BRD1_OK)) rt_del_k(c, 255, 3, brd, 32, prim->local, a->ifindex);
    if (!(ok & BRD0_OK)) rt_del_k(c, 255, 3, any, 32, prim->local, a->ifindex);
  }
  if (!(ok & LOCAL_OK)) rt_del_k(c, 255, 2, a->local, 32, prim->local, a->ifindex);
}
static void lo_addr_flag(lr_ncfg_t *c) { /* 127.0.0.1 还在不在 lo 上（LR_NLO_ADDR：bind / connect 那几条不拿锁看它） */
  int has = 0;
  for (size_t i = 0; i < c->na && !has; i++) has = c->a[i].ifindex == 1 && c->a[i].local == 0x7f000001u;
  lr_nsobj_t *ns = (lr_nsobj_t *)c->ns;
  if (has) __atomic_or_fetch(&ns->nlo, LR_NLO_ADDR, __ATOMIC_ACQ_REL);
  else __atomic_and_fetch(&ns->nlo, ~LR_NLO_ADDR, __ATOMIC_ACQ_REL);
}
/* 内核 __inet_insert_ifa：主地址插在 scope 不比它小的那几个主地址后面；同一网段已经有了的是 secondary、排最后 */
static long addr_insert(lr_ncfg_t *c, lr_naddr_t a, uint32_t seq, uint32_t pid) {
  size_t pos = c->na, last_prim = (size_t)-1, first = (size_t)-1;
  const uint32_t m = pmask(a.plen);
  a.flags &= (uint8_t)~1u;
  for (size_t i = 0; i < c->na; i++) {
    const lr_naddr_t *x = &c->a[i];
    if (x->ifindex != a.ifindex) continue;
    if (first == (size_t)-1) first = i;
    if (!(x->flags & 1) && a.scope <= x->scope) last_prim = i;
    if (pmask(x->plen) == m && !((x->address ^ a.address) & m)) {
      if (x->local == a.local) return -EEXIST;
      if (x->scope != a.scope) return -EINVAL;
      a.flags |= 1;
    }
  }
  if (!(a.flags & 1)) pos = last_prim != (size_t)-1 ? last_prim + 1 : first != (size_t)-1 ? first : c->na;
  if (c->na == c->ca) {
    const size_t nc = c->ca ? c->ca * 2 : 8;
    lr_naddr_t *x = realloc(c->a, nc * sizeof *x);
    if (!x) return -ENOMEM;
    c->a = x, c->ca = nc;
  }
  memmove(&c->a[pos + 1], &c->a[pos], (c->na - pos) * sizeof *c->a);
  c->a[pos] = a;
  c->na++;
  ev_addr(c, 20, &c->a[pos], seq, pid);
  const lr_naddr_t snap = c->a[pos];
  fib_add_ifa(c, &snap);
  if (a.ifindex == 1) lo_addr_flag(c);
  return 0;
}
/* 内核 __inet_del_ifa（不提升 secondary：删主地址连同它那个网段的 secondary 一起删） */
static void addr_remove_at(lr_ncfg_t *c, size_t i, int dead, uint32_t seq, uint32_t pid) {
  const lr_naddr_t a = c->a[i];
  if (!(a.flags & 1)) {
    const uint32_t m = pmask(a.plen);
    for (size_t j = 0; j < c->na;) {
      const lr_naddr_t *x = &c->a[j];
      if (j == i || x->ifindex != a.ifindex || !(x->flags & 1) || pmask(x->plen) != m || ((x->address ^ a.address) & m)) {
        j++;
        continue;
      }
      const lr_naddr_t s = *x;
      memmove(&c->a[j], &c->a[j + 1], (c->na - j - 1) * sizeof *c->a);
      c->na--;
      if (j < i) i--;
      ev_addr(c, 21, &s, seq, pid);
      fib_del_ifa(c, &s, dead);
    }
  }
  memmove(&c->a[i], &c->a[i + 1], (c->na - i - 1) * sizeof *c->a);
  c->na--;
  ev_addr(c, 21, &a, seq, pid);
  fib_del_ifa(c, &a, dead);
  if (a.ifindex == 1) lo_addr_flag(c);
}
long lr_netcfg_addr_add(lr_nsobj_t *ns, const lr_naddr_t *in, int nlflags, uint32_t seq, uint32_t pid) {
  if (in->plen > 32) return -EINVAL;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  long r;
  if (!c) r = -ENOMEM;
  else if (!dev_exists(ns, in->ifindex)) r = -ENODEV;
  else {
    const uint32_t m = pmask(in->plen);
    size_t hit = (size_t)-1;
    for (size_t i = 0; i < c->na && hit == (size_t)-1; i++) /* 内核 find_matching_ifa */
      if (c->a[i].ifindex == in->ifindex && c->a[i].plen == in->plen && !((c->a[i].address ^ in->address) & m) && c->a[i].local == in->local) hit = i;
    if (hit != (size_t)-1) {
      if ((nlflags & 0x200 /* EXCL */) || !(nlflags & 0x100 /* REPLACE */)) r = -EEXIST;
      else { /* 换（只有寿命那几样会变 —— 我们都是永久的）：照样发一个 NEWADDR */
        ev_addr(c, 20, &c->a[hit], seq, pid);
        r = 0;
      }
    } else {
      lr_naddr_t a = *in;
      a.flags = (uint8_t)((a.flags & ~1u) | 0x80);
      a.stamp = nc_now();
      if (!a.label[0]) {
        lr_netif_t f;
        if (if_of(ns, a.ifindex, &f)) snprintf(a.label, sizeof a.label, "%s", f.name);
      }
      r = addr_insert(c, a, seq, pid);
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
long lr_netcfg_addr_del(lr_nsobj_t *ns, const lr_naddr_t *in, int has_local, int has_addr, uint32_t seq, uint32_t pid) {
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  long r = -EADDRNOTAVAIL;
  if (!dev_exists(ns, in->ifindex)) r = -ENODEV;
  for (size_t i = 0; c && r == -EADDRNOTAVAIL && i < c->na; i++) { /* 内核 inet_rtm_deladdr：照链表找第一个对得上的 */
    const lr_naddr_t *x = &c->a[i];
    if (x->ifindex != in->ifindex) continue;
    if (has_local && x->local != in->local) continue;
    if (in->label[0] && strcmp(in->label, x->label)) continue;
    if (has_addr && (in->plen != x->plen || ((in->address ^ x->address) & pmask(x->plen)))) continue;
    addr_remove_at(c, i, 0, seq, pid);
    r = 0;
  }
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
size_t lr_netcfg_addrs(const lr_nsobj_t *ns, lr_naddr_t *out, size_t cap) {
  size_t k = 0;
  pthread_mutex_lock(&g_ncfg);
  const lr_ncfg_t *c = nc_find(ns);
  for (int last = 0; c;) { /* 照网卡号从小到大，同一块照链表 */
    int idx = 0;
    for (size_t i = 0; i < c->na; i++)
      if (c->a[i].ifindex > last && (!idx || c->a[i].ifindex < idx)) idx = c->a[i].ifindex;
    if (!idx) break;
    for (size_t i = 0; i < c->na; i++)
      if (c->a[i].ifindex == idx) {
        if (k < cap) out[k] = c->a[i];
        k++;
      }
    last = idx;
  }
  pthread_mutex_unlock(&g_ncfg);
  return k;
}
static int rt_before(const lr_nroute_t *a, const lr_nroute_t *b) {
  if (a->table != b->table) return a->table < b->table;
  if (a->dst != b->dst) return a->dst < b->dst;
  return a->dlen < b->dlen;
}
size_t lr_netcfg_routes(const lr_nsobj_t *ns, lr_nroute_t *out, size_t cap) {
  pthread_mutex_lock(&g_ncfg);
  const lr_ncfg_t *c = nc_find(ns);
  const size_t n = c ? c->nr : 0;
  size_t k = 0;
  for (size_t i = 0; i < n; i++) {
    if (k < cap) {
      out[k] = c->r[i];
      out[k].flags = rt_linkdown(ns, &c->r[i]) ? 16 : 0;
      for (size_t j = k; j > 0 && rt_before(&out[j], &out[j - 1]); j--) { /* 插入排序（稳定：同一个前缀照加的先后） */
        const lr_nroute_t t = out[j];
        out[j] = out[j - 1];
        out[j - 1] = t;
      }
    }
    k++;
  }
  pthread_mutex_unlock(&g_ncfg);
  return n;
}
int lr_netcfg_table_exists(const lr_nsobj_t *ns, int table) {
  pthread_mutex_lock(&g_ncfg);
  const lr_ncfg_t *c = nc_find(ns);
  const int r = c && table >= 0 && table < 256 && (c->tex[table >> 3] & (1u << (table & 7)));
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
long lr_netcfg_route_add(lr_nsobj_t *ns, const lr_nroute_t *in, int nlflags, uint32_t seq, uint32_t pid) {
  lr_nroute_t r = *in;
  if (!r.table) r.table = 254;
  r.flags = 0;
  if (r.dlen > 32 || (r.dst & ~pmask(r.dlen))) return -EINVAL;
  static const int min_scope[10] = {255, 0, 254, 253, 0, 0, 0, 0, 0, 0}; /* 内核 fib_props[type].scope */
  if (r.type < 1 || r.type > 9 || r.type == 4 || r.type == 5) return -EINVAL;
  if (min_scope[r.type] > r.scope) return -EINVAL;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  long e = 0;
  if (!c) e = -ENOMEM;
  const int needs_dev = r.type == 1 || r.type == 2 || r.type == 3;
  if (!e && needs_dev) {
    if (r.gw) {
      if (r.scope == 254) e = -EINVAL;
      const lr_nroute_t *g = e ? NULL : rt_find(c, r.gw);
      if (!e && (!g || (g->type != 1 && g->type != 2) || g->gw)) e = g ? -EINVAL : -ENETUNREACH;
      if (!e && r.oif && g->oif != r.oif) e = -EINVAL;
      if (!e) r.oif = g->oif;
    } else if (!r.oif) {
      e = -ENODEV;
    }
    if (!e && !dev_exists(ns, r.oif)) e = -ENODEV;
    if (!e && r.scope != 254 && !dev_up(ns, r.oif)) e = -ENETDOWN;
  } else if (!e) {
    r.oif = 0, r.gw = 0;
  }
  if (!e && r.prefsrc && !(r.type == 2 && r.prefsrc == r.dst) && !nc_local(c, r.prefsrc)) e = -EINVAL;
  if (!e) {
    size_t hit = (size_t)-1;
    for (size_t i = 0; i < c->nr && hit == (size_t)-1; i++)
      if (c->r[i].table == r.table && c->r[i].dst == r.dst && c->r[i].dlen == r.dlen && c->r[i].prio == r.prio) hit = i;
    if (hit != (size_t)-1 && (nlflags & 0x100 /* REPLACE */)) {
      c->r[hit] = r;
      ev_route(c, 24, &r, seq, pid);
    } else if (hit != (size_t)-1 && ((nlflags & 0x200 /* EXCL */) || rt_same(&c->r[hit], &r))) {
      e = -EEXIST;
    } else if (!(nlflags & 0x400 /* CREATE */)) {
      e = -ENOENT;
    } else if ((e = rt_push(c, &r)) == 0) {
      ev_route(c, 24, &r, seq, pid);
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
long lr_netcfg_route_del(lr_nsobj_t *ns, const lr_nroute_t *in, uint32_t seq, uint32_t pid) {
  const int table = in->table ? in->table : 254;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  long e = -ESRCH;
  if (!c || !(c->tex[table >> 3] & (1u << (table & 7)))) e = -ESRCH;
  for (size_t i = 0; c && e == -ESRCH && i < c->nr; i++) {
    const lr_nroute_t *x = &c->r[i];
    if (x->table != table || x->dst != in->dst || x->dlen != in->dlen) continue;
    if ((in->type && x->type != in->type) || (in->scope != 255 && x->scope != in->scope) || (in->prefsrc && x->prefsrc != in->prefsrc) ||
        (in->proto && x->proto != in->proto) || (in->oif && x->oif != in->oif) || (in->gw && x->gw != in->gw) || (in->prio && x->prio != in->prio))
      continue;
    const lr_nroute_t d = *x;
    rt_drop_at(c, i);
    ev_route(c, 25, &d, seq, pid);
    e = 0;
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
/* route get 的那一份（锁着调） */
static long nc_lookup(const lr_ncfg_t *c, uint32_t dst, lr_nroute_t *out) {
  const lr_nroute_t *r = rt_find(c, dst);
  if (!r) return -ENETUNREACH;
  switch (r->type) {
    case 6: return -EINVAL;
    case 7: return -EHOSTUNREACH;
    case 8: return -EACCES;
    case 9: return -EAGAIN;
  }
  memset(out, 0, sizeof *out);
  out->table = 254, out->type = r->type, out->dst = dst, out->dlen = 32, out->gw = r->gw, out->proto = r->proto, out->scope = r->scope;
  if (r->type == 2) {
    out->oif = 1;
    out->prefsrc = r->prefsrc ? r->prefsrc : dst;
  } else {
    out->oif = r->oif;
    out->prefsrc = r->prefsrc ? r->prefsrc : sel_addr(c, r->oif, r->gw, r->scope);
  }
  return 0;
}
long lr_netcfg_lookup(const lr_nsobj_t *ns, uint32_t dst, lr_nroute_t *out) {
  pthread_mutex_lock(&g_ncfg);
  const long r = nc_lookup(nc_find(ns), dst, out);
  pthread_mutex_unlock(&g_ncfg);
  return r;
}

/* ── IPv6 address and route tables ── */
static int rt6_same(const lr_nroute6_t *a, const lr_nroute6_t *b) {
  return a->table == b->table && a->dlen == b->dlen && v6_eq(a->dst, b->dst) && a->type == b->type && a->scope == b->scope &&
         a->proto == b->proto && a->has_prefsrc == b->has_prefsrc && (!a->has_prefsrc || v6_eq(a->prefsrc, b->prefsrc)) &&
         a->oif == b->oif && a->has_gw == b->has_gw && (!a->has_gw || v6_eq(a->gw, b->gw)) && a->prio == b->prio;
}
static int rt6_push(lr_ncfg_t *c, const lr_nroute6_t *r) {
  if (c->nr6 == c->cr6) {
    const size_t nc = c->cr6 ? c->cr6 * 2 : 16;
    lr_nroute6_t *x = realloc(c->r6, nc * sizeof *x);
    if (!x) return -ENOMEM;
    c->r6 = x, c->cr6 = nc;
  }
  c->r6[c->nr6++] = *r;
  c->tex6[r->table >> 3] |= (uint8_t)(1u << (r->table & 7));
  return 0;
}
static void rt6_drop_at(lr_ncfg_t *c, size_t i) {
  memmove(&c->r6[i], &c->r6[i + 1], (c->nr6 - i - 1) * sizeof *c->r6);
  c->nr6--;
}
static void rt6_add_k(lr_ncfg_t *c, lr_nroute6_t r, int emit) {
  for (size_t i = 0; i < c->nr6; i++)
    if (rt6_same(&c->r6[i], &r)) return;
  if (rt6_push(c, &r) == 0 && emit) ev_route6(c, 24, &r, 0, 0);
}
static void rt6_del_k(lr_ncfg_t *c, int table, int type, const uint8_t dst[16], int dlen, int oif, int emit) {
  for (size_t i = 0; i < c->nr6; i++) {
    const lr_nroute6_t *x = &c->r6[i];
    if (x->table != table || x->type != type || x->dlen != dlen || !v6_eq(x->dst, dst) || x->oif != oif) continue;
    const lr_nroute6_t d = *x;
    rt6_drop_at(c, i);
    if (emit) ev_route6(c, 25, &d, 0, 0);
    return;
  }
}
static void rt6_flush_dev(lr_ncfg_t *c, int idx, int all) {
  for (size_t i = 0; c && i < c->nr6;)
    if (c->r6[i].oif == idx && (all || c->r6[i].table != 255)) rt6_drop_at(c, i);
    else i++;
}
static lr_nroute6_t rt6_mk(int table, int type, int scope, const uint8_t dst[16], int dlen, int oif, uint32_t prio) {
  lr_nroute6_t r;
  memset(&r, 0, sizeof r);
  r.table = (uint8_t)table;
  r.type = (uint8_t)type;
  r.proto = 2; /* RTPROT_KERNEL */
  r.scope = (uint8_t)scope;
  v6_apply_mask(r.dst, dst, dlen);
  r.dlen = (uint8_t)dlen;
  r.oif = oif;
  r.prio = prio;
  return r;
}
static const lr_nroute6_t *rt6_find(const lr_ncfg_t *c, const uint8_t dst[16]) {
  const lr_nroute6_t *best = NULL;
  for (size_t i = 0; c && i < c->nr6; i++) {
    const lr_nroute6_t *r = &c->r6[i];
    if (r->table != 254 && r->table != 255) continue;
    if (!v6_mask_match(dst, r->dst, r->dlen)) continue;
    if (!best || r->dlen > best->dlen || (r->dlen == best->dlen && r->table == 255 && best->table != 255) ||
        (r->dlen == best->dlen && r->table == best->table && r->prio < best->prio)) {
      best = r;
    }
  }
  return best;
}
static int nc_local6(const lr_ncfg_t *c, const uint8_t a[16]) {
  const lr_nroute6_t *r = rt6_find(c, a);
  return r && r->type == 2;
}
static void sel_addr6(const lr_ncfg_t *c, int oif, const uint8_t dst[16], uint8_t out[16], int *has_out) {
  *has_out = 0;
  int have_fb = 0;
  uint8_t fb[16];
  for (size_t i = 0; c && i < c->na6; i++) {
    const lr_naddr6_t *a = &c->a6[i];
    if (a->ifindex != oif) continue;
    if (dst && v6_mask_match(dst, a->addr, a->plen)) {
      memcpy(out, a->addr, 16);
      *has_out = 1;
      return;
    }
    if (!have_fb) {
      memcpy(fb, a->addr, 16);
      have_fb = 1;
    }
  }
  if (have_fb) {
    memcpy(out, fb, 16);
    *has_out = 1;
    return;
  }
  for (size_t i = 0; c && i < c->na6; i++) {
    const lr_naddr6_t *a = &c->a6[i];
    if (a->ifindex != 1 && a->scope == 0) {
      memcpy(out, a->addr, 16);
      *has_out = 1;
      return;
    }
  }
}
static void fib6_add_ifa(lr_ncfg_t *c, const lr_naddr6_t *a, int emit) {
  rt6_add_k(c, rt6_mk(255, 2, 0, a->addr, 128, a->ifindex, 0), emit);
  if (!dev_up(c->ns, a->ifindex)) return;
  if (a->ifindex != 1 && a->plen < 128) {
    uint8_t pfx[16];
    v6_apply_mask(pfx, a->addr, a->plen);
    if (!v6_zero(pfx)) rt6_add_k(c, rt6_mk(254, 1, 0, pfx, a->plen, a->ifindex, 256), emit);
  }
}
static void fib6_del_ifa(lr_ncfg_t *c, const lr_naddr6_t *a, int dead, int emit) {
  int keep_local = 0, keep_pfx = 0;
  uint8_t pfx[16];
  v6_apply_mask(pfx, a->addr, a->plen);
  for (size_t i = 0; !dead && i < c->na6; i++) {
    const lr_naddr6_t *x = &c->a6[i];
    if (x->ifindex != a->ifindex) continue;
    if (v6_eq(x->addr, a->addr)) keep_local = 1;
    if (a->plen < 128 && x->plen == a->plen) {
      uint8_t xp[16];
      v6_apply_mask(xp, x->addr, x->plen);
      if (v6_eq(xp, pfx)) keep_pfx = 1;
    }
  }
  if (!keep_pfx && a->ifindex != 1 && a->plen < 128 && !v6_zero(pfx))
    rt6_del_k(c, 254, 1, pfx, a->plen, a->ifindex, emit);
  if (!keep_local)
    rt6_del_k(c, 255, 2, a->addr, 128, a->ifindex, emit);
}
static void addr6_remove_at(lr_ncfg_t *c, size_t i, int dead, int emit, uint32_t seq, uint32_t pid) {
  const lr_naddr6_t a = c->a6[i];
  memmove(&c->a6[i], &c->a6[i + 1], (c->na6 - i - 1) * sizeof *c->a6);
  c->na6--;
  if (emit) ev_addr6(c, 21, &a, seq, pid);
  fib6_del_ifa(c, &a, dead, emit);
}
static void dev_addrs6_gone(lr_ncfg_t *c, int idx) {
  for (size_t i = 0; c && i < c->na6;)
    if (c->a6[i].ifindex == idx) addr6_remove_at(c, i, 1, 1, 0, 0);
    else i++;
}
static void lo_v6_set(lr_ncfg_t *c, int up) {
  static const uint8_t v6lo[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  if (up) {
    int has = 0;
    for (size_t i = 0; i < c->na6 && !has; i++)
      has = c->a6[i].ifindex == 1 && v6_eq(c->a6[i].addr, v6lo);
    if (!has) {
      if (c->na6 == c->ca6) {
        const size_t nc = c->ca6 ? c->ca6 * 2 : 8;
        lr_naddr6_t *x = realloc(c->a6, nc * sizeof *x);
        if (!x) return;
        c->a6 = x, c->ca6 = nc;
      }
      lr_naddr6_t a;
      memset(&a, 0, sizeof a);
      a.ifindex = 1;
      memcpy(a.addr, v6lo, 16);
      a.plen = 128;
      a.scope = 254;
      a.flags = 0x80;
      a.proto = 1; /* IFAPROT_KERNEL_LO */
      a.stamp = nc_now();
      c->a6[c->na6++] = a;
    }
    for (size_t i = 0; i < c->na6; i++)
      if (c->a6[i].ifindex == 1) {
        const lr_naddr6_t s = c->a6[i];
        fib6_add_ifa(c, &s, 0);
      }
  } else {
    rt6_flush_dev(c, 1, 0);
    for (size_t i = 0; i < c->na6;)
      if (c->a6[i].ifindex == 1 && v6_eq(c->a6[i].addr, v6lo)) addr6_remove_at(c, i, 0, 0, 0, 0);
      else i++;
  }
}
long lr_netcfg_addr6_add(lr_nsobj_t *ns, const lr_naddr6_t *in, int nlflags, uint32_t seq, uint32_t pid) {
  if (in->plen > 128) return -EINVAL;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  long r = 0;
  if (!c) r = -ENOMEM;
  else if (!dev_exists(ns, in->ifindex)) r = -ENODEV;
  else {
    size_t hit = (size_t)-1;
    for (size_t i = 0; i < c->na6 && hit == (size_t)-1; i++)
      if (c->a6[i].ifindex == in->ifindex && v6_eq(c->a6[i].addr, in->addr)) hit = i;
    if (hit != (size_t)-1) {
      if ((nlflags & 0x200 /* EXCL */) || !(nlflags & 0x100 /* REPLACE */)) r = -EEXIST;
      else ev_addr6(c, 20, &c->a6[hit], seq, pid);
    } else {
      if (c->na6 == c->ca6) {
        const size_t nc = c->ca6 ? c->ca6 * 2 : 8;
        lr_naddr6_t *x = realloc(c->a6, nc * sizeof *x);
        if (!x) r = -ENOMEM;
        else c->a6 = x, c->ca6 = nc;
      }
      if (!r) {
        lr_naddr6_t a = *in;
        a.flags = (uint8_t)(a.flags | 0x80u);
        a.stamp = nc_now();
        c->a6[c->na6++] = a;
        ev_addr6(c, 20, &a, seq, pid);
        fib6_add_ifa(c, &a, 1);
      }
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
long lr_netcfg_addr6_del(lr_nsobj_t *ns, const lr_naddr6_t *in, uint32_t seq, uint32_t pid) {
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  long r = -EADDRNOTAVAIL;
  if (!dev_exists(ns, in->ifindex)) r = -ENODEV;
  for (size_t i = 0; c && r == -EADDRNOTAVAIL && i < c->na6; i++) {
    const lr_naddr6_t *x = &c->a6[i];
    if (x->ifindex != in->ifindex || x->plen != in->plen || !v6_eq(x->addr, in->addr)) continue;
    addr6_remove_at(c, i, 0, 1, seq, pid);
    r = 0;
  }
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
size_t lr_netcfg_addrs6(const lr_nsobj_t *ns, lr_naddr6_t *out, size_t cap) {
  size_t k = 0;
  pthread_mutex_lock(&g_ncfg);
  const lr_ncfg_t *c = nc_find(ns);
  for (int last = 0; c;) {
    int idx = 0;
    for (size_t i = 0; i < c->na6; i++)
      if (c->a6[i].ifindex > last && (!idx || c->a6[i].ifindex < idx)) idx = c->a6[i].ifindex;
    if (!idx) break;
    for (size_t i = 0; i < c->na6; i++)
      if (c->a6[i].ifindex == idx) {
        if (k < cap) out[k] = c->a6[i];
        k++;
      }
    last = idx;
  }
  pthread_mutex_unlock(&g_ncfg);
  return k;
}
static int rt6_before(const lr_nroute6_t *a, const lr_nroute6_t *b) {
  if (a->table != b->table) return a->table < b->table;
  const int cmp = v6_cmp(a->dst, b->dst);
  if (cmp) return cmp < 0;
  if (a->dlen != b->dlen) return a->dlen < b->dlen;
  return a->prio < b->prio;
}
size_t lr_netcfg_routes6(const lr_nsobj_t *ns, lr_nroute6_t *out, size_t cap) {
  pthread_mutex_lock(&g_ncfg);
  const lr_ncfg_t *c = nc_find(ns);
  const size_t n = c ? c->nr6 : 0;
  size_t k = 0;
  for (size_t i = 0; i < n; i++) {
    if (k < cap) {
      out[k] = c->r6[i];
      out[k].flags = rt6_linkdown(ns, &c->r6[i]) ? 16 : 0;
      for (size_t j = k; j > 0 && rt6_before(&out[j], &out[j - 1]); j--) {
        const lr_nroute6_t t = out[j];
        out[j] = out[j - 1];
        out[j - 1] = t;
      }
    }
    k++;
  }
  pthread_mutex_unlock(&g_ncfg);
  return n;
}
int lr_netcfg_table6_exists(const lr_nsobj_t *ns, int table) {
  pthread_mutex_lock(&g_ncfg);
  const lr_ncfg_t *c = nc_find(ns);
  const int r = c && table >= 0 && table < 256 && (c->tex6[table >> 3] & (1u << (table & 7)));
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
long lr_netcfg_route6_add(lr_nsobj_t *ns, const lr_nroute6_t *in, int nlflags, uint32_t seq, uint32_t pid) {
  lr_nroute6_t r = *in;
  if (!r.table) r.table = 254;
  r.flags = 0;
  uint8_t masked[16];
  if (r.dlen > 128) return -EINVAL;
  v6_apply_mask(masked, r.dst, r.dlen);
  if (!v6_eq(masked, r.dst)) return -EINVAL;
  if (r.type < 1 || r.type > 9 || r.type == 4 || r.type == 5) return -EINVAL;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  long e = 0;
  if (!c) e = -ENOMEM;
  const int needs_dev = r.type == 1 || r.type == 2 || r.type == 3;
  if (!e && needs_dev) {
    if (r.has_gw) {
      const lr_nroute6_t *g = rt6_find(c, r.gw);
      if (!g || (g->type != 1 && g->type != 2) || g->has_gw) e = g ? -EINVAL : -ENETUNREACH;
      if (!e && r.oif && g->oif != r.oif) e = -EINVAL;
      if (!e) r.oif = g->oif;
    } else if (!r.oif) {
      e = -ENODEV;
    }
    if (!e && !dev_exists(ns, r.oif)) e = -ENODEV;
    if (!e && r.table != 255 && !dev_up(ns, r.oif)) e = -ENETDOWN;
  } else if (!e) {
    r.oif = 0;
    r.has_gw = 0;
    memset(r.gw, 0, 16);
  }
  if (!e && r.has_prefsrc && !(r.type == 2 && v6_eq(r.prefsrc, r.dst)) && !nc_local6(c, r.prefsrc)) e = -EINVAL;
  if (!e) {
    size_t hit = (size_t)-1;
    for (size_t i = 0; i < c->nr6 && hit == (size_t)-1; i++)
      if (c->r6[i].table == r.table && c->r6[i].dlen == r.dlen && v6_eq(c->r6[i].dst, r.dst) && c->r6[i].prio == r.prio) hit = i;
    if (hit != (size_t)-1 && (nlflags & 0x100 /* REPLACE */)) {
      c->r6[hit] = r;
      ev_route6(c, 24, &r, seq, pid);
    } else if (hit != (size_t)-1 && ((nlflags & 0x200 /* EXCL */) || rt6_same(&c->r6[hit], &r))) {
      e = -EEXIST;
    } else if (!(nlflags & 0x400 /* CREATE */)) {
      e = -ENOENT;
    } else if ((e = rt6_push(c, &r)) == 0) {
      ev_route6(c, 24, &r, seq, pid);
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
long lr_netcfg_route6_del(lr_nsobj_t *ns, const lr_nroute6_t *in, uint32_t seq, uint32_t pid) {
  const int table = in->table ? in->table : 254;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  long e = -ESRCH;
  if (!c || !(c->tex6[table >> 3] & (1u << (table & 7)))) e = -ESRCH;
  for (size_t i = 0; c && e == -ESRCH && i < c->nr6; i++) {
    const lr_nroute6_t *x = &c->r6[i];
    if (x->table != table || x->dlen != in->dlen || !v6_eq(x->dst, in->dst)) continue;
    if ((in->type && x->type != in->type) || (in->proto && x->proto != in->proto) || (in->oif && x->oif != in->oif) ||
        (in->has_gw && (!x->has_gw || !v6_eq(x->gw, in->gw))) ||
        (in->has_prefsrc && (!x->has_prefsrc || !v6_eq(x->prefsrc, in->prefsrc))) ||
        (in->prio && x->prio != in->prio))
      continue;
    const lr_nroute6_t d = *x;
    rt6_drop_at(c, i);
    ev_route6(c, 25, &d, seq, pid);
    e = 0;
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
static long nc_lookup6(const lr_ncfg_t *c, const uint8_t dst[16], lr_nroute6_t *out) {
  const lr_nroute6_t *r = rt6_find(c, dst);
  if (!r) return -ENETUNREACH;
  switch (r->type) {
    case 6: return -EINVAL;
    case 7: return -EHOSTUNREACH;
    case 8: return -EACCES;
    case 9: return -EAGAIN;
  }
  memset(out, 0, sizeof *out);
  out->table = r->table;
  out->type = r->type;
  memcpy(out->dst, dst, 16);
  out->dlen = 128;
  out->proto = r->proto;
  out->scope = r->scope;
  out->prio = r->prio;
  if (r->has_gw) {
    memcpy(out->gw, r->gw, 16);
    out->has_gw = 1;
  }
  if (r->type == 2) {
    out->oif = 1;
    memcpy(out->prefsrc, r->has_prefsrc ? r->prefsrc : dst, 16);
    out->has_prefsrc = 1;
  } else {
    out->oif = r->oif;
    if (r->has_prefsrc) {
      memcpy(out->prefsrc, r->prefsrc, 16);
      out->has_prefsrc = 1;
    } else {
      sel_addr6(c, r->oif, r->has_gw ? r->gw : dst, out->prefsrc, &out->has_prefsrc);
    }
  }
  return 0;
}
long lr_netcfg_lookup6(const lr_nsobj_t *ns, const uint8_t dst[16], lr_nroute6_t *out) {
  pthread_mutex_lock(&g_ncfg);
  const long r = nc_lookup6(nc_find(ns), dst, out);
  pthread_mutex_unlock(&g_ncfg);
  return r;
}

/* ── 网卡 ── */
static void lo_count(lr_ncfg_t *c, int pk) {
  c->lost[0] += (uint64_t)pk, c->lost[1] += (uint64_t)pk, c->lost[2] += 64u * (uint64_t)pk, c->lost[3] += 64u * (uint64_t)pk;
}
static void dev_count(lr_ndev_t *d, int rx, int tx) {
  d->st[0] += (uint64_t)rx, d->st[1] += (uint64_t)tx, d->st[2] += 74u * (uint64_t)rx, d->st[3] += 74u * (uint64_t)tx;
}
/* 起来 / 放下来（内核 __dev_notify_flags：先 NEWLINK，再 NETDEV_UP / DOWN —— 起来的补路由、放下来的悄悄删；veth 对面的载波跟着变，它那边一个 NEWLINK） */
static void link_up_k(lr_ncfg_t *c, int idx, int up, uint32_t seq, uint32_t pid) {
  lr_nsobj_t *ns = (lr_nsobj_t *)c->ns;
  if (idx == 1) {
    const int lo = __atomic_load_n(&ns->nlo, __ATOMIC_ACQUIRE);
    if (!!(lo & LR_NLO_UP) == !!up) return;
    if (up) __atomic_or_fetch(&ns->nlo, LR_NLO_UP, __ATOMIC_ACQ_REL);
    else __atomic_and_fetch(&ns->nlo, ~LR_NLO_UP, __ATOMIC_ACQ_REL);
    ev_link(c, 16, 1, 1, seq, pid);
    if (up) {
      { /* 内核 inetdev_event 的 NETDEV_UP：lo 每次起来都去挂 127.0.0.1/8（已经有了 EEXIST、不发事件；删过的又回来） */
        lr_naddr_t a;
        memset(&a, 0, sizeof a);
        a.ifindex = 1, a.local = a.address = 0x7f000001u, a.plen = 8, a.scope = 254, a.flags = 0x80, a.stamp = nc_now();
        memcpy(a.label, "lo", 3);
        addr_insert(c, a, 0, 0);
      }
      for (size_t i = 0; i < c->na; i++)
        if (c->a[i].ifindex == 1) {
          const lr_naddr_t s = c->a[i];
          fib_add_ifa(c, &s);
        }
      lo_v6_set(c, 1);
      if (g_nc_v6 > 0) ev_v6lo(c, 20, 0), ev_v6lo(c, 24, 1);
    } else {
      rt_flush_dev(c, 1, 0);
      lo_v6_set(c, 0);
      if (g_nc_v6 > 0) ev_v6lo(c, 21, 0), ev_v6lo(c, 25, 1);
    }
    return;
  }
  lr_ndev_t *d = dev_by_idx(ns, idx);
  if (!d || !!d->up == !!up) return;
  const int old_br_c = d->master ? dev_carrier(d->ns, d->master) : 0;
  const int old_pbr_c = d->peer && d->peer->master ? dev_carrier(d->peer->ns, d->peer->master) : 0;
  d->up = up;
  if (up) d->ever = 1;
  ev_link(c, 16, idx, 1, seq, pid);
  if (up) {
    for (size_t i = 0; i < c->na; i++)
      if (c->a[i].ifindex == idx) {
        const lr_naddr_t s = c->a[i];
        fib_add_ifa(c, &s);
      }
    for (size_t i = 0; i < c->na6; i++)
      if (c->a6[i].ifindex == idx) {
        const lr_naddr6_t s = c->a6[i];
        fib6_add_ifa(c, &s, 1);
      }
  } else {
    rt_flush_dev(c, idx, 0);
    rt6_flush_dev(c, idx, 0);
  }
  if (d->peer && d->peer->up) {
    ev_link(nc_find(d->peer->ns), 16, d->peer->index, 0, 0, 0);
    if (d->peer->master) bridge_carrier_notify(d->peer->ns, d->peer->master, old_pbr_c);
  }
  if (d->master) bridge_carrier_notify(d->ns, d->master, old_br_c);
}
void lr_netns_set_up(lr_nsobj_t *ns, int up) {
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  if (c) link_up_k(c, 1, up, 0, 0);
  else if (up) __atomic_or_fetch(&ns->nlo, LR_NLO_UP | LR_NLO_ADDR, __ATOMIC_ACQ_REL);
  else __atomic_and_fetch(&ns->nlo, ~LR_NLO_UP, __ATOMIC_ACQ_REL);
  pthread_mutex_unlock(&g_ncfg);
}
long lr_netns_setflags(lr_nsobj_t *ns, const lr_creds_t *c, const uint8_t ifr[40]) { return lr_netns_setif(ns, c, 0x8914, ifr); }
static int abc_len(uint32_t a) { /* 内核 inet_abc_len：老式的分类（ifconfig 只给地址时的掩码） */
  if (!a) return 0;
  if (!(a & 0x80000000u)) return 8;
  if ((a & 0xc0000000u) == 0x80000000u) return 16;
  if ((a & 0xe0000000u) == 0xc0000000u) return 24;
  return -1;
}
/* ifconfig 的那几条（内核 devinet_ioctl：照标签找那个地址 —— 找到了先删、改好了再插回去，事件照删、插的发） */
static long ifa_ioctl_k(lr_ncfg_t *c, int idx, const char *label, unsigned long req, uint32_t v) {
  size_t i = 0;
  while (i < c->na && !(c->a[i].ifindex == idx && !strcmp(c->a[i].label, label))) i++;
  const int found = i < c->na;
  if (!found && req != 0x8916) return -EADDRNOTAVAIL;
  lr_naddr_t a;
  if (found) a = c->a[i];
  else {
    memset(&a, 0, sizeof a);
    a.ifindex = idx;
    snprintf(a.label, sizeof a.label, "%s", label);
  }
  if (req == 0x8916) { /* SIOCSIFADDR */
    if (found && a.local == v) return 0;
    const int plen = abc_len(v);
    if (plen < 0) return -EINVAL;
    if (found) addr_remove_at(c, i, 0, 0, 0);
    a.local = a.address = v, a.plen = (uint8_t)plen, a.scope = (v >> 24) == 127 ? 254 : 0, a.flags = 0x80, a.stamp = nc_now();
    a.bcast = idx != 1 && plen < 31 ? v | ~pmask(plen) : 0;
    return addr_insert(c, a, 0, 0);
  }
  if (req == 0x891c) { /* SIOCSIFNETMASK：得是连续的 */
    if ((~v & (~v + 1u)) != 0) return -EINVAL; /* 前面全 1、后面全 0 才算（内核 bad_mask） */
    const int plen = v ? 32 - __builtin_ctz(v) : 0;
    if (plen == a.plen) return 0;
    const uint32_t old = pmask(a.plen);
    addr_remove_at(c, i, 0, 0, 0);
    if (idx != 1 && plen < 31 && a.bcast == (a.local | ~old)) a.bcast = a.local | ~v;
    a.plen = (uint8_t)plen, a.address = a.local, a.stamp = nc_now();
    return addr_insert(c, a, 0, 0);
  }
  if (a.bcast == v) return 0; /* SIOCSIFBRDADDR */
  addr_remove_at(c, i, 0, 0, 0);
  a.bcast = v, a.stamp = nc_now();
  return addr_insert(c, a, 0, 0);
}
long lr_netns_setif(lr_nsobj_t *ns, const lr_creds_t *c, unsigned long req, const uint8_t ifr[40]) {
  if (!lr_creds_ns_capable(c, ns->owner, LR_CAP_NET_ADMIN)) return -EPERM;
  char nm[17];
  memcpy(nm, ifr, 16);
  nm[16] = 0;
  const int idx = lr_netcfg_index_of(ns, nm);
  if (!idx) return -ENODEV;
  lr_nlinkset_t how = {-1, NULL, 0, NULL, NULL, 0, 0, 0};
  char nn[17];
  int32_t iv;
  memcpy(&iv, ifr + 16, 4);
  switch (req) {
    case 0x8914: how.up = (ifr[16] | ifr[17] << 8) & 1; break; /* SIOCSIFFLAGS（别的旗不管） */
    case 0x8923:                                            /* SIOCSIFNAME */
      memcpy(nn, ifr + 16, 16);
      nn[16] = 0;
      if (idx == 1) return strcmp(nn, "lo") ? -EOPNOTSUPP : 0;
      how.name = nn;
      break;
    case 0x8922: /* SIOCSIFMTU */
      if (idx == 1) return iv == 65536 ? 0 : -EOPNOTSUPP;
      how.mtu = iv > 0 ? iv : -1;
      break;
    case 0x8924: /* SIOCSIFHWADDR：族得是以太网 */
      if (idx == 1 || (ifr[16] | ifr[17] << 8) != 1) return -EINVAL;
      how.hw = ifr + 18;
      break;
    case 0x8916:
    case 0x891a:
    case 0x891c: { /* SIOCSIFADDR / SIOCSIFBRDADDR / SIOCSIFNETMASK：struct sockaddr_in */
      if ((ifr[16] | ifr[17] << 8) != 2) return -EINVAL;
      pthread_mutex_lock(&g_ncfg);
      lr_ncfg_t *k = nc_get(ns);
      const long r = k ? ifa_ioctl_k(k, idx, nm, req, rd32be(ifr + 20)) : -ENOMEM;
      pthread_mutex_unlock(&g_ncfg);
      return r;
    }
    default: return -EINVAL;
  }
  return lr_netcfg_link_set(ns, idx, &how, 0, 0);
}
static int idx_take(lr_ncfg_t *c, int want) {
  if (want > 1 && !dev_by_idx(c->ns, want)) return want;
  for (int i = c->next_idx < 2 ? 2 : c->next_idx;; i++)
    if (!dev_by_idx(c->ns, i)) {
      c->next_idx = i + 1;
      return i;
    }
}
static int name_ok(const char *s) {
  const size_t n = strlen(s);
  if (!n || n >= 16 || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
  for (size_t i = 0; i < n; i++)
    if (s[i] == '/' || s[i] == ':' || s[i] == ' ' || s[i] == '\t' || s[i] == '\n') return 0;
  return 1;
}
/* 名字（带 %d 的照内核 dev_alloc_name 挑最小没用的；lo 也算占着） */
static long name_take(const lr_ncfg_t *c, const char *want, char out[16]) {
  const char *pct = strstr(want, "%d");
  if (!pct) {
    if (!name_ok(want)) return -EINVAL;
    if (!strcmp(want, "lo") || dev_by_name(c->ns, want)) return -EEXIST;
    snprintf(out, 16, "%s", want);
    return 0;
  }
  if (strchr(pct + 1, '%') || strlen(want) >= 16) return -EINVAL;
  for (int i = 0; i < 32768; i++) {
    char b[64];
    snprintf(b, sizeof b, "%.*s%d%s", (int)(pct - want), want, i, pct + 2);
    if (strlen(b) >= 16) return -ENFILE;
    if (strcmp(b, "lo") && !dev_by_name(c->ns, b)) {
      memcpy(out, b, strlen(b) + 1);
      return 0;
    }
  }
  return -ENFILE;
}
static void rand_mac(uint8_t hw[6]) {
  static uint64_t s;
  if (!s) s = (uint64_t)nc_now() * 0x9e3779b97f4a7c15ull ^ (uint64_t)(uintptr_t)&s;
  s ^= s << 13, s ^= s >> 7, s ^= s << 17;
  for (int i = 0; i < 6; i++) hw[i] = (uint8_t)(s >> (i * 8));
  hw[0] = (uint8_t)((hw[0] & 0xfe) | 0x02); /* 本地管理的单播（内核 eth_hw_addr_random） */
}
long lr_netcfg_veth_add(lr_nsobj_t *ns, const char *name, const char *peer, lr_nsobj_t *peer_ns, const uint8_t *hw, const uint8_t *peer_hw, int mtu, uint32_t seq,
                        uint32_t pid) {
  if (mtu && (mtu < 68 || mtu > 65535)) return -EINVAL;
  if (!peer_ns) peer_ns = ns;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns), *pc = nc_get(peer_ns);
  long e = (!c || !pc) ? -ENOMEM : 0;
  lr_ndev_t *a = NULL, *b = NULL;
  if (!e) {
    a = calloc(1, sizeof *a), b = calloc(1, sizeof *b);
    if (!a || !b) e = -ENOMEM;
  }
  /* 对面那一头先建（内核 veth_newlink：先注册 peer）—— 号、名字都先挑它的 */
  if (!e) e = name_take(pc, peer && *peer ? peer : "veth%d", b->name);
  if (!e) {
    b->ns = peer_ns, b->mtu = mtu ? mtu : 1500;
    if (peer_hw) memcpy(b->hw, peer_hw, 6);
    else rand_mac(b->hw);
    b->index = idx_take(pc, 0);
    b->next = g_ndevs;
    g_ndevs = b; /* 先挂上：挑 a 的名字时算它占着 */
    e = name_take(c, name && *name ? name : "veth%d", a->name);
    if (e) {
      g_ndevs = b->next;
    }
  }
  if (!e) {
    a->ns = ns, a->mtu = mtu ? mtu : 1500, a->kind = LR_IFK_VETH;
    b->kind = LR_IFK_VETH;
    if (hw) memcpy(a->hw, hw, 6);
    else rand_mac(a->hw);
    a->index = idx_take(c, 0);
    a->peer = b, b->peer = a;
    a->next = g_ndevs;
    g_ndevs = a;
    ev_link(pc, 16, b->index, 0xffffffffu, seq, pid);
    ev_link(c, 16, a->index, 0xffffffffu, seq, pid);
    e = a->index;
  } else {
    free(a);
    free(b);
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
static long simple_dev_add(lr_nsobj_t *ns, uint8_t kind, const char *def_name, const char *name,
                           const uint8_t *hw, int mtu, uint32_t seq, uint32_t pid) {
  if (mtu && (mtu < 68 || mtu > 65535)) return -EINVAL;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  long e = !c ? -ENOMEM : 0;
  lr_ndev_t *d = NULL;
  if (!e) {
    d = calloc(1, sizeof *d);
    if (!d) e = -ENOMEM;
  }
  if (!e) e = name_take(c, name && *name ? name : def_name, d->name);
  if (!e) {
    d->ns = ns;
    d->kind = kind;
    d->mtu = mtu ? mtu : 1500;
    if (hw) memcpy(d->hw, hw, 6);
    else rand_mac(d->hw);
    d->index = idx_take(c, 0);
    d->next = g_ndevs;
    g_ndevs = d;
    ev_link(c, 16, d->index, 0xffffffffu, seq, pid);
    e = d->index;
  } else {
    free(d);
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
long lr_netcfg_dummy_add(lr_nsobj_t *ns, const char *name, const uint8_t *hw, int mtu, uint32_t seq, uint32_t pid) {
  return simple_dev_add(ns, LR_IFK_DUMMY, "dummy%d", name, hw, mtu, seq, pid);
}
long lr_netcfg_bridge_add(lr_nsobj_t *ns, const char *name, const uint8_t *hw, int mtu, uint32_t seq, uint32_t pid) {
  return simple_dev_add(ns, LR_IFK_BRIDGE, "br%d", name, hw, mtu, seq, pid);
}
static void dev_unlink(lr_ndev_t *d) {
  for (lr_ndev_t **pp = &g_ndevs; *pp; pp = &(*pp)->next)
    if (*pp == d) {
      *pp = d->next;
      return;
    }
}
/* Drop all IPv4 addresses on an interface when it is removed or moved. */
static void dev_addrs_gone(lr_ncfg_t *c, int idx) {
  for (size_t i = 0; c && i < c->na;)
    if (c->a[i].ifindex == idx) addr_remove_at(c, i, 1, 0, 0);
    else i++;
}
/* Unregister a device (and its peer for veth pairs), detaching any bridge ports. */
static void veth_del_k(lr_ndev_t *d, uint32_t seq, uint32_t pid) {
  lr_ndev_t *two[2] = {d, d->peer};
  const lr_nsobj_t *old_br_ns[2] = {NULL, NULL};
  int old_br[2] = {0, 0}, old_brc[2] = {0, 0};
  for (int i = 0; i < 2; i++) {
    lr_ndev_t *x = two[i];
    if (!x) continue;
    if (x->kind == LR_IFK_BRIDGE) {
      for (lr_ndev_t *p = g_ndevs; p; p = p->next) {
        if (p->ns == x->ns && p->master == x->index) {
          p->master = 0;
          ev_link(nc_find(p->ns), 16, p->index, 0, 0, 0);
        }
      }
    }
    if (x->master) {
      old_br_ns[i] = x->ns;
      old_br[i] = x->master;
      old_brc[i] = dev_carrier(x->ns, x->master);
      x->master = 0;
    }
  }
  for (int i = 0; i < 2; i++) {
    lr_ndev_t *x = two[i];
    if (!x || !x->up) continue;
    lr_ncfg_t *c = nc_find(x->ns);
    x->up = 0;
    if (c) {
      ev_link(c, 16, x->index, 1, i ? 0 : seq, i ? 0 : pid);
      rt_flush_dev(c, x->index, 0);
      rt6_flush_dev(c, x->index, 0);
    }
  }
  for (int i = 0; i < 2; i++) {
    lr_ndev_t *x = two[i];
    if (!x) continue;
    lr_ncfg_t *c = nc_find(x->ns);
    dev_addrs_gone(c, x->index);
    dev_addrs6_gone(c, x->index);
    if (c) {
      rt_flush_dev(c, x->index, 1);
      rt6_flush_dev(c, x->index, 1);
      ev_dev(c, 17, x, 0xffffffffu, i ? 0 : seq, i ? 0 : pid);
    }
  }
  for (int i = 0; i < 2; i++)
    if (two[i]) {
      dev_unlink(two[i]);
      free(two[i]);
    }
  for (int i = 0; i < 2; i++)
    if (old_br[i]) bridge_carrier_notify(old_br_ns[i], old_br[i], old_brc[i]);
}
long lr_netcfg_link_del(lr_nsobj_t *ns, int index, uint32_t seq, uint32_t pid) {
  if (index == 1) return -EOPNOTSUPP;
  pthread_mutex_lock(&g_ncfg);
  lr_ndev_t *d = dev_by_idx(ns, index);
  if (d) veth_del_k(d, seq, pid);
  pthread_mutex_unlock(&g_ncfg);
  return d ? 0 : -ENODEV;
}
long lr_netcfg_link_set(lr_nsobj_t *ns, int index, const lr_nlinkset_t *how, uint32_t seq, uint32_t pid) {
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  lr_ndev_t *d = index == 1 ? NULL : dev_by_idx(ns, index);
  long e = !c ? -ENOMEM : (index != 1 && !d) ? -ENODEV : 0;
  if (!e && index == 1 && (how->name || how->hw || how->move || how->has_master || (how->mtu && how->mtu != 65536)))
    e = how->move ? -EINVAL : -EOPNOTSUPP;
  if (!e && d && how->mtu && (how->mtu < 68 || how->mtu > 65535)) e = -EINVAL;
  if (!e && d && how->has_master && how->master != 0) {
    lr_ndev_t *br = dev_by_idx(ns, how->master);
    if (!br) e = -ENODEV;
    else if (br == d || br->kind != LR_IFK_BRIDGE) e = -EINVAL;
  }
  char nn[16] = "";
  if (!e && d && how->name && strcmp(how->name, d->name)) {
    if (d->up) e = -EBUSY;
    else e = name_take(c, how->name, nn);
  }
  if (!e && how->move && !how->to) e = -EPERM;
  if (!e && how->move && how->to != ns) {
    lr_ncfg_t *tc = nc_get(how->to);
    if (!tc) e = -ENOMEM;
    char tn[16];
    if (!e) e = name_take(tc, nn[0] ? nn : d->name, tn);
    if (!e) {
      const int old_br = d->master;
      const int old_brc = old_br ? dev_carrier(ns, old_br) : 0;
      const lr_nsobj_t *old_ns = ns;
      d->master = 0;
      link_up_k(c, index, 0, seq, pid);
      dev_addrs_gone(c, index);
      dev_addrs6_gone(c, index);
      rt_flush_dev(c, index, 1);
      rt6_flush_dev(c, index, 1);
      ev_dev(c, 17, d, 0xffffffffu, 0, 0);
      if (old_br) bridge_carrier_notify(old_ns, old_br, old_brc);
      const int ni = idx_take(tc, d->index);
      d->ns = how->to;
      memcpy(d->name, tn, 16);
      d->index = ni;
      ev_link(tc, 16, d->index, 0xffffffffu, 0, 0);
      c = tc, ns = how->to, index = d->index;
    }
  }
  if (!e && d) {
    int changed = 0;
    int old_br = 0, old_brc = 0, new_br = 0, new_brc = 0;
    if (nn[0] && !how->move) memcpy(d->name, nn, 16), changed = 1;
    if (how->mtu && how->mtu != d->mtu) d->mtu = how->mtu, changed = 1;
    if (how->hw && memcmp(how->hw, d->hw, 6)) memcpy(d->hw, how->hw, 6), changed = 1;
    if (how->has_master && how->master != d->master) {
      old_br = d->master;
      old_brc = old_br ? dev_carrier(ns, old_br) : 0;
      new_br = how->master;
      new_brc = new_br ? dev_carrier(ns, new_br) : 0;
      d->master = new_br;
      changed = 1;
    }
    if (changed) ev_link(c, 16, index, 0, seq, pid);
    if (old_br) bridge_carrier_notify(ns, old_br, old_brc);
    if (new_br) bridge_carrier_notify(ns, new_br, new_brc);
  }
  if (!e && how->up >= 0) link_up_k(c, index, how->up, seq, pid);
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
/* Clean up all devices and queued events when a network namespace is destroyed. */
static void nc_gone(lr_nsobj_t *ns) {
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  if (c) c->dying = 1;
  for (lr_ndev_t *d = g_ndevs; d;) {
    if (d->ns != ns) {
      d = d->next;
      continue;
    }
    veth_del_k(d, 0, 0);
    d = g_ndevs;
  }
  for (lr_nevq_t **pp = &g_evh; *pp;)
    if ((*pp)->ev.ns == ns) {
      lr_nevq_t *q = *pp;
      *pp = q->next;
      free(q);
      __atomic_sub_fetch(&g_nevn, 1, __ATOMIC_ACQ_REL);
    } else {
      pp = &(*pp)->next;
    }
  g_evt = &g_evh;
  while (*g_evt) g_evt = &(*g_evt)->next;
  for (lr_ncfg_t *o = g_ncfgs; o; o = o->next)
    for (int i = 0; i < o->nnsid; i++)
      if (o->nsid[i] == ns) o->nsid[i] = NULL;
  for (lr_ncfg_t **pp = &g_ncfgs; *pp; pp = &(*pp)->next)
    if (*pp == c) {
      *pp = c->next;
      free(c->a);
      free(c->r);
      free(c->a6);
      free(c->r6);
      free(c);
      break;
    }
  pthread_mutex_unlock(&g_ncfg);
}
static int nc_bridge_fwd4(lr_ndev_t *br, lr_ndev_t *skip_port, uint32_t dst, uint32_t src, int tcp,
                          const lr_nsobj_t **tns) {
  if (!br || br->kind != LR_IFK_BRIDGE || !br->up) return 0;
  lr_ncfg_t *bc = nc_find(br->ns);
  if (skip_port && bc && nc_local(bc, dst)) {
    const lr_nroute_t *back = rt_find(bc, src);
    if (back && back->type == 1 && back->oif == br->index) {
      *tns = br->ns;
      dev_count(br, tcp ? 2 : 1, tcp ? 1 : 0);
      return 1;
    }
  }
  for (lr_ndev_t *q = g_ndevs; q; q = q->next) {
    if (q == skip_port || q->ns != br->ns || q->master != br->index || q->kind != LR_IFK_VETH || !q->up) continue;
    lr_ndev_t *qp = q->peer;
    lr_ncfg_t *qc = qp && qp->up ? nc_find(qp->ns) : NULL;
    if (!qc || !nc_local(qc, dst)) continue;
    const lr_nroute_t *back = rt_find(qc, src);
    if (!back || back->type != 1 || back->oif != qp->index) continue;
    *tns = qp->ns;
    dev_count(br, tcp ? 1 : 0, tcp ? 2 : 1);
    dev_count(q, tcp ? 1 : 0, tcp ? 2 : 1);
    dev_count(qp, tcp ? 2 : 1, tcp ? 1 : 0);
    return 1;
  }
  return 0;
}
static int nc_bridge_fwd6(lr_ndev_t *br, lr_ndev_t *skip_port, const uint8_t dst[16], const uint8_t src[16], int tcp,
                          const lr_nsobj_t **tns) {
  if (!br || br->kind != LR_IFK_BRIDGE || !br->up) return 0;
  lr_ncfg_t *bc = nc_find(br->ns);
  if (skip_port && bc && nc_local6(bc, dst)) {
    const lr_nroute6_t *back = rt6_find(bc, src);
    if (back && back->type == 1 && back->oif == br->index) {
      *tns = br->ns;
      dev_count(br, tcp ? 2 : 1, tcp ? 1 : 0);
      return 1;
    }
  }
  for (lr_ndev_t *q = g_ndevs; q; q = q->next) {
    if (q == skip_port || q->ns != br->ns || q->master != br->index || q->kind != LR_IFK_VETH || !q->up) continue;
    lr_ndev_t *qp = q->peer;
    lr_ncfg_t *qc = qp && qp->up ? nc_find(qp->ns) : NULL;
    if (!qc || !nc_local6(qc, dst)) continue;
    const lr_nroute6_t *back = rt6_find(qc, src);
    if (!back || back->type != 1 || back->oif != qp->index) continue;
    *tns = qp->ns;
    dev_count(br, tcp ? 1 : 0, tcp ? 2 : 1);
    dev_count(q, tcp ? 1 : 0, tcp ? 2 : 1);
    dev_count(qp, tcp ? 2 : 1, tcp ? 1 : 0);
    return 1;
  }
  return 0;
}
/* Route non-loopback IPv4 traffic across lo, dummy, veth, and bridge devices. */
static long nc_route_out(const lr_nsobj_t *ns, int proto, uint32_t dst, const lr_nsobj_t **tns, uint32_t *src) {
  const int lost = proto == LR_NP_TCP ? LR_ND_SINK : LR_ND_SILENT, tcp = proto == LR_NP_TCP;
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  lr_nroute_t r;
  long e = nc_lookup(c, dst, &r);
  if (!e && r.type == 3) e = tcp ? -ENETUNREACH : lost;
  if (!e) {
    *src = r.prefsrc;
    if (r.type == 2) {
      *tns = ns;
      if (dev_up(ns, 1)) lo_count(c, tcp ? 3 : 1);
      else e = lost;
    } else if (r.oif == 1) {
      lo_count(c, 1);
      e = lost;
    } else {
      lr_ndev_t *d = dev_by_idx(ns, r.oif);
      if (!d || !d->up) {
        if (d) dev_count(d, 0, 1);
        e = lost;
      } else if (d->kind == LR_IFK_DUMMY) {
        dev_count(d, 0, 1);
        e = lost;
      } else if (d->kind == LR_IFK_BRIDGE) {
        if (!nc_bridge_fwd4(d, NULL, dst, r.prefsrc, tcp, tns)) {
          dev_count(d, 0, 1);
          e = lost;
        }
      } else {
        lr_ndev_t *p = d->peer;
        lr_ncfg_t *pc = p ? nc_find(p->ns) : NULL;
        if (!p || !p->up || !pc) {
          dev_count(d, 0, 1);
          e = lost;
        } else if (p->master) {
          lr_ndev_t *br = dev_by_idx(p->ns, p->master);
          if (nc_bridge_fwd4(br, p, dst, r.prefsrc, tcp, tns)) {
            dev_count(d, tcp ? 1 : 0, tcp ? 2 : 1);
            dev_count(p, tcp ? 2 : 1, tcp ? 1 : 0);
          } else {
            dev_count(d, 0, 1);
            dev_count(p, 1, 0);
            e = lost;
          }
        } else if (!nc_local(pc, dst)) {
          dev_count(d, 0, 1);
          e = lost;
        } else {
          const lr_nroute_t *back = rt_find(pc, r.prefsrc);
          if (!back || back->type != 1 || back->oif != p->index) {
            dev_count(d, 0, 1), dev_count(p, 1, 0);
            e = lost;
          } else {
            *tns = p->ns;
            dev_count(d, tcp ? 1 : 0, tcp ? 2 : 1), dev_count(p, tcp ? 2 : 1, tcp ? 1 : 0);
          }
        }
      }
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
/* Route non-loopback IPv6 traffic across lo, dummy, veth, and bridge devices. */
static long nc_route6_out(const lr_nsobj_t *ns, int proto, const uint8_t dst[16], const lr_nsobj_t **tns, uint8_t src[16],
                          int *has_src) {
  const int lost = proto == LR_NP_TCP ? LR_ND_SINK : LR_ND_SILENT, tcp = proto == LR_NP_TCP;
  *has_src = 0;
  memset(src, 0, 16);
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_find(ns);
  lr_nroute6_t r;
  long e = nc_lookup6(c, dst, &r);
  if (!e && r.type == 3) e = tcp ? -ENETUNREACH : lost;
  if (!e) {
    if (r.has_prefsrc) {
      memcpy(src, r.prefsrc, 16);
      *has_src = 1;
    }
    if (r.type == 2) {
      *tns = ns;
      if (dev_up(ns, 1)) lo_count(c, tcp ? 3 : 1);
      else e = lost;
    } else if (r.oif == 1) {
      lo_count(c, 1);
      e = lost;
    } else {
      lr_ndev_t *d = dev_by_idx(ns, r.oif);
      if (!d || !d->up) {
        if (d) dev_count(d, 0, 1);
        e = lost;
      } else if (d->kind == LR_IFK_DUMMY) {
        dev_count(d, 0, 1);
        e = lost;
      } else if (d->kind == LR_IFK_BRIDGE) {
        if (!nc_bridge_fwd6(d, NULL, dst, src, tcp, tns)) {
          dev_count(d, 0, 1);
          e = lost;
        }
      } else {
        lr_ndev_t *p = d->peer;
        lr_ncfg_t *pc = p ? nc_find(p->ns) : NULL;
        if (!p || !p->up || !pc) {
          dev_count(d, 0, 1);
          e = lost;
        } else if (p->master) {
          lr_ndev_t *br = dev_by_idx(p->ns, p->master);
          if (nc_bridge_fwd6(br, p, dst, src, tcp, tns)) {
            dev_count(d, tcp ? 1 : 0, tcp ? 2 : 1);
            dev_count(p, tcp ? 2 : 1, tcp ? 1 : 0);
          } else {
            dev_count(d, 0, 1);
            dev_count(p, 1, 0);
            e = lost;
          }
        } else if (!nc_local6(pc, dst)) {
          dev_count(d, 0, 1);
          e = lost;
        } else {
          const lr_nroute6_t *back = rt6_find(pc, src);
          if (!back || back->type != 1 || back->oif != p->index) {
            dev_count(d, 0, 1), dev_count(p, 1, 0);
            e = lost;
          } else {
            *tns = p->ns;
            dev_count(d, tcp ? 1 : 0, tcp ? 2 : 1), dev_count(p, tcp ? 2 : 1, tcp ? 1 : 0);
          }
        }
      }
    }
  }
  pthread_mutex_unlock(&g_ncfg);
  return e;
}
static void nc_lo_count(const lr_nsobj_t *ns, int proto) {
  pthread_mutex_lock(&g_ncfg);
  lr_ncfg_t *c = nc_get(ns);
  if (c) lo_count(c, proto == LR_NP_TCP ? 3 : 1);
  pthread_mutex_unlock(&g_ncfg);
}
static int nc_is_local(const lr_nsobj_t *ns, uint32_t a) {
  pthread_mutex_lock(&g_ncfg);
  const int r = nc_local(nc_find(ns), a);
  pthread_mutex_unlock(&g_ncfg);
  return r;
}
static int nc_is_local6(const lr_nsobj_t *ns, const uint8_t a[16]) {
  pthread_mutex_lock(&g_ncfg);
  const int r = nc_local6(nc_find(ns), a);
  pthread_mutex_unlock(&g_ncfg);
  return r;
}

/* 端口表：一条一个绑着的 socket（记录客体绑的地址）。宿主上一律绑在 127.0.0.1 / ::1（或者 v6 的「任意」）的一个临时端口上 ——
   非 Linux 宿主的 lo0 上可能只有 127.0.0.1，127.0.0.2 那些客体地址只记在这里。同一个地址、同一个端口的复用组（SO_REUSEADDR / SO_REUSEPORT）共用一个宿主端口：
   宿主内核替我们判 SO_REUSEADDR 的 listen 冲突、SO_REUSEPORT 的分流；「任意」跟具体地址之间的冲突、SO_REUSEPORT 要同一个用户，这里判 */
typedef struct lr_nport {
  struct lr_nport *next;
  const lr_nsobj_t *ns;
  int proto;
  uint16_t gport, hport;
  uintptr_t key;
  uint8_t fam;   /* 4 / 6（v6 里的 v4 映射地址算 4） */
  uint8_t any;   /* 0 具体地址；1 v4 的「任意」；2 v6 的「任意」、v4 的也收；3 v6 的「任意」、只收 v6 */
  uint8_t ga[16];
  uint8_t reuse; /* 1 SO_REUSEADDR、2 SO_REUSEPORT */
  uint8_t listening;
  uint32_t uid;
  uint8_t dlen;  /* 连出去的：客体给 connect 的那个地址（Linux 的 sockaddr，原样） */
  uint8_t dsa[28];
  uint32_t src4; /* Last routed IPv4 source address (0 if unset). */
  uint8_t src6[16];
  uint8_t src_fam; /* 4, 6, or 0 if unset. */
} lr_nport_t;
static pthread_mutex_t g_nport = PTHREAD_MUTEX_INITIALIZER;
static lr_nport_t *g_nports;
static lr_nport_t *np_by_g(const lr_nsobj_t *ns, int proto, uint16_t gport) {
  for (lr_nport_t *p = g_nports; p; p = p->next)
    if (p->ns == ns && p->proto == proto && p->gport == gport) return p;
  return NULL;
}
static lr_nport_t *np_by_h(const lr_nsobj_t *ns, int proto, uint16_t hport) {
  for (lr_nport_t *p = g_nports; p; p = p->next)
    if (p->ns == ns && p->proto == proto && p->hport == hport) return p;
  return NULL;
}
/* 这个命名空间里没有的：别的命名空间里的（走 veth 连过来的对面 —— 宿主端口在整台宿主上是唯一的；还拿着描述符的先） */
static lr_nport_t *np_by_h_any(const lr_nsobj_t *ns, int proto, uint16_t hport, int *other) {
  lr_nport_t *p = np_by_h(ns, proto, hport), *z = NULL;
  *other = 0;
  if (p) return p;
  for (lr_nport_t *q = g_nports; q; q = q->next)
    if (q->ns != ns && q->proto == proto && q->hport == hport) {
      if (q->key) {
        *other = 1;
        return q;
      }
      if (!z) z = q;
    }
  *other = z != NULL;
  return z;
}
void lr_netns_port_src6(uintptr_t key, int fam, const uint8_t src[16], int fix) {
  if (!key || (fam != 4 && fam != 6) || !src) return;
  if (fam == 4 && !src[0] && !src[1] && !src[2] && !src[3]) return;
  if (fam == 6 && v6_zero(src)) return;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t *p = g_nports; p; p = p->next) {
    if (p->key != key) continue;
    p->src_fam = (uint8_t)fam;
    if (fam == 4) {
      p->src4 = rd32be(src);
      memset(p->src6, 0, 16);
      memcpy(p->src6, src, 4);
    } else {
      p->src4 = 0;
      memcpy(p->src6, src, 16);
    }
    if (fix && p->any) {
      p->any = 0;
      p->fam = (uint8_t)fam;
      memset(p->ga, 0, 16);
      memcpy(p->ga, src, fam == 4 ? 4 : 16);
    }
  }
  pthread_mutex_unlock(&g_nport);
}
void lr_netns_port_src(uintptr_t key, uint32_t src, int fix) {
  if (!src || !key) return;
  uint8_t s4[16] = {0};
  wr32be(s4, src);
  lr_netns_port_src6(key, 4, s4, fix);
}
/* 客体的地址 → 记法。sa 是 NULL（自动绑的、老接口）：v6 的「任意」（跟什么都算重叠） */
static void na_of(const uint8_t *sa, size_t len, int dual, uint8_t *fam, uint8_t *any, uint8_t a[16]) {
  static const uint8_t z[16];
  memset(a, 0, 16);
  if (!sa || sa_fam(sa, len) < 0) {
    *fam = 6, *any = 2;
    return;
  }
  if (sa_fam(sa, len) == 2 || is_mapped(sa + 8)) {
    *fam = 4;
    memcpy(a, sa_fam(sa, len) == 2 ? sa + 4 : sa + 20, 4);
    *any = rd32be(a) == 0;
    return;
  }
  *fam = 6;
  memcpy(a, sa + 8, 16);
  *any = memcmp(a, z, 16) ? 0 : dual ? 2 : 3;
}
static int na_cov4(int any) { return any == 1 || any == 2; }
static int na_cov6(int any) { return any == 2 || any == 3; }
/* 两个绑的地址重不重叠（内核 inet_bind_conflict 那个意思：同一个具体地址，或者有一边是盖得住另一边的「任意」） */
static int na_overlap(int fa, int aa, const uint8_t *a, int fb, int ab, const uint8_t *b) {
  if (!aa && !ab) return fa == fb && !memcmp(a, b, fa == 4 ? 4 : 16);
  if (aa && ab) return (na_cov4(aa) && na_cov4(ab)) || (na_cov6(aa) && na_cov6(ab));
  if (aa) return fb == 4 ? na_cov4(aa) : na_cov6(aa);
  return fa == 4 ? na_cov4(ab) : na_cov6(ab);
}
static int na_same(int fa, int aa, const uint8_t *a, int fb, int ab, const uint8_t *b) {
  return aa == ab && (aa || (fa == fb && !memcmp(a, b, fa == 4 ? 4 : 16)));
}
/* 新绑的这一个（fam / any / a / reuse / uid）跟表里同一个端口的那些冲不冲突：冲突回 -EADDRINUSE；能跟哪一条共用宿主端口的 *share 填它的号 */
static long np_conflict(const lr_nsobj_t *ns, int proto, uint16_t gport, int fam, int any, const uint8_t *a, int reuse, uint32_t uid, uint16_t *share) {
  *share = 0;
  for (lr_nport_t *p = g_nports; p; p = p->next) {
    if (p->ns != ns || p->proto != proto || p->gport != gport || !na_overlap(fam, any, a, p->fam, p->any, p->ga)) continue;
    const int ok = ((reuse & 2) && (p->reuse & 2) && uid == p->uid) || ((reuse & 1) && (p->reuse & 1) && (proto != LR_NP_TCP || !p->listening));
    if (!ok) return -EADDRINUSE;
    if (na_same(fam, any, a, p->fam, p->any, p->ga)) *share = p->hport;
  }
  return 0;
}
int lr_netns_port_find(const lr_nsobj_t *ns, int proto, uint16_t gport) {
  pthread_mutex_lock(&g_nport);
  lr_nport_t *p = np_by_g(ns, proto, gport);
  int h = p ? p->hport : 0;
  pthread_mutex_unlock(&g_nport);
  return h;
}
long lr_netns_bind_prep_r(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, int dual, int reuse, uint32_t uid, uint16_t *gport, int *any, uint16_t *share) {
  *share = 0;
  int k = lr_netns_addr_kind(sa, len);
  if (k == LR_NA_NONE) return 0; /* 不是 v4 / v6：平台照原样办 */
  if (k == LR_NA_OTHER) {
    const int is_loc = lr_netns_sa_v4(sa, len)
                           ? nc_is_local(ns, rd32be(sa_fam(sa, len) == 2 ? sa + 4 : sa + 20))
                           : (sa_fam(sa, len) == 10 && nc_is_local6(ns, sa + 8));
    if (!is_loc) return -EADDRNOTAVAIL;
  }
  if (k == LR_NA_LOOP && sa_fam(sa, len) == 10 && !is_mapped(sa + 8) && !(__atomic_load_n(&ns->nlo, __ATOMIC_ACQUIRE) & LR_NLO_UP)) return -EADDRNOTAVAIL;
  *gport = lr_netns_sa_port(sa);
  *any = k == LR_NA_ANY;
  if (*gport) {
    uint8_t fam, an, a[16];
    na_of(sa, len, dual, &fam, &an, a);
    pthread_mutex_lock(&g_nport);
    const long c = np_conflict(ns, proto, *gport, fam, an, a, reuse, uid, share);
    pthread_mutex_unlock(&g_nport);
    if (c) return c;
  }
  if (!(k == LR_NA_ANY && dual && sa_fam(sa, len) == 10 && !is_mapped(sa + 8))) sa_set_loop(sa, len);
  lr_netns_sa_set_port(sa, *share);
  return 0;
}
long lr_netns_bind_prep(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, int dual, uint16_t *gport, int *any) {
  uint16_t share;
  return lr_netns_bind_prep_r(ns, proto, sa, len, dual, 0, 0, gport, any, &share);
}
uint16_t lr_netns_port_add_at(const lr_nsobj_t *ns, int proto, uint16_t gport, uint16_t hport, uintptr_t key, const uint8_t *gsa, size_t glen, int dual, int reuse,
                              uint32_t uid) {
  lr_nport_t *n = calloc(1, sizeof *n);
  if (!n) return 0;
  na_of(gsa, glen, dual, &n->fam, &n->any, n->ga);
  pthread_mutex_lock(&g_nport);
  uint16_t share;
  if (gport && np_conflict(ns, proto, gport, n->fam, n->any, n->ga, reuse, uid, &share)) { /* 别的线程刚抢先绑了 */
    pthread_mutex_unlock(&g_nport);
    free(n);
    return 0;
  }
  if (!gport) { /* 临时端口：照宿主给的那个号（跟这里面已有的撞了往后挪，照内核的 32768–60999） */
    gport = hport;
    for (int i = 0; i < 28232 && np_by_g(ns, proto, gport); i++) gport = gport >= 60999 ? 32768 : (uint16_t)(gport + 1);
  }
  n->ns = ns, n->proto = proto, n->gport = gport, n->hport = hport, n->key = key, n->reuse = (uint8_t)reuse, n->uid = uid;
  n->next = g_nports;
  g_nports = n;
  pthread_mutex_unlock(&g_nport);
  return gport;
}
uint16_t lr_netns_port_add(const lr_nsobj_t *ns, int proto, uint16_t gport, uint16_t hport, uintptr_t key) {
  return lr_netns_port_add_at(ns, proto, gport, hport, key, NULL, 0, 1, 0, 0);
}
void lr_netns_port_gone(uintptr_t key) {
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t **pp = &g_nports; *pp;)
    if ((*pp)->key == key) {
      lr_nport_t *d = *pp;
      *pp = d->next;
      free(d);
    } else {
      pp = &(*pp)->next;
    }
  pthread_mutex_unlock(&g_nport);
}
void lr_netns_port_closed(uintptr_t key) {
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t **pp = &g_nports; *pp;)
    if ((*pp)->key == key && (*pp)->proto == LR_NP_TCP && ((*pp)->dlen || (*pp)->listening)) {
      (*pp)->key = 0; /* 留着：没有描述符了（key 0），宿主上的端口可能还被占着（TIME_WAIT、监听的那个接进来的那几条） */
      pp = &(*pp)->next;
    } else if ((*pp)->key == key) {
      lr_nport_t *d = *pp;
      *pp = d->next;
      free(d);
    } else {
      pp = &(*pp)->next;
    }
  pthread_mutex_unlock(&g_nport);
}
size_t lr_netns_lingering(const lr_nsobj_t *ns, const lr_pnent_t *v, size_t n, lr_pnent_t *out, size_t cap, int (*held)(uint16_t hport), int key_is_ino) {
  size_t k = 0;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t **pp = &g_nports; *pp;) {
    lr_nport_t *e = *pp;
    if (e->ns != ns || e->proto != LR_NP_TCP || (!e->dlen && !e->listening)) {
      pp = &e->next;
      continue;
    }
    int live = !key_is_ino && e->key;
    for (size_t i = 0; key_is_ino && e->key && i < n && !live; i++) live = v[i].ino == (unsigned long)e->key;
    if (live) {
      pp = &e->next;
      continue;
    }
    if (!held(e->hport)) { /* 宿主上已经没人占着了：TIME_WAIT 过去了（或者根本没连上） —— 摘掉 */
      *pp = e->next;
      free(e);
      continue;
    }
    pp = &e->next;
    if (k >= cap || e->listening) continue; /* 监听过的那个：接进来的那几条占着端口，可它们的对面这里不知道 —— 不列 */
    lr_pnent_t *r = &out[k];
    memset(r, 0, sizeof *r);
    const int fam = sa_fam(e->dsa, e->dlen);
    r->family = fam == 2 ? LR_PN_AF_INET : LR_PN_AF_INET6, r->type = 1;
    static const uint8_t z[16];
    if (fam == 2) {
      if (memcmp(e->ga, z, 4)) memcpy(r->laddr, e->ga, 4);
      else r->laddr[0] = 127, r->laddr[3] = 1;
      memcpy(r->raddr, e->dsa + 4, 4);
    } else {
      if (memcmp(e->ga, z, 16)) memcpy(r->laddr, e->ga, 16);
      else r->laddr[15] = 1;
      memcpy(r->raddr, e->dsa + 8, 16);
    }
    r->lport = e->gport, r->rport = lr_netns_sa_port(e->dsa);
    int fw2 = 0; /* 对面那一行还在 CLOSE_WAIT：这一头是 FIN_WAIT2 的孤儿 */
    for (size_t i = 0; i < n && !fw2; i++)
      fw2 = v[i].type == 1 && v[i].state == 8 && v[i].lport == r->rport && v[i].rport == r->lport;
    if (fw2) r->state = 5, r->uid = e->uid, r->shut = 2;
    else r->state = 6, r->tw = 1;
    k++;
  }
  pthread_mutex_unlock(&g_nport);
  return k;
}
int lr_netns_port_reap(const lr_nsobj_t *ns, int proto, uint16_t gport, int (*held)(uint16_t hport, int reuse), int reuse) {
  int k = 0;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t **pp = &g_nports; *pp;) {
    lr_nport_t *e = *pp;
    if (e->ns == ns && e->proto == proto && e->gport == gport && !e->key && !held(e->hport, reuse)) {
      *pp = e->next;
      free(e);
      k++;
    } else {
      pp = &e->next;
    }
  }
  pthread_mutex_unlock(&g_nport);
  return k;
}
void lr_netns_port_drop(const lr_nsobj_t *ns, int proto, uint16_t gport) {
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t **pp = &g_nports; *pp; pp = &(*pp)->next)
    if ((*pp)->ns == ns && (*pp)->proto == proto && (*pp)->gport == gport) {
      lr_nport_t *d = *pp;
      *pp = d->next;
      free(d);
      break;
    }
  pthread_mutex_unlock(&g_nport);
}
void lr_netns_port_listen(uintptr_t key) {
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t *p = g_nports; p; p = p->next)
    if (p->key == key) p->listening = 1;
  pthread_mutex_unlock(&g_nport);
}
void lr_netns_port_dst(uintptr_t key, const uint8_t *gsa, size_t len) {
  if (len > sizeof ((lr_nport_t *)0)->dsa) return;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t *p = g_nports; p; p = p->next)
    if (p->key == key) memcpy(p->dsa, gsa, len), p->dlen = (uint8_t)len;
  pthread_mutex_unlock(&g_nport);
}
/* 地址 sa（族照 sa 自己的）改成 fam / a 那一个 */
static void sa_put_addr(uint8_t *sa, size_t len, int fam, const uint8_t *a) {
  if (sa_fam(sa, len) == 2) {
    if (fam == 4) memcpy(sa + 4, a, 4);
  } else if (sa_fam(sa, len) == 10) {
    if (fam == 4) memset(sa + 8, 0, 10), sa[18] = sa[19] = 0xff, memcpy(sa + 20, a, 4);
    else memcpy(sa + 8, a, 16);
  }
}
size_t lr_netns_dst_key(uintptr_t key, uint8_t *sa, size_t cap) {
  size_t n = 0;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t *p = g_nports; p && !n; p = p->next)
    if (p->key == key && p->dlen && p->dlen <= cap) memcpy(sa, p->dsa, p->dlen), n = p->dlen;
  pthread_mutex_unlock(&g_nport);
  return n;
}
int lr_netns_local_fix(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t peer_hport) {
  int done = 0;
  pthread_mutex_lock(&g_nport);
  int other;
  const lr_nport_t *peer = peer_hport ? np_by_h_any(ns, proto, peer_hport, &other) : NULL;
  if (peer && peer->dlen) {
    uint8_t fam, an, a[16];
    na_of(peer->dsa, peer->dlen, 1, &fam, &an, a);
    if (!an) sa_put_addr(sa, len, fam, a), done = 1;
  }
  pthread_mutex_unlock(&g_nport);
  return done;
}
long lr_netns_dest(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t *gport) {
  return lr_netns_dest_src6(ns, proto, sa, len, gport, NULL, NULL);
}
long lr_netns_dest_src(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t *gport, uint32_t *src) {
  int sf = 0;
  uint8_t s[16];
  const long r = lr_netns_dest_src6(ns, proto, sa, len, gport, &sf, s);
  if (src) *src = sf == 4 ? rd32be(s) : 0;
  return r;
}
long lr_netns_dest_src6(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t *gport, int *src_fam, uint8_t src[16]) {
  if (src_fam) *src_fam = 0;
  if (src) memset(src, 0, 16);
  int k = lr_netns_addr_kind(sa, len);
  if (k == LR_NA_NONE) return 0;
  const lr_nsobj_t *tns = ns;
  uint8_t fam, an, a[16];
  if (k == LR_NA_OTHER) {
    *gport = lr_netns_sa_port(sa);
    if (proto != LR_NP_TCP && !*gport) return -EINVAL;
    na_of(sa, len, 1, &fam, &an, a);
    long rr;
    if (lr_netns_sa_v4(sa, len)) {
      uint32_t s4 = 0;
      rr = nc_route_out(ns, proto, rd32be(a), &tns, &s4);
      if (s4 && src_fam && src) {
        *src_fam = 4;
        wr32be(src, s4);
      }
    } else {
      uint8_t s6[16];
      int has_s6 = 0;
      rr = nc_route6_out(ns, proto, a, &tns, s6, &has_s6);
      if (has_s6 && src_fam && src) {
        *src_fam = 6;
        memcpy(src, s6, 16);
      }
    }
    if (rr < 0) return rr;
    sa_set_loop(sa, len);
    if (rr > 0) {
      lr_netns_sa_set_port(sa, 0);
      return rr;
    }
  } else {
    int lo = __atomic_load_n(&ns->nlo, __ATOMIC_ACQUIRE);
    if (!(lo & LR_NLO_ADDR)) return -ENETUNREACH;
    *gport = lr_netns_sa_port(sa);
    if (proto != LR_NP_TCP && !*gport) return -EINVAL;
    na_of(sa, len, 1, &fam, &an, a);
    if (an) { /* 连「任意」= 连本机 */
      memset(a, 0, 16);
      if (fam == 4) a[0] = 127, a[3] = 1;
      else a[15] = 1;
    }
    sa_set_loop(sa, len);
    if (!(lo & LR_NLO_UP)) {
      lr_netns_sa_set_port(sa, 0);
      return proto == LR_NP_TCP ? LR_ND_SINK : LR_ND_SILENT;
    }
    nc_lo_count(ns, proto);
  }
  /* 挑一个收的：具体地址对得上的先于「任意」的；TCP 监听着的先于没监听的 */
  int h = 0, best = -1;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t *p = g_nports; p; p = p->next) {
    if (p->ns != tns || p->proto != proto || p->gport != *gport) continue;
    int sc;
    if (!p->any) {
      if (p->fam != fam || memcmp(p->ga, a, fam == 4 ? 4 : 16)) continue;
      sc = 1;
    } else {
      if (!(fam == 4 ? na_cov4(p->any) : na_cov6(p->any))) continue;
      sc = 0;
    }
    if (proto == LR_NP_TCP && p->listening) sc += 2;
    if (sc > best) best = sc, h = p->hport;
  }
  pthread_mutex_unlock(&g_nport);
  if (!h) {
    if (proto == LR_NP_TCP) return -ECONNREFUSED;
    lr_netns_sa_set_port(sa, 0);
    return LR_ND_REFUSE;
  }
  lr_netns_sa_set_port(sa, (uint16_t)h);
  return 0;
}
size_t lr_netns_udp_peers(const lr_nsobj_t *ns, uint16_t gport, uintptr_t *keys, uint8_t (*dsa)[28], size_t *dlen, size_t cap) {
  size_t k = 0;
  pthread_mutex_lock(&g_nport);
  for (lr_nport_t *p = g_nports; p && k < cap; p = p->next) {
    if (p->ns != ns || p->proto != LR_NP_UDP || !p->key || !p->dlen || p->dlen > 28 || lr_netns_sa_port(p->dsa) != gport) continue;
    keys[k] = p->key;
    memcpy(dsa[k], p->dsa, p->dlen);
    dlen[k] = p->dlen;
    k++;
  }
  pthread_mutex_unlock(&g_nport);
  return k;
}
void lr_netns_sa_back(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len) {
  int k = lr_netns_addr_kind(sa, len);
  if (k != LR_NA_LOOP && k != LR_NA_ANY) return;
  uint16_t h = lr_netns_sa_port(sa);
  if (!h) return;
  pthread_mutex_lock(&g_nport);
  int other;
  const lr_nport_t *p = np_by_h_any(ns, proto, h, &other);
  if (p) {
    lr_netns_sa_set_port(sa, p->gport);
    if (!p->any) sa_put_addr(sa, len, p->fam, p->ga);
    else if (other && p->src_fam) sa_put_addr(sa, len, p->src_fam, p->src6);
    else if (other && p->src4) {
      uint8_t s4[4];
      wr32be(s4, p->src4);
      sa_put_addr(sa, len, 4, s4);
    }
  }
  pthread_mutex_unlock(&g_nport);
}

static const lr_netif_t *if_named(const lr_netif_t *ifs, int n, const uint8_t ifr[40]) {
  char nm[17];
  memcpy(nm, ifr, 16);
  nm[16] = 0;
  for (int i = 0; i < n; i++)
    if (!strcmp(ifs[i].name, nm)) return &ifs[i];
  return NULL;
}
static void put_sin(uint8_t *p, uint32_t a) { /* struct sockaddr_in：AF_INET、端口 0、地址 */
  memset(p, 0, 16);
  p[0] = 2;
  wr32be(p + 4, a);
}
long lr_netif_ioctl(const lr_netif_t *ifs, int n, unsigned long req, uint8_t ifr[40]) {
  if (req == 0x8910) { /* SIOCGIFNAME：照号找名字 */
    int idx;
    memcpy(&idx, ifr + 16, 4);
    for (int i = 0; i < n; i++)
      if (ifs[i].index == idx) {
        memset(ifr, 0, 16);
        memcpy(ifr, ifs[i].name, strlen(ifs[i].name));
        return 0;
      }
    return -ENODEV;
  }
  if (req != 0x8913 && req != 0x8915 && req != 0x8919 && req != 0x891b && req != 0x8921 && req != 0x8927 && req != 0x8933 && req != 0x8942) return 1;
  const lr_netif_t *f = if_named(ifs, n, ifr);
  if (!f) return -ENODEV;
  memset(ifr + 16, 0, 24);
  switch (req) {
    case 0x8913: /* SIOCGIFFLAGS */
      ifr[16] = (uint8_t)f->flags, ifr[17] = (uint8_t)(f->flags >> 8);
      return 0;
    case 0x8915: /* SIOCGIFADDR */
    case 0x891b: /* SIOCGIFNETMASK */
      if (!f->addr) return -EADDRNOTAVAIL;
      put_sin(ifr + 16, req == 0x8915 ? f->addr : f->mask);
      return 0;
    case 0x8919: /* SIOCGIFBRDADDR：lo 没有广播地址（0.0.0.0）；别的照网段（补的） */
      if (!f->addr) return -EADDRNOTAVAIL;
      put_sin(ifr + 16, (f->flags & 0x8) ? 0 : f->addr | ~f->mask);
      return 0;
    case 0x8921: memcpy(ifr + 16, &f->mtu, 4); return 0; /* SIOCGIFMTU */
    case 0x8927:                                        /* SIOCGIFHWADDR：族是硬件的种类，地址全 0（lo）/ 平台的（原来一律全 0 —— 补上） */
      ifr[16] = (uint8_t)f->hwfam, ifr[17] = (uint8_t)(f->hwfam >> 8);
      memcpy(ifr + 18, f->hw, 6);
      return 0;
    case 0x8933: memcpy(ifr + 16, &f->index, 4); return 0; /* SIOCGIFINDEX */
    default: memcpy(ifr + 16, &f->txq, 4); return 0;       /* SIOCGIFTXQLEN */
  }
}
int lr_netif_conf(const lr_netif_t *ifs, int n, uint8_t *out, int cap) {
  int w = 0;
  for (int i = 0; i < n; i++) {
    if (!ifs[i].addr) continue;
    if (out) {
      if (cap - w < 40) break;
      memset(out + w, 0, 40);
      memcpy(out + w, ifs[i].name, strlen(ifs[i].name));
      put_sin(out + w + 16, ifs[i].addr);
    }
    w += 40;
  }
  return w;
}
int lr_netif_dev_text(const lr_netif_t *ifs, int n, char *buf, size_t cap) {
  int w = snprintf(buf, cap, "Inter-|   Receive                                                |  Transmit\n"
                             " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
  for (int i = 0; i < n && w >= 0 && (size_t)w < cap; i++)
    w += snprintf(buf + w, cap - (size_t)w, "%6s:%8llu %7llu %4d %4d %4d %5d %10d %9d %8llu %7llu %4d %4d %4d %5d %7d %10d\n", ifs[i].name,
                  (unsigned long long)ifs[i].st[2], (unsigned long long)ifs[i].st[0], 0, 0, 0, 0, 0, 0, (unsigned long long)ifs[i].st[3],
                  (unsigned long long)ifs[i].st[1], 0, 0, 0, 0, 0, 0); /* 收发计数（估的） */
  return w;
}
/* ── /proc/net/{tcp,tcp6,udp,udp6,unix}── */
typedef struct {
  char *p;
  size_t n, cap;
} pn_buf_t;
static void pn_add(pn_buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void pn_add(pn_buf_t *b, const char *fmt, ...) {
  if (!b->p) return;
  for (;;) {
    va_list ap;
    va_start(ap, fmt);
    const int w = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
    va_end(ap);
    if (w < 0) return;
    if (b->n + (size_t)w < b->cap) {
      b->n += (size_t)w;
      return;
    }
    char *q = realloc(b->p, b->cap * 2 + (size_t)w);
    if (!q) {
      free(b->p);
      b->p = NULL;
      return;
    }
    b->p = q, b->cap = b->cap * 2 + (size_t)w;
  }
}
/* seq_pad：这一行补空格补到 width 个字符、再换行（tcp / udp 的 v4 那两个文件这么排；v6 的不补） */
static void pn_pad(pn_buf_t *b, size_t start, size_t width) {
  if (!b->p) return;
  const size_t have = b->n - start;
  pn_add(b, "%*s\n", have < width ? (int)(width - have) : 0, "");
}
static uint32_t pn_word(const uint8_t *a, int k) {
  uint32_t x;
  memcpy(&x, a + 4 * k, 4); /* 内核把 __be32 当整数照本机字节序印 */
  return x;
}
static int pn_listed(int which, const lr_pnent_t *e) {
  const int v6 = which == LR_PN_TCP6 || which == LR_PN_UDP6;
  if (which == LR_PN_UNIX) return e->family == LR_PN_AF_UNIX;
  if (e->family != (v6 ? LR_PN_AF_INET6 : LR_PN_AF_INET)) return 0;
  if (which == LR_PN_TCP || which == LR_PN_TCP6) return e->type == 1 && e->state != 7; /* 没监听、没连：只在 bhash 里 */
  return e->type == 2 && (e->lport || e->state == 1);                                  /* 没绑的 UDP 不在哈希表里 */
}
static int pn_same_addr(const lr_pnent_t *a, const uint8_t *addr, int fam) {
  if (a->family == fam) return !memcmp(a->laddr, addr, fam == LR_PN_AF_INET ? 4 : 16);
  if (a->family == LR_PN_AF_INET6 && fam == LR_PN_AF_INET) { /* 双栈监听的 v6 socket 上来的 v4 连接：::ffff:a.b.c.d */
    static const uint8_t mp[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return !memcmp(a->laddr, mp, 12) && !memcmp(a->laddr + 12, addr, 4);
  }
  return 0;
}
static int pn_any(const lr_pnent_t *a) {
  static const uint8_t z[16];
  return !memcmp(a->laddr, z, a->family == LR_PN_AF_INET ? 4 : 16);
}
size_t lr_procnet_unaccepted(lr_pnent_t *v, size_t n, size_t cap) {
  const size_t n0 = n;
  for (size_t i = 0; i < n0 && n < cap; i++) {
    const lr_pnent_t *c = &v[i];
    if (c->type != 1 || c->tw || !c->rport || (c->state != 1 && c->state != 4 && c->state != 5 && c->state != 8)) continue;
    const lr_pnent_t *lis = NULL;
    for (size_t j = 0; j < n0 && !lis; j++) {
      const lr_pnent_t *l = &v[j];
      if (l->type == 1 && l->state == 10 && l->lport == c->rport && (pn_any(l) || pn_same_addr(l, c->raddr, c->family)) &&
          (l->family == c->family || (l->family == LR_PN_AF_INET6 && c->family == LR_PN_AF_INET)))
        lis = l;
    }
    if (!lis) continue;
    int have = 0; /* 对面那一行（accept 出来的、或者已经补过的） */
    for (size_t j = 0; j < n && !have; j++) {
      const lr_pnent_t *x = &v[j];
      have = x->type == 1 && x->state != 10 && x->lport == c->rport && x->rport == c->lport && pn_same_addr(x, c->raddr, c->family) &&
             (x->family == c->family ? !memcmp(x->raddr, c->laddr, c->family == LR_PN_AF_INET ? 4 : 16) : !memcmp(x->raddr + 12, c->laddr, 4));
    }
    if (have) continue;
    lr_pnent_t *k = &v[n++];
    memset(k, 0, sizeof *k);
    k->family = lis->family, k->type = 1;
    if (lis->family == c->family) {
      memcpy(k->laddr, c->raddr, 16), memcpy(k->raddr, c->laddr, 16);
    } else { /* v4 连到双栈的 v6 上：两头都是 v4 映射地址 */
      k->laddr[10] = k->laddr[11] = k->raddr[10] = k->raddr[11] = 0xff;
      memcpy(k->laddr + 12, c->raddr, 4), memcpy(k->raddr + 12, c->laddr, 4);
    }
    k->lport = c->rport, k->rport = c->lport;
    /* 那一头关了发的那一半（FIN_WAIT1 / 2）：这一头收到了 FIN —— CLOSE_WAIT，收队列多算 FIN 那一个 */
    k->state = c->state == 4 || c->state == 5 ? 8 : 1;
    /* 对面确认收到的字节里有 SYN 那一个序号（还有 FIN 的话 FIN 那一个 —— 正好就是这一头收队列里多算的那个）：减掉 SYN 的那一个 */
    k->rxq = c->acked > 0 ? (uint32_t)(c->acked - 1) : 0;
    k->uid = lis->uid; /* 内核：从监听的那个抄来的 sk_uid */
    k->shut = k->state == 8 ? 1 : 0;
  }
  return n;
}
/* Unix 的对面是谁（SOCK_DIAG 的 PEER）：宿主那边只有 sock_diag 报得出（安卓上 App 用不了）—— 照能看见的配：
   socketpair 的两头（都没名字、inode 挨着 —— 内核一次给两个号）；连到一个名字上的那几个跟 accept 出来的（名字是监听的那个的）按 inode 的先后一对一对配，
   多出来的连上去的那几个还在监听的那个的 accept 队列里（监听的收队列是这个数） */
void lr_procnet_unix_pair(lr_pnent_t *v, const lr_pnpeer_t *pn, size_t n) {
  for (size_t i = 0; i < n; i++) {
    lr_pnent_t *a = &v[i];
    if (a->family != LR_PN_AF_UNIX || a->state != 1 || a->peer) continue;
    if (!a->ulen && !pn[i].len) { /* socketpair */
      for (size_t j = 0; j < n; j++) {
        lr_pnent_t *b = &v[j];
        if (j != i && b->family == LR_PN_AF_UNIX && b->state == 1 && !b->peer && !b->ulen && !pn[j].len && b->type == a->type && (b->ino == a->ino + 1 || a->ino == b->ino + 1)) {
          a->peer = b->ino, b->peer = a->ino;
          break;
        }
      }
      continue;
    }
    if (!pn[i].len) continue; /* 连上了、可对面没名字：accept 出来的那一头（下面跟连上去的那一头一起配） */
    /* a 是连上去的那一头（对面的名字是监听的那个的）：同一个名字上 accept 出来的、还没配上的，inode 最小的那个 */
    lr_pnent_t *best = NULL;
    for (size_t j = 0; j < n; j++) {
      lr_pnent_t *b = &v[j];
      if (j == i || b->family != LR_PN_AF_UNIX || b->state != 1 || b->peer || b->type != a->type || b->ulen != pn[i].len || memcmp(b->upath, pn[i].name, (size_t)pn[i].len))
        continue;
      if (!best || b->ino < best->ino) best = b;
    }
    if (best) {
      a->peer = best->ino, best->peer = a->ino;
      continue;
    }
    for (size_t j = 0; j < n; j++) { /* 没有 accept 出来的：还在 accept 队列里 */
      lr_pnent_t *l = &v[j];
      if (l->family == LR_PN_AF_UNIX && l->state == 10 && l->ulen == pn[i].len && !memcmp(l->upath, pn[i].name, (size_t)pn[i].len)) {
        l->rxq++;
        break;
      }
    }
  }
}
char *lr_procnet_text(int which, const lr_pnent_t *v, size_t n) {
  pn_buf_t b = {malloc(4096), 0, 4096};
  if (!b.p) return NULL;
  b.p[0] = 0;
  size_t st = 0;
  switch (which) {
    case LR_PN_TCP:
      pn_add(&b, "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode");
      pn_pad(&b, st, 149);
      break;
    case LR_PN_UDP:
      pn_add(&b, "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops");
      pn_pad(&b, st, 127);
      break;
    case LR_PN_TCP6:
      pn_add(&b, "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
      break;
    case LR_PN_UDP6:
      pn_add(&b, "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n");
      break;
    default:
      pn_add(&b, "Num       RefCount Protocol Flags    Type St Inode Path\n");
      break;
  }
  int sl = 0;
  /* TCP：内核先列监听着的（listening 哈希），再列别的 */
  for (int pass = 0; pass < 2; pass++)
    for (size_t i = 0; i < n; i++) {
      const lr_pnent_t *e = &v[i];
      if (!pn_listed(which, e)) continue;
      const int lis = e->state == 10;
      if ((which == LR_PN_TCP || which == LR_PN_TCP6) ? lis != (pass == 0) : pass == 1) continue;
      st = b.n;
      if (e->tw && which == LR_PN_TCP) /* TIME_WAIT（内核 get_timewait4_sock）：uid、超时、inode 都是 0，后面只有引用数和指针 */
        pn_add(&b, "%4d: %08X:%04X %08X:%04X %02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d %016x", sl++, pn_word(e->laddr, 0), e->lport, pn_word(e->raddr, 0), e->rport,
               e->state, 0, 0, 3, 0ul, 0, 0, 0, 0, 3, 0);
      else if (e->tw && which == LR_PN_TCP6)
        pn_add(&b, "%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X %02X %08X:%08X %02X:%08lX %08X %5d %8d %d %d %016x\n", sl++, pn_word(e->laddr, 0),
               pn_word(e->laddr, 1), pn_word(e->laddr, 2), pn_word(e->laddr, 3), e->lport, pn_word(e->raddr, 0), pn_word(e->raddr, 1), pn_word(e->raddr, 2),
               pn_word(e->raddr, 3), e->rport, e->state, 0, 0, 3, 0ul, 0, 0, 0, 0, 3, 0);
      else if (which == LR_PN_TCP)
        pn_add(&b, "%4d: %08X:%04X %08X:%04X %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d %016x %lu %lu %u %u %d", sl++, pn_word(e->laddr, 0), e->lport, pn_word(e->raddr, 0),
               e->rport, e->state, e->txq, e->rxq, 0, 0ul, 0, e->uid, 0, e->ino, lis ? 1 : 2, 0, lis ? 100ul : 20ul, lis ? 0ul : 4ul, 0, 10, lis ? 0 : -1);
      else if (which == LR_PN_TCP6)
        pn_add(&b, "%4d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d %016x %lu %lu %u %u %d\n", sl++, pn_word(e->laddr, 0),
               pn_word(e->laddr, 1), pn_word(e->laddr, 2), pn_word(e->laddr, 3), e->lport, pn_word(e->raddr, 0), pn_word(e->raddr, 1), pn_word(e->raddr, 2), pn_word(e->raddr, 3),
               e->rport, e->state, e->txq, e->rxq, 0, 0ul, 0, e->uid, 0, e->ino, lis ? 1 : 2, 0, lis ? 100ul : 20ul, lis ? 0ul : 4ul, 0, 10, lis ? 0 : -1);
      else if (which == LR_PN_UDP)
        pn_add(&b, "%5d: %08X:%04X %08X:%04X %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d %016x %u", sl++, pn_word(e->laddr, 0), e->lport, pn_word(e->raddr, 0), e->rport,
               e->state, e->txq, e->rxq, 0, 0ul, 0, e->uid, 0, e->ino, 2, 0, 0u);
      else if (which == LR_PN_UDP6)
        pn_add(&b, "%5d: %08X%08X%08X%08X:%04X %08X%08X%08X%08X:%04X %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d %016x %u\n", sl++, pn_word(e->laddr, 0), pn_word(e->laddr, 1),
               pn_word(e->laddr, 2), pn_word(e->laddr, 3), e->lport, pn_word(e->raddr, 0), pn_word(e->raddr, 1), pn_word(e->raddr, 2), pn_word(e->raddr, 3), e->rport, e->state, e->txq,
               e->rxq, 0, 0ul, 0, e->uid, 0, e->ino, 2, 0, 0u);
      else {
        pn_add(&b, "%016x: %08X %08X %08X %04X %02X %5lu", 0, e->state == 1 ? 3u : 2u, 0u, lis ? 0x10000u : 0u, (unsigned)e->type, e->state == 1 ? 3 : 1, e->ino);
        if (e->ulen > 0) {
          pn_add(&b, " %s", e->upath[0] ? "" : "@");
          for (int k = e->upath[0] ? 0 : 1; k < e->ulen && k < (int)sizeof e->upath; k++) {
            if (e->upath[0] && !e->upath[k]) break;
            pn_add(&b, "%c", e->upath[k] ? e->upath[k] : '@');
          }
        }
        pn_add(&b, "\n");
      }
      if (which == LR_PN_TCP) pn_pad(&b, st, 149);
      else if (which == LR_PN_UDP) pn_pad(&b, st, 127);
    }
  return b.p;
}

/* ── 文件权限照身份拦────────────────────────────────────────── */
long lr_perm(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode, int mask) {
  const lr_owner_t o = own_or_root(owner);
  uint32_t m = mode;
  if (o.uid == c->uid.fs) m >>= 6;
  else if (in_group(c, o.gid)) m >>= 3;
  mask &= 7;
  if ((mask & ~m & 7) == 0) return 0;
  if ((mode & 0170000) == 0040000) { /* 目录 */
    if (!(mask & LR_MAY_WRITE) && capable_wrt(c, &o, LR_CAP_DAC_READ_SEARCH)) return 0;
    return capable_wrt(c, &o, LR_CAP_DAC_OVERRIDE) ? 0 : -EACCES;
  }
  if (mask == LR_MAY_READ && capable_wrt(c, &o, LR_CAP_DAC_READ_SEARCH)) return 0;
  if ((!(mask & LR_MAY_EXEC) || (mode & 0111)) && capable_wrt(c, &o, LR_CAP_DAC_OVERRIDE)) return 0;
  return -EACCES;
}

long lr_perm_acl(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode,
                 const void *acl_raw, size_t acl_len, int mask) {
  if (!acl_raw || acl_len < 4 || ((acl_len - 4) % 8 != 0)) {
    return lr_perm(c, owner, mode, mask);
  }
  const unsigned char *b = acl_raw;
  if (le32(b) != LR_ACL_XATTR_VERSION) return lr_perm(c, owner, mode, mask);
  const size_t n = (acl_len - 4) / 8;
  if (n < 3 || n > LR_ACL_MAX_ENTRIES) return lr_perm(c, owner, mode, mask);

  const lr_owner_t o = own_or_root(owner);
  const uint32_t req = (uint32_t)(mask & 7);
  uint32_t mask_perm = 7u, uobj = 0, gobj = 0, other = 0;
  int has_mask = 0, any_x = (mode & 0111u) != 0;

  for (size_t i = 0; i < n; i++) {
    const unsigned char *e = b + 4 + i * 8;
    const uint16_t tag = le16(e);
    const uint16_t perm = le16(e + 2) & 7u;
    if (tag == LR_ACL_MASK) { mask_perm = perm; has_mask = 1; }
    else if (tag == LR_ACL_USER_OBJ) uobj = perm;
    else if (tag == LR_ACL_GROUP_OBJ) gobj = perm;
    else if (tag == LR_ACL_OTHER) other = perm;
    if (perm & 1u) any_x = 1;
  }

  int granted = 0;
  if (o.uid == c->uid.fs) {
    granted = (req & ~uobj) == 0;
  } else {
    int matched_user = 0;
    for (size_t i = 0; i < n; i++) {
      const unsigned char *e = b + 4 + i * 8;
      if (le16(e) == LR_ACL_USER && le32(e + 4) == c->uid.fs) {
        const uint32_t eff = (uint32_t)(le16(e + 2) & 7u) & (has_mask ? mask_perm : 7u);
        granted = (req & ~eff) == 0;
        matched_user = 1;
        break;
      }
    }
    if (!matched_user) {
      int matched_grp = 0;
      if (in_group(c, o.gid)) {
        matched_grp = 1;
        const uint32_t eff = gobj & (has_mask ? mask_perm : 7u);
        if ((req & ~eff) == 0) granted = 1;
      }
      for (size_t i = 0; !granted && i < n; i++) {
        const unsigned char *e = b + 4 + i * 8;
        if (le16(e) == LR_ACL_GROUP && in_group(c, le32(e + 4))) {
          matched_grp = 1;
          const uint32_t eff = (uint32_t)(le16(e + 2) & 7u) & (has_mask ? mask_perm : 7u);
          if ((req & ~eff) == 0) granted = 1;
        }
      }
      if (!matched_grp) {
        granted = (req & ~other) == 0;
      }
    }
  }
  if (granted) return 0;

  if ((mode & 0170000) == 0040000) {
    if (!(req & LR_MAY_WRITE) && capable_wrt(c, &o, LR_CAP_DAC_READ_SEARCH)) return 0;
    return capable_wrt(c, &o, LR_CAP_DAC_OVERRIDE) ? 0 : -EACCES;
  }
  if (req == LR_MAY_READ && capable_wrt(c, &o, LR_CAP_DAC_READ_SEARCH)) return 0;
  if ((!(req & LR_MAY_EXEC) || any_x) && capable_wrt(c, &o, LR_CAP_DAC_OVERRIDE)) return 0;
  return -EACCES;
}

int lr_perm_trivial(const lr_creds_t *c) {
  const uint64_t need = LR_CAP_BIT(LR_CAP_DAC_OVERRIDE) | LR_CAP_BIT(LR_CAP_DAC_READ_SEARCH) | LR_CAP_BIT(LR_CAP_FOWNER);
  return !c->ns && c->uid.fs == 0 && (c->cap_eff & need) == need;
}

long lr_may_delete(const lr_creds_t *c, const lr_owner_t *dir, uint32_t dir_mode, const lr_owner_t *victim) {
  long e = lr_perm(c, dir, dir_mode, LR_MAY_WRITE | LR_MAY_EXEC);
  if (e) return e;
  if (!(dir_mode & 01000)) return 0;
  const lr_owner_t d = own_or_root(dir);
  const lr_owner_t v = own_or_root(victim);
  if (v.uid == c->uid.fs || d.uid == c->uid.fs || capable_wrt(c, &v, LR_CAP_FOWNER)) return 0;
  return -EPERM;
}

long lr_may_utimes(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode, int explicit_times) {
  const lr_owner_t o = own_or_root(owner);
  if (o.uid == c->uid.fs || capable_wrt(c, &o, LR_CAP_FOWNER)) return 0;
  if (explicit_times) return -EPERM;
  return lr_perm(c, owner, mode, LR_MAY_WRITE);
}

uint32_t lr_write_kill_mode(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode) {
  uint32_t kill = 0;
  if (mode & 04000) kill |= 04000;
  if ((mode & 02000) && (mode & 0010)) kill |= 02000;
  if (!kill || (mode & 0170000) != 0100000) return mode;
  const lr_owner_t o = own_or_root(owner);
  return capable_wrt(c, &o, LR_CAP_FSETID) ? mode : mode & ~kill;
}

void lr_creds_for_access(lr_creds_t *dst, const lr_creds_t *src) {
  *dst = *src;
  dst->uid.fs = src->uid.r;
  dst->gid.fs = src->gid.r;
  if (!(src->securebits & LR_SECBIT_NO_SETUID_FIXUP)) {
    const uint32_t root = lr_userns_make_k(src->ns, LR_UNS_UID, 0);
    dst->cap_eff = src->uid.r == root ? src->cap_prm : 0;
  }
}

int lr_kill_ok(const lr_creds_t *s, const lr_creds_t *t) {
  if (s->uid.e == t->uid.s || s->uid.e == t->uid.r || s->uid.r == t->uid.s || s->uid.r == t->uid.r) return 1;
  return lr_creds_ns_capable(s, t->ns, LR_CAP_KILL);
}

long lr_seccomp_may_filter(const lr_creds_t *c) { return c->nnp || lr_creds_capable(c, LR_CAP_SYS_ADMIN) ? 0 : -EACCES; }

int lr_creds_exec_setid(lr_creds_t *c, const lr_owner_t *owner, uint32_t mode, int nosuid) {
  const uint32_t olde = c->uid.e;
  if (!nosuid && !c->nnp && (mode & 06000)) {
    const lr_owner_t o = own_or_root(owner);
    if (lr_userns_from_k(c->ns, LR_UNS_UID, o.uid) != LR_NO_ID && lr_userns_from_k(c->ns, LR_UNS_GID, o.gid) != LR_NO_ID) {
      if (mode & 04000) c->uid.e = o.uid;
      if ((mode & 02010) == 02010) c->gid.e = o.gid;
    }
  }
  return c->uid.e != olde || !in_group(c, c->gid.e) || c->uid.e != c->uid.r || c->gid.e != c->gid.r;
}

/* ── #!（内核的 binfmt_script；宿主中立核心层实现，leanroot 的 syscalls.c 直接调用）──
   execve(2) 手册说的规矩，加上 6.18 内核上逐条量出来的边角（判据 test/guest/binfmt.c，标准答案 binfmt.want）：
     · 只看文件开头 256 个字节（5.1 起的 BINPRM_BUF_SIZE；更老的内核是 128 —— leanroot 原来就是 128，长一点的解释器路径被截断、报 ENOENT），
       文件不够长的部分当 NUL。行尾的空格 / 制表符去掉；
     · 256 个字节里没有换行：解释器那一段在第 255 个字节之前没结束（没碰到空格 / 制表符 / NUL）→ ENOEXEC（截断了的解释器不许跑）；
       结束了的话这一行截在第 255 个字节（参数被截短，照跑）；
     · 「#!」后面只有空格 / 制表符 → ENOEXEC；解释器名是空的（「#!」后面紧跟 NUL；没有换行时后面全是空白也算 —— 补的是 NUL）→ EACCES；
     · 解释器名到空格 / 制表符 / NUL 为止；之后到行尾（去掉开头的空白）是**一个**参数，里面的空格不拆，碰到 NUL 截止；
       没有换行、末尾是空白的那种，参数是空串（不是没有）。leanroot 原来不去行尾空白：`#!/bin/sh -e ` 交给 sh 的是 "-e "。 */
static int binfmt_spacetab(unsigned char c) { return c == ' ' || c == '\t'; }
/* buf：文件开头 LR_BINPRM_BUF 个字节（不够的补 0）。返回 1 = 是脚本（*interp malloc；*arg malloc 或 NULL）；
   0 = 不是 #! 开头；负数 = -errno。 */
int lr_binfmt_line(const unsigned char *buf, char **interp, char **arg) {
  *interp = *arg = NULL;
  if (buf[0] != '#' || buf[1] != '!') return 0;
  const unsigned char *last = buf + LR_BINPRM_BUF - 1; /* 第 256 个字节不算进这一行 */
  const unsigned char *end = memchr(buf, '\n', LR_BINPRM_BUF);
  if (!end) {
    const unsigned char *p = buf + 2;
    while (p < last && binfmt_spacetab(*p)) p++;
    if (p == last) return -ENOEXEC;
    while (p < last && !binfmt_spacetab(*p) && *p) p++;
    if (p == last) return -ENOEXEC; /* 解释器路径到这儿还没完：截断了 */
    end = last;
  }
  while (end > buf + 2 && binfmt_spacetab(end[-1])) end--;
  const unsigned char *name = buf + 2;
  while (name < end && binfmt_spacetab(*name)) name++;
  if (name == end) return -ENOEXEC;
  const unsigned char *sep = name;
  while (sep < end && !binfmt_spacetab(*sep) && *sep) sep++;
  if (sep == name) return -EACCES; /* 空的解释器名 */
  *interp = strndup((const char *)name, (size_t)(sep - name));
  if (!*interp) return -ENOMEM;
  if (sep < end && *sep) {
    const unsigned char *a = sep;
    while (a < end && binfmt_spacetab(*a)) a++;
    *arg = strndup((const char *)a, (size_t)(end - a)); /* strndup 碰到 NUL 就停 —— 跟内核一样 */
    if (!*arg) { free(*interp); *interp = NULL; return -ENOMEM; }
  }
  return 1;
}

#define _XOPEN_SOURCE 700 /* nftw */
#include "mounts.h"

#include <errno.h>
#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statfs.h>
#include <unistd.h>

static char *dupstr(const char *s) {
  size_t n = strlen(s);
  char *p = malloc(n + 1);
  if (p) memcpy(p, s, n + 1);
  return p;
}

static int is_root(const char *p) { return p[0] == '/' && p[1] == '\0'; }

/* s 在 pre 下面或就是 pre（pre 是 "/" 时什么都算）。 */
static int under(const char *s, const char *pre) {
  size_t n = strlen(pre);
  if (is_root(pre)) return 1;
  return strncmp(s, pre, n) == 0 && (s[n] == '\0' || s[n] == '/');
}

/* 严格在下面（不含 pre 本身）。 */
static int strictly_under(const char *s, const char *pre) {
  return under(s, pre) && strcmp(s, pre) != 0;
}

/* pre 下面的 s 换到 to 下面：to + (s - pre)。malloc。 */
static char *rebase(const char *s, const char *pre, const char *to) {
  const char *rel = is_root(pre) ? s : s + strlen(pre); /* "" 或 "/…" */
  if (is_root(pre) && is_root(s)) rel = "";
  if (!*rel) return dupstr(to);
  if (is_root(to)) return dupstr(rel);
  size_t a = strlen(to), b = strlen(rel);
  char *p = malloc(a + b + 1);
  if (!p) return NULL;
  memcpy(p, to, a);
  memcpy(p + a, rel, b + 1);
  return p;
}

/* ── 模拟的 tmpfs ───────────────────────────────────────────────────── */

static lr_tmpfs_t *g_tmpfs; /* 所有还活着的 */

lr_tmpfs_t *lr_tmpfs_new(const char *dir) {
  static unsigned long next_dev;
  lr_tmpfs_t *t = calloc(1, sizeof *t);
  if (!t) return NULL;
  t->dir = dupstr(dir);
  if (!t->dir) { free(t); return NULL; }
  t->dir_len = strlen(dir);
  t->refs = 1;
  /* 内核给不占设备的文件系统（tmpfs、proc…）发的是「匿名」设备号：主设备号 0、次设备号一个一个往上数。
     照样发主设备号 0 的，次设备号从高处起（0x7000 起），不跟宿主上已有的撞。 */
  t->dev = 0x7000ul + next_dev++;
  t->next = g_tmpfs;
  g_tmpfs = t;
  return t;
}

void lr_tmpfs_unref(lr_tmpfs_t *t) {
  if (!t || --t->refs > 0) return;
  for (lr_tmpfs_t **pp = &g_tmpfs; *pp; pp = &(*pp)->next)
    if (*pp == t) { *pp = t->next; break; }
  lr_rm_rf(t->dir);
  lr_userns_unref(t->owner);
  free(t->dir);
  free(t);
}

int lr_tmpfs_any(void) { return g_tmpfs != NULL; }

const lr_tmpfs_t *lr_tmpfs_of_host(const char *host) {
  for (const lr_tmpfs_t *t = g_tmpfs; t; t = t->next)
    if (strncmp(host, t->dir, t->dir_len) == 0 && (host[t->dir_len] == '\0' || host[t->dir_len] == '/')) return t;
  return NULL;
}

/* ── 整个文件系统（超级块）只读、所有的表 ─────────────────────────────── */

/* 不是 tmpfs 的那几个文件系统（rootfs = 0、-b 来的 = 它的 id）整个只读了没有。tmpfs 的记在 lr_tmpfs_t.ro */
static unsigned char *g_sbro;
static size_t g_nsbro;
static int sbro(unsigned sb) { return sb < g_nsbro && g_sbro[sb]; }
static int set_sbro(unsigned sb, int ro) {
  if (sb >= g_nsbro) {
    if (!ro) return 0;
    size_t nn = sb + 16;
    unsigned char *n = realloc(g_sbro, nn);
    if (!n) return -1;
    memset(n + g_nsbro, 0, nn - g_nsbro);
    g_sbro = n;
    g_nsbro = nn;
  }
  g_sbro[sb] = ro ? 1 : 0;
  return 0;
}

/* 所有活着的表（会话最初那张、unshare 抄出来的）：传播要跨命名空间挨个看 */
static lr_mnttab_t *g_tabs;
static unsigned long long g_serial;
static uint64_t g_next_uniq_id = 1;
static uint64_t next_uniq_id(void) { return __atomic_fetch_add(&g_next_uniq_id, 1, __ATOMIC_RELAXED); }
static void tab_register(lr_mnttab_t *m) {
  m->serial = ++g_serial;
  m->next_tab = g_tabs;
  g_tabs = m;
}
static void tab_unregister(lr_mnttab_t *m) {
  for (lr_mnttab_t **pp = &g_tabs; *pp; pp = (lr_mnttab_t **)&(*pp)->next_tab)
    if (*pp == m) { *pp = m->next_tab; break; }
}
lr_mnttab_t *lr_mnt_by_serial(unsigned long long serial) {
  for (lr_mnttab_t *m = g_tabs; m; m = m->next_tab)
    if (m->serial == serial) return m;
  return NULL;
}

/* ── 挂载表 ─────────────────────────────────────────────────────────── */

static int info_sbro(const lr_mntinfo_t *in) { return in->tmp ? in->tmp->ro : sbro(in->sb); }

static void recompute_enforce(lr_mnttab_t *m) {
  unsigned long f = m->root_flags | (sbro(0) ? LR_MF_RDONLY : 0);
  size_t emu = 0;
  for (size_t i = 0; i < m->cfg->nbind; i++) {
    f |= m->info[i].flags | (info_sbro(&m->info[i]) ? LR_MF_RDONLY : 0);
    if (m->info[i].kind != LR_MNT_APP) emu++;
  }
  m->enforce = f & LR_MF_ENFORCED;
  m->nemu = emu;
}

int lr_mnt_any_ro(void) {
  for (lr_mnttab_t *m = g_tabs; m; m = m->next_tab)
    if (m->enforce & LR_MF_RDONLY) return 1;
  return 0;
}

static int grow(lr_mnttab_t *m, size_t need) {
  if (need <= m->cap) return 0;
  size_t nc = m->cap ? m->cap * 2 : 16;
  while (nc < need) nc *= 2;
  lr_binding_t *nb = realloc(m->cfg->binds, nc * sizeof *nb);
  if (!nb) return -1;
  m->cfg->binds = nb;
  lr_mntinfo_t *ni = realloc(m->info, nc * sizeof *ni);
  if (!ni) return -1;
  m->info = ni;
  m->cap = nc;
  return 0;
}

/* guest（会话坐标）落在哪一层上：前缀最长的那层，一样长的后挂的赢（跟 path.c 同一个规矩）。
   skip 是要跳过的下标（-1 不跳）。返回那层的 id，没有就 0（rootfs 本身）。 */
static unsigned cover_of(const lr_mnttab_t *m, const char *guest, long skip) {
  long best = -1;
  for (size_t i = 0; i < m->cfg->nbind; i++) {
    if ((long)i == skip) continue;
    const lr_binding_t *b = &m->cfg->binds[i];
    if (!under(guest, b->guest)) continue;
    if (best < 0 || b->guest_len >= m->cfg->binds[best].guest_len) best = (long)i;
  }
  return best < 0 ? 0 : m->info[best].id;
}

unsigned lr_mnt_cover(const lr_mnttab_t *m, const char *guest) { return cover_of(m, guest, -1); }

int lr_mnt_init(lr_mnttab_t *m, lr_pathcfg_t *cfg) {
  memset(m, 0, sizeof *m);
  m->cfg = cfg;
  size_t n = cfg->nbind;
  lr_binding_t *old = cfg->binds;
  cfg->binds = NULL;
  cfg->nbind = 0;
  if (grow(m, n + 16) != 0) return -1;
  if (n) memcpy(cfg->binds, old, n * sizeof *old);
  cfg->nbind = n;
  m->next_id = 1;
  m->root_uniq_id = next_uniq_id();
  for (size_t i = 0; i < n; i++) {
    m->info[i] = (lr_mntinfo_t){0};
    m->info[i].id = m->next_id++;
    m->info[i].kind = LR_MNT_APP;
    m->info[i].sb = m->info[i].id; /* -b 来的：各是各的文件系统 */
    m->info[i].uniq_id = next_uniq_id();
    if (cfg->binds[i].readonly) m->info[i].flags |= LR_MF_RDONLY;
  }
  for (size_t i = 0; i < n; i++) m->info[i].parent = cover_of(m, cfg->binds[i].guest, (long)i);
  m->gen = 1;
  recompute_enforce(m);
  tab_register(m);
  return 0;
}

static void drop_strings(lr_mnttab_t *m, size_t i) {
  if (m->info[i].kind == LR_MNT_APP) return; /* -b 来的：字符串归 cli */
  free(m->info[i].hguest);
  free(m->cfg->binds[i].guest);
  free(m->cfg->binds[i].host);
  free(m->info[i].fstype);
  free(m->info[i].source);
  free(m->info[i].src_guest);
  lr_tmpfs_unref(m->info[i].tmp); /* 最后一个引用：连目录一起删 */
}

/* 一层的可选项填进 info（字符串抄一份、tmpfs 另拿一个引用）。失败 -1（已经填的都放掉）。 */
static int fill_info(lr_mntinfo_t *in, unsigned id, unsigned parent, int kind, const lr_mntopt_t *opt) {
  *in = (lr_mntinfo_t){ id, parent, kind, NULL, 0, NULL, NULL, NULL, 0, {0, 0, 0}, NULL, next_uniq_id() };
  if (!opt) return 0;
  in->flags = opt->flags & (LR_MF_ALL | LR_MF_LOCKS); /* 锁住的那几位跟着走（bind、抄、传播；mount(2) 给进来的先 & 过 LR_MF_ALL） */
  in->sb = opt->sb;
  in->prop = opt->prop;
  if (opt->fstype && !(in->fstype = dupstr(opt->fstype))) goto bad;
  if (opt->source && !(in->source = dupstr(opt->source))) goto bad;
  if (opt->src_guest && !(in->src_guest = dupstr(opt->src_guest))) goto bad;
  if (opt->tmp) { in->tmp = opt->tmp; opt->tmp->refs++; }
  return 0;
bad:
  free(in->fstype);
  free(in->source);
  free(in->src_guest);
  return -1;
}

static void groups_left(lr_mnttab_t *gone); /* 定义在传播那一段 */

void lr_mnt_free(lr_mnttab_t *m) {
  if (!m->cfg) return;
  tab_unregister(m);
  groups_left(m); /* 它那几层所在的组成员都走了的话，那几组的下级改收上级的 */
  if (m->nsfile) { unlink(m->nsfile); free(m->nsfile); m->nsfile = NULL; }
  if (m->nslink) { unlink(m->nslink); free(m->nslink); m->nslink = NULL; }
  free(m->nsroot);
  m->nsroot = NULL;
  lr_userns_unref(m->uowner);
  m->uowner = NULL;
  for (size_t i = 0; i < m->cfg->nbind; i++) drop_strings(m, i);
  free(m->cfg->binds);
  m->cfg->binds = NULL;
  m->cfg->nbind = 0;
  free(m->info);
  m->info = NULL;
  m->cap = 0;
}

long lr_mnt_top(const lr_mnttab_t *m, const char *guest) {
  for (size_t i = m->cfg->nbind; i-- > 0;)
    if (strcmp(m->cfg->binds[i].guest, guest) == 0) return (long)i;
  return -1;
}

static long add_entry(lr_mnttab_t *m, const char *guest, const char *host, int kind, const lr_mntopt_t *opt, unsigned parent) {
  if (grow(m, m->cfg->nbind + 1) != 0) return -1;
  char *g = dupstr(guest), *h = dupstr(host);
  if (!g || !h) { free(g); free(h); return -1; }
  size_t i = m->cfg->nbind;
  if (fill_info(&m->info[i], m->next_id, parent, kind, opt) != 0) { free(g); free(h); return -1; }
  m->next_id++;
  m->cfg->binds[i] = (lr_binding_t){ h, g, strlen(h), strlen(g), 0, NULL, 0 };
  m->cfg->nbind++;
  m->gen++;
  recompute_enforce(m);
  return (long)i;
}

long lr_mnt_add(lr_mnttab_t *m, const char *guest, const char *host, int kind, const lr_mntopt_t *opt) {
  return add_entry(m, guest, host, kind, opt, cover_of(m, guest, -1));
}

static long index_of_id(const lr_mnttab_t *m, unsigned id);

int lr_mnt_is_emulated(const lr_mnttab_t *m, unsigned id) {
  long i = index_of_id(m, id);
  return i >= 0 && m->info[i].kind != LR_MNT_APP;
}

unsigned long lr_mnt_eflags_of(const lr_mnttab_t *m, unsigned id) {
  if (id == 0) return m->root_flags | (sbro(0) ? LR_MF_RDONLY : 0);
  long i = index_of_id(m, id);
  return i < 0 ? 0 : m->info[i].flags | (info_sbro(&m->info[i]) ? LR_MF_RDONLY : 0);
}

unsigned long lr_mnt_flags_at(const lr_mnttab_t *m, const char *guest) { return lr_mnt_eflags_of(m, cover_of(m, guest, -1)); }

unsigned long lr_mnt_mflags_at(const lr_mnttab_t *m, const char *guest) {
  long i = index_of_id(m, cover_of(m, guest, -1));
  return i < 0 ? m->root_flags : m->info[i].flags;
}

unsigned lr_mnt_sb_at(const lr_mnttab_t *m, const char *guest) {
  long i = index_of_id(m, cover_of(m, guest, -1));
  return i < 0 ? 0 : m->info[i].sb;
}

lr_mprop_t lr_mnt_prop_at(const lr_mnttab_t *m, const char *guest) {
  long i = index_of_id(m, cover_of(m, guest, -1));
  return i < 0 ? m->root_prop : m->info[i].prop;
}

int lr_mnt_remount(lr_mnttab_t *m, const char *guest, unsigned long flags) {
  long i = lr_mnt_top(m, guest);
  if (i >= 0) m->info[i].flags = (flags & LR_MF_ALL) | (m->info[i].flags & LR_MF_LOCKS); /* 锁住的那几位留着 */
  else if (is_root(guest)) m->root_flags = (flags & LR_MF_ALL) | (m->root_flags & LR_MF_LOCKS);
  else return -EINVAL;
  m->gen++;
  recompute_enforce(m);
  return 0;
}

static long index_of_id(const lr_mnttab_t *m, unsigned id) {
  for (size_t i = 0; i < m->cfg->nbind; i++)
    if (m->info[i].id == id) return (long)i;
  return -1;
}

/* ── 锁住的挂载（内核的 lock_mnt_tree、can_change_locked_flags）─────────
   跟着新的用户命名空间抄出来的挂载命名空间（unshare -U -m）、从属主不一样的命名空间传过来的：选项锁上（只读、nosuid、nodev、noexec、
   时间戳那几位以后去不掉）；locked：连「不许单独卸、不许搬」也锁上。 */
static unsigned long lock_bits(unsigned long f, int locked) {
  f |= LR_MF_LOCK_ATIME;
  if (f & LR_MF_RDONLY) f |= LR_MF_LOCK_RO;
  if (f & LR_MF_NODEV) f |= LR_MF_LOCK_NODEV;
  if (f & LR_MF_NOSUID) f |= LR_MF_LOCK_NOSUID;
  if (f & LR_MF_NOEXEC) f |= LR_MF_LOCK_NOEXEC;
  return locked ? f | LR_MF_LOCKED : f;
}
/* 时间戳那几位归一（默认就是 relatime：没写跟写了 relatime 是一回事） */
static unsigned long atime_of(unsigned long f) {
  unsigned long a = (f & LR_MF_NOATIME) ? LR_MF_NOATIME : (f & LR_MF_STRICTATIME) ? LR_MF_STRICTATIME : LR_MF_RELATIME;
  return a | (f & LR_MF_NODIRATIME);
}
static int locked_flags_ok(unsigned long cur, unsigned long nf) {
  if ((cur & LR_MF_LOCK_RO) && !(nf & LR_MF_RDONLY)) return 0;
  if ((cur & LR_MF_LOCK_NODEV) && !(nf & LR_MF_NODEV)) return 0;
  if ((cur & LR_MF_LOCK_NOSUID) && !(nf & LR_MF_NOSUID)) return 0;
  if ((cur & LR_MF_LOCK_NOEXEC) && !(nf & LR_MF_NOEXEC)) return 0;
  if ((cur & LR_MF_LOCK_ATIME) && atime_of(cur) != atime_of(nf)) return 0;
  return 1;
}

struct lr_userns *lr_mnt_sb_owner_at(const lr_mnttab_t *m, const char *guest) {
  long i = lr_mnt_top(m, guest);
  if (i < 0) {
    unsigned id = cover_of(m, guest, -1);
    i = id ? index_of_id(m, id) : -1;
  }
  return i >= 0 && m->info[i].tmp ? m->info[i].tmp->owner : NULL;
}

int lr_mnt_has_locked_children(const lr_mnttab_t *m, const char *src) {
  unsigned sid = cover_of(m, src, -1);
  for (size_t i = 0; i < m->cfg->nbind; i++)
    if ((m->info[i].flags & LR_MF_LOCKED) && !m->info[i].hguest && m->info[i].parent == sid && under(m->cfg->binds[i].guest, src)) return 1;
  return 0;
}

static void mark_subtree(const lr_mnttab_t *m, long idx, unsigned char *mark);

int lr_mnt_copy_under(lr_mnttab_t *m, const char *src, const char *dst, long top, const char *skip) {
  if (top < 0 || (size_t)top >= m->cfg->nbind) return -1;
  unsigned top_id = m->info[top].id;
  size_t n = m->cfg->nbind; /* 只复制已有的：刚复制出来的不再复制一遍 */
  unsigned *from = calloc(n ? n : 1, sizeof *from), *to = calloc(n ? n : 1, sizeof *to);
  unsigned char *ub = calloc(n ? n : 1, 1); /* unbindable 的连同挂在它上面的不复制（内核的 copy_tree 也跳过） */
  if (!from || !to || !ub) { free(from); free(to); free(ub); return -1; }
  for (size_t i = 0; i < n; i++)
    if ((long)i != top && m->info[i].prop.unbind && strictly_under(m->cfg->binds[i].guest, src)) mark_subtree(m, (long)i, ub);
  size_t k = 0;
  for (size_t i = 0; i < n; i++) {
    if ((long)i == top || ub[i] || !strictly_under(m->cfg->binds[i].guest, src)) continue;
    if (skip && under(m->cfg->binds[i].guest, skip)) continue;
    char *g = rebase(m->cfg->binds[i].guest, src, dst);
    char *h = g ? dupstr(m->cfg->binds[i].host) : NULL;
    if (!g || !h || grow(m, m->cfg->nbind + 1) != 0) { free(g); free(h); free(from); free(to); free(ub); return -1; }
    /* 复制品挂在「它原来那层的复制品」上；原来那层没被复制（在 src 外面）就挂在 top 上 */
    unsigned parent = top_id;
    for (size_t j = 0; j < k; j++)
      if (from[j] == m->info[i].parent) parent = to[j];
    size_t at = m->cfg->nbind;
    /* 抄出来的那层跟原来那层是同一个东西挂在另一处：种类、选项、列表里那两列都照抄；tmpfs 的共用同一个（多拿一个引用）。
       App 的（-b 来的）抄出来是普通的 bind —— 那一份卸得掉、搬得动。 */
    const lr_mntinfo_t *o = &m->info[i];
    /* 传播属性跟着原件（shared 的同组、slave 的同一个上级 —— 内核的 clone_mnt），背后的文件系统也是同一个 */
    lr_mntopt_t opt = { o->tmp, o->flags, o->fstype, o->source, o->src_guest ? o->src_guest : (o->kind == LR_MNT_APP ? m->cfg->binds[i].guest : NULL),
                        o->sb, { o->prop.shared, o->prop.master, 0 } };
    if (fill_info(&m->info[at], m->next_id, parent, o->kind == LR_MNT_TMPFS ? LR_MNT_TMPFS : LR_MNT_BIND, &opt) != 0) {
      free(g); free(h); free(from); free(to); free(ub);
      return -1;
    }
    m->next_id++;
    m->cfg->binds[at] = (lr_binding_t){ h, g, strlen(h), strlen(g), 0, NULL, 0 };
    m->cfg->nbind++;
    from[k] = m->info[i].id;
    to[k] = m->info[at].id;
    k++;
  }
  free(from);
  free(to);
  free(ub);
  m->gen++;
  recompute_enforce(m);
  return 0;
}

/* idx 那层连同挂在它上面（直接、间接）的，标进 mark。 */
static void mark_subtree(const lr_mnttab_t *m, long idx, unsigned char *mark) {
  mark[idx] = 1;
  for (int changed = 1; changed;) {
    changed = 0;
    for (size_t i = 0; i < m->cfg->nbind; i++) {
      if (mark[i]) continue;
      long p = index_of_id(m, m->info[i].parent);
      if (p >= 0 && mark[p]) { mark[i] = 1; changed = 1; }
    }
  }
}

/* ── 一层（按 id；0 = rootfs 本身）────────────────────────────────────── */

/* 第 i 层真的挂载点（看不见的那几层 binds 里放的是占位） */
static const char *g_of(const lr_mnttab_t *m, size_t i) { return m->info[i].hguest ? m->info[i].hguest : m->cfg->binds[i].guest; }

/* 让第 i 层看不见 / 看得见（见 lr_mntinfo_t.hguest） */
static int hide(lr_mnttab_t *m, size_t i) {
  if (m->info[i].hguest) return 0;
  char *ph = dupstr("\001");
  if (!ph) return -1;
  m->info[i].hguest = m->cfg->binds[i].guest;
  m->cfg->binds[i].guest = ph;
  m->cfg->binds[i].guest_len = 1;
  m->gen++;
  return 0;
}
static void unhide(lr_mnttab_t *m, size_t i) {
  if (!m->info[i].hguest) return;
  free(m->cfg->binds[i].guest);
  m->cfg->binds[i].guest = m->info[i].hguest;
  m->cfg->binds[i].guest_len = strlen(m->info[i].hguest);
  m->info[i].hguest = NULL;
  m->gen++;
}
/* 看不见的那几层：盖着的那层没了就露出来 —— 它挂载点那里现在落在它的父层上 */
static void reveal(lr_mnttab_t *m) {
  for (int changed = 1; changed;) {
    changed = 0;
    for (size_t i = 0; i < m->cfg->nbind; i++)
      if (m->info[i].hguest && cover_of(m, m->info[i].hguest, -1) == m->info[i].parent) {
        unhide(m, i);
        changed = 1;
      }
  }
}

static lr_mntinfo_t *l_info(const lr_mnttab_t *m, unsigned id) {
  long i = id ? index_of_id(m, id) : -1;
  return i < 0 ? NULL : &m->info[i];
}
static int l_exists(const lr_mnttab_t *m, unsigned id) { return id == 0 || index_of_id(m, id) >= 0; }
static unsigned long l_mflags(const lr_mnttab_t *m, unsigned id) {
  const lr_mntinfo_t *in = l_info(m, id);
  return id == 0 ? m->root_flags : in ? in->flags : 0;
}
static int l_sbro(const lr_mnttab_t *m, unsigned id) {
  const lr_mntinfo_t *in = l_info(m, id);
  return id == 0 ? sbro(0) : in ? info_sbro(in) : 0;
}
static lr_mprop_t *l_prop(lr_mnttab_t *m, unsigned id) {
  lr_mntinfo_t *in = l_info(m, id);
  return id == 0 ? &m->root_prop : in ? &in->prop : NULL;
}
static lr_mprop_t l_propv(const lr_mnttab_t *m, unsigned id) {
  lr_mprop_t z = {0, 0, 0};
  const lr_mntinfo_t *in = l_info(m, id);
  return id == 0 ? m->root_prop : in ? in->prop : z;
}
/* 背后是什么（宿主路径）：两层背后是同一个东西，传播换算挂载点照它 */
static const char *l_host(const lr_mnttab_t *m, unsigned id) {
  long i = id ? index_of_id(m, id) : -1;
  return id == 0 ? m->cfg->rootfs : i >= 0 ? m->cfg->binds[i].host : NULL;
}
static const char *l_mp(const lr_mnttab_t *m, unsigned id) {
  long i = id ? index_of_id(m, id) : -1;
  return id == 0 ? "/" : i >= 0 ? g_of(m, (size_t)i) : NULL;
}
/* 挂在哪一层上（rootfs：它自己 —— 内核里命名空间的根的「父」也是它自己） */
static unsigned l_parent(const lr_mnttab_t *m, unsigned id) {
  const lr_mntinfo_t *in = l_info(m, id);
  return in ? in->parent : 0;
}
/* 背后那个文件系统的身份：tmpfs 是它那个结构；别的是 sb 号 */
static unsigned long long l_sbkey(const lr_mnttab_t *m, unsigned id) {
  const lr_mntinfo_t *in = l_info(m, id);
  if (in && in->tmp) return (unsigned long long)(uintptr_t)in->tmp;
  return (1ull << 63) | (in ? in->sb : 0);
}
/* 下面还挂着东西吗 —— 同一个挂载点上垫在它上面的那一层（传播时垫进来的）不算：卸的时候它改挂回原来那层上 */
static int has_children_but_toppers(const lr_mnttab_t *m, size_t idx) {
  for (size_t i = 0; i < m->cfg->nbind; i++)
    if (m->info[i].parent == m->info[idx].id && strcmp(g_of(m, i), g_of(m, idx)) != 0) return 1;
  return 0;
}

/* 一串层（跨表） */
typedef struct {
  lr_mnttab_t *m;
  unsigned id;
} lref_t;
typedef struct {
  lref_t *v;
  size_t n, cap;
  int oom;
} llist_t;
static void ll_add(llist_t *l, lr_mnttab_t *m, unsigned id) {
  for (size_t i = 0; i < l->n; i++)
    if (l->v[i].m == m && l->v[i].id == id) return;
  if (l->n == l->cap) {
    size_t nc = l->cap ? l->cap * 2 : 16;
    lref_t *v = realloc(l->v, nc * sizeof *v);
    if (!v) { l->oom = 1; return; }
    l->v = v;
    l->cap = nc;
  }
  l->v[l->n++] = (lref_t){ m, id };
}
static void all_layers(llist_t *out) {
  for (lr_mnttab_t *m = g_tabs; m; m = m->next_tab) {
    ll_add(out, m, 0);
    for (size_t i = 0; i < m->cfg->nbind; i++) ll_add(out, m, m->info[i].id);
  }
}

static unsigned g_group;
static unsigned new_group(void) { return ++g_group; }

static int group_has_other(unsigned g, const lr_mnttab_t *xm, unsigned xid) {
  for (lr_mnttab_t *m = g_tabs; m; m = m->next_tab) {
    if (m->root_prop.shared == g && !(m == xm && xid == 0)) return 1;
    for (size_t i = 0; i < m->cfg->nbind; i++)
      if (m->info[i].prop.shared == g && !(m == xm && m->info[i].id == xid)) return 1;
  }
  return 0;
}

/* g 那一组没了：它的下级改收 to 那一组的（0 = 变成 private）—— 内核的 do_make_slave */
static void group_gone(unsigned g, unsigned to) {
  for (lr_mnttab_t *m = g_tabs; m; m = m->next_tab) {
    if (m->root_prop.master == g) m->root_prop.master = to;
    for (size_t i = 0; i < m->cfg->nbind; i++)
      if (m->info[i].prop.master == g) m->info[i].prop.master = to;
  }
}

/* 一张表要放掉了（它已经不在 g_tabs 上）：它那几层所在的组，成员都走了的话下级改收上级的 */
static void groups_left(lr_mnttab_t *gone) {
  if (gone->root_prop.shared && !group_has_other(gone->root_prop.shared, NULL, 0)) group_gone(gone->root_prop.shared, gone->root_prop.master);
  for (size_t i = 0; gone->info && i < gone->cfg->nbind; i++) {
    unsigned g = gone->info[i].prop.shared;
    if (g && !group_has_other(g, NULL, 0)) group_gone(g, gone->info[i].prop.master);
  }
}

/* P 那层（mpP 挂载点、srcP 背后）上会话路径 x 的东西，在 M 那层上是哪条会话路径；M 那层看不见它：NULL。malloc */
static char *map_into(const char *srcP, const char *mpP, const char *x, const lr_mnttab_t *mm, unsigned mid) {
  const char *srcM = l_host(mm, mid), *mpM = l_mp(mm, mid);
  if (!srcP || !mpP || !srcM || !mpM) return NULL;
  char *loc = rebase(x, mpP, srcP);
  char *o = loc && under(loc, srcM) ? rebase(loc, srcM, mpM) : NULL;
  free(loc);
  return o;
}

/* 收 g 那一组传过来的：g 的成员（除了 skip）、g 的下级、下级自己那一组的成员、它们的下级……从 all 里挑 */
static void receivers(const llist_t *all, unsigned g0, const lr_mnttab_t *skm, unsigned skid, llist_t *out) {
  unsigned *q = malloc(sizeof *q * (all->n + 1));
  if (!q) { out->oom = 1; return; }
  size_t qh = 0, qt = 0;
  q[qt++] = g0;
  while (qh < qt) {
    unsigned g = q[qh++];
    for (size_t i = 0; i < all->n; i++) {
      lref_t r = all->v[i];
      if (r.m == skm && r.id == skid) continue;
      lr_mprop_t p = l_propv(r.m, r.id);
      if (p.shared == g) ll_add(out, r.m, r.id);
      if (p.master == g) {
        ll_add(out, r.m, r.id);
        int seen = 0;
        for (size_t k = 0; k < qt; k++) seen |= q[k] == p.shared;
        if (p.shared && !seen && qt <= all->n) q[qt++] = p.shared;
      }
    }
  }
  free(q);
}

/* ── 传播：挂上的往外传 ──────────────────────────────────────────────── */
typedef struct {
  char *guest, *host;
  int kind;
  lr_mntopt_t o;
  long tparent;
} tnode_t;

int lr_mnt_propagate(lr_mnttab_t *m, const unsigned *ids, size_t n) {
  if (!n) return 0;
  const lr_mntinfo_t *top = l_info(m, ids[0]);
  if (!top) return 0;
  unsigned pid = top->parent;
  lr_mprop_t pp = l_propv(m, pid);
  if (!pp.shared) return 0;
  int rc = 0;
  tnode_t *T = calloc(n, sizeof *T);
  unsigned *nid = calloc(n, sizeof *nid);
  llist_t all = {0};
  char *srcP = l_host(m, pid) ? dupstr(l_host(m, pid)) : NULL, *mpP = l_mp(m, pid) ? dupstr(l_mp(m, pid)) : NULL;
  typedef struct {
    unsigned g;
    unsigned *sh, *ma;
  } level_t;
  level_t *q = NULL;
  size_t qh = 0, qt = 0, cap = 0;
  if (!T || !nid || !srcP || !mpP) { rc = -1; goto out; }
  /* 这一棵每一层都成 shared（原来不是的各发一个新组号）；照一张原件（字符串抄一份：往同一张表里加的时候数组会挪） */
  for (size_t k = 0; k < n; k++) {
    lr_mntinfo_t *in = l_info(m, ids[k]);
    long i = index_of_id(m, ids[k]);
    if (!in || i < 0) { rc = -1; goto out; }
    if (!in->prop.shared) in->prop.shared = new_group();
    in->prop.unbind = 0;
    T[k].guest = dupstr(m->cfg->binds[i].guest);
    T[k].host = dupstr(m->cfg->binds[i].host);
    T[k].kind = in->kind == LR_MNT_TMPFS ? LR_MNT_TMPFS : LR_MNT_BIND;
    T[k].o = (lr_mntopt_t){ in->tmp, in->flags, in->fstype, in->source, in->src_guest ? in->src_guest : (in->kind == LR_MNT_APP ? m->cfg->binds[i].guest : NULL),
                            in->sb, in->prop };
    T[k].tparent = -1;
    for (size_t j = 0; j < k; j++)
      if (in->parent == ids[j]) T[k].tparent = (long)j;
    if (!T[k].guest || !T[k].host) { rc = -1; goto out; }
  }
  all_layers(&all);
  for (size_t k = 0; k < n; k++) /* 这一棵自己不收 */
    for (size_t i = 0; i < all.n; i++)
      if (all.v[i].m == m && all.v[i].id == ids[k]) all.v[i--] = all.v[--all.n];
  cap = all.n + 2;
  q = calloc(cap, sizeof *q);
  if (!q) { rc = -1; goto out; }
  q[qt].g = pp.shared;
  q[qt].sh = calloc(n, sizeof(unsigned));
  q[qt].ma = calloc(n, sizeof(unsigned));
  if (!q[qt].sh || !q[qt].ma) { qt++; rc = -1; goto out; }
  for (size_t k = 0; k < n; k++) q[qt].sh[k] = T[k].o.prop.shared, q[qt].ma[k] = T[k].o.prop.master;
  qt++;
  while (!rc && qh < qt) {
    level_t L = q[qh++];
    for (size_t i = 0; i < all.n && !rc; i++) {
      lref_t r = all.v[i];
      if (r.m == m && r.id == pid) continue; /* 父层自己 */
      if (!l_exists(r.m, r.id)) continue;
      lr_mprop_t p = l_propv(r.m, r.id);
      const unsigned *sh, *ma;
      unsigned *zero = NULL;
      if (p.shared == L.g) {
        sh = L.sh;
        ma = L.ma;
      } else if (p.master == L.g && !p.shared) {
        zero = calloc(n, sizeof *zero);
        if (!zero) { rc = -1; break; }
        sh = zero;
        ma = L.sh;
      } else if (p.master == L.g) { /* 下级、自己也 shared：那一组整个当下一级（抄过去的另成一组） */
        int seen = 0;
        for (size_t k = 0; k < qt; k++) seen |= q[k].g == p.shared;
        if (!seen && qt < cap) {
          q[qt].g = p.shared;
          q[qt].sh = calloc(n, sizeof(unsigned));
          q[qt].ma = calloc(n, sizeof(unsigned));
          if (!q[qt].sh || !q[qt].ma) { qt++; rc = -1; break; }
          for (size_t k = 0; k < n; k++) q[qt].sh[k] = new_group(), q[qt].ma[k] = L.sh[k];
          qt++;
        }
        continue;
      } else {
        continue;
      }
      char *x0 = map_into(srcP, mpP, T[0].guest, r.m, r.id);
      if (x0) {
        /* 落点在它上面看得见：照常挂；那个位置上已经有一层直接挂在它上面（Q）：抄过去的垫在 Q 下面（Q 改挂在它上面 ——
           内核的 mnt_change_mountpoint）；被更深的挂载盖着：挂在看不见的地方（hguest），盖着的那层卸了才露出来 */
        int mode = 0;
        long qi = -1;
        if (cover_of(r.m, x0, -1) != r.id) {
          for (size_t j = 0; j < r.m->cfg->nbind && qi < 0; j++)
            if (!r.m->info[j].hguest && strcmp(r.m->cfg->binds[j].guest, x0) == 0 && r.m->info[j].parent == r.id) qi = (long)j;
          mode = qi >= 0 ? 1 : 2;
        }
        for (size_t k = 0; k < n && !rc; k++) {
          char *xk = rebase(T[k].guest, T[0].guest, x0);
          lr_mntopt_t o = T[k].o;
          o.prop = (lr_mprop_t){ sh[k], ma[k], 0 };
          /* 传进归另一层用户命名空间的表：抄过去的那一棵选项锁上，顶上那层本身卸得掉（内核 attach_recursive_mnt 里 lock_mnt_tree
             之后又去掉了它的 MNT_LOCKED），下面的锁住 */
          if (r.m->uowner != m->uowner) o.flags = lock_bits(o.flags, k > 0);
          unsigned parent = k == 0 ? r.id : T[k].tparent >= 0 ? nid[T[k].tparent] : r.id;
          long at = xk ? add_entry(r.m, xk, T[k].host, T[k].kind, &o, parent) : -1;
          free(xk);
          if (at < 0) { rc = -1; break; }
          nid[k] = r.m->info[at].id;
          if ((mode == 2 || (mode == 1 && k > 0)) && hide(r.m, (size_t)at) != 0) rc = -1;
          if (mode == 1 && k == 0) { /* 挪到 Q 前面（一样长的后挂的赢 —— Q 还在上面）、Q 改挂在它上面 */
            lr_binding_t b = r.m->cfg->binds[at];
            lr_mntinfo_t in = r.m->info[at];
            memmove(&r.m->cfg->binds[qi + 1], &r.m->cfg->binds[qi], sizeof b * (size_t)(at - qi));
            memmove(&r.m->info[qi + 1], &r.m->info[qi], sizeof in * (size_t)(at - qi));
            r.m->cfg->binds[qi] = b;
            r.m->info[qi] = in;
            r.m->info[qi + 1].parent = in.id;
            r.m->gen++;
          }
        }
      }
      free(x0);
      free(zero);
    }
  }
out:
  for (size_t k = 0; k < qt; k++) { free(q[k].sh); free(q[k].ma); }
  free(q);
  for (size_t k = 0; T && k < n; k++) { free(T[k].guest); free(T[k].host); }
  free(T);
  free(nid);
  free(all.v);
  free(srcP);
  free(mpP);
  return rc;
}

/* ── 传播属性 ─────────────────────────────────────────────────────────── */
#define LR_MS_UNBINDABLE_ (1ul << 17)
#define LR_MS_PRIVATE_ (1ul << 18)
#define LR_MS_SLAVE_ (1ul << 19)
#define LR_MS_SHARED_ (1ul << 20)

static void change_one(lr_mnttab_t *m, unsigned id, unsigned long type) {
  lr_mprop_t *s = l_prop(m, id);
  if (!s) return;
  lr_mprop_t old = *s, nw = old;
  unsigned gone = 0;
  if (type == LR_MS_SHARED_) {
    if (!nw.shared) nw.shared = new_group();
    nw.unbind = 0;
  } else {
    if (old.shared) {
      if (group_has_other(old.shared, m, id)) {
        if (type == LR_MS_SLAVE_) nw.master = old.shared; /* 成了原来那一组的下级 */
      } else {
        gone = old.shared;
      }
      nw.shared = 0;
    }
    if (type != LR_MS_SLAVE_) { /* private / unbindable：上级也不要了 */
      nw.master = 0;
      nw.unbind = type == LR_MS_UNBINDABLE_;
    }
  }
  *s = nw;
  if (gone) group_gone(gone, old.master);
}

int lr_mnt_change_prop(lr_mnttab_t *m, const char *guest, unsigned long type, int rec) {
  long top = lr_mnt_top(m, guest);
  unsigned id;
  if (top >= 0) id = m->info[top].id;
  else if (is_root(guest)) id = 0;
  else return -EINVAL;
  size_t n = m->cfg->nbind;
  unsigned *ids = malloc(sizeof *ids * (n + 1));
  unsigned char *mark = calloc(n ? n : 1, 1);
  if (!ids || !mark) { free(ids); free(mark); return -ENOMEM; }
  size_t k = 0;
  ids[k++] = id;
  if (rec) {
    if (top >= 0) mark_subtree(m, top, mark);
    for (size_t i = 0; i < n; i++)
      if ((top >= 0 ? mark[i] : 1) && m->info[i].id != id) ids[k++] = m->info[i].id; /* rootfs：整张表 */
  }
  for (size_t i = 0; i < k; i++) change_one(m, ids[i], type);
  free(ids);
  free(mark);
  m->gen++;
  return 0;
}

int lr_mnt_pivot_ok(const lr_mnttab_t *m, const char *new_root, const char *old_root, const char *put_old) {
  long top = lr_mnt_top(m, new_root);
  unsigned nid = top >= 0 ? m->info[top].id : cover_of(m, new_root, -1);
  unsigned oid = cover_of(m, old_root, -1), pid = cover_of(m, put_old, -1);
  if (l_propv(m, l_parent(m, nid)).shared || l_propv(m, l_parent(m, oid)).shared || l_propv(m, pid).shared) return -EINVAL;
  return 0;
}

/* ── umount ─────────────────────────────────────────────────────────── */

/* m 里 ci 那层要卸了：它的父层是 shared 的话，收它传过来的那几层里「同一个位置上、挂在它上面」的那一层也一起卸
   （内核的 propagate_umount）。不 detach 时下面还挂着东西的那一份留着（内核一样）。 */
static void propagate_umount(lr_mnttab_t *m, long ci, int detach, llist_t *out) {
  unsigned pid = m->info[ci].parent;
  lr_mprop_t pp = l_propv(m, pid);
  if (!pp.shared) return;
  llist_t all = {0}, rec = {0};
  all_layers(&all);
  receivers(&all, pp.shared, m, pid, &rec);
  char *srcP = l_host(m, pid) ? dupstr(l_host(m, pid)) : NULL, *mpP = l_mp(m, pid) ? dupstr(l_mp(m, pid)) : NULL;
  char *x = dupstr(m->cfg->binds[ci].guest);
  for (size_t i = 0; srcP && mpP && x && i < rec.n; i++) {
    lref_t r = rec.v[i];
    char *xm = l_exists(r.m, r.id) ? map_into(srcP, mpP, x, r.m, r.id) : NULL;
    if (!xm) continue;
    for (size_t j = r.m->cfg->nbind; j-- > 0;) { /* 最上面那个「挂在它上面、就在这个位置」的（看不见的也算） */
      if (strcmp(g_of(r.m, j), xm) != 0 || r.m->info[j].parent != r.id) continue;
      if (r.m->info[j].kind != LR_MNT_APP && (detach || !has_children_but_toppers(r.m, j))) ll_add(out, r.m, r.m->info[j].id);
      break;
    }
    free(xm);
  }
  free(srcP);
  free(mpP);
  free(x);
  free(all.v);
  free(rec.v);
}

static int use_busy(const lr_mnttab_t *m, unsigned id, const lr_mnt_use_t *uses, size_t nuses) {
  for (size_t i = 0; i < nuses; i++)
    if (uses[i].ns == m->serial && uses[i].id == id) return 1;
  return 0;
}

/* 卸 m 里 id 那层（detach：连同挂在它上面的）。卸掉的那几层所在的组成员都走了的话，那几组的下级改收上级的 */
static void remove_layer(lr_mnttab_t *m, unsigned id, int detach) {
  long idx = index_of_id(m, id);
  if (idx < 0) return;
  size_t n = m->cfg->nbind;
  unsigned char *mark = calloc(n, 1);
  if (!mark) return;
  if (detach) mark_subtree(m, idx, mark);
  else mark[idx] = 1;
  for (size_t i = 0; i < n; i++) /* 垫在它上面的（同一个挂载点）改挂回它的父层上 */
    if (!mark[i] && m->info[i].parent == m->info[idx].id && strcmp(g_of(m, i), g_of(m, (size_t)idx)) == 0) m->info[i].parent = m->info[idx].parent;
  unsigned *gs = calloc(2 * n + 2, sizeof *gs);
  size_t ng = 0, w = 0;
  for (size_t i = 0; i < n; i++) {
    if (mark[i]) {
      if (gs && m->info[i].prop.shared) gs[2 * ng] = m->info[i].prop.shared, gs[2 * ng + 1] = m->info[i].prop.master, ng++;
      drop_strings(m, i);
      continue;
    }
    m->cfg->binds[w] = m->cfg->binds[i];
    m->info[w] = m->info[i];
    w++;
  }
  m->cfg->nbind = w;
  m->gen++;
  reveal(m);
  recompute_enforce(m);
  for (size_t i = 0; i < ng; i++)
    if (!group_has_other(gs[2 * i], NULL, 0)) group_gone(gs[2 * i], gs[2 * i + 1]);
  free(gs);
  free(mark);
}

int lr_mnt_umount_x(lr_mnttab_t *m, const char *guest, int detach, const lr_mnt_use_t *uses, size_t nuses) {
  long idx = lr_mnt_top(m, guest);
  if (idx < 0) return -EINVAL;
  if (m->info[idx].flags & LR_MF_LOCKED) return -EINVAL; /* 锁住的不许单独卸（内核 can_umount） */
  size_t n = m->cfg->nbind;
  unsigned char *mark = calloc(n, 1);
  if (!mark) return -ENOMEM;
  mark_subtree(m, idx, mark);
  size_t cnt = 0;
  int app = 0;
  for (size_t i = 0; i < n; i++)
    if (mark[i]) { cnt++; if (m->info[i].kind == LR_MNT_APP) app = 1; }
  free(mark);
  if (app || (!detach && cnt > 1)) return -EBUSY;
  llist_t v = {0};
  ll_add(&v, m, m->info[idx].id);
  propagate_umount(m, idx, detach, &v);
  if (v.oom) { free(v.v); return -ENOMEM; }
  if (!detach) /* 上面有开着的描述符、有进程的当前目录 / 根 → EBUSY（MNT_DETACH 照样卸，开着的照样能用） */
    for (size_t i = 0; i < v.n; i++)
      if (use_busy(v.v[i].m, v.v[i].id, uses, nuses)) { free(v.v); return -EBUSY; }
  for (size_t i = 0; i < v.n; i++) remove_layer(v.v[i].m, v.v[i].id, detach);
  free(v.v);
  return 0;
}

int lr_mnt_umount(lr_mnttab_t *m, const char *guest, int detach) { return lr_mnt_umount_x(m, guest, detach, NULL, 0); }

/* ── remount ────────────────────────────────────────────────────────── */

int lr_mnt_remount_x(lr_mnttab_t *m, const char *guest, unsigned long flags, int bind, const lr_mnt_use_t *uses, size_t nuses) {
  long top = lr_mnt_top(m, guest);
  unsigned id;
  if (top >= 0) id = m->info[top].id;
  else if (is_root(guest)) id = 0;
  else return -EINVAL;
  unsigned long nf = flags & LR_MF_ALL, cur = l_mflags(m, id);
  int want_ro = (nf & LR_MF_RDONLY) != 0, sro = l_sbro(m, id);
  /* 锁住的选项去不掉：EPERM */
  if (!locked_flags_ok(cur, (nf & (LR_MF_NOATIME | LR_MF_NODIRATIME | LR_MF_RELATIME | LR_MF_STRICTATIME)) ? nf
                                : nf | (cur & (LR_MF_NOATIME | LR_MF_NODIRATIME | LR_MF_RELATIME | LR_MF_STRICTATIME))))
    return -EPERM;
  if (bind) {
    /* 只改这一层：从可写变只读那一刻这一层上有开着写的 → EBUSY（内核的 mnt_make_readonly） */
    if (want_ro && !(cur & LR_MF_RDONLY) && !sro)
      for (size_t i = 0; i < nuses; i++)
        if (uses[i].writer && uses[i].ns == m->serial && uses[i].id == id) return -EBUSY;
  } else if (want_ro != sro) {
    /* 整个文件系统：变只读那一刻它上面（经哪一层、哪个命名空间开的都算）有开着写的 → EBUSY（sb_prepare_remount_readonly） */
    unsigned long long key = l_sbkey(m, id);
    if (want_ro)
      for (size_t i = 0; i < nuses; i++) {
        if (!uses[i].writer) continue;
        lr_mnttab_t *um = lr_mnt_by_serial(uses[i].ns);
        if (um && l_exists(um, uses[i].id) && l_sbkey(um, uses[i].id) == key) return -EBUSY;
      }
    lr_mntinfo_t *in = l_info(m, id);
    if (in && in->tmp) in->tmp->ro = want_ro;
    else if (set_sbro(in ? in->sb : 0, want_ro) != 0) return -ENOMEM;
    for (lr_mnttab_t *t = g_tabs; t; t = t->next_tab) { t->gen++; recompute_enforce(t); }
  }
  /* 没给时间戳那几位的话那几位照旧（内核也是） */
  if (!(nf & (LR_MF_NOATIME | LR_MF_NODIRATIME | LR_MF_RELATIME | LR_MF_STRICTATIME)))
    nf |= cur & (LR_MF_NOATIME | LR_MF_NODIRATIME | LR_MF_RELATIME | LR_MF_STRICTATIME);
  return lr_mnt_remount(m, guest, nf);
}

/* ── move ───────────────────────────────────────────────────────────── */

int lr_mnt_move(lr_mnttab_t *m, const char *src, const char *dst) {
  long idx = lr_mnt_top(m, src);
  if (idx < 0) return -EINVAL;
  if (m->info[idx].flags & LR_MF_LOCKED) return -EINVAL; /* 锁住的不许搬（内核 do_move_mount） */
  size_t n = m->cfg->nbind;
  unsigned char *mark = calloc(n, 1);
  if (!mark) return -ENOMEM;
  mark_subtree(m, idx, mark);
  for (size_t i = 0; i < n; i++)
    if (mark[i] && m->info[i].kind == LR_MNT_APP) { free(mark); return -EBUSY; }
  /* 不能搬到自己下面（mount(2)：EINVAL）；挂在 shared 的层上的不许搬走（内核的 do_move_mount） */
  if (under(dst, src) || l_propv(m, m->info[idx].parent).shared) { free(mark); return -EINVAL; }
  unsigned mid = m->info[idx].id;
  unsigned *ids = calloc(n + 1, sizeof *ids);
  size_t k = 0;
  if (ids) ids[k++] = mid;
  for (size_t i = 0; i < n; i++) {
    if (!mark[i]) continue;
    if (ids && (long)i != idx) ids[k++] = m->info[i].id;
    char *g = rebase(m->cfg->binds[i].guest, src, dst);
    if (!g) { free(mark); free(ids); return -ENOMEM; }
    free(m->cfg->binds[i].guest);
    m->cfg->binds[i].guest = g;
    m->cfg->binds[i].guest_len = strlen(g);
  }
  m->info[idx].parent = cover_of(m, m->cfg->binds[idx].guest, idx);
  free(mark);
  m->gen++;
  reveal(m);
  /* 搬到 shared 的层上：搬过去的那一棵照「新挂上的」往外传 */
  int rc = ids ? lr_mnt_propagate(m, ids, k) : 0;
  free(ids);
  return rc < 0 ? -ENOMEM : 0;
}

/* ── 挂载命名空间 ───────────────────────────────────────────────────── */

static lr_mprop_t to_slave(lr_mprop_t p) {
  if (p.shared) p.master = p.shared, p.shared = 0;
  return p;
}
lr_mntns_t *lr_mntns_clone(const lr_mnttab_t *src, struct lr_userns *uowner) {
  const int cross = uowner != src->uowner;
  lr_mntns_t *n = calloc(1, sizeof *n);
  if (!n) return NULL;
  n->refs = 1;
  n->cfg = *src->cfg; /* rootfs、l2s 那几个指针跟会话共用（跟 tracer 一样长寿） */
  n->cfg.binds = NULL;
  n->cfg.nbind = 0;
  lr_mnttab_t *m = &n->mnt;
  m->cfg = &n->cfg;
  size_t cnt = src->cfg->nbind;
  if (grow(m, cnt + 16) != 0) goto bad;
  m->next_id = src->next_id;
  m->root_uniq_id = next_uniq_id();
  m->gen = 1;
  m->root_flags = src->root_flags;
  m->root_prop = src->root_prop; /* 传播属性照抄：shared 的那几层跟原来的同组（同一个用户命名空间里内核也是这样） */
  m->owner = n;
  m->uowner = lr_userns_ref(uowner);
  if (cross) m->root_flags = lock_bits(m->root_flags, 1), m->root_prop = to_slave(m->root_prop);
  if (src->nsroot && !(m->nsroot = dupstr(src->nsroot))) goto bad;
  for (size_t i = 0; i < cnt; i++) {
    const lr_binding_t *b = &src->cfg->binds[i];
    const lr_mntinfo_t *o = &src->info[i];
    if (o->kind == LR_MNT_APP) {
      n->cfg.binds[i] = *b; /* 字符串归 cli，照指 */
      m->info[i] = *o;
      m->info[i].uniq_id = next_uniq_id();
    } else {
      char *g = dupstr(b->guest), *h = dupstr(b->host);
      lr_mntopt_t opt = { o->tmp, o->flags, o->fstype, o->source, o->src_guest, o->sb, o->prop };
      if (!g || !h || fill_info(&m->info[i], o->id, o->parent, o->kind, &opt) != 0) { free(g); free(h); goto bad; }
      if (o->hguest && !(m->info[i].hguest = dupstr(o->hguest))) { free(g); free(h); goto bad; }
      n->cfg.binds[i] = (lr_binding_t){ h, g, b->host_len, b->guest_len, b->no_deref, b->pidview, b->readonly };
    }
    n->cfg.nbind = i + 1;
    if (cross) m->info[i].flags = lock_bits(m->info[i].flags, 1), m->info[i].prop = to_slave(m->info[i].prop);
  }
  recompute_enforce(m);
  tab_register(m);
  return n;
bad:
  lr_mnt_free(m);
  free(n);
  return NULL;
}

lr_mntns_t *lr_mntns_ref(lr_mntns_t *n) {
  if (n) n->refs++;
  return n;
}

void lr_mntns_unref(lr_mntns_t *n) {
  if (!n || --n->refs > 0) return;
  lr_mnt_free(&n->mnt);
  free(n);
}

/* ── 列出来（/proc/mounts、mountinfo）───────────────────────────────── */

typedef struct {
  char *p;
  size_t n, cap;
  int oom;
} buf_t;

static void buf_add(buf_t *b, const char *s) {
  size_t l = strlen(s);
  if (b->n + l + 1 > b->cap) {
    size_t nc = b->cap ? b->cap * 2 : 1024;
    while (nc < b->n + l + 1) nc *= 2;
    char *np = realloc(b->p, nc);
    if (!np) { b->oom = 1; return; }
    b->p = np;
    b->cap = nc;
  }
  memcpy(b->p + b->n, s, l + 1);
  b->n += l;
}

/* 挂载点里的空格、制表符、换行、反斜杠照内核写成 \040 那种八进制 */
static void buf_add_esc(buf_t *b, const char *s) {
  char one[8];
  for (; *s; s++) {
    if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\\') snprintf(one, sizeof one, "\\%03o", (unsigned char)*s);
    else { one[0] = *s; one[1] = '\0'; }
    buf_add(b, one);
  }
}

static void opts_of(unsigned long f, char *out, size_t n) {
  snprintf(out, n, "%s%s%s%s%s%s", (f & LR_MF_RDONLY) ? "ro" : "rw", (f & LR_MF_NOSUID) ? ",nosuid" : "",
           (f & LR_MF_NODEV) ? ",nodev" : "", (f & LR_MF_NOEXEC) ? ",noexec" : "",
           (f & LR_MF_NOATIME) ? ",noatime" : (f & LR_MF_STRICTATIME) ? "" : ",relatime",
           (f & LR_MF_NODIRATIME) ? ",nodiratime" : "");
}

/* 一条会话坐标的路径在 root 眼里是什么：根外面返回 NULL；根本身是 "/"；根里面的去掉前缀（指进 s 里，不分配）。 */
static const char *in_view(const char *root, const char *s) {
  if (is_root(root)) return s;
  if (!under(s, root)) return NULL;
  size_t rl = strlen(root);
  return s[rl] ? s + rl : "/";
}

typedef struct {
  char *src, *mp, *type, *opts; /* 都指进 text 那份拷贝里；mp 是还原过转义的 */
} base_line_t;

/* \040 那种还原（原地） */
static void unesc(char *s) {
  char *w = s;
  for (; *s; s++) {
    if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
      *w++ = (char)(((s[1] - '0') << 6) | ((s[2] - '0') << 3) | (s[3] - '0'));
      s += 3;
    } else {
      *w++ = *s;
    }
  }
  *w = '\0';
}

/* base（/proc/mounts 的格式）切成行；text 是它的一份可写拷贝（各格指进去）。返回行数。 */
static size_t parse_base(char *text, base_line_t **out) {
  size_t n = 0, cap = 0;
  base_line_t *v = NULL;
  for (char *line = text; line && *line;) {
    char *nl = strchr(line, '\n');
    if (nl) *nl = '\0';
    char *f[4] = {0};
    char *p = line;
    for (int k = 0; k < 4 && p; k++) {
      while (*p == ' ' || *p == '\t') p++;
      if (!*p) break;
      f[k] = p;
      while (*p && *p != ' ' && *p != '\t') p++;
      if (*p) *p++ = '\0'; else p = NULL;
    }
    if (f[0] && f[1] && f[2] && f[3]) {
      if (n == cap) {
        size_t nc = cap ? cap * 2 : 16;
        base_line_t *nv = realloc(v, nc * sizeof *nv);
        if (!nv) break;
        v = nv;
        cap = nc;
      }
      unesc(f[1]);
      v[n++] = (base_line_t){ f[0], f[1], f[2], f[3] };
    }
    line = nl ? nl + 1 : NULL;
  }
  *out = v;
  return n;
}

/* 会话坐标的路径落在 base 的哪一行上（挂载点前缀最长的；一样长的后面那行赢）。没有返回 -1。 */
static long base_cover(const base_line_t *v, size_t n, const char *guest) {
  long best = -1;
  for (size_t i = 0; i < n; i++) {
    if (!under(guest, v[i].mp)) continue;
    if (best < 0 || strlen(v[i].mp) >= strlen(v[best].mp)) best = (long)i;
  }
  return best;
}

/* 一层模拟出来的挂载在列表里的「设备」和「类型」：自己记着的用自己的（tmpfs、proc…）；bind 照它的源落在的那一层 ——
   先找模拟出来的（一层一层往下追），到头了看 base 的哪一行盖着它。Otherwise defaults to "leanroot". */
static void label_of(const lr_mnttab_t *m, size_t idx, const base_line_t *bv, size_t bn, const char **src, const char **type) {
  *src = *type = NULL;
  const char *at = NULL;
  for (int hop = 0; hop < 32; hop++) {
    const lr_mntinfo_t *in = &m->info[idx];
    if (!*src && in->source) *src = in->source;
    if (!*type && in->fstype) *type = in->fstype;
    if (*src && *type) return;
    at = in->src_guest;
    if (!at) break;
    long nxt = index_of_id(m, cover_of(m, at, (long)idx));
    if (nxt < 0 || m->info[nxt].kind == LR_MNT_APP) break;
    idx = (size_t)nxt;
  }
  long b = at ? base_cover(bv, bn, at) : -1;
  if (!*src) *src = b >= 0 ? bv[b].src : "leanroot";
  if (!*type) *type = b >= 0 ? bv[b].type : "leanroot";
}

/* mountinfo 的可选字段：shared:N、master:N、unbindable（内核的 show_mountinfo 同一个顺序） */
static void add_prop(buf_t *b, const lr_mprop_t *p, unsigned dom) {
  char one[48];
  if (p->shared) { snprintf(one, sizeof one, " shared:%u", p->shared); buf_add(b, one); }
  if (p->master) {
    snprintf(one, sizeof one, " master:%u", p->master);
    buf_add(b, one);
    if (dom && dom != p->master) { snprintf(one, sizeof one, " propagate_from:%u", dom); buf_add(b, one); }
  }
  if (p->unbind) buf_add(b, " unbindable");
}

/* mountinfo 的 propagate_from（内核的 get_dominating_id）：从 master 那一组起顺着「上级的上级」往上找，第一组在这张表里有成员、
   而且那个成员的挂载点在 root 底下的 —— 就是它（等于 master 就不列） */
static unsigned group_master(unsigned g) {
  for (lr_mnttab_t *t = g_tabs; t; t = t->next_tab) {
    if (t->root_prop.shared == g) return t->root_prop.master;
    for (size_t i = 0; i < t->cfg->nbind; i++)
      if (t->info[i].prop.shared == g) return t->info[i].prop.master;
  }
  return 0;
}
static unsigned dominating(const lr_mnttab_t *m, const char *root, unsigned g) {
  for (int hop = 0; g && hop < 64; hop++, g = group_master(g)) {
    if (m->root_prop.shared == g && in_view(root, "/")) return g;
    for (size_t i = 0; i < m->cfg->nbind; i++)
      if (m->info[i].prop.shared == g && !m->info[i].hguest && in_view(root, m->cfg->binds[i].guest)) return g;
  }
  return 0;
}

char *lr_mnt_render(const lr_mnttab_t *m, const char *root, const char *base, int mountinfo) {
  buf_t b = {0};
  char *text = dupstr(base ? base : "");
  if (!text) return NULL;
  base_line_t *bv = NULL;
  size_t bn = parse_base(text, &bv);
  char line[256], opts[96];
  /* base 那几行：根外面的不列，根里面的去掉前缀。mountinfo 的号：base 第 i 行是 i+1，模拟出来的是 1000 + 它的 id。 */
  for (size_t i = 0; i < bn; i++) {
    const char *v = in_view(root, bv[i].mp);
    if (!v) continue;
    if (mountinfo) {
      long par = -1;
      for (size_t j = 0; j < bn; j++) /* 挂在哪一行上：前缀最长的另一行 */
        if (j != i && strictly_under(bv[i].mp, bv[j].mp) && (par < 0 || strlen(bv[j].mp) >= strlen(bv[par].mp))) par = (long)j;
      snprintf(line, sizeof line, "%zu %ld 0:%zu / ", i + 1, par < 0 ? 0L : par + 1, i + 1);
      buf_add(&b, line);
      buf_add_esc(&b, v);
      buf_add(&b, " ");
      buf_add(&b, bv[i].opts);
      if (is_root(bv[i].mp)) add_prop(&b, &m->root_prop, dominating(m, root, m->root_prop.master)); /* rootfs 本身那一行：它的传播属性 */
      buf_add(&b, " - ");
      buf_add(&b, bv[i].type);
      buf_add(&b, " ");
      buf_add(&b, bv[i].src);
      buf_add(&b, strncmp(bv[i].opts, "ro", 2) == 0 ? " ro\n" : " rw\n");
    } else {
      buf_add(&b, bv[i].src);
      buf_add(&b, " ");
      buf_add_esc(&b, v);
      buf_add(&b, " ");
      buf_add(&b, bv[i].type);
      buf_add(&b, " ");
      buf_add(&b, bv[i].opts);
      buf_add(&b, " 0 0\n");
    }
  }
  for (size_t i = 0; i < m->cfg->nbind; i++) {
    const lr_mntinfo_t *in = &m->info[i];
    if (in->kind == LR_MNT_APP && !(in->flags & LR_MF_RDONLY)) continue; /* App 的在 base 里（它想列哪几个是它定的） */
    const char *v = in_view(root, g_of(m, i)); /* 看不见的那几层照列（内核也列），挂载点照真的那个 */
    if (!v) continue;
    const char *src, *type;
    label_of(m, i, bv, bn, &src, &type);
    /* /proc/mounts 的 ro：这一层的 + 整个文件系统的；mountinfo 分两格列（这一层的、超级块的）—— 内核的 show_vfsmnt / show_mountinfo */
    int sro = info_sbro(in);
    opts_of(mountinfo ? in->flags : (in->flags | (sro ? LR_MF_RDONLY : 0)), opts, sizeof opts);
    if (mountinfo) {
      long par = index_of_id(m, in->parent);
      long parent_no = 0;
      if (par >= 0 && m->info[par].kind != LR_MNT_APP) parent_no = 1000 + (long)m->info[par].id;
      else { long bc = base_cover(bv, bn, g_of(m, i)); parent_no = bc < 0 ? 0 : bc + 1; }
      snprintf(line, sizeof line, "%u %ld 0:%lu ", 1000 + in->id, parent_no, in->tmp ? in->tmp->dev : 0x6000ul + in->id);
      buf_add(&b, line);
      buf_add_esc(&b, in->src_guest ? in->src_guest : "/");
      buf_add(&b, " ");
      buf_add_esc(&b, v);
      buf_add(&b, " ");
      buf_add(&b, opts);
      add_prop(&b, &in->prop, dominating(m, root, in->prop.master));
      buf_add(&b, " - ");
      buf_add(&b, type);
      buf_add(&b, " ");
      buf_add_esc(&b, src);
      buf_add(&b, sro ? " ro\n" : " rw\n");
    } else {
      buf_add_esc(&b, src);
      buf_add(&b, " ");
      buf_add_esc(&b, v);
      buf_add(&b, " ");
      buf_add(&b, type);
      buf_add(&b, " ");
      buf_add(&b, opts);
      buf_add(&b, " 0 0\n");
    }
  }
  free(bv);
  free(text);
  if (b.oom) { free(b.p); return NULL; }
  if (!b.p) return dupstr("");
  return b.p;
}

/* ── 每个进程眼里的根 ───────────────────────────────────────────────── */

lr_fsroot_t *lr_fsroot_new(const char *root) {
  lr_fsroot_t *f = calloc(1, sizeof *f);
  if (!f) return NULL;
  f->root = dupstr(root);
  if (!f->root) { free(f); return NULL; }
  f->refs = 1;
  return f;
}

lr_fsroot_t *lr_fsroot_ref(lr_fsroot_t *f) {
  if (f) f->refs++;
  return f;
}

static void drop_view(lr_fsroot_t *f) {
  free(f->view.rootfs);
  free(f->vbinds);
  memset(&f->view, 0, sizeof f->view);
  f->vbinds = NULL;
  f->view_gen = 0;
  f->view_tab = NULL;
}

void lr_fsroot_unref(lr_fsroot_t *f) {
  if (!f || --f->refs > 0) return;
  drop_view(f);
  free(f->root);
  free(f);
}

int lr_fsroot_set(lr_fsroot_t *f, const char *root) {
  char *r = dupstr(root);
  if (!r) return -1;
  free(f->root);
  f->root = r;
  drop_view(f);
  return 0;
}

const lr_pathcfg_t *lr_fsroot_view(lr_fsroot_t *f, const lr_mnttab_t *m) {
  if (!f || is_root(f->root)) return m->cfg;
  if (f->view_gen == m->gen && f->view_tab == m && f->view.rootfs) return &f->view;
  drop_view(f);
  const lr_pathcfg_t *s = m->cfg;
  char *rootfs = lr_guest_to_host(s, f->root);
  if (!rootfs) return NULL;
  size_t rl = strlen(f->root), k = 0;
  lr_binding_t *vb = malloc((s->nbind ? s->nbind : 1) * sizeof *vb);
  if (!vb) { free(rootfs); return NULL; }
  /* 根下面的挂载，guest 那头去掉根的前缀（指向会话那份字符串的中间，不另分配：挂载表一变，
     gen 就变，下次用之前整份重算）。顺序照抄 —— 一样长的后挂的赢。 */
  for (size_t i = 0; i < s->nbind; i++) {
    const lr_binding_t *b = &s->binds[i];
    if (!strictly_under(b->guest, f->root)) continue;
    vb[k] = *b;
    vb[k].guest = b->guest + rl;
    vb[k].guest_len = b->guest_len - rl;
    k++;
  }
  f->view = (lr_pathcfg_t){ rootfs, strlen(rootfs), vb, k, s->l2s, s->l2s_len };
  f->vbinds = vb;
  f->view_gen = m->gen;
  f->view_tab = m;
  return &f->view;
}

char *lr_fsroot_to_session(const lr_fsroot_t *f, const char *vpath) {
  if (is_root(f->root)) return dupstr(vpath);
  if (is_root(vpath)) return dupstr(f->root);
  size_t a = strlen(f->root), b = strlen(vpath);
  char *p = malloc(a + b + 1);
  if (!p) return NULL;
  memcpy(p, f->root, a);
  memcpy(p + a, vpath, b + 1);
  return p;
}

/* ── Unique mount IDs, mount_setattr, detached trees, statmount/listmount ── */

void lr_mnt_cover_uniq(const lr_mnttab_t *m, const char *guest, uint64_t *uniq_id, uint32_t *old_id) {
  unsigned id = cover_of(m, guest, -1);
  if (id == 0) {
    if (uniq_id) *uniq_id = m->root_uniq_id;
    if (old_id) *old_id = 1u;
    return;
  }
  long idx = index_of_id(m, id);
  if (idx < 0) {
    if (uniq_id) *uniq_id = m->root_uniq_id;
    if (old_id) *old_id = 1u;
    return;
  }
  if (uniq_id) *uniq_id = m->info[idx].uniq_id;
  if (old_id) *old_id = 1000u + m->info[idx].id;
}

static int valid_prop_type(unsigned long prop_type) {
  return prop_type == 0 || prop_type == LR_MS_UNBINDABLE_ || prop_type == LR_MS_PRIVATE_ ||
         prop_type == LR_MS_SLAVE_ || prop_type == LR_MS_SHARED_;
}

static unsigned long compute_attr_flags(unsigned long cur, unsigned long set_flags, unsigned long clr_flags,
                                        int has_atime, unsigned long atime_flag) {
  unsigned long nf = (cur & LR_MF_ALL) & ~(clr_flags & LR_MF_ALL);
  nf |= (set_flags & LR_MF_ALL);
  if (has_atime) {
    nf &= ~(LR_MF_NOATIME | LR_MF_RELATIME | LR_MF_STRICTATIME);
    nf |= (atime_flag & (LR_MF_NOATIME | LR_MF_RELATIME | LR_MF_STRICTATIME));
  }
  return nf;
}

int lr_mnt_setattr(lr_mnttab_t *m, const char *guest, unsigned long set_flags, unsigned long clr_flags,
                   int has_atime, unsigned long atime_flag, unsigned long prop_type, int rec,
                   const lr_mnt_use_t *uses, size_t nuses) {
  if (!m || !guest || !valid_prop_type(prop_type)) return -EINVAL;
  long top = lr_mnt_top(m, guest);
  unsigned root_id = top >= 0 ? m->info[top].id : cover_of(m, guest, -1);
  long ridx = root_id ? index_of_id(m, root_id) : -1;
  size_t n = m->cfg->nbind;
  unsigned *ids = malloc(sizeof *ids * (n + 1));
  unsigned char *mark = calloc(n ? n : 1, 1);
  if (!ids || !mark) { free(ids); free(mark); return -ENOMEM; }
  size_t k = 0;
  ids[k++] = root_id;
  if (rec) {
    if (ridx >= 0) mark_subtree(m, ridx, mark);
    for (size_t i = 0; i < n; i++)
      if ((ridx >= 0 ? mark[i] : 1) && m->info[i].id != root_id) ids[k++] = m->info[i].id;
  }
  /* Phase 1: validate locked flags and active writers before mutating any mount. */
  int rc = 0;
  for (size_t i = 0; i < k && !rc; i++) {
    unsigned tid = ids[i];
    unsigned long cur = l_mflags(m, tid);
    unsigned long nf = compute_attr_flags(cur, set_flags, clr_flags, has_atime, atime_flag);
    if (!locked_flags_ok(cur, nf)) { rc = -EPERM; break; }
    if ((nf & LR_MF_RDONLY) && !(cur & LR_MF_RDONLY) && !l_sbro(m, tid)) {
      for (size_t j = 0; j < nuses; j++) {
        if (uses[j].writer && uses[j].ns == m->serial && uses[j].id == tid) { rc = -EBUSY; break; }
      }
    }
  }
  /* Phase 2: apply new mount flags and optional propagation update. */
  if (!rc) {
    for (size_t i = 0; i < k; i++) {
      unsigned tid = ids[i];
      unsigned long cur = l_mflags(m, tid);
      unsigned long nf = compute_attr_flags(cur, set_flags, clr_flags, has_atime, atime_flag);
      if (tid == 0) m->root_flags = (nf & LR_MF_ALL) | (m->root_flags & LR_MF_LOCKS);
      else {
        long idx = index_of_id(m, tid);
        if (idx >= 0) m->info[idx].flags = (nf & LR_MF_ALL) | (m->info[idx].flags & LR_MF_LOCKS);
      }
      if (prop_type) change_one(m, tid, prop_type);
    }
    m->gen++;
    recompute_enforce(m);
  }
  free(ids);
  free(mark);
  return rc;
}

static void free_opt_copies(lr_mntopt_t *o) {
  free((char *)o->fstype);
  free((char *)o->source);
  free((char *)o->src_guest);
  lr_tmpfs_unref(o->tmp);
  memset(o, 0, sizeof *o);
}

static int dup_opt(lr_mntopt_t *dst, const lr_mntopt_t *src) {
  memset(dst, 0, sizeof *dst);
  if (!src) return 0;
  dst->flags = src->flags;
  dst->sb = src->sb;
  dst->prop = src->prop;
  if (src->fstype && !(dst->fstype = dupstr(src->fstype))) goto bad;
  if (src->source && !(dst->source = dupstr(src->source))) goto bad;
  if (src->src_guest && !(dst->src_guest = dupstr(src->src_guest))) goto bad;
  if (src->tmp) { dst->tmp = src->tmp; src->tmp->refs++; }
  return 0;
bad:
  free_opt_copies(dst);
  return -1;
}

void lr_mnt_tree_free(lr_mnt_tree_t *tr) {
  if (!tr) return;
  for (size_t i = 0; i < tr->n; i++) {
    free(tr->nodes[i].rel);
    free(tr->nodes[i].host);
    free_opt_copies(&tr->nodes[i].opt);
  }
  free(tr->nodes);
  free(tr);
}

lr_mnt_tree_t *lr_mnt_tree_new_single(const char *host, int kind, const lr_mntopt_t *opt, int is_dir) {
  lr_mnt_tree_t *tr = calloc(1, sizeof *tr);
  if (!tr) return NULL;
  tr->nodes = calloc(1, sizeof *tr->nodes);
  if (!tr->nodes) { free(tr); return NULL; }
  tr->n = 1;
  tr->nodes[0].rel = dupstr("");
  tr->nodes[0].host = dupstr(host);
  tr->nodes[0].kind = kind;
  tr->nodes[0].parent = -1;
  tr->nodes[0].is_dir = is_dir;
  if (!tr->nodes[0].rel || !tr->nodes[0].host || dup_opt(&tr->nodes[0].opt, opt) != 0) {
    lr_mnt_tree_free(tr);
    return NULL;
  }
  return tr;
}

lr_mnt_tree_t *lr_mnt_tree_clone(const lr_mnttab_t *m, const char *session_src, const char *host_src,
                                 int rec, int is_dir, int *err) {
  if (err) *err = 0;
  if (!m || !session_src || !host_src) { if (err) *err = -EINVAL; return NULL; }
  lr_mprop_t sprop = lr_mnt_prop_at(m, session_src);
  if (sprop.unbind) { if (err) *err = -EINVAL; return NULL; }
  if (!rec && lr_mnt_has_locked_children(m, session_src)) { if (err) *err = -EINVAL; return NULL; }

  unsigned sid = cover_of(m, session_src, -1);
  long sidx = sid ? index_of_id(m, sid) : -1;
  lr_mntopt_t ropt = {
    sidx >= 0 ? m->info[sidx].tmp : NULL,
    lr_mnt_mflags_at(m, session_src) & ~LR_MF_LOCKED,
    sidx >= 0 ? m->info[sidx].fstype : NULL,
    sidx >= 0 ? m->info[sidx].source : NULL,
    session_src,
    sidx >= 0 ? m->info[sidx].sb : 0,
    { sprop.shared, sprop.master, 0 }
  };
  int rkind = ropt.tmp ? LR_MNT_TMPFS : LR_MNT_BIND;
  lr_mnt_tree_t *tr = lr_mnt_tree_new_single(host_src, rkind, &ropt, is_dir);
  if (!tr) { if (err) *err = -ENOMEM; return NULL; }
  if (!rec) return tr;

  size_t n = m->cfg->nbind;
  unsigned char *ub = calloc(n ? n : 1, 1);
  unsigned *orig_id = calloc(n + 1, sizeof *orig_id);
  if (!ub || !orig_id) { free(ub); free(orig_id); lr_mnt_tree_free(tr); if (err) *err = -ENOMEM; return NULL; }
  for (size_t i = 0; i < n; i++)
    if (!m->info[i].hguest && m->info[i].prop.unbind && strictly_under(m->cfg->binds[i].guest, session_src))
      mark_subtree(m, (long)i, ub);
  orig_id[0] = sid;
  for (size_t i = 0; i < n; i++) {
    if (m->info[i].hguest || ub[i] || !strictly_under(m->cfg->binds[i].guest, session_src)) continue;
    char *rel = rebase(m->cfg->binds[i].guest, session_src, "/");
    char *h = rel ? dupstr(m->cfg->binds[i].host) : NULL;
    lr_mnt_node_t *nn = realloc(tr->nodes, (tr->n + 1) * sizeof *nn);
    if (!rel || !h || !nn) {
      free(rel); free(h); free(ub); free(orig_id); lr_mnt_tree_free(tr);
      if (err) *err = -ENOMEM;
      return NULL;
    }
    tr->nodes = nn;
    const lr_mntinfo_t *o = &m->info[i];
    lr_mntopt_t copt = {
      o->tmp, o->flags, o->fstype, o->source,
      o->src_guest ? o->src_guest : (o->kind == LR_MNT_APP ? m->cfg->binds[i].guest : NULL),
      o->sb, { o->prop.shared, o->prop.master, 0 }
    };
    lr_mnt_node_t *nd = &tr->nodes[tr->n];
    memset(nd, 0, sizeof *nd);
    nd->rel = rel;
    nd->host = h;
    nd->kind = o->kind == LR_MNT_TMPFS ? LR_MNT_TMPFS : LR_MNT_BIND;
    nd->is_dir = 1;
    nd->parent = 0;
    for (size_t j = 1; j < tr->n; j++)
      if (orig_id[j] == o->parent) { nd->parent = (int)j; break; }
    if (dup_opt(&nd->opt, &copt) != 0) {
      free(rel); free(h); free(ub); free(orig_id); lr_mnt_tree_free(tr);
      if (err) *err = -ENOMEM;
      return NULL;
    }
    orig_id[tr->n] = o->id;
    tr->n++;
  }
  free(ub);
  free(orig_id);
  return tr;
}

int lr_mnt_tree_setattr(lr_mnt_tree_t *tr, unsigned long set_flags, unsigned long clr_flags,
                        int has_atime, unsigned long atime_flag, unsigned long prop_type, int rec) {
  if (!tr || !tr->n || !valid_prop_type(prop_type)) return -EINVAL;
  size_t lim = rec ? tr->n : 1;
  for (size_t i = 0; i < lim; i++) {
    unsigned long cur = tr->nodes[i].opt.flags;
    unsigned long nf = compute_attr_flags(cur, set_flags, clr_flags, has_atime, atime_flag);
    if (!locked_flags_ok(cur, nf)) return -EPERM;
  }
  for (size_t i = 0; i < lim; i++) {
    unsigned long cur = tr->nodes[i].opt.flags;
    unsigned long nf = compute_attr_flags(cur, set_flags, clr_flags, has_atime, atime_flag);
    tr->nodes[i].opt.flags = (nf & LR_MF_ALL) | (cur & LR_MF_LOCKS);
    if (prop_type == LR_MS_SHARED_) {
      if (!tr->nodes[i].opt.prop.shared) tr->nodes[i].opt.prop.shared = new_group();
      tr->nodes[i].opt.prop.unbind = 0;
    } else if (prop_type == LR_MS_PRIVATE_) {
      tr->nodes[i].opt.prop = (lr_mprop_t){0, 0, 0};
    } else if (prop_type == LR_MS_SLAVE_) {
      if (tr->nodes[i].opt.prop.shared) tr->nodes[i].opt.prop.master = tr->nodes[i].opt.prop.shared;
      tr->nodes[i].opt.prop.shared = 0;
    } else if (prop_type == LR_MS_UNBINDABLE_) {
      tr->nodes[i].opt.prop = (lr_mprop_t){0, 0, 1};
    }
  }
  return 0;
}

int lr_mnt_tree_attach(lr_mnttab_t *m, lr_mnt_tree_t *tr, const char *dst_session, int dst_is_dir, int beneath) {
  if (!m || !tr || !tr->n || !dst_session) return -EINVAL;
  if (!tr->nodes[0].is_dir != !dst_is_dir) return -ENOTDIR;
  unsigned *ids = calloc(tr->n, sizeof *ids);
  if (!ids) return -ENOMEM;
  int rc = 0;
  if (beneath) {
    long qi = lr_mnt_top(m, dst_session);
    if (qi < 0) { free(ids); return -EINVAL; }
    if (m->info[qi].flags & LR_MF_LOCKED) { free(ids); return -EINVAL; }
    unsigned qparent = m->info[qi].parent;
    long at = add_entry(m, dst_session, tr->nodes[0].host, tr->nodes[0].kind, &tr->nodes[0].opt, qparent);
    if (at < 0) { free(ids); return -ENOMEM; }
    lr_binding_t b = m->cfg->binds[at];
    lr_mntinfo_t in = m->info[at];
    memmove(&m->cfg->binds[qi + 1], &m->cfg->binds[qi], sizeof b * (size_t)(at - qi));
    memmove(&m->info[qi + 1], &m->info[qi], sizeof in * (size_t)(at - qi));
    m->cfg->binds[qi] = b;
    m->info[qi] = in;
    m->info[qi + 1].parent = in.id;
    ids[0] = in.id;
    for (size_t k = 1; k < tr->n; k++) {
      char *gk = rebase(tr->nodes[k].rel, "/", dst_session);
      unsigned par = tr->nodes[k].parent >= 0 ? ids[tr->nodes[k].parent] : ids[0];
      long cat = gk ? add_entry(m, gk, tr->nodes[k].host, tr->nodes[k].kind, &tr->nodes[k].opt, par) : -1;
      free(gk);
      if (cat < 0 || hide(m, (size_t)cat) != 0) { rc = -ENOMEM; break; }
      ids[k] = m->info[cat].id;
    }
  } else {
    long top = add_entry(m, dst_session, tr->nodes[0].host, tr->nodes[0].kind, &tr->nodes[0].opt, cover_of(m, dst_session, -1));
    if (top < 0) { free(ids); return -ENOMEM; }
    ids[0] = m->info[top].id;
    for (size_t k = 1; k < tr->n; k++) {
      char *gk = rebase(tr->nodes[k].rel, "/", dst_session);
      unsigned par = tr->nodes[k].parent >= 0 ? ids[tr->nodes[k].parent] : ids[0];
      long cat = gk ? add_entry(m, gk, tr->nodes[k].host, tr->nodes[k].kind, &tr->nodes[k].opt, par) : -1;
      free(gk);
      if (cat < 0) { rc = -ENOMEM; break; }
      ids[k] = m->info[cat].id;
    }
  }
  if (!rc) {
    m->gen++;
    recompute_enforce(m);
    if (lr_mnt_propagate(m, ids, tr->n) != 0) rc = -ENOMEM;
  }
  free(ids);
  return rc;
}

static int cmp_u64_asc(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}
static int cmp_u64_desc(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x < y) - (x > y);
}

static int is_descendant_id(const lr_mnttab_t *m, unsigned id, unsigned anc_id) {
  for (int hop = 0; hop < 1024; hop++) {
    long idx = index_of_id(m, id);
    if (idx < 0) return 0;
    unsigned par = m->info[idx].parent;
    if (par == anc_id) return 1;
    if (par == 0 || par == id) return 0;
    id = par;
  }
  return 0;
}

ssize_t lr_mnt_list(const lr_mnttab_t *m, const char *view_root, uint64_t target_id,
                    uint64_t last_id, int reverse, uint64_t *out, size_t cap) {
  if (!m || !view_root) return -EINVAL;
  const uint64_t LSMT_ROOT_ = 0xffffffffffffffffULL;
  unsigned view_cov = cover_of(m, view_root, -1);
  long view_idx = view_cov ? index_of_id(m, view_cov) : -1;
  uint64_t view_uniq = view_idx >= 0 ? m->info[view_idx].uniq_id : m->root_uniq_id;

  size_t total_cap = m->cfg->nbind + 1;
  uint64_t *all = malloc(total_cap * sizeof *all);
  if (!all) return -ENOMEM;
  size_t n = 0;

  if (target_id == LSMT_ROOT_) {
    all[n++] = view_uniq;
    for (size_t i = 0; i < m->cfg->nbind; i++) {
      if (m->info[i].hguest || m->info[i].id == view_cov) continue;
      if (!in_view(view_root, m->cfg->binds[i].guest)) continue;
      all[n++] = m->info[i].uniq_id;
    }
  } else {
    unsigned t_mid = 0;
    int found = 0;
    if (target_id == view_uniq) { t_mid = view_cov; found = 1; }
    else {
      for (size_t i = 0; i < m->cfg->nbind; i++) {
        if (m->info[i].hguest || !in_view(view_root, m->cfg->binds[i].guest)) continue;
        if (m->info[i].uniq_id == target_id) { t_mid = m->info[i].id; found = 1; break; }
      }
    }
    if (!found) { free(all); return -ENOENT; }
    for (size_t i = 0; i < m->cfg->nbind; i++) {
      if (m->info[i].hguest || m->info[i].id == t_mid) continue;
      if (!in_view(view_root, m->cfg->binds[i].guest)) continue;
      if (t_mid == 0 || is_descendant_id(m, m->info[i].id, t_mid)) all[n++] = m->info[i].uniq_id;
    }
  }

  qsort(all, n, sizeof *all, reverse ? cmp_u64_desc : cmp_u64_asc);
  size_t k = 0;
  for (size_t i = 0; i < n && k < cap; i++) {
    if (last_id != 0) {
      if (!reverse && all[i] <= last_id) continue;
      if (reverse && all[i] >= last_id) continue;
    }
    out[k++] = all[i];
  }
  free(all);
  return (ssize_t)k;
}

static uint64_t mf_to_mount_attr(unsigned long f) {
  uint64_t a = 0;
  if (f & LR_MF_RDONLY) a |= 0x01ULL;
  if (f & LR_MF_NOSUID) a |= 0x02ULL;
  if (f & LR_MF_NODEV) a |= 0x04ULL;
  if (f & LR_MF_NOEXEC) a |= 0x08ULL;
  if (f & LR_MF_NOATIME) a |= 0x10ULL;
  else if (f & LR_MF_STRICTATIME) a |= 0x20ULL;
  if (f & LR_MF_NODIRATIME) a |= 0x80ULL;
  if (f & LR_MF_NOSYMFOLLOW) a |= 0x200000ULL;
  return a;
}

int lr_mnt_stat(const lr_mnttab_t *m, const char *view_root, uint64_t mnt_id, lr_mnt_stat_t *out) {
  const uint64_t LSMT_ROOT_ = 0xffffffffffffffffULL;
  if (!m || !view_root || !out || mnt_id == LSMT_ROOT_) return -ENOENT;
  unsigned view_cov = cover_of(m, view_root, -1);
  long view_idx = view_cov ? index_of_id(m, view_cov) : -1;
  uint64_t view_uniq = view_idx >= 0 ? m->info[view_idx].uniq_id : m->root_uniq_id;

  long idx = -1;
  if (mnt_id == m->root_uniq_id && view_cov == 0) {
    idx = -1;
  } else {
    int found = 0;
    for (size_t i = 0; i < m->cfg->nbind; i++) {
      if (m->info[i].hguest || !in_view(view_root, m->cfg->binds[i].guest)) continue;
      if (m->info[i].uniq_id == mnt_id) { idx = (long)i; found = 1; break; }
    }
    if (!found) return -ENOENT;
  }

  memset(out, 0, sizeof *out);
  const char *guest = idx >= 0 ? m->cfg->binds[idx].guest : "/";
  const char *host = idx >= 0 ? m->cfg->binds[idx].host : m->cfg->rootfs;
  unsigned id = idx >= 0 ? m->info[idx].id : 0;
  unsigned long fl = idx >= 0 ? m->info[idx].flags : m->root_flags;
  int sro = idx >= 0 ? info_sbro(&m->info[idx]) : sbro(0);
  lr_mprop_t p = idx >= 0 ? m->info[idx].prop : m->root_prop;

  out->mnt_id = mnt_id;
  out->mnt_id_old = id == 0 ? 1u : (1000u + id);
  if (mnt_id == view_uniq) {
    out->mnt_parent_id = out->mnt_id;
    out->mnt_parent_id_old = out->mnt_id_old;
  } else {
    unsigned pid = idx >= 0 ? m->info[idx].parent : 0;
    long pidx = pid ? index_of_id(m, pid) : -1;
    out->mnt_parent_id = pidx >= 0 ? m->info[pidx].uniq_id : m->root_uniq_id;
    out->mnt_parent_id_old = pidx >= 0 ? (1000u + m->info[pidx].id) : 1u;
  }
  out->sb_dev_major = 0;
  out->sb_dev_minor = (idx >= 0 && m->info[idx].tmp) ? (uint32_t)m->info[idx].tmp->dev
                                                     : (id == 0 ? 1u : (uint32_t)(0x6000u + id));
  out->sb_flags = sro ? 1u : 0u;
  out->mnt_attr = mf_to_mount_attr(fl);
  out->mnt_propagation = p.shared ? LR_MS_SHARED_ : p.master ? LR_MS_SLAVE_ : p.unbind ? LR_MS_UNBINDABLE_ : LR_MS_PRIVATE_;
  out->mnt_peer_group = p.shared;
  out->mnt_master = p.master;
  out->propagate_from = dominating(m, view_root, p.master);

  const char *ft = (idx >= 0 && m->info[idx].fstype) ? m->info[idx].fstype : NULL;
  if (!ft && idx >= 0 && m->info[idx].tmp) ft = "tmpfs";
  struct statfs sfs;
  uint64_t magic = 0x6c65616eULL;
  if (ft && (!strcmp(ft, "tmpfs") || !strcmp(ft, "ramfs"))) magic = 0x01021994ULL;
  else if (ft && !strcmp(ft, "proc")) magic = 0x9fa0ULL;
  else if (ft && !strcmp(ft, "sysfs")) magic = 0x62656572ULL;
  else if (ft && !strcmp(ft, "cgroup2")) magic = 0x63677270ULL;
  else if (host && statfs(host, &sfs) == 0) {
    magic = (uint64_t)sfs.f_type;
    if (!ft) {
      if (magic == 0x9fa0ULL) ft = "proc";
      else if (magic == 0x62656572ULL) ft = "sysfs";
      else if (magic == 0x01021994ULL) ft = "tmpfs";
      else if (magic == 0x63677270ULL) ft = "cgroup2";
    }
  }
  out->sb_magic = magic;
  snprintf(out->fstype, sizeof out->fstype, "%s", ft ? ft : (id == 0 ? "rootfs" : "bind"));
  snprintf(out->mnt_root, sizeof out->mnt_root, "%s", (idx >= 0 && m->info[idx].src_guest) ? m->info[idx].src_guest : "/");
  const char *mp = in_view(view_root, guest);
  snprintf(out->mnt_point, sizeof out->mnt_point, "%s", mp ? mp : "/");
  return 0;
}

/* ── 删目录树 ───────────────────────────────────────────────────────── */

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
  (void)st;
  (void)ftw;
  if (flag == FTW_DP) rmdir(path);
  else unlink(path);
  return 0;
}

void lr_rm_rf(const char *path) {
  if (!path || !*path || is_root(path)) return;
  nftw(path, rm_one, 16, FTW_DEPTH | FTW_PHYS);
}

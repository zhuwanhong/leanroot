// 用户命名空间这一层（规矩见 userns.h 开头）。宿主中立核心层实现。
#include "../../include/leanroot/core/userns.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void (*lr_userns_on_free)(lr_userns_t *ns);

static pthread_mutex_t g_state = PTHREAD_MUTEX_INITIALIZER; /* 内核的 userns_state_mutex：写表、改 setgroups 一个一个来 */
static unsigned long long g_serial;

lr_userns_t *lr_userns_new(lr_userns_t *parent, uint32_t owner, uint32_t group, int could_setfcap, int *err) {
  if (lr_userns_level(parent) > 32) { /* 内核：上一层的层数超过 32 就不许再往下建（ENOSPC） */
    *err = -ENOSPC;
    return NULL;
  }
  lr_userns_t *ns = calloc(1, sizeof *ns);
  if (!ns) {
    *err = -ENOMEM;
    return NULL;
  }
  ns->refs = 1;
  ns->parent = lr_userns_ref(parent);
  ns->level = lr_userns_level(parent) + 1;
  ns->owner = owner;
  ns->group = group;
  ns->parent_could_setfcap = could_setfcap;
  pthread_mutex_lock(&g_state);
  ns->setgroups_allowed = parent ? parent->setgroups_allowed : 1; /* 抄上一层的（最外面那一层是 allow） */
  ns->serial = ++g_serial;
  pthread_mutex_unlock(&g_state);
  *err = 0;
  return ns;
}

lr_userns_t *lr_userns_ref(lr_userns_t *ns) {
  if (ns) __atomic_add_fetch(&ns->refs, 1, __ATOMIC_ACQ_REL);
  return ns;
}

void lr_userns_unref(lr_userns_t *ns) {
  while (ns && __atomic_sub_fetch(&ns->refs, 1, __ATOMIC_ACQ_REL) == 0) {
    lr_userns_t *up = ns->parent;
    if (lr_userns_on_free) lr_userns_on_free(ns);
    free(ns->map[0]);
    free(ns->map[1]);
    free(ns->map[2]);
    free(ns);
    ns = up; /* 它拿着的那个上一层的引用跟着放 */
  }
}

/* 挂上去的那张表（还没写过 NULL）。写的那边先填好行数、再 release 挂指针，这里 acquire 读指针 */
static const lr_idext_t *map_of(const lr_userns_t *ns, int which, uint32_t *n) {
  const lr_idext_t *m = __atomic_load_n(&ns->map[which], __ATOMIC_ACQUIRE);
  *n = m ? ns->nmap[which] : 0;
  return m;
}

uint32_t lr_userns_from_k(const lr_userns_t *ns, int which, uint32_t kid) {
  if (!ns) return kid == LR_NO_ID ? LR_NO_ID : kid; /* 最外面那一层：0 .. 4294967294 原样 */
  uint32_t n;
  const lr_idext_t *m = map_of(ns, which, &n);
  for (uint32_t i = 0; i < n; i++)
    if (kid >= m[i].lower && kid - m[i].lower < m[i].count) return m[i].first + (kid - m[i].lower);
  return LR_NO_ID;
}

uint32_t lr_userns_from_k_munged(const lr_userns_t *ns, int which, uint32_t kid) {
  uint32_t v = lr_userns_from_k(ns, which, kid);
  return v == LR_NO_ID ? LR_OVERFLOW_ID : v;
}

uint32_t lr_userns_make_k(const lr_userns_t *ns, int which, uint32_t id) {
  if (id == LR_NO_ID) return LR_NO_ID;
  if (!ns) return id;
  uint32_t n;
  const lr_idext_t *m = map_of(ns, which, &n);
  for (uint32_t i = 0; i < n; i++)
    if (id >= m[i].first && id - m[i].first < m[i].count) return m[i].lower + (id - m[i].first);
  return LR_NO_ID;
}

int lr_userns_mapped(const lr_userns_t *ns, int which) {
  uint32_t n;
  return !ns || map_of(ns, which, &n) != NULL;
}

int lr_userns_may_setgroups(const lr_userns_t *ns) {
  if (!ns) return 1;
  pthread_mutex_lock(&g_state);
  int ok = lr_userns_mapped(ns, LR_UNS_GID) && ns->setgroups_allowed;
  pthread_mutex_unlock(&g_state);
  return ok;
}

int lr_userns_is_ancestor(const lr_userns_t *a, const lr_userns_t *b) {
  for (const lr_userns_t *p = b;; p = p->parent) {
    if (p == a) return 1;
    if (!p) return 0;
  }
}

char *lr_userns_show_map(const lr_userns_t *ns, int which, const lr_userns_t *reader) {
  static const lr_idext_t whole = {0, 0, 4294967295u}; /* 最外面那一层的表 */
  const lr_userns_t *lower_ns = reader;
  if (lower_ns == ns && ns) lower_ns = ns->parent; /* 读的就在这一层里：第二列照上一层翻 */
  uint32_t n = 1;
  const lr_idext_t *m = ns ? map_of(ns, which, &n) : &whole;
  char *out = malloc((size_t)n * 34 + 1);
  if (!out) return NULL;
  size_t w = 0;
  out[0] = 0;
  for (uint32_t i = 0; i < n; i++) {
    uint32_t lower = lr_userns_from_k(lower_ns, which, m[i].lower);
    w += (size_t)snprintf(out + w, 35, "%10u %10u %10u\n", m[i].first, lower, m[i].count);
  }
  return out;
}

const char *lr_userns_show_setgroups(const lr_userns_t *ns) {
  int a = 1;
  if (ns) {
    pthread_mutex_lock(&g_state);
    a = ns->setgroups_allowed;
    pthread_mutex_unlock(&g_state);
  }
  return a ? "allow\n" : "deny\n";
}

static int sp(char ch) { return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f' || ch == '\r'; }
static const char *skip(const char *p) {
  while (sp(*p)) p++;
  return p;
}

long lr_userns_write_setgroups(lr_userns_t *ns, const char *buf, size_t n, long long off) {
  char k[8];
  if (off != 0 || n >= sizeof k) return -EINVAL;
  memcpy(k, buf, n);
  k[n] = 0;
  const char *p = k;
  int allow;
  if (!strncmp(p, "allow", 5)) allow = 1, p += 5;
  else if (!strncmp(p, "deny", 4)) allow = 0, p += 4;
  else return -EINVAL;
  if (*skip(p)) return -EINVAL;
  long rc = (long)n;
  pthread_mutex_lock(&g_state);
  if (allow) {
    if (ns && !ns->setgroups_allowed) rc = -EPERM; /* deny 过的不许再 allow */
  } else if (!ns || lr_userns_mapped(ns, LR_UNS_GID)) {
    rc = -EPERM; /* gid_map 写过了（最外面那一层一直算写过）就不许 deny */
  } else {
    ns->setgroups_allowed = 0;
  }
  pthread_mutex_unlock(&g_state);
  return rc;
}

/* 内核的 simple_strtoul（十进制；不跳前面的空白；溢出了就截断）*/
static uint32_t num(const char **pp) {
  const char *p = *pp;
  unsigned long long v = 0;
  while (*p >= '0' && *p <= '9') v = v * 10 + (unsigned)(*p++ - '0');
  *pp = p;
  return (uint32_t)v;
}

long lr_userns_parse_map(const char *buf, size_t n, lr_idext_t *out, size_t cap) {
  char *k = malloc(n + 1);
  if (!k) return -ENOMEM;
  memcpy(k, buf, n);
  k[n] = 0;
  long nr = 0, rc = -EINVAL;
  char *next = NULL;
  for (char *line = k; line; line = next) {
    next = strchr(line, '\n');
    if (next) {
      *next++ = 0;
      if (!*next) next = NULL;
    }
    const char *p = skip(line);
    lr_idext_t e;
    e.first = num(&p);
    if (!sp(*p)) goto out;
    p = skip(p);
    e.lower = num(&p);
    if (!sp(*p)) goto out;
    p = skip(p);
    e.count = num(&p);
    if (*p && !sp(*p)) goto out;
    if (*skip(p)) goto out; /* 行尾不许有别的 */
    if (e.first == LR_NO_ID || e.lower == LR_NO_ID) goto out;
    if ((uint32_t)(e.first + e.count) <= e.first || (uint32_t)(e.lower + e.count) <= e.lower) goto out; /* 个数是 0、绕回 */
    for (long i = 0; i < nr; i++) { /* 跟前面的哪一行重叠（上下两边各看） */
      const lr_idext_t *q = &out[i];
      if (q->first <= e.first + e.count - 1 && q->first + q->count - 1 >= e.first) goto out;
      if (q->lower <= e.lower + e.count - 1 && q->lower + q->count - 1 >= e.lower) goto out;
    }
    if ((size_t)nr + 1 == LR_IDMAP_MAX && next) goto out;
    if ((size_t)nr >= cap) goto out;
    out[nr++] = e;
  }
  rc = nr ? nr : -EINVAL;
out:
  free(k);
  return rc;
}

long lr_userns_install_map(lr_userns_t *ns, int which, const lr_idext_t *ext, size_t n) {
  lr_idext_t *m = malloc(n * sizeof *m);
  if (!m) return -ENOMEM;
  for (size_t i = 0; i < n; i++) {
    m[i] = ext[i];
    if (!ns->parent) continue; /* 上一层是最外面那一层：数就是那个数 */
    /* 上一层的 [lower, lower+count) 得整段落在上一层的某一行里（内核 map_id_range_down） */
    uint32_t pn;
    const lr_idext_t *pm = map_of(ns->parent, which, &pn);
    uint32_t k = LR_NO_ID, last = ext[i].lower + ext[i].count - 1;
    for (uint32_t j = 0; j < pn && k == LR_NO_ID; j++) {
      uint32_t hi = pm[j].first + pm[j].count - 1;
      if (ext[i].lower >= pm[j].first && ext[i].lower <= hi && last >= pm[j].first && last <= hi) k = pm[j].lower + (ext[i].lower - pm[j].first);
    }
    if (k == LR_NO_ID) {
      free(m);
      return -EPERM;
    }
    m[i].lower = k;
  }
  pthread_mutex_lock(&g_state);
  long rc = 0;
  if (ns->map[which]) {
    rc = -EPERM; /* 只许写一次 */
  } else {
    ns->nmap[which] = (uint32_t)n;
    __atomic_store_n(&ns->map[which], m, __ATOMIC_RELEASE);
    m = NULL;
  }
  pthread_mutex_unlock(&g_state);
  free(m);
  return rc;
}

/* ── 别的命名空间 ─────────────────────────────────────────────────────── */
void (*lr_nsobj_on_free)(lr_nsobj_t *ns);
void (*lr_nsobj_net_gone)(lr_nsobj_t *ns);

lr_nsobj_t *lr_nsobj_new(int type, lr_userns_t *owner, const lr_nsobj_t *from) {
  lr_nsobj_t *ns = calloc(1, sizeof *ns);
  if (!ns) return NULL;
  ns->refs = 1;
  ns->type = type;
  ns->owner = lr_userns_ref(owner);
  if (from) {
    memcpy(ns->nodename, from->nodename, sizeof ns->nodename);
    memcpy(ns->domainname, from->domainname, sizeof ns->domainname);
    ns->toff[0] = from->toff[0], ns->toff[1] = from->toff[1]; /* time：内核 clone_time_ns 抄偏移 */
  }
  pthread_mutex_lock(&g_state);
  ns->serial = ++g_serial;
  pthread_mutex_unlock(&g_state);
  return ns;
}

lr_nsobj_t *lr_nsobj_ref(lr_nsobj_t *ns) {
  if (ns) __atomic_add_fetch(&ns->refs, 1, __ATOMIC_ACQ_REL);
  return ns;
}

void lr_nsobj_unref(lr_nsobj_t *ns) {
  if (!ns || __atomic_sub_fetch(&ns->refs, 1, __ATOMIC_ACQ_REL) > 0) return;
  if (lr_nsobj_on_free) lr_nsobj_on_free(ns);
  if (ns->type == LR_NS_NET && lr_nsobj_net_gone) lr_nsobj_net_gone(ns);
  if (ns->free_priv) ns->free_priv(ns->priv);
  lr_userns_unref(ns->owner);
  lr_nsobj_unref(ns->pparent);
  free(ns->cgroot);
  free(ns->phfile);
  free(ns->phlink);
  free(ns);
}

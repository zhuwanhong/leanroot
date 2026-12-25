#include "path.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ── 小工具 ─────────────────────────────────────────────────────────── */

static char *dupstr(const char *s) {
  size_t n = strlen(s);
  char *p = malloc(n + 1);
  if (p) memcpy(p, s, n + 1);
  return p;
}

/* 把 a、b 拼起来（b 开头的 '/' 剥掉），结果 malloc。 */
static char *join(const char *a, const char *b) {
  size_t la = strlen(a), lb = strlen(b);
  while (lb > 0 && b[0] == '/') { b++; lb--; }
  if (lb == 0) return la == 0 ? dupstr("/") : dupstr(a);
  char *p = malloc(la + lb + 2);
  if (!p) return NULL;
  memcpy(p, a, la);
  if (la == 0 || a[la - 1] != '/') p[la++] = '/';
  memcpy(p + la, b, lb + 1);
  return p;
}

/* s 以 pre 开头（pre 是目录时算上那个 '/'）吗？ */
static int has_prefix(const char *s, const char *pre, size_t pre_len) {
  if (pre_len == 0) return 1;
  if (strncmp(s, pre, pre_len) != 0) return 0;
  return s[pre_len] == '\0' || s[pre_len] == '/' || pre[pre_len - 1] == '/';
}

static int is_root(const char *p) { return p[0] == '/' && p[1] == '\0'; }

/* ── I/O ────────────────────────────────────────────────────────────── */

static int io_lstat(const char *path, struct stat *st) { return lstat(path, st); }
static ssize_t io_readlink(const char *path, char *buf, size_t n) { return readlink(path, buf, n); }

const lr_pathio_t lr_pathio_real = { io_lstat, io_readlink };

/* ── 翻译 ───────────────────────────────────────────────────────────── */

long (*lr_path_pid_v2h)(const void *view, long v);
long (*lr_path_pid_h2v)(const void *view, long h);

static const char *digits(const char *s, long *out);
/* 「/<号>[/task/<号>][/…]」里的号照 f 换。不是这个样子的原样拼 */
static char *join_pids(const char *base, const char *rest, const void *view, long (*f)(const void *, long)) {
  long a = 0, b = 0;
  const char *p = rest[0] == '/' ? digits(rest + 1, &a) : NULL;
  if (!f || !p || (*p && *p != '/')) return join(base, rest);
  const char *q = NULL;
  if (!strncmp(p, "/task/", 6) && (q = digits(p + 6, &b)) && (*q == 0 || *q == '/')) {
    char mid[64];
    snprintf(mid, sizeof mid, "/%ld/task/%ld", f(view, a), f(view, b));
    char *head = join(base, mid);
    char *out = head ? join(head, q) : NULL;
    free(head);
    return out;
  }
  char mid[32];
  snprintf(mid, sizeof mid, "/%ld", f(view, a));
  char *head = join(base, mid);
  char *out = head ? join(head, p) : NULL;
  free(head);
  return out;
}

char *lr_guest_to_host(const lr_pathcfg_t *cfg, const char *guest) {
  if (lr_in_l2s(cfg, guest)) return dupstr(guest);
  /* 最长 guest 前缀的绑定优先（App 实测钉下的规则）。 */
  lr_binding_t *best = NULL;
  for (size_t i = 0; i < cfg->nbind; i++) {
    lr_binding_t *b = &cfg->binds[i];
    /* 一样长的，后加的赢：同一个挂载点挂了两层（mount 模拟、pivot_root），上面那层盖住下面那层 */
    if (has_prefix(guest, b->guest, b->guest_len)) {
      if (!best || b->guest_len >= best->guest_len) best = b;
    }
  }
  if (best && best->pidview) return join_pids(best->host, guest + best->guest_len, best->pidview, lr_path_pid_v2h);
  if (best) return join(best->host, guest + best->guest_len);
  if (is_root(cfg->rootfs)) return dupstr(guest);
  return join(cfg->rootfs, guest);
}

char *(*lr_path_dir_pref)(pid_t pid, int fd);

static int is_rootfs_internal(const lr_pathcfg_t *cfg, const lr_binding_t *b) {
  return !is_root(cfg->rootfs) && has_prefix(b->host, cfg->rootfs, cfg->rootfs_len);
}

int lr_pathcfg_has_host_alias(const lr_pathcfg_t *cfg) {
  if (!cfg || cfg->nbind < 2) return 0;
  for (size_t i = 0; i < cfg->nbind; i++) {
    const lr_binding_t *a = &cfg->binds[i];
    if (a->guest_len <= 1 || is_rootfs_internal(cfg, a)) continue;
    for (size_t j = i + 1; j < cfg->nbind; j++) {
      const lr_binding_t *b = &cfg->binds[j];
      if (b->guest_len <= 1 || is_rootfs_internal(cfg, b)) continue;
      if (strcmp(a->guest, b->guest) == 0) continue;
      if (has_prefix(a->host, b->host, b->host_len) ||
          has_prefix(b->host, a->host, a->host_len))
        return 1;
    }
  }
  return 0;
}

int lr_pathcfg_guest_in_host_alias(const lr_pathcfg_t *cfg, const char *guest) {
  if (!cfg || !guest || guest[0] != '/' || cfg->nbind < 2) return 0;
  const lr_binding_t *best = NULL;
  for (size_t i = 0; i < cfg->nbind; i++) {
    const lr_binding_t *b = &cfg->binds[i];
    if (has_prefix(guest, b->guest, b->guest_len)) {
      if (!best || b->guest_len >= best->guest_len) best = b;
    }
  }
  if (!best || best->guest_len <= 1 || is_rootfs_internal(cfg, best)) return 0;
  for (size_t i = 0; i < cfg->nbind; i++) {
    const lr_binding_t *b = &cfg->binds[i];
    if (b == best || b->guest_len <= 1 || is_rootfs_internal(cfg, b)) continue;
    if (strcmp(best->guest, b->guest) == 0) continue;
    if (has_prefix(best->host, b->host, b->host_len) ||
        has_prefix(b->host, best->host, best->host_len))
      return 1;
  }
  return 0;
}

/* 绑定和 rootfs 里，宿主前缀最长的那个赢；给了 pref_guest 时，优先用同时匹配 pref_guest 和实时 host 的绑定前缀。
   绑定的宿主是 rootfs 的上级目录时（pivot_root 的 put_old 把旧根挂成一个绑定）才会跟 rootfs 两个都匹配上 —— 那时更具体的 rootfs 才是对的。 */
static char *h2g_one(const lr_pathcfg_t *cfg, const char *host, const char *pref_guest, int *matched) {
  int in_rootfs = !is_root(cfg->rootfs) && has_prefix(host, cfg->rootfs, cfg->rootfs_len);
  if (pref_guest && pref_guest[0] == '/') {
    lr_binding_t *pref_best = NULL;
    for (size_t i = 0; i < cfg->nbind; i++) {
      lr_binding_t *b = &cfg->binds[i];
      if (b->guest_len <= 1 || is_rootfs_internal(cfg, b)) continue;
      if (!has_prefix(pref_guest, b->guest, b->guest_len)) continue;
      if (!has_prefix(host, b->host, b->host_len)) continue;
      if (!pref_best || b->guest_len > pref_best->guest_len ||
          (b->guest_len == pref_best->guest_len && (b->pidview || !pref_best->pidview))) {
        pref_best = b;
      }
    }
    if (pref_best && !(in_rootfs && cfg->rootfs_len > pref_best->host_len)) {
      *matched = 1;
      if (pref_best->pidview) return join_pids(pref_best->guest, host + pref_best->host_len, pref_best->pidview, lr_path_pid_h2v);
      return join(pref_best->guest, host + pref_best->host_len);
    }
  }
  lr_binding_t *best = NULL;
  for (size_t i = 0; i < cfg->nbind; i++) {
    lr_binding_t *b = &cfg->binds[i];
    /* 若绑定源本身就在 rootfs 内（例如 -b <rootfs>/tmp:/dev/shm），反翻译时
       应优先还原为 rootfs 下的主路径（/tmp/…），否则 getcwd 在 /tmp 下会报成
       /dev/shm/… 导致 toybox tar 的 xabspath 走丢崩溃。 */
    if (is_rootfs_internal(cfg, b))
      continue;
    if (has_prefix(host, b->host, b->host_len)) {
      /* 一样长的：pid 命名空间里挂的那个 proc 赢（它跟最外面那个 /proc 的宿主路径一样） */
      if (!best || b->host_len > best->host_len || (b->host_len == best->host_len && b->pidview)) best = b;
    }
  }
  if (best && !(in_rootfs && cfg->rootfs_len > best->host_len)) {
    *matched = 1;
    if (best->pidview) return join_pids(best->guest, host + best->host_len, best->pidview, lr_path_pid_h2v);
    return join(best->guest, host + best->host_len);
  }
  if (in_rootfs) {
    *matched = 1;
    return join("/", host + cfg->rootfs_len);
  }
  *matched = is_root(cfg->rootfs);
  return NULL;
}

char *lr_host_to_guest_pref(const lr_pathcfg_t *cfg, const char *host, const char *pref_guest, int *matched) {
  int m = 0;
  char *r = h2g_one(cfg, host, pref_guest, &m);
  /* 安卓上 /data/user/0 是指向 /data/data 的符号链接：内核的 getcwd / /proc/pid/cwd
     可能报 /data/data/<pkg>/…，而 filesDir 是 /data/user/0/<pkg>/…。 */
  if (!r && strncmp(host, "/data/data/", 11) == 0) {
    char *alt = join("/data/user/0", host + 11);
    if (alt) {
      int m2 = 0;
      r = h2g_one(cfg, alt, pref_guest, &m2);
      if (r) m = m2;
      free(alt);
    }
  }
  if (matched) *matched = m;
  return r ? r : dupstr(host);
}

char *lr_host_to_guest_m(const lr_pathcfg_t *cfg, const char *host, int *matched) {
  return lr_host_to_guest_pref(cfg, host, NULL, matched);
}

char *lr_host_to_guest(const lr_pathcfg_t *cfg, const char *host) {
  return lr_host_to_guest_m(cfg, host, NULL);
}

int lr_in_l2s(const lr_pathcfg_t *cfg, const char *host) {
  return cfg->l2s_len > 0 && has_prefix(host, cfg->l2s, cfg->l2s_len);
}

/* 读一串十进制数字（至少一位、不带符号），停在第一个非数字上。溢出算读不出。 */
static const char *digits(const char *s, long *out) {
  long v = 0;
  const char *p = s;
  for (; *p >= '0' && *p <= '9'; p++) {
    if (v > (0x7fffffffL - (*p - '0')) / 10) return NULL;
    v = v * 10 + (*p - '0');
  }
  if (p == s) return NULL;
  *out = v;
  return p;
}

/* ── 逐段解析符号链接 ───────────────────────────────────────────────── */
/*
 * 按 POSIX namei 语义逐段走，符号链接的目标按客体语义处理 —— 相对的接在链接所在目录后面，
 * 绝对的清空已走过的段从根重新走。解析只是为了让内核在**正确的宿主路径**上做它本来
 * 要做的事，所以哪一段 lstat 失败（ENOENT、EACCES……）就把当前累积的
 * 路径翻译出来返回，错误由真内核去报。
 *
 * 快路径：整条路径翻译后直接 lstat，**成功**且不是符号链接就立刻返回
 * （大多数系统调用只走这一下）。失败不能直接返回 —— 中间段可能是符号
 * 链接，整条路径才 lstat 失败。
 */
#define MAX_LINKS 40

/* 段栈：**按需增长**。原来是定长 `char *p[256]`，超了 `push_parts` / `walk` 返回 NULL ——
   而上层（`xlate_path`）把 NULL 当「翻译不了、原样放行」，于是一条 256 段以上的客体绝对路径（`/`+几百个 `./`+宿主路径，
   都在内核 PATH_MAX 之内）没被翻译就交给内核，leanroot 不 chroot、客体 `/` 就是宿主 `/`，读写就落到 rootfs 外面。
   增长之后这个 256 的坎没了；真超出（malloc 失败）照旧返回 NULL，而 NULL 现在一律 fail-closed（见 `syscalls.c` 的 `xlate_path`）。 */
typedef struct {
  char **p;
  int n, cap;
} parts_t;

static void parts_free(parts_t *s) {
  for (int i = 0; i < s->n; i++) free(s->p[i]);
  free(s->p);
  s->p = NULL;
  s->n = s->cap = 0;
}

/* 把 seg（已 malloc，接管所有权）压进 s；数组按需翻倍。放不下（malloc 失败）返回 0，seg 原样留给调用方处置。 */
static int parts_add(parts_t *s, char *seg) {
  if (s->n >= s->cap) {
    int nc = s->cap ? s->cap * 2 : 16;
    char **np = realloc(s->p, (size_t)nc * sizeof(char *));
    if (!np) return 0;
    s->p = np;
    s->cap = nc;
  }
  s->p[s->n++] = seg;
  return 1;
}

/* 把 path 切成段压进 s（开头的 '/' 不算段）。**倒序存**：先弹的是第一段。失败返回 0（s 保持不变）。 */
static int push_parts(parts_t *s, const char *path) {
  parts_t fwd = {0};
  const char *q = path;
  while (*q) {
    while (*q == '/') q++;
    if (!*q) break;
    const char *e = q;
    while (*e && *e != '/') e++;
    size_t l = (size_t)(e - q);
    char *seg = malloc(l + 1);
    if (!seg || !parts_add(&fwd, seg)) { free(seg); parts_free(&fwd); return 0; }
    memcpy(seg, q, l);
    seg[l] = '\0';
    q = e;
  }
  for (int i = fwd.n - 1; i >= 0; i--) {
    if (!parts_add(s, fwd.p[i])) { parts_free(&fwd); return 0; }
    fwd.p[i] = NULL;
  }
  parts_free(&fwd);
  return 1;
}

/* 从段栈拼回客体路径。 */
static char *join_parts(const parts_t *s) {
  size_t len = 1;
  for (int i = 0; i < s->n; i++) len += strlen(s->p[i]) + 1;
  char *out = malloc(len + 1);
  if (!out) return NULL;
  char *w = out;
  if (!s->n) *w++ = '/';
  for (int i = 0; i < s->n; i++) {
    *w++ = '/';
    size_t l = strlen(s->p[i]);
    memcpy(w, s->p[i], l);
    w += l;
  }
  *w = '\0';
  return out;
}

/* 把 target 切成段压到 todo 栈顶。tmp 里已经倒序存（先弹第一段），直接搬。 */
static int push_todo(parts_t *todo, const char *target) {
  parts_t tmp = {0};
  if (!push_parts(&tmp, target)) { parts_free(&tmp); return 0; }
  for (int i = 0; i < tmp.n; i++) {
    if (!parts_add(todo, tmp.p[i])) { parts_free(&tmp); return 0; }
    tmp.p[i] = NULL;
  }
  parts_free(&tmp);
  return 1;
}

/* ── /proc/self 底下那三样「指到目录的魔术链接」────────────
 *
 * /proc/self、/proc/thread-self 底下的东西原来**整段字面**交给内核（见 walk 里那段注释：在 tracer 这边追，self 会变成
 * tracer 自己）。可其中三样是指到**目录**的魔术链接 —— root、cwd、fd/<n>（task/<tid>/ 底下也各有一份）—— 字面交过去，
 * 内核是按**宿主**去解的：
 *   · `/proc/self/root` 就是宿主的真根。客体里 `cat /proc/self/root/<宿主路径>/…` 直接读写 rootfs 外面的宿主文件；`cd /proc/self/root` 之后相对路径也一样。
 *     Maps it back to guest root;
 *   · `/proc/self/cwd/<名字>`、`/proc/self/fd/<n>/<名字>`：魔术链接本身落在客体里（当前目录、开着的目录），
 *     可**后面那几段**里的符号链接由内核按宿主语义解 —— 一个指到 `/` 的链接就出去了。
 * 所以：root 一律当成「指到客体的根」；cwd、fd/<n> 后面**还有段**的时候，在 tracer 这边把它换成那个目录的客体路径
 * 再接着走（要知道是替哪个 tracee 解的：`lr_path_set_tracee`）；换不出来（不知道是谁、指到客体外面、不是个路径）就不解。
 * 它们是**最后一段**的时候照旧字面：内核在 tracee 那边打开的就是它已经开着的东西，没有新的东西被够到。
 */
static pid_t g_tracee;
void lr_path_set_tracee(pid_t tid) { g_tracee = tid; }

static int all_digits(const char *s) {
  if (!*s) return 0;
  for (; *s; s++) if (*s < '0' || *s > '9') return 0;
  return 1;
}

/* 已走过的段是不是在 /proc/self（或 thread-self）底下。是的话 *base 填「那三样」该出现的下标（跳过 task/<tid>），
   *tid 填 task/<tid> 里那个号（没有就是 0）。 */
static int under_proc_self(const parts_t *done, int *base, long *tid) {
  if (done->n < 2 || strcmp(done->p[0], "proc") != 0) return 0;
  if (strcmp(done->p[1], "self") != 0 && strcmp(done->p[1], "thread-self") != 0) return 0;
  *base = 2;
  *tid = 0;
  if (done->n >= 4 && strcmp(done->p[2], "task") == 0 && all_digits(done->p[3])) {
    long v;
    if (!digits(done->p[3], &v)) return 0;
    *tid = v;
    *base = 4;
  }
  return 1;
}

/* /proc/<数字>/cwd、/proc/<数字>/fd/<n>（task/<tid>/ 底下的也算）—— 刚走完的这一段正好是它。是的话 *who 填那个号、
   *fdseg 填 fd 的那一段（cwd 是 NULL）。只在它**后面还有段**的时候用：这两样 readlink 出来的是**宿主**路径，
   照普通符号链接走会被当成客体的绝对路径、落到 `<rootfs><rootfs>/…`（不存在）—— `/proc/<自己的 pid>/cwd/名字`、
   `/proc/<pid>/fd/<n>/名字` 原来一律 ENOENT（self 那一种早就对）。不出去：换回来的是那个目录的**客体**路径，换不回来就不解。 */
static int proc_pid_dirlink(const parts_t *done, long *who, const char **fdseg) {
  if (done->n < 3 || strcmp(done->p[0], "proc") != 0 || !all_digits(done->p[1])) return 0;
  long pid;
  if (!digits(done->p[1], &pid) || pid <= 0) return 0;
  int base = 2;
  if (done->n >= 5 && strcmp(done->p[2], "task") == 0 && all_digits(done->p[3])) {
    if (!digits(done->p[3], &pid) || pid <= 0) return 0;
    base = 4;
  }
  *who = pid;
  *fdseg = NULL;
  if (done->n == base + 1 && strcmp(done->p[base], "cwd") == 0) return 1;
  if (done->n == base + 2 && strcmp(done->p[base], "fd") == 0 && all_digits(done->p[base + 1])) {
    *fdseg = done->p[base + 1];
    return 1;
  }
  return 0;
}

/* 把 done 整个换成 guest 这条（规范的客体绝对路径）的各段，正序。失败返回 0。 */
static int set_done(parts_t *done, const char *guest) {
  parts_t rev = {0};
  if (!push_parts(&rev, guest)) { parts_free(&rev); return 0; }
  parts_free(done);
  for (int i = rev.n - 1; i >= 0; i--) {
    if (!parts_add(done, rev.p[i])) { parts_free(&rev); return 0; }
    rev.p[i] = NULL;
  }
  parts_free(&rev);
  return 1;
}

/* 把 done 截到只剩前 n 段。 */
static void parts_trunc(parts_t *s, int n) {
  while (s->n > n) free(s->p[--s->n]);
}

/* 逐段走完，返回规范的 guest 路径（"." ".." 消掉、符号链接按 guest 语义追完）。
   flags 是 LR_W_*（path.h）。base 不是 NULL 时从它（规范的客体绝对路径）起走，它那几段是「地板」：
   LR_W_BENEATH 下往上爬过地板、绝对的符号链接、魔术链接一律失败（EXDEV）；LR_W_IN_ROOT 下 ".." 停在地板上、
   绝对的符号链接从地板重新走。失败返回 NULL，*err（可以是 NULL）填 -errno：-EXDEV / -ELOOP 是「照规矩该失败」，
   别的（-ENOMEM、-ENOENT）是解不出来。 */
static char *walk(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int flags, const char *base, int *err) {
  parts_t done = {0}, todo = {0};
  int e_ = -ENOMEM;
  const int nofollow_last = (flags & LR_W_NOFOLLOW_LAST) != 0;
  const int confined = (flags & (LR_W_BENEATH | LR_W_IN_ROOT)) != 0;
  int floor = 0;
  if (base) {
    if (!set_done(&done, base)) goto fail;
    if (confined) floor = done.n; /* 只带 NO_SYMLINKS 的不设地板：".." 照常往上走 */
  }
  if (!push_parts(&todo, guest)) goto fail;
  int links = 0;

  while (todo.n) {
    char *seg = todo.p[--todo.n];
    if (strcmp(seg, ".") == 0) { free(seg); continue; }
    if (strcmp(seg, "..") == 0) {
      free(seg);
      if (done.n > floor) free(done.p[--done.n]);
      else if (flags & LR_W_BENEATH) { e_ = -EXDEV; goto fail; }
      continue;
    }
    if (!parts_add(&done, seg)) { free(seg); goto fail; }
    int last = todo.n == 0;
    int stop_here = last && nofollow_last;
    /* /proc/self、/proc/thread-self 是每个进程视角不同的魔术链接：
       在 tracer 这边追会把 self 展开成 **tracer 自己的 pid**（guest 读
       /proc/self/exe 会拿到 leanroot 的路径）。整段保留字面，让 tracee
       执行 syscall 时内核在它那边展开。 */
    int ps_base = 0;
    long ps_tid = 0;
    int is_proc_self = under_proc_self(&done, &ps_base, &ps_tid);
    int magic_last = 0;
    if (is_proc_self) {
      /* 那三样（上面那段注释）。当前这一段就是它们中的一个时才管。 */
      int is_root = done.n == ps_base + 1 && strcmp(done.p[ps_base], "root") == 0;
      int is_cwd = done.n == ps_base + 1 && strcmp(done.p[ps_base], "cwd") == 0;
      int is_fd = done.n == ps_base + 2 && strcmp(done.p[ps_base], "fd") == 0 && all_digits(done.p[ps_base + 1]);
      if (confined && ((is_root && !stop_here) || ((is_cwd || is_fd) && !last))) { e_ = -EXDEV; goto fail; } /* 魔术链接跳出去了 */
      if (is_root && !stop_here) {
        parts_free(&done); /* 指到客体的根：从根接着走 */
        continue;
      }
      if ((is_cwd || is_fd) && !last) {
        pid_t who = ps_tid > 0 ? (pid_t)ps_tid : g_tracee;
        char link[96], target[4096];
        e_ = -ENOENT;
        if (who <= 0) goto fail;
        if (is_cwd) snprintf(link, sizeof link, "/proc/%d/cwd", (int)who);
        else snprintf(link, sizeof link, "/proc/%d/fd/%s", (int)who, done.p[ps_base + 1]);
        ssize_t n = io->readlink(link, target, sizeof(target) - 1);
        if (n <= 0 || target[0] != '/') goto fail;
        target[n] = '\0';
        int matched = 0;
        char *pref = NULL;
        if (lr_path_dir_pref) {
          if (!is_fd) pref = lr_path_dir_pref(who, -1);
          else {
            long fv = 0;
            if (digits(done.p[ps_base + 1], &fv)) pref = lr_path_dir_pref(who, (int)fv);
          }
        }
        char *tg = lr_host_to_guest_pref(cfg, target, pref, &matched);
        free(pref);
        if (!tg || !matched || tg[0] != '/' || !set_done(&done, tg)) {
          free(tg);
          goto fail;
        }
        free(tg);
        e_ = -ENOMEM;
        continue;
      }
    } else {
      /* /proc/<数字 pid>/cwd、fd/<n>：后面还有段时跟上面 self 那一种同一个办法（proc_pid_dirlink 上面那段注释）；
         它就是最后一段时留字面（magic_last）—— 内核跟这种链接去的就是那个进程开着的东西，readlink 出来的字照普通链接走反而错 */
      long who = 0;
      const char *fdseg = NULL;
      if (proc_pid_dirlink(&done, &who, &fdseg)) {
        if (last) {
          magic_last = 1;
        } else {
          if (confined) { e_ = -EXDEV; goto fail; }
          char link[96], target[4096];
          if (fdseg) snprintf(link, sizeof link, "/proc/%ld/fd/%s", who, fdseg);
          else snprintf(link, sizeof link, "/proc/%ld/cwd", who);
          ssize_t n = io->readlink(link, target, sizeof(target) - 1);
          if (n > 0 && target[0] == '/') {
            target[n] = '\0';
            int matched = 0;
            char *pref = NULL;
            if (lr_path_dir_pref) {
              if (!fdseg) pref = lr_path_dir_pref((pid_t)who, -1);
              else {
                long fv = 0;
                if (digits(fdseg, &fv)) pref = lr_path_dir_pref((pid_t)who, (int)fv);
              }
            }
            char *tg = lr_host_to_guest_pref(cfg, target, pref, &matched);
            free(pref);
            int okd = tg && matched && tg[0] == '/' && set_done(&done, tg);
            free(tg);
            if (!okd) { e_ = -ENOENT; goto fail; }
            continue;
          }
          /* 读不出来（没有这个进程、看不了）、不是个路径（管道、socket）：照普通的一段往下走，内核去报它该报的 */
        }
      }
    }

    char *g = join_parts(&done);
    if (!g) goto fail;
    char *h = lr_guest_to_host(cfg, g);
    free(g);
    if (!h) goto fail;

    if (!stop_here && !is_proc_self && !magic_last) {
      struct stat s2;
      if (io->lstat(h, &s2) == 0 && S_ISLNK(s2.st_mode)) {
        char target[4096];
        ssize_t n = io->readlink(h, target, sizeof(target) - 1);
        free(h);
        if (n < 0) { e_ = -ENOENT; goto fail; }
        target[n] = '\0';
        if (flags & (LR_W_BENEATH | LR_W_IN_ROOT | LR_W_NO_SYMLINKS | LR_W_STOP_AT_L2S)) {
          /* 最后一段是指进 l2s 仓库的链接（-l 的硬链接、写时复制的共享文件）：客体眼里它是普通文件，不算符号链接 ——
             停在它上面，调用方把宿主路径交给内核、由内核跟过去（仓库按同一个绝对路径在宿主上）。 */
          if (last && target[0] == '/' && lr_in_l2s(cfg, target)) break;
          if (flags & LR_W_NO_SYMLINKS) { e_ = -ELOOP; goto fail; }
          if (target[0] == '/' && (flags & LR_W_BENEATH)) { e_ = -EXDEV; goto fail; }
        }
        if (++links > MAX_LINKS) { e_ = -ELOOP; goto fail; }
        free(done.p[--done.n]);
        if (target[0] == '/') parts_trunc(&done, floor); /* 绝对链接：从根（IN_ROOT：从地板）重新走 */
        if (!push_todo(&todo, target)) goto fail;
        continue;
      }
    }
    /* 走到这儿：这一格不是链接（或者最后一格不许追）。中间段不是目录的
       ENOTDIR、lstat 的 ENOENT / EACCES 都交给内核按这个路径报。 */
    free(h);
  }

  {
    char *out = join_parts(&done);
    parts_free(&done);
    parts_free(&todo);
    if (!out && err) *err = -ENOMEM;
    return out;
  }
fail:
  parts_free(&done);
  parts_free(&todo);
  if (err) *err = e_;
  return NULL;
}

char *lr_resolve(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest,
                 int nofollow_last) {
  /* ★ 这里原来有一条快路径：整条翻译后直接 lstat，成功且不是链接就用它。它是错的——
     那一下 lstat 是**内核按宿主语义**解的中间各段：客体里一个指到 `/` 的链接（`ln -s / x`），`x/<宿主上的任何路径>` 在宿主上
     真的存在，lstat 成功，于是这条路径原样交给内核，读写的是 rootfs 外面。绝对链接指到 `/run`、`/var` 这类宿主上也有的目录时
     则是悄悄读错文件。「逐段走」才是按客体语义解的那一条；每一段一次 lstat，跟一次 ptrace 停顿比不算什么。 */
  char *out = walk(cfg, io, guest, nofollow_last ? LR_W_NOFOLLOW_LAST : 0, NULL, NULL);
  if (!out) return NULL;
  char *resolved = lr_guest_to_host(cfg, out);
  free(out);
  return resolved;
}

char *lr_resolve_name(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int nofollow_last) {
  char *out = walk(cfg, io, guest, (nofollow_last ? LR_W_NOFOLLOW_LAST : 0) | LR_W_STOP_AT_L2S, NULL, NULL);
  if (!out) return NULL;
  char *resolved = lr_guest_to_host(cfg, out);
  free(out);
  return resolved;
}

char *lr_canon(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int nofollow_last) {
  return walk(cfg, io, guest, nofollow_last ? LR_W_NOFOLLOW_LAST : 0, NULL, NULL);
}

char *lr_canon_name(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int nofollow_last) {
  return walk(cfg, io, guest, (nofollow_last ? LR_W_NOFOLLOW_LAST : 0) | LR_W_STOP_AT_L2S, NULL, NULL);
}

char *lr_canon_at(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *base, const char *path, int flags, int *err) {
  if (err) *err = 0;
  if (!base || base[0] != '/') { if (err) *err = -ENOENT; return NULL; }
  /* 绝对路径：BENEATH 下本身就是「出去了」；IN_ROOT 下当成从起点算（walk 里地板就是起点，开头的 / 不算段） */
  if (path[0] == '/' && (flags & LR_W_BENEATH)) { if (err) *err = -EXDEV; return NULL; }
  if (path[0] == '/' && !(flags & LR_W_IN_ROOT)) return walk(cfg, io, path, flags, NULL, err);
  return walk(cfg, io, path, flags, base, err);
}

/* path.c 的单元测试：内存假文件树，验路径翻译和符号链接解析的全部语义。
 *
 * 判据来源是 Linux 的 namei 语义（公开规范）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "path.h"

/* ── 假文件树 ───────────────────────────────────────────────────────── */

typedef struct {
  const char *path;
  char kind; /* 'd' 目录, 'f' 普通文件, 'l' 符号链接 */
  const char *target;
} entry_t;

/* 树：/rf 是 rootfs，/host/w 挂到 /work */
static const entry_t TREE[] = {
    {"/rf", 'd', NULL},
    {"/rf/bin", 'd', NULL},
    {"/rf/bin/sh", 'l', "/bin/busybox"},      /* rootfs 里的绝对链接 */
    {"/rf/bin/busybox", 'f', NULL},
    {"/rf/etc", 'd', NULL},
    {"/rf/etc/init.d", 'd', NULL},
    {"/rf/etc/init.d/rc", 'l', "../conf/rc"}, /* 相对链接 + .. */
    {"/rf/etc/conf", 'd', NULL},
    {"/rf/etc/conf/rc", 'f', NULL},
    {"/rf/conf/rc", 'f', NULL},
    {"/rf/usr", 'd', NULL},
    {"/rf/usr/x", 'f', NULL},
    {"/rf/loop1", 'l', "loop2"},              /* 循环 */
    {"/rf/loop2", 'l', "loop1"},
    {"/host/w", 'd', NULL},
    {"/host/w/a", 'f', NULL},
    {"/host/w/d", 'd', NULL},
    {"/host/w/d/l", 'l', "/usr/x"},           /* 绑定目录里的绝对链接：客体语义 → rootfs */
    {"/l2s", 'd', NULL},
    {"/l2s/0001", 'f', NULL},
    {"/host/w/hard", 'l', "/l2s/0001"},       /* -l 的硬链接：指进 l2s 仓库的链接，客体眼里是普通文件 */
    /* ── 2026-11-11：客体里指到「宿主上也有的绝对路径」的链接 ── */
    {"/rf/hostroot", 'l', "/"},               /* 客体里 `ln -s / hostroot`：客体语义是客体的根，宿主语义是宿主的真根 */
    {"/rf/tohost", 'l', "/host"},             /* 指到 /host：宿主上有这个目录，客体里没有 */
    {"/host", 'd', NULL},
    {"/rf/root", 'd', NULL},
    {"/rf/root/sub", 'd', NULL},
    {"/rf/root/sub/f", 'f', NULL},
    {"/rf/root/out", 'l', "/"},               /* 当前目录里一个指到 / 的链接 */
    /* tracer 这边看得到的 /proc/<tid>/…（tracee 1234 的当前目录、开着的几个描述符）。这些是**宿主**路径 */
    {"/proc/1234/cwd", 'l', "/rf/root"},
    {"/proc/1234/fd/7", 'l', "/host/w/d"},
    {"/proc/1234/fd/8", 'l', "/outside/jail"},
    {"/proc/1234/fd/9", 'l', "pipe:[4242]"},
    {"/proc/5678/cwd", 'l', "/rf/etc"},
};

static const entry_t *find_entry(const char *path) {
  for (size_t i = 0; i < sizeof(TREE) / sizeof(TREE[0]); i++)
    if (strcmp(TREE[i].path, path) == 0) return &TREE[i];
  return NULL;
}

/* ★ 替身照真内核的规矩：`lstat("/a/b/c")` 里 a、b 是符号链接的话**内核会跟过去**，而且按**宿主**的根去解绝对链接
 *   （只有最后一段不跟）。原来这个替身只认「整条路径原样在表里」—— 比真货宽容：lr_resolve 那条快路径（整条翻译后直接
 *   lstat，成功就用）在真内核上会穿过客体里一个指到 `/` 的链接读到 rootfs 外面，在这个替身上却永远「不存在」，于是全绿。
 *   `kernel_path` 把中间各段照宿主语义解完，回最后那个要查的路径（解不出就回 NULL）。 */
static const char *kernel_path(const char *path, char *buf, size_t n) {
  char cur[4096];
  snprintf(cur, sizeof cur, "%s", path);
  for (int hops = 0; hops < 40; hops++) {
    /* 从左到右找第一个「是符号链接的中间段」 */
    int changed = 0;
    for (char *p = cur + 1; (p = strchr(p, '/')) != NULL; p++) {
      *p = '\0';
      const entry_t *e = find_entry(cur);
      *p = '/';
      if (e && e->kind == 'l') {
        char next[4096];
        if (e->target[0] == '/') snprintf(next, sizeof next, "%s%s", strcmp(e->target, "/") == 0 ? "" : e->target, p);
        else {
          *p = '\0';
          char *slash = strrchr(cur, '/');
          size_t dl = slash ? (size_t)(slash - cur) : 0;
          snprintf(next, sizeof next, "%.*s/%s", (int)dl, cur, e->target);
          *p = '/';
          strncat(next, p, sizeof next - strlen(next) - 1);
        }
        snprintf(cur, sizeof cur, "%s", next);
        changed = 1;
        break;
      }
    }
    if (!changed) {
      snprintf(buf, n, "%s", cur);
      return buf;
    }
  }
  return NULL;
}

static int fake_lstat(const char *path0, struct stat *st) {
  char kb[4096];
  const char *path = kernel_path(path0, kb, sizeof kb);
  if (!path) return -1;
  const entry_t *e = find_entry(path);
  if (!e) return -1;
  memset(st, 0, sizeof *st);
  st->st_mode = e->kind == 'd' ? S_IFDIR : e->kind == 'l' ? S_IFLNK : S_IFREG;
  return 0;
}

static ssize_t fake_readlink(const char *path0, char *buf, size_t n) {
  char kb[4096];
  const char *path = kernel_path(path0, kb, sizeof kb);
  if (!path) return -1;
  const entry_t *e = find_entry(path);
  if (!e || e->kind != 'l') return -1;
  size_t l = strlen(e->target);
  if (l >= n) l = n - 1;
  memcpy(buf, e->target, l);
  buf[l] = '\0';
  return (ssize_t)l;
}

static const lr_pathio_t io = { fake_lstat, fake_readlink };

static lr_pathcfg_t cfg;
static char *str(const char *s) { return strdup(s); }

static void setup_cfg(void) {
  cfg.rootfs = str("/rf");
  cfg.rootfs_len = 3;
  cfg.l2s = str("/l2s");
  cfg.l2s_len = 4;
  cfg.binds = calloc(2, sizeof(lr_binding_t));
  cfg.nbind = 2;
  /* 故意把较短的写前面：验证最长前缀优先 */
  cfg.binds[0].host = str("/host/w");
  cfg.binds[0].host_len = 7;
  cfg.binds[0].guest = str("/work");
  cfg.binds[0].guest_len = 5;
  cfg.binds[0].no_deref = 0;
  cfg.binds[1].host = str("/host/w/d");
  cfg.binds[1].host_len = 9;
  cfg.binds[1].guest = str("/work/d");
  cfg.binds[1].guest_len = 7;
  cfg.binds[1].no_deref = 0;
}

static int fails = 0;
static void check(const char *what, const char *got, const char *want) {
  if ((got == NULL) != (want == NULL) || (got && strcmp(got, want) != 0)) {
    printf("✗ %s\n  got  %s\n  want %s\n", what, got ? got : "(null)", want ? want : "(null)");
    fails++;
  } else {
    printf("✓ %s\n", what);
  }
}

static void t_g2h(const char *in, const char *want) {
  char *g = lr_guest_to_host(&cfg, in);
  check(in, g, want);
  free(g);
}
static void t_resolve(const char *in, const char *want, int nofollow) {
  char *g = lr_resolve(&cfg, &io, in, nofollow);
  check(in, g, want);
  free(g);
}
static void t_h2g(const char *in, const char *want) {
  char *g = lr_host_to_guest(&cfg, in);
  check(in, g, want);
  free(g);
}

static char *mock_dir_pref(pid_t pid, int fd) {
  if (pid == 1234 && fd == 7) return strdup("/work/d");
  return NULL;
}

int main(void) {
  setup_cfg();

  /* 纯前缀翻译 */
  t_g2h("/bin/sh", "/rf/bin/sh");
  t_g2h("/", "/rf");
  t_g2h("/work/a", "/host/w/a");
  t_g2h("/work/d/x", "/host/w/d/x"); /* 较长绑定赢 */
  t_g2h("/workday", "/rf/workday");  /* 前缀边界：/work 不许匹配 /workday */

  /* 符号链接解析 */
  t_resolve("/bin/sh", "/rf/bin/busybox", 0);       /* 绝对链接 */
  t_resolve("/etc/init.d/rc", "/rf/etc/conf/rc", 0);    /* 相对链接 + .. */
  t_resolve("/work/d/l", "/rf/usr/x", 0);           /* 绑定里的绝对链接走客体语义 */
  t_resolve("/work/d/../a", "/host/w/a", 0);        /* .. 在客体侧解析 */
  t_resolve("/bin", "/rf/bin", 0);                  /* 快路径 */
  t_resolve("/nonexistent", "/rf/nonexistent", 0);  /* 最后一段 ENOENT 交给内核 */
  t_resolve("/loop1", NULL, 0);                     /* 循环 → ELOOP */
  t_resolve("/bin/sh", "/rf/bin/sh", 1);            /* nofollow：不追最后一段 */

  /* 反向翻译 */
  t_h2g("/rf/bin/busybox", "/bin/busybox");
  t_h2g("/host/w/a", "/work/a");
  t_h2g("/other/thing", "/other/thing"); /* 匹配不上原样返回 */

  /* l2s 判断 */
  check("l2s/0001 在记账目录", lr_in_l2s(&cfg, "/l2s/0001") ? "yes" : "no", "yes");
  check("l2s 本身算", lr_in_l2s(&cfg, "/l2s") ? "yes" : "no", "yes");
  check("l2s-x 不算", lr_in_l2s(&cfg, "/l2s-x") ? "yes" : "no", "no");

  /* 「某个进程的某个描述符」：linkat / execve 给的 /proc/self/fd/N 要在 tracer 这边换号 */
  {
    static const struct { const char *in; int ok; long who; int fd; } cases[] = {
        {"/proc/self/fd/7", 1, LR_PROC_SELF, 7},
        {"/proc/thread-self/fd/12", 1, LR_PROC_THREAD_SELF, 12},
        {"/proc/4321/fd/0", 1, 4321, 0},
        {"/proc/self/fd/7/x", 0, 0, 0},     /* 后面还有东西：不是描述符本身 */
        {"/proc/self/fd/", 0, 0, 0},        /* 没有号 */
        {"/proc/self/fdinfo/7", 0, 0, 0},
        {"/proc/self/exe", 0, 0, 0},
        {"/proc/0/fd/3", 0, 0, 0},          /* pid 0 不是进程 */
        {"/proc/12a/fd/3", 0, 0, 0},
        {"/proc/selfish/fd/3", 0, 0, 0},
        {"/rf/proc/self/fd/7", 0, 0, 0},    /* /proc 没绑进来的那种：不认 */
        {"/proc/self/fd/99999999999", 0, 0, 0}, /* 溢出 */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
      long who = -99;
      int fd = -99;
      int ok = lr_proc_fd_parse(cases[i].in, &who, &fd);
      int good = ok == cases[i].ok && (!ok || (who == cases[i].who && fd == cases[i].fd));
      char what[128];
      snprintf(what, sizeof what, "proc fd 解析 %s", cases[i].in);
      check(what, good ? "ok" : "bad", "ok");
    }
  }

  /* lr_canon：只在 guest 里走，结果是规范的 guest 路径（不带 rootfs 前缀） */
  {
    char *c = lr_canon(&cfg, &io, "/etc/init.d/rc", 0);
    check("canon 相对链接 + ..", c, "/etc/conf/rc");
    free(c);
    c = lr_canon(&cfg, &io, "/work/d/l", 0);
    check("canon 绑定里的绝对链接", c, "/usr/x");
    free(c);
    c = lr_canon(&cfg, &io, "/bin/sh", 1);
    check("canon nofollow 不追最后一段", c, "/bin/sh");
    free(c);
    c = lr_canon(&cfg, &io, "/../work/./d/..", 0);
    check("canon .. 在根上停住", c, "/work");
    free(c);
  }

  /* host → guest 报「匹配上没有」 */
  {
    int m = -1;
    char *g = lr_host_to_guest_m(&cfg, "/rf/usr/x", &m);
    check("h2g rootfs 里", g && m == 1 ? g : "bad", "/usr/x");
    free(g);
    g = lr_host_to_guest_m(&cfg, "/elsewhere/x", &m);
    check("h2g 匹配不上：原样返回、matched=0", g && m == 0 ? g : "bad", "/elsewhere/x");
    free(g);
  }

  /* 挂载叠放：同一个 guest 路径两个绑定，后加的赢；绑定宿主是 rootfs 的上级时，反翻译 rootfs 更具体 */
  {
    lr_pathcfg_t c2 = cfg;
    lr_binding_t bs[3];
    bs[0] = cfg.binds[0];
    bs[1] = cfg.binds[1];
    bs[2] = (lr_binding_t){ str("/host/w/d"), str("/work"), 9, 5, 0, NULL, 0 }; /* 后挂的，盖住 /work */
    c2.binds = bs;
    c2.nbind = 3;
    char *h = lr_guest_to_host(&c2, "/work/a");
    check("叠放：后挂的盖住先挂的", h, "/host/w/d/a");
    free(h);
    lr_pathcfg_t c3 = { str("/rf/new"), 7, NULL, 0, NULL, 0 };
    lr_binding_t old = { str("/rf"), str("/old"), 3, 4, 0, NULL, 0 }; /* pivot_root：旧根挂在 /old */
    c3.binds = &old;
    c3.nbind = 1;
    char *g = lr_host_to_guest(&c3, "/rf/new/x");
    check("反翻译：rootfs 比绑定的宿主前缀长，rootfs 赢", g, "/x");
    free(g);
    g = lr_host_to_guest(&c3, "/rf/etc");
    check("反翻译：只在旧根里的，走绑定", g, "/old/etc");
    free(g);
  }

  /* ── 2026-11-11：客体里的绝对链接一律按客体的根解；/proc/self 底下那三样指到目录的魔术链接 ── */
  {
    /* 中间一段是指到 `/` 的链接：客体语义 = 客体的根（原来那条快路径让内核按宿主的根解，读到 rootfs 外面） */
    t_resolve("/hostroot/host/w/a", "/rf/host/w/a", 0);   /* 不是 /rf/hostroot/host/w/a（那条交给内核就是宿主的 /host/w/a） */
    t_resolve("/hostroot/usr/x", "/rf/usr/x", 0);
    t_resolve("/tohost/w/a", "/rf/host/w/a", 0);          /* 指到 /host：客体里没有这个目录 → 落在 rootfs 里（不存在），不是宿主的 /host/w/a */
    t_resolve("/root/out/host/w/a", "/rf/host/w/a", 0);
    /* /proc/self/root、thread-self/root、task/<tid>/root：指到客体的根 */
    t_resolve("/proc/self/root/usr/x", "/rf/usr/x", 0);
    t_resolve("/proc/self/root/host/w/a", "/rf/host/w/a", 0);
    t_resolve("/proc/thread-self/root/usr/x", "/rf/usr/x", 0);
    t_resolve("/proc/self/task/1234/root/usr/x", "/rf/usr/x", 0);
    t_resolve("/proc/self/root", "/rf", 0);               /* `cd /proc/self/root` 落在客体的根上 */
    t_resolve("/proc/self/root", "/rf/proc/self/root", 1); /* 不跟最后一段（lstat / readlink）：链接本身，照旧字面 */
    /* 最后一段是 cwd / fd/<n> / exe：照旧字面（内核在 tracee 那边打开它已经开着的东西） */
    t_resolve("/proc/self/cwd", "/rf/proc/self/cwd", 0);
    t_resolve("/proc/self/fd/7", "/rf/proc/self/fd/7", 0);
    t_resolve("/proc/self/exe", "/rf/proc/self/exe", 0);
    t_resolve("/proc/self/status", "/rf/proc/self/status", 0);
    /* cwd / fd/<n> 后面还有段：不知道是替谁解的 → 解不出来 */
    lr_path_set_tracee(0);
    t_resolve("/proc/self/cwd/sub/f", NULL, 0);
    t_resolve("/proc/self/fd/7/l", NULL, 0);
    /* 知道是谁：换成那个目录的客体路径再接着走（后面的链接照客体语义解） */
    lr_path_set_tracee(1234);
    t_resolve("/proc/self/cwd/sub/f", "/rf/root/sub/f", 0);
    t_resolve("/proc/thread-self/cwd/sub/f", "/rf/root/sub/f", 0);
    t_resolve("/proc/self/cwd/out/host/w/a", "/rf/host/w/a", 0); /* 当前目录里那个指到 / 的链接：客体的根 */
    t_resolve("/proc/self/fd/7/l", "/rf/usr/x", 0);              /* fd 7 是绑定进来的 /work/d；里面的绝对链接走客体语义 */
    t_resolve("/proc/self/fd/7/../a", "/host/w/a", 0);           /* .. 在客体侧消：/work/d/.. = /work */
    t_resolve("/proc/self/fd/8/x", NULL, 0);                     /* 指到客体外面的目录：不解 */
    t_resolve("/proc/self/fd/9/x", NULL, 0);                     /* 不是路径（管道）：不解 */
    t_resolve("/proc/self/task/5678/cwd/conf/rc", "/rf/etc/conf/rc", 0); /* task/<tid>：按那个线程的 */
    lr_path_set_tracee(0);
  }

  {
    /* ── 很深的路径：段数不再有 256 的坎──
       原来 `parts_t` 是定长 256，`walk` 超了返回 NULL，上层把 NULL 当「原样放行」——
       一条 `/` + 几百个 `./` + 客体路径（都在 PATH_MAX 内）没被翻译就交给内核，落到 rootfs 外面。
       现在段栈按需增长：几百个 `./` 照样消干净、照客体根解。 */
    char deep[4000];
    size_t w = 0;
    for (int i = 0; i < 400; i++) { deep[w++] = '/'; deep[w++] = '.'; } /* 400 个 /. */
    const char *tail = "/bin";
    memcpy(deep + w, tail, strlen(tail) + 1);
    t_resolve(deep, "/rf/bin", 0); /* 400 个 /. 全消掉，剩 /bin */

    /* 几百个 `/.` 之后接一个会越过客体根的 `..`：`..` 在客体侧被根夹住，解到客体根 */
    w = 0;
    for (int i = 0; i < 400; i++) { deep[w++] = '/'; deep[w++] = '.'; }
    memcpy(deep + w, "/../../bin", sizeof "/../../bin");
    t_resolve(deep, "/rf/bin", 0);

    /* 穿过一个指到 `/` 的中间链接、再跟几百段：照客体根解，不会落到宿主上 */
    w = 0;
    const char *pre = "/hostroot"; /* 指到 / 的链接 */
    memcpy(deep, pre, strlen(pre));
    w = strlen(pre);
    for (int i = 0; i < 300; i++) { deep[w++] = '/'; deep[w++] = '.'; }
    memcpy(deep + w, "/usr/x", sizeof "/usr/x");
    t_resolve(deep, "/rf/usr/x", 0);
  }

  {
    /* ── /proc/<数字 pid>/cwd、fd/<n> 后面还有段：跟 self 那一种同一个办法 ──
       原来照普通符号链接走：readlink 出来的宿主路径被当成客体的绝对路径，落到 <rootfs><rootfs>/…（不存在） */
    t_resolve("/proc/1234/cwd/sub/f", "/rf/root/sub/f", 0);
    t_resolve("/proc/1234/cwd/out/host/w/a", "/rf/host/w/a", 0); /* 当前目录里那个指到 / 的链接：客体的根，不是宿主的 */
    t_resolve("/proc/1234/fd/7/l", "/rf/usr/x", 0);
    t_resolve("/proc/1234/fd/8/x", NULL, 0);                     /* 指到客体外面的目录：不解 */
    t_resolve("/proc/1234/task/5678/cwd/conf/rc", "/rf/etc/conf/rc", 0);
    t_resolve("/proc/1234/cwd", "/rf/proc/1234/cwd", 0);          /* 它就是最后一段：留字面（内核去跟这个魔术链接）。这棵假树里 /proc 没绑进来，所以带着 rootfs 前缀 */
    t_resolve("/proc/1234/fd/7", "/rf/proc/1234/fd/7", 0);
  }

  {
    /* ── openat2 的 RESOLVE_*（lr_canon_at，2026-11-19）── */
    struct { const char *base, *path; int flags; const char *want; int err; } cases[] = {
      /* BENEATH：不许走到起点外面 */
      { "/etc", "conf/rc", LR_W_BENEATH, "/etc/conf/rc", 0 },
      { "/etc", "init.d/rc", LR_W_BENEATH, "/etc/conf/rc", 0 },           /* 相对链接、带 .. 但没爬出去 */
      { "/etc", "../usr/x", LR_W_BENEATH, NULL, -18 /* EXDEV */ },
      { "/etc", "/etc/conf/rc", LR_W_BENEATH, NULL, -18 },                /* 绝对路径本身就算出去了 */
      { "/bin", "sh", LR_W_BENEATH, NULL, -18 },                          /* 绝对的符号链接 */
      { "/bin", "sh", LR_W_BENEATH | LR_W_NOFOLLOW_LAST, "/bin/sh", 0 },  /* 不追最后一段就不碰它 */
      /* IN_ROOT：把起点当根 */
      { "/etc", "../../conf/rc", LR_W_IN_ROOT, "/etc/conf/rc", 0 },       /* .. 停在起点上 */
      { "/etc", "/conf/rc", LR_W_IN_ROOT, "/etc/conf/rc", 0 },            /* 绝对路径从起点算 */
      /* NO_SYMLINKS */
      { "/etc", "init.d/rc", LR_W_NO_SYMLINKS, NULL, -40 /* ELOOP */ },
      { "/etc", "init.d/rc", LR_W_NO_SYMLINKS | LR_W_NOFOLLOW_LAST, "/etc/init.d/rc", 0 },
      { "/etc", "conf/rc", LR_W_NO_SYMLINKS, "/etc/conf/rc", 0 },
      { "/etc", "../usr/x", LR_W_NO_SYMLINKS, "/usr/x", 0 },              /* 只带 NO_SYMLINKS 的照常能往上走 */
      { "/", "/hostroot/usr/x", LR_W_NO_SYMLINKS, NULL, -40 },            /* 中间段是链接 */
      /* 魔术链接跳出去：BENEATH / IN_ROOT 下不许 */
      { "/", "proc/self/root/usr/x", LR_W_BENEATH, NULL, -18 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
      int err = 0;
      char *c = lr_canon_at(&cfg, &io, cases[i].base, cases[i].path, cases[i].flags, &err);
      char what[256];
      snprintf(what, sizeof what, "canon_at %s + %s (flags %d)", cases[i].base, cases[i].path, cases[i].flags);
      check(what, c, cases[i].want);
      if (!c && cases[i].want == NULL && err != cases[i].err) {
        printf("✗ %s：errno %d，要 %d\n", what, err, cases[i].err);
        fails++;
      }
      free(c);
    }
    /* 最后一段是指进 l2s 仓库的链接（客体眼里的普通文件）：带着这些约束时不算符号链接，停在名字上 */
    char *n1 = lr_resolve_name(&cfg, &io, "/work/hard", 0);
    check("resolve_name：指进 l2s 的链接停在名字上（跟的时候也是）", n1, "/host/w/hard");
    free(n1);
    char *c1 = lr_canon_name(&cfg, &io, "/work/hard", 0);
    check("canon_name：指进 l2s 的链接停在客体名字上", c1, "/work/hard");
    free(c1);
    char *n2 = lr_resolve(&cfg, &io, "/work/hard", 0);
    check("…lr_resolve 照旧跟进仓库里", n2, "/l2s/0001");
    free(n2);
    int err = 0;
    char *n3 = lr_canon_at(&cfg, &io, "/work", "hard", LR_W_NO_SYMLINKS | LR_W_BENEATH, &err);
    check("canon_at：l2s 的链接不算符号链接（NO_SYMLINKS / BENEATH 都不拦）", n3, "/work/hard");
    free(n3);
  }

  /* ── 同宿主双绑定别名（2026-12-22）：按偏好选绑定前缀、后缀实时取自宿主（rename 安全） ── */
  {
    /* 嵌套绑定宿主前缀重叠也为 1 */
    check("has_host_alias：嵌套绑定重叠为 1", lr_pathcfg_has_host_alias(&cfg) ? "yes" : "no", "yes");
    lr_pathcfg_t plain = { str("/rf"), 3, NULL, 0, NULL, 0 };
    lr_binding_t pb[2] = {
      { str("/host/p"), str("/work"), strlen("/host/p"), strlen("/work"), 0, NULL, 0 },
      { str("/rf/tmp"), str("/dev/shm"), strlen("/rf/tmp"), strlen("/dev/shm"), 0, NULL, 0 }, /* rootfs-internal：不算别名 */
    };
    plain.binds = pb;
    plain.nbind = 2;
    check("has_host_alias：单绑定 + rootfs-internal 为 0", lr_pathcfg_has_host_alias(&plain) ? "yes" : "no", "no");

    /* 别名绑定：同一个宿主目录同时挂 /root/projects/demo（深度 3，在前）和 /work（深度 1，在后） */
    lr_binding_t ab[2] = {
      { str("/host/p"), str("/root/projects/demo"), strlen("/host/p"), strlen("/root/projects/demo"), 0, NULL, 0 },
      { str("/host/p"), str("/work"), strlen("/host/p"), strlen("/work"), 0, NULL, 0 },
    };
    lr_binding_t ab_data[2] = {
      { str("/data/user/0/pkg/proj"), str("/root/projects/App"), strlen("/data/user/0/pkg/proj"), strlen("/root/projects/App"), 0, NULL, 0 },
      { str("/data/user/0/pkg/proj"), str("/work"), strlen("/data/user/0/pkg/proj"), strlen("/work"), 0, NULL, 0 },
    };
    lr_pathcfg_t ac = { str("/rf"), 3, ab, 2, NULL, 0 };
    lr_pathcfg_t ad = { str("/rf"), 3, ab_data, 2, NULL, 0 };

    check("has_host_alias：双绑定为 1", lr_pathcfg_has_host_alias(&ac) ? "yes" : "no", "yes");
    check("guest_in_host_alias /work/a", lr_pathcfg_guest_in_host_alias(&ac, "/work/a") ? "yes" : "no", "yes");
    check("guest_in_host_alias /root/projects/demo/a", lr_pathcfg_guest_in_host_alias(&ac, "/root/projects/demo/a") ? "yes" : "no", "yes");
    check("guest_in_host_alias /etc/hosts", lr_pathcfg_guest_in_host_alias(&ac, "/etc/hosts") ? "yes" : "no", "no");

    int m = -1;
    char *g = lr_host_to_guest_pref(&ac, "/host/p/a/b", NULL, &m);
    check("pref NULL 保持默认（先列出的深度 3）", g && m == 1 ? g : "bad", "/root/projects/demo/a/b");
    free(g);
    g = lr_host_to_guest_pref(&ac, "/host/p/a/b", "/work/a/b", &m);
    check("pref /work/a/b 选中 /work", g && m == 1 ? g : "bad", "/work/a/b");
    free(g);
    g = lr_host_to_guest_pref(&ac, "/host/p/a/b", "/root/projects/demo/a/b", &m);
    check("pref /root/projects/demo/a/b 选中深度 3", g && m == 1 ? g : "bad", "/root/projects/demo/a/b");
    free(g);
    /* rename-safe：偏好是旧目录名，后缀取自实时内核路径 */
    g = lr_host_to_guest_pref(&ac, "/host/p/new", "/work/old", &m);
    check("pref rename-safe：旧偏好 + 新宿主路径 → /work/new", g && m == 1 ? g : "bad", "/work/new");
    free(g);
    /* 越出绑定时安全回退 */
    g = lr_host_to_guest_pref(&ac, "/rf/etc/hosts", "/work/a", &m);
    check("pref 越出绑定回退到 rootfs", g && m == 1 ? g : "bad", "/etc/hosts");
    free(g);
    /* 安卓 /data/data/ 前缀重试同样尊重 pref_guest */
    g = lr_host_to_guest_pref(&ad, "/data/data/pkg/proj/src", "/work/src", &m);
    check("pref 安卓 /data/data 重试尊重 /work", g && m == 1 ? g : "bad", "/work/src");
    free(g);
    g = lr_host_to_guest_pref(&ad, "/data/data/pkg/proj/src", "/root/projects/App/src", &m);
    check("pref 安卓 /data/data 重试尊重 /root/projects/App", g && m == 1 ? g : "bad", "/root/projects/App/src");
    free(g);

    /* 魔术链接回调：从 /proc/self/fd/7/../../root/projects/demo/a 解析 */
    lr_binding_t mb[2] = {
      { str("/host/w"), str("/root/projects/demo"), strlen("/host/w"), strlen("/root/projects/demo"), 0, NULL, 0 },
      { str("/host/w"), str("/work"), strlen("/host/w"), strlen("/work"), 0, NULL, 0 },
    };
    lr_pathcfg_t mc = { str("/rf"), 3, mb, 2, NULL, 0 };
    lr_path_dir_pref = mock_dir_pref;
    lr_path_set_tracee(1234);
    /* fd 7 -> /host/w/d，偏好 /work/d，爬两层 ../ 到 /，再进 /root/projects/demo/a → /host/w/a */
    char *mr = lr_resolve(&mc, &io, "/proc/self/fd/7/../../root/projects/demo/a", 0);
    check("lr_path_dir_pref 魔术链接按 /work/d 消 ..", mr, "/host/w/a");
    free(mr);
    lr_path_set_tracee(0);
    lr_path_dir_pref = NULL;
  }

  printf(fails ? "\n%d 条不过\n" : "\n全过\n", fails);
  return fails ? 1 : 0;
}

/* mounts.c 的单元测试：挂载表的增删搬、叠放、子挂载、App 的绑定不许动，和 chroot 之后的视图。
 *
 * 判据来源是 mount(2) / umount(2) / chroot(2) 的公开语义（叠放后挂的盖住先挂的、有子挂载不 detach 就
 * EBUSY、不是挂载点 EINVAL、MS_MOVE 连同子挂载一起搬、chroot 之后 / 是新根）。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "mounts.h"

static int fails = 0;
static void check(const char *what, const char *got, const char *want) {
  if ((got == NULL) != (want == NULL) || (got && strcmp(got, want) != 0)) {
    printf("✗ %s\n  got  %s\n  want %s\n", what, got ? got : "(null)", want ? want : "(null)");
    fails++;
  } else {
    printf("✓ %s\n", what);
  }
}
static void checki(const char *what, long got, long want) {
  char a[32], b[32];
  snprintf(a, sizeof a, "%ld", got);
  snprintf(b, sizeof b, "%ld", want);
  check(what, a, b);
}
static void g2h(const lr_pathcfg_t *c, const char *g, const char *want) {
  char *h = lr_guest_to_host(c, g);
  char what[256];
  snprintf(what, sizeof what, "g2h %s", g);
  check(what, h, want);
  free(h);
}

int main(void) {
  static lr_binding_t app[2];
  app[0] = (lr_binding_t){ "/hdev", "/dev", 5, 4, 0, NULL, 0 };
  app[1] = (lr_binding_t){ "/rf/tmp", "/dev/shm", 7, 8, 0, NULL, 0 };
  lr_pathcfg_t cfg = { "/rf", 3, app, 2, "/l2s", 4 };
  lr_mnttab_t m;
  checki("init", lr_mnt_init(&m, &cfg), 0);
  checki("App 的嵌套：/dev/shm 挂在 /dev 上", m.info[1].parent, m.info[0].id);

  /* bind、不是挂载点、App 的不许卸 */
  lr_mnt_add(&m, "/mnt/b", "/rf/src", LR_MNT_BIND, NULL);
  g2h(&cfg, "/mnt/b/x", "/rf/src/x");
  checki("umount App 的 /dev → EBUSY", lr_mnt_umount(&m, "/dev", 1), -EBUSY);
  checki("umount 不是挂载点 → EINVAL", lr_mnt_umount(&m, "/nope", 0), -EINVAL);
  checki("umount /mnt/b", lr_mnt_umount(&m, "/mnt/b", 0), 0);
  g2h(&cfg, "/mnt/b/x", "/rf/mnt/b/x");

  /* 叠放：后挂的盖住先挂的，卸掉上面那层露出下面那层 */
  lr_mnt_add(&m, "/m", "/h1", LR_MNT_BIND, NULL);
  lr_mnt_add(&m, "/m", "/h2", LR_MNT_BIND, NULL);
  g2h(&cfg, "/m/x", "/h2/x");
  checki("叠放：卸上面那层", lr_mnt_umount(&m, "/m", 0), 0);
  g2h(&cfg, "/m/x", "/h1/x");
  lr_mnt_umount(&m, "/m", 0);

  /* 下面还挂着东西：不给 detach 就 EBUSY，给了连子挂载一起卸 */
  lr_mnt_add(&m, "/a", "/h/a", LR_MNT_BIND, NULL);
  lr_mnt_add(&m, "/a/b", "/h/b", LR_MNT_BIND, NULL);
  checki("有子挂载、不 detach → EBUSY", lr_mnt_umount(&m, "/a", 0), -EBUSY);
  checki("detach", lr_mnt_umount(&m, "/a", 1), 0);
  g2h(&cfg, "/a/b/x", "/rf/a/b/x");
  checki("detach 之后表里只剩 App 的两个", (long)cfg.nbind, 2);
  /* 下面挂着 App 的（App 的那层挂在它上面）→ 连 detach 也不许 */
  lr_mnt_add(&m, "/w", "/hw", LR_MNT_BIND, NULL);
  long wi = lr_mnt_add(&m, "/w/app", "/happ", LR_MNT_BIND, NULL);
  m.info[wi].kind = LR_MNT_APP;
  checki("detach 下面有 App 的 → EBUSY", lr_mnt_umount(&m, "/w", 1), -EBUSY);
  m.info[wi].kind = LR_MNT_BIND;
  lr_mnt_umount(&m, "/w", 1);
  /* 挂在 / 上：App 的比它早挂、不在它上面，不 detach 也卸得掉 */
  lr_mnt_add(&m, "/", "/rf", LR_MNT_BIND, NULL);
  checki("卸 / 上那层", lr_mnt_umount(&m, "/", 0), 0);
  checki("那一层卸掉了", (long)cfg.nbind, 2);

  /* rbind：子挂载跟着过去，挂在新那层上 */
  lr_mnt_add(&m, "/s", "/hs", LR_MNT_BIND, NULL);
  lr_mnt_add(&m, "/s/m", "/hm", LR_MNT_BIND, NULL);
  long top = lr_mnt_add(&m, "/d", "/hs", LR_MNT_BIND, NULL);
  checki("copy_under", lr_mnt_copy_under(&m, "/s", "/d", top, NULL), 0);
  g2h(&cfg, "/d/m/x", "/hm/x");
  long dm = lr_mnt_top(&m, "/d/m");
  checki("复制品挂在 /d 那层上", dm >= 0 ? (long)m.info[dm].parent : -1, (long)m.info[top].id);
  checki("卸 /d 不 detach → EBUSY（下面有复制品）", lr_mnt_umount(&m, "/d", 0), -EBUSY);
  checki("卸 /d detach", lr_mnt_umount(&m, "/d", 1), 0);
  g2h(&cfg, "/s/m/x", "/hm/x"); /* 原件不受影响 */
  lr_mnt_umount(&m, "/s", 1);

  /* MS_MOVE：连同子挂载一起搬；App 的不许搬；不许搬到自己下面 */
  lr_mnt_add(&m, "/x", "/hx", LR_MNT_BIND, NULL);
  lr_mnt_add(&m, "/x/y", "/hy", LR_MNT_BIND, NULL);
  checki("move /x → /z", lr_mnt_move(&m, "/x", "/z"), 0);
  g2h(&cfg, "/z/y/q", "/hy/q");
  g2h(&cfg, "/z/q", "/hx/q");
  g2h(&cfg, "/x/q", "/rf/x/q");
  checki("move App 的 → EBUSY", lr_mnt_move(&m, "/dev", "/z2"), -EBUSY);
  checki("move 到自己下面 → EINVAL", lr_mnt_move(&m, "/z", "/z/in"), -EINVAL);
  checki("move 不是挂载点 → EINVAL", lr_mnt_move(&m, "/nope", "/z3"), -EINVAL);
  lr_mnt_umount(&m, "/z", 1);

  /* chroot 之后的视图：根下面的挂载留下、去掉根的前缀；根外面的看不见 */
  lr_mnt_add(&m, "/jail/proc", "/hproc", LR_MNT_BIND, NULL);
  lr_mnt_add(&m, "/other", "/ho", LR_MNT_BIND, NULL);
  lr_fsroot_t *f = lr_fsroot_new("/jail");
  const lr_pathcfg_t *v = lr_fsroot_view(f, &m);
  check("视图的 rootfs", v ? v->rootfs : NULL, "/rf/jail");
  g2h(v, "/proc/1", "/hproc/1");
  g2h(v, "/other/x", "/rf/jail/other/x");
  g2h(v, "/dev/null", "/rf/jail/dev/null"); /* App 的 /dev 在根外面：chroot 里没有，跟真 chroot 一样 */
  char *s = lr_fsroot_to_session(f, "/x");
  check("视图坐标 → 会话坐标", s, "/jail/x");
  free(s);
  s = lr_fsroot_to_session(f, "/");
  check("视图的 / → 会话坐标", s, "/jail");
  free(s);
  /* 挂载表一变，视图跟着重算 */
  lr_mnt_add(&m, "/jail/tmp", "/htmp", LR_MNT_BIND, NULL);
  v = lr_fsroot_view(f, &m);
  g2h(v, "/tmp/a", "/htmp/a");
  /* 根本身挂了东西：视图的 rootfs 就是那个 */
  lr_mnt_add(&m, "/jail", "/elsewhere", LR_MNT_BIND, NULL);
  v = lr_fsroot_view(f, &m);
  check("根上挂了东西：rootfs 跟着它", v ? v->rootfs : NULL, "/elsewhere");
  /* 原地换根（pivot_root） */
  lr_fsroot_set(f, "/");
  check("换回 / 就是会话那份", lr_fsroot_view(f, &m) == &cfg ? "same" : "diff", "same");
  lr_fsroot_unref(f);

  /* tmpfs：卸掉时连目录带内容一起删 */
  char tmpl[] = "/tmp/leanroot-test-mounts-XXXXXX";
  char *dir = mkdtemp(tmpl);
  char file[300];
  snprintf(file, sizeof file, "%s/f", dir);
  FILE *fp = fopen(file, "w");
  if (fp) fclose(fp);
  {
    lr_tmpfs_t *tf = lr_tmpfs_new(dir);
    lr_mntopt_t opt = { tf, 0, "tmpfs", "tmpfs", NULL , 0, { 0, 0, 0 } };
    lr_mnt_add(&m, "/t", dir, LR_MNT_TMPFS, &opt);
    lr_tmpfs_unref(tf); /* 表里那一层自己拿着一个 */
  }
  check("宿主路径认得出在哪个 tmpfs 里", lr_tmpfs_of_host(file) ? "是" : "否", "是");
  check("…旁边的目录不算", lr_tmpfs_of_host("/tmp/leanroot-test-mounts-other") ? "是" : "否", "否");
  checki("umount tmpfs", lr_mnt_umount(&m, "/t", 0), 0);
  struct stat st;
  check("tmpfs 的目录删了", stat(dir, &st) == 0 ? "还在" : "没了", "没了");
  check("…删了之后不再认", lr_tmpfs_any() ? "还有" : "没有了", "没有了");

  /* ★ tmpfs 被 rbind 抄了一份：卸掉原来那层，抄出来的那层底下的东西还在；两层都卸了才删（2026-11-19：原来目录归最初那一层） */
  {
    char tmpl2[] = "/tmp/leanroot-test-mounts-XXXXXX";
    char *d2 = mkdtemp(tmpl2);
    lr_mnt_add(&m, "/p", "/hp", LR_MNT_BIND, NULL);
    lr_tmpfs_t *tf = lr_tmpfs_new(d2);
    lr_mntopt_t opt = { tf, LR_MF_NOSUID | LR_MF_NODEV, "tmpfs", "shm", NULL , 0, { 0, 0, 0 } };
    lr_mnt_add(&m, "/p/t", d2, LR_MNT_TMPFS, &opt);
    lr_tmpfs_unref(tf);
    long top2 = lr_mnt_add(&m, "/q", "/hp", LR_MNT_BIND, NULL);
    checki("rbind：连 tmpfs 一起抄", lr_mnt_copy_under(&m, "/p", "/q", top2, NULL), 0);
    checki("卸掉原来那层", lr_mnt_umount(&m, "/p/t", 0), 0);
    check("★ 抄出来的那层还挂着：目录还在", stat(d2, &st) == 0 ? "还在" : "没了", "还在");
    char *h = lr_guest_to_host(&cfg, "/q/t/x");
    char want[400];
    snprintf(want, sizeof want, "%s/x", d2);
    check("…照样指着那个目录", h, want);
    free(h);
    long qi = lr_mnt_top(&m, "/q/t");
    check("…种类、选项、名字都照抄", qi >= 0 && m.info[qi].kind == LR_MNT_TMPFS && m.info[qi].flags == (LR_MF_NOSUID | LR_MF_NODEV) &&
          m.info[qi].source && strcmp(m.info[qi].source, "shm") == 0 ? "是" : "否", "是");
    checki("卸掉抄出来的那层", lr_mnt_umount(&m, "/q/t", 0), 0);
    check("★ 最后一层卸了：目录删了", stat(d2, &st) == 0 ? "还在" : "没了", "没了");
    lr_mnt_umount(&m, "/q", 1);
    lr_mnt_umount(&m, "/p", 1);
  }

  /* 选项：remount、落在哪一层上、要不要逐条去查 */
  {
    checki("一开始没有要执行的选项", (long)m.enforce, 0);
    lr_mntopt_t ro = { NULL, LR_MF_RDONLY, NULL, NULL, "/src" , 0, { 0, 0, 0 } };
    lr_mnt_add(&m, "/ro", "/hro", LR_MNT_BIND, &ro);
    checki("挂了一层只读的：enforce 有 RDONLY", (long)(m.enforce & LR_MF_RDONLY), (long)LR_MF_RDONLY);
    checki("里面的路径：只读", (long)(lr_mnt_flags_at(&m, "/ro/a/b") & LR_MF_RDONLY), (long)LR_MF_RDONLY);
    checki("外面的路径：不是", (long)(lr_mnt_flags_at(&m, "/rox") & LR_MF_RDONLY), 0);
    checki("remount 成读写", lr_mnt_remount(&m, "/ro", LR_MF_NOEXEC), 0);
    checki("…只读没了、noexec 有了", (long)lr_mnt_flags_at(&m, "/ro/a"), (long)LR_MF_NOEXEC);
    checki("remount 不是挂载点 → EINVAL", lr_mnt_remount(&m, "/ro/a", LR_MF_RDONLY), -EINVAL);
    checki("remount 根（rootfs 本身）", lr_mnt_remount(&m, "/", LR_MF_RDONLY), 0);
    checki("…没挂东西的地方跟着根只读", (long)(lr_mnt_flags_at(&m, "/etc/passwd") & LR_MF_RDONLY), (long)LR_MF_RDONLY);
    checki("…挂着别的层的地方照那一层", (long)(lr_mnt_flags_at(&m, "/ro/a") & LR_MF_RDONLY), 0);
    lr_mnt_remount(&m, "/", 0);
    lr_mnt_umount(&m, "/ro", 0);
    checki("都卸了：enforce 清零", (long)m.enforce, 0);
  }

  /* 列出来（/proc/mounts、mountinfo）—— 另起一张干净的表 */
  {
    static lr_binding_t app2[1];
    app2[0] = (lr_binding_t){ "/hdev", "/dev", 5, 4, 0, NULL, 0 };
    lr_pathcfg_t cfg2 = { "/rf", 3, app2, 1, "/l2s", 4 };
    lr_mnttab_t m2;
    lr_mnt_init(&m2, &cfg2);
    const char *base = "leanroot / leanroot rw,relatime 0 0\ntmpfs /dev tmpfs rw,nosuid,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n";
    char *t0 = lr_mnt_render(&m2, "/", base, 0);
    check("没有模拟出来的挂载：就是 base 那几行", t0, base);
    free(t0);
    char tmpl3[] = "/tmp/leanroot-test-mounts-XXXXXX";
    char *d3 = mkdtemp(tmpl3);
    lr_tmpfs_t *tf = lr_tmpfs_new(d3);
    lr_mntopt_t o1 = { tf, LR_MF_NOSUID | LR_MF_NODEV, "tmpfs", "run", NULL , 0, { 0, 0, 0 } };
    lr_mnt_add(&m2, "/mnt/run", d3, LR_MNT_TMPFS, &o1);
    lr_tmpfs_unref(tf);
    lr_mntopt_t o2 = { NULL, LR_MF_RDONLY, NULL, NULL, "/etc" , 0, { 0, 0, 0 } };
    lr_mnt_add(&m2, "/mnt/etc ro", "/rf/etc", LR_MNT_BIND, &o2);
    lr_mntopt_t o3 = { NULL, 0, "proc", "proc", NULL , 0, { 0, 0, 0 } };
    lr_mnt_add(&m2, "/mnt/proc", "/hproc", LR_MNT_BIND, &o3);
    lr_mntopt_t o4 = { NULL, 0, NULL, NULL, "/mnt/run/sub" , 0, { 0, 0, 0 } };
    lr_mnt_add(&m2, "/mnt/again", "/x", LR_MNT_BIND, &o4);
    char *t1 = lr_mnt_render(&m2, "/", base, 0);
    char want1[1024];
    snprintf(want1, sizeof want1, "%s%s", base,
             "run /mnt/run tmpfs rw,nosuid,nodev,relatime 0 0\n"
             "leanroot /mnt/etc\\040ro leanroot ro,relatime 0 0\n" /* bind：照源落在的那一层（base 的根那一行）；挂载点里的空格写成 \040 */
             "proc /mnt/proc proc rw,relatime 0 0\n"
             "run /mnt/again tmpfs rw,relatime 0 0\n"); /* bind 一个 tmpfs 里的目录：是那个 tmpfs */
    check("★ 模拟出来的挂载接在后面", t1, want1);
    free(t1);
    char *t2 = lr_mnt_render(&m2, "/mnt", base, 0);
    check("★ 换过根的进程：只看见根底下的、去掉前缀",
          t2, "run /run tmpfs rw,nosuid,nodev,relatime 0 0\nleanroot /etc\\040ro leanroot ro,relatime 0 0\nproc /proc proc rw,relatime 0 0\nrun /again tmpfs rw,relatime 0 0\n");
    free(t2);
    char *t3 = lr_mnt_render(&m2, "/", base, 1);
    check("mountinfo：每行有「 - 类型 设备」那一段、模拟出来的挂在根那一行（1）上",
          t3 && strstr(t3, "1 0 0:1 / / rw,relatime - leanroot leanroot rw\n") && strstr(t3, " 1 0:") && strstr(t3, " / /mnt/run rw,nosuid,nodev,relatime - tmpfs run rw\n") &&
          /* 最后一格是超级块的选项：这一层自己只读（bind 再 remount,bind,ro 那种）、文件系统本身没只读 —— 内核也写 rw（2026-11-19 起照它，原来写 ro） */
          strstr(t3, " /etc /mnt/etc\\040ro ro,relatime - leanroot leanroot rw\n") ? "是" : t3, "是");
    free(t3);

    /* 命名空间：抄一份之后各挂各的；tmpfs 共用 */
    lr_mntns_t *ns = lr_mntns_clone(&m2, NULL);
    check("clone 出来了", ns ? "是" : "否", "是");
    if (ns) {
      lr_mnt_add(&ns->mnt, "/only-in-ns", "/hn", LR_MNT_BIND, NULL);
      checki("新命名空间里挂的，原来那边看不见", lr_mnt_top(&m2, "/only-in-ns"), -1);
      checki("原来那边卸掉 tmpfs", lr_mnt_umount(&m2, "/mnt/again", 0) + lr_mnt_umount(&m2, "/mnt/run", 0), 0);
      check("★ 新命名空间里那层还挂着：目录还在", stat(d3, &st) == 0 ? "还在" : "没了", "还在");
      checki("…在那边还是挂载点", lr_mnt_top(&ns->mnt, "/mnt/run") >= 0, 1);
      checki("App 的那几层两边都有、都卸不掉", lr_mnt_umount(&ns->mnt, "/dev", 1), -EBUSY);
      lr_mntns_unref(ns);
      check("★ 命名空间没了：目录删了", stat(d3, &st) == 0 ? "还在" : "没了", "没了");
    }
    lr_mnt_umount(&m2, "/mnt/proc", 0);
    lr_mnt_umount(&m2, "/mnt/etc ro", 0);
    lr_mnt_free(&m2);
  }

  /* 传播、开着写 / 在用的那几样：照内核 Documentation/filesystems/sharedsubtree.rst 和 umount(2) / mount(2) 的 EBUSY */
  {
    static lr_binding_t app3[1];
    app3[0] = (lr_binding_t){ "/hdev", "/dev", 5, 4, 0, NULL, 0 };
    lr_pathcfg_t cfg3 = { "/rf", 3, app3, 1, "/l2s", 4 };
    lr_mnttab_t m3;
    checki("init（第三张）", lr_mnt_init(&m3, &cfg3), 0);
    long si = lr_mnt_add(&m3, "/s", "/h/s", LR_MNT_BIND, NULL);
    checki("make-shared /s", lr_mnt_change_prop(&m3, "/s", 1ul << 20, 0), 0);
    unsigned g = m3.info[si].prop.shared;
    checki("/s 有组号了", g != 0, 1);
    lr_mprop_t sp = lr_mnt_prop_at(&m3, "/s");
    lr_mntopt_t ob = { NULL, 0, NULL, NULL, "/s", 0, { sp.shared, sp.master, 0 } };
    long pi = lr_mnt_add(&m3, "/p", "/h/s", LR_MNT_BIND, &ob);
    checki("bind 一个 shared 的：同一组", m3.info[pi].prop.shared, g);
    long ai = lr_mnt_add(&m3, "/s/a", "/h/a", LR_MNT_BIND, NULL);
    unsigned aid = m3.info[ai].id;
    checki("往外传", lr_mnt_propagate(&m3, &aid, 1), 0);
    checki("★ /s 下面挂的，/p 下面也有了", lr_mnt_top(&m3, "/p/a") >= 0, 1);
    checki("挂上去的那一层也成了 shared", lr_mnt_prop_at(&m3, "/s/a").shared != 0, 1);
    checki("卸 /s/a", lr_mnt_umount(&m3, "/s/a", 0), 0);
    checki("★ /p/a 跟着卸了", lr_mnt_top(&m3, "/p/a"), -1);
    checki("make-slave /p", lr_mnt_change_prop(&m3, "/p", 1ul << 19, 0), 0);
    checki("/p 是那一组的下级、自己不 shared 了", (long)lr_mnt_prop_at(&m3, "/p").master * 10 + (lr_mnt_prop_at(&m3, "/p").shared != 0), (long)g * 10);
    long bi = lr_mnt_add(&m3, "/s/b", "/h/b", LR_MNT_BIND, NULL);
    unsigned bid = m3.info[bi].id;
    lr_mnt_propagate(&m3, &bid, 1);
    checki("★ 下级收得到", lr_mnt_top(&m3, "/p/b") >= 0, 1);
    long ci = lr_mnt_add(&m3, "/p/c", "/h/c", LR_MNT_BIND, NULL);
    unsigned cid = m3.info[ci].id;
    lr_mnt_propagate(&m3, &cid, 1);
    checki("★ 下级挂的不往回传", lr_mnt_top(&m3, "/s/c"), -1);
    checki("make-unbindable /s/b", lr_mnt_change_prop(&m3, "/s/b", 1ul << 17, 0), 0);
    checki("…unbindable", lr_mnt_prop_at(&m3, "/s/b").unbind, 1);
    checki("make-shared 两位一起给 → EINVAL 归 syscalls.c；不是挂载点 → EINVAL", lr_mnt_change_prop(&m3, "/nope", 1ul << 20, 0), -EINVAL);
    /* 开着写的、在用的 */
    unsigned pid = m3.info[lr_mnt_top(&m3, "/p")].id;
    lr_mnt_use_t w1 = { m3.serial, pid, 1 }, r1 = { m3.serial, pid, 0 };
    checki("★ /p 上有开着写的：bind remount 只读 → EBUSY", lr_mnt_remount_x(&m3, "/p", LR_MF_RDONLY, 1, &w1, 1), -EBUSY);
    checki("只开着读：成", lr_mnt_remount_x(&m3, "/p", LR_MF_RDONLY, 1, &r1, 1), 0);
    checki("回读写", lr_mnt_remount_x(&m3, "/p", 0, 1, NULL, 0), 0);
    checki("★ 有人在用（开着读 / 当前目录）：umount → EBUSY", lr_mnt_umount_x(&m3, "/p/c", 0, &(lr_mnt_use_t){ m3.serial, cid, 0 }, 1), -EBUSY);
    checki("…detach 照样卸", lr_mnt_umount_x(&m3, "/p/c", 1, &(lr_mnt_use_t){ m3.serial, cid, 0 }, 1), 0);
    /* 整个文件系统（不带 MS_BIND）：/s 跟 /p 背后是同一个（sb 一样）—— 经 /p 开着写，remount /s 只读也 EBUSY；没人开着就两层一起只读 */
    m3.info[lr_mnt_top(&m3, "/s")].sb = 7;
    m3.info[lr_mnt_top(&m3, "/p")].sb = 7;
    checki("★ 经别的层开着写：整个文件系统 remount 只读 → EBUSY", lr_mnt_remount_x(&m3, "/s", LR_MF_RDONLY, 0, &w1, 1), -EBUSY);
    checki("没人开着写：成", lr_mnt_remount_x(&m3, "/s", LR_MF_RDONLY, 0, NULL, 0), 0);
    checki("★ 另一层（/p）跟着只读", (long)(lr_mnt_flags_at(&m3, "/p/x") & LR_MF_RDONLY), (long)LR_MF_RDONLY);
    checki("…可它自己的选项没变（bind 出来的照抄它）", (long)(lr_mnt_mflags_at(&m3, "/p/x") & LR_MF_RDONLY), 0);
    checki("回读写（整个）", lr_mnt_remount_x(&m3, "/s", 0, 0, NULL, 0), 0);
    checki("…/p 也回来了", (long)(lr_mnt_flags_at(&m3, "/p/x") & LR_MF_RDONLY), 0);
    lr_mnt_free(&m3);
  }

  /* Read-only startup bind mounts (:ro) enforce LR_MF_RDONLY immediately,
   * appear in /proc/mounts and mountinfo, and lock LR_MF_LOCK_RO across userns. */
  {
    static lr_binding_t ro_app[2];
    ro_app[0] = (lr_binding_t){ "/hro", "/ro", 4, 3, 0, NULL, 1 };
    ro_app[1] = (lr_binding_t){ "/hrw", "/rw", 4, 3, 0, NULL, 0 };
    lr_pathcfg_t ro_cfg = { "/rf", 3, ro_app, 2, "/l2s", 4 };
    lr_mnttab_t rm;
    checki("ro startup init", lr_mnt_init(&rm, &ro_cfg), 0);
    checki("ro startup enforce has LR_MF_RDONLY", (long)(rm.enforce & LR_MF_RDONLY), (long)LR_MF_RDONLY);
    checki("ro startup path has LR_MF_RDONLY", (long)(lr_mnt_flags_at(&rm, "/ro/file") & LR_MF_RDONLY), (long)LR_MF_RDONLY);
    checki("rw startup path lacks LR_MF_RDONLY", (long)(lr_mnt_flags_at(&rm, "/rw/file") & LR_MF_RDONLY), 0);
    const char *base = "leanroot / leanroot rw,relatime 0 0\n";
    char *mt = lr_mnt_render(&rm, "/", base, 0);
    check("ro startup rendered in /proc/mounts", mt && strstr(mt, " /ro leanroot ro,") && !strstr(mt, " /rw ") ? "yes" : (mt ? mt : "null"), "yes");
    free(mt);
    char *mi = lr_mnt_render(&rm, "/", base, 1);
    check("ro startup rendered in mountinfo", mi && strstr(mi, " / /ro ro,") ? "yes" : (mi ? mi : "null"), "yes");
    free(mi);
    int uerr = 0;
    lr_userns_t *uns = lr_userns_new(NULL, 0, 0, 1, &uerr);
    lr_mntns_t *ns = lr_mntns_clone(&rm, uns);
    check("ro startup clone across userns locks LR_MF_LOCK_RO",
          ns && (ns->mnt.info[0].flags & (LR_MF_RDONLY | LR_MF_LOCK_RO)) == (LR_MF_RDONLY | LR_MF_LOCK_RO) ? "yes" : "no", "yes");
    lr_mntns_unref(ns);
    lr_userns_unref(uns);
    lr_mnt_free(&rm);
  }

  /* Track 1: unique mount IDs, lr_mnt_setattr, detached mount trees, listmount, and statmount */
  {
    lr_pathcfg_t pcfg = { "/rf", 3, NULL, 0, "/l2s", 4 };
    lr_mnttab_t tm;
    checki("t1 init", lr_mnt_init(&tm, &pcfg), 0);
    uint64_t ruid = 0, u1 = 0, u2 = 0, u3 = 0;
    uint32_t roid = 0, o1 = 0;
    lr_mnt_cover_uniq(&tm, "/", &ruid, &roid);
    check("t1 root uniq_id > 0 and old_id == 1", ruid > 0 && roid == 1 ? "yes" : "no", "yes");

    lr_mntopt_t o_a = { NULL, 0, "tmpfs", "tmpfs", NULL, 10, {0, 0, 0} };
    long ia = lr_mnt_add(&tm, "/a", "/ha", LR_MNT_BIND, &o_a);
    lr_mntopt_t o_sub = { NULL, 0, "tmpfs", "tmpfs", NULL, 11, {0, 0, 0} };
    long isub = lr_mnt_add(&tm, "/a/sub", "/hsub", LR_MNT_BIND, &o_sub);
    check("t1 added mounts have distinct uniq_id",
          ia >= 0 && isub >= 0 && tm.info[ia].uniq_id != ruid &&
              tm.info[isub].uniq_id != tm.info[ia].uniq_id ? "yes" : "no", "yes");
    lr_mnt_cover_uniq(&tm, "/a/file", &u1, &o1);
    check("t1 cover_uniq resolves /a/file to /a",
          u1 == tm.info[ia].uniq_id && o1 == 1000u + tm.info[ia].id ? "yes" : "no", "yes");

    /* lr_mnt_setattr: writer EBUSY, atomic recursive check, and success */
    lr_mnt_use_t wuse = { tm.serial, tm.info[isub].id, 1 };
    checki("t1 recursive setattr rdonly fails EBUSY with writer on child",
           lr_mnt_setattr(&tm, "/a", LR_MF_RDONLY, 0, 0, 0, 0, 1, &wuse, 1), -EBUSY);
    check("t1 failed recursive setattr leaves /a writable",
          (lr_mnt_flags_at(&tm, "/a") & LR_MF_RDONLY) == 0 ? "yes" : "no", "yes");
    checki("t1 recursive setattr rdonly succeeds without writers",
           lr_mnt_setattr(&tm, "/a", LR_MF_RDONLY, 0, 0, 0, 0, 1, NULL, 0), 0);
    check("t1 both /a and /a/sub are now rdonly",
          ((lr_mnt_flags_at(&tm, "/a") & LR_MF_RDONLY) && (lr_mnt_flags_at(&tm, "/a/sub") & LR_MF_RDONLY)) ? "yes" : "no", "yes");

    /* Cross-userns clone gets fresh uniq_id and locks RDONLY */
    int uerr = 0;
    lr_userns_t *uns = lr_userns_new(NULL, 0, 0, 1, &uerr);
    lr_mntns_t *cns = lr_mntns_clone(&tm, uns);
    check("t1 cloned namespace assigns fresh uniq_ids",
          cns && cns->mnt.root_uniq_id != ruid && cns->mnt.info[0].uniq_id != tm.info[ia].uniq_id ? "yes" : "no", "yes");
    checki("t1 clearing locked RDONLY in child userns returns EPERM",
           lr_mnt_setattr(&cns->mnt, "/a", 0, LR_MF_RDONLY, 0, 0, 0, 0, NULL, 0), -EPERM);
    lr_mntns_unref(cns);
    lr_userns_unref(uns);

    /* Detached tree clone, setattr, normal attach, and beneath attach */
    int cerr = 0;
    lr_mnt_tree_t *tr = lr_mnt_tree_clone(&tm, "/a", "/ha", 1, 1, &cerr);
    check("t1 detached tree clone captured /a and /a/sub", tr && tr->n == 2 ? "yes" : "no", "yes");
    checki("t1 detached tree setattr clears RDONLY recursively",
           lr_mnt_tree_setattr(tr, LR_MF_NOEXEC, LR_MF_RDONLY, 1, LR_MF_NOATIME, 0, 1), 0);
    checki("t1 attach detached tree normally at /b", lr_mnt_tree_attach(&tm, tr, "/b", 1, 0), 0);
    lr_mnt_tree_free(tr);
    check("t1 /b is rw+noexec+noatime",
          (lr_mnt_flags_at(&tm, "/b") & (LR_MF_RDONLY | LR_MF_NOEXEC | LR_MF_NOATIME)) == (LR_MF_NOEXEC | LR_MF_NOATIME) ? "yes" : "no", "yes");

    lr_mntopt_t o_under = { NULL, LR_MF_NODEV, "tmpfs", "underfs", NULL, 12, {0, 0, 0} };
    lr_mnt_tree_t *utr = lr_mnt_tree_new_single("/hunder", LR_MNT_BIND, &o_under, 1);
    long top_before = lr_mnt_top(&tm, "/b");
    unsigned id_before = top_before >= 0 ? tm.info[top_before].id : 0;
    checki("t1 attach beneath /b succeeds", lr_mnt_tree_attach(&tm, utr, "/b", 1, 1), 0);
    lr_mnt_tree_free(utr);
    long top_after = lr_mnt_top(&tm, "/b");
    check("t1 beneath keeps original mount on top and reparents it",
          top_after >= 0 && tm.info[top_after].id == id_before &&
              tm.info[top_after].parent != 0 && tm.info[top_after].parent != tm.info[ia].parent ? "yes" : "no", "yes");

    /* listmount: LSMT_ROOT, specific parent, pagination, reverse */
    const uint64_t LSMT_ROOT_ = 0xffffffffffffffffULL;
    uint64_t list[16];
    ssize_t nl = lr_mnt_list(&tm, "/", LSMT_ROOT_, 0, 0, list, 16);
    check("t1 listmount(LSMT_ROOT) includes root and visible mounts", nl >= 5 && list[0] == ruid ? "yes" : "no", "yes");
    uint64_t page1[2], page2[2];
    ssize_t p1 = lr_mnt_list(&tm, "/", LSMT_ROOT_, 0, 0, page1, 2);
    ssize_t p2 = lr_mnt_list(&tm, "/", LSMT_ROOT_, page1[1], 0, page2, 2);
    check("t1 listmount pagination advances past last_id",
          p1 == 2 && p2 == 2 && page2[0] > page1[1] && page1[0] == list[0] && page2[0] == list[2] ? "yes" : "no", "yes");
    uint64_t rev[16];
    ssize_t nr = lr_mnt_list(&tm, "/", LSMT_ROOT_, 0, 1, rev, 16);
    check("t1 listmount reverse matches reversed order",
          nr == nl && rev[0] == list[nl - 1] && rev[nl - 1] == list[0] ? "yes" : "no", "yes");
    lr_mnt_cover_uniq(&tm, "/a", &u2, NULL);
    ssize_t nc = lr_mnt_list(&tm, "/", u2, 0, 0, list, 16);
    lr_mnt_cover_uniq(&tm, "/a/sub", &u3, NULL);
    check("t1 listmount(/a) returns child /a/sub excluding /a", nc == 1 && list[0] == u3 ? "yes" : "no", "yes");

    /* statmount: fields + ENOENT on LSMT_ROOT / unknown / outside view_root */
    lr_mnt_stat_t st;
    checki("t1 statmount(LSMT_ROOT) returns -ENOENT", lr_mnt_stat(&tm, "/", LSMT_ROOT_, &st), -ENOENT);
    checki("t1 statmount(unknown) returns -ENOENT", lr_mnt_stat(&tm, "/", 9999999ULL, &st), -ENOENT);
    checki("t1 statmount(/a/sub)", lr_mnt_stat(&tm, "/", u3, &st), 0);
    check("t1 statmount(/a/sub) fields match",
          !strcmp(st.mnt_point, "/a/sub") && !strcmp(st.fstype, "tmpfs") &&
              st.mnt_parent_id == u2 && (st.mnt_attr & 1u) != 0 && st.sb_magic == 0x01021994ULL ? "yes" : "no", "yes");
    checki("t1 statmount(/a) outside /b view_root returns -ENOENT", lr_mnt_stat(&tm, "/b", u2, &st), -ENOENT);
    lr_mnt_free(&tm);
  }

  lr_mnt_free(&m);
  printf(fails ? "\n%d 条不过\n" : "\n全过\n", fails);
  return fails ? 1 : 0;
}

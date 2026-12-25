/* cow.c 的单元测试：真文件系统（mkdtemp），验共享仓库的每一步语义（cow.h）。拦截器那一半在 tests/host/leanroot-host.test.mjs 的串改考卷里。 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "cow.h"
#include "l2s.h"

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else { printf("✗ %s\n", what); fails++; }
}
static void write_file(const char *p, const char *content, mode_t m) {
  FILE *f = fopen(p, "w");
  fputs(content, f);
  fclose(f);
  chmod(p, m);
}
static char *read_file(const char *p) {
  static char buf[1024];
  FILE *f = fopen(p, "r");
  if (!f) return NULL;
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = '\0';
  return buf;
}
static int is_link(const char *p) {
  char b[4096];
  return readlink(p, b, sizeof b - 1) >= 0;
}

int main(void) {
  char tmp[] = "/tmp/leanroot-cow-XXXXXX";
  if (!mkdtemp(tmp)) return 1;
  char l2s[512], base[512], a[512], b[512], p[1024], q[1024];
  snprintf(l2s, sizeof l2s, "%s/l2s", tmp);
  snprintf(base, sizeof base, "%s/base", tmp);
  snprintf(a, sizeof a, "%s/a", tmp);
  snprintf(b, sizeof b, "%s/b", tmp);
  mkdir(l2s, 0700);
  mkdir(base, 0755);
  mkdir(a, 0755);
  mkdir(b, 0755);
  snprintf(p, sizeof p, "%s/src", base);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/src/x.txt", base);
  write_file(p, "shared\n", 0644);
  snprintf(p, sizeof p, "%s/run.sh", base);
  write_file(p, "#!/bin/sh\necho hi\n", 0755);
  snprintf(p, sizeof p, "%s/.git", base); /* 顶层 .git 不进副本 */
  write_file(p, "gitdir: elsewhere\n", 0644);
  snprintf(p, sizeof p, "%s/link", base); /* 真的符号链接照抄 */
  ok(symlink("src/x.txt", p) == 0, "准备：建一个真的符号链接");

  lr_cow_t c;
  ok(lr_cow_init(&c, l2s) == 0, "init");
  const char *skip_git[] = { ".git" };
  ok(lr_cow_clone_tree_skip(&c, base, a, skip_git, 1) == 0, "克隆 base → a (--skip .git)");
  ok(lr_cow_clone_tree_skip(&c, base, b, skip_git, 1) == 0, "再克隆 base → b（--skip .git，base 里已经是共享链接了：指同一份）");

  char ta[4096], tb[4096], t0[4096];
  snprintf(p, sizeof p, "%s/src/x.txt", a);
  snprintf(q, sizeof q, "%s/src/x.txt", b);
  char p0[1024];
  snprintf(p0, sizeof p0, "%s/src/x.txt", base);
  ok(lr_cow_link_of(&c, p, ta, sizeof ta) && lr_cow_link_of(&c, q, tb, sizeof tb) && lr_cow_link_of(&c, p0, t0, sizeof t0), "三处都是共享链接");
  ok(strcmp(ta, tb) == 0 && strcmp(ta, t0) == 0, "指的是同一份内容");
  struct stat st;
  ok(stat(ta, &st) == 0 && (st.st_mode & 0777) == 0444, "仓库里的真文件是只读的（安全网）");
  ok(lr_cow_mode(ta) == 0644, "原来的权限记在名字里");
  ok(lr_cow_fake_stat(&c, p, &st) && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644 && st.st_nlink == 1 && st.st_size == 7, "stat 造假：普通文件、0644、nlink 1、大小对");
  snprintf(p, sizeof p, "%s/run.sh", a);
  ok(lr_cow_fake_stat(&c, p, &st) && (st.st_mode & 07777) == 0755, "可执行的照样是 0755");
  ok(access(p, X_OK) == 0, "真文件留着执行位（./run.sh 跑得起来）");
  snprintf(p, sizeof p, "%s/.git", a);
  ok(access(p, F_OK) != 0, "顶层 .git 没进副本");
  snprintf(p, sizeof p, "%s/link", a);
  char lt[256];
  ssize_t ln = readlink(p, lt, sizeof lt - 1);
  ok(ln > 0 && (lt[ln] = 0, strcmp(lt, "src/x.txt") == 0), "真的符号链接照抄（内容不变）");

  /* 写 a 之前拆开：a 那份成了普通文件、内容和权限照旧；b、base、仓库都不变 */
  snprintf(p, sizeof p, "%s/src/x.txt", a);
  /* 扩展属性跟着内容走：仓库那份上记的属主（user.leanroot.owner）、客体自己的 user.* —— 原来拆开就丢了 */
  chmod(ta, 0644);
  const int xs = setxattr(ta, "user.leanroot.owner", "LRo1abcdefgh", 12, 0) | setxattr(ta, "user.k", "v", 1, 0);
  chmod(ta, 0444);
  ok(lr_cow_break(&c, p) == 0, "拆开");
  {
    char xb[32];
    if (xs) printf("  （这个文件系统存不了 user.* 扩展属性：下一条没量 —— 跳过不是通过）\n");
    else ok(getxattr(p, "user.leanroot.owner", xb, sizeof xb) == 12 && !memcmp(xb, "LRo1abcdefgh", 12) && getxattr(p, "user.k", xb, sizeof xb) == 1,
            "拆开之后 user.* 扩展属性还在（记的属主、客体自己的）");
  }
  ok(!is_link(p), "a 那份成了普通文件");
  ok(stat(p, &st) == 0 && (st.st_mode & 07777) == 0644, "权限是原来的 0644（不是仓库里的 0444）");
  write_file(p, "changed in a\n", 0644);
  ok(strcmp(read_file(q), "shared\n") == 0, "★ b 那份没变（没串改）");
  ok(strcmp(read_file(ta), "shared\n") == 0, "★ 仓库里那份没变");
  ok(lr_cow_break(&c, p) == 0, "已经是普通文件：再拆一次什么都不做");
  ok(lr_cow_break(&c, "/proc/self/fd/0") == 0, "/proc 下面的不碰");

  /* 安全网：绕开拆开直接写仓库里那份（非 root 时）→ 失败 */
  if (geteuid() != 0) {
    int fd = open(ta, O_WRONLY);
    ok(fd < 0 && errno == EACCES, "★ 安全网：直接以写方式打开仓库里那份 → EACCES");
    if (fd >= 0) close(fd);
  } else {
    printf("· 安全网那一格要普通用户（root 不看权限位）—— 考卷里用 setpriv 换成普通用户再验\n");
  }

  /* l2s 不认仓库里的东西（不然删最后一个「硬链接」会连共享内容一起删） */
  char meta[512];
  snprintf(meta, sizeof meta, "%s/meta", tmp);
  lr_l2s_t s = { l2s, meta };
  ok(!lr_l2s_target_in(&s, ta), "★ l2s 不把共享仓库里的内容当它的账");
  char other[600];
  snprintf(other, sizeof other, "%s/.l2s.x.1", l2s);
  ok(lr_l2s_target_in(&s, other), "l2s 自己的照旧认");

  /* 清理：b 和 base 还指着 → 不删；删掉 b、base 的链接之后再清理 → 删 */
  long removed = -1;
  const char *roots[] = { tmp };
  ok(lr_cow_gc(&c, roots, 1, &removed) == 0 && removed == 0, "清理：都有人用，一份都不删");
  {
    /* 断电 / 被杀留下的临时文件：建它的进程已经不在了的删；还在的、形状不对的、目录不碰 */
    char dead[4200], mine[4200], odd[4200], dirlike[4200], base[4200];
    snprintf(dead, sizeof dead, "%s/.cow-brk-999999999-0123456789abcdef", b);
    snprintf(mine, sizeof mine, "%s/.cow-ln-%d-0123456789abcdef", b, (int)getpid());
    snprintf(odd, sizeof odd, "%s/.cow-brk-999999999-xyz", b);
    snprintf(dirlike, sizeof dirlike, "%s/.cow-brk-999999998-0123456789abcdef", b);
    snprintf(base, sizeof base, "%s/.cow-base", b);
    int f1 = open(dead, O_WRONLY | O_CREAT, 0600), f2 = open(mine, O_WRONLY | O_CREAT, 0600), f3 = open(odd, O_WRONLY | O_CREAT, 0600);
    close(f1); close(f2); close(f3);
    mkdir(dirlike, 0700);
    mkdir(base, 0700);
    ok(lr_cow_gc(&c, roots, 1, &removed) == 0 && removed == 0, "清理（带着几个临时文件）照常");
    ok(access(dead, F_OK) != 0, "★ 建它的进程不在了的临时文件：删了");
    ok(access(mine, F_OK) == 0, "★ 建它的进程还在的：不碰");
    ok(access(odd, F_OK) == 0 && access(dirlike, F_OK) == 0 && access(base, F_OK) == 0, "★ 名字形状不对的、目录（.cow-base 模板）：不碰");
    unlink(mine); unlink(odd); rmdir(dirlike); rmdir(base);
  }
  unlink(q);
  unlink(p0);
  ok(lr_cow_gc(&c, roots, 1, &removed) == 0 && removed == 1 && access(ta, F_OK) != 0, "清理：x.txt 那份没人用了 → 删掉（只删这一份）");
  snprintf(p, sizeof p, "%s/run.sh", b);
  char tr[4096];
  ok(lr_cow_link_of(&c, p, tr, sizeof tr) && access(tr, F_OK) == 0, "run.sh 那份还有人用 → 还在");
  const char *bad[] = { "/no/such/root" };
  ok(lr_cow_gc(&c, bad, 1, &removed) != 0, "★ 有一个 root 看不了就一份都不删（那下面的链接收不到）");
  /* 挪进 .git 里的链接照样算有人用（清理不跳过 .git） */
  char gitdir[600], moved[700];
  snprintf(gitdir, sizeof gitdir, "%s/.git", b);
  mkdir(gitdir, 0755);
  snprintf(moved, sizeof moved, "%s/run.sh", gitdir);
  ok(rename(p, moved) == 0 && lr_cow_gc(&c, roots, 1, &removed) == 0 && removed == 0 && access(tr, F_OK) == 0, "★ 挪进 .git 里的链接照样算有人用");
  ok(rename(moved, p) == 0, "挪回来");
  /* 一个打不开的子目录（guest 里 chmod 000 过的）：里面的链接收不到 → 整个不删（非 root 时；root 不看权限位） */
  if (geteuid() != 0) {
    char hid[700];
    snprintf(hid, sizeof hid, "%s/src/hid", b);
    char lk2[800];
    snprintf(lk2, sizeof lk2, "%s/run.sh", hid);
    mkdir(hid, 0755);
    ok(rename(p, lk2) == 0 && chmod(hid, 0) == 0, "准备：把 run.sh 的链接挪进一个打不开的目录");
    ok(lr_cow_gc(&c, roots, 1, &removed) != 0 && removed == 0 && access(tr, F_OK) == 0, "★ 有一个子目录打不开就一份都不删（不然里面那个文件的内容就没了）");
    ok(chmod(hid, 0755) == 0 && rename(lk2, p) == 0, "挪回来");
  } else {
    printf("· 打不开的子目录那一格要普通用户（root 不看权限位）\n");
  }

  /* 路径比 PATH_MAX 还长的地方（深的 node_modules）里的链接照样算有人用 —— 按路径扫的话 snprintf 截断、整个清理就做不了了 */
  {
    char cwd[4096];
    if (!getcwd(cwd, sizeof cwd)) cwd[0] = 0;
    char longn[201];
    memset(longn, 'n', 200);
    longn[200] = 0;
    int okdeep = chdir(b) == 0;
    for (int i = 0; okdeep && i < 24; i++) okdeep = (mkdir(longn, 0755) == 0 || errno == EEXIST) && chdir(longn) == 0;
    ok(okdeep && rename(p, "run.sh") == 0, "准备：把 run.sh 的链接挪进一个 4800 多字节深的目录");
    ok(lr_cow_gc(&c, roots, 1, &removed) == 0 && removed == 0 && access(tr, F_OK) == 0, "★ 路径比 PATH_MAX 还长的地方的链接照样算有人用");
    ok(rename("run.sh", p) == 0, "挪回来");
    if (cwd[0] && chdir(cwd) != 0) printf("（回不到原来的目录）\n");
  }
  /* 模板里有一个 l2s 的硬链接（写透的）：克隆出来的是一份独立的普通文件，不是照抄那个链接（照抄 = 两边写的是同一个文件） */
  {
    char hl[600], hlink[800], src2[600], dst2[600], got[800];
    snprintf(hl, sizeof hl, "%s/.l2s.hard.1", l2s);
    write_file(hl, "hard\n", 0644);
    snprintf(src2, sizeof src2, "%s/tpl", tmp);
    snprintf(dst2, sizeof dst2, "%s/cp", tmp);
    mkdir(src2, 0755);
    mkdir(dst2, 0755);
    snprintf(hlink, sizeof hlink, "%s/h.txt", src2);
    ok(symlink(hl, hlink) == 0 && lr_cow_clone_tree(&c, src2, dst2) == 0, "克隆一个带着 l2s 硬链接的模板");
    snprintf(got, sizeof got, "%s/h.txt", dst2);
    ok(!is_link(got) && strcmp(read_file(got), "hard\n") == 0, "★ 副本里那个是普通文件、内容对");
    write_file(got, "changed\n", 0644);
    ok(strcmp(read_file(hl), "hard\n") == 0, "★ 改副本那个，l2s 那份（模板指着的）不变");
  }

  /* 克隆跨文件系统：直接说做不了（收进仓库是 rename） */
  ok(lr_cow_clone_tree(&c, "/proc/self", a) == -EXDEV || lr_cow_clone_tree(&c, "/proc/self", a) < 0, "跨文件系统的克隆当场失败");

  /* ── 事后去重（lr_cow_dedup_tree）──────────────────────────────── */
  {
    char ref[512], dst[512], ref2[512];
    snprintf(ref, sizeof ref, "%s/dref", tmp);
    snprintf(dst, sizeof dst, "%s/ddst", tmp);
    snprintf(ref2, sizeof ref2, "%s/dref2", tmp);
    mkdir(ref, 0755);
    mkdir(dst, 0755);
    mkdir(ref2, 0755);

    char dsub1[600], dsub2[600];
    snprintf(dsub1, sizeof dsub1, "%s/sub", ref); mkdir(dsub1, 0755);
    snprintf(dsub2, sizeof dsub2, "%s/sub", dst); mkdir(dsub2, 0755);
    snprintf(dsub1, sizeof dsub1, "%s/.cache", ref); mkdir(dsub1, 0755);
    snprintf(dsub2, sizeof dsub2, "%s/.cache", dst); mkdir(dsub2, 0755);

    char bigA[8192 + 1], bigB[8192 + 1];
    memset(bigA, 'A', 8192); bigA[8192] = 0;
    memset(bigB, 'B', 8192); bigB[8192] = 0;

    char f1r[700], f1d[700], f2r[700], f2d[700], f3r[700], f3d[700], f4r[700], f4d[700], f5r[700], f5d[700], f6r[700], f6d[700], f7r[700], f7d[700];
    snprintf(f1r, sizeof f1r, "%s/sub/same.js", ref); write_file(f1r, bigA, 0644);
    snprintf(f1d, sizeof f1d, "%s/sub/same.js", dst); write_file(f1d, bigA, 0644);
    snprintf(f2r, sizeof f2r, "%s/sub/diff.js", ref); write_file(f2r, bigA, 0644);
    snprintf(f2d, sizeof f2d, "%s/sub/diff.js", dst); write_file(f2d, bigB, 0644);
    snprintf(f3r, sizeof f3r, "%s/sub/mode.sh", ref); write_file(f3r, bigA, 0755);
    snprintf(f3d, sizeof f3d, "%s/sub/mode.sh", dst); write_file(f3d, bigA, 0644);
    snprintf(f4r, sizeof f4r, "%s/sub/tiny.js", ref); write_file(f4r, "tiny", 0644);
    snprintf(f4d, sizeof f4d, "%s/sub/tiny.js", dst); write_file(f4d, "tiny", 0644);
    snprintf(f5r, sizeof f5r, "%s/.cache/c.bin", ref); write_file(f5r, bigA, 0644);
    snprintf(f5d, sizeof f5d, "%s/.cache/c.bin", dst); write_file(f5d, bigA, 0644);
    snprintf(f6r, sizeof f6r, "%s/.package-lock.json", ref); write_file(f6r, bigA, 0644);
    snprintf(f6d, sizeof f6d, "%s/.package-lock.json", dst); write_file(f6d, bigA, 0644);
    snprintf(f7r, sizeof f7r, "%s/sub/xattr.js", ref); write_file(f7r, bigA, 0644);
    snprintf(f7d, sizeof f7d, "%s/sub/xattr.js", dst); write_file(f7d, bigA, 0644);
    const int dxs = setxattr(f7d, "user.keep", "yes", 3, 0);

    const char *skips[] = { ".cache", ".package-lock.json" };
    lr_cow_dedup_stats_t st;
    ok(lr_cow_dedup_tree(&c, ref, dst, 4097, skips, 2, &st) == 0, "去重跑通");
    ok(st.linked == 1 && st.adopted == 1 && st.saved == 8192, "★ 只替换达标且全同的那 1 个普通文件（8192 B）");
    char tr1[4096], tr2[4096];
    ok(lr_cow_link_of(&c, f1r, tr1, sizeof tr1) && lr_cow_link_of(&c, f1d, tr2, sizeof tr2) && strcmp(tr1, tr2) == 0, "★ ref 和 dst 指同一份共享内容");
    ok(!is_link(f2d) && !is_link(f3d) && !is_link(f4d) && !is_link(f5d) && !is_link(f6d), "★ 内容不等 / 权限不等 / 小于阈值 / 跳过目录和标记：全保持普通文件");
    if (!dxs) ok(!is_link(f7d), "★ 带 user.* 扩展属性的：跳过不替换");

    /* 修改 dst 里被去重的文件（先拆开）→ 不串改 ref 和仓库 */
    ok(lr_cow_break(&c, f1d) == 0 && !is_link(f1d), "去重后的文件拆开成普通文件");
    write_file(f1d, "mutated-dst\n", 0644);
    ok(lr_cow_link_of(&c, f1r, tr1, sizeof tr1) && memcmp(read_file(f1r), "AAAA", 4) == 0, "★ 改 dst 不串到 ref 和仓库");

    /* ref 已经是共享链接（上一步收进来的），dst 放回同内容普通文件再跑一趟：adopted == 0 */
    write_file(f1d, bigA, 0644);
    ok(lr_cow_dedup_tree(&c, ref, dst, 4097, skips, 2, &st) == 0 && st.linked == 1 && st.adopted == 0, "ref 已共享时不再重复收进仓库");
    /* 再跑一遍幂等 */
    ok(lr_cow_dedup_tree(&c, ref, dst, 4097, skips, 2, &st) == 0 && st.linked == 0 && st.relinked == 0 && st.adopted == 0 && st.saved == 0, "重复跑幂等：0 替换");

    /* relink：dst 已经指向另一个独立的仓库项（ref2 克隆出来的），再与 ref 去重 → 改指 ref 那一份、旧项随后可被 GC 清掉 */
    char r2s[600], r2f[700], dcl[512];
    snprintf(r2s, sizeof r2s, "%s/sub", ref2); mkdir(r2s, 0755);
    snprintf(r2f, sizeof r2f, "%s/sub/same.js", ref2); write_file(r2f, bigA, 0644);
    snprintf(dcl, sizeof dcl, "%s/dcl", tmp); mkdir(dcl, 0755);
    ok(lr_cow_clone_tree(&c, ref2, dcl) == 0, "准备另一个独立克隆出来的副本");
    char dclf[700], old_tgt[4096], new_tgt[4096];
    snprintf(dclf, sizeof dclf, "%s/sub/same.js", dcl);
    ok(lr_cow_link_of(&c, dclf, old_tgt, sizeof old_tgt) && strcmp(old_tgt, tr1) != 0, "它原本指着仓库里另一份");
    unlink(r2f); /* 删掉 ref2 的那一份，让 old_tgt 只剩 dclf 指着 */
    ok(lr_cow_dedup_tree(&c, ref, dcl, 4097, skips, 2, &st) == 0 && st.relinked == 1 && st.linked == 0, "★ relinked：改指到 ref 那一份");
    ok(lr_cow_link_of(&c, dclf, new_tgt, sizeof new_tgt) && strcmp(new_tgt, tr1) == 0, "确实换成了 ref 的仓库路径");
    long gc_rem = 0;
    ok(lr_cow_gc(&c, roots, 1, &gc_rem) == 0 && gc_rem >= 1 && access(old_tgt, F_OK) != 0, "★ relink 之后 GC 删掉了旧的那份孤儿内容");

    /* ref == dst → 无操作 */
    ok(lr_cow_dedup_tree(&c, ref, ref, 0, NULL, 0, &st) == 0 && st.linked == 0 && st.relinked == 0, "ref == dst 时直接返回 0");

    /* 深目录（> PATH_MAX，4800+ 字节）：去重不截断 */
    {
      char cwd[4096];
      if (!getcwd(cwd, sizeof cwd)) cwd[0] = 0;
      char longn[201];
      memset(longn, 'd', 200); longn[200] = 0;
      char deep_ref[512], deep_dst[512];
      snprintf(deep_ref, sizeof deep_ref, "%s/deep_ref", tmp); mkdir(deep_ref, 0755);
      snprintf(deep_dst, sizeof deep_dst, "%s/deep_dst", tmp); mkdir(deep_dst, 0755);
      int dr = chdir(deep_ref) == 0;
      for (int i = 0; dr && i < 24; i++) dr = mkdir(longn, 0755) == 0 && chdir(longn) == 0;
      if (dr) write_file("deep.js", bigA, 0644);
      int dd = chdir(deep_dst) == 0;
      for (int i = 0; dd && i < 24; i++) dd = mkdir(longn, 0755) == 0 && chdir(longn) == 0;
      if (dd) write_file("deep.js", bigA, 0644);
      ok(dr && dd && lr_cow_dedup_tree(&c, deep_ref, deep_dst, 4097, NULL, 0, &st) == 0 && st.linked == 1, "★ 路径超 PATH_MAX 的深目录去重成功");
      ok(is_link("deep.js"), "深目录里的文件确实换成了共享链接");
      if (cwd[0] && chdir(cwd) != 0) printf("（回不到原来的目录）\n");
    }

    /* 跨文件系统 → 失败 */
    ok(lr_cow_dedup_tree(&c, "/proc/self", dst, 0, NULL, 0, &st) < 0, "跨文件系统的去重当场失败");
  }

  /* ── l2s 孤儿与残留 .count 清理（lr_cow_gc_l2s）──────────────────────── */
  {
    char gtmp[512], gl2s[550], gmeta[550], groot[550], gcow_dir[600];
    snprintf(gtmp, sizeof gtmp, "%s/l2sgc", tmp);
    snprintf(gl2s, sizeof gl2s, "%s/l2s", gtmp);
    snprintf(gmeta, sizeof gmeta, "%s/meta", gtmp);
    snprintf(groot, sizeof groot, "%s/root", gtmp);
    snprintf(gcow_dir, sizeof gcow_dir, "%s/.cow", gl2s);
    mkdir(gtmp, 0755);
    mkdir(gl2s, 0755);
    mkdir(gmeta, 0755);
    mkdir(groot, 0755);

    lr_cow_t gc_cow;
    ok(lr_cow_init(&gc_cow, gl2s) == 0, "l2s gc: init");
    lr_l2s_t gc_l2s = { gl2s, gmeta };

    /* 1) keep：有符号链接指向它；drop：直接 unlink 符号链接留下孤儿；deep：藏在超 PATH_MAX 深目录里；nonl2s：非 .l2s. 前缀文件 */
    char keep_a[600], keep_b[600], drop_a[600], drop_b[600], nonl2s[600], orphan_cnt[600], keep_tgt[4096], drop_tgt[4096];
    snprintf(keep_a, sizeof keep_a, "%s/keep_a", groot);
    snprintf(keep_b, sizeof keep_b, "%s/keep_b", groot);
    snprintf(drop_a, sizeof drop_a, "%s/drop_a", groot);
    snprintf(drop_b, sizeof drop_b, "%s/drop_b", groot);
    snprintf(nonl2s, sizeof nonl2s, "%s/custom.keep", gl2s);
    snprintf(orphan_cnt, sizeof orphan_cnt, "%s/.l2s.gone.99.count", gmeta);
    write_file(keep_a, "keep-content", 0644);
    write_file(drop_a, "drop-content", 0644);
    write_file(nonl2s, "not-l2s", 0644);
    write_file(orphan_cnt, "2\n", 0644);

    int h = 0;
    ok(lr_l2s_make_link(&gc_l2s, keep_a, keep_b, 0, &h) == 0 && h == 1, "l2s gc: 建 keep 硬链接");
    ok(lr_l2s_make_link(&gc_l2s, drop_a, drop_b, 0, &h) == 0 && h == 1, "l2s gc: 建 drop 硬链接");
    uint64_t nl = 0;
    ok(lr_l2s_lookup(&gc_l2s, keep_a, keep_tgt, sizeof keep_tgt, &nl), "l2s gc: 读 keep 真路径");
    ok(lr_l2s_lookup(&gc_l2s, drop_a, drop_tgt, sizeof drop_tgt, &nl), "l2s gc: 读 drop 真路径");

    char keep_cnt[4200], drop_cnt[4200], lock_p[600];
    snprintf(keep_cnt, sizeof keep_cnt, "%s/%s.count", gmeta, strrchr(keep_tgt, '/') + 1);
    snprintf(drop_cnt, sizeof drop_cnt, "%s/%s.count", gmeta, strrchr(drop_tgt, '/') + 1);
    snprintf(lock_p, sizeof lock_p, "%s/.lock", gmeta);

    /* 把 keep_b 挪到 > PATH_MAX 的深目录里，keep_a 删掉（绕过 lr_l2s_unlink） */
    {
      char cwd[4096];
      if (!getcwd(cwd, sizeof cwd)) cwd[0] = 0;
      char deepbase[600];
      snprintf(deepbase, sizeof deepbase, "%s/deep", groot);
      mkdir(deepbase, 0755);
      char longn[201];
      memset(longn, 'x', 200);
      longn[200] = 0;
      int dok = chdir(deepbase) == 0;
      for (int i = 0; dok && i < 24; i++) dok = mkdir(longn, 0755) == 0 && chdir(longn) == 0;
      ok(dok && rename(keep_b, "deep_keep") == 0, "l2s gc: 把 keep 链接挪进超 PATH_MAX 深目录");
      if (cwd[0] && chdir(cwd) != 0) printf("（回不到原来的目录）\n");
    }
    unlink(keep_a);

    /* 绕过 lr_l2s_unlink 直接删掉 drop 的两条符号链接 → drop_tgt 与 drop_cnt 变成孤儿 */
    unlink(drop_a);
    unlink(drop_b);

    /* 如果存在一个打不开的子目录（非 root 时）：一份都不删 */
    const char *groots[] = { groot };
    long rcow = -1, rl2s = -1;
    if (geteuid() != 0) {
      char hid[600];
      snprintf(hid, sizeof hid, "%s/hid", groot);
      mkdir(hid, 0000);
      ok(lr_cow_gc_l2s(&gc_cow, &gc_l2s, groots, 1, &rcow, &rl2s) < 0 && rl2s == 0, "l2s gc: 有打不开的目录就失败且不删");
      ok(access(drop_tgt, F_OK) == 0 && access(drop_cnt, F_OK) == 0 && access(orphan_cnt, F_OK) == 0, "l2s gc: 失败时孤儿与 .count 全保留");
      rmdir(hid);
    }

    ok(lr_cow_gc_l2s(&gc_cow, &gc_l2s, groots, 1, &rcow, &rl2s) == 0 && rcow == 0 && rl2s == 1, "★ l2s gc: 删掉唯一的孤儿 .l2s.*（rl2s == 1）");
    ok(access(drop_tgt, F_OK) != 0 && access(drop_cnt, F_OK) != 0, "★ l2s gc: 孤儿真文件与它的 .count 已删");
    ok(access(orphan_cnt, F_OK) != 0, "★ l2s gc: 没有真文件的残留 .count 已删");
    ok(access(keep_tgt, F_OK) == 0 && access(keep_cnt, F_OK) == 0, "★ l2s gc: 深目录里还有符号链接的 .l2s.* 与 .count 还在");
    ok(access(nonl2s, F_OK) == 0 && access(lock_p, F_OK) == 0, "l2s gc: 非 .l2s. 文件和 .lock 不碰");
    ok(strcmp(read_file(keep_tgt), "keep-content") == 0, "keep 真文件内容完好");
    lr_cow_free(&gc_cow);
  }

  lr_cow_free(&c);
  char cmd[600];
  snprintf(cmd, sizeof cmd, "chmod -R u+w %s; rm -rf %s", tmp, tmp);
  if (system(cmd) != 0) printf("（清理临时目录没成）\n");
  printf(fails ? "\n%d 条没过\n" : "\n全过\n", fails);
  return fails ? 1 : 0;
}

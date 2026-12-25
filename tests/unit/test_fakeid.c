/* creds.c 的单元测试：假 root 下按内核规矩记身份。每一格的期望值照 kernel/sys.c 推的。 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "leanroot/core/bpf.h"
#include "leanroot/core/creds.h"

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else { printf("✗ %s\n", what); fails++; }
}
#define U LR_ID_UNCHANGED
static int ids_are(const lr_idset_t *s, uint32_t r, uint32_t e, uint32_t sv, uint32_t fs) {
  return s->r == r && s->e == e && s->s == sv && s->fs == fs;
}

int main(void) {
  lr_creds_t c;

  /* 1. 起来就是 root：全 0、没有附加组 */
  lr_creds_init(&c);
  ok(ids_are(&c.uid, 0, 0, 0, 0) && ids_are(&c.gid, 0, 0, 0, 0) && c.ngroups == 0, "起来全是 0、没有附加组");

  /* 2. sshd-auth 的 permanently_set_uid：setgroups(1,{22}) → setresgid(22,22,22) → setresuid(22,22,22)，然后核「回不去」 */
  uint32_t g22 = 22;
  ok(lr_creds_setgroups(&c, &g22, 1) == 0 && c.ngroups == 1 && c.groups[0] == 22, "root 设附加组");
  ok(lr_creds_setid(&c, LR_ID_GID, LR_SETRES, 22, 22, 22) == 0 && ids_are(&c.gid, 22, 22, 22, 22), "setresgid(22,22,22)");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRES, 22, 22, 22) == 0 && ids_are(&c.uid, 22, 22, 22, 22), "setresuid(22,22,22)");
  ok(lr_creds_setid(&c, LR_ID_GID, LR_SET, 0, U, U) == -EPERM, "降权之后 setgid(0) 回 EPERM（sshd 核的就是这个）");
  ok(lr_creds_setid(&c, LR_ID_GID, LR_SETRES, U, 0, U) == -EPERM, "setegid(0) 也回 EPERM");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SET, 0, U, U) == -EPERM, "setuid(0) 回 EPERM");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRES, U, 0, U) == -EPERM, "seteuid(0) 回 EPERM");
  ok(ids_are(&c.uid, 22, 22, 22, 22) && ids_are(&c.gid, 22, 22, 22, 22), "失败的那几次一个字都没改");
  ok(lr_creds_setgroups(&c, NULL, 0) == -EPERM, "降权之后 setgroups 回 EPERM");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SET, 22, U, U) == 0, "设成自己现在的 uid 照样成");

  /* 3. 临时降权再恢复：seteuid(1000) 之后真的、保存的还是 0，seteuid(0) 回得去 */
  lr_creds_free(&c);
  lr_creds_init(&c);
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRES, U, 1000, U) == 0 && ids_are(&c.uid, 0, 1000, 0, 1000), "seteuid(1000)：真 0 / 有效 1000 / 保存 0");
  ok(lr_creds_setid(&c, LR_ID_GID, LR_SET, 5, U, U) == -EPERM, "有效 uid 不是 0 时 setgid(5) 回 EPERM（CAP_SETGID 跟着有效 uid 走）");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRES, U, 0, U) == 0 && ids_are(&c.uid, 0, 0, 0, 0), "seteuid(0) 回得去（0 是真的 / 保存的）");

  /* 4. setreuid（root）：两格都给 → 保存的跟着有效的走 */
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRE, 1000, 1000, U) == 0 && ids_are(&c.uid, 1000, 1000, 1000, 1000), "root setreuid(1000,1000)：三格都是 1000");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRE, U, 0, U) == -EPERM, "之后 setreuid(-1,0) 回 EPERM");

  /* 5. setuid（root）：四格都改，之后回不去 */
  lr_creds_free(&c);
  lr_creds_init(&c);
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SET, 1000, U, U) == 0 && ids_are(&c.uid, 1000, 1000, 1000, 1000), "root setuid(1000)：四格都是 1000");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SET, 0, U, U) == -EPERM, "之后 setuid(0) 回 EPERM");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SET, U, U, U) == -EINVAL, "setuid(-1) 回 EINVAL");

  /* 6. 没特权的 setuid 只改有效的和文件系统的：真 1000 / 有效 1000 / 保存 0 → setuid(0) */
  lr_creds_free(&c);
  lr_creds_init(&c);
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRES, 1000, 1000, 0) == 0, "root setresuid(1000,1000,0)");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SET, 0, U, U) == 0 && ids_are(&c.uid, 1000, 0, 0, 0), "setuid(0)（0 是保存的）：只改有效 / 文件系统，真的还是 1000");

  /* 7. setreuid 没特权：只许在真 / 有效里换；有效改成不等于原来真的 → 保存的跟上 */
  lr_creds_free(&c);
  lr_creds_init(&c);
  lr_creds_setid(&c, LR_ID_UID, LR_SETRES, 1000, 2000, 3000);
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRE, 3000, U, U) == -EPERM, "没特权 setreuid(保存的那个, -1)：真 uid 只许换成真 / 有效的，回 EPERM");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETRE, U, 3000, U) == 0 && ids_are(&c.uid, 1000, 3000, 3000, 3000), "setreuid(-1, 保存的)：有效 = 保存 = 3000");

  /* 8. setfsuid：永远回原来那个；没权限就不改 */
  lr_creds_free(&c);
  lr_creds_init(&c);
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETFS, 1000, U, U) == 0 && c.uid.fs == 1000 && c.uid.e == 0, "root setfsuid(1000)：回原来的 0，只改文件系统那一格");
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETFS, 5, U, U) == 1000 && c.uid.fs == 5, "再 setfsuid(5)：回 1000");
  lr_creds_setid(&c, LR_ID_UID, LR_SET, 7, U, U);
  ok(lr_creds_setid(&c, LR_ID_UID, LR_SETFS, 0, U, U) == 7 && c.uid.fs == 7, "降权之后 setfsuid(0)：回 7、不改");

  /* 9. getgroups 的几种 size */
  lr_creds_free(&c);
  lr_creds_init(&c);
  uint32_t gs[3] = { 10, 20, 30 };
  lr_creds_setgroups(&c, gs, 3);
  ok(lr_creds_getgroups(&c, 0) == 3, "getgroups(0) 回个数");
  ok(lr_creds_getgroups(&c, 2) == -EINVAL, "getgroups 给的地方不够回 EINVAL");
  ok(lr_creds_getgroups(&c, 8) == 3 && c.groups[2] == 30, "getgroups 够 → 回个数");
  ok(lr_creds_setgroups(&c, gs, LR_NGROUPS_MAX + 1) == -EINVAL, "setgroups 超过 NGROUPS_MAX 回 EINVAL");

  /* 10. fork 拷一份（深拷贝）；exec 后保存的跟着有效的走 */
  lr_creds_t child;
  lr_creds_init(&child);
  ok(lr_creds_copy(&child, &c) == 0 && child.ngroups == 3 && child.groups != c.groups && child.groups[1] == 20, "fork：附加组是自己的一份");
  lr_creds_setid(&child, LR_ID_UID, LR_SETRES, 1000, 0, 5);
  lr_creds_exec(&child, NULL, NULL);
  ok(ids_are(&child.uid, 1000, 0, 0, 0), "exec：保存的、文件系统的跟着有效的走");
  ok(c.uid.r == 0, "子进程改身份不影响父进程");
  lr_creds_free(&child);
  lr_creds_free(&c);

  /* 11. chown 一族的答案：有特权一律成；降了权的只能「改成」自己、属组得是自己在的 */
  {
    lr_creds_t r0, u;
    lr_creds_init(&r0);
    ok(lr_creds_chown(&r0, 1234, 5678) == 0, "root：chown 给谁都成");
    lr_creds_init(&u);
    lr_creds_setid(&u, LR_ID_GID, LR_SETRES, 70, 70, 70);
    uint32_t g2[2] = { 70, 100 };
    lr_creds_setgroups(&u, g2, 2);
    lr_creds_setid(&u, LR_ID_UID, LR_SETRES, 70, 70, 70);
    ok(lr_creds_chown(&u, 0, LR_ID_UNCHANGED) == -EPERM, "降了权：chown root → EPERM");
    ok(lr_creds_chown(&u, 71, LR_ID_UNCHANGED) == -EPERM, "降了权：chown 别人 → EPERM");
    ok(lr_creds_chown(&u, 70, LR_ID_UNCHANGED) == -EPERM, "降了权：没记过的文件（归 root）chown 成自己 → EPERM（不是属主）");
    ok(lr_creds_chown(&u, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0, "两个都不改 → 成");
    ok(lr_creds_chown(&u, LR_ID_UNCHANGED, 100) == -EPERM, "没记过的（归 root）chgrp 到自己在的附加组 → EPERM");
    {
      const lr_owner_t mine70 = {70, 70};
      lr_owner_t out;
      ok(lr_owner_chown(&u, &mine70, 70, LR_ID_UNCHANGED, &out) == 0 && lr_owner_chown(&u, &mine70, LR_ID_UNCHANGED, 100, &out) == 0 && out.gid == 100,
         "自己的文件：chown 成自己、chgrp 到自己在的附加组 → 成");
    }
    ok(lr_creds_chown(&u, LR_ID_UNCHANGED, 0) == -EPERM, "chgrp 到不在的组 → EPERM");
    lr_creds_free(&u);
    lr_creds_free(&r0);
  }

  /* 用户命名空间（userns.c、creds.c 下半段）。期望照 user_namespaces(7) 和内核 map_write 的规矩推的 */
  {
    lr_idext_t m[4];
    ok(lr_userns_parse_map("0 0 1\n", 6, m, 4) == 1 && m[0].first == 0 && m[0].lower == 0 && m[0].count == 1, "表：一行");
    ok(lr_userns_parse_map("0 0 1\n5 9 2", 12, m, 4) == 2 && m[1].first == 5 && m[1].lower == 9 && m[1].count == 2, "表：两行（最后没换行）");
    ok(lr_userns_parse_map("0 0 0\n", 6, m, 4) == -EINVAL, "表：个数 0 → EINVAL");
    ok(lr_userns_parse_map("0 0 1 x\n", 8, m, 4) == -EINVAL, "表：行尾有别的 → EINVAL");
    ok(lr_userns_parse_map("0 0 5\n3 9 1\n", 12, m, 4) == -EINVAL, "表：上一层那边重叠 → EINVAL");
    ok(lr_userns_parse_map("0 0 5\n9 3 1\n", 12, m, 4) == -EINVAL, "表：这一层那边重叠 → EINVAL");
    ok(lr_userns_parse_map("\n", 1, m, 4) == -EINVAL, "表：空行 → EINVAL");
    ok(lr_userns_parse_map("4294967295 0 1\n", 15, m, 4) == -EINVAL, "表：-1 不是一个 id → EINVAL");

    /* 最外面的 root unshare：65534、能力全有；映射自己（0 0 1）谁都能写，映射别人要在上一层有能力（它在新的一层里，上一层没有） */
    lr_creds_t a, w;
    lr_creds_init(&a);
    ok(lr_creds_unshare_user(&a, 0) == 0 && lr_userns_level(a.ns) == 1, "unshare 一层");
    ok(lr_creds_show(&a, LR_ID_UID, a.uid.e) == LR_OVERFLOW_ID, "没映射：自己是 65534");
    ok(lr_creds_capable(&a, LR_CAP_SYS_ADMIN) && !lr_creds_ns_capable(&a, NULL, LR_CAP_SYS_ADMIN), "在新的一层有能力、在最外面那一层没有");
    ok(lr_creds_write_map(a.ns, LR_ID_UID, &a, &a, "0 1000 1\n", 9, 0) == -EPERM, "映射别人 → EPERM");
    ok(lr_creds_write_map(a.ns, LR_ID_UID, &a, &a, "0 0 1\n", 6, 3) == -EINVAL, "写的位置不是 0 → EINVAL");
    ok(lr_creds_write_map(a.ns, LR_ID_UID, &a, &a, "0 0 1\n", 6, 0) == 6, "映射自己 → 成");
    ok(lr_creds_write_map(a.ns, LR_ID_UID, &a, &a, "0 0 1\n", 6, 0) == -EPERM, "写第二次 → EPERM");
    ok(lr_creds_show(&a, LR_ID_UID, a.uid.e) == 0, "映射过：自己是 0");
    ok(lr_creds_write_map(a.ns, LR_ID_GID, &a, &a, "0 0 1\n", 6, 0) == -EPERM, "gid_map：没先 deny setgroups → EPERM");
    ok(lr_userns_write_setgroups(a.ns, "deny\n", 5, 0) == 5 && lr_creds_write_map(a.ns, LR_ID_GID, &a, &a, "0 0 1\n", 6, 0) == 6, "deny 之后 gid_map → 成");
    ok(lr_userns_write_setgroups(a.ns, "allow\n", 6, 0) == -EPERM, "deny 过不许再 allow");
    uint32_t g0 = 0;
    ok(lr_creds_setgroups(&a, &g0, 1) == -EPERM, "deny 过：setgroups → EPERM");
    ok(lr_creds_setid(&a, LR_ID_UID, LR_SET, 5, U, U) == -EINVAL, "setuid 到没映射的 → EINVAL");
    ok(lr_creds_chown(&a, 1000, LR_ID_UNCHANGED) == -EINVAL, "chown 给没映射的 → EINVAL");
    char *shown = lr_userns_show_map(a.ns, LR_ID_UID, a.ns);
    ok(shown && !strcmp(shown, "         0          0          1\n"), "uid_map 读出来的样子");
    free(shown);

    /* 外面另一个 root 替它写（在上一层有能力）；setns 进去；降了权的进不去 */
    lr_creds_init(&w);
    ok(lr_creds_ns_capable(&w, a.ns, LR_CAP_SYS_ADMIN), "建它的（有效 uid 一样）在下面那一层有能力");
    ok(lr_creds_setns_user(&w, a.ns) == 0 && w.ns == a.ns && lr_creds_capable(&w, LR_CAP_SYS_ADMIN), "setns 进去、能力全有");
    ok(lr_creds_setns_user(&w, a.ns) == -EINVAL, "进自己现在这一层 → EINVAL");
    lr_creds_free(&w);
    lr_creds_init(&w);
    lr_creds_setid(&w, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    ok(lr_creds_setns_user(&w, a.ns) == -EPERM, "降了权的、不是它建的 → EPERM");
    ok(lr_creds_unshare_user(&w, 1) == -EPERM, "chroot 过的不许建");
    lr_creds_free(&w);

    /* exec 之后：那一层的 0 映射着、有效 uid 是它 → 能力还在；setuid 离开那一层的 0 → 没了 */
    lr_creds_exec(&a, NULL, NULL);
    ok(lr_creds_capable(&a, LR_CAP_SYS_ADMIN), "exec 之后（是那一层的 0）能力还在");
    lr_creds_free(&a);
    lr_creds_init(&a);
    lr_creds_unshare_user(&a, 0);
    lr_creds_write_map(a.ns, LR_ID_UID, &a, &a, "1000 0 1\n", 9, 0);
    lr_creds_exec(&a, NULL, NULL);
    ok(!lr_creds_capable(&a, LR_CAP_SYS_ADMIN) && lr_creds_show(&a, LR_ID_UID, a.uid.e) == 1000, "那一层的 0 没映射：exec 之后能力没了");
    lr_creds_free(&a);
  }

  /* 12. 能力一位一位地算（期望值照 security/commoncap.c 推、caps 判据在真内核上量过） */
  {
    const uint64_t F = LR_CAP_FULL, CH = LR_CAP_BIT(LR_CAP_CHOWN), NB = LR_CAP_BIT(LR_CAP_NET_BIND_SERVICE);
    lr_creds_t a;
    lr_creds_init(&a);
    ok(a.cap_prm == F && a.cap_eff == F && a.cap_bnd == F && !a.cap_inh && !a.cap_amb, "root 起来：permitted、effective、限定集全有");
    ok(lr_creds_capset(&a, F & ~CH, F, 0) == 0 && !lr_creds_capable(&a, LR_CAP_CHOWN) && lr_creds_capable(&a, LR_CAP_SETUID),
       "capset 丢掉 effective 的 CAP_CHOWN：只有那一样没了");
    ok(lr_creds_chown(&a, 5, 5) == -EPERM && lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 0, 0, 0) == 0, "chown 不行、setuid 照旧");
    ok(lr_creds_capset(&a, F, F, 0) == 0, "permitted 里还有：拿得回来");
    ok(lr_creds_capset(&a, F, F & ~CH, 0) == -EPERM, "effective 不是新 permitted 的子集：EPERM");
    ok(lr_creds_capset(&a, F & ~CH, F & ~CH, 0) == 0 && lr_creds_capset(&a, F & ~CH, F, 0) == -EPERM, "permitted 丢了加不回来");
    int h = 0;
    ok(lr_creds_prctl(&a, 24, LR_CAP_NET_RAW, 0, 0, 0, &h) == 0 && h && lr_creds_prctl(&a, 23, LR_CAP_NET_RAW, 0, 0, 0, &h) == 0 &&
           lr_creds_prctl(&a, 23, 41, 0, 0, 0, &h) == -EINVAL,
       "PR_CAPBSET_DROP / READ；号不对 EINVAL");
    ok(lr_creds_capset(&a, a.cap_eff, a.cap_prm, LR_CAP_BIT(LR_CAP_NET_RAW)) == -EPERM, "inheritable 不出限定集");
    lr_creds_exec(&a, NULL, NULL);
    ok(a.cap_prm == (F & ~LR_CAP_BIT(LR_CAP_NET_RAW)) && a.cap_eff == a.cap_prm, "root exec：permitted = 限定集 | 可继承");
    lr_creds_free(&a);

    /* setuid：全离开 0 清光；keepcaps 留 permitted；有效的离开 0 只清 effective；fsuid 只动文件那几样 */
    lr_creds_init(&a);
    ok(lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 1000, 1000, 1000) == 0 && !a.cap_prm && !a.cap_eff, "setresuid 全离开 0：能力全没");
    lr_creds_free(&a);
    lr_creds_init(&a);
    ok(lr_creds_prctl(&a, 8, 1, 0, 0, 0, &h) == 0 && lr_creds_prctl(&a, 7, 0, 0, 0, 0, &h) == 1, "PR_SET_KEEPCAPS");
    ok(lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 1000, 1000, 1000) == 0 && a.cap_prm == F && !a.cap_eff, "keepcaps：permitted 留着、effective 清掉");
    lr_creds_exec(&a, NULL, NULL);
    ok(!a.cap_prm && !a.cap_eff && lr_creds_prctl(&a, 7, 0, 0, 0, 0, &h) == 0, "不是 root 的 exec：什么都没有、keepcaps 也清掉");
    lr_creds_free(&a);
    lr_creds_init(&a);
    ok(lr_creds_setid(&a, LR_ID_UID, LR_SETRE, (uint32_t)-1, 1000, U) == 0 && !a.cap_eff && a.cap_prm == F, "有效的离开 0：只清 effective");
    ok(lr_creds_setid(&a, LR_ID_UID, LR_SETRE, (uint32_t)-1, 0, U) == 0 && a.cap_eff == F, "回到 0：effective = permitted");
    lr_creds_setid(&a, LR_ID_UID, LR_SETFS, 1000, U, U);
    ok(a.cap_eff == (F & ~LR_CAP_FS_SET), "fsuid 离开 0：文件那几样没了");
    lr_creds_setid(&a, LR_ID_UID, LR_SETFS, 0, U, U);
    ok(a.cap_eff == F, "fsuid 回到 0：拿回来");
    lr_creds_free(&a);

    /* ambient：要 permitted、inheritable 都有；全离开 0 时清掉；非 root exec 后成了 permitted、effective */
    lr_creds_init(&a);
    ok(lr_creds_prctl(&a, 47, 2, LR_CAP_NET_BIND_SERVICE, 0, 0, &h) == -EPERM, "inheritable 里没有：不能 raise");
    lr_creds_capset(&a, F, F, NB);
    ok(lr_creds_prctl(&a, 47, 2, LR_CAP_NET_BIND_SERVICE, 0, 0, &h) == 0 && lr_creds_prctl(&a, 47, 1, LR_CAP_NET_BIND_SERVICE, 0, 0, &h) == 1,
       "PR_CAP_AMBIENT_RAISE / IS_SET");
    lr_creds_prctl(&a, 8, 1, 0, 0, 0, &h);
    lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    ok(!a.cap_amb, "全离开 0：ambient 清掉（keepcaps 也一样）");
    lr_creds_prctl(&a, 47, 2, LR_CAP_NET_BIND_SERVICE, 0, 0, &h);
    lr_creds_exec(&a, NULL, NULL);
    ok(a.cap_prm == NB && a.cap_eff == NB && a.cap_amb == NB, "非 root exec：ambient 那一位成了 permitted、effective");
    lr_creds_free(&a);

    /* securebits：要 CAP_SETPCAP；锁住的变不了；NO_SETUID_FIXUP 让 setuid 不动能力；NOROOT 让 root exec 不给满 */
    lr_creds_init(&a);
    ok(lr_creds_prctl(&a, 28, LR_SECBIT_NO_SETUID_FIXUP | LR_SECBIT_KEEP_CAPS_LOCKED, 0, 0, 0, &h) == 0 &&
           lr_creds_prctl(&a, 8, 1, 0, 0, 0, &h) == -EPERM && lr_creds_prctl(&a, 28, LR_SECBIT_NO_SETUID_FIXUP, 0, 0, 0, &h) == -EPERM,
       "securebits：锁住 keepcaps 之后改不了、解不开");
    ok(lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 1000, 1000, 1000) == 0 && a.cap_eff == F, "NO_SETUID_FIXUP：setuid 不动能力");
    lr_creds_free(&a);
    lr_creds_init(&a);
    lr_creds_prctl(&a, 28, LR_SECBIT_NOROOT, 0, 0, 0, &h);
    lr_creds_exec(&a, NULL, NULL);
    ok(!a.cap_prm && !a.cap_eff, "NOROOT：root exec 之后没有能力");
    lr_creds_free(&a);

    /* no_new_privs；文件能力（effective 的、要的给不全的） */
    lr_creds_init(&a);
    ok(lr_creds_prctl(&a, 38, 1, 0, 0, 0, &h) == 0 && lr_creds_prctl(&a, 39, 0, 0, 0, 0, &h) == 1 && lr_creds_prctl(&a, 38, 0, 0, 0, 0, &h) == -EINVAL,
       "no_new_privs：开了关不掉");
    lr_creds_free(&a);
    lr_creds_init(&a);
    lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    const lr_fcaps_t fc = {NB, 0, 1};
    int sec = 0;
    ok(lr_creds_exec(&a, &fc, &sec) == 0 && a.cap_prm == NB && a.cap_eff == NB && sec, "文件能力：permitted、effective 给了，算提权");
    lr_creds_prctl(&a, 24, LR_CAP_NET_BIND_SERVICE, 0, 0, 0, &h); /* 没 CAP_SETPCAP：丢不了 */
    lr_creds_capset(&a, 0, NB, 0);
    lr_creds_free(&a);
    lr_creds_init(&a);
    lr_creds_setid(&a, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    lr_creds_prctl(&a, 24, LR_CAP_NET_BIND_SERVICE, 0, 0, 0, &h); /* 没能力：EPERM，限定集照旧 */
    lr_creds_t b;
    lr_creds_init(&b);
    lr_creds_prctl(&b, 24, LR_CAP_NET_BIND_SERVICE, 0, 0, 0, &h);
    lr_creds_setid(&b, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    ok(lr_creds_exec(&b, &fc, &sec) == -EPERM && b.uid.s == 1000, "文件要的不在限定集里、又带 effective：exec EPERM");
    lr_creds_free(&b);
    lr_creds_free(&a);
    char st[256];
    lr_creds_init(&a);
    lr_creds_status_caps(&a, st, sizeof st);
    ok(strstr(st, "CapEff:\t000001ffffffffff\n") && strstr(st, "CapInh:\t0000000000000000\n") && strstr(st, "NoNewPrivs:\t0\n"),
       "status 那几行照内核的格式");
    lr_creds_free(&a);
  }

  { /* time 命名空间（内核 kernel/time/namespace.c 的 proc_timens_set_offset / timens_offsets_write） */
    lr_creds_t a;
    lr_creds_init(&a);
    lr_nsobj_t *tn = lr_nsobj_new(LR_NS_TIME, NULL, NULL);
    const long long NOW = 5000ll * 1000000000ll; /* 开机 5000 秒 */
    char o[160];
    lr_timens_show(tn, o, sizeof o);
    ok(!strcmp(o, "monotonic           0         0\nboottime            0         0\n"), "timens_offsets 的格式（%-10s %10lld %9ld）");
    ok(lr_timens_write(tn, &a, "monotonic 10 5\nboottime -20 0\n", 31, 0, NOW, NOW) == 31 && tn->toff[0] == 10000000005ll && tn->toff[1] == -20000000000ll,
       "两行都写进去（往前拨也行）");
    ok(lr_timens_write(tn, &a, "1 7 0\n7 8 0\n", 12, 0, NOW, NOW) == 12 && tn->toff[0] == 7000000000ll && tn->toff[1] == 8000000000ll, "拿钟号写（1、7）");
    ok(lr_timens_write(tn, &a, "monotonic 1 0\nboottime 2 0\nmonotonic 3 0\n", 41, 0, NOW, NOW) == 27 && tn->toff[0] == 1000000000ll,
       "最多认两行：回的是用掉的那两行的长度");
    ok(lr_timens_write(tn, &a, "realtime 1 0\n", 13, 0, NOW, NOW) == -EINVAL, "realtime：EINVAL");
    ok(lr_timens_write(tn, &a, "monotonic 1 1000000000\n", 23, 0, NOW, NOW) == -EINVAL, "纳秒那一格到了十亿：EINVAL");
    ok(lr_timens_write(tn, &a, "monotonic 1 0\n", 14, 3, NOW, NOW) == -EINVAL, "不从头写：EINVAL");
    ok(lr_timens_write(tn, &a, "monotonic -6000 0\n", 18, 0, NOW, NOW) == -ERANGE, "拨到开机之前：ERANGE");
    ok(lr_timens_write(tn, &a, "boottime 9999999999 0\n", 22, 0, NOW, NOW) == -ERANGE, "超过 KTIME_SEC_MAX：ERANGE");
    ok(lr_timens_off(tn, 1) == 1000000000ll && lr_timens_off(tn, 4) == 1000000000ll && lr_timens_off(tn, 6) == 1000000000ll &&
           lr_timens_off(tn, 7) == 2000000000ll && lr_timens_off(tn, 9) == 2000000000ll && lr_timens_off(tn, 0) == 0 && lr_timens_off(NULL, 1) == 0,
       "哪个钟带哪个偏移（MONOTONIC / _RAW / _COARSE、BOOTTIME / _ALARM；REALTIME 不带）");
    lr_creds_t u;
    lr_creds_init(&u);
    lr_creds_setid(&u, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    ok(lr_timens_write(tn, &u, "monotonic 1 0\n", 14, 0, NOW, NOW) == -EPERM, "开的人没有 CAP_SYS_TIME：EPERM");
    ok(lr_timens_setns_ok(&u, tn) == -EPERM && lr_timens_setns_ok(&a, tn) == 0, "setns：要 CAP_SYS_ADMIN");
    tn->tfrozen = 1;
    ok(lr_timens_write(tn, &a, "monotonic 1 0\n", 14, 0, NOW, NOW) == -EACCES, "有进程进去过了：EACCES（格式、能力、范围先查）");
    ok(lr_timens_write(NULL, &a, "monotonic 1 0\n", 14, 0, NOW, NOW) == -EACCES, "最初那一个：EACCES");
    lr_nsobj_t *t2 = lr_nsobj_new(LR_NS_TIME, NULL, tn);
    ok(t2->toff[0] == tn->toff[0] && t2->toff[1] == tn->toff[1] && !t2->tfrozen, "unshare 新建的照上一个抄偏移、没冻住");
    lr_nsobj_unref(t2);
    lr_nsobj_unref(tn);
    lr_creds_free(&u);
    lr_creds_free(&a);
  }

  { /* pid 命名空间（内核 kernel/pid_namespace.c 的 copy_pid_ns / create_pid_namespace / pidns_install、signal.c 的 sig_task_ignored） */
    lr_creds_t a;
    lr_creds_init(&a);
    long err = 0;
    lr_nsobj_t *n1 = lr_pidns_new(NULL, NULL, NULL, &err);
    ok(n1 && !err && n1->plevel == 1 && n1->pparent == NULL && n1->pnext == 1, "unshare：挂在最外面那一层下面、第 1 层、号从 1 起");
    ok(!lr_pidns_new(NULL, n1, NULL, &err) && err == -EINVAL, "孩子进的已经换过一次了：再 unshare EINVAL");
    ok(lr_pidns_alloc(n1) == 1 && lr_pidns_alloc(n1) == 2, "一层的号从 1 起（1 号是 init）");
    lr_nsobj_t *n2 = lr_pidns_new(n1, n1, NULL, &err);
    ok(n2 && n2->plevel == 2 && n2->pparent == n1, "一层套一层");
    ok(lr_pidns_at(n2, 1) == n1 && lr_pidns_at(n2, 2) == n2 && lr_pidns_at(n2, 0) == NULL, "往上找某一层");
    ok(lr_pidns_covers(NULL, n2) && lr_pidns_covers(n1, n2) && lr_pidns_covers(n2, n2) && !lr_pidns_covers(n2, n1) && !lr_pidns_covers(n1, NULL),
       "看得见：自己那一层和下面的");
    ok(lr_pidns_setns_ok(&a, n1, n2) == 0 && lr_pidns_setns_ok(&a, n2, n1) == -EINVAL && lr_pidns_setns_ok(&a, n2, NULL) == -EINVAL,
       "setns：只能进自己在的或者它下面的（往上 EINVAL）");
    lr_creds_t u;
    lr_creds_init(&u);
    lr_creds_setid(&u, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    ok(lr_pidns_setns_ok(&u, NULL, n1) == -EPERM, "setns：没有 CAP_SYS_ADMIN EPERM（先于 EINVAL）");
    n1->pdead = 1;
    ok(lr_pidns_alloc(n1) == -ENOMEM, "1 号退了：这一层不再给号（ENOMEM）");
    ok(lr_pidns_init_drops(15, 1, 0) && lr_pidns_init_drops(9, 1, 0) && !lr_pidns_init_drops(15, 0, 0), "1 号：里面的人发的没装处理函数的都丢（SIGKILL 也丢）");
    ok(!lr_pidns_init_drops(9, 1, 1) && !lr_pidns_init_drops(19, 1, 1) && lr_pidns_init_drops(15, 1, 1), "1 号：上面发来的只收 SIGKILL / SIGSTOP");
    lr_nsobj_t *deep = n2;
    lr_nsobj_ref(deep);
    for (int k = 3; k <= LR_PIDNS_MAX; k++) {
      lr_nsobj_t *nx = lr_pidns_new(deep, deep, NULL, &err);
      lr_nsobj_unref(deep);
      deep = nx;
    }
    ok(deep && deep->plevel == LR_PIDNS_MAX && !lr_pidns_new(deep, deep, NULL, &err) && err == -ENOSPC, "最多 32 层（再往下 ENOSPC）");
    lr_nsobj_unref(deep);
    lr_nsobj_unref(n2);
    lr_nsobj_unref(n1);
    lr_creds_free(&u);
    lr_creds_free(&a);
  }

  { /* 网络命名空间：端口表、地址怎么换、lo 的起落、网卡的 ioctl（宿主中立核心层） */
    lr_nsobj_t *n = lr_nsobj_new(LR_NS_NET, NULL, NULL), *m = lr_nsobj_new(LR_NS_NET, NULL, NULL);
    unsigned char lo4[16] = {2, 0, 0x1f, 0x90, 127, 0, 0, 1}, any4[16] = {2, 0, 0x1f, 0x90}, ext4[16] = {2, 0, 0, 53, 8, 8, 8, 8};
    unsigned char lo6[28] = {10, 0, 0x1f, 0x90}, any6[28] = {10, 0, 0x1f, 0x90}, map6[28] = {10, 0, 0x1f, 0x90};
    lo6[23] = 1;
    map6[18] = map6[19] = 0xff, map6[20] = 127, map6[23] = 1;
    ok(lr_netns_addr_kind(lo4, 16) == LR_NA_LOOP && lr_netns_addr_kind(any4, 16) == LR_NA_ANY && lr_netns_addr_kind(ext4, 16) == LR_NA_OTHER &&
           lr_netns_addr_kind(lo6, 28) == LR_NA_LOOP && lr_netns_addr_kind(any6, 28) == LR_NA_ANY && lr_netns_addr_kind(map6, 28) == LR_NA_LOOP &&
           lr_netns_addr_kind(lo4, 8) == LR_NA_NONE,
       "地址的种类：127/8、::1、v4 映射的本机是本机；0.0.0.0、:: 是「任意」；短了的不算");
    uint16_t gp = 0;
    unsigned char d[28];
    memcpy(d, lo4, 16);
    ok(lr_netns_dest(n, LR_NP_TCP, d, 16, &gp) == -ENETUNREACH, "lo 从没起来过：连本机 ENETUNREACH");
    int any = 0;
    memcpy(d, any4, 16);
    ok(lr_netns_bind_prep(n, LR_NP_TCP, d, 16, 1, &gp, &any) == 0 && gp == 8080 && any && d[4] == 127 && d[7] == 1 && d[2] == 0 && d[3] == 0,
       "bind 0.0.0.0:8080：宿主上绑 127.0.0.1:0（端口宿主挑）、客体要的是 8080、绑的是「任意」");
    memcpy(d, ext4, 16);
    ok(lr_netns_bind_prep(n, LR_NP_TCP, d, 16, 1, &gp, &any) == -EADDRNOTAVAIL, "bind 不是本机的地址 EADDRNOTAVAIL");
    memcpy(d, any6, 28);
    ok(lr_netns_bind_prep(n, LR_NP_UDP, d, 28, 1, &gp, &any) == 0 && d[23] == 0, "v6 的「任意」、v4 也收的：宿主上照「任意」绑（v4 的也得连得上）");
    memcpy(d, any6, 28);
    ok(lr_netns_bind_prep(n, LR_NP_UDP, d, 28, 0, &gp, &any) == 0 && d[23] == 1, "只收 v6 的：宿主上绑 ::1");
    ok(lr_netns_port_add(n, LR_NP_TCP, 8080, 40001, 1) == 8080 && lr_netns_port_find(n, LR_NP_TCP, 8080) == 40001 && !lr_netns_port_find(n, LR_NP_UDP, 8080) &&
           !lr_netns_port_find(m, LR_NP_TCP, 8080),
       "记表：TCP 跟 UDP 各管各的、两个命名空间各管各的");
    memcpy(d, any4, 16);
    ok(lr_netns_bind_prep(n, LR_NP_TCP, d, 16, 1, &gp, &any) == -EADDRINUSE && lr_netns_port_add(n, LR_NP_TCP, 8080, 40009, 2) == 0,
       "同一个命名空间里同一个端口：EADDRINUSE（抢着记的那一下回 0）");
    ok(lr_netns_port_add(m, LR_NP_TCP, 8080, 40002, 3) == 8080, "另一个命名空间里同一个端口照样绑得上");
    ok(lr_netns_port_add(n, LR_NP_UDP, 0, 8080, 4) == 8080 && lr_netns_port_add(n, LR_NP_UDP, 0, 8080, 5) == 8081,
       "端口 0：客体眼里就是宿主挑的那个号（跟这里面已有的撞了往后挪）");
    unsigned char ifr[40] = "lo";
    lr_creds_t rc, uc;
    lr_creds_init(&rc);
    lr_creds_init(&uc);
    lr_creds_setid(&uc, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    ok(lr_netns_setflags(n, &uc, ifr) == -EPERM, "SIOCSIFFLAGS：没有 CAP_NET_ADMIN EPERM");
    unsigned char e9[40] = "eth9";
    ok(lr_netns_setflags(n, &rc, e9) == -ENODEV, "SIOCSIFFLAGS：没有的网卡 ENODEV");
    lr_netif_t ifs[LR_NETIF_MAX];
    int ni = lr_netns_ifs(n, ifs, LR_NETIF_MAX);
    ok(ni == 1 && ifs[0].flags == 0x8 && !ifs[0].addr && lr_netif_conf(ifs, ni, NULL, 0) == 0, "新建的：只有 lo、down 着、没有地址");
    ifr[16] = 1;
    ok(lr_netns_setflags(n, &rc, ifr) == 0 && (n->nlo & (LR_NLO_UP | LR_NLO_ADDR)) == (LR_NLO_UP | LR_NLO_ADDR), "把 lo 起来：起着、挂上 127.0.0.1");
    ni = lr_netns_ifs(n, ifs, LR_NETIF_MAX);
    ok(ifs[0].flags == 0x49 && ifs[0].addr == 0x7f000001u && lr_netif_conf(ifs, ni, NULL, 0) == 40, "起来之后：UP|LOOPBACK|RUNNING、SIOCGIFCONF 一条");
    memcpy(d, lo4, 16);
    ok(lr_netns_dest(n, LR_NP_TCP, d, 16, &gp) == 0 && gp == 8080 && lr_netns_sa_port(d) == 40001, "连 127.0.0.1:8080：换成宿主上的那个端口");
    memcpy(d, map6, 28);
    ok(lr_netns_dest(n, LR_NP_TCP, d, 28, &gp) == 0 && lr_netns_sa_port(d) == 40001 && d[20] == 127, "v4 映射地址一样换（地址照旧是映射的）");
    memcpy(d, lo4, 16);
    d[2] = 0x1f, d[3] = 0x99;
    ok(lr_netns_dest(n, LR_NP_TCP, d, 16, &gp) == -ECONNREFUSED, "没人绑的端口：TCP ECONNREFUSED");
    memcpy(d, lo4, 16);
    d[2] = 0x1f, d[3] = 0x99;
    ok(lr_netns_dest(n, LR_NP_UDP, d, 16, &gp) == LR_ND_REFUSE && lr_netns_sa_port(d) == 0, "没人绑的端口：数据报发给「回绝」的那个（端口由平台填 —— connect 着的下一下 ECONNREFUSED）");
    memcpy(d, lo4, 16);
    d[2] = d[3] = 0;
    ok(lr_netns_dest(n, LR_NP_UDP, d, 16, &gp) == -EINVAL, "数据报发到端口 0：EINVAL");
    memcpy(d, ext4, 16);
    ok(lr_netns_dest(n, LR_NP_UDP, d, 16, &gp) == -ENETUNREACH, "不是本机的地址：ENETUNREACH");
    unsigned char back[16] = {2, 0, 0x9c, 0x41, 127, 0, 0, 1}; /* 40001 */
    lr_netns_sa_back(n, LR_NP_TCP, back, 16);
    ok(lr_netns_sa_port(back) == 8080, "报回来的宿主端口换回客体的");
    lr_netns_sa_back(m, LR_NP_TCP, back, 16);
    ok(lr_netns_sa_port(back) == 8080, "别的命名空间的表不碰");
    ifr[16] = 0;
    ok(lr_netns_setflags(n, &rc, ifr) == 0 && (n->nlo & LR_NLO_ADDR), "再放下来：地址还在");
    memcpy(d, lo4, 16);
    ok(lr_netns_dest(n, LR_NP_TCP, d, 16, &gp) == LR_ND_SINK, "放下来之后 TCP 连「接不进来」的那个（宿主内核照常重发 SYN、等到超时）");
    memcpy(d, lo4, 16);
    ok(lr_netns_dest(n, LR_NP_UDP, d, 16, &gp) == LR_ND_SILENT, "放下来之后数据报发进黑洞");
    unsigned char ir[40] = "lo";
    ok(lr_netif_ioctl(ifs, ni, 0x8933, ir) == 0 && ir[16] == 1, "SIOCGIFINDEX lo = 1");
    memset(ir, 0, sizeof ir);
    ir[16] = 1;
    ok(lr_netif_ioctl(ifs, ni, 0x8910, ir) == 0 && !strcmp((char *)ir, "lo"), "SIOCGIFNAME 1 = lo");
    memcpy(ir, "eth0", 5);
    ok(lr_netif_ioctl(ifs, ni, 0x8913, ir) == -ENODEV && lr_netif_ioctl(ifs, ni, 0x8901, ir) == 1, "没有的网卡 ENODEV；不认识的请求号交给平台");
    char dev[512];
    ok(lr_netif_dev_text(ifs, ni, dev, sizeof dev) > 0 && strstr(dev, "    lo:") && !strstr(dev, "eth0"), "/proc/net/dev：表头两行 + lo");
    lr_netns_port_gone(1);
    ok(!lr_netns_port_find(n, LR_NP_TCP, 8080), "socket 没了：它那一条放掉");
    lr_netns_port_drop(m, LR_NP_TCP, 8080);
    ok(!lr_netns_port_find(m, LR_NP_TCP, 8080), "平台看出来没人了：按端口放掉");
    lr_netns_port_gone(4);
    lr_netns_port_gone(5);
    lr_creds_free(&rc);
    lr_creds_free(&uc);
    lr_nsobj_unref(n);
    lr_nsobj_unref(m);
  }

  { /* 文件权限照身份拦、kill、setuid 的程序、seccomp */
    lr_creds_t r, u, g;
    lr_creds_init(&r);
    lr_creds_init(&u);
    lr_creds_init(&g);
    lr_creds_setid(&u, LR_ID_GID, LR_SETRES, 1000, 1000, 1000);
    lr_creds_setid(&u, LR_ID_UID, LR_SETRES, 1000, 1000, 1000);
    const lr_owner_t root = {0, 0}, mine = {1000, 1000}, rg = {0, 1000}, other = {1001, 1001};
    ok(lr_perm(&u, &root, 0100600, LR_MAY_READ) == -EACCES && lr_perm(&u, &root, 0100644, LR_MAY_READ) == 0 &&
           lr_perm(&u, &root, 0100644, LR_MAY_WRITE) == -EACCES,
       "降了权：别人的 0600 不能读、0644 能读不能写");
    ok(lr_perm(&u, &mine, 0100044, LR_MAY_READ) == -EACCES && lr_perm(&u, &rg, 0100604, LR_MAY_READ) == -EACCES && lr_perm(&u, &rg, 0100640, LR_MAY_READ) == 0,
       "属主 / 属组那三位优先（自己的 0044、自己组的 0604 都不能读）");
    ok(lr_perm(&u, NULL, 0100600, LR_MAY_READ) == -EACCES && lr_perm(&u, NULL, 0100644, LR_MAY_READ) == 0 && lr_perm(&u, NULL, 0100644, LR_MAY_WRITE) == -EACCES,
       "没记过的归 root：0600 不能读、0644 能读不能写");
    {
      uint32_t su, sg;
      lr_owner_show(&u, NULL, &su, &sg);
      const lr_owner_t z = {0, 0}, nz = {0, 5};
      ok(su == 0 && sg == 0 && lr_owner_is_default(&z) && !lr_owner_is_default(&nz), "没记过的 stat 报 0 / 0；0 / 0 的新建不用记");
      lr_owner_t sgd = lr_owner_new(&u, NULL, 042777);
      ok(sgd.uid == 1000 && sgd.gid == 0, "没记过的 setgid 目录底下建的：属组跟目录（root 的 0）");
    }
    ok(lr_perm(&r, &other, 0100000, LR_MAY_READ | LR_MAY_WRITE) == 0 && lr_perm(&r, &other, 0100644, LR_MAY_EXEC) == -EACCES &&
           lr_perm(&r, &other, 0100100, LR_MAY_EXEC) == 0 && lr_perm(&r, &other, 0040000, LR_MAY_EXEC) == 0,
       "root：0000 读写都行；谁都没有 x 的不能执行、有一个 x 就行；目录照进");
    ok(lr_perm(&u, &root, 0040700, LR_MAY_EXEC) == -EACCES && lr_perm(&u, &root, 0040711, LR_MAY_EXEC) == 0 && lr_perm(&u, &root, 0040711, LR_MAY_READ) == -EACCES,
       "目录：0700 进不去、0711 进得去列不了");
    ok(lr_may_delete(&u, &root, 0040755, &root) == -EACCES && lr_may_delete(&u, &root, 0041777, &root) == -EPERM &&
           lr_may_delete(&u, &root, 0041777, &mine) == 0 && lr_may_delete(&u, &mine, 0041777, &root) == 0 && lr_may_delete(&r, &root, 0041777, &other) == 0,
       "删：没有 w 的 EACCES；粘滞位里别人的 EPERM、自己的 / 自己的目录里的行、root 行");
    ok(lr_may_utimes(&u, &root, 0100644, 0) == -EACCES && lr_may_utimes(&u, &root, 0100666, 0) == 0 && lr_may_utimes(&u, &root, 0100666, 1) == -EPERM &&
           lr_may_utimes(&u, &mine, 0100444, 1) == 0,
       "utimes：「现在」的能写就行、给时刻的得是属主");
    ok(lr_write_kill_mode(&u, &mine, 0104755) == 0100755 && lr_write_kill_mode(&r, &root, 0104755) == 0104755 &&
           lr_write_kill_mode(&u, &mine, 0102745) == 0102745 && lr_write_kill_mode(&u, &mine, 0102755) == 0100755,
       "写了去 setuid：没有 CAP_FSETID 的去、root 写的不去；setgid 没有组 x 的不去");
    lr_creds_t ac;
    lr_creds_t e1;
    lr_creds_init(&e1);
    lr_creds_setid(&e1, LR_ID_UID, LR_SETRES, 0, 1000, 0);
    lr_creds_for_access(&ac, &e1);
    ok(ac.uid.fs == 0 && lr_perm(&ac, &root, 0100600, LR_MAY_READ) == 0, "access 照真 uid（有效的 1000、真的 0：读得了）");
    lr_creds_for_access(&ac, &u);
    ok(ac.cap_eff == 0 && lr_perm_trivial(&r) && !lr_perm_trivial(&u), "access 的身份：真 uid 不是 0 的能力清掉；root 不用查");
    lr_creds_t o1;
    lr_creds_init(&o1);
    lr_creds_setid(&o1, LR_ID_UID, LR_SETRES, 1001, 1001, 1001);
    ok(!lr_kill_ok(&u, &r) && lr_kill_ok(&u, &u) && !lr_kill_ok(&u, &o1) && lr_kill_ok(&r, &o1), "kill：发给别人的 EPERM、自己的行、root 都行");
    ok(lr_seccomp_may_filter(&u) == -EACCES && lr_seccomp_may_filter(&r) == 0, "装 seccomp 过滤器：没设 no_new_privs 的降了权 EACCES、root 行");
    u.nnp = 1;
    ok(lr_seccomp_may_filter(&u) == 0, "设了 no_new_privs 就行");
    u.nnp = 0;
    lr_creds_t x;
    lr_creds_init(&x); /* lr_creds_copy 先释放目的端，目的端必须是初始化过的 */
    lr_creds_copy(&x, &u);
    int sec = lr_creds_exec_setid(&x, &root, 0104755, 0);
    lr_creds_exec(&x, NULL, NULL);
    ok(sec && x.uid.e == 0 && x.uid.r == 1000 && x.uid.s == 0 && (x.cap_eff & LR_CAP_BIT(LR_CAP_SYS_ADMIN)), "setuid root 的：有效 uid 0、能力全有、AT_SECURE");
    lr_creds_free(&x);
    lr_creds_copy(&x, &u);
    x.nnp = 1;
    sec = lr_creds_exec_setid(&x, &root, 0104755, 0);
    ok(!sec && x.uid.e == 1000, "no_new_privs 的不变");
    lr_creds_free(&x);
    lr_creds_copy(&x, &u);
    sec = lr_creds_exec_setid(&x, &rg, 0102745, 0);
    ok(!sec && x.gid.e == 1000, "setgid 没有组 x 的不变");
    lr_creds_free(&x);
    lr_creds_copy(&x, &u);
    sec = lr_creds_exec_setid(&x, &root, 0104755, 1);
    ok(!sec && x.uid.e == 1000, "nosuid 的那一层上不变");
    lr_creds_free(&x);
    lr_creds_free(&e1);
    lr_creds_free(&o1);
    lr_creds_free(&r);
    lr_creds_free(&u);
    lr_creds_free(&g);
    /* BPF（bpf.c） */
    lr_bpf_insn_t f1[] = {{0x20, 0, 0, 0}, {0x15, 0, 1, 160}, {0x06, 0, 0, LR_SECCOMP_RET_ERRNO | 13}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};
    lr_bpf_insn_t f2[] = {{0x20, 0, 0, 0}, {0x15, 0, 1, 160}, {0x06, 0, 0, LR_SECCOMP_RET_ERRNO | 1}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};
    lr_bpf_insn_t kill[] = {{0x20, 0, 0, 0}, {0x15, 0, 1, 174}, {0x06, 0, 0, LR_SECCOMP_RET_KILL_PROCESS}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};
    lr_bpf_insn_t bad1[] = {{0x05, 0, 0, 5}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};       /* 跳出去 */
    lr_bpf_insn_t bad2[] = {{0x30, 0, 0, 0}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};       /* 读一个字节 */
    lr_bpf_insn_t bad3[] = {{0x20, 0, 0, 64}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};      /* 读过了头 */
    lr_bpf_insn_t bad4[] = {{0x20, 0, 0, 0}, {0x20, 0, 0, 0}};                         /* 末尾不是 RET */
    lr_bpf_insn_t bad5[] = {{0x34, 0, 0, 0}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW}};       /* 除以常数 0 */
    int err = 0;
    ok(!lr_bpf_new(bad1, 2, NULL, &err) && err == -EINVAL && !lr_bpf_new(bad2, 2, NULL, &err) && !lr_bpf_new(bad3, 2, NULL, &err) &&
           !lr_bpf_new(bad4, 2, NULL, &err) && !lr_bpf_new(bad5, 2, NULL, &err) && !lr_bpf_new(f1, 0, NULL, &err),
       "BPF：跳出去、读字节、读过头、末尾不是 RET、除以常数 0、空的都 EINVAL");
    lr_bpf_prog_t *a = lr_bpf_new(f1, 4, NULL, &err), *b = lr_bpf_new(f2, 4, a, &err), *c = lr_bpf_new(kill, 4, b, &err);
    uint8_t d[64];
    uint64_t args[6] = {0};
    lr_seccomp_data(d, 160, 0xc00000b7u, 0, args);
    ok(lr_seccomp_eval(a, d) == (LR_SECCOMP_RET_ERRNO | 13) && lr_seccomp_eval(b, d) == (LR_SECCOMP_RET_ERRNO | 1), "一样重的取后装的那个");
    ok(lr_seccomp_eval(c, d) == (LR_SECCOMP_RET_ERRNO | 1), "别的号的 KILL 不碍事");
    lr_seccomp_data(d, 174, 0xc00000b7u, 0, args);
    ok(lr_seccomp_eval(c, d) == LR_SECCOMP_RET_KILL_PROCESS && lr_bpf_count(c) == 3, "KILL_PROCESS 最重；链上三个");
    lr_seccomp_data(d, 63, 0xc00000b7u, 0, args);
    ok(lr_seccomp_eval(c, d) == LR_SECCOMP_RET_ALLOW, "都放行的放行");
    lr_bpf_put(c);
    lr_bpf_put(b);
    lr_bpf_put(a);
  }

  /* POSIX ACL mapping, validation, userns translation, chmod, inheritance, and DAC checks */
  {
    char hname[128];
    lr_creds_t root, u1000, u2000;
    lr_creds_init(&root);
    lr_creds_init(&u1000);
    lr_creds_init(&u2000);
    ok(lr_creds_setid(&u1000, LR_ID_GID, LR_SET, 1000, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0 &&
           lr_creds_setid(&u1000, LR_ID_UID, LR_SET, 1000, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0,
       "u1000 drops gid then uid");
    ok(lr_creds_setid(&u2000, LR_ID_GID, LR_SET, 2000, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0 &&
           lr_creds_setid(&u2000, LR_ID_UID, LR_SET, 2000, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0,
       "u2000 drops gid then uid");
    ok(lr_xattr_host_name(LR_ACL_XATTR_ACCESS, hname, sizeof hname) == 1 &&
           !strcmp(hname, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS),
       "lr_xattr_host_name maps system.posix_acl_access");
    ok(lr_xattr_host_name(LR_ACL_XATTR_DEFAULT, hname, sizeof hname) == 1 &&
           !strcmp(hname, LR_XATTR_MAPPED LR_ACL_XATTR_DEFAULT),
       "lr_xattr_host_name maps system.posix_acl_default");
    ok(lr_xattr_guest_name(&root, LR_ACL_XATTR_ACCESS) == NULL &&
           lr_xattr_guest_name(&root, LR_ACL_XATTR_DEFAULT) == NULL,
       "raw host POSIX ACL xattrs are hidden from guests");
    ok(!strcmp(lr_xattr_guest_name(&root, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS), LR_ACL_XATTR_ACCESS),
       "mapped POSIX ACL xattr translates back to guest name");
    const lr_owner_t own1000 = {1000, 1000};
    ok(lr_xattr_may_write(&root, &own1000, LR_ACL_XATTR_ACCESS) == 0 &&
           lr_xattr_may_write(&u1000, &own1000, LR_ACL_XATTR_ACCESS) == 0 &&
           lr_xattr_may_write(&u2000, &own1000, LR_ACL_XATTR_ACCESS) == -EPERM,
       "lr_xattr_may_write allows owner/CAP_FOWNER and denies others");

    /* Helper to build posix_acl_xattr buffers inline */
    struct { uint32_t ver; struct { uint16_t t, p; uint32_t id; } e[8]; } acl, out;
    memset(&acl, 0, sizeof acl);
    acl.ver = 2;
    acl.e[0].t = LR_ACL_USER_OBJ;  acl.e[0].p = 6; acl.e[0].id = LR_ACL_UNDEFINED_ID;
    acl.e[1].t = LR_ACL_USER;      acl.e[1].p = 4; acl.e[1].id = 1000;
    acl.e[2].t = LR_ACL_GROUP_OBJ; acl.e[2].p = 0; acl.e[2].id = LR_ACL_UNDEFINED_ID;
    acl.e[3].t = LR_ACL_GROUP;     acl.e[3].p = 6; acl.e[3].id = 3000;
    acl.e[4].t = LR_ACL_MASK;      acl.e[4].p = 4; acl.e[4].id = LR_ACL_UNDEFINED_ID;
    acl.e[5].t = LR_ACL_OTHER;     acl.e[5].p = 0; acl.e[5].id = LR_ACL_UNDEFINED_ID;
    uint32_t nm = 0;
    int rm = 0;
    long len = lr_acl_to_disk(&root, NULL, 0, &acl, 4 + 6 * 8, 0100600, &nm, (unsigned char *)&out, sizeof out, &rm);
    ok(len == 4 + 6 * 8 && !rm && nm == 0100640, "extended access ACL updates mode group bits to mask");

    /* Permission evaluation: owner, named user, masked group union, no fallthrough, other, CAP_DAC_OVERRIDE */
    ok(lr_perm_acl(&root, NULL, nm, &out, (size_t)len, LR_MAY_READ | LR_MAY_WRITE) == 0, "ACL owner grants rw");
    ok(lr_perm_acl(&u1000, NULL, nm, &out, (size_t)len, LR_MAY_READ) == 0 &&
           lr_perm_acl(&u1000, NULL, nm, &out, (size_t)len, LR_MAY_WRITE) == -EACCES,
       "ACL named user grants r and denies w");
    ok(lr_perm_acl(&u2000, NULL, nm, &out, (size_t)len, LR_MAY_READ) == -EACCES, "ACL other denies r");
    lr_creds_t u3000;
    lr_creds_init(&u3000);
    ok(lr_creds_setid(&u3000, LR_ID_GID, LR_SET, 3000, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0 &&
           lr_creds_setid(&u3000, LR_ID_UID, LR_SET, 3000, LR_ID_UNCHANGED, LR_ID_UNCHANGED) == 0,
       "u3000 drops gid then uid");
    ok(lr_perm_acl(&u3000, NULL, nm, &out, (size_t)len, LR_MAY_READ) == 0 &&
           lr_perm_acl(&u3000, NULL, nm, &out, (size_t)len, LR_MAY_WRITE) == -EACCES,
       "ACL mask clamps named group rw down to r");

    /* Group match with insufficient perm must not fall through to permissive OTHER */
    acl.e[4].p = 0; /* mask = --- */
    acl.e[5].p = 4; /* other = r-- */
    len = lr_acl_to_disk(&root, NULL, 0, &acl, 4 + 6 * 8, 0100600, &nm, (unsigned char *)&out, sizeof out, &rm);
    ok(len > 0 && lr_perm_acl(&u3000, NULL, nm, &out, (size_t)len, LR_MAY_READ) == -EACCES &&
           lr_perm_acl(&u2000, NULL, nm, &out, (size_t)len, LR_MAY_READ) == 0,
       "ACL matching group does not fall through to OTHER");

    /* lr_acl_chmod clamps MASK */
    acl.e[4].p = 6;
    len = lr_acl_to_disk(&root, NULL, 0, &acl, 4 + 6 * 8, 0100660, &nm, (unsigned char *)&out, sizeof out, &rm);
    ok(lr_acl_chmod((unsigned char *)&out, (size_t)len, 0600) == 0 &&
           lr_perm_acl(&u1000, NULL, 0100600, &out, (size_t)len, LR_MAY_READ) == -EACCES,
       "lr_acl_chmod clamps MASK to 0");

    /* Minimal access ACL removes xattr and updates mode */
    struct { uint32_t ver; struct { uint16_t t, p; uint32_t id; } e[3]; } minacl;
    minacl.ver = 2;
    minacl.e[0].t = LR_ACL_USER_OBJ;  minacl.e[0].p = 6; minacl.e[0].id = LR_ACL_UNDEFINED_ID;
    minacl.e[1].t = LR_ACL_GROUP_OBJ; minacl.e[1].p = 4; minacl.e[1].id = LR_ACL_UNDEFINED_ID;
    minacl.e[2].t = LR_ACL_OTHER;     minacl.e[2].p = 0; minacl.e[2].id = LR_ACL_UNDEFINED_ID;
    ok(lr_acl_to_disk(&root, NULL, 0, &minacl, sizeof minacl, 0100600, &nm, (unsigned char *)&out, sizeof out, &rm) == 0 &&
           rm == 1 && nm == 0100640,
       "minimal access ACL sets remove=1 and updates mode");

    /* Empty default ACL (header only) removes xattr; empty access ACL fails EINVAL */
    uint32_t ver2 = 2, ver1 = 1;
    ok(lr_acl_to_disk(&root, NULL, 1, &ver2, 4, 0040755, &nm, (unsigned char *)&out, sizeof out, &rm) == 0 && rm == 1,
       "empty default ACL removes xattr");
    ok(lr_acl_to_disk(&root, NULL, 0, &ver2, 4, 0100644, &nm, (unsigned char *)&out, sizeof out, &rm) == -EINVAL,
       "empty access ACL fails EINVAL");
    ok(lr_acl_to_disk(&root, NULL, 0, &ver1, 4, 0100644, &nm, (unsigned char *)&out, sizeof out, &rm) == -EOPNOTSUPP,
       "unsupported ACL version fails EOPNOTSUPP");

    /* Inheritance intersects USER_OBJ / MASK / OTHER with create mode */
    acl.e[0].p = 7; acl.e[1].p = 5; acl.e[2].p = 5; acl.e[4].p = 7; acl.e[5].p = 0;
    uint32_t inh_mode = 0;
    int has_ext = 0;
    long ilen = lr_acl_inherit(&acl, 4 + 6 * 8, 0666, 0, &inh_mode, (unsigned char *)&out, sizeof out, &has_ext);
    ok(ilen == 4 + 6 * 8 && has_ext == 1 && inh_mode == 0660 && out.e[4].p == 6,
       "lr_acl_inherit intersects create mode with default ACL");

    /* User namespace ID translation round-trip */
    lr_creds_t ns_root;
    lr_creds_init(&ns_root);
    ok(lr_creds_unshare_user(&ns_root, 0) == 0, "ACL userns unshare");
    ok(lr_creds_write_map(ns_root.ns, LR_UNS_UID, &root, &root, "0 10000 100\n", 12, 0) == 12 &&
           lr_creds_write_map(ns_root.ns, LR_UNS_GID, &root, &root, "0 20000 100\n", 12, 0) == 12,
       "ACL userns uid/gid maps");
    struct { uint32_t ver; struct { uint16_t t, p; uint32_t id; } e[6]; } nsacl, nsdisk, nsback;
    nsacl.ver = 2;
    nsacl.e[0].t = LR_ACL_USER_OBJ;  nsacl.e[0].p = 7; nsacl.e[0].id = LR_ACL_UNDEFINED_ID;
    nsacl.e[1].t = LR_ACL_USER;      nsacl.e[1].p = 5; nsacl.e[1].id = 5;
    nsacl.e[2].t = LR_ACL_GROUP_OBJ; nsacl.e[2].p = 0; nsacl.e[2].id = LR_ACL_UNDEFINED_ID;
    nsacl.e[3].t = LR_ACL_GROUP;     nsacl.e[3].p = 4; nsacl.e[3].id = 7;
    nsacl.e[4].t = LR_ACL_MASK;      nsacl.e[4].p = 5; nsacl.e[4].id = LR_ACL_UNDEFINED_ID;
    nsacl.e[5].t = LR_ACL_OTHER;     nsacl.e[5].p = 0; nsacl.e[5].id = LR_ACL_UNDEFINED_ID;
    const lr_owner_t nsown = {10000, 20000};
    long dlen = lr_acl_to_disk(&ns_root, &nsown, 0, &nsacl, sizeof nsacl, 0100700, &nm, (unsigned char *)&nsdisk, sizeof nsdisk, &rm);
    ok(dlen == (long)sizeof nsacl && nsdisk.e[1].id == 10005 && nsdisk.e[3].id == 20007,
       "lr_acl_to_disk translates userns IDs to outer namespace");
    long blen = lr_acl_from_disk(&ns_root, &nsdisk, (size_t)dlen, (unsigned char *)&nsback, sizeof nsback);
    ok(blen == dlen && nsback.e[1].id == 5 && nsback.e[3].id == 7,
       "lr_acl_from_disk translates outer IDs back to caller namespace");

    lr_creds_free(&ns_root);
    lr_creds_free(&u3000);
    lr_creds_free(&u2000);
    lr_creds_free(&u1000);
    lr_creds_free(&root);
  }

  /* IPv6 dummy and 3-namespace bridge data-plane routing */
  {
    lr_nsobj_t *ns1 = lr_nsobj_new(LR_NS_NET, NULL, NULL);
    lr_nsobj_t *nsbr = lr_nsobj_new(LR_NS_NET, NULL, NULL);
    lr_nsobj_t *ns2 = lr_nsobj_new(LR_NS_NET, NULL, NULL);
    ok(ns1 && nsbr && ns2, "create three netns objects");
    lr_netns_set_up(ns1, 1);
    lr_netns_set_up(nsbr, 1);
    lr_netns_set_up(ns2, 1);
    long d0 = lr_netcfg_dummy_add(ns1, "dummy0", NULL, 1500, 0, 0);
    long br = lr_netcfg_bridge_add(nsbr, "br0", NULL, 1500, 0, 0);
    long v1 = lr_netcfg_veth_add(ns1, "veth1", "p1", nsbr, NULL, NULL, 1500, 0, 0);
    long v2 = lr_netcfg_veth_add(ns2, "veth2", "p2", nsbr, NULL, NULL, 1500, 0, 0);
    ok(d0 > 1 && br > 1 && v1 > 1 && v2 > 1, "create dummy, bridge, and veth pairs");
    int p1 = lr_netcfg_index_of(nsbr, "p1");
    int p2 = lr_netcfg_index_of(nsbr, "p2");
    lr_nlinkset_t up_how = {1, NULL, 0, NULL, NULL, 0, 0, 0};
    lr_nlinkset_t ens_how = {1, NULL, 0, NULL, NULL, 0, (int)br, 1};
    ok(lr_netcfg_link_set(ns1, (int)d0, &up_how, 0, 0) == 0 &&
           lr_netcfg_link_set(nsbr, (int)br, &up_how, 0, 0) == 0 &&
           lr_netcfg_link_set(ns1, (int)v1, &up_how, 0, 0) == 0 &&
           lr_netcfg_link_set(ns2, (int)v2, &up_how, 0, 0) == 0 &&
           lr_netcfg_link_set(nsbr, p1, &ens_how, 0, 0) == 0 &&
           lr_netcfg_link_set(nsbr, p2, &ens_how, 0, 0) == 0,
       "bring up devices and enslave veth ports to br0");

    /* Verify bridge carrier is up */
    lr_netif_t ifs[8];
    int nif = lr_netns_ifs(nsbr, ifs, 8);
    int br_run = 0;
    for (int i = 0; i < nif; i++)
      if (ifs[i].index == (int)br) br_run = (ifs[i].flags & 0x40) != 0;
    ok(br_run, "br0 reports carrier/IFF_RUNNING when enslaved veth pair is up");

    /* Configure fd00:2::1/64 on veth1, fd00:2::2/64 on veth2, fd00:9::1/64 on dummy0 */
    const uint8_t a1[16] = {0xfd, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t a2[16] = {0xfd, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    const uint8_t ad[16] = {0xfd, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t ab[16] = {0xfd, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    lr_naddr6_t x;
    memset(&x, 0, sizeof x);
    x.plen = 64; x.ifindex = (int)v1; memcpy(x.addr, a1, 16);
    ok(lr_netcfg_addr6_add(ns1, &x, 0x600, 0, 0) == 0, "add fd00:2::1/64 to veth1");
    x.ifindex = (int)v2; memcpy(x.addr, a2, 16);
    ok(lr_netcfg_addr6_add(ns2, &x, 0x600, 0, 0) == 0, "add fd00:2::2/64 to veth2");
    x.ifindex = (int)d0; memcpy(x.addr, ad, 16);
    ok(lr_netcfg_addr6_add(ns1, &x, 0x600, 0, 0) == 0, "add fd00:9::1/64 to dummy0");

    /* Local bind to dummy0 IPv6 succeeds; sending to non-local dummy0 subnet is blackholed */
    uint8_t sa[28], gsa[28];
    memset(sa, 0, sizeof sa);
    sa[0] = 10; sa[2] = 0x1f; sa[3] = 0x90; /* AF_INET6, port 8080 */
    memcpy(sa + 8, ad, 16);
    uint16_t gp = 0, share = 0; int any = 0;
    ok(lr_netns_bind_prep_r(ns1, LR_NP_TCP, sa, 28, 1, 0, 0, &gp, &any, &share) == 0,
       "bind to dummy0 local IPv6 address succeeds");
    memset(sa, 0, sizeof sa);
    sa[0] = 10; sa[2] = 0x1f; sa[3] = 0x90;
    memcpy(sa + 8, ab, 16);
    int sfam = 0; uint8_t ssrc[16];
    ok(lr_netns_dest_src6(ns1, LR_NP_UDP, sa, 28, &gp, &sfam, ssrc) == LR_ND_SILENT,
       "UDP to non-local prefix on dummy0 is silently dropped");

    /* Bind server in ns2 on [::]:9090, route from ns1 to fd00:2::2:9090 across br0 */
    memset(gsa, 0, sizeof gsa);
    gsa[0] = 10; gsa[2] = 0x23; gsa[3] = 0x82; /* port 9090 */
    lr_netns_port_add_at(ns2, LR_NP_TCP, 9090, 40001, 0x1002, gsa, 28, 1, 0, 0);
    lr_netns_port_listen(0x1002);
    memset(sa, 0, sizeof sa);
    sa[0] = 10; sa[2] = 0x23; sa[3] = 0x82;
    memcpy(sa + 8, a2, 16);
    ok(lr_netns_dest_src6(ns1, LR_NP_TCP, sa, 28, &gp, &sfam, ssrc) == 0 &&
           lr_netns_sa_port(sa) == 40001 && sfam == 6 && !memcmp(ssrc, a1, 16),
       "TCP IPv6 routed from ns1 through br0 to ns2 picks fd00:2::1 source");

    /* Client wildcard bind reports routed fd00:2::1 back in ns2 via lr_netns_sa_back */
    memset(gsa, 0, sizeof gsa);
    gsa[0] = 10; gsa[2] = 0xaf; gsa[3] = 0xc9; /* port 45001 = 0xafc9 */
    lr_netns_port_add_at(ns1, LR_NP_TCP, 45001, 45001, 0x1001, gsa, 28, 1, 0, 0);
    lr_netns_port_src6(0x1001, sfam, ssrc, 0);
    memset(sa, 0, sizeof sa);
    sa[0] = 10; sa[2] = 0xaf; sa[3] = 0xc9; sa[23] = 1; /* ::1:45001 */
    lr_netns_sa_back(ns2, LR_NP_TCP, sa, 28);
    ok(!memcmp(sa + 8, a1, 16) && lr_netns_sa_port(sa) == 45001,
       "lr_netns_sa_back reports fd00:2::1 for bridged IPv6 peer");

    /* Detaching/deleting bridge clears master on remaining ports */
    ok(lr_netcfg_link_del(nsbr, (int)br, 0, 0) == 0, "delete br0");
    nif = lr_netns_ifs(nsbr, ifs, 8);
    int p1_master = -1;
    for (int i = 0; i < nif; i++)
      if (ifs[i].index == p1) p1_master = ifs[i].master;
    ok(p1_master == 0, "deleting br0 clears master on p1");

    lr_netns_port_gone(0x1001);
    lr_netns_port_gone(0x1002);
    lr_nsobj_unref(ns1);
    lr_nsobj_unref(nsbr);
    lr_nsobj_unref(ns2);
  }

  if (fails) printf("\n%d 项失败\n", fails);
  return fails ? 1 : 0;
}

// 能力：capget / capset（版本号那几种、看别的进程的）、限定集（PR_CAPBSET_READ / DROP）、keepcaps、
// securebits（含锁住的）、ambient、no_new_privs、setuid / setfsuid 时能力怎么跟着变、exec 之后怎么重算、用户命名空间里那一份、
// 能力一位一位地管事（丢了 CAP_CHOWN 只是 chown 不行，别的照旧）、/proc/self/status 那几行。
// 每一格在 fork 出来的孩子里做（丢了的能力回不来）。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 宿主这一层的 root 缺几位的（容器里的 root 常缺 CAP_SYS_RESOURCE）：先进一层满能力的用户命名空间（full_root）；万一还是缺，打出来的数里抹掉。
// 降到 uid 1000 的那几格要 exec 自己、碰文件：自己先拷一份到 /tmp/capsw.<pid>/（0777 的目录）—— 基目录的上一级可能是 0700 的。
// 用法：caps <基目录>（得还不存在）；caps --show <标签> <要抹掉的位>：被前面那几格 exec，打印 exec 之后自己的能力
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define V1 0x19980330u
#define V2 0x20071026u
#define V3 0x20080522u
struct chdr {
  uint32_t version;
  int pid;
};
struct cdata {
  uint32_t eff, prm, inh;
};
enum { C_CHOWN = 0, C_DAC = 1, C_FOWNER = 3, C_KILL = 5, C_SETGID = 6, C_SETUID = 7, C_SETPCAP = 8, C_BIND = 10, C_RAW = 13,
       C_CHROOT = 18, C_ADMIN = 21, C_NICE = 23, C_MKNOD = 27, C_SETFCAP = 31, C_LAST = 40 };
#define BIT(c) (1ull << (c))

static char W[256], SELF[512], F[300];
static uint64_t MISS; // 宿主一开始就没有的位：打出来的数里抹掉
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
// 一次调用的结果先记下来再打（printf 的几个参数谁先算没有规定 —— 两种编译器先后不一样）
#define DO(v, x) const char *v = R(x)
#define NUM(v, x) const int v = (int)(x)
static unsigned long long M(uint64_t v) { return (unsigned long long)(v & ~MISS); }
static int cget(int pid, uint64_t *e, uint64_t *p, uint64_t *i) {
  struct chdr h = {V3, pid};
  struct cdata d[2];
  memset(d, 0, sizeof d);
  if (syscall(SYS_capget, &h, d)) return -1;
  *e = d[0].eff | (uint64_t)d[1].eff << 32;
  *p = d[0].prm | (uint64_t)d[1].prm << 32;
  *i = d[0].inh | (uint64_t)d[1].inh << 32;
  return 0;
}
static long cset(uint64_t e, uint64_t p, uint64_t i) {
  struct chdr h = {V3, 0};
  struct cdata d[2] = {{(uint32_t)e, (uint32_t)p, (uint32_t)i}, {(uint32_t)(e >> 32), (uint32_t)(p >> 32), (uint32_t)(i >> 32)}};
  return syscall(SYS_capset, &h, d);
}
static void show(const char *tag) {
  uint64_t e, p, i;
  if (cget(0, &e, &p, &i)) {
    printf("%s capget %s\n", tag, strerror(errno));
    return;
  }
  NUM(a, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, C_BIND, 0, 0));
  NUM(k, prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0));
  NUM(sb, prctl(PR_GET_SECUREBITS, 0, 0, 0, 0));
  NUM(n, prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
  printf("%s eff=%llx prm=%llx inh=%llx amb10=%d keep=%d sb=%d nnp=%d\n", tag, M(e), M(p), M(i), a, k, sb, n);
}
// /proc/self/status 里能力那几行和 NoNewPrivs（数照样抹掉宿主没有的位）
static void status(const char *tag) {
  FILE *f = fopen("/proc/self/status", "r");
  if (!f) {
    printf("%s status %s\n", tag, strerror(errno));
    return;
  }
  char line[512], out[1024] = "";
  while (fgets(line, sizeof line, f)) {
    char item[80];
    if (!strncmp(line, "Cap", 3)) {
      char name[16];
      unsigned long long v = 0;
      if (sscanf(line, "%15[^:]: %llx", name, &v) != 2) continue;
      snprintf(item, sizeof item, " %s=%llx", name, M(v));
    } else if (!strncmp(line, "NoNewPrivs:", 11)) {
      snprintf(item, sizeof item, " nnp=%d", atoi(line + 11));
    } else {
      continue;
    }
    strncat(out, item, sizeof out - strlen(out) - 1);
  }
  fclose(f);
  printf("%s status%s\n", tag, out);
}
static void reexec(const char *tag) {
  char miss[32];
  snprintf(miss, sizeof miss, "%llx", (unsigned long long)MISS);
  fflush(stdout);
  execl(SELF, SELF, "--show", tag, miss, (char *)NULL);
  printf("%s exec %s\n", tag, strerror(errno));
  exit(1);
}
static int child(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}

static void s1(void) {  // 一开始：root 什么都有
  show("1");
  status("1");
  NUM(b0, prctl(PR_CAPBSET_READ, 0, 0, 0, 0));
  NUM(b40, prctl(PR_CAPBSET_READ, C_LAST, 0, 0, 0));
  DO(b41, prctl(PR_CAPBSET_READ, 41, 0, 0, 0));
  DO(a41, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 41, 0, 0));
  printf("1 bset0=%d bset40=%d bset41=%s amb41=%s\n", b0, b40, b41, a41);
}
static void s2(void) {  // 版本号、别的进程、坏指针
  struct chdr h = {0x12345, 0};
  struct cdata d[2];
  DO(r1, syscall(SYS_capget, &h, d));
  printf("2 badver %s ver=%x\n", r1, h.version);
  h.version = 0x12345;
  DO(r2, syscall(SYS_capget, &h, NULL));
  printf("2 badver-null %s ver=%x\n", r2, h.version);
  h.version = V3;
  DO(r3, syscall(SYS_capget, &h, NULL));
  printf("2 v3-null %s\n", r3);
  memset(d, 0xab, sizeof d);
  h = (struct chdr){V1, 0};
  DO(r4, syscall(SYS_capget, &h, d));
  printf("2 v1 %s eff=%llx second=%x\n", r4, M(d[0].eff), d[1].eff);
  h = (struct chdr){V2, 0};
  DO(r5, syscall(SYS_capget, &h, d));
  printf("2 v2 %s eff1=%llx\n", r5, M((uint64_t)d[1].eff << 32) >> 32);
  h = (struct chdr){V3, -1};
  DO(r6, syscall(SYS_capget, &h, d));
  h = (struct chdr){V3, 999999};
  DO(r7, syscall(SYS_capget, &h, d));
  DO(r8, syscall(SYS_capget, NULL, d));
  h = (struct chdr){V3, 0};
  DO(r9, syscall(SYS_capget, &h, (void *)8));
  printf("2 pid-1 %s pid-none %s hdr-null %s data-bad %s\n", r6, r7, r8, r9);
  h = (struct chdr){0x12345, 0};
  DO(r10, syscall(SYS_capset, &h, d));
  printf("2 set-badver %s ver=%x\n", r10, h.version);
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  struct cdata x[2] = {{(uint32_t)e, (uint32_t)p, (uint32_t)i}, {(uint32_t)(e >> 32), (uint32_t)(p >> 32), (uint32_t)(i >> 32)}};
  h = (struct chdr){V3, getppid()};
  DO(r11, syscall(SYS_capset, &h, x));
  h = (struct chdr){V3, getpid()};
  DO(r12, syscall(SYS_capset, &h, x));
  printf("2 set-other %s set-self-pid %s\n", r11, r12);
}
static void s3(void) {  // capset：一位一位地丢、丢了的只是那一样不行
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  DO(a, cset(e & ~BIT(C_CHOWN), p, i));
  DO(b, chown(F, 1, 1));
  DO(c, setresuid(0, 0, 0));
  printf("3 drop-eff-chown %s chown %s setuid %s\n", a, b, c);
  DO(d, cset(e, p, i));
  DO(f, chown(F, 2, 2));
  printf("3 raise-back %s chown %s\n", d, f);
  DO(g, cset(e, p & ~BIT(C_CHOWN), i));
  DO(h, cset(e & ~BIT(C_CHOWN), p & ~BIT(C_CHOWN), i));
  DO(k, cset(e & ~BIT(C_CHOWN), p, i));
  DO(l, chown(F, 3, 3));
  printf("3 eff-not-in-prm %s drop-prm %s grow-prm %s chown-gone %s\n", g, h, k, l);
  cget(0, &e, &p, &i);
  DO(m, cset(e, p, BIT(C_KILL) | BIT(C_BIND)));
  DO(n, cset(e, p, BIT(C_CHOWN)));  // 有 CAP_SETPCAP：不在 permitted 里也行（只要在限定集里）
  DO(o, cset(e & ~BIT(C_SETPCAP), p, BIT(C_CHOWN)));
  DO(q, cset(e & ~BIT(C_SETPCAP), p, BIT(C_CHOWN) | BIT(C_NICE)));
  printf("3 inh-from-prm %s inh-not-in-prm %s drop-setpcap %s inh-grow-capped %s\n", m, n, o, q);
  show("3");
  // v1 的头：只给低 32 位 —— 高的那几位（32..40）跟着变成 0
  struct chdr hh = {V1, 0};
  struct cdata dd = {(uint32_t)e, (uint32_t)p, 0};
  DO(r, syscall(SYS_capset, &hh, &dd));
  printf("3 v1-set %s\n", r);
  show("3v1");
}
static void s4(void) {  // 限定集
  DO(a, prctl(PR_CAPBSET_DROP, C_RAW, 0, 0, 0));
  NUM(b, prctl(PR_CAPBSET_READ, C_RAW, 0, 0, 0));
  DO(c, prctl(PR_CAPBSET_DROP, C_RAW, 0, 0, 0));
  DO(d, prctl(PR_CAPBSET_DROP, 41, 0, 0, 0));
  printf("4 drop-raw %s read=%d again=%s drop-41 %s\n", a, b, c, d);
  status("4");
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  DO(f, cset(e, p, BIT(C_RAW)));
  DO(g, cset(e, p, BIT(C_CHOWN)));
  DO(h, cset(e & ~BIT(C_SETPCAP), p, BIT(C_CHOWN)));
  DO(k, prctl(PR_CAPBSET_DROP, C_KILL, 0, 0, 0));
  printf("4 inh-outside-bset %s inh-inside %s no-setpcap %s drop %s\n", f, g, h, k);
  show("4");
  reexec("4x");  // exec 之后：permitted 里没有限定集外的那一位
}
static void s5a(void) {  // setresuid 全离开 0：能力全没（keepcaps 没开）
  DO(a, setresuid(1000, 1000, 1000));
  printf("5a %s\n", a);
  show("5a");
  DO(b, setresuid(0, 0, 0));
  printf("5a back %s\n", b);
}
static void s5b(void) {  // 只有有效的离开 0：effective 清掉，permitted 留着；回到 0 又全有
  DO(a, seteuid(1000));
  printf("5b %s\n", a);
  show("5b");
  DO(b, chown(F, 4, 4));
  DO(c, seteuid(0));
  printf("5b chown %s back %s\n", b, c);
  show("5b'");
}
static void s5c(void) {  // 真的、保存的离开 0、有效的还是 0：照旧全有
  DO(a, setresuid(1000, 0, 1000));
  printf("5c %s\n", a);
  show("5c");
  reexec("5cx");  // 有效的是 0：exec 之后 permitted = 限定集 | 可继承，effective 全有
}
static void s5d(void) {  // 有效的离开 0、真的还是 0：exec 之后 permitted 有、effective 没有
  DO(a, setresuid(0, 1000, 1000));
  printf("5d %s\n", a);
  show("5d");
  reexec("5dx");
}
static void s6(void) {  // keepcaps
  DO(a, prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0));
  NUM(b, prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0));
  DO(c, prctl(PR_SET_KEEPCAPS, 2, 0, 0, 0));
  DO(d, setresuid(1000, 1000, 1000));
  printf("6 set %s get=%d bad=%s setuid %s\n", a, b, c, d);
  show("6");
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  DO(f, cset(BIT(C_CHOWN), p, i));
  DO(g, chown(F, 5, 5));
  DO(h, setuid(0));
  printf("6 raise-chown %s chown %s setuid-back %s\n", f, g, h);
  reexec("6x");  // 不是 root 了、没有 ambient：exec 之后什么都没有，keepcaps 也清掉
}
static void s7(void) {  // ambient
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  DO(a, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0));
  DO(b, cset(e, p, BIT(C_BIND) | BIT(C_CHOWN)));
  DO(c, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0));
  NUM(d, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, C_BIND, 0, 0));
  DO(f, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_ADMIN, 0, 0));
  DO(g, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 1, 0));
  DO(h, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_CHOWN, 0, 0));
  printf("7 raise-noinh %s inh %s raise %s is=%d raise-admin %s bad-arg %s raise-chown %s\n", a, b, c, d, f, g, h);
  status("7");
  DO(k, cset(e, p, BIT(C_BIND)));
  NUM(l, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, C_CHOWN, 0, 0));
  DO(m, prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0));
  DO(n, setresuid(1000, 1000, 1000));
  NUM(o, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, C_BIND, 0, 0));
  DO(q, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0));
  printf("7 drop-inh-chown %s chown-amb=%d keep %s setuid %s is=%d raise-again %s\n", k, l, m, n, o, q);
  show("7");
  reexec("7x");  // 非 root exec：ambient 留下的那一位成了 permitted、effective
}
static void s7b(void) {  // ambient 的 LOWER、CLEAR_ALL；root exec 之后 ambient 留着
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  cset(e, p, BIT(C_BIND) | BIT(C_CHOWN));
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0);
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_CHOWN, 0, 0);
  DO(a, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, C_CHOWN, 0, 0));
  NUM(b, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, C_CHOWN, 0, 0));
  DO(c, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, 0, 0));
  DO(d, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0));
  NUM(f, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, C_BIND, 0, 0));
  DO(g, prctl(PR_CAP_AMBIENT, 9, 0, 0, 0));
  printf("7b lower %s is=%d clear-bad %s clear %s is=%d badop %s\n", a, b, c, d, f, g);
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0);
  reexec("7bx");
}
static void s8(void) {  // securebits
  DO(a, prctl(PR_SET_SECUREBITS, 1 << 2, 0, 0, 0));
  NUM(b, prctl(PR_GET_SECUREBITS, 0, 0, 0, 0));
  DO(c, setresuid(1000, 1000, 1000));
  printf("8 nofixup %s get=%d setuid %s\n", a, b, c);
  show("8");
  DO(d, chown(F, 6, 6));
  DO(f, setresuid(0, 0, 0));
  DO(g, prctl(PR_SET_SECUREBITS, 1 << 2 | 1 << 12, 0, 0, 0));
  DO(h, prctl(PR_SET_SECUREBITS, 1 << 2 | 1 << 5, 0, 0, 0));
  NUM(k, prctl(PR_GET_SECUREBITS, 0, 0, 0, 0));
  printf("8 chown %s back %s bad-bit %s lock-keep %s get=%d\n", d, f, g, h, k);
  DO(l, prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0));
  DO(m, prctl(PR_SET_SECUREBITS, 1 << 2, 0, 0, 0));
  DO(n, prctl(PR_SET_SECUREBITS, 1 << 2 | 1 << 5 | 1 << 0, 0, 0, 0));
  printf("8 keepcaps-locked %s unlock %s change-other %s\n", l, m, n);
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  DO(o, cset(e & ~BIT(C_SETPCAP), p, i));
  DO(q, prctl(PR_SET_SECUREBITS, 1 << 2 | 1 << 5 | 1 << 6, 0, 0, 0));
  printf("8 no-setpcap %s set %s\n", o, q);
  reexec("8x");  // exec：securebits 留着（只有 KEEP_CAPS 那一位清掉）
}
static void s8b(void) {  // NO_CAP_AMBIENT_RAISE、NOROOT
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  cset(e, p, BIT(C_BIND));
  DO(a, prctl(PR_SET_SECUREBITS, 1 << 6, 0, 0, 0));
  DO(b, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0));
  printf("8b noamb %s raise %s\n", a, b);
  prctl(PR_SET_SECUREBITS, 0, 0, 0, 0);
  DO(c, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, C_BIND, 0, 0));
  DO(d, prctl(PR_SET_SECUREBITS, 1 << 6 | 1 << 0, 0, 0, 0));
  printf("8b raise %s noroot %s\n", c, d);
  reexec("8bx");  // root 但 NOROOT：exec 之后 permitted 不给满，只有 ambient
}
static void s9(void) {  // setfsuid：文件那几样跟着 fsuid 走
  setfsuid(1000);
  show("9");
  DO(a, chown(F, 7, 7));
  printf("9 chown %s\n", a);
  setfsuid(0);
  show("9'");
}
static void s10(void) {  // no_new_privs
  NUM(a, prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
  DO(b, prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
  NUM(c, prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
  DO(d, prctl(PR_SET_NO_NEW_PRIVS, 1, 1, 0, 0));
  DO(f, prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0));
  printf("10 get=%d set %s get=%d bad %s zero %s\n", a, b, c, d, f);
  status("10");
  reexec("10x");
}
static void s11(void) {  // 用户命名空间：新的那一层里什么都有（限定集照旧）
  prctl(PR_CAPBSET_DROP, C_RAW, 0, 0, 0);
  DO(a, unshare(CLONE_NEWUSER));
  printf("11 unshare %s\n", a);
  show("11");
  status("11");
  reexec("11x");  // 没写 uid_map：自己是 65534、不是那一层的 0 —— exec 之后什么都没有
}
static void s11b(void) {  // 降了权的建一层照样全有
  setresuid(1000, 1000, 1000);
  DO(a, unshare(CLONE_NEWUSER));
  printf("11b unshare %s\n", a);
  show("11b");
}
static void s12(void) {  // 一位一位地管事：丢了哪一样就只有那一样不行
  uint64_t e, p, i;
  cget(0, &e, &p, &i);
  char m[300];
  snprintf(m, sizeof m, "%s/m", W);
  DO(u, unshare(CLONE_NEWUTS));
  printf("12 uts %s\n", u);
  cset(e & ~BIT(C_ADMIN), p, i);
  DO(a, mount("x", m, "tmpfs", 0, NULL));
  DO(b, unshare(CLONE_NEWNS));
  DO(c, sethostname("h", 1));
  DO(d, chroot("/"));
  DO(f, setresuid(0, 0, 0));
  printf("12 -admin mount %s unshare-ns %s sethostname %s chroot %s setuid %s\n", a, b, c, d, f);
  cset(e & ~BIT(C_CHROOT), p, i);
  DO(g, chroot("/"));
  DO(h, mount("x", m, "tmpfs", 0, NULL));
  umount(m);
  printf("12 -chroot chroot %s mount %s\n", g, h);
  cset(e & ~BIT(C_SETUID), p, i);
  DO(k, setresuid(1000, -1, -1));
  DO(l, setresgid(1000, 1000, 1000));
  printf("12 -setuid setuid %s setgid %s\n", k, l);
  cset(e & ~BIT(C_SETGID), p, i);
  gid_t g5 = 5;
  DO(n, setresgid(2000, 2000, 2000));
  DO(o, setgroups(1, &g5));
  DO(q, setresuid(0, 0, 0));
  printf("12 -setgid setgid %s setgroups %s setuid %s\n", n, o, q);
}
static void s13(void) {  // 看别的进程的能力：孩子丢了几样，爸爸 capget 它的 pid
  int pp[2], qq[2];
  if (pipe(pp) || pipe(qq)) return;
  pid_t pid = fork();
  if (pid == 0) {
    uint64_t e, p, i;
    cget(0, &e, &p, &i);
    cset(e & ~BIT(C_KILL), p & ~(BIT(C_KILL) | BIT(C_NICE)), i);
    char c = 1;
    if (write(pp[1], &c, 1) != 1 || read(qq[0], &c, 1) != 1) _exit(1);
    _exit(0);
  }
  char c = 0;
  if (read(pp[0], &c, 1) != 1) return;
  uint64_t e = 0, p = 0, i = 0;
  DO(a, cget(pid, &e, &p, &i));
  printf("13 other %s eff-kill=%d prm-nice=%d prm-chown=%d\n", a, (int)(e >> C_KILL & 1), (int)(p >> C_NICE & 1), (int)(p >> C_CHOWN & 1));
  if (write(qq[1], &c, 1) != 1) return;
  waitpid(pid, NULL, 0);
}

// 宿主这一层的 root 缺几位（容器里的 root 常没有 CAP_SYS_RESOURCE）：先进一层新的用户命名空间（0..65535 原样映射、私有的挂载命名空间、
// 自己的 UTS）再跑 —— 里面的 root 是满的，跟模拟实现（一开始就是满的、不走这里）比的才是同一件事。孩子接着往下跑，这一头等它
static void full_root(void) {
  int full = 1;
  for (int c = 0; c <= 40; c++)
    if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) != 1) full = 0;
  if (full || geteuid() != 0) return;
  int pp[2], qq[2];
  if (pipe(pp) || pipe(qq)) return;
  fflush(stdout);
  pid_t c = fork();
  if (c == 0) {
    char x = 0;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS) || write(pp[1], &x, 1) != 1 || read(qq[0], &x, 1) != 1) _exit(97);
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    if (setresgid(0, 0, 0) || setresuid(0, 0, 0)) _exit(98);
    return;
  }
  char x;
  if (read(pp[0], &x, 1) != 1) _exit(99);
  const char *files[2] = {"uid_map", "gid_map"};
  for (int i = 0; i < 2; i++) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", (int)c, files[i]);
    int fd = open(p, O_WRONLY);
    if (fd < 0 || write(fd, "0 0 65536\n", 10) != 10) _exit(99);
    close(fd);
  }
  if (write(qq[1], &x, 1) != 1) _exit(99);
  int st = 0;
  waitpid(c, &st, 0);
  _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 1);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc >= 4 && !strcmp(argv[1], "--show")) {
    MISS = strtoull(argv[3], NULL, 16);
    show(argv[2]);
    return 0;
  }
  if (argc < 2) return 2;
  full_root();
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  // 宿主一开始就没有的位（容器里的 root）：限定集里没有的
  for (int c = 0; c <= C_LAST; c++)
    if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) != 1) MISS |= BIT(c);
  // 降了权的那几格要 exec 自己、碰文件：放在谁都进得去的地方
  snprintf(W, sizeof W, "/tmp/capsw.%d", (int)getpid());
  snprintf(F, sizeof F, "%s/f", W);
  snprintf(SELF, sizeof SELF, "%s/caps", W);
  char m[300];
  snprintf(m, sizeof m, "%s/m", W);
  if (mkdir(W, 0777) || chmod(W, 0777) || mkdir(m, 0777)) {
    perror("mkdir W");
    return 1;
  }
  int in = open("/proc/self/exe", O_RDONLY), out = open(SELF, O_CREAT | O_WRONLY | O_TRUNC, 0755);
  char buf[65536];
  ssize_t k;
  while (in >= 0 && out >= 0 && (k = read(in, buf, sizeof buf)) > 0)
    if (write(out, buf, (size_t)k) != k) break;
  close(in);
  close(out);
  chmod(SELF, 0755);
  close(open(F, O_CREAT | O_WRONLY, 0666));
  chmod(F, 0666);
  char lc[32] = "";
  int fd = open("/proc/sys/kernel/cap_last_cap", O_RDONLY);
  if (fd >= 0) {
    k = read(fd, lc, sizeof lc - 1);
    lc[k > 0 ? k : 0] = 0;
    close(fd);
  }
  printf("0 cap_last_cap=%s", lc);
  void (*steps[])(void) = {s1, s2, s3, s4, s5a, s5b, s5c, s5d, s6, s7, s7b, s8, s8b, s9, s10, s11, s11b, s12, s13};
  for (size_t n = 0; n < sizeof steps / sizeof *steps; n++) {
    int st = child(steps[n]);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("step %zu status %x\n", n, st);
  }
  unlink(SELF);
  unlink(F);
  rmdir(m);
  rmdir(W);
  return 0;
}

// mount 那一族 2026-11-19 补上的那几样：选项（只读 / 不许执行）真执行、remount、tmpfs 是它自己的设备、/proc/mounts 列得出来、
// 挂载命名空间（unshare / clone 的 CLONE_NEWNS）、降了权的照内核回 EPERM。
// 判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案，leanroot（App 的形态、普通用户、-0）里跑的逐行比。
// 只打结果、不打路径。参数：<基目录>（得还不存在）。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char B[512];
static const char *J(const char *rel) { static char o[8][700]; static int k; char *p = o[k++ & 7]; snprintf(p, 700, "%s/%s", B, rel); return p; }
static const char *R(long rc) { return rc >= 0 ? "ok" : strerror(errno); }
static int put(const char *path, const char *text) { int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd < 0) return -1; long w = write(fd, text, strlen(text)); close(fd); return w < 0 ? -1 : 0; }
static const char *YN(int c) { return c ? "yes" : "no"; }
/* stat 认挂载点的办法（toybox / busybox 的 mountpoint）：跟上一级目录不是同一个设备 */
static int is_mp(const char *dir) { struct stat a, b; char up[720]; snprintf(up, sizeof up, "%s/..", dir); return stat(dir, &a) == 0 && stat(up, &b) == 0 && a.st_dev != b.st_dev; }
/* 一个文件里有没有这样一行：第 mpcol 格（空格分隔，0 起）是 mp，而且那一行里有 want */
static int listed(const char *file, int mpcol, const char *mp, const char *want) {
  FILE *f = fopen(file, "r");
  if (!f) return -1;
  char line[4096];
  int hit = 0;
  while (!hit && fgets(line, sizeof line, f)) {
    char copy[4096];
    strcpy(copy, line);
    char *save = NULL, *tok = strtok_r(copy, " \n", &save);
    for (int i = 0; tok && i < mpcol; i++) tok = strtok_r(NULL, " \n", &save);
    if (tok && strcmp(tok, mp) == 0 && (!want || strstr(line, want))) hit = 1;
  }
  fclose(f);
  return hit;
}
static int run(void (*fn)(void)) { fflush(stdout); pid_t p = fork(); if (p == 0) { fn(); fflush(stdout); _exit(0); } int st = 0; waitpid(p, &st, 0); return st; }

/* ★ 一条 printf 里只放一个有副作用的调用：参数的求值次序不定（gcc 是从右往左），「先挂、再看」写在一条里就成了「先看、再挂」。 */
static void in_new_ns(void) {
  printf("N1 unshare(CLONE_NEWNS)=%s\n", R(unshare(CLONE_NEWNS)));
  printf("N2 里面挂 tmpfs=%s", R(mount("x", J("ns"), "tmpfs", 0, NULL)));
  printf(" 是挂载点=%s\n", YN(is_mp(J("ns"))));
  printf("N3 里面看得见原来就挂着的=%s\n", YN(is_mp(J("t"))));
  printf("N4 里面卸掉原来就挂着的=%s\n", R(umount(J("t"))));
}
static void in_clone_ns(void) {
  printf("N7 clone(CLONE_NEWNS) 出来的孩子里挂 tmpfs=%s", R(mount("x", J("ns"), "tmpfs", 0, NULL)));
  printf(" 是挂载点=%s\n", YN(is_mp(J("ns"))));
}
static void dropped(void) {
  if (setgid(1000) || setuid(1000)) { printf("P0 降权失败\n"); return; }
  printf("P1 降了权 mount tmpfs=%s\n", R(mount("x", J("p"), "tmpfs", 0, NULL)));
  printf("P2 降了权 umount=%s\n", R(umount(J("t"))));
  printf("P3 降了权 chroot=%s\n", R(chroot(B)));
  printf("P4 降了权 unshare(CLONE_NEWNS)=%s\n", R(unshare(CLONE_NEWNS)));
  printf("P5 降了权 remount=%s\n", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_RDONLY, NULL)));
  printf("P6 自己建的文件=%s", R(put(J("mine/f"), "x")));
  printf(" chown 给 root=%s", R(chown(J("mine/f"), 0, 0)));
  printf(" chown 给别人=%s", R(chown(J("mine/f"), 1001, (gid_t)-1)));
  printf(" chown 成自己=%s", R(chown(J("mine/f"), 1000, (gid_t)-1)));
  printf(" lchown 给 root=%s\n", R(lchown(J("mine/f"), 0, 0)));
  int fd = open(J("mine/f"), O_RDONLY);
  printf("P7 fchown 给 root=%s", R(fchown(fd, 0, 0)));
  printf(" fchownat 给 root=%s\n", R(fchownat(AT_FDCWD, J("mine/f"), 0, 0, 0)));
}
static void run_script(const char *label) {
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) { execl(J("nx/run.sh"), "run.sh", (char *)NULL); _exit(errno == EACCES ? 100 : 101); }
  int s2 = 0;
  waitpid(p, &s2, 0);
  printf("%s=%s\n", label, WEXITSTATUS(s2) == 100 ? "Permission denied" : WEXITSTATUS(s2) == 7 ? "跑了" : "别的");
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/mnt2");
  if (mkdir(B, 0755) != 0) { perror("mkdir"); return 1; }
  const char *dirs[] = { "t", "a", "b", "ro", "nx", "ns", "p", "mine", "c1", "c2" };
  for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) mkdir(J(dirs[i]), 0755);
  chmod(J("mine"), 0777);
  put(J("a/f"), "in-a");
  struct stat st, st2;
  struct statfs sf;

  /* ── tmpfs 是它自己的设备 ── */
  printf("T1 挂之前是挂载点=%s\n", YN(is_mp(J("t"))));
  printf("T2 mount tmpfs=%s", R(mount("mytmp", J("t"), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")));
  printf(" 是挂载点=%s", YN(is_mp(J("t"))));
  printf(" statfs 说 tmpfs=%s\n", YN(statfs(J("t"), &sf) == 0 && sf.f_type == 0x01021994));
  put(J("t/file"), "hello");
  int fd = open(J("t/file"), O_RDONLY);
  int r1 = stat(J("t/file"), &st), r2 = fstat(fd, &st2);
  printf("T3 里面的文件：stat 和 fstat 的设备一样=%s", YN(r1 == 0 && r2 == 0 && st.st_dev == st2.st_dev));
  r2 = stat(J("t"), &st2);
  printf(" 跟挂载点一样=%s", YN(r2 == 0 && st.st_dev == st2.st_dev));
  printf(" fstatfs 说 tmpfs=%s\n", YN(fstatfs(fd, &sf) == 0 && sf.f_type == 0x01021994));
  close(fd);
  mkdir(J("t/sub"), 0755);
  printf("T4 里面的子目录不是挂载点=%s\n", YN(!is_mp(J("t/sub"))));

  /* ── 列得出来 ── */
  printf("L1 /proc/mounts 里有它=%d", listed("/proc/mounts", 1, J("t"), NULL));
  printf(" 类型和设备名对=%d", listed("/proc/mounts", 1, J("t"), "mytmp "));
  printf(" 选项里有 nosuid,nodev=%d\n", listed("/proc/mounts", 1, J("t"), "nosuid,nodev"));
  printf("L2 /proc/self/mounts 里有=%d", listed("/proc/self/mounts", 1, J("t"), " tmpfs "));
  printf(" /proc/self/mountinfo 里有=%d", listed("/proc/self/mountinfo", 4, J("t"), NULL));
  printf("（类型那一段=%d）\n", listed("/proc/self/mountinfo", 4, J("t"), " - tmpfs mytmp "));
  char pidp[64];
  snprintf(pidp, sizeof pidp, "/proc/%d/mounts", (int)getpid());
  printf("L3 /proc/<自己的 pid>/mounts 里有=%d\n", listed(pidp, 1, J("t"), NULL));

  /* ── bind + remount 成只读：真的只读 ── */
  printf("R1 bind=%s", R(mount(J("a"), J("b"), NULL, MS_BIND, NULL)));
  printf(" 经 b 写=%s\n", R(put(J("b/w1"), "x")));
  printf("R2 remount,bind,ro=%s\n", R(mount(NULL, J("b"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
  printf("R3 经 b：开着写=%s", R(open(J("b/f"), O_WRONLY)));
  printf(" 建文件=%s", R(open(J("b/new"), O_WRONLY | O_CREAT, 0644)));
  printf(" 只读开=%s", R(open(J("b/f"), O_RDONLY)));
  printf(" O_CREAT 开已有的（只读）=%s\n", R(open(J("b/f"), O_RDONLY | O_CREAT, 0644)));
  printf("R4 经 b：mkdir=%s", R(mkdir(J("b/d"), 0755)));
  printf(" unlink=%s", R(unlink(J("b/f"))));
  printf(" rename=%s", R(rename(J("b/f"), J("b/g"))));
  printf(" 从外面 rename 进来=%s", R(rename(J("a/w1"), J("b/w2"))));
  printf(" symlink=%s", R(symlink("x", J("b/sl"))));
  printf(" link=%s\n", R(link(J("a/f"), J("b/hl"))));
  printf("R5 经 b：chmod=%s", R(chmod(J("b/f"), 0600)));
  printf(" truncate=%s", R(truncate(J("b/f"), 0)));
  printf(" utimensat=%s", R(utimensat(AT_FDCWD, J("b/f"), NULL, 0)));
  printf(" chown=%s", R(chown(J("b/f"), 0, 0)));
  printf(" lchown=%s", R(lchown(J("b/f"), 0, 0)));
  printf(" access(W_OK)=%s", R(access(J("b/f"), W_OK)));
  printf(" access(R_OK)=%s\n", R(access(J("b/f"), R_OK)));
  printf("R6 同一个目录经 a 照样能写=%s", R(put(J("a/w3"), "x")));
  printf(" 内容没动=%s\n", YN(stat(J("a/f"), &st) == 0 && st.st_size == 4));
  printf("R7 /proc/mounts 里 b 那行是 ro=%d\n", listed("/proc/mounts", 1, J("b"), " ro"));
  printf("R8 remount 回读写=%s", R(mount(NULL, J("b"), NULL, MS_REMOUNT | MS_BIND, NULL)));
  printf(" 经 b 写=%s\n", R(put(J("b/w4"), "x")));
  printf("R9 remount 不是挂载点的=%s", R(mount(NULL, J("a"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
  printf(" 不存在的=%s\n", R(mount(NULL, J("nope"), NULL, MS_REMOUNT | MS_RDONLY, NULL)));
  /* 跨挂载点的 rename / link：同一个盘也是 EXDEV（mv 见了它退成拷贝 + 删）*/
  printf("X1 rename 跨挂载点=%s", R(rename(J("a/w3"), J("b/w5"))));
  printf(" link 跨挂载点=%s", R(link(J("a/f"), J("b/hl2"))));
  printf(" 同一层里 rename=%s\n", R(rename(J("b/w4"), J("b/w6"))));

  /* ── 挂的时候就带只读 / 不许执行 ── */
  printf("O1 mount tmpfs ro=%s", R(mount("x", J("ro"), "tmpfs", MS_RDONLY, NULL)));
  printf(" 往里建目录=%s\n", R(mkdir(J("ro/d"), 0755)));
  printf("O2 mount tmpfs noexec=%s\n", R(mount("x", J("nx"), "tmpfs", MS_NOEXEC, NULL)));
  put(J("nx/run.sh"), "#!/bin/sh\nexit 7\n");
  chmod(J("nx/run.sh"), 0755);
  run_script("O2b 里面的脚本");
  printf("O3 remount 去掉 noexec=%s\n", R(mount(NULL, J("nx"), NULL, MS_REMOUNT, NULL)));
  run_script("O3b 里面的脚本");

  /* ── rbind 抄走的 tmpfs：卸掉原来那层，抄出来的那层底下的东西还在 ── */
  mkdir(J("c1/in"), 0755);
  printf("C1 tmpfs 挂在 c1/in=%s", R(mount("x", J("c1/in"), "tmpfs", 0, NULL)));
  put(J("c1/in/keep"), "keep");
  printf(" rbind c1 → c2=%s", R(mount(J("c1"), J("c2"), NULL, MS_BIND | MS_REC, NULL)));
  printf(" 卸掉 c1/in=%s", R(umount(J("c1/in"))));
  printf(" c2/in/keep 还在=%s\n", YN(stat(J("c2/in/keep"), &st) == 0 && st.st_size == 4));

  /* ── 挂载命名空间 ── */
  run(in_new_ns);
  printf("N5 孩子退了：外面那个目录不是挂载点=%s", YN(!is_mp(J("ns"))));
  printf(" /proc/mounts 里没有=%s\n", YN(listed("/proc/mounts", 1, J("ns"), NULL) == 0));
  printf("N6 孩子在它那边卸的，外面还挂着=%s", YN(is_mp(J("t"))));
  printf(" 里面的文件还在=%s\n", YN(stat(J("t/file"), &st) == 0));
  {
    fflush(stdout);
    long p = syscall(SYS_clone, (unsigned long)(CLONE_NEWNS | SIGCHLD), 0ul, 0ul, 0ul, 0ul);
    if (p == 0) { in_clone_ns(); _exit(0); }
    int s2 = 0;
    if (p > 0) waitpid((pid_t)p, &s2, 0);
    printf("N8 clone=%s", R(p));
    printf(" 外面那个目录不是挂载点=%s\n", YN(!is_mp(J("ns"))));
  }

  /* ── 降了权 ── */
  run(dropped);

  /* ── 根 remount 成只读（放最后：之后整个都是只读的）── */
  printf("Z1 remount / 只读=%s", R(mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
  printf(" 之后建文件=%s", R(put(J("after"), "x")));
  printf(" tmpfs 里照样能写=%s\n", R(put(J("t/after"), "x")));
  printf("Z2 remount / 回读写=%s", R(mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND, NULL)));
  printf(" 建文件=%s\n", R(put(J("after"), "x")));
  return 0;
}

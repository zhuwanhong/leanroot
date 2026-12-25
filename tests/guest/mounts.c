// chroot / mount / umount / pivot_root 的三组场景：同一份在宿主上用真 root 跑（私有挂载命名空间里）当标准答案，
// leanroot 里跑的要跟它逐行一样。只打结果、不打路径：两边的 base 不一样。用法：mounts <chroot|mount|pivot> <base>

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static const char *A(const char *p) { return access(p, F_OK) == 0 ? "yes" : strerror(errno); }
static void touch(const char *p) { int fd = open(p, O_CREAT | O_WRONLY, 0755); if (fd >= 0) close(fd); }
static char *J(const char *a, const char *b) { char *s; if (asprintf(&s, "%s/%s", a, b) < 0) exit(9); return s; }
static void cp(const char *from, const char *to) {
  int i = open(from, O_RDONLY), o = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
  char b[65536]; ssize_t n;
  while ((n = read(i, b, sizeof b)) > 0) if (write(o, b, n) != n) exit(9);
  close(i); close(o);
}
static void cwd(const char *tag) { char b[512]; printf("%s getcwd=%s\n", tag, getcwd(b, sizeof b) ? b : strerror(errno)); }
int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  const char *sc = argv[1];
  if (!strcmp(sc, "report")) { printf("A6 exec 之后 /marker=%s outer=%s\n", A("/marker"), A(argv[2])); return 0; }
  const char *base = argv[2];
  mkdir(base, 0777);
  char *r = J(base, "r"), *outer = J(base, "marker-outer");
  mkdir(r, 0777);
  touch(J(r, "marker"));
  mkdir(J(r, "sub"), 0777);
  touch(J(r, "sub/marker2"));
  if (symlink("/marker", J(r, "abs"))) {}
  cp("/proc/self/exe", J(r, "fsemu"));
  touch(outer);
  const char *x;
  if (!strcmp(sc, "chroot")) {
    x = R(chroot(J(base, "nope"))); printf("A0 chroot 不存在的=%s", x); printf(" 文件=%s\n", R(chroot(J(r, "marker"))));
    if (chdir(base)) {}
    x = R(chroot(r)); printf("A1 chroot=%s", x); printf(" /marker=%s", A("/marker")); printf(" outer=%s", A(outer)); printf(" /bin/sh=%s\n", A("/bin/sh"));
    cwd("A8 没 chdir 时");
    if (chdir("/")) {}
    cwd("A2 chdir / 之后");
    printf("A3 ../marker=%s", A("../marker")); printf(" /../../marker=%s\n", A("/../../marker"));
    struct stat st;
    printf("A4 绝对链接 /abs → /marker：stat=%s\n", R(stat("/abs", &st)));
    pid_t p = fork();
    if (p == 0) { printf("A5 子进程 /marker=%s\n", A("/marker")); _exit(0); }
    waitpid(p, NULL, 0);
    printf("A10 /proc/self/status=%s\n", A("/proc/self/status"));
    p = fork();
    if (p == 0) { execl("/fsemu", "fsemu", "report", outer, (char *)0); printf("A6 exec /fsemu=%s\n", strerror(errno)); _exit(0); }
    waitpid(p, NULL, 0);
    x = R(chroot("sub")); printf("A11 再 chroot sub=%s", x); printf(" /marker2=%s", A("/marker2")); printf(" /marker=%s\n", A("/marker"));
    return 0;
  }
  if (!strcmp(sc, "mount")) {
    char *src = J(base, "src"), *dst = J(base, "dst");
    mkdir(src, 0777); mkdir(dst, 0777); touch(J(src, "s1")); touch(J(dst, "d1"));
    x = R(mount(src, dst, NULL, MS_BIND, NULL)); printf("B1 bind=%s", x); printf(" dst/s1=%s", A(J(dst, "s1"))); printf(" dst/d1=%s\n", A(J(dst, "d1")));
    pid_t p = fork();
    if (p == 0) { printf("B1b 子进程 dst/s1=%s\n", A(J(dst, "s1"))); _exit(0); }
    waitpid(p, NULL, 0);
    touch(J(dst, "via-dst"));
    printf("B1c 经 dst 写的文件在 src 里=%s\n", A(J(src, "via-dst")));
    x = R(umount2(dst, 0)); printf("B2 umount=%s", x); printf(" dst/s1=%s", A(J(dst, "s1"))); printf(" dst/d1=%s\n", A(J(dst, "d1")));
    struct statfs sf;
    x = R(mount("tmpfs", dst, "tmpfs", 0, "size=1m")); printf("B3 tmpfs=%s", x);
    printf(" 是 tmpfs=%s", statfs(dst, &sf) == 0 && sf.f_type == 0x01021994 ? "yes" : "no"); printf(" dst/d1 还看得见=%s\n", A(J(dst, "d1")));
    touch(J(dst, "in-tmpfs"));
    x = R(umount2(dst, 0)); printf("B3b umount=%s", x); printf(" 写进 tmpfs 的还在=%s\n", A(J(dst, "in-tmpfs")));
    char *pd = J(base, "p"); mkdir(pd, 0777);
    x = R(mount("proc", pd, "proc", 0, NULL)); printf("B4 proc=%s", x); printf(" p/self/status=%s\n", A(J(pd, "self/status")));
    printf("B6 MS_PRIVATE|MS_REC /=%s\n", R(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)));
    x = R(umount2(src, 0)); printf("B7 umount 不是挂载点的=%s", x); printf(" 不存在的=%s\n", R(umount2(J(base, "nope"), 0)));
    char *ff = J(base, "f1"), *ft = J(base, "f2");
    int fd = open(ff, O_CREAT | O_WRONLY, 0644); if (write(fd, "one", 3) != 3) {} close(fd);
    touch(ft);
    printf("B9 文件 bind=%s", R(mount(ff, ft, NULL, MS_BIND, NULL)));
    struct stat st;
    printf(" f2 大小=%ld\n", stat(ft, &st) == 0 ? (long)st.st_size : -1L);
    printf("B9b 文件 bind 到目录=%s\n", R(mount(ff, src, NULL, MS_BIND, NULL)));
    printf("B9c bind 不存在的源=%s\n", R(mount(J(base, "nope"), src, NULL, MS_BIND, NULL)));
    char *s = J(base, "s"), *sm = J(base, "s/m"), *d = J(base, "d"), *dm = J(base, "d/m/s1");
    mkdir(s, 0777); mkdir(sm, 0777); mkdir(d, 0777);
    mount(src, sm, NULL, MS_BIND, NULL);
    x = R(mount(s, d, NULL, MS_BIND | MS_REC, NULL)); printf("B11 rbind=%s", x); printf(" 子挂载跟过去了=%s\n", A(dm));
    x = R(umount2(d, 0)); printf("B12 卸有子挂载的、不 detach=%s", x); printf(" detach=%s\n", R(umount2(d, MNT_DETACH)));
    char *mv = J(base, "mv"); mkdir(mv, 0777);
    x = R(mount(sm, mv, NULL, MS_MOVE, NULL)); printf("B13 MS_MOVE=%s", x); printf(" 新地方=%s", A(J(mv, "s1"))); printf(" 旧地方=%s\n", A(J(sm, "s1")));
    printf("B14 新挂一个不存在的类型=%s\n", R(mount("none", dst, "nosuchfs", 0, NULL)));
    printf("B10 bind 留着=%s\n", R(mount(src, dst, NULL, MS_BIND, NULL)));
    printf("B5 remount ro（放最后）=%s\n", R(mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_BIND, NULL)));
    p = fork();
    if (p == 0) { printf("B8 unshare(CLONE_NEWNS)（子进程里）=%s\n", R(unshare(CLONE_NEWNS))); _exit(0); }
    waitpid(p, NULL, 0);
    return 0;
  }
  if (!strcmp(sc, "pivot")) {
    mkdir(J(r, "old"), 0777);
    printf("C1 bind r 到自己=%s\n", R(mount(r, r, NULL, MS_BIND, NULL)));
    if (chdir(r)) {}
    printf("C0 新根不是挂载点=%s\n", R(syscall(SYS_pivot_root, "sub", "sub")));
    printf("C2 pivot_root(., old)=%s\n", R(syscall(SYS_pivot_root, ".", "old")));
    cwd("C3");
    char *oo = J("/old", outer);
    printf("C4 /marker=%s", A("/marker")); printf(" /old 里的旧根=%s", A(oo)); printf(" 旧根的路径=%s\n", A(outer));
    x = R(umount2("/old", MNT_DETACH)); printf("C5 umount2(/old, DETACH)=%s", x); printf(" /old 里的旧根=%s\n", A(oo));
    return 0;
  }
  return 2;
}

// 只读挂载上「先报哪个错」：内核对建新名字、删名字、改已有的名字各有各的先后 ——
//   建新名字（mkdir、mknod、symlink、link 的新名字、open O_CREAT|O_EXCL）：上一级不在 ENOENT、名字已经有了 EEXIST，都在 EROFS 前面；
//   删 / 改名（unlink、rmdir、rename）：EROFS 在前，不管名字在不在；
//   改已有的（chmod、truncate、open 写、utimensat、chown）：名字不在先报 ENOENT。
// 此前实现一律先报 EROFS。判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案，逐行比。
// 用法：roedge <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static char B[512];
static const char *J(const char *rel) {
  static char o[8][700];
  static int k;
  char *p = o[k++ & 7];
  snprintf(p, 700, "%s/%s", B, rel);
  return p;
}
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/roedge");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  mkdir(J("a"), 0755);
  mkdir(J("b"), 0755);
  mkdir(J("a/d"), 0755);
  close(open(J("a/f"), O_CREAT | O_WRONLY, 0644));
  if (symlink("x", J("a/l")) != 0) printf("建链接失败\n");
  printf("bind=%s", R(mount(J("a"), J("b"), NULL, MS_BIND, NULL)));
  printf(" remount,bind,ro=%s\n", R(mount(NULL, J("b"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
  printf("mkdir 已有=%s\n", R(mkdir(J("b/d"), 0755)));
  printf("mkdir 上一级没有=%s\n", R(mkdir(J("b/no/x"), 0755)));
  printf("mkdir 新的=%s\n", R(mkdir(J("b/new"), 0755)));
  printf("mknod 已有=%s\n", R(mknod(J("b/f"), S_IFIFO | 0644, 0)));
  printf("symlink 已有=%s\n", R(symlink("y", J("b/l"))));
  printf("symlink 新的=%s\n", R(symlink("y", J("b/l2"))));
  printf("link 新名字已有=%s\n", R(link(J("b/f"), J("b/l"))));
  printf("link 旧名字没有=%s\n", R(link(J("b/none"), J("b/l3"))));
  printf("link 新的=%s\n", R(link(J("b/f"), J("b/l4"))));
  printf("open O_CREAT|O_EXCL|O_WRONLY 已有=%s\n", R(open(J("b/f"), O_CREAT | O_EXCL | O_WRONLY, 0644)));
  printf("open O_CREAT 上一级没有=%s\n", R(open(J("b/no/x"), O_CREAT | O_WRONLY, 0644)));
  printf("open O_CREAT 新的=%s\n", R(open(J("b/new2"), O_CREAT | O_WRONLY, 0644)));
  printf("open O_WRONLY 没有的=%s\n", R(open(J("b/none"), O_WRONLY)));
  printf("unlink 没有的=%s\n", R(unlink(J("b/none"))));
  printf("rmdir 没有的=%s\n", R(rmdir(J("b/none"))));
  printf("rename 没有的=%s\n", R(rename(J("b/none"), J("b/x"))));
  printf("chmod 没有的=%s\n", R(chmod(J("b/none"), 0644)));
  printf("chmod 已有=%s\n", R(chmod(J("b/f"), 0600)));
  printf("truncate 没有的=%s\n", R(truncate(J("b/none"), 0)));
  printf("utimensat 没有的=%s\n", R(utimensat(AT_FDCWD, J("b/none"), NULL, 0)));
  printf("chown 没有的=%s\n", R(chown(J("b/none"), 0, 0)));
  printf("chown 已有=%s\n", R(chown(J("b/f"), 0, 0)));
  printf("access(W_OK) 没有的=%s\n", R(access(J("b/none"), W_OK)));
  printf("umount=%s\n", R(umount(J("b"))));
  return 0;
}

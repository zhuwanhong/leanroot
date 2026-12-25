// 只读挂载上**已经开着的**描述符：remount 成只读时这一层上有开着写的 —— 内核回 EBUSY（所以「开着写、
// remount 之后接着写」在 Linux 上不会发生）；描述符上的改动（fchmod、fchown、futimens、fallocate…）看描述符是从哪一层开的，那一层只读就 EROFS。
// 判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案，逐行比。用法：rowrite <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <signal.h>
#include <sys/wait.h>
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
static long ro(const char *mp) { return mount(NULL, mp, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL); }
static long rw(const char *mp) { return mount(NULL, mp, NULL, MS_REMOUNT | MS_BIND, NULL); }

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/rowrite");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  mkdir(J("a"), 0755);
  mkdir(J("b"), 0755);
  mkdir(J("t"), 0755);
  close(open(J("a/f"), O_CREAT | O_WRONLY, 0644));
  int w0 = open(J("a/w0"), O_CREAT | O_WRONLY, 0644); /* 还一层都没挂的时候就开着写（经 a）—— 后面 b 是 a bind 出来的，宿主路径一样 */
  printf("bind a→b=%s\n", R(mount(J("a"), J("b"), NULL, MS_BIND, NULL)));
  {
    long r1 = ro(J("b")), r2 = rw(J("b"));
    const char *s1 = R(r1);
    printf("W0 第一次 mount 之前经 a 开着写：remount b 只读=%s", s1);
    printf(" 回读写=%s\n", R(r2));
  }
  close(w0);

  /* 经 b 开着写：b remount 成只读 → EBUSY；关掉之后就行 */
  int w = open(J("b/f"), O_WRONLY);
  printf("W1 经 b 开着写=%s", R(w));
  printf(" remount b 只读=%s", R(ro(J("b"))));
  printf(" 接着写=%s", R(write(w, "x", 1)));
  close(w);
  printf(" 关掉之后 remount=%s", R(ro(J("b"))));
  printf(" 回读写=%s\n", R(rw(J("b"))));
  /* O_RDWR 也算；O_RDONLY 不算 */
  w = open(J("b/f"), O_RDWR);
  printf("W2 O_RDWR 开着 remount=%s", R(ro(J("b"))));
  close(w);
  int r = open(J("b/f"), O_RDONLY);
  printf(" O_RDONLY 开着 remount=%s", R(ro(J("b"))));
  /* 只读之后：描述符上的改动看它是从哪一层开的 */
  printf(" fchmod=%s", R(fchmod(r, 0600)));
  printf(" fchown=%s", R(fchown(r, 0, 0)));
  printf(" futimens=%s", R(futimens(r, NULL)));
  printf(" fstat=%s\n", R(({ struct stat st; fstat(r, &st); })));
  close(r);
  /* 经 a（另一层）开着写：b 照样 remount 得了只读，经 a 照样写得进；b 回读写 */
  printf("W3 b 回读写=%s", R(rw(J("b"))));
  w = open(J("a/f"), O_WRONLY | O_APPEND);
  printf(" 经 a 开着写=%s", R(w));
  printf(" remount b 只读=%s", R(ro(J("b"))));
  printf(" 经 a 接着写=%s", R(write(w, "y", 1)));
  printf(" 经 a 的描述符 fchmod=%s\n", R(fchmod(w, 0644)));
  close(w);
  printf("W4 b 回读写=%s\n", R(rw(J("b"))));

  /* 目录描述符：经 b 开的目录，b 只读之后 mkdirat 照样 EROFS（看的是那条路径落在哪一层） */
  int d = open(J("b"), O_RDONLY | O_DIRECTORY);
  printf("W5 b 只读=%s", R(ro(J("b"))));
  printf(" mkdirat(b 的目录描述符)=%s", R(mkdirat(d, "x", 0755)));
  printf(" fchmod(目录)=%s\n", R(fchmod(d, 0755)));
  close(d);
  printf("W6 b 回读写=%s\n", R(rw(J("b"))));

  /* 子进程继承的、dup 出来的也算 */
  w = open(J("b/f"), O_WRONLY);
  int w2 = dup(w);
  close(w);
  printf("W7 dup 出来的开着 remount=%s", R(ro(J("b"))));
  close(w2);
  printf(" 都关了=%s", R(ro(J("b"))));
  printf(" 回读写=%s\n", R(rw(J("b"))));
  w = open(J("b/f"), O_WRONLY);
  int pfd[2];
  if (pipe(pfd) != 0) return 1;
  pid_t c = fork();
  if (c == 0) {
    close(pfd[1]);
    char ch;
    if (read(pfd[0], &ch, 1) < 0) {}
    _exit(0);
  }
  close(pfd[0]);
  close(w); /* 父进程关了，孩子手上还有一份 */
  printf("W8 只有孩子还开着 remount=%s", R(ro(J("b"))));
  close(pfd[1]);
  waitpid(c, NULL, 0);
  printf(" 孩子走了=%s", R(ro(J("b"))));
  printf(" 回读写=%s\n", R(rw(J("b"))));

  /* tmpfs：不带 MS_BIND 的 remount 也一样 */
  printf("T1 mount tmpfs=%s", R(mount("x", J("t"), "tmpfs", 0, NULL)));
  w = open(J("t/g"), O_CREAT | O_WRONLY, 0644);
  printf(" 里面开着写 remount ro=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_RDONLY, NULL)));
  close(w);
  printf(" 关了=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_RDONLY, NULL)));
  printf(" 写=%s\n", R(open(J("t/h"), O_CREAT | O_WRONLY, 0644)));
  umount(J("t"));

  /* 不带 MS_BIND 的 remount 改的是整个文件系统（超级块）：同一个 tmpfs 的另一层（bind 出来的）也跟着只读；查「有没有人开着写」也看所有层 */
  printf("T2 mount tmpfs=%s", R(mount("x", J("t"), "tmpfs", 0, NULL)));
  mkdir(J("t2"), 0755);
  printf(" bind t→t2=%s", R(mount(J("t"), J("t2"), NULL, MS_BIND, NULL)));
  w = open(J("t2/k"), O_CREAT | O_WRONLY, 0644);
  printf(" 经 t2 开着写、remount t 只读（整个）=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_RDONLY, NULL)));
  printf(" 只 remount,bind t 只读=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
  printf(" 经 t2 照样写=%s\n", R(write(w, "z", 1)));
  close(w);
  printf("T3 t 回读写=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_BIND, NULL)));
  printf(" 没人开着了 remount t 只读（整个）=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT | MS_RDONLY, NULL)));
  printf(" 经 t2 建文件=%s", R(open(J("t2/new"), O_CREAT | O_WRONLY, 0644)));
  printf(" t 回读写（整个）=%s", R(mount(NULL, J("t"), NULL, MS_REMOUNT, NULL)));
  printf(" 经 t2 建文件=%s\n", R(open(J("t2/new"), O_CREAT | O_WRONLY, 0644)));
  /* 卸载：上面有开着的文件、有进程的当前目录在里面 → EBUSY（不管只读不只读）；MNT_DETACH 照样卸 */
  printf("U1 卸 t2=%s", R(umount(J("t2"))));
  int o = open(J("t/k"), O_RDONLY);
  printf(" t 里开着一个（只读）卸 t=%s", R(umount(J("t"))));
  close(o);
  c = fork();
  if (c == 0) {
    if (chdir(J("t")) != 0) _exit(1);
    pause();
    _exit(0);
  }
  usleep(100000);
  printf(" 孩子的当前目录在 t 里卸 t=%s", R(umount(J("t"))));
  kill(c, 9);
  waitpid(c, NULL, 0);
  o = open(J("t/k"), O_RDONLY);
  printf(" 开着一个 umount -l=%s", R(umount2(J("t"), MNT_DETACH)));
  char buf[4];
  printf(" 卸了以后那个描述符照样读得到=%s\n", R(read(o, buf, 1)));
  close(o);
  umount(J("b"));
  return 0;
}

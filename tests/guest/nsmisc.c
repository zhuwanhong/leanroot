// 命名空间杂项：/proc/<pid>/projid_map、nsfs 的 ioctl（NS_GET_USERNS / NS_GET_PARENT / NS_GET_NSTYPE / NS_GET_OWNER_UID）、
// UTS 命名空间（unshare(CLONE_NEWUTS)、sethostname / setdomainname、uname、/proc/sys/kernel/hostname、setns）、IPC 命名空间（System V 那三样各一套、
// /proc/sysvipc）、cgroup 命名空间（/proc/self/cgroup 照建它那一刻所在的那一组算根）。
// 判据不抄数：同一个二进制在宿主上**真 root**（私有挂载命名空间里）跑一趟当标准答案。只打关系，不打号。用法：nsmisc <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define NS_GET_USERNS 0xb701
#define NS_GET_PARENT 0xb702
#define NS_GET_NSTYPE 0xb703
#define NS_GET_OWNER_UID 0xb704

static char B[512];
static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static const char *YN(int c) { return c ? "yes" : "no"; }
#define DO(label, expr)          \
  do {                           \
    long v_ = (long)(expr);      \
    const char *s_ = R(v_);      \
    printf("%s=%s", label, s_);  \
  } while (0)
#define IS(label, cond)              \
  do {                               \
    int c_ = (cond);                 \
    printf("%s=%s", label, YN(c_));  \
  } while (0)
static long put(const char *path, const char *text) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  long n = write(fd, text, strlen(text));
  int e = errno;
  close(fd);
  errno = e;
  return n < 0 ? -1 : 0;
}
static void slurp(const char *path, char *out, size_t n) {
  out[0] = 0;
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    snprintf(out, n, "(%s)", strerror(errno));
    return;
  }
  ssize_t k = read(fd, out, n - 1);
  close(fd);
  if (k < 0) k = 0;
  out[k] = 0;
  for (char *p = out; *p; p++)
    if (*p == '\n' || *p == '\t') *p = ' ';
  for (char *p = out; *p; p++) /* 空白压成一个 */
    while (p[0] == ' ' && p[1] == ' ') memmove(p, p + 1, strlen(p));
  while (out[0] == ' ') memmove(out, out + 1, strlen(out));
  k = (ssize_t)strlen(out);
  while (k > 0 && out[k - 1] == ' ') out[--k] = 0;
}
static unsigned long ino_fd(int fd) {
  struct stat st;
  return fstat(fd, &st) == 0 ? (unsigned long)st.st_ino : 0;
}
static unsigned long ino_path(const char *p) {
  struct stat st;
  return stat(p, &st) == 0 ? (unsigned long)st.st_ino : 0;
}
/* /proc/sysvipc/msg 里有几行、其中 key 是 k 的几行 */
static void msg_rows(int k, int *rows, int *mine) {
  *rows = *mine = 0;
  FILE *f = fopen("/proc/sysvipc/msg", "r");
  char line[512];
  while (f && fgets(line, sizeof line, f)) {
    int key;
    if (sscanf(line, "%d", &key) != 1) continue; /* 表头 */
    (*rows)++;
    if (key == k) (*mine)++;
  }
  if (f) fclose(f);
}
static int sync_rd(int fd) {
  char ch;
  return read(fd, &ch, 1) == 1 ? 0 : -1;
}
static void sync_wr(int fd) {
  if (write(fd, "x", 1) != 1) _exit(7);
}
/* /proc/self/cgroup 里 cgroup v2 那一行（0::）的路径 */
static void cg_path(char *out, size_t n) {
  char buf[4096];
  slurp("/proc/self/cgroup", buf, sizeof buf);
  out[0] = 0;
  char *p = strstr(buf, "0::");
  if (!p) {
    snprintf(out, n, "?");
    return;
  }
  p += 3;
  size_t k = 0;
  while (p[k] && p[k] != ' ' && k + 1 < n) k++;
  memcpy(out, p, k);
  out[k] = 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/tmp/nsmisc");
  if (mkdir(B, 0755) != 0) {
    perror("mkdir");
    return 1;
  }
  char buf[4096], b2[4096];

  /* P：projid_map —— 最外面那一层是整个，写不了；新的一层里只许写一次，不要能力（cap_setid 是 -1 —— 谁开的都行，只要在上一层翻得过去） */
  slurp("/proc/self/projid_map", buf, sizeof buf);
  printf("P1 最外面 projid_map=[%s]", buf);
  DO(" 写", put("/proc/self/projid_map", "0 0 1\n"));
  printf("\n");
  pid_t c = fork();
  if (c == 0) {
    if (unshare(CLONE_NEWUSER) != 0) _exit(1);
    slurp("/proc/self/projid_map", buf, sizeof buf);
    printf("P2 新的一层 projid_map=[%s]", buf);
    DO(" 映射别人的（0 77 5）", put("/proc/self/projid_map", "0 77 5\n"));
    slurp("/proc/self/projid_map", buf, sizeof buf);
    printf(" 之后=[%s]", buf);
    DO(" 再写", put("/proc/self/projid_map", "0 0 1\n"));
    printf("\n");
    _exit(0);
  }
  waitpid(c, NULL, 0);

  /* N：nsfs 的 ioctl */
  int un = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC), mn = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
  printf("N1 NS_GET_NSTYPE user 是 CLONE_NEWUSER=%s", YN(ioctl(un, NS_GET_NSTYPE) == CLONE_NEWUSER));
  IS(" mnt 是 CLONE_NEWNS", ioctl(mn, NS_GET_NSTYPE) == CLONE_NEWNS);
  int o = ioctl(mn, NS_GET_USERNS);
  IS(" mnt 的 NS_GET_USERNS 就是我这一层", o >= 0 && ino_fd(o) == ino_fd(un));
  if (o >= 0) close(o);
  DO(" 最外面的 NS_GET_PARENT", ioctl(un, NS_GET_PARENT));
  DO(" mnt 的 NS_GET_PARENT", ioctl(mn, NS_GET_PARENT));
  uid_t ou = 99;
  DO(" mnt 的 NS_GET_OWNER_UID", ioctl(mn, NS_GET_OWNER_UID, &ou));
  DO(" 普通文件上", ioctl(open(B, O_RDONLY), NS_GET_NSTYPE));
  printf("\n");
  /* 只拿得到自己这一层或者自己下面的（内核 ns_get_owner：从那一层的属主往上走，走到自己才给；往上拿 EPERM）。孩子里往上拿；外面往下拿 */
  int a2p[2], p2a[2];
  if (pipe(a2p) || pipe(p2a)) return 1;
  c = fork();
  if (c == 0) {
    if (unshare(CLONE_NEWUSER) != 0) _exit(1);
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);
    int u2 = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC), m2 = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
    DO("  孩子：自己这一层 NS_GET_PARENT（上一层是外面的）", ioctl(u2, NS_GET_PARENT));
    DO(" 还归外面的 mnt 的 NS_GET_USERNS", ioctl(m2, NS_GET_USERNS));
    DO(" setuid(0)", setuid(0));
    DO(" 再 unshare 一层", unshare(CLONE_NEWUSER));
    int u3 = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC);
    uid_t w = 99;
    DO(" 上一层的 NS_GET_OWNER_UID", ioctl(u2, NS_GET_OWNER_UID, &w));
    printf("（是 %u）", (unsigned)w);
    w = 99;
    DO(" 这一层的 NS_GET_OWNER_UID", ioctl(u3, NS_GET_OWNER_UID, &w));
    printf("（是 %u）", (unsigned)w);
    printf("\n");
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);
    _exit(0);
  }
  if (sync_rd(a2p[0])) return 1;
  {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/uid_map", (int)c);
    DO("N2 外面写孩子的 uid_map（0 0 1）", put(path, "0 0 1\n"));
    snprintf(path, sizeof path, "/proc/%d/gid_map", (int)c);
    DO(" gid_map（0 0 1）", put(path, "0 0 1\n"));
    printf("\n");
  }
  sync_wr(p2a[1]);
  if (sync_rd(a2p[0])) return 1;
  {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/user", (int)c);
    int g = open(path, O_RDONLY | O_CLOEXEC); /* 孩子又套了一层：这是第二层 */
    int p1 = ioctl(g, NS_GET_PARENT);
    int p2 = p1 >= 0 ? ioctl(p1, NS_GET_PARENT) : -1;
    IS("N3 外面往下拿：孩子那一层的上一层再上一层是我这一层", p2 >= 0 && ino_fd(p2) == ino_fd(un));
    IS(" 中间那一层不是我这一层", p1 >= 0 && ino_fd(p1) != ino_fd(un));
    DO(" 我这一层再往上", p2 >= 0 ? ioctl(p2, NS_GET_PARENT) : -1);
    uid_t w = 99;
    DO(" 孩子那一层的 NS_GET_OWNER_UID", ioctl(g, NS_GET_OWNER_UID, &w));
    printf("（是 %u）", (unsigned)w);
    DO(" NS_GET_NSTYPE", ioctl(g, NS_GET_NSTYPE));
    printf("\n");
  }
  sync_wr(p2a[1]);
  waitpid(c, NULL, 0);
  close(un);
  close(mn);

  /* U：UTS 命名空间 */
  struct utsname u0, u1;
  uname(&u0);
  slurp("/proc/sys/kernel/hostname", b2, sizeof b2);
  IS("U1 uname 的 nodename 跟 /proc/sys/kernel/hostname 一样", !strcmp(u0.nodename, b2));
  if (pipe(a2p) || pipe(p2a)) return 1;
  c = fork();
  if (c == 0) {
    DO("  孩子 unshare(CLONE_NEWUTS)", unshare(CLONE_NEWUTS));
    char ul[64], ol[64];
    snprintf(ol, sizeof ol, "/proc/%d/ns/uts", (int)getppid());
    IS(" ns/uts 跟外面不一样", ino_path("/proc/self/ns/uts") != ino_path(ol));
    IS(" 起来时 nodename 跟外面一样", uname(&u1) == 0 && !strcmp(u1.nodename, u0.nodename));
    DO(" sethostname(inner)", sethostname("inner-host", 10));
    DO(" setdomainname(dom)", setdomainname("inner-dom", 9));
    IS(" uname 看见 inner", uname(&u1) == 0 && !strcmp(u1.nodename, "inner-host") && !strcmp(u1.domainname, "inner-dom"));
    slurp("/proc/sys/kernel/hostname", ul, sizeof ul);
    IS(" /proc/sys/kernel/hostname 也是", !strcmp(ul, "inner-host"));
    DO(" sethostname 太长（65）", sethostname("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 65));
    DO(" 写 /proc/sys/kernel/hostname", put("/proc/sys/kernel/hostname", "via-proc\n"));
    IS(" uname 看见 via-proc", uname(&u1) == 0 && !strcmp(u1.nodename, "via-proc"));
    printf("\n");
    sync_wr(a2p[1]);
    if (sync_rd(p2a[0])) _exit(1);
    _exit(0);
  }
  if (sync_rd(a2p[0])) return 1;
  IS("U2 外面的 nodename 没变", uname(&u1) == 0 && !strcmp(u1.nodename, u0.nodename));
  {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/uts", (int)c);
    pid_t d = fork();
    if (d == 0) {
      int fd = open(path, O_RDONLY | O_CLOEXEC);
      DO(" setns 进孩子的 UTS", setns(fd, CLONE_NEWUTS));
      IS(" 看见 via-proc", uname(&u1) == 0 && !strcmp(u1.nodename, "via-proc"));
      if (setgid(1000) || setuid(1000)) _exit(9);
      DO(" 降了权 sethostname", sethostname("x", 1));
      printf("\n");
      _exit(0);
    }
    waitpid(d, NULL, 0);
  }
  sync_wr(p2a[1]);
  waitpid(c, NULL, 0);
  c = fork();
  if (c == 0) {
    if (unshare(CLONE_NEWUSER) != 0 || put("/proc/self/uid_map", "0 0 1\n") != 0) _exit(1);
    DO("U3 用户命名空间里改外面的 UTS", sethostname("nope", 4));
    DO(" unshare -U 之后再 unshare(CLONE_NEWUTS)", unshare(CLONE_NEWUTS));
    DO(" 改自己的", sethostname("mine", 4));
    printf("\n");
    _exit(0);
  }
  waitpid(c, NULL, 0);

  /* I：IPC 命名空间 —— System V 那三样各一套 */
  key_t k = 0x6e734d49; /* "nsMI" */
  int qo = msgget(k, IPC_CREAT | 0600), so = semget(k, 1, IPC_CREAT | 0600), ho = shmget(k, 4096, IPC_CREAT | 0600);
  printf("I1 外面建三样=%s %s %s", R(qo), R(so), R(ho));
  int rows, mine;
  msg_rows((int)k, &rows, &mine);
  IS(" /proc/sysvipc/msg 里有", mine == 1);
  printf("\n");
  c = fork();
  if (c == 0) {
    DO("  孩子 unshare(CLONE_NEWIPC)", unshare(CLONE_NEWIPC));
    DO(" 找外面的（不建）msgget", msgget(k, 0600));
    DO(" semget", semget(k, 1, 0600));
    DO(" shmget", shmget(k, 4096, 0600));
    int q2 = msgget(k, IPC_CREAT | IPC_EXCL | 0600);
    DO(" 同一个 key 自己建（EXCL）", q2);
    msg_rows((int)k, &rows, &mine);
    IS(" /proc/sysvipc/msg 只有自己那一个", rows == 1 && mine == 1);
    char ul[64], ol[64];
    snprintf(ol, sizeof ol, "/proc/%d/ns/ipc", (int)getppid());
    snprintf(ul, sizeof ul, "/proc/self/ns/ipc");
    IS(" ns/ipc 跟外面不一样", ino_path(ul) != ino_path(ol));
    if (q2 >= 0) msgctl(q2, IPC_RMID, NULL);
    printf("\n");
    _exit(0);
  }
  waitpid(c, NULL, 0);
  IS("I2 外面那三样还在", msgget(k, 0600) == qo && semget(k, 1, 0600) == so && shmget(k, 4096, 0600) == ho);
  printf("\n");
  msgctl(qo, IPC_RMID, NULL);
  semctl(so, 0, IPC_RMID);
  shmctl(ho, IPC_RMID, NULL);

  /* C：cgroup 命名空间 —— /proc/self/cgroup 照建它那一刻所在的那一组算根 */
  char cg0[1024], cg1[1024];
  cg_path(cg0, sizeof cg0);
  IS("C1 外面 /proc/self/cgroup 有 0:: 那一行", strcmp(cg0, "?") != 0);
  c = fork();
  if (c == 0) {
    DO(" 孩子 unshare(CLONE_NEWCGROUP)", unshare(CLONE_NEWCGROUP));
    cg_path(cg1, sizeof cg1);
    printf(" 之后自己的=[%s]", cg1);
    char ul[64], ol[64];
    snprintf(ol, sizeof ol, "/proc/%d/ns/cgroup", (int)getppid());
    snprintf(ul, sizeof ul, "/proc/self/ns/cgroup");
    IS(" ns/cgroup 跟外面不一样", ino_path(ul) != ino_path(ol));
    printf("\n");
    _exit(0);
  }
  waitpid(c, NULL, 0);
  return 0;
}

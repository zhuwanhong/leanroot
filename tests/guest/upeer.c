// Unix socket 的对方身份剩下那几样：
// P 同一个进程换着身份连同一个监听的好几次：accept 出来的那几个 SO_PEERCRED 各报各的 connect 那一刻（按 accept 的先后 —— 内核 accept 队列先进先出）；
// R 收件人收之前才设 SO_PASSCRED：设之前发的那一段（没带身份）跟之后发的（带了）不拼成一次读出来（内核 unix_stream_read_generic 照身份断开）；
// A 设了 SO_PASSCRED 的 socket 没绑名字就 connect / 发数据报：内核替它绑一个抽象名字（\0 + 5 个十六进制数字，unix_autobind），getsockname、对面 accept / recvfrom 报它；
//   没设的不绑。原来：leanroot P 报的都是最近那一次的身份；其他宿主 R 拼成一次读出来；A 此前不绑。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。用法：upeer <基目录>（得还不存在）
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static char base[90];
static socklen_t path_sa(struct sockaddr_un *a, const char *name) {
  memset(a, 0, sizeof *a);
  a->sun_family = AF_UNIX;
  snprintf(a->sun_path, sizeof a->sun_path, "%s/%s", base, name);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(a->sun_path) + 1);
}
static int lst(const char *name) {
  const int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a;
  const socklen_t l = path_sa(&a, name);
  if (bind(s, (struct sockaddr *)&a, l) || listen(s, 8)) printf("lst %s=%s\n", name, strerror(errno));
  chmod(a.sun_path, 0777);  // connect 要对 socket 文件有写权限：换了身份的那几次也得连得上
  return s;
}
static int conn(const char *name, int passcred) {
  const int s = socket(AF_UNIX, SOCK_STREAM, 0);
  const int one = 1;
  if (passcred) setsockopt(s, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
  struct sockaddr_un a;
  const socklen_t l = path_sa(&a, name);
  if (connect(s, (struct sockaddr *)&a, l)) printf("conn %s=%s\n", name, strerror(errno));
  return s;
}
static void peer(const char *tag, int fd) {
  struct ucred c;
  socklen_t l = sizeof c;
  memset(&c, 0, sizeof c);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &l)) printf(" %s=%s", tag, strerror(errno));
  else printf(" %s:uid=%u gid=%u", tag, c.uid, c.gid);
}
// 名字的样子：没名字「-」；抽象的 5 个十六进制（内核自动绑的）「@<5 个十六进制>」；别的照印
static const char *shape(const struct sockaddr_un *a, socklen_t l, char *out, size_t n) {
  const size_t off = offsetof(struct sockaddr_un, sun_path);
  if (l <= off) return "-";
  if (a->sun_path[0] == 0) {
    int hex = l == off + 6;
    for (size_t i = 1; hex && i < 6; i++) hex = isxdigit((unsigned char)a->sun_path[i]) && !isupper((unsigned char)a->sun_path[i]);
    if (hex) return "@<5 个十六进制>";
    snprintf(out, n, "@抽象(长 %u)", (unsigned)(l - off));
    return out;
  }
  const char *p = a->sun_path;
  if (!strncmp(p, base, strlen(base))) p += strlen(base);
  snprintf(out, n, "<目录>%s", p);
  return out;
}
static const char *myname(int fd, char *out, size_t n, struct sockaddr_un *keep, socklen_t *kl) {
  struct sockaddr_un a;
  socklen_t l = sizeof a;
  memset(&a, 0, sizeof a);
  if (getsockname(fd, (struct sockaddr *)&a, &l)) return strerror(errno);
  if (keep) *keep = a, *kl = l;
  return shape(&a, l, out, n);
}
// 收一次：回读到几个字节，*cr 填带来的身份（没带 SCM_CREDENTIALS 的 -1）
static ssize_t rd(int fd, char *b, size_t n, struct ucred *cr, int *got) {
  struct iovec io = {b, n};
  char ctl[CMSG_SPACE(sizeof(struct ucred))];
  struct msghdr m = {0};
  m.msg_iov = &io, m.msg_iovlen = 1, m.msg_control = ctl, m.msg_controllen = sizeof ctl;
  const ssize_t k = recvmsg(fd, &m, MSG_DONTWAIT);
  *got = 0;
  for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
    if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_CREDENTIALS) memcpy(cr, CMSG_DATA(h), sizeof *cr), *got = 1;
  return k;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  snprintf(base, sizeof base, "%s", argv[1]);
  // P0：connect 要对 socket 文件有写权限（内核 unix_find_bsd 的 MAY_WRITE）：root 的 0755 的，uid 1001 连 EACCES；0777 的连得上
  {
    const int L = lst("w");
    struct sockaddr_un a;
    path_sa(&a, "w");
    chmod(a.sun_path, 0755);
    fflush(stdout);
    const pid_t k = fork();
    if (k == 0) {
      if (setresuid(1001, 1001, 1001)) _exit(7);
      const int s = socket(AF_UNIX, SOCK_STREAM, 0);
      struct sockaddr_un b;
      const socklen_t bl = path_sa(&b, "w");
      const int r = connect(s, (struct sockaddr *)&b, bl);
      printf("P0 uid 1001 连 root 的 0755 的 socket 文件=%s", r ? strerror(errno) : "0");
      fflush(stdout);
      _exit(0);
    }
    waitpid(k, NULL, 0);
    chmod(a.sun_path, 0777);
    const pid_t k2 = fork();
    if (k2 == 0) {
      if (setresuid(1001, 1001, 1001)) _exit(7);
      const int s = socket(AF_UNIX, SOCK_STREAM, 0);
      struct sockaddr_un b;
      const socklen_t bl = path_sa(&b, "w");
      const int r = connect(s, (struct sockaddr *)&b, bl);
      printf(" 0777 的=%s\n", r ? strerror(errno) : "0");
      fflush(stdout);
      _exit(0);
    }
    waitpid(k2, NULL, 0);
    close(L);
  }
  // P：孩子换着有效身份连三次（0/0、1001/0、0/2002），父亲按先后 accept
  {
    const int L = lst("p");
    fflush(stdout);
    const pid_t k = fork();
    if (k == 0) {
      const int c1 = conn("p", 0);
      if (setresuid(-1, 1001, -1)) _exit(7);
      const int c2 = conn("p", 0);
      if (setresuid(-1, 0, -1) || setresgid(-1, 2002, -1)) _exit(7);
      const int c3 = conn("p", 0);
      if (setresgid(-1, 0, -1) || setresuid(-1, 1003, -1)) _exit(7);
      char b;
      if (read(c1, &b, 1) < 0) _exit(8);  // 等父亲问完
      close(c1), close(c2), close(c3);
      _exit(0);
    }
    const int a1 = accept(L, NULL, NULL), a2 = accept(L, NULL, NULL), a3 = accept(L, NULL, NULL);
    printf("P1 换着身份连了三次：");
    peer("第一个", a1), peer("第二个", a2), peer("第三个", a3);
    printf("\n");
    usleep(50000);
    printf("P2 孩子后来又换成了 1003，再问：");
    peer("第一个", a1), peer("第三个", a3);
    printf("\n");
    if (write(a1, "x", 1) != 1) printf("write=%s\n", strerror(errno));
    waitpid(k, NULL, 0);
    close(a1), close(a2), close(a3), close(L);
  }
  // R：收件人先没设 SO_PASSCRED，对面写 ab；设上；对面写 cd；收件人一次收 64 个字节
  {
    int sp[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    if (write(sp[0], "ab", 2) != 2) printf("write=%s\n", strerror(errno));
    const int one = 1;
    setsockopt(sp[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    if (write(sp[0], "cd", 2) != 2) printf("write=%s\n", strerror(errno));
    usleep(20000);
    char b[64];
    struct ucred cr;
    int got;
    memset(b, 0, sizeof b);
    ssize_t k = rd(sp[1], b, sizeof b, &cr, &got);
    printf("R1 设之前写的 ab、设之后写的 cd：第一次收=%zd [%.*s]", k, k > 0 ? (int)k : 0, b);
    if (got) printf(" 身份 pid=%s uid=%u gid=%u", cr.pid == getpid() ? "自己" : cr.pid == 0 ? "0" : "别的", cr.uid, cr.gid);
    else printf(" 没带身份");
    memset(b, 0, sizeof b);
    k = rd(sp[1], b, sizeof b, &cr, &got);
    printf(" 第二次收=%zd [%.*s]", k, k > 0 ? (int)k : 0, b);
    if (got) printf(" 身份 pid=%s uid=%u gid=%u\n", cr.pid == getpid() ? "自己" : cr.pid == 0 ? "0" : "别的", cr.uid, cr.gid);
    else printf(" 没带身份\n");
    close(sp[0]), close(sp[1]);
  }
  // A：设了 SO_PASSCRED、没绑名字就 connect 的：内核替它绑；没设的不绑
  {
    const int L = lst("a");
    char n1[80], n2[80], n3[80];
    struct sockaddr_un mine;
    socklen_t ml = 0;
    const int c1 = conn("a", 1);
    const char *s1 = myname(c1, n1, sizeof n1, &mine, &ml);
    struct sockaddr_un pa;
    socklen_t pl = sizeof pa;
    memset(&pa, 0, sizeof pa);
    const int a1 = accept(L, (struct sockaddr *)&pa, &pl);
    const int same = pl == ml && !memcmp(&pa, &mine, pl);
    printf("A1 设了 SO_PASSCRED 的 connect 以后 getsockname=%s accept 报对面=%s 两个一样=%s\n", s1, shape(&pa, pl, n2, sizeof n2), same ? "yes" : "no");
    const int c2 = conn("a", 0);
    pl = sizeof pa;
    memset(&pa, 0, sizeof pa);
    const int a2 = accept(L, (struct sockaddr *)&pa, &pl);
    printf("A2 没设的 connect 以后 getsockname=%s accept 报对面=%s\n", myname(c2, n3, sizeof n3, NULL, NULL), shape(&pa, pl, n2, sizeof n2));
    const int c3 = socket(AF_UNIX, SOCK_STREAM, 0);
    const int one = 1;
    setsockopt(c3, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    printf("A3 设了、还没 connect 的 getsockname=%s\n", myname(c3, n3, sizeof n3, NULL, NULL));
    close(c1), close(c2), close(c3), close(a1), close(a2), close(L);
    // 数据报：收的那个绑在路径上；设了 SO_PASSCRED 的发（没绑）
    const int r = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un ra;
    const socklen_t rl = path_sa(&ra, "d");
    bind(r, (struct sockaddr *)&ra, rl);
    const int d1 = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(d1, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    const ssize_t sr = sendto(d1, "q", 1, 0, (struct sockaddr *)&ra, rl);
    char b[8];
    struct sockaddr_un fa;
    socklen_t fl = sizeof fa;
    memset(&fa, 0, sizeof fa);
    const ssize_t rr = recvfrom(r, b, sizeof b, MSG_DONTWAIT, (struct sockaddr *)&fa, &fl);
    printf("A4 设了 SO_PASSCRED 的数据报 sendto=%zd 以后 getsockname=%s 收的那边报来源=%s\n", sr, myname(d1, n1, sizeof n1, NULL, NULL), rr > 0 ? shape(&fa, fl, n2, sizeof n2) : strerror(errno));
    const int d2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    const ssize_t sr2 = sendto(d2, "w", 1, 0, (struct sockaddr *)&ra, rl);
    fl = sizeof fa;
    memset(&fa, 0, sizeof fa);
    const ssize_t rr2 = recvfrom(r, b, sizeof b, MSG_DONTWAIT, (struct sockaddr *)&fa, &fl);
    printf("A5 没设的数据报 sendto=%zd 以后 getsockname=%s 收的那边报来源=%s\n", sr2, myname(d2, n1, sizeof n1, NULL, NULL), rr2 > 0 ? shape(&fa, fl, n2, sizeof n2) : strerror(errno));
    const int d3 = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(d3, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    const int cr3 = connect(d3, (struct sockaddr *)&ra, rl);
    printf("A6 设了 SO_PASSCRED 的数据报 connect=%s 以后 getsockname=%s\n", cr3 ? strerror(errno) : "0", myname(d3, n1, sizeof n1, NULL, NULL));
    close(r), close(d1), close(d2), close(d3);
  }
  printf("完\n");
  return 0;
}

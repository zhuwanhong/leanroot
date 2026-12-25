// SCM_CREDENTIALS：Unix socket 上捎的身份什么时候有、是谁的 ——
// 发的时候发件人或者收件人设了 SO_PASSCRED 内核就记下发件人那一刻的（write / send / sendto / sendmsg 都算）；收件人设了 SO_PASSCRED 才给它；
// 发的时候两边都没设、收的时候才设的：给 {0, 65534, 65534}；流上不同发件人的不拼在一次 recvmsg 里；有能力的进程可以填别人的 uid / pid、没能力的 EPERM；
// sendmmsg / recvmmsg 一样；收件人在新的用户命名空间里翻不出来的 65534。
// 其他宿主原来只有 sendmsg 带了身份、或者发件人设了 SO_PASSCRED 才捎；leanroot sendmmsg / recvmmsg 上的不翻、自己填的别人的身份被宿主换成自己的。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：scmcred <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static struct {
  pid_t pid;
  const char *name;
} reg[32];
static int nreg;
static void note(pid_t p, const char *name) {
  if (nreg < 32) reg[nreg].pid = p, reg[nreg].name = name, nreg++;
}
static const char *who(pid_t p) {
  if (p == 0) return "0";
  if (p == getpid()) return "自己";
  for (int i = nreg - 1; i >= 0; i--)
    if (reg[i].pid == p) return reg[i].name;
  return "别的";
}
static void on(int fd) {
  int one = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof one)) printf("SO_PASSCRED=%s\n", strerror(errno));
}
// 收一次：印字节数、内容、带没带身份（带了的话是谁）
static void rx(const char *tag, int fd, size_t cap) {
  char b[256];
  struct iovec io = {b, cap < sizeof b ? cap : sizeof b - 1};
  union {
    struct cmsghdr h;
    char c[256];
  } u;
  memset(&u, 0, sizeof u);
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = u.c, .msg_controllen = sizeof u.c};
  ssize_t n = recvmsg(fd, &m, MSG_DONTWAIT);
  if (n < 0) {
    printf("%s 收=%s\n", tag, strerror(errno));
    return;
  }
  b[n] = 0;
  printf("%s 收=%zd [%s]", tag, n, b);
  int k = 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c), k++) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
      struct ucred uc;
      memcpy(&uc, CMSG_DATA(c), sizeof uc);
      printf(" 身份 pid=%s uid=%d gid=%d", who(uc.pid), (int)uc.uid, (int)uc.gid);
    } else {
      printf(" 别的附加数据 %d/%d", c->cmsg_level, c->cmsg_type);
    }
  }
  if (!k) printf(" 没带身份");
  printf("%s\n", m.msg_flags & MSG_CTRUNC ? " CTRUNC" : "");
}
// 带 SCM_CREDENTIALS 发（pid / uid / gid 自己填）
static void txc(const char *tag, int fd, const char *s, pid_t pid, uid_t uid, gid_t gid) {
  struct iovec io = {(void *)s, strlen(s)};
  union {
    struct cmsghdr h;
    char c[CMSG_SPACE(sizeof(struct ucred))];
  } u;
  memset(&u, 0, sizeof u);
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = u.c, .msg_controllen = sizeof u.c};
  struct cmsghdr *c = CMSG_FIRSTHDR(&m);
  c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_CREDENTIALS, c->cmsg_len = CMSG_LEN(sizeof(struct ucred));
  struct ucred uc = {pid, uid, gid};
  memcpy(CMSG_DATA(c), &uc, sizeof uc);
  ssize_t n = sendmsg(fd, &m, 0);
  if (n < 0) printf("%s 发=%s\n", tag, strerror(errno));
}
static void become(uid_t u) {
  if (setgroups(0, NULL) || setresgid(u, u, u) || setresuid(u, u, u)) printf("换成 %u 不行：%s\n", (unsigned)u, strerror(errno));
}
static void put(int fd, const char *s) {
  if (write(fd, s, strlen(s)) != (ssize_t)strlen(s)) printf("写=%s\n", strerror(errno));
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  const char *base = argv[1];
  if (mkdir(base, 0755)) {
    perror("mkdir");
    return 1;
  }
  chmod(base, 0755);
  note(getpid(), "最初那个");
  int sv[2];

  // R1 流：收件人设了、发件人用 write / send / sendto 发（自己什么都没设）
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  on(sv[1]);
  put(sv[0], "a");
  rx("R1 write", sv[1], 64);
  send(sv[0], "b", 1, 0);
  rx("R1 send", sv[1], 64);
  sendto(sv[0], "c", 1, 0, NULL, 0);
  rx("R1 sendto", sv[1], 64);
  close(sv[0]), close(sv[1]);
  // R2 只有发件人设了：收件人不给
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  on(sv[0]);
  put(sv[0], "d");
  rx("R2 只有发件人设了", sv[1], 64);
  close(sv[0]), close(sv[1]);
  // R3 发的时候都没设、收之前收件人才设
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  put(sv[0], "e");
  on(sv[1]);
  rx("R3 发完才设", sv[1], 64);
  put(sv[0], "f");
  rx("R3 设了之后发的", sv[1], 64);
  close(sv[0]), close(sv[1]);
  // R4 都没设
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  put(sv[0], "g");
  rx("R4 都没设", sv[1], 64);
  close(sv[0]), close(sv[1]);

  // R5 数据报 socketpair：孩子（1000）send
  socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
  on(sv[1]);
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    become(1000);
    send(sv[0], "h", 1, 0);
    _exit(0);
  }
  note(k, "孩子 A");
  waitpid(k, NULL, 0);
  rx("R5 数据报、1000 的孩子 send", sv[1], 64);
  close(sv[0]), close(sv[1]);
  // R6 绑在路径上的数据报（收件人设了）：没 connect 的孩子（1001）sendto 那个路径；收件人自己没设的那个也收一份
  {
    struct sockaddr_un a = {.sun_family = AF_UNIX}, a2 = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s/d", base);
    snprintf(a2.sun_path, sizeof a2.sun_path, "%s/d2", base);
    int d = socket(AF_UNIX, SOCK_DGRAM, 0), d2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (bind(d, (struct sockaddr *)&a, sizeof a) || bind(d2, (struct sockaddr *)&a2, sizeof a2)) printf("bind=%s\n", strerror(errno));
    chmod(a.sun_path, 0777), chmod(a2.sun_path, 0777);
    on(d);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      become(1001);
      int x = socket(AF_UNIX, SOCK_DGRAM, 0);
      if (sendto(x, "i", 1, 0, (struct sockaddr *)&a, sizeof a) != 1) printf("R6 sendto=%s\n", strerror(errno));
      if (sendto(x, "j", 1, 0, (struct sockaddr *)&a2, sizeof a2) != 1) printf("R6 sendto d2=%s\n", strerror(errno));
      _exit(0);
    }
    note(k, "孩子 B");
    waitpid(k, NULL, 0);
    rx("R6 路径上的数据报、1001 的孩子 sendto", d, 64);
    on(d2);
    rx("R6 收件人收之前才设的那个", d2, 64);
    close(d), close(d2);
  }

  // R7 流上两个发件人（父进程 root 先、孩子 1000 后）连着写：一次 recvmsg 只拿一个发件人的
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  on(sv[1]);
  put(sv[0], "kk");
  fflush(stdout);
  k = fork();
  if (k == 0) {
    become(1000);
    put(sv[0], "ll");
    _exit(0);
  }
  note(k, "孩子 C");
  waitpid(k, NULL, 0);
  put(sv[0], "mm");
  rx("R7 第一次（缓冲区够大）", sv[1], 64);
  rx("R7 第二次", sv[1], 64);
  rx("R7 第三次", sv[1], 64);
  // R7b 收件人没设的流：拼在一起
  close(sv[0]), close(sv[1]);
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  put(sv[0], "nn");
  fflush(stdout);
  k = fork();
  if (k == 0) {
    become(1000);
    put(sv[0], "oo");
    _exit(0);
  }
  note(k, "孩子 D");
  waitpid(k, NULL, 0);
  rx("R7b 没设：一次全拿", sv[1], 64);
  close(sv[0]), close(sv[1]);

  // R8 自己填：root 填 uid 1000 / gid 2000（有能力）、填别人的 pid（孩子 E 还活着）、填不存在的 pid；1000 填 0
  socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
  on(sv[1]);
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  pid_t ke = fork();
  if (ke == 0) {
    char c;
    if (read(pp[0], &c, 1) < 0) _exit(1);
    _exit(0);
  }
  note(ke, "孩子 E");
  txc("R8 root 填自己的 pid、uid 1000、gid 2000", sv[0], "p", getpid(), 1000, 2000);
  rx("R8 root 填 uid 1000", sv[1], 64);
  txc("R8 root 填孩子 E 的 pid", sv[0], "q", ke, 0, 0);
  rx("R8 root 填孩子 E 的 pid", sv[1], 64);
  txc("R8 root 填不存在的 pid", sv[0], "r", 999999, 0, 0);
  rx("R8 root 填不存在的 pid", sv[1], 64);
  if (write(pp[1], "x", 1) != 1) return 1;
  waitpid(ke, NULL, 0);
  fflush(stdout);
  k = fork();
  if (k == 0) {
    become(1000);
    txc("R8 1000 填 uid 0", sv[0], "s", getpid(), 0, 1000);
    txc("R8 1000 填自己的", sv[0], "t", getpid(), 1000, 1000);
    txc("R8 1000 填父进程的 pid", sv[0], "u", getppid(), 1000, 1000);
    _exit(0);
  }
  note(k, "孩子 F");
  waitpid(k, NULL, 0);
  rx("R8 1000 填的（收到的第一个）", sv[1], 64);
  rx("R8 1000 填的（收到的第二个）", sv[1], 64);
  close(sv[0]), close(sv[1]);

  // R9 sendmmsg / recvmmsg：两条，孩子 G（1000）发
  socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
  on(sv[1]);
  fflush(stdout);
  k = fork();
  if (k == 0) {
    become(1000);
    struct iovec i1 = {"v", 1}, i2 = {"w", 1};
    struct mmsghdr mm[2];
    memset(mm, 0, sizeof mm);
    mm[0].msg_hdr.msg_iov = &i1, mm[0].msg_hdr.msg_iovlen = 1;
    mm[1].msg_hdr.msg_iov = &i2, mm[1].msg_hdr.msg_iovlen = 1;
    if (sendmmsg(sv[0], mm, 2, 0) != 2) printf("R9 sendmmsg=%s\n", strerror(errno));
    _exit(0);
  }
  note(k, "孩子 G");
  waitpid(k, NULL, 0);
  {
    char b1[8], b2[8];
    struct iovec i1 = {b1, 8}, i2 = {b2, 8};
    union {
      struct cmsghdr h;
      char c[64];
    } u1, u2;
    struct mmsghdr mm[2];
    memset(mm, 0, sizeof mm);
    mm[0].msg_hdr.msg_iov = &i1, mm[0].msg_hdr.msg_iovlen = 1, mm[0].msg_hdr.msg_control = u1.c, mm[0].msg_hdr.msg_controllen = sizeof u1.c;
    mm[1].msg_hdr.msg_iov = &i2, mm[1].msg_hdr.msg_iovlen = 1, mm[1].msg_hdr.msg_control = u2.c, mm[1].msg_hdr.msg_controllen = sizeof u2.c;
    int n = recvmmsg(sv[1], mm, 2, MSG_DONTWAIT, NULL);
    printf("R9 recvmmsg=%d", n);
    for (int i = 0; i < n; i++) {
      struct cmsghdr *c = CMSG_FIRSTHDR(&mm[i].msg_hdr);
      struct ucred uc = {0, 0, 0};
      if (c && c->cmsg_type == SCM_CREDENTIALS) memcpy(&uc, CMSG_DATA(c), sizeof uc);
      printf(" [%c 身份=%s pid=%s uid=%d gid=%d]", i ? b2[0] : b1[0], c ? "有" : "没有", who(uc.pid), (int)uc.uid, (int)uc.gid);
    }
    printf("\n");
  }
  close(sv[0]), close(sv[1]);

  // R10 收件人进了新的用户命名空间（不写表）：root 发的翻不出来，65534
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  on(sv[1]);
  put(sv[0], "x");
  fflush(stdout);
  k = fork();
  if (k == 0) {
    if (unshare(CLONE_NEWUSER)) printf("R10 unshare=%s\n", strerror(errno));
    rx("R10 新的用户命名空间里收", sv[1], 64);
    _exit(0);
  }
  note(k, "孩子 H");
  waitpid(k, NULL, 0);
  close(sv[0]), close(sv[1]);

  // R11 流：连上来、accept 出来的（不是 socketpair）。孩子 I（1000）：对面还没 accept 就写的（记身份 —— 内核：收件人还没有 socket）、
  // accept 之后两边都没设时写的（不记）、对面设了之后写的；最后关掉 —— 读到头那一次也带一格（全 0）
  {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s/s", base);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 4)) printf("R11 listen=%s\n", strerror(errno));
    chmod(a.sun_path, 0777);
    int up[2], dn[2];
    if (pipe(up) || pipe(dn)) return 1;
    char c;
    fflush(stdout);
    k = fork();
    if (k == 0) {
      become(1000);
      int x = socket(AF_UNIX, SOCK_STREAM, 0);
      if (connect(x, (struct sockaddr *)&a, sizeof a)) printf("R11 connect=%s\n", strerror(errno));
      put(x, "y");
      if (write(up[1], "1", 1) != 1 || read(dn[0], &c, 1) != 1) _exit(1);  // 对面 accept 了
      put(x, "z");
      if (write(up[1], "2", 1) != 1 || read(dn[0], &c, 1) != 1) _exit(1);  // 对面设了 SO_PASSCRED、读走了前两段
      put(x, "Z");
      _exit(0);
    }
    note(k, "孩子 I");
    if (read(up[0], &c, 1) != 1) return 1;
    int n = accept(l, NULL, NULL);
    if (write(dn[1], "a", 1) != 1 || read(up[0], &c, 1) != 1) return 1;
    on(n);
    rx("R11 第一次", n, 64);
    rx("R11 第二次", n, 64);
    if (write(dn[1], "b", 1) != 1) return 1;
    waitpid(k, NULL, 0);
    rx("R11 第三次", n, 64);
    rx("R11 读到头", n, 64);
    close(n), close(l);
  }
  // R12 内核自动填的是真 uid / gid（不是有效的）：有效换成 1000 / 2000 再发；有效 uid 换回来之后再收
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  on(sv[1]);
  if (setresgid(-1, 2000, -1) || setresuid(-1, 1000, -1)) printf("R12 有效换成 1000 不行\n");
  put(sv[0], "E");
  if (setresuid(-1, 0, -1) || setresgid(-1, 0, -1)) printf("R12 换回 0 不行\n");
  rx("R12 真 0、有效 1000 发的", sv[1], 64);
  close(sv[0]), close(sv[1]);
  // R13 数据报上的 writev / readv：一次就是一个数据报（不拆、不并）；收件人设了 SO_PASSCRED 的 writev 也捎身份
  socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
  {
    struct iovec w[2] = {{"ab", 2}, {"cd", 2}};
    ssize_t nw = writev(sv[0], w, 2);
    put(sv[0], "ef");
    char b[16];
    ssize_t n1 = recv(sv[1], b, sizeof b, MSG_DONTWAIT);
    fcntl(sv[1], F_SETFL, O_NONBLOCK);
    char x[2] = {0}, y[4] = {0};
    struct iovec rv[2] = {{x, 1}, {y, 3}};
    ssize_t n2 = readv(sv[1], rv, 2);
    ssize_t n3 = recv(sv[1], b, sizeof b, MSG_DONTWAIT);
    printf("R13 数据报 writev=%zd 第一个数据报=%zd 字节 readv=%zd [%s|%s] 之后=%s\n", nw, n1, n2, x, y, n3 < 0 ? strerror(errno) : "还有");
    on(sv[1]);
    struct iovec w2[2] = {{"g", 1}, {"h", 1}};
    if (writev(sv[0], w2, 2) != 2) printf("R13 writev=%s\n", strerror(errno));
    rx("R13 设了之后 writev 的", sv[1], 64);
  }
  close(sv[0]), close(sv[1]);
  printf("完\n");
  return 0;
}

// Unix socket 的「对方是谁」：SO_PEERCRED / SO_PEERGROUPS 报的是**那一刻记下的**身份 ——
// listen 的那一刻（监听的那个自己、连上来的那一头看见的）、connect 的那一刻（accept 出来的那一头看见的）、socketpair 建的那一刻；
// 之后谁换了身份、换了组、退出了、被收了尸都不变（pid 照问的那个所在的那一层翻，看不见的 0；uid / gid / 组照问的那个所在的用户命名空间翻）。
// 没连上的、数据报 connect 的、TCP 的：{0, -1, -1}，SO_PEERGROUPS 是 ENODATA；缓冲区不够 ERANGE（长度改成要的）。
// 其他宿主原来 connect / accept 来的一律报「问的那个自己」（没连上的也是）；leanroot报对方**现在的**身份、SO_PEERGROUPS 报宿主上 App 的组。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：peercred <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef SO_PEERGROUPS
#define SO_PEERGROUPS 59
#endif

// 号不抄（每趟不一样）：报成「自己 / 最初那个 / 孩子 A / …」。fork 之后父进程登记，孩子继承登记过的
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

static void pc(const char *tag, int fd) {
  struct ucred u;
  socklen_t l = sizeof u;
  memset(&u, 0x55, sizeof u);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &u, &l)) {
    printf("%s SO_PEERCRED=%s\n", tag, strerror(errno));
    return;
  }
  printf("%s SO_PEERCRED 长=%u pid=%s uid=%d gid=%d\n", tag, (unsigned)l, who(u.pid), (int)u.uid, (int)u.gid);
}
static void pg(const char *tag, int fd) {
  gid_t g[16];
  socklen_t l = sizeof g;
  int r = getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, g, &l);
  printf("%s SO_PEERGROUPS=%s 长=%u [", tag, r ? strerror(errno) : "ok", (unsigned)l);
  for (unsigned i = 0; !r && i < l / sizeof(gid_t); i++) printf(i ? " %u" : "%u", (unsigned)g[i]);
  l = 2;
  r = getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, g, &l);
  printf("] 给 2 字节=%s 长=%u", r ? strerror(errno) : "ok", (unsigned)l);
  l = 0;
  r = getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, NULL, &l);
  printf(" 给 0=%s 长=%u\n", r ? strerror(errno) : "ok", (unsigned)l);
}

static struct sockaddr_un at(const char *base, const char *name) {
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "%s/%s", base, name);
  return a;
}
static int listener(const struct sockaddr_un *a, socklen_t al, int type) {  // 绑上、谁都能连（0777）、还没 listen
  int s = socket(AF_UNIX, type, 0);
  if (bind(s, (const struct sockaddr *)a, al)) printf("bind %s=%s\n", a->sun_path[0] ? a->sun_path + strlen(a->sun_path) - 2 : "抽象", strerror(errno));
  if (a->sun_path[0]) chmod(a->sun_path, 0777);
  return s;
}
static int dial(const struct sockaddr_un *a, socklen_t al, int type, const char *tag) {
  int x = socket(AF_UNIX, type, 0);
  if (connect(x, (const struct sockaddr *)a, al)) printf("%s connect=%s\n", tag, strerror(errno));
  return x;
}
static void become(uid_t u, const gid_t *gs, int n) {  // 换成 u（组 u、附加组 gs）
  if (setgroups(n, gs) || setresgid(u, u, u) || setresuid(u, u, u)) printf("换成 %u 不行：%s\n", (unsigned)u, strerror(errno));
}
static void become_keep(uid_t u, const gid_t *gs, int n) {  // 同上，保存的 uid / gid 留着 0（之后还能换成别人）
  if (setgroups(n, gs) || setresgid(u, u, 0) || setresuid(u, u, 0)) printf("换成 %u 不行：%s\n", (unsigned)u, strerror(errno));
}
static void say(int fd) {
  if (write(fd, "x", 1) != 1) _exit(8);
}
static void hear(int fd) {
  char c;
  if (read(fd, &c, 1) != 1) _exit(8);
}
static int pipe2x(int p[2]) { return pipe(p); }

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
  static const gid_t none[1] = {0};

  // C1 没连上的：{0, -1, -1}，SO_PEERGROUPS 是 ENODATA
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  pc("C1 Unix 流（没连上）", s);
  pg("C1 Unix 流（没连上）", s);
  int d = socket(AF_UNIX, SOCK_DGRAM, 0);
  pc("C1 Unix 数据报（没连上）", d);
  int t = socket(AF_INET, SOCK_STREAM, 0);
  pc("C1 TCP（没连上）", t);
  // C2 bind 了还没 listen：还是没有
  struct sockaddr_un a = at(base, "s");
  if (bind(s, (struct sockaddr *)&a, sizeof a)) printf("bind=%s\n", strerror(errno));
  chmod(a.sun_path, 0777);
  pc("C2 bind 了没 listen", s);
  // C3 listen：记 listen 那一刻自己的（组 7 8 9）；之后换了组不变
  static const gid_t g789[3] = {7, 8, 9};
  setgroups(3, g789);
  listen(s, 16);
  setgroups(0, none);
  pc("C3 监听的", s);
  pg("C3 监听的（listen 之后组清空了）", s);

  // C4 孩子 A（1000，附加组 1000 2000）连上来：它看见的是监听的那个 listen 那一刻的；连上之后它换成 1001，父进程这时才 accept：看见的是 connect 那一刻的
  int p1[2], p2[2];
  pipe2x(p1), pipe2x(p2);
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    static const gid_t ga[2] = {1000, 2000};
    become_keep(1000, ga, 2);
    int x = dial(&a, sizeof a, SOCK_STREAM, "C4 孩子 A");
    pc("C4 孩子 A 看监听的", x);
    pg("C4 孩子 A 看监听的", x);
    if (setresuid(-1, 0, -1)) printf("换回 0 不行\n");
    static const gid_t g1001[1] = {1001};
    become(1001, g1001, 1);
    say(p1[1]);
    hear(p2[0]);
    _exit(0);
  }
  note(k, "孩子 A");
  hear(p1[0]);
  int n = accept(s, NULL, NULL);
  pc("C4 接进来的（A connect 之后换成了 1001）", n);
  pg("C4 接进来的", n);
  say(p2[1]);
  waitpid(k, NULL, 0);
  // C5 对方退出、收了尸：号和身份照旧
  pc("C5 A 退出、收了尸之后", n);
  pg("C5 A 退出、收了尸之后", n);
  // C6 长度：给 8 个字节只抄前 8 个；给 20 个报 12；给 0 个报 0；负的 EINVAL
  {
    struct ucred u;
    memset(&u, 0, sizeof u);
    socklen_t l = 8;
    int r = getsockopt(n, SOL_SOCKET, SO_PEERCRED, &u, &l);
    printf("C6 给 8 字节=%s 长=%u pid=%s uid=%d gid=%d\n", r ? strerror(errno) : "ok", (unsigned)l, who(u.pid), (int)u.uid, (int)u.gid);
    char big[20];
    l = 20;
    r = getsockopt(n, SOL_SOCKET, SO_PEERCRED, big, &l);
    printf("C6 给 20 字节=%s 长=%u", r ? strerror(errno) : "ok", (unsigned)l);
    l = 0;
    r = getsockopt(n, SOL_SOCKET, SO_PEERCRED, big, &l);
    printf(" 给 0=%s 长=%u", r ? strerror(errno) : "ok", (unsigned)l);
    l = (socklen_t)-1;
    r = getsockopt(n, SOL_SOCKET, SO_PEERCRED, big, &l);
    printf(" 给 -1=%s", r ? strerror(errno) : "ok");
    l = (socklen_t)-1;
    r = getsockopt(n, SOL_SOCKET, SO_PEERGROUPS, big, &l);
    printf(" SO_PEERGROUPS 给 -1=%s\n", r ? strerror(errno) : "ok");
  }

  // C7 socketpair：建的那一刻（组 5），之后换了不变；没附加组的报 0 个
  {
    int sp[2], sq[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sp);
    pc("C7 socketpair（数据报）", sp[0]);
    pg("C7 socketpair（没附加组）", sp[0]);
    static const gid_t g5[1] = {5};
    setgroups(1, g5);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sq);
    setgroups(0, none);
    pg("C7 socketpair（建的时候组 5）", sq[1]);
    close(sp[0]), close(sp[1]), close(sq[0]), close(sq[1]);
  }
  // C8 数据报 connect：没有
  {
    struct sockaddr_un da = at(base, "d");
    if (bind(d, (struct sockaddr *)&da, sizeof da)) printf("bind d=%s\n", strerror(errno));
    int y = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (connect(y, (struct sockaddr *)&da, sizeof da)) printf("C8 connect=%s\n", strerror(errno));
    pc("C8 数据报 connect 了", y);
    pg("C8 数据报 connect 了", y);
    pc("C8 数据报（被连的那个）", d);
    close(y);
  }
  // C9 TCP 连上了：也没有
  {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ia = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001)};
    socklen_t il = sizeof ia;
    if (bind(ls, (struct sockaddr *)&ia, sizeof ia) || getsockname(ls, (struct sockaddr *)&ia, &il) || listen(ls, 4)) printf("C9 TCP 监听=%s\n", strerror(errno));
    pc("C9 TCP 监听的", ls);
    int tc = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(tc, (struct sockaddr *)&ia, sizeof ia)) printf("C9 TCP connect=%s\n", strerror(errno));
    int ta = accept(ls, NULL, NULL);
    pc("C9 TCP 连上的", tc);
    pc("C9 TCP 接进来的", ta);
    pg("C9 TCP 接进来的", ta);
    close(ls), close(tc), close(ta);
  }

  // C10 再 listen 一次（有效 uid / gid 5）：重记；这时连上来的看见 5；自己连自己、accept 出来的也是 5；之后换回去不变
  if (setresgid(-1, 5, -1) || setresuid(-1, 5, -1)) printf("有效换成 5 不行\n");
  listen(s, 16);
  pc("C10 有效 5 再 listen 一次", s);
  int c10 = dial(&a, sizeof a, SOCK_STREAM, "C10");
  int a10 = accept(s, NULL, NULL);
  if (setresuid(-1, 0, -1) || setresgid(-1, 0, -1)) printf("换回 0 不行\n");
  pc("C10 自己连（换回 0 之后问）", c10);
  pc("C10 accept 出来的", a10);
  close(c10), close(a10);
  listen(s, 16);  // 换回 0 之后再记一次

  // C11 守护进程的路子：孩子 B 以 root listen、再降成 1000 才 accept；连它的看见的是 root
  {
    struct sockaddr_un b = at(base, "b");
    pipe2x(p1), pipe2x(p2);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      static const gid_t g3[1] = {3};
      setgroups(1, g3);
      int sb = listener(&b, sizeof b, SOCK_STREAM);
      listen(sb, 4);
      become(1000, NULL, 0);
      pc("C11 孩子 B（降了权）看自己监听的", sb);
      say(p1[1]);
      int nb = accept(sb, NULL, NULL);
      hear(p2[0]);  // 等父进程那两行印完
      pc("C11 孩子 B 接进来的", nb);
      _exit(0);
    }
    note(k, "孩子 B");
    hear(p1[0]);
    int x = dial(&b, sizeof b, SOCK_STREAM, "C11");
    pc("C11 连降了权的 B", x);
    pg("C11 连降了权的 B", x);
    say(p2[1]);
    waitpid(k, NULL, 0);
    close(x);
  }

  // C12 连上就走：孩子 C（2000）connect、马上退出、收了尸，父进程这才 accept
  {
    fflush(stdout);
    k = fork();
    if (k == 0) {
      become(2000, NULL, 0);
      dial(&a, sizeof a, SOCK_STREAM, "C12 孩子 C");
      _exit(0);
    }
    note(k, "孩子 C");
    waitpid(k, NULL, 0);
    int nc = accept(s, NULL, NULL);
    pc("C12 C 早走了才 accept", nc);
    pg("C12 C 早走了才 accept", nc);
    close(nc);
  }
  // C13 两个孩子先后连上、一起排着：D（3000）、E（3001）；accept 两次，各是各的
  {
    pid_t kd, ke;
    pipe2x(p1), pipe2x(p2);
    fflush(stdout);
    kd = fork();
    if (kd == 0) {
      become(3000, NULL, 0);
      dial(&a, sizeof a, SOCK_STREAM, "C13 D");
      say(p1[1]);
      hear(p2[0]);
      _exit(0);
    }
    note(kd, "孩子 D");
    hear(p1[0]);
    ke = fork();
    if (ke == 0) {
      become(3001, NULL, 0);
      dial(&a, sizeof a, SOCK_STREAM, "C13 E");
      say(p1[1]);
      hear(p2[0]);
      _exit(0);
    }
    note(ke, "孩子 E");
    hear(p1[0]);
    int n1 = accept(s, NULL, NULL), n2 = accept(s, NULL, NULL);
    pc("C13 第二个 accept 出来的", n2);
    pc("C13 第一个 accept 出来的", n1);
    say(p2[1]), say(p2[1]);
    waitpid(kd, NULL, 0), waitpid(ke, NULL, 0);
    close(n1), close(n2);
  }

  // C14 SCM_RIGHTS 传给别的进程：身份跟着 socket 走（孩子 F 换成 4000 之后问）
  {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      close(sv[0]);
      become(4000, NULL, 0);
      char c;
      struct iovec io = {&c, 1};
      union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(int))];
      } u;
      struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof u.b};
      int got = -1;
      if (recvmsg(sv[1], &m, 0) == 1 && CMSG_FIRSTHDR(&m)) memcpy(&got, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof got);
      pc("C14 孩子 F（4000）拿到传过来的", got);
      pg("C14 孩子 F 拿到传过来的", got);
      _exit(0);
    }
    note(k, "孩子 F");
    close(sv[1]);
    char c = 'x';
    struct iovec io = {&c, 1};
    union {
      struct cmsghdr h;
      char b[CMSG_SPACE(sizeof(int))];
    } u;
    memset(&u, 0, sizeof u);
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof u.b};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &n, sizeof n);
    if (sendmsg(sv[0], &m, 0) != 1) printf("C14 sendmsg=%s\n", strerror(errno));
    waitpid(k, NULL, 0);
    close(sv[0]);
  }

  // C15 pid 命名空间：孩子 G unshare 之后的孩子（里面的 1 号）连上来 —— 它看监听的那个是 0（看不见），外面 accept 出来的是它在外面的号
  {
    struct sockaddr_un pa = at(base, "p");
    int sp = listener(&pa, sizeof pa, SOCK_STREAM);
    listen(sp, 4);
    pipe2x(p1);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      if (unshare(CLONE_NEWPID)) printf("C15 unshare=%s\n", strerror(errno));
      fflush(stdout);
      pid_t g = fork();
      if (g == 0) {
        int x = dial(&pa, sizeof pa, SOCK_STREAM, "C15 里面的");
        pc("C15 里面的 1 号看外面监听的", x);
        _exit(0);
      }
      if (write(p1[1], &g, sizeof g) != sizeof g) _exit(8);
      waitpid(g, NULL, 0);
      _exit(0);
    }
    note(k, "孩子 G");
    pid_t g = 0;
    if (read(p1[0], &g, sizeof g) != sizeof g) printf("C15 没读到号\n");
    note(g, "G 的孩子");
    int x = accept(sp, NULL, NULL);
    waitpid(k, NULL, 0);
    pc("C15 外面 accept 出来的（里面的 1 号连的）", x);
    close(x), close(sp);
  }

  // C16 用户命名空间：孩子 H unshare(CLONE_NEWUSER)（不写表）之后问 —— uid / gid / 组都翻不出来：65534
  {
    int sv[2];
    static const gid_t g12[2] = {1, 2};
    setgroups(2, g12);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    setgroups(0, none);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      if (unshare(CLONE_NEWUSER)) printf("C16 unshare=%s\n", strerror(errno));
      pc("C16 新的用户命名空间里看 root 建的 socketpair", sv[0]);
      pg("C16 新的用户命名空间里看 root 建的 socketpair", sv[0]);
      pc("C16 新的用户命名空间里看 A 连的", n);
      _exit(0);
    }
    note(k, "孩子 H");
    waitpid(k, NULL, 0);
    close(sv[0]), close(sv[1]);
  }

  // C17 抽象名字：监听的那个（组 42）、连上来的（孩子 I，1000）
  {
    struct sockaddr_un ab = {.sun_family = AF_UNIX};
    int nl = snprintf(ab.sun_path + 1, sizeof ab.sun_path - 1, "peercred-%d", (int)getpid());
    socklen_t al = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + nl);
    static const gid_t g42[1] = {42};
    setgroups(1, g42);
    int sa = listener(&ab, al, SOCK_STREAM);
    listen(sa, 4);
    setgroups(0, none);
    pipe2x(p1), pipe2x(p2);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      static const gid_t g9[1] = {9000};
      become(1000, g9, 1);
      int x = dial(&ab, al, SOCK_STREAM, "C17 孩子 I");
      pc("C17 孩子 I 看抽象名字监听的", x);
      pg("C17 孩子 I 看抽象名字监听的", x);
      say(p1[1]);
      hear(p2[0]);
      _exit(0);
    }
    note(k, "孩子 I");
    hear(p1[0]);
    int x = accept(sa, NULL, NULL);
    pc("C17 抽象名字 accept 出来的", x);
    pg("C17 抽象名字 accept 出来的", x);
    say(p2[1]);
    waitpid(k, NULL, 0);
    close(x), close(sa);
  }

  // C18 SOCK_SEQPACKET 跟流一样
  {
    struct sockaddr_un q = at(base, "q");
    int sq = listener(&q, sizeof q, SOCK_SEQPACKET);
    listen(sq, 4);
    fflush(stdout);
    k = fork();
    if (k == 0) {
      become(1000, NULL, 0);
      int x = dial(&q, sizeof q, SOCK_SEQPACKET, "C18 孩子 J");
      pc("C18 孩子 J 看 SEQPACKET 监听的", x);
      _exit(0);
    }
    note(k, "孩子 J");
    waitpid(k, NULL, 0);
    int x = accept(sq, NULL, NULL);
    pc("C18 SEQPACKET accept 出来的", x);
    close(x), close(sq);
  }
  close(n);
  printf("完\n");
  return 0;
}

// Unix 数据报发给一个路径、收的时候报回对方的路径；连上来的那一头的路径（accept）。
// 同一个二进制原生跑一趟、leanroot 里跑一趟，逐行一样（路径里的基目录打成 $B）。参数：<基目录>（得还不存在）。
//
// 每一样都得照 guest 的路径来：sendto / sendmsg / sendmmsg 的目的地址要翻成宿主的才找得到那个 socket；
// recvfrom / recvmsg / recvmmsg / accept 报回来的是内核眼里的（宿主）路径，要换回 guest 的 ——
// 服务端拿它当回信地址（sendto 回去）是数据报的常规用法，报错了路径回信就发不出去。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const char *B;
static const char *rel(const char *p) { /* 基目录换成 $B */
  static char out[4][256];
  static int k;
  char *o = out[k++ & 3];
  size_t bl = strlen(B);
  if (strncmp(p, B, bl) == 0) snprintf(o, 256, "$B%s", p + bl);
  else snprintf(o, 256, "%s", p[0] ? p : "(未命名)");
  return o;
}
static const char *E(long rc) { return rc >= 0 ? "ok" : strerrorname_np(errno); }
static socklen_t mk(struct sockaddr_un *a, const char *path) {
  memset(a, 0, sizeof *a);
  a->sun_family = AF_UNIX;
  strncpy(a->sun_path, path, sizeof a->sun_path - 1);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(a->sun_path) + 1);
}
static const char *name_of(const struct sockaddr_un *a, socklen_t l) {
  static char buf[128];
  if (l <= offsetof(struct sockaddr_un, sun_path)) return "";
  size_t n = l - offsetof(struct sockaddr_un, sun_path);
  if (n >= sizeof buf) n = sizeof buf - 1;
  memcpy(buf, a->sun_path, n);
  buf[n] = 0;
  return buf;
}

static void round_trip(const char *tag, const char *dir) {
  char sp[200], cp[200];
  snprintf(sp, sizeof sp, "%s/srv", dir);
  snprintf(cp, sizeof cp, "%s/cli", dir);
  struct sockaddr_un sa, ca, from;
  socklen_t sl = mk(&sa, sp), cl = mk(&ca, cp), fl;
  int s = socket(AF_UNIX, SOCK_DGRAM, 0), c = socket(AF_UNIX, SOCK_DGRAM, 0);
  printf("%s bind 服务端=%s 客户端=%s\n", tag, E(bind(s, (struct sockaddr *)&sa, sl)), E(bind(c, (struct sockaddr *)&ca, cl)));
  char buf[64];
  /* sendto 带目的路径；服务端 recvfrom 拿到对方的路径，照它回信 */
  printf("%s sendto=%s\n", tag, E(sendto(c, "ping", 4, 0, (struct sockaddr *)&sa, sl)));
  fl = sizeof from;
  memset(&from, 0, sizeof from);
  long n = recvfrom(s, buf, sizeof buf, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
  printf("%s recvfrom=%s 内容=%.*s 对方=%s\n", tag, E(n), n > 0 ? (int)n : 0, buf, rel(name_of(&from, fl)));
  printf("%s 照报回来的地址回信=%s\n", tag, E(sendto(s, "pong", 4, 0, (struct sockaddr *)&from, fl)));
  /* 客户端用 recvmsg 收：msg_name 里是服务端的路径 */
  struct iovec iov = { buf, sizeof buf };
  struct msghdr mh = { .msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iov, .msg_iovlen = 1 };
  memset(&from, 0, sizeof from);
  n = recvmsg(c, &mh, MSG_DONTWAIT);
  printf("%s recvmsg=%s 内容=%.*s 对方=%s\n", tag, E(n), n > 0 ? (int)n : 0, buf, rel(name_of(&from, mh.msg_namelen)));
  /* sendmsg 带 msg_name */
  struct iovec o1 = { "m1", 2 };
  struct msghdr sm = { .msg_name = &sa, .msg_namelen = sl, .msg_iov = &o1, .msg_iovlen = 1 };
  printf("%s sendmsg=%s\n", tag, E(sendmsg(c, &sm, 0)));
  /* sendmmsg 两条，都带 msg_name；每条发了多少字节要写回调用者的数组里 */
  struct iovec o2 = { "mm-a", 4 }, o3 = { "mm-bb", 5 };
  struct mmsghdr mm[2];
  memset(mm, 0, sizeof mm);
  mm[0].msg_hdr = (struct msghdr){ .msg_name = &sa, .msg_namelen = sl, .msg_iov = &o2, .msg_iovlen = 1 };
  mm[1].msg_hdr = (struct msghdr){ .msg_name = &sa, .msg_namelen = sl, .msg_iov = &o3, .msg_iovlen = 1 };
  int sent = sendmmsg(c, mm, 2, 0);
  printf("%s sendmmsg=%d 每条的字节数=%u,%u\n", tag, sent, mm[0].msg_len, mm[1].msg_len);
  /* recvmmsg 一次收三条（sendmsg 那条 + sendmmsg 两条），每条的对方路径 */
  struct sockaddr_un f3[3];
  char b3[3][32];
  struct iovec i3[3];
  struct mmsghdr rm[3];
  memset(rm, 0, sizeof rm);
  memset(f3, 0, sizeof f3);
  for (int i = 0; i < 3; i++) {
    i3[i] = (struct iovec){ b3[i], sizeof b3[i] };
    rm[i].msg_hdr = (struct msghdr){ .msg_name = &f3[i], .msg_namelen = sizeof f3[i], .msg_iov = &i3[i], .msg_iovlen = 1 };
  }
  int got = recvmmsg(s, rm, 3, MSG_DONTWAIT, NULL);
  printf("%s recvmmsg=%d", tag, got);
  for (int i = 0; i < got; i++) printf(" [%.*s 来自 %s]", (int)rm[i].msg_len, b3[i], rel(name_of(&f3[i], rm[i].msg_hdr.msg_namelen)));
  printf("\n");
  /* 不存在的目的路径：照内核的错 */
  struct sockaddr_un na;
  socklen_t nl = mk(&na, "/nonexistent-dir-xyz/sock");
  printf("%s sendto 不存在的路径=%s\n", tag, E(sendto(c, "x", 1, 0, (struct sockaddr *)&na, nl)));
  /* 连好的 socket 上不带地址的 send / recv 照常（这条不该被拦下来改什么） */
  printf("%s connect=%s", tag, E(connect(c, (struct sockaddr *)&sa, sl))); /* 分开写：一条 printf 里参数的求值次序不定 */
  printf(" send=%s", E(send(c, "plain", 5, 0)));
  n = recv(s, buf, sizeof buf, MSG_DONTWAIT);
  printf(" recv=%.*s\n", n > 0 ? (int)n : 0, buf);
  close(s);
  close(c);
  unlink(sp);
  unlink(cp);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  B = argc > 1 ? argv[1] : "/tmp/udg";
  if (mkdir(B, 0755) != 0) { perror("mkdir"); return 1; }
  round_trip("短路径", B);
  /* 目录深到宿主路径放不进 sun_path（108 字节）：guest 这头不到 108（基目录别超过 20 个字节），加上 rootfs 的前缀就超了 ——
     leanroot 换成短名字去绑，报回来的得换回 guest 这条 */
  char deep[240];
  snprintf(deep, sizeof deep, "%s/%s", B, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"); /* 80 个 */
  mkdir(deep, 0755);
  round_trip("长路径", deep);
  /* 流式：客户端先绑一个路径再连，服务端 accept / accept4 报回它；getpeername 也是 */
  char sp[200], cp[200];
  snprintf(sp, sizeof sp, "%s/lsn", B);
  snprintf(cp, sizeof cp, "%s/conn", B);
  struct sockaddr_un sa, ca, from;
  socklen_t sl = mk(&sa, sp), cl = mk(&ca, cp), fl = sizeof from;
  int ls = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
  bind(ls, (struct sockaddr *)&sa, sl);
  listen(ls, 4);
  bind(c, (struct sockaddr *)&ca, cl);
  printf("流式 connect=%s\n", E(connect(c, (struct sockaddr *)&sa, sl)));
  memset(&from, 0, sizeof from);
  int a = accept(ls, (struct sockaddr *)&from, &fl);
  printf("流式 accept=%s 对方=%s\n", E(a), rel(name_of(&from, fl)));
  int c2 = socket(AF_UNIX, SOCK_STREAM, 0);
  connect(c2, (struct sockaddr *)&sa, sl); /* 没绑名字的 */
  fl = sizeof from;
  memset(&from, 0, sizeof from);
  int a2 = accept4(ls, (struct sockaddr *)&from, &fl, SOCK_CLOEXEC);
  printf("流式 accept4（对方没绑名字）=%s 对方=%s\n", E(a2), rel(name_of(&from, fl)));
  int a3fd = socket(AF_UNIX, SOCK_STREAM, 0);
  connect(a3fd, (struct sockaddr *)&sa, sl);
  printf("流式 accept（不要地址）=%s\n", E(accept(ls, NULL, NULL)));
  return 0;
}

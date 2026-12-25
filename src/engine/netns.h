/* 网络命名空间。规矩（端口表、地址怎么换、lo 的起落、网卡的 ioctl）宿主中立核心层实现（creds.c 的 lr_netns_*）；
   这里是 leanroot 那一半：宿主的内核不知道这些命名空间 —— socket 是宿主上的 socket。tracer 照 inode 记「哪个 socket 归哪一个网络命名空间」
   （建的那一刻、accept 出来的那一刻），归别的那个的：bind 换成宿主上 127.0.0.1 / ::1 的一个临时端口、connect / 发数据报照表换、报回来的地址换回去、
   抽象 Unix 名字前面垫上那个命名空间的号、网卡的 ioctl 当场答。进了别的网络命名空间的进程身上多装一层过滤器（lr_net_filter）：socket、listen、accept、
   网卡的 ioctl 才停；最外面那一个的一下都不多停（bind / connect / getsockname 那些本来就停 —— Unix socket 的路径）。 */
#ifndef LEANROOT_NETNS_H
#define LEANROOT_NETNS_H

#include <stddef.h>
#include <sys/types.h>

#include "leanroot/core/rtnl.h"
#include "leanroot/core/userns.h"

typedef struct lr_psock {
  unsigned long ino;
  lr_nsobj_t *ns; /* 拿着一个引用 */
  int domain;     /* AF_UNIX / AF_INET / AF_INET6 */
  int proto;      /* LR_NP_TCP / LR_NP_UDP */
  int bound;      /* 绑过了（客体自己 bind 的、我们替它绑的、accept 出来的） */
  int any;        /* 绑的是「任意」、还没 connect：getsockname 报「任意」 */
  unsigned short gpeer; /* UDP connect 到了没人用的端口（宿主上连的是黑洞）：getpeername 报这个 */
  unsigned char locl;   /* accept 出来的：本地地址（对面连的是哪个就是哪个 ——「任意」上听的宿主上是 127.0.0.1）。0 = 没算 */
  unsigned char loc[28];
} lr_psock_t;

/* 有没有记着的 socket（一个都没有的话 bind / connect 那几条不用去看描述符） */
int lr_net_any(void);
/* fd 背后的 socket 的 inode（/proc/<pid>/fd/<fd> 是「socket:[号]」；不是 socket 回 0） */
unsigned long lr_net_ino(pid_t pid, int fd);
lr_psock_t *lr_net_sock(pid_t pid, int fd); /* 记着的那一个（最初那个命名空间里的不记：NULL） */
lr_psock_t *lr_net_sock_by_ino(unsigned long ino);
void lr_net_sock_add(pid_t pid, int fd, lr_nsobj_t *ns, int domain, int type, int bound);
/* 宿主上挑一个空着的端口：照 sa（Linux 的 sockaddr，已经是宿主上要绑的那个地址）的族和地址绑一下端口 0、问号、关掉。失败回 0 */
unsigned short lr_net_pick_port(int proto, const unsigned char *sa, size_t len, unsigned short avoid); /* avoid：别挑这个号（客体要的那个） */
/* 表里那个宿主端口还有人占着吗（同一个族、同一个协议试绑一下：绑得上就是没人了） */
int lr_net_port_alive(int proto, unsigned short hport, int reuse); /* reuse：新绑的那个带没带 SO_REUSEADDR（带了的话 TIME_WAIT 不算占着） */
/* 黑洞：tracer 自己的两个谁都不读的 UDP socket（v4 / v6），回端口（0 = 没有） */
unsigned short lr_net_hole(int v4);
/* 照 lr_netns_dest 回的那一种（LR_ND_SILENT / REFUSE / SINK）挑黑洞；lr_net_hole 是静的那个。is_hole：这个宿主端口是不是其中一个 */
unsigned short lr_net_hole_of(int v4, int kind);
int lr_net_is_hole(unsigned short port);
/* 抽象 Unix 名字（sun_path[0] == 0）：归别的网络命名空间的 socket 用的名字前面垫上「lrns<号>:」；报回来的去掉。
   sa 的容量至少 LR_NET_SA_MAX；*len 跟着变 */
#define LR_NET_SA_MAX 192
void lr_net_abs_in(const lr_nsobj_t *ns, unsigned char *sa, unsigned *len);
int lr_net_abs_out(unsigned char *sa, unsigned *len); /* 去掉了回 1 */
/* 那一层多装的过滤器（struct sock_filter 的数组，malloc 的） */
void *lr_net_filter(size_t *n);
/* 表长了：照还活着的 tracee 手上的描述符收掉没人拿着的 socket（端口表里它们那几条一起放） */
void lr_net_sweep(void);
void lr_net_free_all(void);

/* ── rtnetlink──────────────────────────────────────────────────────
   别的网络命名空间里的 socket(AF_NETLINK, *, NETLINK_ROUTE)：宿主上换成一对 Unix 数据包 socket（SOCK_SEQPACKET —— 一个一个数据报、MSG_TRUNC 跟 netlink 一样），
   客体拿着一头（照它要的号），tracer 用 pidfd_getfd 拿走另一头、替它关掉客体那边的那一份。客体发的请求在那一条的出口从 tracer 这一头收上来、
   照宿主中立共用的规矩（rtnl.c）答、写回去 —— 回答在发的那一条返回之前就排进了客体的收件箱（musl 的 getifaddrs 发完马上 MSG_DONTWAIT 收）。
   收、poll、epoll、read 都是宿主内核原样办。这里是那张表：客体那一头的 inode → tracer 那一头、规矩那一份账 */
typedef struct lr_nlent {
  unsigned long ino; /* 客体那一头 */
  int tfd;           /* tracer 拿着的那一头（非阻塞） */
  int hfd;           /* 最外面那一层（s.ns == NULL）：转给宿主用的那个 netlink socket（要用时才开；-1 = 还没开） */
  lr_nlsock_t s;     /* s.ns 拿着一个引用（NULL = 最外面那一层） */
} lr_nlent_t;
int lr_nl_ok(void);  /* 宿主内核有 pidfd_open / pidfd_getfd（5.6+）：没有的话 netlink 照旧交给宿主（量一次） */
int lr_nl_any(void);
lr_nlent_t *lr_nl_by_ino(unsigned long ino);
/* 记一条（tfd 交给表；ns 拿一个引用；开的人的身份深拷）。回那一条（表会挪：别留着指针过下一次 add） */
lr_nlent_t *lr_nl_add(unsigned long ino, int tfd, lr_nsobj_t *ns, int type, const lr_creds_t *opener);
/* tracer 这一头收到的都当场答（drop：发给别的 socket 的 —— 收走、不答）。env 由调用方照那个命名空间填 */
void lr_nl_pump(lr_nlent_t *n, const lr_creds_t *sender, const lr_rtnl_env_t *env, int drop);
void lr_nl_pump_diag(lr_nlent_t *n, const lr_sockdiag_env_t *env, int drop); /* NETLINK_SOCK_DIAG 的那一种 */
int lr_nl_host_v6(void); /* 宿主内核有 IPv6（lo 起着的时候报 ::1） */
/* 最外面那一层也换成我们答吗：安卓 11 起 App 的 netlink 被 SELinux 挡（bind、RTM_GETLINK 都 EACCES —— guest 里 getifaddrs、`ip a`、
   node 的 os.networkInterfaces 全挂）。LEANROOT_NETLINK=emulate 一律换、=host 一律不换、别的（默认）量一次：宿主挡 RTM_GETLINK 才换。
   换了的：RTM_GETLINK 照宿主的 ioctl 现拼（lr_nl_host_ifs），别的请求原样转给宿主、回答里的号换成客体的 */
int lr_nl_outer(void);
/* 宿主上的网卡（按号问 SIOCGIFNAME 一路扫：安卓上 App 问得到；再问 flags、MTU、队列长度、硬件地址）。回几块 */
int lr_nl_host_ifs(lr_netif_t *out, int cap);
void lr_nl_sweep(void);  /* 客体那一头都关了的（tracer 这一头 POLLHUP）收掉：号还回去、引用放掉 */

#endif

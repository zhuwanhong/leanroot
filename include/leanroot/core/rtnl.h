/* rtnetlink：`ip a`、`ip link set lo up`、`ip route`、glibc / musl 的 getifaddrs 走的那一套。规矩宿主中立核心层实现（这里），
 * 平台只管「socket 从哪来、字节怎么进出」：
 *   · leanroot：别的网络命名空间里的 socket(AF_NETLINK, *, NETLINK_ROUTE) 换成一对 Unix 数据包 socket，一头给客体、一头 tracer 拿着；
 *     客体发出来的（write / send / sendto / sendmsg）在那一条的出口当场交给 lr_rtnl_input，回答写回 tracer 那一头。最初那一个照旧是宿主的内核。
 *   · 其他宿主：可接入自定义消息队列（如模拟 lo + eth0）。
 * 标准答案是真内核（6.12 / 6.18）在新的网络命名空间里答的（判据 test/guest/netlink.c）：回答怎么分数据报、哪些带 NLM_F_MULTI、
 * DONE 跟最后一条在不在一个数据报里、错误带不带原来那条、EXT_ACK 的那几句话、strict 检查。
 * 不做的（照实）：加规则（EOPNOTSUPP）、lo 改 MTU 之类的属性、别的 netlink 协议、
 * 用户进程之间的单播 / 组播（发给有人的号：当它送到了；没人的 ECONNREFUSED）、IFLA_AF_SPEC。
 *别的网络命名空间里加删 v4 地址 / 路由、建 / 删 / 挪 veth、起落 veth、改名 / MTU / 硬件地址，组播事件（ip monitor）照内核的次序发，
 * 收发计数（估的）、ip -6 route get ::1。规矩（那几张表、连不连得通）在 creds.c 的 lr_netcfg；最外面那一个照旧改不了（EPERM / EOPNOTSUPP）。 */
#ifndef LEANROOT_CORE_RTNL_H
#define LEANROOT_CORE_RTNL_H

#include <stddef.h>
#include <stdint.h>

#include "creds.h"

/* 这里的函数回的、拼进回答里的错误号一律是 Linux 的（-LX_E*，非 Linux 宿主不用再翻） */

/* socket 上的开关（SOL_NETLINK 的那几个；位跟内核的 NETLINK_F_* 不是一回事，只是我们自己的） */
enum {
  LR_NLF_PKTINFO = 1,
  LR_NLF_BCAST_ERR = 2,
  LR_NLF_NO_ENOBUFS = 4,
  LR_NLF_LISTEN_ALL = 8,
  LR_NLF_CAP_ACK = 16,
  LR_NLF_EXT_ACK = 32,
  LR_NLF_STRICT = 64,
};
#define LR_NL_NGROUPS 39 /* RTNLGRP_MAX（6.12） */

typedef struct lr_nlsock {
  lr_nsobj_t *ns;      /* 归哪一个网络命名空间（平台拿着引用；NULL = 平台最初那一个） */
  int type;            /* SOCK_RAW / SOCK_DGRAM（SO_TYPE 报这个） */
  int bound;           /* 有号了 */
  int32_t portid;      /* 号（第一个是自己的进程号，撞了从 -4096 往下挑） */
  uint64_t groups;     /* 订阅的组（第 n 位 = 组 n+1）；bind 的 nl_groups 是低 32 位 */
  int has_groups;      /* 组那张表有了（bind 带过组、ADD / DROP_MEMBERSHIP 过）：LIST_MEMBERSHIPS 才报 8 个字节 */
  uint32_t dst_portid; /* connect 过的对方 */
  uint32_t dst_group;
  int flags;           /* LR_NLF_* */
  lr_creds_t opener;   /* 开它的那个（内核 netlink_net_capable 看开的人、也看发的人；深拷的，release 放） */
  uintptr_t key;       /* 号那张表里认它的（平台给，不为 0） */
  int proto;           /* NETLINK_ROUTE（0）/ NETLINK_SOCK_DIAG（4）：平台 init 之后设，收到的交给 lr_rtnl_input 还是 lr_sockdiag_input */
  void *sub;           /* 订阅的那一条（lr_nl_set_events 挂上） */
} lr_nlsock_t;

/* 平台给的：这一个命名空间里有哪几块网卡、内核有没有 IPv6 */
typedef struct {
  lr_netif_t ifs[64]; /* 移动设备上常见较多网卡（rmnet_data0..、dummy0、ip6tnl0……）：最外面那一层照宿主报 */
  int n;
  int v6;          /* 宿主内核有 IPv6：lo 起着的时候有 ::1 */
  uint32_t gw;     /* v4 默认网关（主机序；0 = 没有） */
  uint32_t stamp;  /* 地址挂上的时刻（百分之一秒；IFA_CACHEINFO 用） */
  uint32_t uid;    /* 问的那个的 uid（route get 的 RTA_UID） */
  uint32_t page;   /* 内核的页大小（0 当 4096）：一个数据报最多多大照它（lr_nl_goodsize） */
  /* IFLA_NET_NS_PID / IFLA_NET_NS_FD 找网络命名空间：kind 0 = 进程号（问的那个所在的 pid 命名空间里看）、1 = 描述符。
     回 0 并 *out（拿着一个引用，用完 rtnl.c 放；NULL = 平台最初那一个），或者 -errno（Linux 的：没这个进程 ESRCH、坏描述符 EBADF、不是网络命名空间 EINVAL）。没给的 EOPNOTSUPP */
  long (*ns_of)(void *ctx, int kind, int32_t v, lr_nsobj_t **out);
  void *ns_ctx;
} lr_rtnl_env_t;

/* 一个数据报（回答）交给平台 */
typedef void (*lr_nl_emit_fn)(void *u, const uint8_t *p, size_t n);

/* 内核 dump 一个数据报最多装多少（NLMSG_GOODSIZE = SKB_WITH_OVERHEAD(min(页, 8 KB))：头一个数据报就是这么大，之后随收件人用过的最大缓冲长，
   这里不知道收件人的缓冲 —— 一律照头一个）。消息从不跨数据报；一条比它还大的单独一个 */
size_t lr_nl_goodsize(uint32_t page);
/* 一串消息照这个上限在消息边界上切成几个数据报，一个一个交给 emit（不成形的那一截连同后面的原样一起交） */
void lr_nl_emit_split(lr_nl_emit_fn emit, void *u, const uint8_t *p, size_t n, size_t cap);

/* socket(AF_NETLINK, type, proto) 的那几样检查：0 / -errno（我们答 NETLINK_ROUTE、NETLINK_SOCK_DIAG；别的协议 EPROTONOSUPPORT） */
long lr_nl_socket_check(int type, int proto);
void lr_nl_init(lr_nlsock_t *s, lr_nsobj_t *ns, int type, const lr_creds_t *opener, uintptr_t key);
void lr_nl_release(lr_nlsock_t *s); /* 号还回去、开的人的身份放掉（init 深拷了一份） —— socket 没了的时候调一次 */
/* 自动挑号（内核 netlink_autobind：先试自己的进程号 —— 在问的那一层看，tgid —— 撞了从 -4096 往下） */
long lr_nl_autobind(lr_nlsock_t *s, int32_t tgid);
/* bind / connect（sa 是 Linux 的 sockaddr）、getsockname / getpeername（写 12 个字节） */
long lr_nl_bind(lr_nlsock_t *s, const uint8_t *sa, size_t len, int32_t tgid);
long lr_nl_connect(lr_nlsock_t *s, const lr_creds_t *c, const uint8_t *sa, size_t len, int32_t tgid);
void lr_nl_name(const lr_nlsock_t *s, int peer, uint8_t out[12]);
/* 收到的那一条报的来源（内核：nl_pid 0、组 0） */
void lr_nl_from(uint8_t out[12]);
/* setsockopt / getsockopt（level 不是 SOL_NETLINK 的平台自己办）。get：*len 进来是缓冲的大小、出去是该写多少；out 至少 8 个字节 */
long lr_nl_setsockopt(lr_nlsock_t *s, const lr_creds_t *c, int opt, const uint8_t *val, size_t len);
long lr_nl_getsockopt(const lr_nlsock_t *s, int opt, uint8_t *out, int *len);
/* 发之前（sendto / sendmsg 带的地址，sa 可以是 NULL）：地址不对 EINVAL、发给别人（号不是 0 或者组）要 CAP_NET_ADMIN（EPERM）；
   没号的先挑一个。回 0 = 发给内核（接着 lr_rtnl_input），1 = 发给别的 socket（不送：当它送到了），负数 = -errno（发给没人的号 ECONNREFUSED） */
long lr_nl_send_prep(lr_nlsock_t *s, const lr_creds_t *c, const uint8_t *sa, size_t salen, int32_t tgid);
/* 内核那一头：一个数据报（可能好几条）照规矩答，回答一个数据报一个数据报地交给 emit。sender：发的那个的身份。
   env 里的网卡状态会被 RTM_NEWLINK 改（lo 起落写进 s->ns；最初那一个改不了 EPERM） */
/* 一条请求的错误回答（NLMSG_ERROR，照这个 socket 的 CAP_ACK 带不带原来那条）：平台把请求转给宿主、宿主那边发不出去时用 */
void lr_nl_error(lr_nlsock_t *s, const uint8_t *msg, long err, lr_nl_emit_fn emit, void *u);
void lr_rtnl_input(lr_nlsock_t *s, const lr_creds_t *sender, const lr_rtnl_env_t *env, const uint8_t *buf, size_t len, lr_nl_emit_fn emit, void *u);
/* 事件：平台给这个 socket 一个交事件的口子（init 之后设一次；emit 由 lr_rtnl_deliver 调 —— 不在 lr_rtnl_input 里，平台自己的锁放开以后）。
   lr_rtnl_deliver：把攒着的事件（creds.c 的 lr_netcfg 排的：加删地址 / 路由、网卡起落、建删 veth、lo 第一次起来挂 127.0.0.1……）拼好，
   交给那个命名空间里订阅了那一组的每一个 socket（照内核：发请求的那个自己订阅了也收）。平台在 lr_rtnl_input / SIOCSIFFLAGS 之后、命名空间可能没了之后调 */
void lr_nl_set_events(lr_nlsock_t *s, lr_nl_emit_fn emit, void *u);
void lr_rtnl_deliver(void);

/* NETLINK_SOCK_DIAG：iproute2 的 ss 走的这条（不走 /proc/net）—— SOCK_DIAG_BY_FAMILY 的 inet_diag（TCP / UDP，v4 / v6）、unix_diag。
   有哪几个 socket 平台给（跟 /proc/net 同一份 lr_pnent_t：读的那个所在的网络命名空间里的），这里照内核的格式答：dump 一个一个排（NLM_F_MULTI、DONE 收尾）、
   不是 dump 的照 sockid / inode 找那一个（没有 ENOENT）。监听着的那一行收队列是等着 accept 的个数、发队列是 backlog；TIME_WAIT 的照 inet_twsk_diag_fill
   （timer 3、没有属性）；别的带 INET_DIAG_SHUTDOWN，要了 INET_DIAG_INFO 的 TCP 带一份只填了状态的 tcp_info。
   不做的：过滤的字节码（INET_DIAG_REQ_BYTECODE —— 不看，全给；ss 自己还会再筛一遍）、MEMINFO / SKMEMINFO、unix 的 VFS / ICONS / MEMINFO、SOCK_DESTROY（EOPNOTSUPP）、
   老的 TCPDIAG_GETSOCK（EOPNOTSUPP —— ss 先走新的） */
typedef struct {
  const lr_pnent_t *v;
  size_t n;
  uint32_t page; /* 同 lr_rtnl_env_t */
} lr_sockdiag_env_t;
void lr_sockdiag_input(lr_nlsock_t *s, const lr_sockdiag_env_t *env, const uint8_t *buf, size_t len, lr_nl_emit_fn emit, void *u);

#endif

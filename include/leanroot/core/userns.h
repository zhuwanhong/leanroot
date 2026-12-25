// 用户命名空间—— 宿主中立核心层实现，纯逻辑、不碰宿主。
//
// 规矩照内核的公开语义（user_namespaces(7) 写的那几条）：
//   · 身份照旧按「最外面那一层」的数记（creds.h 的 lr_creds_t 里存的就是它，内核叫 kuid / kgid）；在一个用户命名空间里看，
//     照那一层的 uid_map / gid_map 翻；翻不到的报 65534（overflowuid）。
//   · 每一层记着建它的那个的有效 uid / gid（属主）、上一层、第几层、两张表、setgroups 许不许。
// 引用计数（进程的身份拿着、挂载命名空间拿着它的属主、开着的 /proc/<pid>/ns/user 拿着）。多线程宿主可能并发访问它（其他宿主的多线程
// 就是宿主线程）：计数是原子的；表只写一次（写好了才挂上去），读的不用锁。
// 跟身份搅在一起的那几条（能力怎么算、谁能写表、unshare / setns）在 creds.h。
#ifndef LEANROOT_CORE_USERNS_H
#define LEANROOT_CORE_USERNS_H

#include <stddef.h>
#include <stdint.h>

#define LR_OVERFLOW_ID 65534u /* 翻不到的 id 报这个（内核的 overflowuid / overflowgid） */
#define LR_NO_ID 0xffffffffu  /* 「没有这个 id」（内核的 INVALID_UID） */
#define LR_IDMAP_MAX 340      /* 一张表最多几行（内核的 UID_GID_MAP_MAX_EXTENTS） */

typedef struct {
  uint32_t first, lower, count; /* 这一层的 [first, first+count) ↔ 最外面那一层的 [lower, lower+count) */
} lr_idext_t;

typedef struct lr_userns {
  int refs;
  struct lr_userns *parent; /* NULL = 上一层是最外面那一层 */
  int level;                /* 最外面那一层算 0 */
  uint32_t owner, group;    /* 建它的那个的有效 uid / gid（最外面那一层的数） */
  lr_idext_t *map[3];       /* [0] uid、[1] gid、[2] projid；写过之前是 NULL（挂上去之后不再变） */
  uint32_t nmap[3];
  int setgroups_allowed;    /* /proc/<pid>/setgroups：allow（1）/ deny（0）；建的时候抄上一层的 */
  int parent_could_setfcap; /* 建它的那一刻在上一层有没有能力（映射上一层的 0 要它：内核的 CAP_SETFCAP） */
  unsigned long long serial; /* 这一趟里第几个（用来编 /proc/<pid>/ns/user 的号） */
  void *nsfile;             /* 平台自己挂的东西（leanroot：替身文件的路径） */
  unsigned long nsino, nsdev;
} lr_userns_t;

enum { LR_UNS_UID = 0, LR_UNS_GID = 1, LR_UNS_PROJID = 2 };

/* 建一层（parent 是 NULL：上一层是最外面那一层）。层数满了 -ENOSPC、内存不够 -ENOMEM（*err），返回 NULL。计数从 1 起 */
lr_userns_t *lr_userns_new(lr_userns_t *parent, uint32_t owner, uint32_t group, int could_setfcap, int *err);
lr_userns_t *lr_userns_ref(lr_userns_t *ns);  /* NULL 原样回 */
void lr_userns_unref(lr_userns_t *ns);        /* NULL 不管；到 0 放掉（连带放上一层的引用；平台挂的 nsfile 由平台在这之前收） */
/* 到 0 之前平台想收自己挂的东西：设了就在放掉之前调一下 */
extern void (*lr_userns_on_free)(lr_userns_t *ns);
static inline int lr_userns_level(const lr_userns_t *ns) { return ns ? ns->level : 0; }

/* 最外面那一层的 id → 在 ns 里看是几（翻不到 LR_NO_ID）；_munged：翻不到报 LR_OVERFLOW_ID */
uint32_t lr_userns_from_k(const lr_userns_t *ns, int which, uint32_t kid);
uint32_t lr_userns_from_k_munged(const lr_userns_t *ns, int which, uint32_t kid);
/* ns 里的 id → 最外面那一层的数（翻不到 LR_NO_ID） */
uint32_t lr_userns_make_k(const lr_userns_t *ns, int which, uint32_t id);
/* 表写过没有 */
int lr_userns_mapped(const lr_userns_t *ns, int which);
/* setgroups 用不用得了（内核的 userns_may_setgroups：gid_map 写过、setgroups 没 deny；最外面那一层永远行） */
int lr_userns_may_setgroups(const lr_userns_t *ns);
/* a 是不是 b 本身或者 b 下面的 */
int lr_userns_is_ancestor(const lr_userns_t *a, const lr_userns_t *b);

/* /proc/<pid>/uid_map / gid_map 读出来的样子（内核 uid_m_show：第二列照读的那个所在的那一层翻；读的就在 ns 里的照上一层翻）。malloc */
char *lr_userns_show_map(const lr_userns_t *ns, int which, const lr_userns_t *reader);
/* /proc/<pid>/setgroups 读出来的样子 */
const char *lr_userns_show_setgroups(const lr_userns_t *ns);
/* 写 setgroups（内核 proc_setgroups_write）：off 不是 0 / 太长 / 不是 allow、deny -EINVAL；deny 之后再 allow、gid_map 写过之后 deny -EPERM。
   最外面那一层（ns 是 NULL）：allow 照样成、deny -EPERM。成了回 n */
long lr_userns_write_setgroups(lr_userns_t *ns, const char *buf, size_t n, long long off);

/* 解析一张表（内核 map_write 里「Parse the user data」那一段）：成了回行数（extents 里是这一层的 first、上一层的 lower、count），
   格式不对 / 个数是 0 / 绕回 / 重叠 / 太多 -EINVAL */
long lr_userns_parse_map(const char *buf, size_t n, lr_idext_t *out, size_t cap);
/* 表挂上去（已经查过权限；lower 是上一层的数 —— 这里翻成最外面那一层的，翻不过去 -EPERM）。别人抢先写了 -EPERM */
long lr_userns_install_map(lr_userns_t *ns, int which, const lr_idext_t *ext, size_t n);

/* ── 别的命名空间：UTS、IPC、cgroup（以后 time / pid / 网络也挂在这上面）──────────
   一个命名空间一个对象：种类（CLONE_NEW* 那一位）、归哪一层用户命名空间（建它那一刻建的那个在哪一层；NULL = 最外面那一层）、
   种类自己的东西。进程手上拿着引用（NULL = 这一趟最初那一个）。规矩（谁能建、谁能进、谁能改）在 creds.h 下半段 */
enum {
  LR_NS_TIME = 0x00000080,
  LR_NS_CGROUP = 0x02000000,
  LR_NS_UTS = 0x04000000,
  LR_NS_IPC = 0x08000000,
  LR_NS_PID = 0x20000000,
  LR_NS_NET = 0x40000000,
};
#define LR_UTS_LEN 64 /* __NEW_UTS_LEN */
typedef struct lr_nsobj {
  int refs;
  int type;
  lr_userns_t *owner;
  unsigned long long serial;
  char nodename[LR_UTS_LEN + 1], domainname[LR_UTS_LEN + 1]; /* UTS：建的时候抄上一个的 */
  char *cgroot;                  /* cgroup：建它那一刻所在的那一组（平台的写法：一行一个层级，「层级:控制器:路径」）；malloc */
  void *priv;                    /* 平台自己挂的（IPC 的三张表……）；放的时候调 free_priv */
  void (*free_priv)(void *priv);
  char *phfile, *phlink;         /* leanroot：/proc/<pid>/ns/<种类> 的替身 */
  unsigned long phino, phdev;
  long long toff[2];             /* time：CLOCK_MONOTONIC、CLOCK_BOOTTIME 的偏移，纳秒（建的时候抄上一个的） */
  int tfrozen;                   /* time：有进程进去过了 —— 偏移再也改不了（timens_offsets 写 EACCES） */
  struct lr_nsobj *pparent;      /* pid：上一层（拿着一个引用；NULL = 最初那一个） */
  int plevel;                    /* pid：第几层（最初那一个是 0，它没有对象） */
  int pnext;                     /* pid：这一层下一个号（从 1 起；拿到 1 的就是这一层的 init） */
  int pdead;                     /* pid：1 号退了（内核 disable_pid_allocation：再往里 fork ENOMEM） */
  long pinit;                    /* pid：1 号是哪个进程（平台自己的号：其他宿主的全局 pid、leanroot 的宿主 tgid；0 = 还没有） */
  int nlo;                       /* 网络：lo 的状态（LR_NLO_*；新建的是 down 的、没有地址）。读写用 __atomic */
} lr_nsobj_t;

/* 新建一个（from 是它抄的那一个：UTS 的名字照抄；NULL = 最初那一个的样子由调用方填）。计数从 1 起 */
lr_nsobj_t *lr_nsobj_new(int type, lr_userns_t *owner, const lr_nsobj_t *from);
lr_nsobj_t *lr_nsobj_ref(lr_nsobj_t *ns);
void lr_nsobj_unref(lr_nsobj_t *ns);
extern void (*lr_nsobj_on_free)(lr_nsobj_t *ns); /* 平台收自己的替身 */
/* 网络命名空间没了：里面的 veth 连同对面那一头一起删、地址 / 路由那一份放掉（creds.c 的 lr_netcfg 第一次用的时候挂上） */
extern void (*lr_nsobj_net_gone)(lr_nsobj_t *ns);

#endif

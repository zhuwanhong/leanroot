// 假 root 下的 mount / umount / chroot / pivot_root：挂载表（会话一份）+ 每个进程眼里的根。
//
// 纯逻辑，不碰 ptrace（syscalls.c 读参数、核路径，再调这里）。语义照 mount(2)、umount(2)、
// chroot(2)、pivot_root(2) 的公开说明写，implemented strictly from public man pages (docs/ARCHITECTURE.md);
// 原版在 App 的形态下表现成什么样是黑盒量的。
//
// 坐标：「会话坐标」是 -r 给的那个 guest 视角（最初的 /）。挂载表里的 guest 路径都是会话坐标；
// 一个进程 chroot 之后，它眼里的 /x 是会话坐标的 <根>/x —— 它的翻译配置（视图）照根从会话那份算出来。
//
// 挂载就是绑定：bind 挂的是源目录的宿主路径；tmpfs 是 tmp 下一个新的空目录；proc / sysfs 那类是
// 会话里 /proc、/sys 对应的宿主路径；模拟不出来的（ext4、overlay…）不进这张表 —— syscalls.c 回 EPERM
// （用户定的「mount 不学」原版的装成功）。同一个 guest 路径挂两层，后挂的盖住先挂的（path.c 的规矩）。
#ifndef LEANROOT_MOUNTS_H
#define LEANROOT_MOUNTS_H

#include <limits.h>
#include <stdint.h>
#include <sys/types.h>

#include "path.h"
#include "leanroot/core/userns.h"

enum {
  LR_MNT_APP = 0,   /* -b 来的：App 的基础设施（/proc、/dev、项目目录、l2s…），不许卸、不许搬 */
  LR_MNT_BIND = 1,  /* mount --bind、proc / sysfs 那类、pivot_root 留下的旧根 */
  LR_MNT_TMPFS = 2, /* tmp 下一个新目录，卸掉时连内容一起删 */
};

/* 一个模拟出来的 tmpfs：宿主上 tmp 下面的一个目录。挂它的每一层（它自己、rbind / pivot_root 抄出来的、
   别的命名空间里的那一份）共用这一个、各拿一个引用，最后一层卸掉才连内容一起删 ——
   原来目录归最初那一层：`mount --rbind` 之后卸掉原来那层，抄出来的那层底下就空了。
   dev 是报给 guest 的设备号（stat 的 st_dev）：真的 tmpfs 每挂一个是一个新的设备号，stat 认挂载点的
   （toybox / busybox 的 mountpoint）靠它；背后那个目录跟 tmp 在同一个盘上，不换的话看不出是挂载点。 */
typedef struct lr_tmpfs {
  int refs;
  char *dir;
  size_t dir_len;
  unsigned long dev;
  int ro;                /* 整个文件系统（超级块）只读：不带 MS_BIND 的 remount 设的，挂它的每一层都跟着只读 */
  struct lr_userns *owner; /* 在哪一层用户命名空间里挂的（内核 sb->s_user_ns；NULL = 最外面那一层；拿着一个引用）：
                              不带 MS_BIND 的 remount 要在那一层有能力 */
  struct lr_tmpfs *next; /* 所有还活着的（按宿主路径认「这个文件在哪个 tmpfs 里」时挨个看） */
} lr_tmpfs_t;

lr_tmpfs_t *lr_tmpfs_new(const char *dir);
void lr_tmpfs_unref(lr_tmpfs_t *t);
/* 现在有没有模拟的 tmpfs 挂着（没有的话 stat 那几条路什么都不用多做）。 */
int lr_tmpfs_any(void);
/* 宿主路径落在哪个模拟的 tmpfs 里（它的目录本身也算）；不在返回 NULL。 */
const lr_tmpfs_t *lr_tmpfs_of_host(const char *host);

/* 每一层挂载的选项（mount(2) 的 MS_* 里记得住的那几个，数值照内核）。只读、不许执行、不许设备是真执行的
   （syscalls.c：EROFS / EACCES）；nosuid 在 ptrace 下本来就成立；时间戳那几个只是记着、列出来。 */
#define LR_MF_RDONLY 1ul
#define LR_MF_NOSUID 2ul
#define LR_MF_NODEV 4ul
#define LR_MF_NOEXEC 8ul
#define LR_MF_NOSYMFOLLOW 256ul
#define LR_MF_NOATIME 1024ul
#define LR_MF_NODIRATIME 2048ul
#define LR_MF_RELATIME (1ul << 21)
#define LR_MF_STRICTATIME (1ul << 24)
#define LR_MF_LAZYTIME (1ul << 25)
#define LR_MF_ALL (LR_MF_RDONLY | LR_MF_NOSUID | LR_MF_NODEV | LR_MF_NOEXEC | LR_MF_NOSYMFOLLOW | LR_MF_NOATIME | \
                   LR_MF_NODIRATIME | LR_MF_RELATIME | LR_MF_STRICTATIME | LR_MF_LAZYTIME)
#define LR_MF_ENFORCED (LR_MF_RDONLY | LR_MF_NODEV | LR_MF_NOEXEC)
/* 锁住（内核的 MNT_LOCKED、MNT_LOCK_*）：跟着新的用户命名空间抄出来的
   挂载命名空间里每一层都锁上 —— LOCKED 的不许单独卸、不许搬（EINVAL）；LOCK_* 那几位：remount 的时候那几个选项去不掉（EPERM）。
   跟选项记在同一格里（bind、抄、传播的时候跟着走）；mount(2) 给进来的先 & LR_MF_ALL，进不来这几位 */
#define LR_MF_LOCKED (1ul << 26)
#define LR_MF_LOCK_RO (1ul << 27)
#define LR_MF_LOCK_NOSUID (1ul << 28)
#define LR_MF_LOCK_NODEV (1ul << 29)
#define LR_MF_LOCK_NOEXEC (1ul << 30)
#define LR_MF_LOCK_ATIME (1ul << 31)
#define LR_MF_LOCKS (LR_MF_LOCKED | LR_MF_LOCK_RO | LR_MF_LOCK_NOSUID | LR_MF_LOCK_NODEV | LR_MF_LOCK_NOEXEC | LR_MF_LOCK_ATIME)

/* 传播属性（照内核 Documentation/filesystems/sharedsubtree.rst）：shared = 同组的号（0 = 不 shared），
   master = 收哪一组传过来的（0 = 不是谁的下级），unbind = 不许 bind。组号跨命名空间（unshare 抄出来的跟原来的同组）。 */
typedef struct {
  unsigned shared, master;
  int unbind;
} lr_mprop_t;

typedef struct {
  unsigned id;     /* 1 起 */
  unsigned parent; /* 挂在哪一层上（0 = rootfs 本身） */
  int kind;
  lr_tmpfs_t *tmp;     /* LR_MNT_TMPFS：背后那个 tmpfs（拿着一个引用）；别的是 NULL */
  unsigned long flags; /* LR_MF_* */
  char *fstype;        /* /proc/mounts 第三列（tmpfs、proc…）；NULL = 照底下那一层（bind） */
  char *source;        /* /proc/mounts 第一列；NULL = 照底下那一层 */
  char *src_guest;     /* bind：源在会话坐标里的路径（列的时候看它落在哪一层上）；别的是 NULL */
  unsigned sb;         /* 背后是哪一个文件系统（tmp 不是 NULL 时不用）：rootfs 0、-b 来的是它自己的 id；bind 出来的照源那一层 */
  lr_mprop_t prop;
  /* 看不见：传播过来的那一份落在别的挂载底下 —— 真的挂载点放在这里，binds[i].guest 换成一个
     永远对不上的占位（"\001"），路径翻译、按路径找挂载点都碰不到它；/proc/mounts、mountinfo 照列。盖着它的那层没了就换回来。NULL = 看得见 */
  char *hguest;
  uint64_t uniq_id; /* Monotonic 64-bit mount ID for statx/statmount/listmount. */
} lr_mntinfo_t;

typedef struct {
  lr_pathcfg_t *cfg;  /* 会话的翻译配置；binds 数组归这张表管 */
  lr_mntinfo_t *info; /* 跟 cfg->binds 一一对应 */
  size_t cap;
  unsigned next_id;
  unsigned long gen;  /* 每改一次 +1：视图的缓存靠它失效 */
  unsigned long root_flags; /* rootfs 本身那一层的选项（remount 改得了它） */
  unsigned long enforce;    /* 所有层的选项并起来：一位都没有就不用逐条系统调用去查 */
  size_t nemu;              /* 模拟出来的（不是 -b 来的）有几层：一层都没有就不用管「跨挂载点」 */
  /* 2026-11-19：*/
  unsigned long long serial; /* 永不重复的号：打开的文件记「经哪个命名空间的哪一层开的」用它 */
  lr_mprop_t root_prop;      /* rootfs 本身那一层的传播属性 */
  char *nsroot;              /* 这个命名空间的根（会话坐标；NULL = "/"）：pivot_root 改它，setns 进来的落在它上面 */
  char *nsfile, *nslink;     /* /proc/<pid>/ns/mnt 的替身（syscalls.c 第一次用到才建）：一个空文件（开它、stat 它）、一个指着「mnt:[号]」的链接 */
  unsigned long nsino, nsdev; /* 替身的 inode 号（readlink 里的那个数）、设备号 */
  struct lr_mntns *owner;    /* 装着它的那个命名空间（会话最初那张是 NULL） */
  struct lr_userns *uowner;  /* 归哪一层用户命名空间（建它那一刻建的那个在哪一层；NULL = 最外面那一层；拿着一个引用）：
                                在这里 mount 要在那一层有能力 */
  void *next_tab;            /* 所有活着的表串成一串（传播要挨个看） */
  uint64_t root_uniq_id;     /* Monotonic 64-bit mount ID for the rootfs layer. */
} lr_mnttab_t;

/* lr_mnt_add 的可选项（NULL = 全是默认：读写、列表时照底下那一层）。字符串抄一份；tmp 另拿一个引用。 */
typedef struct {
  lr_tmpfs_t *tmp;
  unsigned long flags;
  const char *fstype, *source, *src_guest;
  unsigned sb;      /* 背后的文件系统（tmp 是 NULL 时；见 lr_mntinfo_t） */
  lr_mprop_t prop;  /* bind 出来的：照源那一层（同组、同一个上级） */
} lr_mntopt_t;

/* cfg 里现有的（-b 来的）登记成 APP；cfg->binds 换成表自己的数组（字符串还归原主）。失败 -1。 */
int lr_mnt_init(lr_mnttab_t *m, lr_pathcfg_t *cfg);
/* 删掉还挂着的 tmpfs 目录，放掉表自己的内存。 */
void lr_mnt_free(lr_mnttab_t *m);

/* 恰好挂在 guest（会话坐标）上的最上面那层的下标；不是挂载点返回 -1。 */
long lr_mnt_top(const lr_mnttab_t *m, const char *guest);
/* guest（会话坐标、规范的）落在哪一层挂载上：那层的 id；rootfs 本身是 0。 */
unsigned lr_mnt_cover(const lr_mnttab_t *m, const char *guest);
/* 那一层（lr_mnt_cover 给的 id）是不是 mount 模拟出来的（rootfs 本身、-b 来的不算）。 */
int lr_mnt_is_emulated(const lr_mnttab_t *m, unsigned id);
/* 挂一层：guest（会话坐标、规范的）→ host。返回新下标，失败 -1。 */
long lr_mnt_add(lr_mnttab_t *m, const char *guest, const char *host, int kind, const lr_mntopt_t *opt);
/* guest（会话坐标）落在的那一层真起作用的选项（LR_MF_*：这一层自己的 + 整个文件系统只读）；不在任何一层上就是 rootfs 的。 */
unsigned long lr_mnt_flags_at(const lr_mnttab_t *m, const char *guest);
/* 只是那一层自己的选项（bind 出来的照抄它）、它背后的文件系统、它的传播属性。 */
unsigned long lr_mnt_mflags_at(const lr_mnttab_t *m, const char *guest);
unsigned lr_mnt_sb_at(const lr_mnttab_t *m, const char *guest);
lr_mprop_t lr_mnt_prop_at(const lr_mnttab_t *m, const char *guest);
/* id 那一层（0 = rootfs）真起作用的选项；那一层不在了返回 0。 */
unsigned long lr_mnt_eflags_of(const lr_mnttab_t *m, unsigned id);
/* remount：guest 上最上面那层（"/" 而上面没挂东西 = rootfs 本身）的选项整个换成 flags。0；不是挂载点 -EINVAL。 */
int lr_mnt_remount(lr_mnttab_t *m, const char *guest, unsigned long flags);

/* 一个「占着某一层」的东西：开着的描述符（writer = 开着写：普通文件带写权限）、进程的当前目录、根。
   syscalls.c 照 /proc 现照一份交进来；remount 成只读、umount 拿它判 EBUSY。 */
typedef struct {
  unsigned long long ns; /* lr_mnttab_t.serial */
  unsigned id;
  int writer;
} lr_mnt_use_t;
/* remount（照内核分两种）：bind = 带 MS_BIND —— 只改这一层；从可写变只读那一刻这一层上有开着写的 → -EBUSY。
   不带：改的是整个文件系统 —— 挂它的每一层（哪个命名空间里的都算）都跟着只读；变只读那一刻它上面（经哪一层开的都算）
   有开着写的 → -EBUSY；这一层自己的选项也换。没给时间戳那几位的话那几位照旧。 */
int lr_mnt_remount_x(lr_mnttab_t *m, const char *guest, unsigned long flags, int bind, const lr_mnt_use_t *uses, size_t nuses);
/* 号 → 那张表（不在了 NULL）。 */
lr_mnttab_t *lr_mnt_by_serial(unsigned long long serial);
/* 有没有哪张表上有只读的层（描述符上的改动要不要去查）。 */
int lr_mnt_any_ro(void);
/* 传播。ids：刚挂上的那一棵（ids[0] 顶上那层，父在子前）。它的父层是 shared 的话这一棵都成 shared、
   往父层的同组、下级（一层层往下、跨命名空间）各抄一份。失败 -1。 */
int lr_mnt_propagate(lr_mnttab_t *m, const unsigned *ids, size_t n);
/* MS_SHARED / MS_SLAVE / MS_PRIVATE / MS_UNBINDABLE（type 是那一位），rec：连同下面挂的。不是挂载点 -EINVAL。 */
int lr_mnt_change_prop(lr_mnttab_t *m, const char *guest, unsigned long type, int rec);
/* pivot_root 的传播限制：新根挂在 shared 的层上、put_old 落在 shared 的层上、现在的根（的父层）是 shared → -EINVAL。都是会话坐标 */
int lr_mnt_pivot_ok(const lr_mnttab_t *m, const char *new_root, const char *old_root, const char *put_old);

/* 挂载命名空间（unshare(CLONE_NEWNS)、clone(CLONE_NEWNS)，2026-11-19）：一份翻译配置 + 一张挂载表。
   会话最初那个在 tracer 里（t->cfg / t->mnt）；unshare 出来的是这个，从调用者那时候的表抄一份 ——
   之后两边各挂各的，互相看不见（照内核「private」的传播；共享传播没做）。tmpfs 两边共用（跟内核一样是同一个超级块）。 */
typedef struct lr_mntns {
  int refs;
  lr_pathcfg_t cfg;
  lr_mnttab_t mnt;
} lr_mntns_t;

/* uowner：新的归哪一层用户命名空间。跟 src 的不一样（unshare -U -m 那种）：shared 的变成那一组的 slave（只收不发 —— 内核的
   CL_SHARED_TO_SLAVE），每一层都锁住（lock_mnt_tree：不许单独卸、选项去不掉） */
lr_mntns_t *lr_mntns_clone(const lr_mnttab_t *src, struct lr_userns *uowner);
/* guest 上最上面那层背后那个文件系统归哪一层用户命名空间（只有模拟的 tmpfs 记着；别的都归最外面那一层，NULL） */
struct lr_userns *lr_mnt_sb_owner_at(const lr_mnttab_t *m, const char *guest);
/* 不带 MS_REC 的 bind：源那一层直接挂着的、落在 src 下面（含它）的有没有锁住的（内核 has_locked_children —— EINVAL） */
int lr_mnt_has_locked_children(const lr_mnttab_t *m, const char *src);
lr_mntns_t *lr_mntns_ref(lr_mntns_t *n);
void lr_mntns_unref(lr_mntns_t *n);

/* /proc/mounts（mountinfo = 0）或 /proc/<pid>/mountinfo（= 1）的全文：base 那几行（guest 本来看到的 /proc/mounts 的内容，
   一行一个挂载）+ 这张表里模拟出来的。root 是看的那个进程眼里的根（会话坐标）：根外面的不列、根里面的去掉前缀。malloc；失败 NULL。 */
char *lr_mnt_render(const lr_mnttab_t *m, const char *root, const char *base, int mountinfo);
/* rbind 的「连子挂载一起」：src 下面（严格在下面）的那些，复制一份挂到 dst 下面，
   最上层挂在 top 那一层上（top 是刚给 dst 挂的那层的下标）。skip 不是 NULL 时，它下面（含它）
   的不复制（pivot_root：新根下面那些留在新根里，不跟旧根走）。失败 -1。 */
int lr_mnt_copy_under(lr_mnttab_t *m, const char *src, const char *dst, long top, const char *skip);
/* umount：0；-EINVAL 不是挂载点；-EBUSY App 的、或者下面还挂着东西而没给 detach。 */
int lr_mnt_umount(lr_mnttab_t *m, const char *guest, int detach);
/* 同上，再照内核：不 detach 时那一层（和传过去的那几份）上有开着的描述符、有进程的当前目录 / 根 → -EBUSY；
   父层是 shared 的话，收它传过来的那几层里同一个位置上的也一起卸。 */
int lr_mnt_umount_x(lr_mnttab_t *m, const char *guest, int detach, const lr_mnt_use_t *uses, size_t nuses);
/* MS_MOVE：src 上最上面那层连同挂在它下面的，整个搬到 dst。0 / -EINVAL / -EBUSY。
   挂在 shared 的层上的不许搬（-EINVAL）；搬到 shared 的层上照新挂的往外传。 */
int lr_mnt_move(lr_mnttab_t *m, const char *src, const char *dst);

/* 一个进程眼里的根。fork 出来的共用同一个（不可变的值，chroot 换一个新的）；pivot_root 原地改 ——
   所有用旧根的进程一起换，那正是 pivot_root 的语义。 */
typedef struct lr_fsroot {
  int refs;
  char *root;              /* 会话坐标；"/" = 没换过根 */
  lr_pathcfg_t view;       /* root 不是 "/" 时照它算出来的翻译配置（缓存） */
  lr_binding_t *vbinds;
  unsigned long view_gen;  /* view 是照哪一版挂载表算的；0 = 没算过 */
  const lr_mnttab_t *view_tab; /* ……哪一张挂载表（命名空间）算的 */
} lr_fsroot_t;

lr_fsroot_t *lr_fsroot_new(const char *root);
lr_fsroot_t *lr_fsroot_ref(lr_fsroot_t *f);
void lr_fsroot_unref(lr_fsroot_t *f);
/* 原地换根（pivot_root）。失败 -1。 */
int lr_fsroot_set(lr_fsroot_t *f, const char *root);
/* 这个根眼里的翻译配置：根是 "/" 就是会话那份（m->cfg）。算不出来返回 NULL。 */
const lr_pathcfg_t *lr_fsroot_view(lr_fsroot_t *f, const lr_mnttab_t *m);
/* 视图坐标（规范的 guest 路径）→ 会话坐标。malloc。 */
char *lr_fsroot_to_session(const lr_fsroot_t *f, const char *vpath);

/* Cover lookup returning monotonic 64-bit mount ID and legacy 32-bit mountinfo ID. */
void lr_mnt_cover_uniq(const lr_mnttab_t *m, const char *guest, uint64_t *uniq_id, uint32_t *old_id);

/* Atomic two-phase mount attribute and propagation update (mount_setattr(2)). */
int lr_mnt_setattr(lr_mnttab_t *m, const char *guest, unsigned long set_flags, unsigned long clr_flags,
                   int has_atime, unsigned long atime_flag, unsigned long prop_type, int rec,
                   const lr_mnt_use_t *uses, size_t nuses);

/* Detached mount tree for open_tree(OPEN_TREE_CLONE), open_tree_attr, fsmount, and move_mount. */
typedef struct lr_mnt_node {
  char *rel;  /* Relative path from tree root: "" for root, "/sub" for children. */
  char *host;
  int kind;   /* LR_MNT_BIND or LR_MNT_TMPFS. */
  lr_mntopt_t opt;
  int parent; /* -1 for root, else index in nodes[]. */
  int is_dir;
} lr_mnt_node_t;
typedef struct lr_mnt_tree {
  lr_mnt_node_t *nodes;
  size_t n;
} lr_mnt_tree_t;
lr_mnt_tree_t *lr_mnt_tree_new_single(const char *host, int kind, const lr_mntopt_t *opt, int is_dir);
lr_mnt_tree_t *lr_mnt_tree_clone(const lr_mnttab_t *m, const char *session_src, const char *host_src,
                                 int rec, int is_dir, int *err);
int lr_mnt_tree_setattr(lr_mnt_tree_t *tr, unsigned long set_flags, unsigned long clr_flags,
                        int has_atime, unsigned long atime_flag, unsigned long prop_type, int rec);
int lr_mnt_tree_attach(lr_mnttab_t *m, lr_mnt_tree_t *tr, const char *dst_session, int dst_is_dir, int beneath);
void lr_mnt_tree_free(lr_mnt_tree_t *tr);

/* statmount(2) and listmount(2) queries scoped to view_root. */
typedef struct {
  uint64_t mnt_id, mnt_parent_id;
  uint32_t mnt_id_old, mnt_parent_id_old;
  uint32_t sb_dev_major, sb_dev_minor, sb_flags;
  uint64_t sb_magic, mnt_attr, mnt_propagation, mnt_peer_group, mnt_master, propagate_from;
  char fstype[64], mnt_root[PATH_MAX], mnt_point[PATH_MAX];
} lr_mnt_stat_t;
ssize_t lr_mnt_list(const lr_mnttab_t *m, const char *view_root, uint64_t target_id,
                    uint64_t last_id, int reverse, uint64_t *out, size_t cap);
int lr_mnt_stat(const lr_mnttab_t *m, const char *view_root, uint64_t mnt_id, lr_mnt_stat_t *out);

/* 删一个目录树（tmpfs 卸掉时用）。 */
void lr_rm_rf(const char *path);

#endif

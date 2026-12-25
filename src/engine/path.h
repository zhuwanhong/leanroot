// Path translation: rootfs chroot + bind mounts, pure logic with injectable I/O.
//
// 这是整个替代品里唯一「跟正确性最要命」的纯逻辑层，所以单独成模块、
// 不碰 ptrace。语义依据（docs/ARCHITECTURE.md 第一节的干净室边界）：
//
//   · Linux 系统调用的公开语义（openat 的 dirfd、O_NOFOLLOW……）；
//   · App 那边实测钉下来的行为（CLI options 的注释）：
//     bind 按**最长的 guest 前缀**优先；`!` = 不解 guest 端符号链接；
//     `LEANROOT_L2S_DIR` 按同一个绝对路径挂进 guest。
//
// 两条约定（调用方保证）：
//   · guest 侧路径一律以 '/' 开头。相对路径不进来（tracer 那边透传，
//     理由见 docs/ARCHITECTURE.md「路径翻译」）。
//   · rootfs、bind 的 host/guest 都不带尾斜杠（根 '/' 除外）。
#ifndef LEANROOT_PATH_H
#define LEANROOT_PATH_H

#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

typedef struct {
  char *host;        /* 宿主路径，绝对，无尾斜杠 */
  char *guest;       /* guest 路径，绝对，无尾斜杠 */
  size_t host_len;
  size_t guest_len;
  int no_deref;      /* -b host:guest! 的 !：绑定端点不解 guest 端的符号链接 */
  const void *pidview; /* pid 命名空间里挂的 proc：那一层（lr_nsobj_t）—— 下面的 /<号>、/<号>/task/<号> 照那一层翻；NULL = 不翻 */
  int readonly;        /* non-zero for read-only bind mounts (:ro) */
} lr_binding_t;

/* pidview 那种绑定的号怎么翻（pidns.c 设；没设就不翻）：v2h 找不到回 0（落到宿主上没有的 /proc/0 → ENOENT）、h2v 看不见回 0 */
extern long (*lr_path_pid_v2h)(const void *view, long v);
extern long (*lr_path_pid_h2v)(const void *view, long h);

typedef struct {
  char *rootfs;      /* 绝对路径，无尾斜杠（'/' 就是 '/'） */
  size_t rootfs_len;
  lr_binding_t *binds;
  size_t nbind;
  char *l2s;         /* LEANROOT_L2S_DIR，宿主路径；-l 的记账目录 */
  size_t l2s_len;
} lr_pathcfg_t;

/* 注入的 I/O：单测时给假的文件树。语义就是 lstat(2) / readlink(2)。 */
typedef struct {
  int (*lstat)(const char *path, struct stat *st);
  ssize_t (*readlink)(const char *path, char *buf, size_t bufsiz);
} lr_pathio_t;

/* 真实文件系统的默认实现。 */
extern const lr_pathio_t lr_pathio_real;

/* guest 绝对路径 → 宿主绝对路径。纯前缀翻译，不解符号链接。malloc，失败返回 NULL。 */
char *lr_guest_to_host(const lr_pathcfg_t *cfg, const char *guest);

/* 宿主绝对路径 → guest 绝对路径（readlink / getcwd 的返回用它）。匹配不上就原样返回。 */
char *lr_host_to_guest(const lr_pathcfg_t *cfg, const char *host);
/* 同上；*matched 报有没有落在 rootfs 或某个绑定里（rootfs 是 "/" 时什么都算）。
   chroot 之后 cwd 留在新根外面，就是「匹配不上」—— getcwd 要报 ENOENT，不能把宿主路径报出去。 */
char *lr_host_to_guest_m(const lr_pathcfg_t *cfg, const char *host, int *matched);
/* 同上；若 pref_guest 命中的非 rootfs-internal 绑定（guest_len > 1）同时覆盖 host，则优先用该绑定的 guest 前缀，
   后缀仍取自实时 host（rename 安全）。匹配不到或被更具体的 rootfs 覆盖时退回默认逻辑。 */
char *lr_host_to_guest_pref(const lr_pathcfg_t *cfg, const char *host, const char *pref_guest, int *matched);

/* 绑定表里是否存在两个不同的非 rootfs-internal 绑定（guest_len > 1），guest 不同且宿主前缀重叠。 */
int lr_pathcfg_has_host_alias(const lr_pathcfg_t *cfg);
/* 规范视图路径 guest 命中的绑定（与 lr_guest_to_host 同规则）是否为宿主别名绑定之一。 */
int lr_pathcfg_guest_in_host_alias(const lr_pathcfg_t *cfg, const char *guest);

/* 可选回调：解析 /proc/{self,<pid>}/{cwd,fd/<n>}/<subpath> 时查询该目录的客体视图偏好（malloc 返回，调用方 free；fd < 0 表示 cwd）。 */
extern char *(*lr_path_dir_pref)(pid_t pid, int fd);

/* 一条宿主路径是否落在 l2s 记账目录里（前缀匹配；恰好等于目录本身也算）。 */
int lr_in_l2s(const lr_pathcfg_t *cfg, const char *host);

/*
 * guest 绝对路径 → 宿主绝对路径，逐段解析符号链接。
 *
 * 语义：链接目标按 guest 视角解释 —— 相对的接在链接所在目录后面，绝对的
 * 从 guest 根重新翻译（rootfs 里那些指向 /bin/… 的绝对链接靠这一条才对）。
 * nofollow_last = 1 时最后一段不解析（O_NOFOLLOW 的 open、lstat 等）。
 * 最多追 40 层（ELOOP）。malloc，失败返回 NULL。
 */
char *lr_resolve(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest,
                 int nofollow_last);

/*
 * 「这个名字」的宿主路径：跟 lr_resolve 一样照客体语义走，可最后一段要是指进 l2s 仓库的链接（-l 的硬链接、写时复制的共享文件 ——
 * 客体眼里的普通文件），就停在它上面，不跟进仓库里去。tracer 自己要对那个名字动手（-l 的记账、拆开共享的文件）时用它：
 * lr_resolve 给的是仓库里那份内容的路径，不是名字。
 */
char *lr_resolve_name(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int nofollow_last);

/*
 * 跟 lr_resolve 同一套走法，但不翻译：返回规范的 guest 绝对路径（"." ".." 消掉、符号链接按
 * guest 语义追完；nofollow_last 时最后一段不追）。mount / umount / chroot 拿它认「哪个挂载点」——
 * 先翻成宿主路径再翻回来会丢东西（同一个宿主目录可能挂在两个 guest 路径上）。malloc，失败 NULL。
 */
char *lr_canon(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int nofollow_last);

/* 与 lr_canon 相同，但最后一段若是指进 l2s 仓库的链接，停在客体名字上不追进仓库。 */
char *lr_canon_name(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *guest, int nofollow_last);

/*
 * openat2 的 RESOLVE_*：从 base（规范的客体绝对路径，一个目录）起解 path，返回规范的客体绝对路径。
 *   LR_W_NOFOLLOW_LAST  最后一段不追
 *   LR_W_BENEATH        不许走到 base 外面：path 是绝对的、".." 爬过 base、绝对的符号链接、魔术链接 → -EXDEV
 *   LR_W_IN_ROOT        把 base 当根：".." 停在 base 上、绝对路径和绝对的符号链接都从 base 算；魔术链接 → -EXDEV
 *   LR_W_NO_SYMLINKS    路上（含最后一段，除非不追它）有符号链接 → -ELOOP
 * 最后一段是指进 l2s 仓库的链接（-l 的硬链接、写时复制的共享文件，客体眼里是普通文件）时不算符号链接，停在它上面。
 * 失败返回 NULL、*err 填 -errno。不带 BENEATH / IN_ROOT 时绝对的 path 照常从客体的根走。
 */
#define LR_W_NOFOLLOW_LAST 1
#define LR_W_BENEATH 2
#define LR_W_IN_ROOT 4
#define LR_W_NO_SYMLINKS 8
#define LR_W_STOP_AT_L2S 16 /* 只管「最后一段是指进 l2s 仓库的链接就停在它上面」那一条，别的照常 */
char *lr_canon_at(const lr_pathcfg_t *cfg, const lr_pathio_t *io, const char *base, const char *path, int flags, int *err);

/*
 * 接下来的 lr_resolve / lr_canon 是替哪个 tracee 做的（线程号；tracer 每次处理一个系统调用之前设）。
 * 只用在一处：/proc/self/cwd/<名字>、/proc/self/fd/<n>/<名字> 要在 tracer 这边换成那个目录的客体路径（path.c 里那段注释）。
 * 0 = 不知道（单测、还没有 tracee 的时候）：那种路径解不出来，返回 NULL。
 */
void lr_path_set_tracee(pid_t tid);

#include "procfd.h"

#endif

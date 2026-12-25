// 文件级**写时复制**（COW）存储。
//
// 安卓的 /data 是 ext4 / f2fs，没有 reflink、App 也换不了文件系统；App 还建不了硬链接（SELinux，所以才有 -l 的 l2s）。
// 于是在 leanroot 里做**文件级**的写时复制：会话副本里没改过的文件 = 指向一个共享仓库里同一份内容的符号链接；
// 谁要写 / 改属性，先给它拷一份它自己的（「拆开」），再让那个操作落在它自己那份上。guest 眼里它们一直是普通文件。
//
// ── 仓库 ─────────────────────────────────────────────────────────────
// 住在 l2s 仓库里面：`<LEANROOT_L2S_DIR>/.cow/`。这样 App 那一侧已有的「指向 l2s 仓库里一个文件的链接 = 一个普通文件」的认法
// （宿主读写的链接检查、grep / glob 的清单、交接读文件）原样认得它们；guest 里也已经按同一个路径挂着 l2s 仓库（`-b l2s:l2s`）。
// **l2s 自己的记账绕开这个子目录**（`lr_l2s_target_in`）：l2s 删到最后一个链接会连真文件一起删 —— 那会删掉别的副本还在用的内容。
//
// 一份内容一个文件：`<仓库>/<16 位随机十六进制>.<原来的权限（八进制）>`，比如 `9f2c…e1.644`。
//   · **原来的权限记在名字里**（不另外记账）：stat 报回去的就是它；
//   · **真文件一律去掉写位**（0644 → 0444，0755 → 0555）。这是整个设计里最要紧的一条：App 不是 root（-0 只骗 guest），
//     任何没经过「先拆开」的写 —— 漏掉的一条路、io_uring、/proc/self/fd/N 重新打开 —— 内核都回 EACCES，**是报错、不是串改别的副本**。
//
// ── 不记引用数 ───────────────────────────────────────────────────────
// 链接就是真相：删一个共享链接 = 只删链接；没人用的内容由 `lr_cow_gc` 扫链接再删（App 在删会话、归档、删项目之后叫它，根是 App 的整个 `files/`）。
// 所以拆开、删除都不用改账，并发的进程（每条 guest 命令一个 leanroot）不会把一个数记错。
// 清理的两条保命规矩：**扫两遍、两遍都没人指的才删**（扫的时候有人 `mv` 一个链接 / 目录，挪一次只骗得过一遍）；
// **看不全就整个不删**（一个打不开的目录、太深 —— 里面的链接收不到，删了就是丢数据；不删只是多占地方）。
//
// ── 并发 ─────────────────────────────────────────────────────────────
//   · 拆开：先 flock 那份内容（排他）、再看一眼链接还在不在（等锁的时候别人可能已经拆了）—— 两个进程同时拆同一个名字，后到的那个什么都不做。
//     拷好之后用 renameat2(RENAME_EXCHANGE) 换上去、再核对换下来的还是不是那个链接：拷贝期间别人用 rename 盖上去 / 删掉（不拿这把锁）的，
//     换回去、不盖、不复活（2026-11-06，cow.c 的 swap_in）。用不了 RENAME_EXCHANGE 的机器退回普通 rename —— 那里这个窗口照旧在。
//   · 克隆拿 `<仓库>/.gc.lock` 的共享锁、清理拿排他锁：清理扫链接的时候不会有新链接冒出来。
#ifndef LEANROOT_COW_H
#define LEANROOT_COW_H

#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "l2s.h"

typedef struct {
  char *dir; /* <l2s>/.cow（宿主绝对路径） */
  size_t len;
} lr_cow_t;

/* 按 l2s 仓库的路径定共享仓库在哪（不建目录）。失败返回 -1。 */
int lr_cow_init(lr_cow_t *c, const char *l2s_dir);
void lr_cow_free(lr_cow_t *c);

/* target 是不是共享仓库里的一份内容（绝对路径、在 dir 下面一层）。 */
int lr_cow_target_in(const lr_cow_t *c, const char *target);
/* host 是指向共享仓库的链接吗？是就把那份内容的路径写进 tgt、返回 1。/proc 下面的一律不算（那是描述符，不是我们的链接）。 */
int lr_cow_link_of(const lr_cow_t *c, const char *host, char *tgt, size_t tlen);
/* 一份内容原来的权限（名字里那一段）；认不出来就 0644。 */
mode_t lr_cow_mode(const char *tgt);

/* stat 造假：host 是共享链接的话，stat 那份内容、报普通文件 + 原来的权限 + nlink=1，返回 1。 */
int lr_cow_fake_stat(const lr_cow_t *c, const char *host, struct stat *st);

/* 拆开：host 是共享链接的话，拷一份它自己的（原来的权限、时间照旧）盖掉那个链接。
   不是共享链接 → 0（什么都不做）；拆开了 → 0；失败 → -errno（调用方让那条系统调用失败，别写进共享的那份）。 */
int lr_cow_break(const lr_cow_t *c, const char *host);

/* Clone a directory tree into dst, storing regular files in <l2s>/.cow as
   read-only content entries and replacing them with symlinks. Entries whose
   names match skip[0..nskip-1] at the top level are skipped (temporary .cow-*
   files are always skipped). src and <l2s>/.cow must reside on the same filesystem. */
int lr_cow_clone_tree_skip(const lr_cow_t *c, const char *src, const char *dst,
                           const char *const *skip, int nskip);
int lr_cow_clone_tree(const lr_cow_t *c, const char *src, const char *dst);

typedef struct {
  long linked;     /* dst 里的普通文件被换成了共享链接 */
  long relinked;   /* dst 里原本指着仓库别处的链接，改指到了 ref 那一份 */
  long adopted;    /* ref 里的普通文件顺手收进了仓库 */
  long skipped;    /* 跳过（已经指同一份、内容/大小/权限不等、带 user.* 扩展属性、并发被改、小于 min_size 等） */
  long long saved; /* 本次被换掉的普通文件逻辑大小之和（立即可省的字节；relinked 不计入） */
  int stopped;     /* 收到 SIGTERM / SIGINT 在文件边界停下 */
} lr_cow_dedup_stats_t;

/* 事后去重：把 dst 里与 ref 完全一致（权限、大小、内容都相同，且没有 user.* 扩展属性）的普通文件换成指向共享仓库的链接。
   ref 里的普通文件会先收进仓库（ref 也换成链接）；ref 已经是共享链接的直接复用。
   大小小于 min_size 的普通文件跳过；名字匹配 skip[0..nskip-1] 的目录或文件跳过。
   ref 和 dst 是同一个目录时什么都不做直接成功。成功 0，失败 -errno（部分已经换成的链接照样完整有效）。 */
int lr_cow_dedup_tree(const lr_cow_t *c, const char *ref, const char *dst, off_t min_size, const char *const *skip, int nskip, lr_cow_dedup_stats_t *stats);

/* 清理：扫 roots 下面所有指向仓库的链接（两遍），两遍都没人用的内容删掉。*removed 报删了几份。成功 0；
   有一个 root 或者下面的一个目录看不了、太深 → -errno、一份都不删。 */
int lr_cow_gc(const lr_cow_t *c, const char *const *roots, int nroots, long *removed);

/* 同 lr_cow_gc，但当 l2s 不为 NULL 时在同一次两遍扫描里顺带回收没有符号链接指向的
   <l2s->l2s>/.l2s.* 孤儿文件以及 <l2s->meta>/.l2s.*.count 残留计数文件。 */
int lr_cow_gc_l2s(const lr_cow_t *c, const lr_l2s_t *l2s, const char *const *roots, int nroots, long *removed_cow, long *removed_l2s);

/* `leanroot --cow-clone SRC DST` / `--cow-break PATH…` / `--cow-gc [--l2s] ROOT…` / `--cow-dedup [--min-size N] [--skip NAME]... REF DST`：
   App 在宿主上直接跑这几个（不起 guest）。仓库按 LEANROOT_L2S_DIR（没给就 LEANROOT_TMP_DIR/.l2s，跟 tracer 一样）。返回进程退出码。 */
int lr_cow_main(int argc, char **argv);

#endif

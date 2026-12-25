// `-l`（link2symlink）的记账：把 guest 的硬链接换成指向 l2s 目录的符号链接，
// stat 再报回「普通文件、nlink=N」。
//
// 机制（docs/ARCHITECTURE.md / docs/ARCHITECTURE.md 第四节，从头写）：
//   link(old, new) 拆三步：真文件 rename 进 LEANROOT_L2S_DIR（唯一名字），
//   old、new 各放一个指向它的符号链接；旁证文件记链接数。
//   符号链接内容写**宿主绝对路径** —— l2s 目录按同一个绝对路径绑进 guest
//   （CLI options 的 ★★★ 注释），两边同名才解得开。
//
// 布局：
//   <l2s>/.l2s.<basename>.<n>              真文件（rename 进来的）
//   <meta>/.l2s.<basename>.<n>.count       十进制链接数（meta 目录在
//      LEANROOT_TMP_DIR 下，不进 guest —— 它不挂进去）
#ifndef LEANROOT_L2S_H
#define LEANROOT_L2S_H

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

typedef struct {
  char *l2s; /* LEANROOT_L2S_DIR（宿主绝对路径，指针归 tracer 管） */
  char *meta; /* 记账目录（宿主绝对路径，不进 guest；指针归 tracer 管） */
} lr_l2s_t;

/*
 * 做一条「新硬链接」：old_host → new_host（都是宿主绝对路径，最后一段不追）。
 * follow_old：linkat 的 AT_SYMLINK_FOLLOW。
 *
 * 接管的情况（*handled=1，返回 0 或 -errno）：
 *   · old 是普通文件（rename 进 l2s + 两个符号链接）
 *   · old 是已经指向 l2s 的链接（new 也指过去，计数 +1）
 * 不接管（*handled=0，调用方走内核正常路径）：
 *   · old 不存在、old 是目录、old 是不指向 l2s 的符号链接
 */
int lr_l2s_make_link(const lr_l2s_t *s, const char *old_host, const char *new_host,
                     int follow_old, int *handled);

/*
 * linkat(…, AT_SYMLINK_FOLLOW) 的旧路径是「一个开着的描述符」（/proc/…/fd/N）时用。
 *
 * 这是 open(2) 手册 O_TMPFILE 那一段写的用法：先开一个没有名字的文件，写完再
 * linkat("/proc/self/fd/N", …, AT_SYMLINK_FOLLOW) 给它起名字。apk-tools 3 写索引缓存、
 * 包数据库都这么做 —— 而安卓的 App 建不了硬链接（SELinux 回 EACCES），这一步交给
 * 内核必挂（如安卓 App 上 `apk add` 报 `updating and opening …: Permission denied`）。
 *
 * fd_host：tracer 这边打得开的那条 /proc/<pid>/fd/<n>（self / thread-self 已经换成 tracee 的号）。
 *   · 描述符指的是普通文件、已经没有名字（st_nlink == 0：O_TMPFILE 建的，或者开着时被删了）：
 *     把内容复制成 new_host 这个新文件（O_EXCL，权限位照原样）→ *handled=1。
 *     跟内核的差别：新名字是一份拷贝，不是同一个 inode —— 之后再往那个描述符里写，新名字
 *     看不到（apk 是写完、刷完才 linkat 的）；开着时被删的普通文件内核报 ENOENT，这里照样起名字。
 *   · 还有名字（st_nlink > 0）：等于给那个文件多起一个名字 —— 照它现在的宿主路径走
 *     lr_l2s_make_link；它本身就是 l2s 里的真文件时，new 也指过去、计数 +1。
 *   · 打不开、不是普通文件：*handled=0（交给内核，报它该报的）。
 */
int lr_l2s_link_fd(const lr_l2s_t *s, const char *fd_host, const char *new_host, int *handled);

/*
 * unlink 一个 l2s 链接：计数 -1；归零时连真文件和旁证一起删。
 * 不是 l2s 链接时 *handled=0（内核照常）。
 */
int lr_l2s_unlink(const lr_l2s_t *s, const char *host, int *handled);

/*
 * host 是不是 l2s 链接。是的话 *st 填**真文件**的 stat（inode、设备、大小、块数、时间、权限位都是它的 ——
 * 几个名字报出来是同一个文件，跟真硬链接一样），st_mode 的类型位是普通文件、st_nlink 是记账数，返回 1。
 * 不是返回 0（stat 出口照内核原样）。
 *
 * 原来只改 mode 和 nlink，别的字段留着符号链接自己的：lstat 报的大小是链接目标路径的长度（17 之类）、
 * 两个名字两个 inode —— tar 按 lstat 的大小读、读不够就 `short read`；git 本地克隆核 inode。
 */
int lr_l2s_fake_stat(const lr_l2s_t *s, const char *host, struct stat *st);
/* 同上，只给真文件的宿主路径和记账数（statx 出口用：按 guest 要的 mask 再问内核一遍）。 */
int lr_l2s_lookup(const lr_l2s_t *s, const char *host, char *tgt, size_t tlen, uint64_t *nlink);

/* readlink 出来的 target 在不在 l2s 目录里（getdents 的 d_type 用）。 */
int lr_l2s_target_in(const lr_l2s_t *s, const char *target);

/*
 * rename 覆盖了一个 l2s 链接：target 的记账数 -1（内核已经删掉那个链接）；
 * 归零时收真文件和旁证。**不动任何路径**（旧链接内核删了、新文件内核放了）。
 */
int lr_l2s_drop_target(const lr_l2s_t *s, const char *target);

/* 拿 / 放 l2s 记账锁（<meta>/.lock，排他 flock）；cow gc 清理 l2s 孤儿时与它协调。 */
int lr_l2s_lock(const lr_l2s_t *s);
void lr_l2s_unlock(int fd);

#endif

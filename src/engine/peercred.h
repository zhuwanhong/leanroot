/* Unix socket 的「对方是谁」（SO_PEERCRED / SO_PEERGROUPS）。
 *
 * 内核记的是**那一刻**的身份：socketpair 建的那一刻、listen 的那一刻（监听的 socket 自己报它；connect 上来的那一头报它）、
 * connect 的那一刻（accept 出来的那一头报它）—— 之后谁换了身份、退出了都不变。宿主内核记下的身份是 App 那一个 uid，号倒是对的
 * （那一刻那个进程的线程组号）；假身份只有 tracer 知道，所以在那几条的出口自己拍快照：
 *   · 按 socket 的 inode：socketpair 的两头、监听的（直接就是答案）；connect 的那一头（只记「我是连别人的」）；
 *   · 按线程组号：它最近一次 listen、最近一次 connect 时的身份。
 * 问的时候宿主报的号 + 问的那个 socket 的 inode：inode 记着答案的照答；记着「连别人的」→ 那个号最近一次 listen 的；
 * 都没有（accept 出来的）→ 那个号最近一次 connect 的。还不一样的：同一个进程换着身份连了同一个监听的好几次、对面问早的那个 —— 报最近那次的。
 *：再按名字（宿主上那个监听的 socket 的名字：路径、抽象名字）记 —— listen 的那一刻记监听的那个的身份；connect 的出口（getpeername 拿到监听的名字）
 * 把连的那一刻的身份排进那个名字的队里，连的那一头直接记上监听的那个的；accept 的出口（getsockname 是同一个名字）从队头取一个记在接出来的那个 inode 上 ——
 * 内核的 accept 队列就是先进先出。拿不到名字的（宿主没有 pidfd_getfd）照上面的老办法。 */
#ifndef LR_PEERCRED_H
#define LR_PEERCRED_H

#include <stdint.h>
#include <sys/types.h>

#include "leanroot/core/creds.h"

typedef struct {
  uint32_t kuid, kgid; /* 有效 uid / gid（最外面那一层的） */
  uint32_t ngroups;
  uint32_t *groups; /* 附加组（最外面那一层的）；ngroups == 0 时可以是 NULL */
} lr_pcsnap_t;

void lr_pc_listen(pid_t tg, unsigned long ino, const lr_creds_t *c);                         /* listen 成功了 */
void lr_pc_pair(unsigned long ino0, unsigned long ino1, const lr_creds_t *c);                /* socketpair(AF_UNIX) 成功了 */
void lr_pc_connect(pid_t tg, unsigned long ino, const lr_creds_t *c);                        /* Unix 地址的 connect 成功了 */
void lr_pc_listen_named(const char *name, int len, const lr_creds_t *c);                    /* listen 成功了：监听的那个的宿主名字（sun_path 那几个字节） */
void lr_pc_connect_named(unsigned long ino, const lr_creds_t *c, const char *name, int len);  /* connect 成功了：连的那个监听的名字 */
void lr_pc_accepted(unsigned long ino, const char *name, int len);                           /* accept 出来一个：它的名字（就是监听的那个的） */
const lr_pcsnap_t *lr_pc_find(pid_t peer_tg, unsigned long ino);                            /* 宿主报的对方的号、问的那个 socket 的 inode；NULL = 不知道 */
void lr_pc_forget(pid_t tg);                                                                 /* 这个号给了一个新进程（以前那个的记录作废） */

#endif

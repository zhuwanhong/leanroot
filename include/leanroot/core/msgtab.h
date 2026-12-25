#ifndef LEANROOT_CORE_MSGTAB_H
#define LEANROOT_CORE_MSGTAB_H

/*
 * System V 消息队列的规矩（msgget / msgsnd / msgrcv / msgctl；2026-11-19）。跟 semtab.h 是一对：为什么要、宿主中立、
 * 「等」怎么分工，都在那份的文件头里。这里只说消息队列自己的：
 *
 *   · 一条消息 = 类型（> 0）+ 一段字节，表里存着一份（调用方 lr_msg_new 出来、读进正文、交给 lr_msg_snd）；
 *   · msgsnd 队列满了（字节数超过 msg_qbytes）就排队；msgrcv 没有要的那种就排队；
 *   · 来了一条消息、正好有人等着要它：不进队列，直接交到那个人的 waiter 上（got；内核的 pipelined_send）。
 *     那个人的缓冲装不下又没给 MSG_NOERROR：它得 E2BIG，消息接着找下一个人；
 *   · 收走一条腾出了地方：排着的发送方里放得下的，表替它把消息放进去（内核是叫醒它自己再试，结果一样）；
 *   · 挑哪一条照 msgrcv(2)：msgtyp 0 = 第一条；> 0 = 第一条那个类型的（MSG_EXCEPT：第一条不是那个类型的）；
 *     < 0 = 类型不超过 |msgtyp| 的里面类型最小的那条；MSG_COPY = 第 msgtyp 条的一份拷贝，不取走。
 *
 * 跟 Linux 还不一样的：IPC_SET 收紧权限之后，已经排着的接收方不重新查权限（内核把它们叫起来重查）。
 */

#include <stddef.h>
#include <stdint.h>

#include "creds.h"
#include "ipcperm.h"

#define LR_MSGMNI 32000    /* 最多几个队列（Linux 默认） */
#define LR_MSGMAX 8192     /* 一条消息最长 */
#define LR_MSGMNB 16384    /* 一个队列默认装多少字节 */
#define LR_MSQDS_SIZE 120  /* struct msqid64_ds（asm-generic 64 位：aarch64、x86_64 同一个布局） */
#define LR_MSGINFO_SIZE 32 /* struct msginfo：七个 int + 一个 unsigned short */

#define LR_MSG_NOERROR 010000
#define LR_MSG_EXCEPT 020000
#define LR_MSG_COPY 040000
/* msgctl 的命令（include/uapi/linux/msg.h） */
#define LR_MSG_STAT 11
#define LR_MSG_INFO 12
#define LR_MSG_STAT_ANY 13

typedef struct lr_msg {
  struct lr_msg *next;
  int64_t type;
  uint32_t size;
  uint8_t text[];
} lr_msg_t;

struct lr_msq;

/* 排着队的一个人（发的或者收的）。调用方的 */
typedef struct lr_msg_waiter {
  struct lr_msg_waiter *next, *prev;
  struct lr_msq *q; /* 排在哪个队列上；NULL = 没排着 */
  int is_send;
  int done;         /* 有结果了：result 是 0 或 -errno */
  long result;
  int32_t pid;
  lr_msg_t *msg;    /* 发：等着放进去的那条（放进去了就是 NULL —— 归表了；出错 / 不等了的话还在这儿，调用方自己放） */
  int64_t type;     /* 收：要哪种（已经照 mode 换算过） */
  int mode;
  uint64_t maxsize; /* 收：缓冲多大（给了 MSG_NOERROR 的是无穷大） */
  lr_msg_t *got;    /* 收：交到手上的那条（result == 0 时；归调用方了，拷出去之后 free） */
  void *ctx;
} lr_msg_waiter_t;

typedef struct lr_msq {
  lr_ipc_perm_t perm;
  int64_t stime, rtime, ctime;
  uint64_t cbytes, qnum, qbytes;
  int32_t lspid, lrpid;
  lr_msg_t *head, *tail;
  lr_msg_waiter_t *rq_head, *rq_tail; /* 等着收的 */
  lr_msg_waiter_t *sq_head, *sq_tail; /* 等着发的 */
} lr_msq_t;

typedef struct lr_msg_tab {
  lr_msq_t **q;
  uint16_t *seq;
  int cap, used;
  uint64_t hdrs, bytes; /* 全部队列里一共几条、多少字节（MSG_INFO） */
  void (*wake)(lr_msg_waiter_t *w, void *ctx);
  void *ctx;
  const struct lr_userns *owner; /* 这张表（这个 IPC 命名空间）归哪一层用户命名空间：NULL = 最外面那一层（init 之后调用方设） */
} lr_msg_tab_t;

void lr_msg_tab_init(lr_msg_tab_t *t, void (*wake)(lr_msg_waiter_t *, void *), void *ctx);
void lr_msg_tab_free(lr_msg_tab_t *t);
lr_msq_t *lr_msg_find(lr_msg_tab_t *t, int id, int *slot);

/* 一条空消息（正文 size 字节，调用方填）；内存不够 NULL */
lr_msg_t *lr_msg_new(int64_t type, uint32_t size);

long lr_msg_get(lr_msg_tab_t *t, const lr_creds_t *c, int32_t key, int flg, int64_t now);

/* msgsnd 读正文之前先查的那几样（内核的先后：长度、id、类型 —— 都是 EINVAL —— 然后才去拷正文）。回 0 或 -EINVAL */
long lr_msg_snd_check(int id, uint64_t size, int64_t type);
/* msgsnd。回 0（消息归表了）、-errno（消息还是调用方的）、LR_IPC_BLOCKED（w 排上了队，消息挂在 w->msg 上） */
long lr_msg_snd(lr_msg_tab_t *t, const lr_creds_t *c, int32_t pid, int id, lr_msg_t *msg, int flg, int64_t now, lr_msg_waiter_t *w);
/* msgrcv。回 0 并给出 *out（归调用方：拷出去、free）、-errno、LR_IPC_BLOCKED（w 排上了队）。
   拷给客体多少字节：min(bufsz, 消息长度) —— 装不下又没给 MSG_NOERROR 的这里已经回 E2BIG 了 */
long lr_msg_rcv(lr_msg_tab_t *t, const lr_creds_t *c, int32_t pid, int id, uint64_t bufsz, int64_t type, int flg, int64_t now,
                lr_msg_waiter_t *w, lr_msg_t **out);
void lr_msg_cancel(lr_msg_waiter_t *w);

/* /proc/sysvipc/msg 的内容（内核 ipc/msg.c 的格式）。malloc 的；内存不够 NULL */
char *lr_msg_proc_text(const lr_msg_tab_t *t);

/* msgctl 要从客体读进来多少字节（IPC_SET：一整个 msqid64_ds；别的 0） */
size_t lr_msg_ctl_in(int cmd);
/* msgctl。io 至少 LR_MSQDS_SIZE 字节；io_ok = 0：要读的没读进来。*out：要写回多少。回系统调用的返回值或 -errno */
long lr_msg_ctl(lr_msg_tab_t *t, const lr_creds_t *c, int id, int cmd, uint8_t *io, int io_ok, size_t *out, int64_t now);

#endif

#ifndef LEANROOT_CORE_IPCPERM_H
#define LEANROOT_CORE_IPCPERM_H

/*
 * System V IPC 三样（共享内存、信号量、消息队列）共用的那一小块：权限那几格、struct ipc64_perm 的布局、id 怎么拼。
 * 信号量（semtab.c）和消息队列（msgtab.c）用这里的；共享内存（shmtab.c）写得早、自己带了一份一样的，没去动它。
 * 规矩照内核 ipc/util.c（ipcperms、ipc_update_perm）。纯逻辑，宿主中立核心层（见 shmtab.h 文件头）。
 */

#include <stdint.h>
#include <string.h>

#include "creds.h"

#define LR_IPC_SEQ_SHIFT 15 /* id = 序号 << 15 | 槽号（Linux 的 IPCMNI_SHIFT） */
#define LR_IPC_PERM_SIZE 48 /* struct ipc64_perm（aarch64、x86_64 同一个布局） */
#define LR_IPC_NOWAIT 04000
#define LR_IPC_BLOCKED 1    /* semop / msgsnd / msgrcv：现在做不了、已经排上队（等的人记在调用方给的那个 waiter 里） */

/* 记下的号（shm_cpid / shm_lpid、semctl GETPID、msg_lspid / msg_lrpid、/proc/sysvipc 那几列）报出去之前照「读的那个」所在的 pid 命名空间翻
   （内核 pid_vnr：看不见的 0）。表里记的是平台的号（leanroot：宿主的线程组号；其他宿主：它的全局号），平台在调表之前设好；
   NULL = 原样（不在别的 pid 命名空间里）。定义在 shmtab.c */
extern int32_t (*lr_ipc_pid_view)(int32_t pid);
static inline int32_t lr_ipc_pid_out(int32_t pid) { return pid > 0 && lr_ipc_pid_view ? lr_ipc_pid_view(pid) : pid; }

typedef struct lr_ipc_perm {
  int32_t key;
  uint32_t uid, gid, cuid, cgid, mode; /* mode：低 9 位权限 */
  uint16_t seq;
} lr_ipc_perm_t;

static inline int lr_ipc_in_groups(const lr_creds_t *c, uint32_t g) {
  if (c->gid.e == g) return 1;
  for (uint32_t i = 0; i < c->ngroups; i++)
    if (c->groups[i] == g) return 1;
  return 0;
}

/* ipcperms：want 是三位（4 读、2 写）；属主 / 创建者看高三位、同组看中间三位、别人看低三位；在这个 IPC 命名空间归的那一层
   （owner：表的 owner，NULL = 最外面那一层）有 CAP_IPC_OWNER 的不受限 */
static inline int lr_ipc_may(const lr_creds_t *c, const struct lr_userns *owner, const lr_ipc_perm_t *p, int want) {
  if (lr_creds_ns_capable(c, owner, LR_CAP_IPC_OWNER)) return 1;
  int granted = (c->uid.e == p->uid || c->uid.e == p->cuid)                        ? (int)(p->mode >> 6)
                : (lr_ipc_in_groups(c, p->gid) || lr_ipc_in_groups(c, p->cgid)) ? (int)(p->mode >> 3)
                                                                                 : (int)p->mode;
  return (want & ~granted & 7) == 0;
}

/* *get 找到已有的那一个时要的权限：flg 低 9 位三组的并（ipcperms 的 requested_mode） */
static inline int lr_ipc_want_of_flg(int flg) { return ((flg >> 6) | (flg >> 3) | flg) & 7; }

/* IPC_SET / IPC_RMID：属主、创建者、在那一层有 CAP_SYS_ADMIN 的（内核 ipcctl_obtain_check） */
static inline int lr_ipc_owner(const lr_creds_t *c, const struct lr_userns *owner, const lr_ipc_perm_t *p) {
  return lr_creds_ns_capable(c, owner, LR_CAP_SYS_ADMIN) || c->uid.e == p->uid || c->uid.e == p->cuid;
}

/* 写出 struct ipc64_perm（o 那 48 字节调用方已经清零） */
static inline void lr_ipc_put_perm(uint8_t *o, const lr_ipc_perm_t *p) {
  memcpy(o + 0, &p->key, 4);
  memcpy(o + 4, &p->uid, 4);
  memcpy(o + 8, &p->gid, 4);
  memcpy(o + 12, &p->cuid, 4);
  memcpy(o + 16, &p->cgid, 4);
  memcpy(o + 20, &p->mode, 4);
  memcpy(o + 24, &p->seq, 2);
}

/* IPC_SET：只改 uid、gid、权限低 9 位（ipc_update_perm） */
static inline void lr_ipc_set_perm(lr_ipc_perm_t *p, const uint8_t *io) {
  uint32_t uid, gid, mode;
  memcpy(&uid, io + 4, 4);
  memcpy(&gid, io + 8, 4);
  memcpy(&mode, io + 20, 4);
  p->uid = uid;
  p->gid = gid;
  p->mode = (p->mode & ~0777u) | (mode & 0777u);
}

static inline int lr_ipc_id(uint16_t seq, int slot) { return (int)seq << LR_IPC_SEQ_SHIFT | slot; }
static inline int lr_ipc_slot_of(int id) { return id & ((1 << LR_IPC_SEQ_SHIFT) - 1); }
static inline int lr_ipc_seq_of(int id) { return id >> LR_IPC_SEQ_SHIFT; }

#endif

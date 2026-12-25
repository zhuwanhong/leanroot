/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef LEANROOT_IPCD_H
#define LEANROOT_IPCD_H

/* Cross-session System V IPC (SHM/SEM/MSG) and initial UTS namespace sidecar
 * daemon and client protocol. */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "leanroot/core/creds.h"
#include "leanroot/core/msgtab.h"
#include "leanroot/core/semtab.h"
#include "leanroot/core/shmtab.h"

#define LR_IPCD_MAGIC 0x4c524950u /* "LRIP" */
#define LR_IPCD_MAX_PAYLOAD (4u * 1024u * 1024u)
#define LR_IPCD_UTS_LEN 64

enum lr_ipcd_op {
  LR_IPCD_REPLY = 0,
  LR_IPCD_EVT_WAKE = 1,

  LR_IPCD_SHM_GET = 10,
  LR_IPCD_SHM_AT_CHECK = 11,
  LR_IPCD_SHM_ATTACH = 12,
  LR_IPCD_SHM_FORK = 13,
  LR_IPCD_SHM_DETACH = 14,
  LR_IPCD_SHM_CTL = 15,
  LR_IPCD_SHM_PROC = 16,

  LR_IPCD_SEM_GET = 20,
  LR_IPCD_SEM_OP = 21,
  LR_IPCD_SEM_CANCEL = 22,
  LR_IPCD_SEM_CTL = 23,
  LR_IPCD_SEM_UNDO_NEW = 24,
  LR_IPCD_SEM_UNDO_FREE = 25,
  LR_IPCD_SEM_PROC = 26,

  LR_IPCD_MSG_GET = 30,
  LR_IPCD_MSG_SND = 31,
  LR_IPCD_MSG_RCV = 32,
  LR_IPCD_MSG_CANCEL = 33,
  LR_IPCD_MSG_CTL = 34,
  LR_IPCD_MSG_PROC = 35,

  LR_IPCD_UTS_GET = 40,
  LR_IPCD_UTS_SET = 41,
};

typedef struct lr_ipcd_hdr {
  uint32_t magic;
  uint32_t op;
  uint32_t len;
  uint32_t seq;
} lr_ipcd_hdr_t;

typedef struct lr_ipcd_cred {
  uint32_t uid_r, uid_e, uid_s, uid_fs;
  uint32_t gid_r, gid_e, gid_s, gid_fs;
  uint32_t ngroups;
  uint32_t groups[64];
  uint64_t cap_eff, cap_prm, cap_inh, cap_bnd, cap_amb;
  uint32_t nnp;
  uint32_t pad;
} lr_ipcd_cred_t;

typedef struct lr_ipcd_wake {
  uint64_t wait_id;
  int64_t rc;
  int64_t msg_type;
  uint32_t data_len;
  const uint8_t *data;
} lr_ipcd_wake_t;

typedef void (*lr_ipcd_wake_fn)(const lr_ipcd_wake_t *wake, void *ctx);

typedef struct lr_ipcd_client lr_ipcd_client_t;

/* Daemon entry points. */
int lr_ipcd_serve(const char *sock_path, const char *shm_dir, int ready_fd);
int lr_ipcd_main(int argc, char **argv);

/* Client connection management. */
lr_ipcd_client_t *lr_ipcd_connect(const char *sock_path, int *out_err);
void lr_ipcd_close(lr_ipcd_client_t *c);
int lr_ipcd_fd(const lr_ipcd_client_t *c);
int lr_ipcd_set_async(lr_ipcd_client_t *c, int on);
int lr_ipcd_poll(lr_ipcd_client_t *c, lr_ipcd_wake_fn cb, void *ctx);

/* System V shared memory RPCs. */
long lr_ipcd_shm_get(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int32_t key, uint64_t size, int flg);
long lr_ipcd_shm_at_check(lr_ipcd_client_t *c, const lr_creds_t *cred, int id,
                          int flg, uint64_t *addr, uint64_t *len,
                          char *path_out, size_t path_cap);
long lr_ipcd_shm_attach(lr_ipcd_client_t *c, int id, int32_t pid,
                        uint64_t *out_att_id);
long lr_ipcd_shm_fork(lr_ipcd_client_t *c, uint64_t parent_att_id,
                      uint64_t *out_att_id);
long lr_ipcd_shm_detach(lr_ipcd_client_t *c, uint64_t att_id, int32_t pid);
long lr_ipcd_shm_ctl(lr_ipcd_client_t *c, const lr_creds_t *cred, int id,
                     int cmd, uint8_t io[LR_SHMDS_SIZE], size_t *out);
char *lr_ipcd_shm_proc(lr_ipcd_client_t *c);

/* System V semaphore RPCs. */
long lr_ipcd_sem_get(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t key,
                     int nsems, int flg);
long lr_ipcd_sem_op(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                    uint64_t undo_id, int id, const lr_sembuf_t *ops,
                    uint32_t nops, uint64_t *out_wait_id);
long lr_ipcd_sem_cancel(lr_ipcd_client_t *c, uint64_t wait_id);
long lr_ipcd_sem_ctl(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int id, int semnum, int cmd, unsigned long arg,
                     uint8_t *io, size_t io_in_len, int io_ok,
                     size_t *out_len);
long lr_ipcd_sem_undo_new(lr_ipcd_client_t *c, uint64_t *out_undo_id);
long lr_ipcd_sem_undo_free(lr_ipcd_client_t *c, uint64_t undo_id, int32_t pid);
char *lr_ipcd_sem_proc(lr_ipcd_client_t *c);

/* System V message queue RPCs. */
long lr_ipcd_msg_get(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t key,
                     int flg);
long lr_ipcd_msg_snd(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int id, int64_t type, const uint8_t *data, uint32_t size,
                     int flg, uint64_t *out_wait_id);
long lr_ipcd_msg_rcv(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int id, uint64_t bufsz, int64_t type, int flg,
                     uint64_t *out_wait_id, lr_msg_t **out_msg);
long lr_ipcd_msg_cancel(lr_ipcd_client_t *c, uint64_t wait_id);
long lr_ipcd_msg_ctl(lr_ipcd_client_t *c, const lr_creds_t *cred, int id,
                     int cmd, uint8_t io[LR_MSQDS_SIZE], int io_ok,
                     size_t *out_len);
char *lr_ipcd_msg_proc(lr_ipcd_client_t *c);

/* Initial UTS namespace RPCs. */
long lr_ipcd_uts_get(lr_ipcd_client_t *c, char nodename[LR_IPCD_UTS_LEN + 1],
                     char domainname[LR_IPCD_UTS_LEN + 1]);
long lr_ipcd_uts_set(lr_ipcd_client_t *c, const lr_creds_t *cred, int domain,
                     const char *name, size_t len);

#endif

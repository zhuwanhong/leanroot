/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _GNU_SOURCE
#include "ipcd.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#ifndef O_ASYNC
#ifdef FASYNC
#define O_ASYNC FASYNC
#else
#define O_ASYNC 020000
#endif
#endif
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"

/* ── Wire helpers ────────────────────────────────────────────────────────── */

static int64_t now_s(void) { return (int64_t)time(NULL); }

static int write_all(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  while (n > 0) {
    ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (w == 0) return -1;
    p += (size_t)w;
    n -= (size_t)w;
  }
  return 0;
}

static int read_all(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  while (n > 0) {
    ssize_t r = recv(fd, p, n, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) return -1;
    p += (size_t)r;
    n -= (size_t)r;
  }
  return 0;
}

static int send_frame(int fd, uint32_t op, uint32_t seq, const void *payload,
                      uint32_t len) {
  lr_ipcd_hdr_t h = { LR_IPCD_MAGIC, op, len, seq };
  if (write_all(fd, &h, sizeof h) != 0) return -1;
  if (len > 0 && write_all(fd, payload, len) != 0) return -1;
  return 0;
}

static int send_frame_2(int fd, uint32_t op, uint32_t seq, const void *p1,
                        uint32_t l1, const void *p2, uint32_t l2) {
  lr_ipcd_hdr_t h = { LR_IPCD_MAGIC, op, l1 + l2, seq };
  if (write_all(fd, &h, sizeof h) != 0) return -1;
  if (l1 > 0 && write_all(fd, p1, l1) != 0) return -1;
  if (l2 > 0 && write_all(fd, p2, l2) != 0) return -1;
  return 0;
}

static int recv_frame(int fd, lr_ipcd_hdr_t *hdr, uint8_t **out_buf) {
  *out_buf = NULL;
  if (read_all(fd, hdr, sizeof *hdr) != 0) return -1;
  if (hdr->magic != LR_IPCD_MAGIC || hdr->len > LR_IPCD_MAX_PAYLOAD) return -1;
  if (hdr->len == 0) return 0;
  uint8_t *b = malloc(hdr->len);
  if (!b) return -1;
  if (read_all(fd, b, hdr->len) != 0) {
    free(b);
    return -1;
  }
  *out_buf = b;
  return 0;
}

static void cred_pack(const lr_creds_t *src, lr_ipcd_cred_t *dst) {
  memset(dst, 0, sizeof *dst);
  if (!src) return;
  dst->uid_r = src->uid.r;
  dst->uid_e = src->uid.e;
  dst->uid_s = src->uid.s;
  dst->uid_fs = src->uid.fs;
  dst->gid_r = src->gid.r;
  dst->gid_e = src->gid.e;
  dst->gid_s = src->gid.s;
  dst->gid_fs = src->gid.fs;
  uint32_t ng = src->ngroups;
  if (ng > 64) ng = 64;
  dst->ngroups = ng;
  for (uint32_t i = 0; i < ng; i++) dst->groups[i] = src->groups[i];
  dst->cap_eff = src->cap_eff;
  dst->cap_prm = src->cap_prm;
  dst->cap_inh = src->cap_inh;
  dst->cap_bnd = src->cap_bnd;
  dst->cap_amb = src->cap_amb;
  dst->nnp = src->nnp;
}

static void cred_unpack(const lr_ipcd_cred_t *src, lr_creds_t *dst,
                        uint32_t groups_buf[64]) {
  memset(dst, 0, sizeof *dst);
  dst->uid.r = src->uid_r;
  dst->uid.e = src->uid_e;
  dst->uid.s = src->uid_s;
  dst->uid.fs = src->uid_fs;
  dst->gid.r = src->gid_r;
  dst->gid.e = src->gid_e;
  dst->gid.s = src->gid_s;
  dst->gid.fs = src->gid_fs;
  uint32_t ng = src->ngroups > 64 ? 64 : src->ngroups;
  dst->ngroups = ng;
  for (uint32_t i = 0; i < ng; i++) groups_buf[i] = src->groups[i];
  dst->groups = ng ? groups_buf : NULL;
  dst->cap_eff = src->cap_eff;
  dst->cap_prm = src->cap_prm;
  dst->cap_inh = src->cap_inh;
  dst->cap_bnd = src->cap_bnd;
  dst->cap_amb = src->cap_amb;
  dst->nnp = (uint8_t)src->nnp;
}

typedef struct wake_wire {
  uint64_t wait_id;
  int64_t rc;
  int64_t msg_type;
  uint32_t data_len;
  uint32_t pad;
} wake_wire_t;

/* ── Daemon implementation ───────────────────────────────────────────────── */

static volatile sig_atomic_t g_ipcd_stop = 0;

static void on_term(int sig) {
  (void)sig;
  g_ipcd_stop = 1;
}

typedef struct srv_shm_att {
  uint64_t att_id;
  int client_fd;
  int shm_id;
} srv_shm_att_t;

typedef struct srv_undo {
  uint64_t undo_id;
  int client_fd;
  int32_t pid;
  lr_sem_undos_t *undos;
} srv_undo_t;

typedef struct srv_waiter {
  struct srv_waiter *next;
  uint64_t wait_id;
  int client_fd;
  int is_msg;
  lr_sem_waiter_t sw;
  lr_sembuf_t *ops;
  lr_msg_waiter_t mw;
} srv_waiter_t;

typedef struct ipcd_srv {
  char *shm_dir;
  unsigned shm_serial;
  lr_shm_tab_t shm;
  lr_sem_tab_t sem;
  lr_msg_tab_t msg;
  char nodename[LR_IPCD_UTS_LEN + 1];
  char domainname[LR_IPCD_UTS_LEN + 1];
  uint64_t next_att_id;
  uint64_t next_undo_id;
  uint64_t next_wait_id;
  srv_shm_att_t *atts;
  size_t natts, cap_atts;
  srv_undo_t *undos;
  size_t nundos, cap_undos;
  srv_waiter_t *waiters;
} ipcd_srv_t;

static void *srv_shm_make(uint64_t size, void *ctx) {
  ipcd_srv_t *s = (ipcd_srv_t *)ctx;
  char path[4096];
  if ((size_t)snprintf(path, sizeof path, "%s/%u", s->shm_dir, s->shm_serial++) >= sizeof path)
    return NULL;
  int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) return NULL;
  if (ftruncate(fd, (off_t)size) != 0) {
    close(fd);
    unlink(path);
    return NULL;
  }
  close(fd);
  return strdup(path);
}

static void srv_shm_drop(void *backing, void *ctx) {
  (void)ctx;
  char *path = (char *)backing;
  if (!path) return;
  unlink(path);
  free(path);
}

static void waiter_unlink_free(ipcd_srv_t *s, srv_waiter_t *w) {
  for (srv_waiter_t **pp = &s->waiters; *pp; pp = &(*pp)->next) {
    if (*pp == w) {
      *pp = w->next;
      break;
    }
  }
  if (w->is_msg) {
    lr_msg_cancel(&w->mw);
    free(w->mw.msg);
    free(w->mw.got);
  } else {
    lr_sem_cancel(&w->sw);
    free(w->ops);
  }
  free(w);
}

static void srv_sem_wake(lr_sem_waiter_t *sw, void *ctx) {
  ipcd_srv_t *s = (ipcd_srv_t *)ctx;
  srv_waiter_t *w = (srv_waiter_t *)sw->ctx;
  if (!w) return;
  wake_wire_t ww = { w->wait_id, (int64_t)sw->result, 0, 0, 0 };
  (void)send_frame(w->client_fd, LR_IPCD_EVT_WAKE, 0, &ww, sizeof ww);
  waiter_unlink_free(s, w);
}

static void srv_msg_wake(lr_msg_waiter_t *mw, void *ctx) {
  ipcd_srv_t *s = (ipcd_srv_t *)ctx;
  srv_waiter_t *w = (srv_waiter_t *)mw->ctx;
  if (!w) return;
  wake_wire_t ww = { w->wait_id, (int64_t)mw->result, 0, 0, 0 };
  const uint8_t *data = NULL;
  uint32_t dlen = 0;
  if (!mw->is_send && mw->result == 0 && mw->got) {
    ww.msg_type = mw->got->type;
    ww.data_len = mw->got->size;
    data = mw->got->text;
    dlen = mw->got->size;
  }
  (void)send_frame_2(w->client_fd, LR_IPCD_EVT_WAKE, 0, &ww, sizeof ww, data, dlen);
  waiter_unlink_free(s, w);
}

static int srv_att_add(ipcd_srv_t *s, int cfd, int shm_id, uint64_t *out_id) {
  if (s->natts == s->cap_atts) {
    size_t nc = s->cap_atts ? s->cap_atts * 2 : 16;
    srv_shm_att_t *na = realloc(s->atts, nc * sizeof *na);
    if (!na) return -ENOMEM;
    s->atts = na;
    s->cap_atts = nc;
  }
  uint64_t id = ++s->next_att_id;
  s->atts[s->natts++] = (srv_shm_att_t){ id, cfd, shm_id };
  if (out_id) *out_id = id;
  return 0;
}

static srv_shm_att_t *srv_att_find(ipcd_srv_t *s, int cfd, uint64_t att_id, size_t *idx) {
  for (size_t i = 0; i < s->natts; i++) {
    if (s->atts[i].client_fd == cfd && s->atts[i].att_id == att_id) {
      if (idx) *idx = i;
      return &s->atts[i];
    }
  }
  return NULL;
}

static srv_undo_t *srv_undo_find(ipcd_srv_t *s, int cfd, uint64_t undo_id, size_t *idx) {
  for (size_t i = 0; i < s->nundos; i++) {
    if (s->undos[i].client_fd == cfd && s->undos[i].undo_id == undo_id) {
      if (idx) *idx = i;
      return &s->undos[i];
    }
  }
  return NULL;
}

static void srv_client_cleanup(ipcd_srv_t *s, int cfd) {
  /* Cancel all blocked waiters belonging to this client first. */
  srv_waiter_t *w = s->waiters;
  while (w) {
    srv_waiter_t *nx = w->next;
    if (w->client_fd == cfd) waiter_unlink_free(s, w);
    w = nx;
  }
  /* Release SEM_UNDO tables (may wake blocked waiters in other sessions). */
  int64_t now = now_s();
  for (size_t i = 0; i < s->nundos;) {
    if (s->undos[i].client_fd == cfd) {
      srv_undo_t u = s->undos[i];
      s->undos[i] = s->undos[--s->nundos];
      lr_sem_undos_unref(&s->sem, u.undos, u.pid, now);
    } else {
      i++;
    }
  }
  /* Detach SHM segments (frees segments marked IPC_RMID with nattch == 0). */
  for (size_t i = 0; i < s->natts;) {
    if (s->atts[i].client_fd == cfd) {
      srv_shm_att_t a = s->atts[i];
      s->atts[i] = s->atts[--s->natts];
      lr_shm_detached(&s->shm, a.shm_id, 0, now);
    } else {
      i++;
    }
  }
}

static int srv_reply_rc(int fd, uint32_t seq, int64_t rc) {
  return send_frame(fd, LR_IPCD_REPLY, seq, &rc, sizeof rc);
}

static int srv_reply_rc_u64(int fd, uint32_t seq, int64_t rc, uint64_t val) {
  struct {
    int64_t rc;
    uint64_t val;
  } rep = { rc, val };
  return send_frame(fd, LR_IPCD_REPLY, seq, &rep, sizeof rep);
}

static void srv_handle_req(ipcd_srv_t *s, int cfd, const lr_ipcd_hdr_t *hdr,
                           const uint8_t *buf) {
  uint32_t len = hdr->len;
  uint32_t seq = hdr->seq;
  int64_t now = now_s();
  uint32_t gbuf[64];
  lr_creds_t cred;

  switch (hdr->op) {
    case LR_IPCD_SHM_GET: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t pid, key, flg, pad;
        uint64_t size;
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      long rc = lr_shm_get(&s->shm, &cred, req.pid, req.key, req.size, req.flg, now);
      srv_reply_rc(cfd, seq, rc);
      return;
    }
    case LR_IPCD_SHM_AT_CHECK: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t id, flg;
        uint64_t addr;
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      uint64_t addr = req.addr, slen = 0;
      lr_shm_seg_t *seg = NULL;
      long rc = lr_shm_at_check(&s->shm, &cred, req.id, req.flg, &addr, &seg, &slen);
      const char *path = (rc == 0 && seg && seg->backing) ? (const char *)seg->backing : "";
      uint32_t plen = (uint32_t)strlen(path);
      struct {
        int64_t rc;
        uint64_t addr, len;
        uint32_t plen, pad;
      } rep = { rc, addr, slen, plen, 0 };
      send_frame_2(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep, path, plen);
      return;
    }
    case LR_IPCD_SHM_ATTACH: {
      struct { int32_t id, pid; } req;
      if (len != sizeof req) { srv_reply_rc_u64(cfd, seq, -EPROTO, 0); return; }
      memcpy(&req, buf, sizeof req);
      if (!lr_shm_find(&s->shm, req.id, NULL)) { srv_reply_rc_u64(cfd, seq, -EIDRM, 0); return; }
      uint64_t att_id = 0;
      int rc = srv_att_add(s, cfd, req.id, &att_id);
      if (rc == 0) lr_shm_attached(&s->shm, req.id, req.pid, now);
      srv_reply_rc_u64(cfd, seq, rc, att_id);
      return;
    }
    case LR_IPCD_SHM_FORK: {
      uint64_t parent_att = 0;
      if (len != sizeof parent_att) { srv_reply_rc_u64(cfd, seq, -EPROTO, 0); return; }
      memcpy(&parent_att, buf, sizeof parent_att);
      srv_shm_att_t *pa = srv_att_find(s, cfd, parent_att, NULL);
      if (!pa || !lr_shm_find(&s->shm, pa->shm_id, NULL)) {
        srv_reply_rc_u64(cfd, seq, -ENOENT, 0);
        return;
      }
      int shm_id = pa->shm_id;
      uint64_t new_att = 0;
      int rc = srv_att_add(s, cfd, shm_id, &new_att);
      if (rc == 0) lr_shm_forked(&s->shm, shm_id);
      srv_reply_rc_u64(cfd, seq, rc, new_att);
      return;
    }
    case LR_IPCD_SHM_DETACH: {
      struct { uint64_t att_id; int32_t pid, pad; } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      size_t idx = 0;
      srv_shm_att_t *a = srv_att_find(s, cfd, req.att_id, &idx);
      if (!a) { srv_reply_rc(cfd, seq, -ENOENT); return; }
      int shm_id = a->shm_id;
      s->atts[idx] = s->atts[--s->natts];
      lr_shm_detached(&s->shm, shm_id, req.pid, now);
      srv_reply_rc(cfd, seq, 0);
      return;
    }
    case LR_IPCD_SHM_CTL: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t id, cmd;
        uint8_t io[LR_SHMDS_SIZE];
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      size_t out = 0;
      long rc = lr_shm_ctl(&s->shm, &cred, req.id, req.cmd, req.io, &out, now);
      struct {
        int64_t rc;
        uint32_t out_len, pad;
        uint8_t io[LR_SHMDS_SIZE];
      } rep;
      memset(&rep, 0, sizeof rep);
      rep.rc = rc;
      rep.out_len = (uint32_t)out;
      memcpy(rep.io, req.io, sizeof req.io);
      send_frame(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep);
      return;
    }
    case LR_IPCD_SHM_PROC: {
      char *txt = lr_shm_proc_text(&s->shm);
      const char *p = txt ? txt : "";
      send_frame(cfd, LR_IPCD_REPLY, seq, p, (uint32_t)strlen(p));
      free(txt);
      return;
    }
    case LR_IPCD_SEM_GET: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t key, nsems, flg, pad;
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      long rc = lr_sem_get(&s->sem, &cred, req.key, req.nsems, req.flg, now);
      srv_reply_rc(cfd, seq, rc);
      return;
    }
    case LR_IPCD_SEM_UNDO_NEW: {
      if (s->nundos == s->cap_undos) {
        size_t nc = s->cap_undos ? s->cap_undos * 2 : 16;
        srv_undo_t *nu = realloc(s->undos, nc * sizeof *nu);
        if (!nu) { srv_reply_rc_u64(cfd, seq, -ENOMEM, 0); return; }
        s->undos = nu;
        s->cap_undos = nc;
      }
      lr_sem_undos_t *u = lr_sem_undos_new(&s->sem);
      if (!u) { srv_reply_rc_u64(cfd, seq, -ENOMEM, 0); return; }
      uint64_t id = ++s->next_undo_id;
      s->undos[s->nundos++] = (srv_undo_t){ id, cfd, 0, u };
      srv_reply_rc_u64(cfd, seq, 0, id);
      return;
    }
    case LR_IPCD_SEM_UNDO_FREE: {
      struct { uint64_t undo_id; int32_t pid, pad; } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      size_t idx = 0;
      srv_undo_t *su = srv_undo_find(s, cfd, req.undo_id, &idx);
      if (!su) { srv_reply_rc(cfd, seq, -ENOENT); return; }
      lr_sem_undos_t *u = su->undos;
      s->undos[idx] = s->undos[--s->nundos];
      lr_sem_undos_unref(&s->sem, u, req.pid, now);
      srv_reply_rc(cfd, seq, 0);
      return;
    }
    case LR_IPCD_SEM_OP: {
      struct {
        lr_ipcd_cred_t cred;
        uint64_t undo_id;
        int32_t pid, id;
        uint32_t nops, pad;
      } req;
      if (len < sizeof req) { srv_reply_rc_u64(cfd, seq, -EPROTO, 0); return; }
      memcpy(&req, buf, sizeof req);
      if (req.nops > LR_SEMOPM || len != sizeof req + req.nops * sizeof(lr_sembuf_t)) {
        srv_reply_rc_u64(cfd, seq, -EINVAL, 0);
        return;
      }
      cred_unpack(&req.cred, &cred, gbuf);
      lr_sem_undos_t *undos = NULL;
      if (req.undo_id) {
        srv_undo_t *su = srv_undo_find(s, cfd, req.undo_id, NULL);
        if (su) {
          su->pid = req.pid;
          undos = su->undos;
        }
      }
      lr_sembuf_t *ops = malloc(req.nops * sizeof *ops);
      srv_waiter_t *w = calloc(1, sizeof *w);
      if (!ops || !w) {
        free(ops);
        free(w);
        srv_reply_rc_u64(cfd, seq, -ENOMEM, 0);
        return;
      }
      memcpy(ops, buf + sizeof req, req.nops * sizeof *ops);
      w->client_fd = cfd;
      w->is_msg = 0;
      w->ops = ops;
      long rc = lr_sem_op(&s->sem, &cred, req.pid, undos, req.id, ops, req.nops, now, &w->sw);
      if (rc == LR_IPC_BLOCKED) {
        w->sw.ctx = w;
        w->wait_id = ++s->next_wait_id;
        w->next = s->waiters;
        s->waiters = w;
        srv_reply_rc_u64(cfd, seq, LR_IPC_BLOCKED, w->wait_id);
        return;
      }
      free(ops);
      free(w);
      srv_reply_rc_u64(cfd, seq, rc, 0);
      return;
    }
    case LR_IPCD_SEM_CANCEL: {
      uint64_t wid = 0;
      if (len != sizeof wid) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&wid, buf, sizeof wid);
      for (srv_waiter_t *w = s->waiters; w; w = w->next) {
        if (w->client_fd == cfd && !w->is_msg && w->wait_id == wid) {
          waiter_unlink_free(s, w);
          break;
        }
      }
      srv_reply_rc(cfd, seq, 0);
      return;
    }
    case LR_IPCD_SEM_CTL: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t pid, id, semnum, cmd;
        uint64_t arg;
        uint32_t io_in_len, io_ok;
      } req;
      if (len < sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      if (len != sizeof req + req.io_in_len) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      cred_unpack(&req.cred, &cred, gbuf);
      int in_need = 0;
      size_t sz = lr_sem_ctl_io(&s->sem, req.id, req.cmd, &in_need);
      size_t alloc = sz > req.io_in_len ? sz : req.io_in_len;
      uint8_t *io = malloc(alloc ? alloc : 1);
      if (!io) { srv_reply_rc(cfd, seq, -ENOMEM); return; }
      if (alloc) memset(io, 0, alloc);
      if (req.io_in_len) memcpy(io, buf + sizeof req, req.io_in_len);
      size_t out_len = 0;
      long rc = lr_sem_ctl(&s->sem, &cred, req.pid, req.id, req.semnum, req.cmd,
                           (unsigned long)req.arg, io, (int)req.io_ok, &out_len, now);
      struct { int64_t rc; uint32_t out_len, pad; } rep = { rc, (uint32_t)(rc >= 0 ? out_len : 0), 0 };
      send_frame_2(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep, io, rep.out_len);
      free(io);
      return;
    }
    case LR_IPCD_SEM_PROC: {
      char *txt = lr_sem_proc_text(&s->sem);
      const char *p = txt ? txt : "";
      send_frame(cfd, LR_IPCD_REPLY, seq, p, (uint32_t)strlen(p));
      free(txt);
      return;
    }
    case LR_IPCD_MSG_GET: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t key, flg;
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      long rc = lr_msg_get(&s->msg, &cred, req.key, req.flg, now);
      srv_reply_rc(cfd, seq, rc);
      return;
    }
    case LR_IPCD_MSG_SND: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t pid, id, flg;
        uint32_t size;
        int64_t type;
      } req;
      if (len < sizeof req) { srv_reply_rc_u64(cfd, seq, -EPROTO, 0); return; }
      memcpy(&req, buf, sizeof req);
      if (len != sizeof req + req.size) { srv_reply_rc_u64(cfd, seq, -EPROTO, 0); return; }
      cred_unpack(&req.cred, &cred, gbuf);
      long chk = lr_msg_snd_check(req.id, req.size, req.type);
      if (chk != 0) { srv_reply_rc_u64(cfd, seq, chk, 0); return; }
      lr_msg_t *m = lr_msg_new(req.type, req.size);
      srv_waiter_t *w = calloc(1, sizeof *w);
      if (!m || !w) {
        free(m);
        free(w);
        srv_reply_rc_u64(cfd, seq, -ENOMEM, 0);
        return;
      }
      if (req.size) memcpy(m->text, buf + sizeof req, req.size);
      w->client_fd = cfd;
      w->is_msg = 1;
      long rc = lr_msg_snd(&s->msg, &cred, req.pid, req.id, m, req.flg, now, &w->mw);
      if (rc == LR_IPC_BLOCKED) {
        w->mw.ctx = w;
        w->wait_id = ++s->next_wait_id;
        w->next = s->waiters;
        s->waiters = w;
        srv_reply_rc_u64(cfd, seq, LR_IPC_BLOCKED, w->wait_id);
        return;
      }
      if (rc < 0) free(m);
      free(w);
      srv_reply_rc_u64(cfd, seq, rc, 0);
      return;
    }
    case LR_IPCD_MSG_RCV: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t pid, id, flg, pad;
        uint64_t bufsz;
        int64_t type;
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      srv_waiter_t *w = calloc(1, sizeof *w);
      if (!w) { srv_reply_rc(cfd, seq, -ENOMEM); return; }
      w->client_fd = cfd;
      w->is_msg = 1;
      lr_msg_t *got = NULL;
      long rc = lr_msg_rcv(&s->msg, &cred, req.pid, req.id, req.bufsz, req.type, req.flg, now, &w->mw, &got);
      if (rc == LR_IPC_BLOCKED) {
        w->mw.ctx = w;
        w->wait_id = ++s->next_wait_id;
        w->next = s->waiters;
        s->waiters = w;
        struct {
          int64_t rc;
          uint64_t wait_id;
          int64_t msg_type;
          uint32_t data_len, pad;
        } rep = { LR_IPC_BLOCKED, w->wait_id, 0, 0, 0 };
        send_frame(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep);
        return;
      }
      struct {
        int64_t rc;
        uint64_t wait_id;
        int64_t msg_type;
        uint32_t data_len, pad;
      } rep = { rc, 0, got ? got->type : 0, got ? got->size : 0, 0 };
      send_frame_2(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep,
                   got ? got->text : NULL, got ? got->size : 0);
      free(got);
      free(w);
      return;
    }
    case LR_IPCD_MSG_CANCEL: {
      uint64_t wid = 0;
      if (len != sizeof wid) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&wid, buf, sizeof wid);
      for (srv_waiter_t *w = s->waiters; w; w = w->next) {
        if (w->client_fd == cfd && w->is_msg && w->wait_id == wid) {
          waiter_unlink_free(s, w);
          break;
        }
      }
      srv_reply_rc(cfd, seq, 0);
      return;
    }
    case LR_IPCD_MSG_CTL: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t id, cmd, io_ok, pad;
        uint8_t io[LR_MSQDS_SIZE];
      } req;
      if (len != sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      cred_unpack(&req.cred, &cred, gbuf);
      size_t out = 0;
      long rc = lr_msg_ctl(&s->msg, &cred, req.id, req.cmd, req.io, req.io_ok, &out, now);
      struct {
        int64_t rc;
        uint32_t out_len, pad;
        uint8_t io[LR_MSQDS_SIZE];
      } rep;
      memset(&rep, 0, sizeof rep);
      rep.rc = rc;
      rep.out_len = (uint32_t)(rc >= 0 ? out : 0);
      memcpy(rep.io, req.io, sizeof req.io);
      send_frame(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep);
      return;
    }
    case LR_IPCD_MSG_PROC: {
      char *txt = lr_msg_proc_text(&s->msg);
      const char *p = txt ? txt : "";
      send_frame(cfd, LR_IPCD_REPLY, seq, p, (uint32_t)strlen(p));
      free(txt);
      return;
    }
    case LR_IPCD_UTS_GET: {
      struct {
        char nodename[LR_IPCD_UTS_LEN + 1];
        char domainname[LR_IPCD_UTS_LEN + 1];
      } rep;
      memcpy(rep.nodename, s->nodename, sizeof rep.nodename);
      memcpy(rep.domainname, s->domainname, sizeof rep.domainname);
      send_frame(cfd, LR_IPCD_REPLY, seq, &rep, sizeof rep);
      return;
    }
    case LR_IPCD_UTS_SET: {
      struct {
        lr_ipcd_cred_t cred;
        int32_t domain;
        uint32_t nlen;
      } req;
      if (len < sizeof req) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      memcpy(&req, buf, sizeof req);
      if (len != sizeof req + req.nlen) { srv_reply_rc(cfd, seq, -EPROTO); return; }
      cred_unpack(&req.cred, &cred, gbuf);
      if (!lr_creds_ns_capable(&cred, NULL, LR_CAP_SYS_ADMIN)) {
        srv_reply_rc(cfd, seq, -EPERM);
        return;
      }
      if (req.nlen > LR_IPCD_UTS_LEN) {
        srv_reply_rc(cfd, seq, -EINVAL);
        return;
      }
      char *dst = req.domain ? s->domainname : s->nodename;
      if (req.nlen) memcpy(dst, buf + sizeof req, req.nlen);
      dst[req.nlen] = '\0';
      srv_reply_rc(cfd, seq, 0);
      return;
    }
    default:
      srv_reply_rc(cfd, seq, -EOPNOTSUPP);
      return;
  }
}

static void remove_dir_contents(const char *dir) {
  DIR *dp = opendir(dir);
  if (!dp) return;
  struct dirent *de;
  while ((de = readdir(dp))) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
    char fp[4096];
    if ((size_t)snprintf(fp, sizeof fp, "%s/%s", dir, de->d_name) < sizeof fp)
      unlink(fp);
  }
  closedir(dp);
  rmdir(dir);
}

int lr_ipcd_serve(const char *sock_path, const char *shm_dir, int ready_fd) {
  if (!sock_path || !sock_path[0]) return -EINVAL;
  struct sockaddr_un sa;
  if (strlen(sock_path) >= sizeof sa.sun_path) return -ENAMETOOLONG;

  /* Probe for an already-active daemon; remove only a stale socket file. */
  {
    int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (probe >= 0) {
      memset(&sa, 0, sizeof sa);
      sa.sun_family = AF_UNIX;
      strncpy(sa.sun_path, sock_path, sizeof sa.sun_path - 1);
      if (connect(probe, (struct sockaddr *)&sa, sizeof sa) == 0) {
        close(probe);
        return -EADDRINUSE;
      }
      close(probe);
    }
    unlink(sock_path);
  }

  char default_dir[4096];
  if (!shm_dir || !shm_dir[0]) {
    if ((size_t)snprintf(default_dir, sizeof default_dir, "%s.shm", sock_path) >= sizeof default_dir)
      return -ENAMETOOLONG;
    shm_dir = default_dir;
  }
  if (mkdir(shm_dir, 0700) != 0 && errno != EEXIST) return -errno;
  chmod(shm_dir, 0700);

  int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0) return -errno;
  memset(&sa, 0, sizeof sa);
  sa.sun_family = AF_UNIX;
  strncpy(sa.sun_path, sock_path, sizeof sa.sun_path - 1);
  if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0) {
    int err = -errno;
    close(lfd);
    return err;
  }
  chmod(sock_path, 0600);
  if (listen(lfd, 64) != 0) {
    int err = -errno;
    close(lfd);
    unlink(sock_path);
    return err;
  }

  g_ipcd_stop = 0;
  sigaction(SIGPIPE, &(struct sigaction){ .sa_handler = SIG_IGN }, NULL);
  sigaction(SIGINT, &(struct sigaction){ .sa_handler = on_term }, NULL);
  sigaction(SIGTERM, &(struct sigaction){ .sa_handler = on_term }, NULL);

  ipcd_srv_t srv;
  memset(&srv, 0, sizeof srv);
  srv.shm_dir = strdup(shm_dir);
  if (!srv.shm_dir) {
    close(lfd);
    unlink(sock_path);
    return -ENOMEM;
  }
  lr_shm_tab_init(&srv.shm, (uint64_t)sysconf(_SC_PAGESIZE), srv_shm_make, srv_shm_drop, &srv);
#ifdef LEANROOT_X86_64
  lr_sem_tab_init(&srv.sem, 1, srv_sem_wake, &srv);
#else
  lr_sem_tab_init(&srv.sem, 0, srv_sem_wake, &srv);
#endif
  lr_msg_tab_init(&srv.msg, srv_msg_wake, &srv);
  {
    struct utsname u;
    int ok = uname(&u) == 0;
    snprintf(srv.nodename, sizeof srv.nodename, "%s", ok ? u.nodename : "localhost");
#ifdef _GNU_SOURCE
    snprintf(srv.domainname, sizeof srv.domainname, "%s", ok ? u.domainname : "(none)");
#else
    snprintf(srv.domainname, sizeof srv.domainname, "(none)");
#endif
  }

  if (ready_fd >= 0) {
    char b = 'R';
    if (write(ready_fd, &b, 1) < 0) { /* best effort */ }
  }

  size_t nfds = 1, cap = 16;
  struct pollfd *pfds = calloc(cap, sizeof *pfds);
  if (!pfds) {
    close(lfd);
    unlink(sock_path);
    free(srv.shm_dir);
    return -ENOMEM;
  }
  pfds[0].fd = lfd;
  pfds[0].events = POLLIN;

  while (!g_ipcd_stop) {
    int pr = poll(pfds, (nfds_t)nfds, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pfds[0].revents & POLLIN) {
      for (;;) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) break;
        if (nfds == cap) {
          size_t nc = cap * 2;
          struct pollfd *np = realloc(pfds, nc * sizeof *np);
          if (!np) { close(cfd); break; }
          pfds = np;
          cap = nc;
        }
        pfds[nfds].fd = cfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
        break; /* accept one per loop so poll remains fair */
      }
    }
    for (size_t i = 1; i < nfds;) {
      if (!(pfds[i].revents & (POLLIN | POLLERR | POLLHUP))) {
        i++;
        continue;
      }
      int cfd = pfds[i].fd;
      lr_ipcd_hdr_t hdr;
      uint8_t *buf = NULL;
      if ((pfds[i].revents & (POLLERR | POLLHUP)) && !(pfds[i].revents & POLLIN)) {
        srv_client_cleanup(&srv, cfd);
        close(cfd);
        pfds[i] = pfds[--nfds];
        continue;
      }
      if (recv_frame(cfd, &hdr, &buf) != 0) {
        free(buf);
        srv_client_cleanup(&srv, cfd);
        close(cfd);
        pfds[i] = pfds[--nfds];
        continue;
      }
      srv_handle_req(&srv, cfd, &hdr, buf);
      free(buf);
      i++;
    }
  }

  for (size_t i = 1; i < nfds; i++) {
    srv_client_cleanup(&srv, pfds[i].fd);
    close(pfds[i].fd);
  }
  free(pfds);
  close(lfd);
  while (srv.waiters) waiter_unlink_free(&srv, srv.waiters);
  free(srv.atts);
  free(srv.undos);
  lr_msg_tab_free(&srv.msg);
  lr_sem_tab_free(&srv.sem);
  lr_shm_tab_free(&srv.shm);
  remove_dir_contents(srv.shm_dir);
  free(srv.shm_dir);
  unlink(sock_path);
  return 0;
}

int lr_ipcd_main(int argc, char **argv) {
  const char *sock = NULL;
  const char *shm_dir = NULL;
  for (int i = 2; i < argc; i++) {
    if (strcmp(argv[i], "--shm-dir") == 0 && i + 1 < argc) {
      shm_dir = argv[++i];
    } else if (strncmp(argv[i], "--shm-dir=", 10) == 0) {
      shm_dir = argv[i] + 10;
    } else if (!sock && argv[i][0] != '-') {
      sock = argv[i];
    } else {
      fprintf(stderr, "usage: leanroot --ipc-daemon <socket> [--shm-dir <dir>]\n");
      return 1;
    }
  }
  if (!sock || !sock[0]) {
    fprintf(stderr, "usage: leanroot --ipc-daemon <socket> [--shm-dir <dir>]\n");
    return 1;
  }
  int rc = lr_ipcd_serve(sock, shm_dir, -1);
  if (rc != 0) {
    fprintf(stderr, "leanroot error: ipc-daemon \"%s\": %s\n", sock, strerror(-rc));
    return 1;
  }
  return 0;
}

/* ── Client implementation ───────────────────────────────────────────────── */

typedef struct wake_node {
  struct wake_node *next;
  uint64_t wait_id;
  int64_t rc;
  int64_t msg_type;
  uint32_t data_len;
  uint8_t *data;
} wake_node_t;

struct lr_ipcd_client {
  int fd;
  uint32_t next_seq;
  wake_node_t *wq_head, *wq_tail;
};

static int queue_wake(lr_ipcd_client_t *c, const uint8_t *buf, uint32_t len) {
  wake_wire_t ww;
  if (len < sizeof ww) return -EPROTO;
  memcpy(&ww, buf, sizeof ww);
  if (len != sizeof ww + ww.data_len) return -EPROTO;
  wake_node_t *n = calloc(1, sizeof *n);
  if (!n) return -ENOMEM;
  n->wait_id = ww.wait_id;
  n->rc = ww.rc;
  n->msg_type = ww.msg_type;
  n->data_len = ww.data_len;
  if (ww.data_len) {
    n->data = malloc(ww.data_len);
    if (!n->data) {
      free(n);
      return -ENOMEM;
    }
    memcpy(n->data, buf + sizeof ww, ww.data_len);
  }
  if (c->wq_tail) c->wq_tail->next = n;
  else c->wq_head = n;
  c->wq_tail = n;
  return 0;
}

lr_ipcd_client_t *lr_ipcd_connect(const char *sock_path, int *out_err) {
  if (out_err) *out_err = 0;
  if (!sock_path || !sock_path[0]) {
    if (out_err) *out_err = EINVAL;
    return NULL;
  }
  struct sockaddr_un sa;
  if (strlen(sock_path) >= sizeof sa.sun_path) {
    if (out_err) *out_err = ENAMETOOLONG;
    return NULL;
  }
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    if (out_err) *out_err = errno;
    return NULL;
  }
  memset(&sa, 0, sizeof sa);
  sa.sun_family = AF_UNIX;
  strncpy(sa.sun_path, sock_path, sizeof sa.sun_path - 1);
  if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
    int e = errno;
    close(fd);
    if (out_err) *out_err = e;
    return NULL;
  }
  lr_ipcd_client_t *c = calloc(1, sizeof *c);
  if (!c) {
    close(fd);
    if (out_err) *out_err = ENOMEM;
    return NULL;
  }
  c->fd = fd;
  c->next_seq = 1;
  return c;
}

void lr_ipcd_close(lr_ipcd_client_t *c) {
  if (!c) return;
  if (c->fd >= 0) close(c->fd);
  while (c->wq_head) {
    wake_node_t *n = c->wq_head;
    c->wq_head = n->next;
    free(n->data);
    free(n);
  }
  free(c);
}

int lr_ipcd_fd(const lr_ipcd_client_t *c) { return c ? c->fd : -1; }

int lr_ipcd_set_async(lr_ipcd_client_t *c, int on) {
  if (!c || c->fd < 0) return -EINVAL;
  int fl = fcntl(c->fd, F_GETFL, 0);
  if (fl < 0) return -errno;
  if (on) {
    if (fcntl(c->fd, F_SETOWN, getpid()) != 0) return -errno;
    if (fcntl(c->fd, F_SETFL, fl | O_ASYNC) != 0) return -errno;
  } else {
    if (fcntl(c->fd, F_SETFL, fl & ~O_ASYNC) != 0) return -errno;
  }
  return 0;
}

int lr_ipcd_poll(lr_ipcd_client_t *c, lr_ipcd_wake_fn cb, void *ctx) {
  if (!c || c->fd < 0) return 0;
  int count = 0;
  for (;;) {
    struct pollfd pfd = { c->fd, POLLIN, 0 };
    int pr = poll(&pfd, 1, 0);
    if (pr <= 0 || !(pfd.revents & POLLIN)) break;
    lr_ipcd_hdr_t hdr;
    uint8_t *buf = NULL;
    if (recv_frame(c->fd, &hdr, &buf) != 0) {
      free(buf);
      break;
    }
    if (hdr.op == LR_IPCD_EVT_WAKE) (void)queue_wake(c, buf, hdr.len);
    free(buf);
  }
  while (c->wq_head) {
    wake_node_t *n = c->wq_head;
    c->wq_head = n->next;
    if (!c->wq_head) c->wq_tail = NULL;
    if (cb) {
      lr_ipcd_wake_t w = { n->wait_id, n->rc, n->msg_type, n->data_len, n->data };
      cb(&w, ctx);
    }
    free(n->data);
    free(n);
    count++;
  }
  return count;
}

static int rpc_call(lr_ipcd_client_t *c, uint32_t op, const void *p1,
                    uint32_t l1, const void *p2, uint32_t l2,
                    uint8_t **out_buf, uint32_t *out_len) {
  *out_buf = NULL;
  *out_len = 0;
  if (!c || c->fd < 0) return -EIO;
  uint32_t seq = c->next_seq++;
  if (!seq) seq = c->next_seq++;
  if (send_frame_2(c->fd, op, seq, p1, l1, p2, l2) != 0) return -EIO;
  for (;;) {
    lr_ipcd_hdr_t hdr;
    uint8_t *buf = NULL;
    if (recv_frame(c->fd, &hdr, &buf) != 0) {
      free(buf);
      return -EIO;
    }
    if (hdr.op == LR_IPCD_EVT_WAKE) {
      (void)queue_wake(c, buf, hdr.len);
      free(buf);
      continue;
    }
    if (hdr.op != LR_IPCD_REPLY || hdr.seq != seq) {
      free(buf);
      return -EPROTO;
    }
    *out_buf = buf;
    *out_len = hdr.len;
    return 0;
  }
}

static long rpc_rc(lr_ipcd_client_t *c, uint32_t op, const void *p1, uint32_t l1) {
  uint8_t *rep = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, op, p1, l1, NULL, 0, &rep, &rlen);
  if (rc != 0) return rc;
  int64_t val = -EPROTO;
  if (rlen == sizeof val) memcpy(&val, rep, sizeof val);
  free(rep);
  return (long)val;
}

static long rpc_rc_u64(lr_ipcd_client_t *c, uint32_t op, const void *p1,
                       uint32_t l1, const void *p2, uint32_t l2,
                       uint64_t *out_val) {
  uint8_t *rep = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, op, p1, l1, p2, l2, &rep, &rlen);
  if (rc != 0) return rc;
  struct { int64_t rc; uint64_t val; } r;
  if (rlen != sizeof r) {
    free(rep);
    return -EPROTO;
  }
  memcpy(&r, rep, sizeof r);
  free(rep);
  if (out_val) *out_val = r.val;
  return (long)r.rc;
}

static char *rpc_text(lr_ipcd_client_t *c, uint32_t op) {
  uint8_t *rep = NULL;
  uint32_t rlen = 0;
  if (rpc_call(c, op, NULL, 0, NULL, 0, &rep, &rlen) != 0) return NULL;
  char *s = malloc((size_t)rlen + 1);
  if (s) {
    if (rlen) memcpy(s, rep, rlen);
    s[rlen] = '\0';
  }
  free(rep);
  return s;
}

/* ── Client RPC wrappers ─────────────────────────────────────────────────── */

long lr_ipcd_shm_get(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int32_t key, uint64_t size, int flg) {
  struct {
    lr_ipcd_cred_t cred;
    int32_t pid, key, flg, pad;
    uint64_t size;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.pid = pid;
  req.key = key;
  req.flg = flg;
  req.size = size;
  return rpc_rc(c, LR_IPCD_SHM_GET, &req, sizeof req);
}

long lr_ipcd_shm_at_check(lr_ipcd_client_t *c, const lr_creds_t *cred, int id,
                          int flg, uint64_t *addr, uint64_t *len,
                          char *path_out, size_t path_cap) {
  struct {
    lr_ipcd_cred_t cred;
    int32_t id, flg;
    uint64_t addr;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.id = id;
  req.flg = flg;
  req.addr = addr ? *addr : 0;
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_SHM_AT_CHECK, &req, sizeof req, NULL, 0, &rb, &rlen);
  if (rc != 0) return rc;
  struct { int64_t rc; uint64_t addr, len; uint32_t plen, pad; } rep;
  if (rlen < sizeof rep) { free(rb); return -EPROTO; }
  memcpy(&rep, rb, sizeof rep);
  if (rlen != sizeof rep + rep.plen) { free(rb); return -EPROTO; }
  if (addr) *addr = rep.addr;
  if (len) *len = rep.len;
  if (path_out && path_cap > 0) {
    size_t cp = rep.plen < path_cap - 1 ? rep.plen : path_cap - 1;
    if (cp) memcpy(path_out, rb + sizeof rep, cp);
    path_out[cp] = '\0';
  }
  free(rb);
  return (long)rep.rc;
}

long lr_ipcd_shm_attach(lr_ipcd_client_t *c, int id, int32_t pid,
                        uint64_t *out_att_id) {
  struct { int32_t id, pid; } req = { id, pid };
  return rpc_rc_u64(c, LR_IPCD_SHM_ATTACH, &req, sizeof req, NULL, 0, out_att_id);
}

long lr_ipcd_shm_fork(lr_ipcd_client_t *c, uint64_t parent_att_id,
                      uint64_t *out_att_id) {
  return rpc_rc_u64(c, LR_IPCD_SHM_FORK, &parent_att_id, sizeof parent_att_id,
                    NULL, 0, out_att_id);
}

long lr_ipcd_shm_detach(lr_ipcd_client_t *c, uint64_t att_id, int32_t pid) {
  struct { uint64_t att_id; int32_t pid, pad; } req = { att_id, pid, 0 };
  return rpc_rc(c, LR_IPCD_SHM_DETACH, &req, sizeof req);
}

long lr_ipcd_shm_ctl(lr_ipcd_client_t *c, const lr_creds_t *cred, int id,
                     int cmd, uint8_t io[LR_SHMDS_SIZE], size_t *out) {
  if (out) *out = 0;
  struct {
    lr_ipcd_cred_t cred;
    int32_t id, cmd;
    uint8_t io[LR_SHMDS_SIZE];
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.id = id;
  req.cmd = cmd;
  if (io) memcpy(req.io, io, LR_SHMDS_SIZE);
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_SHM_CTL, &req, sizeof req, NULL, 0, &rb, &rlen);
  if (rc != 0) return rc;
  struct { int64_t rc; uint32_t out_len, pad; uint8_t io[LR_SHMDS_SIZE]; } rep;
  if (rlen != sizeof rep) { free(rb); return -EPROTO; }
  memcpy(&rep, rb, sizeof rep);
  free(rb);
  if (io && rep.rc >= 0 && rep.out_len) memcpy(io, rep.io, LR_SHMDS_SIZE);
  if (out) *out = rep.out_len;
  return (long)rep.rc;
}

char *lr_ipcd_shm_proc(lr_ipcd_client_t *c) { return rpc_text(c, LR_IPCD_SHM_PROC); }

long lr_ipcd_sem_get(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t key,
                     int nsems, int flg) {
  struct { lr_ipcd_cred_t cred; int32_t key, nsems, flg, pad; } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.key = key;
  req.nsems = nsems;
  req.flg = flg;
  return rpc_rc(c, LR_IPCD_SEM_GET, &req, sizeof req);
}

long lr_ipcd_sem_op(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                    uint64_t undo_id, int id, const lr_sembuf_t *ops,
                    uint32_t nops, uint64_t *out_wait_id) {
  struct {
    lr_ipcd_cred_t cred;
    uint64_t undo_id;
    int32_t pid, id;
    uint32_t nops, pad;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.undo_id = undo_id;
  req.pid = pid;
  req.id = id;
  req.nops = nops;
  return rpc_rc_u64(c, LR_IPCD_SEM_OP, &req, sizeof req, ops,
                    nops * (uint32_t)sizeof(lr_sembuf_t), out_wait_id);
}

long lr_ipcd_sem_cancel(lr_ipcd_client_t *c, uint64_t wait_id) {
  return rpc_rc(c, LR_IPCD_SEM_CANCEL, &wait_id, sizeof wait_id);
}

long lr_ipcd_sem_ctl(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int id, int semnum, int cmd, unsigned long arg,
                     uint8_t *io, size_t io_in_len, int io_ok,
                     size_t *out_len) {
  if (out_len) *out_len = 0;
  struct {
    lr_ipcd_cred_t cred;
    int32_t pid, id, semnum, cmd;
    uint64_t arg;
    uint32_t io_in_len, io_ok;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.pid = pid;
  req.id = id;
  req.semnum = semnum;
  req.cmd = cmd;
  req.arg = (uint64_t)arg;
  req.io_in_len = (uint32_t)io_in_len;
  req.io_ok = (uint32_t)io_ok;
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_SEM_CTL, &req, sizeof req, io, (uint32_t)io_in_len, &rb, &rlen);
  if (rc != 0) return rc;
  struct { int64_t rc; uint32_t out_len, pad; } rep;
  if (rlen < sizeof rep) { free(rb); return -EPROTO; }
  memcpy(&rep, rb, sizeof rep);
  if (rlen != sizeof rep + rep.out_len) { free(rb); return -EPROTO; }
  if (io && rep.rc >= 0 && rep.out_len) memcpy(io, rb + sizeof rep, rep.out_len);
  if (out_len) *out_len = rep.out_len;
  free(rb);
  return (long)rep.rc;
}

long lr_ipcd_sem_undo_new(lr_ipcd_client_t *c, uint64_t *out_undo_id) {
  return rpc_rc_u64(c, LR_IPCD_SEM_UNDO_NEW, NULL, 0, NULL, 0, out_undo_id);
}

long lr_ipcd_sem_undo_free(lr_ipcd_client_t *c, uint64_t undo_id, int32_t pid) {
  struct { uint64_t undo_id; int32_t pid, pad; } req = { undo_id, pid, 0 };
  return rpc_rc(c, LR_IPCD_SEM_UNDO_FREE, &req, sizeof req);
}

char *lr_ipcd_sem_proc(lr_ipcd_client_t *c) { return rpc_text(c, LR_IPCD_SEM_PROC); }

long lr_ipcd_msg_get(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t key,
                     int flg) {
  struct { lr_ipcd_cred_t cred; int32_t key, flg; } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.key = key;
  req.flg = flg;
  return rpc_rc(c, LR_IPCD_MSG_GET, &req, sizeof req);
}

long lr_ipcd_msg_snd(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int id, int64_t type, const uint8_t *data, uint32_t size,
                     int flg, uint64_t *out_wait_id) {
  struct {
    lr_ipcd_cred_t cred;
    int32_t pid, id, flg;
    uint32_t size;
    int64_t type;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.pid = pid;
  req.id = id;
  req.flg = flg;
  req.size = size;
  req.type = type;
  return rpc_rc_u64(c, LR_IPCD_MSG_SND, &req, sizeof req, data, size, out_wait_id);
}

long lr_ipcd_msg_rcv(lr_ipcd_client_t *c, const lr_creds_t *cred, int32_t pid,
                     int id, uint64_t bufsz, int64_t type, int flg,
                     uint64_t *out_wait_id, lr_msg_t **out_msg) {
  if (out_wait_id) *out_wait_id = 0;
  if (out_msg) *out_msg = NULL;
  struct {
    lr_ipcd_cred_t cred;
    int32_t pid, id, flg, pad;
    uint64_t bufsz;
    int64_t type;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.pid = pid;
  req.id = id;
  req.flg = flg;
  req.bufsz = bufsz;
  req.type = type;
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_MSG_RCV, &req, sizeof req, NULL, 0, &rb, &rlen);
  if (rc != 0) return rc;
  struct {
    int64_t rc;
    uint64_t wait_id;
    int64_t msg_type;
    uint32_t data_len, pad;
  } rep;
  if (rlen < sizeof rep) { free(rb); return -EPROTO; }
  memcpy(&rep, rb, sizeof rep);
  if (rlen != sizeof rep + rep.data_len) { free(rb); return -EPROTO; }
  if (rep.rc == LR_IPC_BLOCKED) {
    if (out_wait_id) *out_wait_id = rep.wait_id;
  } else if (rep.rc == 0 && out_msg) {
    lr_msg_t *m = lr_msg_new(rep.msg_type, rep.data_len);
    if (!m) { free(rb); return -ENOMEM; }
    if (rep.data_len) memcpy(m->text, rb + sizeof rep, rep.data_len);
    *out_msg = m;
  }
  free(rb);
  return (long)rep.rc;
}

long lr_ipcd_msg_cancel(lr_ipcd_client_t *c, uint64_t wait_id) {
  return rpc_rc(c, LR_IPCD_MSG_CANCEL, &wait_id, sizeof wait_id);
}

long lr_ipcd_msg_ctl(lr_ipcd_client_t *c, const lr_creds_t *cred, int id,
                     int cmd, uint8_t io[LR_MSQDS_SIZE], int io_ok,
                     size_t *out_len) {
  if (out_len) *out_len = 0;
  struct {
    lr_ipcd_cred_t cred;
    int32_t id, cmd, io_ok, pad;
    uint8_t io[LR_MSQDS_SIZE];
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.id = id;
  req.cmd = cmd;
  req.io_ok = io_ok;
  if (io) memcpy(req.io, io, LR_MSQDS_SIZE);
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_MSG_CTL, &req, sizeof req, NULL, 0, &rb, &rlen);
  if (rc != 0) return rc;
  struct { int64_t rc; uint32_t out_len, pad; uint8_t io[LR_MSQDS_SIZE]; } rep;
  if (rlen != sizeof rep) { free(rb); return -EPROTO; }
  memcpy(&rep, rb, sizeof rep);
  free(rb);
  if (io && rep.rc >= 0 && rep.out_len) memcpy(io, rep.io, LR_MSQDS_SIZE);
  if (out_len) *out_len = rep.out_len;
  return (long)rep.rc;
}

char *lr_ipcd_msg_proc(lr_ipcd_client_t *c) { return rpc_text(c, LR_IPCD_MSG_PROC); }

long lr_ipcd_uts_get(lr_ipcd_client_t *c, char nodename[LR_IPCD_UTS_LEN + 1],
                     char domainname[LR_IPCD_UTS_LEN + 1]) {
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_UTS_GET, NULL, 0, NULL, 0, &rb, &rlen);
  if (rc != 0) return rc;
  struct {
    char nodename[LR_IPCD_UTS_LEN + 1];
    char domainname[LR_IPCD_UTS_LEN + 1];
  } rep;
  if (rlen != sizeof rep) { free(rb); return -EPROTO; }
  memcpy(&rep, rb, sizeof rep);
  free(rb);
  rep.nodename[LR_IPCD_UTS_LEN] = '\0';
  rep.domainname[LR_IPCD_UTS_LEN] = '\0';
  if (nodename) memcpy(nodename, rep.nodename, sizeof rep.nodename);
  if (domainname) memcpy(domainname, rep.domainname, sizeof rep.domainname);
  return 0;
}

long lr_ipcd_uts_set(lr_ipcd_client_t *c, const lr_creds_t *cred, int domain,
                     const char *name, size_t len) {
  struct {
    lr_ipcd_cred_t cred;
    int32_t domain;
    uint32_t nlen;
  } req;
  memset(&req, 0, sizeof req);
  cred_pack(cred, &req.cred);
  req.domain = domain;
  req.nlen = (uint32_t)len;
  uint8_t *rb = NULL;
  uint32_t rlen = 0;
  int rc = rpc_call(c, LR_IPCD_UTS_SET, &req, sizeof req, name, (uint32_t)len, &rb, &rlen);
  if (rc != 0) return rc;
  int64_t val = -EPROTO;
  if (rlen == sizeof val) memcpy(&val, rb, sizeof val);
  free(rb);
  return (long)val;
}

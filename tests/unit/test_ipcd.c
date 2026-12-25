/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Unit tests for ipcd sidecar daemon and client RPC protocol. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ipcd.h"

static int fails = 0;

static void ok(int cond, const char *what) {
  if (cond) printf("ok: %s\n", what);
  else {
    printf("FAIL: %s\n", what);
    fails++;
  }
}

typedef struct {
  int count;
  uint64_t wait_id;
  int64_t rc;
  int64_t msg_type;
  char data[128];
  uint32_t data_len;
} wake_rec_t;

static void on_wake(const lr_ipcd_wake_t *w, void *ctx) {
  wake_rec_t *r = (wake_rec_t *)ctx;
  r->count++;
  r->wait_id = w->wait_id;
  r->rc = w->rc;
  r->msg_type = w->msg_type;
  r->data_len = w->data_len < sizeof r->data - 1 ? w->data_len : (uint32_t)(sizeof r->data - 1);
  if (r->data_len && w->data) memcpy(r->data, w->data, r->data_len);
  r->data[r->data_len] = '\0';
}

static int wait_wake(lr_ipcd_client_t *c, wake_rec_t *r, int timeout_ms) {
  int elapsed = 0;
  while (elapsed < timeout_ms) {
    if (lr_ipcd_poll(c, on_wake, r) > 0) return 1;
    struct pollfd pfd = { lr_ipcd_fd(c), POLLIN, 0 };
    int pr = poll(&pfd, 1, 20);
    if (pr > 0) {
      if (lr_ipcd_poll(c, on_wake, r) > 0) return 1;
    }
    elapsed += 20;
  }
  return 0;
}

int main(void) {
  char dir[] = "/tmp/lr-ipcd-test-XXXXXX";
  if (!mkdtemp(dir)) return 1;
  char sock[256], shm_dir[256];
  snprintf(sock, sizeof sock, "%s/ipc.sock", dir);
  snprintf(shm_dir, sizeof shm_dir, "%s/shm", dir);

  /* Place a stale regular file where the socket goes; daemon must unlink it. */
  int stale = open(sock, O_CREAT | O_WRONLY, 0600);
  if (stale >= 0) close(stale);

  int rpipe[2];
  if (pipe(rpipe) != 0) return 1;
  pid_t dp = fork();
  if (dp == 0) {
    close(rpipe[0]);
    int rc = lr_ipcd_serve(sock, shm_dir, rpipe[1]);
    _exit(rc == 0 ? 0 : 1);
  }
  close(rpipe[1]);
  char rb = 0;
  ok(read(rpipe[0], &rb, 1) == 1 && rb == 'R', "daemon started and replaced stale socket");
  close(rpipe[0]);

  /* Starting a second daemon on the active socket must fail with EADDRINUSE. */
  ok(lr_ipcd_serve(sock, shm_dir, -1) == -EADDRINUSE, "second daemon rejects active socket");

  lr_creds_t root;
  lr_creds_init(&root);

  int err = 0;
  lr_ipcd_client_t *c1 = lr_ipcd_connect(sock, &err);
  lr_ipcd_client_t *c2 = lr_ipcd_connect(sock, &err);
  ok(c1 != NULL && c2 != NULL, "two independent clients connected");

  /* SHM create/attach/fork/rmid + disconnect cleanup */
  long shmid = lr_ipcd_shm_get(c1, &root, 100, 0x5151, 4096, LR_IPC_CREAT | 0600);
  ok(shmid >= 0, "c1 shmget succeeded");
  uint64_t addr = 0, len = 0, att1 = 0, att2 = 0;
  char spath[512];
  ok(lr_ipcd_shm_at_check(c2, &root, (int)shmid, 0, &addr, &len, spath, sizeof spath) == 0 &&
         len >= 4096 && access(spath, R_OK | W_OK) == 0,
     "c2 sees c1 shm segment backing file");
  ok(lr_ipcd_shm_attach(c1, (int)shmid, 100, &att1) == 0 && att1 > 0, "c1 shm attach");
  ok(lr_ipcd_shm_fork(c1, att1, &att2) == 0 && att2 > 0 && att2 != att1, "c1 shm fork");
  uint8_t ds[LR_SHMDS_SIZE];
  size_t ds_out = 0;
  ok(lr_ipcd_shm_ctl(c2, &root, (int)shmid, LR_IPC_RMID, ds, &ds_out) == 0, "c2 shm IPC_RMID");
  ok(access(spath, F_OK) == 0, "backing file stays alive while attached");
  lr_ipcd_close(c1);
  /* Give daemon one poll cycle to process disconnect cleanup. */
  usleep(30000);
  ok(access(spath, F_OK) != 0, "disconnect auto-detaches SHM and removes IPC_RMID segment");

  /* Reconnect c1 for SEM and MSG tests. */
  c1 = lr_ipcd_connect(sock, &err);
  ok(c1 != NULL, "c1 reconnected");

  /* SEM blocking wakeup and SEM_UNDO on disconnect */
  long semid = lr_ipcd_sem_get(c1, &root, 0x5252, 1, LR_IPC_CREAT | 0600);
  ok(semid >= 0, "semget succeeded");
  size_t so = 0;
  ok(lr_ipcd_sem_ctl(c1, &root, 100, (int)semid, 0, LR_SEM_SETVAL, 1, NULL, 0, 1, &so) == 0, "SETVAL 1");
  uint64_t undo_id = 0, wid = 0;
  ok(lr_ipcd_sem_undo_new(c1, &undo_id) == 0 && undo_id > 0, "sem undo created");
  lr_sembuf_t dec = { 0, -1, LR_SEM_UNDO };
  ok(lr_ipcd_sem_op(c1, &root, 100, undo_id, (int)semid, &dec, 1, &wid) == 0, "c1 acquired sem with SEM_UNDO");
  lr_sembuf_t dec2 = { 0, -1, 0 };
  ok(lr_ipcd_sem_op(c2, &root, 200, 0, (int)semid, &dec2, 1, &wid) == LR_IPC_BLOCKED && wid > 0,
     "c2 semop blocks");
  /* Closing c1 must apply SEM_UNDO and wake c2! */
  lr_ipcd_close(c1);
  wake_rec_t wr;
  memset(&wr, 0, sizeof wr);
  ok(wait_wake(c2, &wr, 2000) && wr.wait_id == wid && wr.rc == 0,
     "disconnect applies SEM_UNDO and wakes blocked c2");

  /* MSG blocking receive woken by sender */
  c1 = lr_ipcd_connect(sock, &err);
  long msgid = lr_ipcd_msg_get(c1, &root, 0x5353, LR_IPC_CREAT | 0600);
  ok(msgid >= 0, "msgget succeeded");
  lr_msg_t *gm = NULL;
  uint64_t mwid = 0;
  ok(lr_ipcd_msg_rcv(c2, &root, 200, (int)msgid, 64, 7, 0, &mwid, &gm) == LR_IPC_BLOCKED && mwid > 0,
     "c2 msgrcv blocks");
  const char *msg = "hello-ipcd";
  ok(lr_ipcd_msg_snd(c1, &root, 100, (int)msgid, 7, (const uint8_t *)msg, (uint32_t)strlen(msg), 0, &wid) == 0,
     "c1 msgsnd succeeds");
  memset(&wr, 0, sizeof wr);
  ok(wait_wake(c2, &wr, 2000) && wr.wait_id == mwid && wr.rc == 0 &&
         wr.msg_type == 7 && strcmp(wr.data, "hello-ipcd") == 0,
     "c2 receives pushed message wakeup");

  /* /proc/sysvipc text queries */
  char *ptxt = lr_ipcd_sem_proc(c1);
  ok(ptxt && strstr(ptxt, "semid") != NULL, "sem proc text returned");
  free(ptxt);
  ptxt = lr_ipcd_msg_proc(c1);
  ok(ptxt && strstr(ptxt, "msqid") != NULL, "msg proc text returned");
  free(ptxt);
  ptxt = lr_ipcd_shm_proc(c1);
  ok(ptxt && strstr(ptxt, "shmid") != NULL, "shm proc text returned");
  free(ptxt);

  /* Shared initial UTS */
  ok(lr_ipcd_uts_set(c1, &root, 0, "shared-host", 11) == 0, "c1 uts_set nodename");
  ok(lr_ipcd_uts_set(c1, &root, 1, "shared.dom", 10) == 0, "c1 uts_set domainname");
  char nn[LR_IPCD_UTS_LEN + 1], dn[LR_IPCD_UTS_LEN + 1];
  ok(lr_ipcd_uts_get(c2, nn, dn) == 0 && strcmp(nn, "shared-host") == 0 && strcmp(dn, "shared.dom") == 0,
     "c2 reads updated shared UTS");

  lr_creds_t unpriv;
  lr_creds_init(&unpriv);
  lr_creds_start(&unpriv, 1000, 1000);
  ok(lr_ipcd_uts_set(c2, &unpriv, 0, "denied", 6) == -EPERM, "unprivileged uts_set rejected");
  lr_creds_free(&unpriv);
  lr_creds_free(&root);

  lr_ipcd_close(c1);
  lr_ipcd_close(c2);
  kill(dp, SIGTERM);
  int st = 0;
  waitpid(dp, &st, 0);
  ok(WIFEXITED(st) && WEXITSTATUS(st) == 0, "daemon exits cleanly on SIGTERM");
  ok(access(sock, F_OK) != 0, "daemon removes socket on exit");
  rmdir(dir);

  return fails ? 1 : 0;
}

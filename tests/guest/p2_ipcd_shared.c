/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Guest probe for cross-session shared System V IPC and initial UTS daemon. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/utsname.h>
#include <unistd.h>

static int g_fail = 0;

static void check(int cond, const char *msg) {
  if (cond) printf("PASS: %s\n", msg);
  else {
    printf("FAIL: %s (errno=%d %s)\n", msg, errno, strerror(errno));
    g_fail++;
  }
}

struct msgbuf_t {
  long mtype;
  char mtext[64];
};

static int read_file_str(const char *path, char *buf, size_t sz) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sz - 1);
  close(fd);
  if (n < 0) return -1;
  buf[n] = '\0';
  return 0;
}

static void sync_write(const char *path, const char *val) {
  char tmp[256];
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd >= 0) {
    if (write(fd, val, strlen(val)) < 0) { /* ignore */ }
    close(fd);
    rename(tmp, path);
  }
}

static int sync_wait(const char *path, const char *want, int timeout_ms) {
  int elapsed = 0;
  char buf[64];
  while (elapsed < timeout_ms) {
    if (read_file_str(path, buf, sizeof buf) == 0 && strcmp(buf, want) == 0)
      return 1;
    usleep(10000);
    elapsed += 10;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: %s <a|b> <sync_dir>\n", argv[0]);
    return 2;
  }
  const char *role = argv[1];
  const char *sdir = argv[2];
  char f_step[256];
  snprintf(f_step, sizeof f_step, "%s/step", sdir);

  const key_t k_shm = 0x6101;
  const key_t k_sem = 0x6102;
  const key_t k_msg = 0x6103;
  const key_t k_undo = 0x6104;

  if (strcmp(role, "a") == 0) {
    int shmid = shmget(k_shm, 4096, IPC_CREAT | 0666);
    check(shmid >= 0, "a: shmget");
    char *p = shmat(shmid, NULL, 0);
    check(p != (void *)-1, "a: shmat");
    if (p != (void *)-1) strcpy(p, "from-session-a");

    int semid = semget(k_sem, 1, IPC_CREAT | 0666);
    check(semid >= 0, "a: semget");
    check(semctl(semid, 0, SETVAL, 0) == 0, "a: semctl SETVAL 0");

    int u_sem = semget(k_undo, 1, IPC_CREAT | 0666);
    check(u_sem >= 0, "a: undo semget");
    check(semctl(u_sem, 0, SETVAL, 1) == 0, "a: undo semctl SETVAL 1");
    struct sembuf take = { 0, -1, SEM_UNDO };
    check(semop(u_sem, &take, 1) == 0, "a: take undo sem with SEM_UNDO");

    int msgid = msgget(k_msg, IPC_CREAT | 0666);
    check(msgid >= 0, "a: msgget");

    check(sethostname("shared-uts-a", 12) == 0, "a: sethostname");
    sync_write(f_step, "1");

    /* Wait until session B is about to block on sem/msg, then release them. */
    check(sync_wait(f_step, "2", 5000), "a: wait step 2");
    usleep(80000);
    struct sembuf inc = { 0, 1, 0 };
    check(semop(semid, &inc, 1) == 0, "a: wake b semop");
    struct msgbuf_t m = { 42, "msg-from-a" };
    check(msgsnd(msgid, &m, strlen(m.mtext) + 1, 0) == 0, "a: wake b msgrcv");

    /* Verify b's SHM write and nattch = 2. */
    check(sync_wait(f_step, "3", 5000), "a: wait step 3");
    check(p != (void *)-1 && strcmp(p, "from-session-b") == 0, "a: saw b SHM write");
    struct shmid_ds ds;
    memset(&ds, 0, sizeof ds);
    check(shmctl(shmid, IPC_STAT, &ds) == 0 && ds.shm_nattch == 2, "a: shm_nattch == 2");
    check(shmctl(shmid, IPC_RMID, NULL) == 0, "a: shm IPC_RMID");
    if (p != (void *)-1) shmdt(p);
    sync_write(f_step, "3a");

    /* Keep undo sem held until step 4, then exit so daemon applies SEM_UNDO. */
    check(sync_wait(f_step, "4", 5000), "a: wait step 4");
    usleep(50000);
    return g_fail ? 1 : 0;
  }

  /* Role B */
  check(sync_wait(f_step, "1", 5000), "b: wait step 1");

  int shmid = shmget(k_shm, 0, 0);
  check(shmid >= 0, "b: shmget existing");
  char *p = shmat(shmid, NULL, 0);
  check(p != (void *)-1, "b: shmat");
  check(p != (void *)-1 && strcmp(p, "from-session-a") == 0, "b: saw a SHM write");

  int semid = semget(k_sem, 0, 0);
  int u_sem = semget(k_undo, 0, 0);
  int msgid = msgget(k_msg, 0);
  check(semid >= 0 && u_sem >= 0 && msgid >= 0, "b: sees sem/undo/msg from a");

  /* Verify /proc/sysvipc entries reflect shared objects. */
  char pbuf[4096];
  char idstr[32];
  snprintf(idstr, sizeof idstr, "%d", shmid);
  check(read_file_str("/proc/sysvipc/shm", pbuf, sizeof pbuf) == 0 && strstr(pbuf, idstr) != NULL,
        "b: /proc/sysvipc/shm lists shared segment");
  snprintf(idstr, sizeof idstr, "%d", semid);
  check(read_file_str("/proc/sysvipc/sem", pbuf, sizeof pbuf) == 0 && strstr(pbuf, idstr) != NULL,
        "b: /proc/sysvipc/sem lists shared sem");
  snprintf(idstr, sizeof idstr, "%d", msgid);
  check(read_file_str("/proc/sysvipc/msg", pbuf, sizeof pbuf) == 0 && strstr(pbuf, idstr) != NULL,
        "b: /proc/sysvipc/msg lists shared msgq");

  /* Verify shared initial UTS via uname and /proc/sys/kernel/hostname. */
  struct utsname u;
  check(uname(&u) == 0 && strcmp(u.nodename, "shared-uts-a") == 0, "b: uname sees shared nodename");
  check(read_file_str("/proc/sys/kernel/hostname", pbuf, sizeof pbuf) == 0 &&
            strncmp(pbuf, "shared-uts-a", 12) == 0,
        "b: /proc/sys/kernel/hostname sees shared nodename");

  /* Test blocking semop and msgrcv woken by session A. */
  sync_write(f_step, "2");
  struct sembuf dec = { 0, -1, 0 };
  check(semop(semid, &dec, 1) == 0, "b: blocking semop woken by a");
  struct msgbuf_t rm;
  memset(&rm, 0, sizeof rm);
  ssize_t rn = msgrcv(msgid, &rm, sizeof rm.mtext, 42, 0);
  check(rn > 0 && strcmp(rm.mtext, "msg-from-a") == 0, "b: blocking msgrcv woken by a");

  if (p != (void *)-1) strcpy(p, "from-session-b");
  sync_write(f_step, "3");
  check(sync_wait(f_step, "3a", 5000), "b: wait step 3a");

  /* Block on undo sem until session A exits and daemon applies SEM_UNDO. */
  sync_write(f_step, "4");
  check(semop(u_sem, &dec, 1) == 0, "b: SEM_UNDO on session a exit woke b");

  if (p != (void *)-1) shmdt(p);
  semctl(semid, 0, IPC_RMID);
  semctl(u_sem, 0, IPC_RMID);
  msgctl(msgid, IPC_RMID, NULL);

  /* Private unshare(CLONE_NEWIPC | CLONE_NEWUTS) must stay isolated. */
  check(unshare(CLONE_NEWIPC | CLONE_NEWUTS) == 0, "b: unshare NEWIPC|NEWUTS");
  check(shmget(k_shm, 0, 0) < 0 && errno == ENOENT, "b: private IPC ns isolated from daemon");
  check(sethostname("private-uts-b", 13) == 0, "b: private sethostname");
  check(uname(&u) == 0 && strcmp(u.nodename, "private-uts-b") == 0, "b: private uname updated");

  return g_fail ? 1 : 0;
}

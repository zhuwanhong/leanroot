// pid 命名空间里报出来的号：System V IPC 记的号（shm_cpid / shm_lpid、semctl GETPID、msg_lspid / msg_lrpid）、
// SCM_CREDENTIALS 收到的 pid、signalfd 读出来的 ssi_pid、waitid 的 si_pid —— 都照「读的那个」所在的那一层翻（看不见的是 0）。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。号本身每次不一样，只报「是谁」（自己 / 1 号 / 外面看见的那个号 / 0）。
// 用法：pidns2 <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int pfd[2], qfd[2];  // 父 → 孩子、孩子 → 父 的「接着来」
static void say(int fd, int v) {
  if (write(fd, &v, sizeof v) != sizeof v) _exit(9);
}
static int hear(int fd) {
  int v = -1;
  if (read(fd, &v, sizeof v) != sizeof v) _exit(9);
  return v;
}
static const char *who(long v, long self, long one, long outer) {  // 号 → 「是谁」
  static char b[8][48];
  static int k;
  char *o = b[k++ & 7];
  if (v == 0) snprintf(o, 48, "0");
  else if (v == self) snprintf(o, 48, "自己");
  else if (v == one && one) snprintf(o, 48, "里面的 1 号");
  else if (v == outer && outer) snprintf(o, 48, "孩子在外面的号");
  else snprintf(o, 48, "别的（%ld）", v);
  return o;
}
static int send_cred(int s) {  // 发一个带 SCM_CREDENTIALS 的（自己的 pid / uid / gid）
  struct ucred uc = {getpid(), getuid(), getgid()};
  char cb[CMSG_SPACE(sizeof uc)];
  memset(cb, 0, sizeof cb);
  char x = 'c';
  struct iovec iv = {&x, 1};
  struct msghdr m = {.msg_iov = &iv, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  struct cmsghdr *c = CMSG_FIRSTHDR(&m);
  c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_CREDENTIALS, c->cmsg_len = CMSG_LEN(sizeof uc);
  memcpy(CMSG_DATA(c), &uc, sizeof uc);
  return sendmsg(s, &m, 0) == 1 ? 0 : -errno;
}
static long recv_cred(int s) {  // 收一个，回 cred 里的 pid（没有 -1）
  char cb[CMSG_SPACE(sizeof(struct ucred))], x;
  struct iovec iv = {&x, 1};
  struct msghdr m = {.msg_iov = &iv, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  if (recvmsg(s, &m, 0) != 1) return -2;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
      struct ucred uc;
      memcpy(&uc, CMSG_DATA(c), sizeof uc);
      return uc.pid;
    }
  return -1;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) || pipe(pfd) || pipe(qfd)) return 1;
  int one = 1;
  setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
  setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
  const int shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600), sem = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600), msq = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
  if (shm < 0 || sem < 0 || msq < 0) {
    printf("ipc: %s\n", strerror(errno));
    return 1;
  }
  // 外面先占着几样：父进程 semop、msgsnd（记的是外面的号）
  struct sembuf up = {0, 1, 0};
  semop(sem, &up, 1);
  struct {
    long t;
    char c;
  } mb = {1, 'a'};
  msgsnd(msq, &mb, 1, 0);
  if (unshare(CLONE_NEWPID)) {
    printf("unshare: %s\n", strerror(errno));
    return 1;
  }
  sigset_t ss;
  sigemptyset(&ss);
  sigaddset(&ss, SIGUSR1);
  sigprocmask(SIG_BLOCK, &ss, NULL);
  fflush(stdout);
  const pid_t kid = fork();
  if (kid == 0) {  // 里面的 1 号
    const long me = getpid();
    struct shmid_ds sd;
    struct msqid_ds md;
    shmctl(shm, IPC_STAT, &sd);
    printf("I1 里面看外面建的 shm：cpid=%s；semctl GETPID（外面 semop 的）=%s；msg_lspid（外面发的）=%s\n", who(sd.shm_cpid, me, 1, 0),
           who(semctl(sem, 0, GETPID), me, 1, 0), (msgctl(msq, IPC_STAT, &md), who(md.msg_lspid, me, 1, 0)));
    void *a = shmat(shm, NULL, 0);
    shmctl(shm, IPC_STAT, &sd);
    printf("I2 里面 shmat 之后 lpid=%s\n", who(sd.shm_lpid, me, 1, 0));
    if (a != (void *)-1) shmdt(a);
    semop(sem, &up, 1);
    printf("I3 里面 semop 之后 GETPID=%s\n", who(semctl(sem, 0, GETPID), me, 1, 0));
    char rb[8];
    msgrcv(msq, rb, 1, 0, 0);
    msgctl(msq, IPC_STAT, &md);
    printf("I4 里面 msgrcv 之后 lrpid=%s\n", who(md.msg_lrpid, me, 1, 0));
    msgsnd(msq, &mb, 1, 0);
    msgctl(msq, IPC_STAT, &md);
    printf("I5 里面 msgsnd 之后 lspid=%s\n", who(md.msg_lspid, me, 1, 0));
    // SCM_CREDENTIALS：外面发来的（外面的看不见 → 0）；自己发出去的（外面收）
    say(qfd[1], 1);
    printf("C1 里面收外面发的 cred.pid=%s\n", who(recv_cred(sv[1]), me, 1, 0));
    const int c2 = send_cred(sv[1]);
    printf("C2 里面发 cred（pid 填自己的 %ld）=%s\n", me, c2 ? strerror(-c2) : "ok");
    fflush(stdout);
    say(qfd[1], 9); /* 打完 C2 外面才打 C3（2026-11-20：满负载的 QEMU 上两边的先后反过一次 —— 判据自己的竞争） */
    // signalfd：外面发来的 SIGUSR1（ssi_pid 0）、里面孙子发来的（孙子的号）
    int sfd = signalfd(-1, &ss, 0);
    say(qfd[1], 2);
    struct signalfd_siginfo si;
    if (read(sfd, &si, sizeof si) == sizeof si) printf("F1 里面 signalfd 读外面发的 SIGUSR1：ssi_pid=%s\n", who((long)si.ssi_pid, me, 1, 0));
    fflush(stdout);
    pid_t g = fork();
    if (g == 0) {
      kill(getppid(), SIGUSR1);
      _exit(3);
    }
    if (read(sfd, &si, sizeof si) == sizeof si) printf("F2 里面 signalfd 读孙子发的：ssi_pid 是孙子=%s\n", si.ssi_pid == (unsigned)g ? "yes" : "no");
    siginfo_t wi;
    memset(&wi, 0, sizeof wi);
    long wr = waitid(P_PID, (id_t)g, &wi, WEXITED);
    printf("W1 里面 waitid 孙子=%s si_pid 是孙子=%s si_code=%d si_status=%d\n", wr ? strerror(errno) : "ok", wi.si_pid == g ? "yes" : "no", wi.si_code, wi.si_status);
    fflush(stdout);
    say(qfd[1], 3);
    hear(pfd[0]);
    _exit(0);
  }
  // 外面（父）
  const long me = getpid();
  hear(qfd[0]);
  if (send_cred(sv[0])) printf("C0 外面发 cred: %s\n", strerror(errno));
  const char *c3 = who(recv_cred(sv[0]), me, 1, kid);
  hear(qfd[0]);
  printf("C3 外面收里面发的 cred.pid=%s\n", c3);
  hear(qfd[0]);
  kill(kid, SIGUSR1);
  hear(qfd[0]);
  struct shmid_ds sd;
  struct msqid_ds md;
  shmctl(shm, IPC_STAT, &sd);
  msgctl(msq, IPC_STAT, &md);
  printf("O1 外面看：shm lpid=%s semctl GETPID=%s msg lspid=%s lrpid=%s\n", who(sd.shm_lpid, me, 1, kid), who(semctl(sem, 0, GETPID), me, 1, kid),
         who(md.msg_lspid, me, 1, kid), who(md.msg_lrpid, me, 1, kid));
  say(pfd[1], 1);
  siginfo_t wi;
  memset(&wi, 0, sizeof wi);
  long wr = waitid(P_PID, (id_t)kid, &wi, WEXITED);
  printf("W2 外面 waitid 里面的 1 号=%s si_pid=%s si_code=%d\n", wr ? strerror(errno) : "ok", who(wi.si_pid, me, 1, kid), wi.si_code);
  shmctl(shm, IPC_RMID, NULL);
  semctl(sem, 0, IPC_RMID);
  msgctl(msq, IPC_RMID, NULL);
  return 0;
}

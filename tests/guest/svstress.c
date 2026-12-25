// System V 信号量 / 消息队列的并发判据：很多进程同时抢、同时等、同时被叫醒 —— 叫醒的那条路（leanroot 里是 PTRACE_INTERRUPT 把线程从
// ppoll 里叫出来）漏一次，就有一个进程永远睡下去；多放一次，计数就对不上。结果是确定的（跟哪台机器无关），原生跑和 leanroot 里跑逐行比。
// 用法：svstress <键的底数> [进程数] [每个进程几轮]
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

union semun {
  int val;
  struct semid_ds *buf;
  unsigned short *array;
};
struct mbuf {
  long type;
  int from, seq;
};

static int sop(int id, int num, int op, int flg) {
  struct sembuf b = {(unsigned short)num, (short)op, (short)flg};
  int rc;
  while ((rc = semop(id, &b, 1)) < 0 && errno == EINTR) {}
  return rc;
}
static int reap_all(int n) {
  int bad = 0;
  for (int i = 0; i < n; i++) {
    int st = 0;
    if (wait(&st) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) bad++;
  }
  return bad;
}
static void on_usr1(int s) { (void)s; }
static void on_alarm(int s) {
  (void)s;
  static const char m[] = "超时：有人睡下去没被叫醒\n";
  if (write(1, m, sizeof m - 1) < 0) {}
  kill(0, SIGKILL);
}

int main(int argc, char **argv) {
  key_t base = argc > 1 ? (key_t)atoi(argv[1]) : 0x53540000;
  int nproc = argc > 2 ? atoi(argv[2]) : 6, rounds = argc > 3 ? atoi(argv[3]) : 300;
  setpgid(0, 0);
  signal(SIGALRM, on_alarm);
  alarm(120);

  /* 一：信号量当互斥锁，护着共享内存里的一个数。每个进程带着 SEM_UNDO 拿、放 */
  int sem = semget(base + 1, 2, IPC_CREAT | 0600);
  int shm = shmget(base + 2, 4096, IPC_CREAT | 0600);
  long *cnt = shmat(shm, NULL, 0);
  if (sem < 0 || shm < 0 || cnt == (void *)-1) {
    printf("建不出来: %s\n", strerror(errno));
    return 1;
  }
  { /* /proc/sysvipc/shm 里有刚建的那一段（ipcs -m 读的就是它） */
    char line[512];
    FILE *f = fopen("/proc/sysvipc/shm", "r");
    int first = 1, hdr = 0, found = 0, k = 0, sid = 0;
    unsigned perms = 0, cpid = 0, lpid = 0;
    unsigned long size = 0, nattch = 0;
    while (f && !found && fgets(line, sizeof line, f)) {
      if (first) {
        first = 0;
        hdr = !strncmp(line, "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime", 121);
      } else if (atoi(line) == base + 2) {
        found = 1;
        sscanf(line, "%d %d %o %lu %u %u %lu", &k, &sid, &perms, &size, &cpid, &lpid, &nattch);
      }
    }
    if (f) fclose(f);
    printf("/proc/sysvipc/shm：表头对=%d 有刚建的那一段=%d id对=%d perms=%o size=%lu cpid是我=%d nattch=%lu\n", hdr, found, sid == shm, perms, size, cpid == (unsigned)getpid(), nattch);
  }
  union semun u;
  u.val = 1;
  semctl(sem, 0, SETVAL, u);
  *cnt = 0;
  for (int i = 0; i < nproc; i++)
    if (!fork()) {
      for (int k = 0; k < rounds; k++) {
        if (sop(sem, 0, -1, SEM_UNDO) != 0) _exit(2);
        long v = *cnt;
        if ((k & 15) == 0) usleep(0); /* 拿着锁让一下：别人这时都得等 */
        *cnt = v + 1;
        if (sop(sem, 0, +1, SEM_UNDO) != 0) _exit(3);
      }
      _exit(0);
    }
  int bad = reap_all(nproc);
  printf("互斥：%d 个进程各 %d 轮，出错的 %d 个，数到 %ld（该是 %ld），锁的值 %d，还有人等 %d\n", nproc, rounds, bad, *cnt, (long)nproc * rounds, semctl(sem, 0, GETVAL),
         semctl(sem, 0, GETNCNT));

  /* 二：生产者 / 消费者 —— 一个「空位」信号量、一个「货」信号量，都从 0 / 3 起，来回倒 */
  u.val = 3;
  semctl(sem, 0, SETVAL, u); /* 空位 */
  u.val = 0;
  semctl(sem, 1, SETVAL, u); /* 货 */
  *cnt = 0;
  int half = nproc / 2 ? nproc / 2 : 1;
  for (int i = 0; i < half; i++)
    if (!fork()) { /* 生产 */
      for (int k = 0; k < rounds; k++) {
        if (sop(sem, 0, -1, 0) != 0) _exit(2);
        if (sop(sem, 1, +1, 0) != 0) _exit(3);
      }
      _exit(0);
    }
  for (int i = 0; i < half; i++)
    if (!fork()) { /* 消费 */
      for (int k = 0; k < rounds; k++) {
        if (sop(sem, 1, -1, 0) != 0) _exit(4);
        if (sop(sem, 0, +1, 0) != 0) _exit(5);
      }
      _exit(0);
    }
  bad = reap_all(half * 2);
  printf("生产 / 消费：各 %d 个进程 %d 轮，出错的 %d 个，空位 %d、货 %d\n", half, rounds, bad, semctl(sem, 0, GETVAL), semctl(sem, 1, GETVAL));

  /* 三：消息队列 —— 每个发的人发 rounds 条（类型 = 它的编号 + 1），队列只装得下几条（一直在满 / 空之间）；每个编号有一个收的人只收自己那一类，
     核对条数和顺序 */
  int mq = msgget(base + 3, IPC_CREAT | 0600);
  struct msqid_ds ds;
  msgctl(mq, IPC_STAT, &ds);
  ds.msg_qbytes = 5 * (sizeof(struct mbuf) - sizeof(long));
  msgctl(mq, IPC_SET, &ds);
  for (int i = 0; i < half; i++) {
    if (!fork()) {
      for (int k = 0; k < rounds; k++) {
        struct mbuf m = {i + 1, i, k};
        int rc;
        while ((rc = msgsnd(mq, &m, sizeof m - sizeof(long), 0)) < 0 && errno == EINTR) {}
        if (rc != 0) _exit(2);
      }
      _exit(0);
    }
    if (!fork()) {
      for (int k = 0; k < rounds; k++) {
        struct mbuf m;
        long n;
        while ((n = msgrcv(mq, &m, sizeof m - sizeof(long), i + 1, 0)) < 0 && errno == EINTR) {}
        if (n != (long)(sizeof m - sizeof(long)) || m.type != i + 1 || m.from != i || m.seq != k) _exit(3);
      }
      _exit(0);
    }
  }
  bad = reap_all(half * 2);
  msgctl(mq, IPC_STAT, &ds);
  printf("消息队列：%d 对收发各 %d 条，出错的 %d 个，队列里剩 %lu 条\n", half, rounds, bad, (unsigned long)ds.msg_qnum);

  /* 四：等着的人一边等、一边不停地被有处理函数的信号打断（EINTR 之后重来）—— 结果不能多、不能少 */
  u.val = 0;
  semctl(sem, 0, SETVAL, u);
  /* 处理函数在 fork **之前**装好、孩子继承：原来孩子自己装，而捣乱的那个一 fork 出来就开始发 —— 机器忙的时候信号先到、处理函数还没装上，
     孩子照默认动作被杀（退出 138），判据红在一个跟模拟无关的竞争上（2026-11-19 完整检查里撞到过一次） */
  struct sigaction usr1;
  memset(&usr1, 0, sizeof usr1);
  usr1.sa_handler = on_usr1; /* 什么都不干：只要「有处理函数」 */
  sigaction(SIGUSR1, &usr1, NULL);
  pid_t waiter = fork();
  if (!waiter) {
    for (int k = 0; k < rounds; k++)
      if (sop(sem, 0, -1, 0) != 0) _exit(2);
    _exit(0);
  }
  pid_t pest = fork();
  if (!pest) {
    for (;;) {
      kill(waiter, SIGUSR1);
      usleep(300);
    }
  }
  for (int k = 0; k < rounds; k++) {
    sop(sem, 0, +1, 0);
    if ((k & 7) == 0) usleep(200);
  }
  int st = 0;
  waitpid(waiter, &st, 0);
  kill(pest, SIGKILL);
  waitpid(pest, NULL, 0);
  printf("一边等一边被信号打断：退出 %d，值 %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st), semctl(sem, 0, GETVAL));

  shmdt(cnt);
  shmctl(shm, IPC_RMID, NULL);
  semctl(sem, 0, IPC_RMID);
  msgctl(mq, IPC_RMID, NULL);
  return 0;
}

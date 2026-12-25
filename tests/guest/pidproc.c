// pid 命名空间里 /proc 剩下那几处带号的、System V 记下的号在那个进程退出以后：
// /proc/<pid>/sched 第一行「名字 (号, #threads: N)」、/proc/<pid>/task/<tid>/children（孩子的号，空格隔开）、/proc/loadavg 最后那个号（这一层最近给出去的号）
// 都照 /proc 挂在的那一层报；System V 记下的号（shm_cpid / shm_lpid、semctl GETPID、msg_lspid）在那个进程退出了、还没收尸 / 收了尸以后都照样翻得出来
// （内核记的是 struct pid、拿着引用）。原来：此前这几处报的是外面那一层的号；退出了的翻出来是 0。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。整个在新的 pid 命名空间里跑（号是确定的：1、2、3……）。
// 用法：pidproc <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void first_line(const char *path, char *out, size_t n) {
  FILE *f = fopen(path, "r");
  out[0] = 0;
  if (!f) {
    snprintf(out, n, "%s", strerror(errno));
    return;
  }
  if (fgets(out, (int)n, f)) out[strcspn(out, "\n")] = 0;
  fclose(f);
}
// sched 第一行只要「(号, #threads: N)」那一段（名字前面是程序名、后面的空格数跟名字长短有关）
static const char *sched_ids(const char *pid, char *out, size_t n) {
  char p[64], l[256];
  snprintf(p, sizeof p, "/proc/%s/sched", pid);
  first_line(p, l, sizeof l);
  const char *a = strrchr(l, '(');
  snprintf(out, n, "%s", a ? a : l);
  return out;
}
static const char *loadavg_last(char *out, size_t n) {
  char l[256];
  first_line("/proc/loadavg", l, sizeof l);
  const char *a = strrchr(l, ' ');
  snprintf(out, n, "%s", a ? a + 1 : l);
  return out;
}

union semun {
  int val;
  struct semid_ds *buf;
  unsigned short *array;
};

static int inside(void) {
  char a[256], b[256], c[256];
  mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
  if (mount("proc", "/proc", "proc", 0, NULL)) printf("重挂 /proc=%s\n", strerror(errno));
  printf("Q1 1 号的 sched=%s\n", sched_ids("self", a, sizeof a));
  // 孩子 2（它再生一个孙子 3），都等着
  int go[2], ready[2];
  if (pipe(go) || pipe(ready)) return 1;
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    pid_t g = fork();
    if (g == 0) {
      char x;
      if (read(go[0], &x, 1) < 0) _exit(1);
      _exit(0);
    }
    if (write(ready[1], "r", 1) != 1) _exit(1);
    char x;
    if (read(go[0], &x, 1) < 0) _exit(1);
    waitpid(g, NULL, 0);
    _exit(0);
  }
  char x;
  if (read(ready[0], &x, 1) != 1) return 1;
  char kp[16];
  snprintf(kp, sizeof kp, "%d", (int)k);
  char path[64];
  first_line("/proc/1/task/1/children", a, sizeof a);
  snprintf(path, sizeof path, "/proc/%d/task/%d/children", (int)k, (int)k);
  first_line(path, b, sizeof b);
  printf("Q2 孩子=%d 1 号的 children=[%s] 孩子的 children=[%s]\n", (int)k, a, b);
  printf("Q3 孩子的 sched=%s loadavg 最后那个号=%s\n", sched_ids(kp, a, sizeof a), loadavg_last(c, sizeof c));
  if (write(go[1], "gg", 2) != 2) return 1;
  waitpid(k, NULL, 0);

  // System V：孩子建 / 动一下，退出；没收尸时看一回、收了尸再看一回
  int shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
  int sem = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
  int msq = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
  fflush(stdout);
  pid_t z = fork();
  if (z == 0) {
    void *m = shmat(shm, NULL, 0);
    if (m != (void *)-1) shmdt(m);
    struct sembuf op = {0, 1, 0};
    semop(sem, &op, 1);
    struct {
      long t;
      char c[4];
    } msg = {1, "hi"};
    msgsnd(msq, &msg, sizeof msg.c, 0);
    _exit(0);
  }
  // 等它变成僵尸（/proc/<号>/stat 的状态是 Z）
  char zp[64];
  snprintf(zp, sizeof zp, "/proc/%d/stat", (int)z);
  for (int i = 0; i < 400; i++) {
    first_line(zp, a, sizeof a);
    const char *r = strrchr(a, ')');
    if (r && r[1] == ' ' && r[2] == 'Z') break;
    usleep(5000);
  }
  for (int round = 0; round < 2; round++) {
    struct shmid_ds sd;
    struct msqid_ds md;
    shmctl(shm, IPC_STAT, &sd);
    msgctl(msq, IPC_STAT, &md);
    const int gp = semctl(sem, 0, GETPID);
    printf("Q4 %s：孩子=%d shm_cpid=%d shm_lpid=%d semctl GETPID=%d msg_lspid=%d\n", round ? "收了尸以后" : "退出了没收尸", (int)z, (int)sd.shm_cpid, (int)sd.shm_lpid, gp,
           (int)md.msg_lspid);
    if (!round) waitpid(z, NULL, 0);
  }
  shmctl(shm, IPC_RMID, NULL);
  semctl(sem, 0, IPC_RMID);
  msgctl(msq, IPC_RMID, NULL);
  printf("Q5 最后 loadavg 最后那个号=%s\n", loadavg_last(c, sizeof c));
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  if (unshare(CLONE_NEWPID | CLONE_NEWNS)) {
    printf("unshare=%s\n", strerror(errno));
    return 1;
  }
  fflush(stdout);
  pid_t p = fork();
  if (p == 0) _exit(inside());
  int st;
  waitpid(p, &st, 0);
  printf("完 %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  return 0;
}

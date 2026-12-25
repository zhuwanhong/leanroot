// waitid：其他宿主原来整个没有（ENOSYS）。P_ALL / P_PID / P_PGID；WEXITED / WSTOPPED / WCONTINUED / WNOHANG / WNOWAIT；
// 没有孩子 ECHILD、参数不对 EINVAL；siginfo 的 si_signo / si_code / si_status / si_pid / si_uid。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：waitid <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
static const char *code(int c) {
  switch (c) {
    case CLD_EXITED: return "EXITED";
    case CLD_KILLED: return "KILLED";
    case CLD_DUMPED: return "DUMPED";
    case CLD_STOPPED: return "STOPPED";
    case CLD_CONTINUED: return "CONTINUED";
    case 0: return "0";
  }
  return "?";
}
static void show(const char *tag, long r, const siginfo_t *si, pid_t want) {
  printf("%s %s signo=%d code=%s status=%d pid 对=%s\n", tag, R(r), si->si_signo, code(si->si_code), si->si_status, si->si_pid == want ? "yes" : si->si_pid == 0 ? "0" : "no");
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  siginfo_t si;
  printf("W0 没有孩子=%s 选项是 0=%s idtype 不认得=%s P_PID 号 0=%s\n", R(waitid(P_ALL, 0, &si, WEXITED)), R(waitid(P_ALL, 0, &si, 0)),
         R(waitid((idtype_t)7, 0, &si, WEXITED)), R(waitid(P_PID, 0, &si, WEXITED)));
  fflush(stdout);
  // 退出码 7：先 WNOWAIT 看一眼（不收）、再收、再收 ECHILD
  pid_t k = fork();
  if (k == 0) _exit(7);
  memset(&si, 0, sizeof si);
  long r = waitid(P_PID, (id_t)k, &si, WEXITED | WNOWAIT);
  show("W1 WNOWAIT", r, &si, k);
  memset(&si, 0, sizeof si);
  r = waitid(P_PID, (id_t)k, &si, WEXITED);
  show("W1 收", r, &si, k);
  printf("W1 再收=%s\n", R(waitid(P_PID, (id_t)k, &si, WEXITED)));
  // WNOHANG：还在跑的 —— 0、si_pid 清零
  int pp[2];
  if (pipe(pp)) return 1;
  fflush(stdout);
  k = fork();
  if (k == 0) {
    char c;
    close(pp[1]);
    if (read(pp[0], &c, 1) < 0) {
    }
    _exit(0);
  }
  close(pp[0]);
  memset(&si, 0, sizeof si);
  si.si_pid = 12345, si.si_signo = 99;
  r = waitid(P_PID, (id_t)k, &si, WEXITED | WNOHANG);
  printf("W2 WNOHANG 还在跑=%s si_pid=%d si_signo=%d\n", R(r), si.si_pid, si.si_signo);
  close(pp[1]);
  waitid(P_PID, (id_t)k, &si, WEXITED);
  // 被 SIGTERM 杀掉
  fflush(stdout);
  k = fork();
  if (k == 0) {
    pause();
    _exit(0);
  }
  usleep(100000);
  kill(k, SIGTERM);
  memset(&si, 0, sizeof si);
  r = waitid(P_PID, (id_t)k, &si, WEXITED);
  show("W3 被杀", r, &si, k);
  // 停、继续
  fflush(stdout);
  k = fork();
  if (k == 0) {
    for (;;) pause();
  }
  usleep(100000);
  kill(k, SIGSTOP);
  memset(&si, 0, sizeof si);
  r = waitid(P_PID, (id_t)k, &si, WSTOPPED);
  show("W4 停了", r, &si, k);
  kill(k, SIGCONT);
  memset(&si, 0, sizeof si);
  r = waitid(P_PID, (id_t)k, &si, WCONTINUED);
  show("W4 继续了", r, &si, k);
  memset(&si, 0, sizeof si);
  r = waitid(P_PID, (id_t)k, &si, WSTOPPED | WCONTINUED | WNOHANG);
  printf("W4 都报过了 WNOHANG=%s si_pid=%d\n", R(r), si.si_pid);
  kill(k, SIGKILL);
  waitid(P_PID, (id_t)k, &si, WEXITED);
  // P_PGID：孩子自己一个组
  fflush(stdout);
  k = fork();
  if (k == 0) {
    setpgid(0, 0);
    usleep(100000);
    _exit(3);
  }
  setpgid(k, k);
  memset(&si, 0, sizeof si);
  r = waitid(P_PGID, (id_t)k, &si, WEXITED);
  show("W5 P_PGID", r, &si, k);
  // si_uid：孩子换成 1000 再退
  fflush(stdout);
  k = fork();
  if (k == 0) {
    if (setresuid(1000, 1000, 1000)) _exit(9);
    _exit(0);
  }
  memset(&si, 0, sizeof si);
  r = waitid(P_ALL, 0, &si, WEXITED);
  printf("W6 si_uid=%d status=%d\n", (int)si.si_uid, si.si_status);
  return 0;
}

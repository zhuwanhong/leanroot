// seccomp 过滤器真的生效：ERRNO 回那个错、TRAP 给 SIGSYS（si_code、si_errno、si_syscall、si_arch 对得上）、
// fork 出来的、exec 之后的照样被管着、KILL_PROCESS 被 SIGSYS 杀掉、几个过滤器取最「重」的那个、TSYNC 管到别的线程；
// 不合规矩的过滤器 EINVAL；GET_ACTION_AVAIL；PR_GET_SECCOMP 和 /proc/self/status 的 Seccomp 那一行（装之前 0、装了 2）；
// TRACE 没有跟踪的回 ENOSYS；严格模式：read / write / exit 行、别的被 SIGKILL 杀掉。判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
// 用法：secfilt <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#define MY_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define MY_ARCH AUDIT_ARCH_AARCH64
#endif

static const char *R(long r) { return r >= 0 ? "ok" : strerror(errno); }
#define NR_OFF offsetof(struct seccomp_data, nr)
// 一个过滤器：nr 号的系统调用回 action，别的放行
static long install1(int nr, unsigned action, unsigned flags) {
  struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR_OFF),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, action),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog p = {4, f};
  return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &p);
}
static long bad(struct sock_filter *f, unsigned short n) {
  struct sock_fprog p = {n, f};
  return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p);
}
static int status_seccomp(void) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  int v = -1;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "Seccomp:", 8)) v = atoi(line + 8);
  if (f) fclose(f);
  return v;
}
static volatile int got_sig, got_code, got_errno, got_call, got_arch;
static void on_sys(int sig, siginfo_t *si, void *uc) {
  (void)uc;
  got_sig = sig, got_code = si->si_code, got_errno = si->si_errno, got_call = si->si_syscall, got_arch = (int)si->si_arch;
}
static int child_status(void (*fn)(void)) {
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    alarm(20);
    fn();
    fflush(stdout);
    _exit(0);
  }
  int st = 0;
  waitpid(k, &st, 0);
  return st;
}
static const char *how(int st) {  // 轮着用几块：一个 printf 里能调好几次
  static char bs[4][64];
  static int k;
  char *b = bs[k++ & 3];
  if (WIFSIGNALED(st)) snprintf(b, 64, "被信号 %d 杀掉", WTERMSIG(st));
  else snprintf(b, 64, "退出 %d", WEXITSTATUS(st));
  return b;
}

static void k_getuid(void) {
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  if (install1(SYS_getuid, SECCOMP_RET_KILL_PROCESS, 0)) printf("install: %s\n", strerror(errno));
  fflush(stdout);
  syscall(SYS_getuid);
  printf("没被杀\n");
}
static void k_strict(void) {
  if (write(1, "", 0) < 0) {
  }
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_STRICT, 0, NULL)) {
    printf("strict: %s\n", strerror(errno));
    return;
  }
  const char m[] = "S9 严格模式里 write 行\n";
  if (write(1, m, sizeof m - 1) < 0) {
  }
  syscall(SYS_getpid);
  syscall(SYS_exit, 0);
}
static void k_strict_exit(void) {
  syscall(SYS_seccomp, SECCOMP_SET_MODE_STRICT, 0, NULL);
  syscall(SYS_exit, 7);
}
static volatile int thr_go, thr_res;
static void *thr(void *a) {
  (void)a;
  while (!thr_go) usleep(1000);
  struct utsname u;
  thr_res = uname(&u) ? errno : 0;
  return NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc == 2 && !strcmp(argv[1], "--child")) {  // exec 之后的那一个：过滤器还在
    struct utsname u;
    printf("S3 exec 之后 uname=%s\n", R(uname(&u)));
    return 0;
  }
  if (argc < 2) return 2;
  if (mkdir(argv[1], 0755)) {
    perror("mkdir");
    return 1;
  }
  // 装之前
  printf("S0 一开始 PR_GET_SECCOMP=%d status 里的 Seccomp=%d\n", prctl(PR_GET_SECCOMP), status_seccomp());
  unsigned a1 = SECCOMP_RET_ALLOW, a2 = 0x12340000;
  printf("S0 GET_ACTION_AVAIL ALLOW=%s 不认得的=%s\n", R(syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &a1)),
         R(syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &a2)));
  // 这几个在孩子里装（父进程这时候还什么都没装：严格模式只能从「没有」进去）
  printf("S5 KILL_PROCESS：%s\n", how(child_status(k_getuid)));
  const int s9a = child_status(k_strict), s9b = child_status(k_strict_exit);
  printf("S9 严格模式：碰了 getpid 的%s；只 exit 的%s\n", how(s9a), how(s9b));
  // 不合规矩的
  struct sock_filter jmp[] = {BPF_JUMP(BPF_JMP | BPF_JA, 5, 0, 0), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
  struct sock_filter ldb[] = {BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
  struct sock_filter far[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 64), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
  struct sock_filter noret[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0), BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0)};
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  printf("S1 不合规矩：空的=%s 跳出去=%s 读一个字节=%s 读过了头=%s 末尾不是 RET=%s\n", R(bad(jmp, 0)), R(bad(jmp, 2)), R(bad(ldb, 2)), R(bad(far, 2)),
         R(bad(noret, 2)));
  // TSYNC：先起一条线程
  pthread_t th;
  pthread_create(&th, NULL, thr, NULL);
  long i1 = install1(SYS_uname, SECCOMP_RET_ERRNO | EACCES, SECCOMP_FILTER_FLAG_TSYNC);
  struct utsname u;
  long ur = uname(&u);
  int ue = errno;
  printf("S2 装 uname 回 EACCES=%s uname=%s getpid 照常=%s 之后 PR_GET_SECCOMP=%d status 里的 Seccomp=%d\n", R(i1), ur ? strerror(ue) : "ok",
         getpid() > 0 ? "yes" : "no", prctl(PR_GET_SECCOMP), status_seccomp());
  thr_go = 1;
  pthread_join(th, NULL);
  printf("S2 TSYNC：别的线程 uname=%s\n", thr_res ? strerror(thr_res) : "ok");
  // 再装一个：uname 回 EPERM —— 两个里取「重」的：ERRNO 一样重，取后装的那个（内核：同一档里先碰到的是后装的）
  install1(SYS_uname, SECCOMP_RET_ERRNO | EPERM, 0);
  ur = uname(&u);
  printf("S2 再装一个 EPERM 的：uname=%s\n", ur ? strerror(errno) : "ok");
  // TRAP
  struct sigaction sa = {.sa_sigaction = on_sys, .sa_flags = SA_SIGINFO};
  sigaction(SIGSYS, &sa, NULL);
  install1(SYS_getppid, SECCOMP_RET_TRAP | 77, 0);
  syscall(SYS_getppid);
  printf("S4 TRAP：SIGSYS=%s si_code=%d si_errno=%d si_syscall 对=%s si_arch 对=%s\n", got_sig == SIGSYS ? "yes" : "no", got_code, got_errno,
         got_call == SYS_getppid ? "yes" : "no", (unsigned)got_arch == MY_ARCH ? "yes" : "no");
  // TRACE：没有跟踪的（leanroot 在宿主上是有的 —— 客体看不见它）—— 内核回 ENOSYS、不执行
  install1(SYS_getsid, SECCOMP_RET_TRACE | 5, 0);
  long tr = syscall(SYS_getsid, 0);
  printf("S6 TRACE（没有跟踪的）：getsid=%s\n", tr < 0 ? strerror(errno) : "ok");
  // fork 出来的、exec 之后的
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    printf("S3 fork 出来的 uname=%s\n", R(uname(&u)));
    fflush(stdout);
    char *av[] = {"/proc/self/exe", "--child", NULL};
    execv("/proc/self/exe", av);
    _exit(1);
  }
  waitpid(k, NULL, 0);
  return 0;
}

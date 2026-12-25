// setuid / setgid 的程序：降了权的（1000）执行属主是 root、带 setuid 位的程序 —— 有效 uid、保存的 uid 成了 0、真的还是 1000、
// 能力全有（root）、AT_SECURE 是 1；setgid（带组执行位）的有效 gid 成了程序的属组；属主是 1001 的 setuid 程序有效 uid 成了 1001、能力没有；
// 设了 no_new_privs 的不变；只有 setgid 没有组执行位的不变；root 执行 setuid 1001 的程序：有效 uid 1001、能力没有（保存的跟着有效的）。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案（它自己拷一份当那几个程序：带 --id 跑就报身份）。
// 用法：suid <基目录>（得还不存在）
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char W[256];
static const char *J(const char *rel) {
  static char o[8][400];
  static int k;
  char *p = o[k++ & 7];
  snprintf(p, 400, "%s/%s", W, rel);
  return p;
}
static void report(void) {  // --id：真 / 有效 / 保存的 uid、gid，有效能力（status 的 CapEff），AT_SECURE
  uid_t r, e, s;
  gid_t gr, ge, gs;
  getresuid(&r, &e, &s);
  getresgid(&gr, &ge, &gs);
  char eff[32] = "?", bnd[32] = "?";
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  while (f && fgets(line, sizeof line, f)) {
    if (!strncmp(line, "CapEff:", 7)) sscanf(line + 7, "%31s", eff);
    if (!strncmp(line, "CapBnd:", 7)) sscanf(line + 7, "%31s", bnd);
  }
  if (f) fclose(f);
  // 有效能力只报「没有 / 跟限定集一样」（宿主上真 root 的限定集不一定是全的：容器里少一两位）
  const char *ce = !strcmp(eff, "0000000000000000") ? "没有" : !strcmp(eff, bnd) ? "跟限定集一样" : eff;
  printf("uid=%u/%u/%u gid=%u/%u/%u 有效能力=%s secure=%lu\n", r, e, s, gr, ge, gs, ce, getauxval(AT_SECURE));
}
static void copy_self(const char *rel, uid_t u, gid_t g, int mode) {
  int in = open("/proc/self/exe", O_RDONLY), out = open(J(rel), O_CREAT | O_WRONLY | O_TRUNC, 0700);
  char b[65536];
  ssize_t n;
  while (in >= 0 && out >= 0 && (n = read(in, b, sizeof b)) > 0)
    if (write(out, b, (size_t)n) != n) break;
  if (in >= 0) close(in);
  if (out >= 0) close(out);
  if (chown(J(rel), u, g) || chmod(J(rel), mode)) printf("copy %s: %s\n", rel, strerror(errno));
}
static void run_as(const char *tag, uid_t u, gid_t g, int nnp, const char *rel) {
  fflush(stdout);
  pid_t k = fork();
  if (k == 0) {
    if (u != 0 && (setgroups(0, NULL) || setresgid(g, g, g) || setresuid(u, u, u))) printf("as: %s\n", strerror(errno));
    if (nnp) prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    printf("%s ", tag);
    fflush(stdout);
    char *av[] = {(char *)J(rel), "--id", NULL};
    execv(J(rel), av);
    printf("exec: %s\n", strerror(errno));
    _exit(1);
  }
  waitpid(k, NULL, 0);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc == 2 && !strcmp(argv[1], "--id")) {
    report();
    return 0;
  }
  if (argc < 2) return 2;
  snprintf(W, sizeof W, "%s", argv[1]);
  umask(022);
  if (mkdir(W, 0755)) {
    perror("mkdir");
    return 1;
  }
  copy_self("plain", 0, 0, 0755);
  copy_self("suid0", 0, 0, 04755);
  copy_self("sgid2000", 0, 2000, 02755);
  copy_self("sgid-nox", 0, 2000, 02745);
  copy_self("suid1001", 1001, 1001, 04755);
  run_as("S1 1000 执行普通的：", 1000, 1000, 0, "plain");
  run_as("S2 1000 执行 setuid root 的：", 1000, 1000, 0, "suid0");
  run_as("S3 1000 执行 setgid 2000 的：", 1000, 1000, 0, "sgid2000");
  run_as("S4 1000 执行 setgid 没有组 x 的：", 1000, 1000, 0, "sgid-nox");
  run_as("S5 1000 执行 setuid 1001 的：", 1000, 1000, 0, "suid1001");
  run_as("S6 1000 设了 no_new_privs 执行 setuid root 的：", 1000, 1000, 1, "suid0");
  run_as("S7 root 执行 setuid 1001 的：", 0, 0, 0, "suid1001");
  return 0;
}

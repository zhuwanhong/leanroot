// 换成普通用户（65534）再 exec：VM 里的 init 是真 root，leanroot 要在普通用户下跑（App 的样子）。
#define _GNU_SOURCE
#include <grp.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  if (setgroups(0, NULL) || setgid(65534) || setuid(65534)) { perror("asuser"); return 126; }
  execvp(argv[1], argv + 1);
  perror(argv[1]);
  return 127;
}

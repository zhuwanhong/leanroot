// #! 脚本（内核的 binfmt_script）：首启的程序、客体里的 execve 都跟真内核一样。
// 原来 `leanroot … /usr/bin/npm -v`（npm 是指向 `#!/usr/bin/env node` 脚本的链接）直接交给 loader：「loader: invalid ELF binary」、126；
// 客体里 execve 一个脚本是对的，可行尾的空白没去、没有执行位 / 是目录的解释器报 ENOENT（内核是 EACCES）、套了几层的脚本和
// 不是 ELF 的解释器交给 loader 去报「invalid ELF binary」（内核是一层层展开 / ENOEXEC），只读 128 个字节（5.1 起是 256）。
// 判据不抄数：同一个二进制在宿主上真 root 跑一趟当标准答案。
//
// 用法（G 是这些脚本在客体里的目录，写进 #! 行里的就是它）：
//   binfmt setup <宿主上的目录> <G>             建那一批脚本（目录得还不存在；真 root 跑）
//   binfmt list <G>                             一行一格：名字<TAB>起始目录<TAB>路径[<TAB>参数…]（首启那一种照这张表一格起一个 leanroot）
//   binfmt one <根|-> <起始目录> <路径> [参数…]  chroot 到 <根>（「-」= 不换，客体里用）、进 <起始目录>、execv；失败照 leanroot 的样子报
//                                               `proot error: execve("<路径>"): <错>`，ENOENT 退 127、别的 126（跟 chroot(8)、env(1) 一样）
//   binfmt all <根|-> <G>                       表里每一格 fork 一个跑 one 那一套（stderr 并进 stdout），后面跟一行 rc=<退出码>
// 换根之前自己开一个挂载命名空间、在新根里挂一份 /proc（showargs 要读 /proc/self/exe、cmdline）。
// 这个程序自己也是那个解释器：setup 把自己抄成 <G>/showargs；叫 showargs 的时候打 argv、/proc/self/exe、/proc/self/cmdline。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *G;
static char gbuf[8][512];
static int gi;
static const char *gp(const char *fmt) { /* fmt 里的 %s 换成 G（同一行里最多几个，轮着用几块缓冲） */
  char *b = gbuf[gi++ % 8];
  snprintf(b, sizeof gbuf[0], fmt, G, G, G);
  return b;
}

/* 一格：名字、起始目录（%s = G）、路径（%s = G）、最多两个参数 */
struct bcase { const char *name, *cwd, *path, *a1, *a2; };
static const struct bcase CASES[] = {
  {"sh", "/", "%s/sh.sh", "x y", "z"},           /* #!/bin/sh：$0 是给的那条路径、参数原样 */
  {"env", "/", "%s/env.sh", "q", NULL},          /* #!/usr/bin/env sh */
  {"link", "/", "%s/link", "via-link", NULL},    /* 指向脚本的符号链接（npm 那样）：$0 是链接的名字 */
  {"rel", "%s", "./sh.sh", "rel", NULL},         /* 相对路径：从起始目录算（原来从客体的 / 算） */
  {"opt", "/", "%s/opt.sh", "a", NULL},          /* 一个参数、里面的空格不拆、行尾的空白去掉 */
  {"tab", "/", "%s/tab.sh", NULL, NULL},         /* 制表符也是分隔 */
  {"emptyarg", "/", "%s/emptyarg.sh", NULL, NULL}, /* 没有换行、末尾是空白：参数是空串 */
  {"nest", "/", "%s/nest1", "n", NULL},          /* 解释器自己也是脚本：一层层往前接 */
  {"deep5", "/", "%s/d5_1", NULL, NULL},         /* 套 5 层：照跑 */
  {"deep6", "/", "%s/d6_1", NULL, NULL},         /* 套 6 层：ELOOP */
  {"deep6-noint", "/", "%s/e6_1", NULL, NULL},   /* 第 6 层的解释器不在：先开解释器再数层数 —— ENOENT 不是 ELOOP */
  {"relint", "%s", "%s/relint.sh", NULL, NULL},  /* 解释器是相对路径：从当前目录算 */
  {"longpath", "/", "%s/longpath.sh", NULL, NULL}, /* 解释器路径 150 多个字节（原来只读 128 个，截断了报 ENOENT） */
  {"longarg", "/", "%s/longarg.sh", NULL, NULL}, /* 这一行超过 256 个字节、参数截在第 255 个字节 */
  {"longint", "/", "%s/longint.sh", NULL, NULL}, /* 解释器路径本身就超过 256：ENOEXEC */
  {"noint", "/", "%s/noint.sh", NULL, NULL},     /* 解释器不在：ENOENT（退 127） */
  {"crlf", "/", "%s/crlf.sh", NULL, NULL},       /* 「#!/bin/sh\r」：解释器名里带着 \r，不在 */
  {"crarg", "/", "%s/crarg.sh", NULL, NULL},     /* 参数末尾的 \r 留着（内核只去空格 / 制表符；其他宿主原来连 \r 一起去了） */
  {"intnx", "/", "%s/intnx.sh", NULL, NULL},     /* 解释器没有执行位：EACCES（原来 ENOENT） */
  {"intdir", "/", "%s/intdir.sh", NULL, NULL},   /* 解释器是目录：EACCES（原来 ENOENT） */
  {"intnotdir", "/", "%s/intnotdir.sh", NULL, NULL}, /* 解释器路径中间一段不是目录：ENOTDIR */
  {"intdata", "/", "%s/intdata.sh", NULL, NULL}, /* 解释器不是 ELF 也不是 #!：ENOEXEC（原来交给 loader 报 invalid ELF） */
  {"blank", "/", "%s/blank.sh", NULL, NULL},     /* 「#!」后面只有空白：ENOEXEC */
  {"nulint", "/", "%s/nulint.sh", NULL, NULL},   /* 「#!」后面紧跟 NUL：解释器名是空的，EACCES */
  {"noshebang", "/", "%s/plain.sh", NULL, NULL}, /* 有执行位、不是 ELF 也不是 #!：ENOEXEC */
  {"nox", "/", "%s/nox.sh", NULL, NULL},         /* 脚本没有执行位：EACCES（退 126） */
  {"fifo", "/", "%s/fifo", NULL, NULL},          /* 带执行位的 FIFO：EACCES（原来 leanroot 的 tracer 先 open 它 —— 等写的一头，整个会话卡死） */
  {"intfifo", "/", "%s/intfifo.sh", NULL, NULL}, /* 解释器是带执行位的 FIFO：EACCES */
  {"dir", "/", "%s", NULL, NULL},                /* 目录：EACCES */
  {"missing", "/", "%s/missing", NULL, NULL},    /* 不在：ENOENT */
};
#define NCASES (sizeof CASES / sizeof CASES[0])

static void put(const char *dir, const char *name, const void *data, size_t n, mode_t mode) {
  char p[1024];
  snprintf(p, sizeof p, "%s/%s", dir, name);
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0 || write(fd, data, n) != (ssize_t)n) { perror(p); exit(2); }
  close(fd);
  chmod(p, mode);
}
static void puts_(const char *dir, const char *name, const char *s, mode_t mode) { put(dir, name, s, strlen(s), mode); }

static int setup(const char *host) {
  if (mkdir(host, 0755) != 0) { perror(host); return 2; }
  chmod(host, 0755);
  /* 解释器：就是这个程序自己（叫 showargs 的时候打 argv） */
  int in = open("/proc/self/exe", O_RDONLY);
  if (in < 0) { perror("/proc/self/exe"); return 2; }
  static char img[16 << 20];
  size_t n = 0;
  for (ssize_t r; (r = read(in, img + n, sizeof img - n)) > 0;) n += (size_t)r;
  close(in);
  put(host, "showargs", img, n, 0755);
  put(host, "showargs.nx", img, n, 0644);
  char s[1024];
  const char *show = "printf 'sh: 0=<%s>\\n' \"$0\"; for a in \"$@\"; do printf 'arg=<%s>\\n' \"$a\"; done\n";
  snprintf(s, sizeof s, "#!/bin/sh\n%s", show); puts_(host, "sh.sh", s, 0755);
  snprintf(s, sizeof s, "#!/usr/bin/env sh\n%s", show); puts_(host, "env.sh", s, 0755);
  char lp[1024];
  snprintf(lp, sizeof lp, "%s/link", host);
  if (symlink("sh.sh", lp) != 0) { perror(lp); return 2; }
  snprintf(s, sizeof s, "#!%s/showargs  -x  y \t \n", G); puts_(host, "opt.sh", s, 0755);
  snprintf(s, sizeof s, "#!\t%s/showargs\tz\n", G); puts_(host, "tab.sh", s, 0755);
  snprintf(s, sizeof s, "#!%s/showargs   ", G); puts_(host, "emptyarg.sh", s, 0755);
  snprintf(s, sizeof s, "#!%s/nest2 a1\n", G); puts_(host, "nest1", s, 0755);
  snprintf(s, sizeof s, "#!%s/showargs b2\n", G); puts_(host, "nest2", s, 0755);
  for (int k = 1; k <= 6; k++) { /* d5_*：5 层；d6_*：6 层；e6_*：6 层、最里面那层的解释器不在 */
    for (int which = 0; which < 3; which++) {
      int levels = which == 0 ? 5 : 6;
      if (k > levels) continue;
      const char *pre = which == 0 ? "d5" : which == 1 ? "d6" : "e6";
      char name[32];
      snprintf(name, sizeof name, "%s_%d", pre, k);
      if (k < levels) snprintf(s, sizeof s, "#!%s/%s_%d\n", G, pre, k + 1);
      else snprintf(s, sizeof s, "#!%s/%s\n", G, which == 2 ? "missing-interp" : "showargs");
      puts_(host, name, s, 0755);
    }
  }
  puts_(host, "relint.sh", "#!showargs rel\n", 0755);
  { /* 解释器路径 150 多个字节：G 后面接 70 个「./」 */
    char lpath[600];
    int o = snprintf(lpath, sizeof lpath, "%s/", G);
    for (int i = 0; i < 70; i++) o += snprintf(lpath + o, sizeof lpath - (size_t)o, "./");
    snprintf(lpath + o, sizeof lpath - (size_t)o, "showargs");
    snprintf(s, sizeof s, "#!%s\n", lpath); puts_(host, "longpath.sh", s, 0755);
    o = snprintf(s, sizeof s, "#!%s/showargs ", G); /* 参数 300 个 A：这一行截在第 255 个字节 */
    for (int i = 0; i < 300; i++) s[o++] = 'A';
    s[o++] = '\n';
    s[o] = 0;
    puts_(host, "longarg.sh", s, 0755);
    o = snprintf(s, sizeof s, "#!%s", G); /* 解释器路径本身 300 多个字节 */
    for (int i = 0; i < 150; i++) o += snprintf(s + o, sizeof s - (size_t)o, "./");
    snprintf(s + o, sizeof s - (size_t)o, "showargs\n");
    puts_(host, "longint.sh", s, 0755);
  }
  snprintf(s, sizeof s, "#!%s/missing-interp\n", G); puts_(host, "noint.sh", s, 0755);
  puts_(host, "crlf.sh", "#!/bin/sh\r\necho crlf-ran\r\n", 0755);
  snprintf(s, sizeof s, "#!%s/showargs a\r\n", G); puts_(host, "crarg.sh", s, 0755);
  snprintf(s, sizeof s, "#!%s/showargs.nx\n", G); puts_(host, "intnx.sh", s, 0755);
  snprintf(s, sizeof s, "#!%s\n", G); puts_(host, "intdir.sh", s, 0755);
  snprintf(s, sizeof s, "#!%s/showargs/x\n", G); puts_(host, "intnotdir.sh", s, 0755);
  puts_(host, "data", "just some text\n", 0755);
  snprintf(s, sizeof s, "#!%s/data\n", G); puts_(host, "intdata.sh", s, 0755);
  puts_(host, "blank.sh", "#!   \n", 0755);
  put(host, "nulint.sh", "#!\0/bin/sh\n", 11, 0755);
  puts_(host, "plain.sh", "echo plain-ran\n", 0755);
  puts_(host, "nox.sh", "#!/bin/sh\necho nox-ran\n", 0644);
  char fp[1024];
  snprintf(fp, sizeof fp, "%s/fifo", host);
  if (mkfifo(fp, 0755) != 0 || chmod(fp, 0755) != 0) { perror(fp); return 2; }
  snprintf(s, sizeof s, "#!%s/fifo\n", G); puts_(host, "intfifo.sh", s, 0755);
  return 0;
}

static void shown(const char *s) { /* 控制字符印成 \xNN（标准答案文件里不留裸的 \r） */
  for (; *s; s++) {
    if ((unsigned char)*s < 0x20) printf("\\x%02x", (unsigned char)*s);
    else putchar(*s);
  }
}
static int showargs(int argc, char **argv) {
  for (int i = 0; i < argc; i++) { printf("argv[%d]=<", i); shown(argv[i]); printf(">\n"); }
  char exe[1024];
  ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
  printf("exe=<%s>\n", n > 0 ? (exe[n] = 0, exe) : strerror(errno));
  char cl[8192];
  int fd = open("/proc/self/cmdline", O_RDONLY);
  ssize_t m = fd >= 0 ? read(fd, cl, sizeof cl - 1) : -1;
  if (fd >= 0) close(fd);
  printf("cmdline=<");
  for (ssize_t i = 0; i < m; i++) {
    if (!cl[i]) putchar('|');
    else if ((unsigned char)cl[i] < 0x20) printf("\\x%02x", (unsigned char)cl[i]);
    else putchar(cl[i]);
  }
  printf(">\n");
  return 0;
}

/* 换根（不是「-」的话）：自己的挂载命名空间、新根里挂一份 /proc */
static int enter_root(const char *root) {
  if (strcmp(root, "-") == 0) return 0;
  char pp[1024];
  snprintf(pp, sizeof pp, "%s/proc", root);
  if (unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
      mount("proc", pp, "proc", 0, NULL) != 0 || chroot(root) != 0) {
    perror("enter_root");
    return -1;
  }
  return 0;
}

static int one(const char *cwd, const char *path, char **args) {
  if (chdir(cwd) != 0) { perror(cwd); return 2; }
  execv(path, args);
  int er = errno;
  fprintf(stderr, "leanroot error: execve(\"%s\"): %s\n", path, strerror(er));
  return er == ENOENT ? 127 : 126;
}

int main(int argc, char **argv) {
  const char *base = strrchr(argv[0], '/');
  base = base ? base + 1 : argv[0];
  if (strncmp(base, "showargs", 8) == 0) return showargs(argc, argv);
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc == 4 && strcmp(argv[1], "setup") == 0) { G = argv[3]; return setup(argv[2]); }
  if (argc == 3 && strcmp(argv[1], "list") == 0) {
    G = argv[2];
    for (size_t i = 0; i < NCASES; i++) {
      const struct bcase *c = &CASES[i];
      printf("%s\t%s\t%s", c->name, gp(c->cwd), gp(c->path));
      if (c->a1) printf("\t%s", c->a1);
      if (c->a2) printf("\t%s", c->a2);
      printf("\n");
    }
    return 0;
  }
  if (argc >= 5 && strcmp(argv[1], "one") == 0) {
    if (enter_root(argv[2]) != 0) return 2;
    return one(argv[3], argv[4], argv + 4);
  }
  if (argc == 4 && strcmp(argv[1], "all") == 0) {
    G = argv[3];
    if (enter_root(argv[2]) != 0) return 2;
    for (size_t i = 0; i < NCASES; i++) {
      const struct bcase *c = &CASES[i];
      char cwd[512], path[512];
      snprintf(cwd, sizeof cwd, "%s", gp(c->cwd));
      snprintf(path, sizeof path, "%s", gp(c->path));
      char *av[] = { path, (char *)c->a1, c->a1 ? (char *)c->a2 : NULL, NULL };
      printf("== %s\n", c->name);
      pid_t p = fork();
      if (p == 0) {
        dup2(1, 2);
        _exit(one(cwd, path, av));
      }
      int st = 0;
      waitpid(p, &st, 0);
      printf("rc=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    }
    return 0;
  }
  fprintf(stderr, "usage: binfmt setup <dir> <G> | list <G> | one <root|-> <cwd> <path> [args…] | all <root|-> <G>\n");
  return 2;
}

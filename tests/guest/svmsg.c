// System V 消息队列的判据程序：同一个二进制在真内核上跑一趟当标准答案，leanroot 里跑的逐行比（leanroot-host.test.mjs、test/qemu/）。
// 用法：svmsg <键的底数> [nostop]（nostop：见 svsem.c）
// 每一行只打「跟哪台机器无关」的东西：不打 id、pid、时间的原值，只打它们之间的关系。
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_EXCEPT
#define MSG_EXCEPT 020000
#endif

struct mbuf {
  long type;
  char text[9000];
};

static void say(const char *fmt, ...) {
  char b[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof b - 1) n = sizeof b - 1;
  if (write(1, b, (size_t)n) != n) _exit(99);
}

static const char *E(long rc) {
  static char b[4][32];
  static int k;
  if (rc >= 0) {
    char *s = b[k++ & 3];
    snprintf(s, 32, "%ld", rc);
    return s;
  }
  switch (errno) {
    case EINVAL: return "EINVAL";
    case EEXIST: return "EEXIST";
    case ENOENT: return "ENOENT";
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case ENOSPC: return "ENOSPC";
    case EIDRM: return "EIDRM";
    case E2BIG: return "E2BIG";
    case EAGAIN: return "EAGAIN";
    case ENOMSG: return "ENOMSG";
    case EFAULT: return "EFAULT";
    case EINTR: return "EINTR";
    case ENOSYS: return "ENOSYS";
    case ENOMEM: return "ENOMEM";
  }
  char *s = b[k++ & 3];
  snprintf(s, 32, "errno=%d", errno);
  return s;
}
static const char *ok(long rc) { return rc == 0 ? "ok" : E(rc); }

static long snd(int id, long type, const char *text, int flg) {
  struct mbuf m;
  m.type = type;
  size_t n = strlen(text);
  memcpy(m.text, text, n);
  return msgsnd(id, &m, n, flg);
}
/* 收一条，打成「类型:正文」；出错打错误名 */
static const char *rcv(int id, size_t cap, long type, int flg) {
  static char out[4][96];
  static int k;
  struct mbuf m;
  memset(&m, 0, sizeof m);
  long n = msgrcv(id, &m, cap, type, flg);
  if (n < 0) return E(n);
  char *s = out[k++ & 3];
  snprintf(s, 96, "%ld:%.*s(%ld)", m.type, (int)(n > 60 ? 60 : n), m.text, n);
  return s;
}
static void msleep(int ms) {
  struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&ts, NULL);
}
static int reap(pid_t p) {
  int st = 0;
  if (waitpid(p, &st, 0) != p) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
static int alive(pid_t p) {
  int st;
  return waitpid(p, &st, WNOHANG) == 0;
}
static void stat_line(int id, const char *what) {
  struct msqid_ds ds;
  memset(&ds, 0xff, sizeof ds);
  long rc = msgctl(id, IPC_STAT, &ds);
  if (rc < 0) {
    say("%s: IPC_STAT %s\n", what, E(rc));
    return;
  }
  say("%s: qnum=%lu cbytes=%lu qbytes=%lu lspid是我=%d lrpid是我=%d stime=%s rtime=%s\n", what, (unsigned long)ds.msg_qnum, (unsigned long)ds.__msg_cbytes,
      (unsigned long)ds.msg_qbytes, ds.msg_lspid == getpid(), ds.msg_lrpid == getpid(), ds.msg_stime ? "非0" : "0", ds.msg_rtime ? "非0" : "0");
}

/* /proc/sysvipc/<name> 里键是 key 的那一行（没有回 NULL）；*hdr_ok：第一行是不是内核那个表头。
   util-linux 的 ipcs 读的就是这几个文件 —— 里面得是这台 Linux 自己的那几项 */
static const char *proc_line(const char *name, key_t key, const char *hdr, int *hdr_ok) {
  static char line[512];
  char path[64];
  snprintf(path, sizeof path, "/proc/sysvipc/%s", name);
  FILE *f = fopen(path, "r");
  *hdr_ok = 0;
  if (!f) return NULL;
  int first = 1, found = 0;
  while (!found && fgets(line, sizeof line, f)) {
    if (first) {
      first = 0;
      *hdr_ok = !strcmp(line, hdr);
    } else if (atoi(line) == key) {
      found = 1;
    }
  }
  fclose(f);
  return found ? line : NULL;
}

static volatile sig_atomic_t g_hits;
static void on_sig(int s) {
  (void)s;
  g_hits++;
}

int main(int argc, char **argv) {
  key_t base = argc > 1 ? (key_t)atoi(argv[1]) : 0x4d530000;
  int nostop = argc > 2 && !strcmp(argv[2], "nostop");
  struct msqid_ds ds;
  long rc;

  /* ── msgget ── */
  int priv = msgget(IPC_PRIVATE, 0600);
  say("msgget(PRIVATE): %s\n", priv >= 0 ? "id" : E(-1));
  int id = msgget(base + 1, IPC_CREAT | IPC_EXCL | 0600);
  say("msgget(新键, CREAT|EXCL): %s\n", id >= 0 ? "id" : E(-1));
  rc = msgget(base + 1, IPC_CREAT | IPC_EXCL | 0600);
  say("再来一次 CREAT|EXCL: %s\n", E(rc));
  rc = msgget(base + 1, 0);
  say("msgget(已有的键) 是同一个 id: %s\n", rc == id ? "yes" : rc < 0 ? E(rc) : "NO");
  rc = msgget(base + 2, 0);
  say("msgget(没有的键, 不带 CREAT): %s\n", E(rc));
  say("两个 id 不一样: %s\n", priv != id ? "yes" : "NO");
  memset(&ds, 0xff, sizeof ds);
  rc = msgctl(id, IPC_STAT, &ds);
  say("刚建的: %s mode=%o key对=%d uid是我=%d qnum=%lu qbytes=%lu lspid=%d lrpid=%d stime=%ld rtime=%ld ctime=%s\n", ok(rc), ds.msg_perm.mode & 0777,
      ds.msg_perm.__key == base + 1, ds.msg_perm.uid == geteuid(), (unsigned long)ds.msg_qnum, (unsigned long)ds.msg_qbytes, (int)ds.msg_lspid, (int)ds.msg_lrpid,
      (long)ds.msg_stime, (long)ds.msg_rtime, ds.msg_ctime ? "非0" : "0");

  /* ── msgsnd 的错 ── */
  rc = snd(id, 0, "x", 0);
  say("msgsnd 类型 0: %s\n", E(rc));
  rc = snd(id, -3, "x", 0);
  say("msgsnd 类型 -3: %s\n", E(rc));
  {
    struct mbuf *big = calloc(1, sizeof *big);
    big->type = 1;
    rc = msgsnd(id, big, 8193, 0);
    say("msgsnd 8193 字节: %s\n", E(rc));
    rc = msgsnd(id, big, 8192, IPC_NOWAIT);
    say("msgsnd 8192 字节: %s\n", ok(rc));
    rc = msgsnd(id, big, 8192, IPC_NOWAIT);
    say("再一条 8192: %s\n", ok(rc));
    rc = msgsnd(id, big, 1, IPC_NOWAIT);
    say("满了（16384）再发 1 字节 NOWAIT: %s\n", E(rc));
    rc = msgsnd(id, big, 0, IPC_NOWAIT);
    say("满了再发 0 字节 NOWAIT: %s\n", ok(rc));
    stat_line(id, "发了三条");
    rc = msgrcv(id, big, 8192, 0, IPC_NOWAIT);
    long rc2 = msgrcv(id, big, 8192, 0, IPC_NOWAIT);
    long rc3 = msgrcv(id, big, 8192, 0, IPC_NOWAIT);
    say("收回来: %s %s %s\n", E(rc), E(rc2), E(rc3));
    free(big);
  }
  rc = msgsnd(id, (void *)8, 4, 0);
  say("msgsnd 坏指针: %s\n", E(rc));
  rc = msgsnd(id + 12345678, (void *)8, 4, 0);
  say("msgsnd 坏指针 + id 不对: %s\n", E(rc));
  rc = snd(id + 12345678, 1, "x", 0);
  say("msgsnd 不存在的 id: %s\n", E(rc));
  rc = snd(-1, 1, "x", 0);
  say("msgsnd id=-1: %s\n", E(rc));
  rc = snd(id + 12345678, 0, "x", 0);
  say("msgsnd 类型 0 + id 不对: %s\n", E(rc));

  /* ── 挑哪一条 ── */
  snd(id, 3, "three-a", 0);
  snd(id, 1, "one-a", 0);
  snd(id, 2, "two-a", 0);
  snd(id, 1, "one-b", 0);
  snd(id, 5, "five-a", 0);
  snd(id, 3, "three-b", 0);
  stat_line(id, "发了六条");
  {
    int hdr = 0, k = 0, qid = 0;
    unsigned perms = 0, lspid = 0;
    unsigned long cbytes = 0, qnum = 0;
    const char *l = proc_line("msg", base + 1, "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n", &hdr);
    if (l) sscanf(l, "%d %d %o %lu %lu %u", &k, &qid, &perms, &cbytes, &qnum, &lspid);
    say("/proc/sysvipc/msg：表头对=%d 有我们那个队列=%d id对=%d perms=%o cbytes=%lu qnum=%lu lspid是我=%d\n", hdr, l != NULL, qid == id, perms, cbytes, qnum, lspid == (unsigned)getpid());
  }
  say("msgtyp 0（第一条）: %s\n", rcv(id, 100, 0, IPC_NOWAIT));
  say("msgtyp 2: %s\n", rcv(id, 100, 2, IPC_NOWAIT));
  say("msgtyp 2（没有了）: %s\n", rcv(id, 100, 2, IPC_NOWAIT));
  say("msgtyp -3（不超过 3 的里面最小的）: %s\n", rcv(id, 100, -3, IPC_NOWAIT));
  say("msgtyp 1 MSG_EXCEPT: %s\n", rcv(id, 100, 1, IPC_NOWAIT | MSG_EXCEPT));
  say("msgtyp -4: %s\n", rcv(id, 100, -4, IPC_NOWAIT));
  say("msgtyp -4: %s\n", rcv(id, 100, -4, IPC_NOWAIT));
  say("msgtyp -4（没有了）: %s\n", rcv(id, 100, -4, IPC_NOWAIT));
  stat_line(id, "收了六条");
  snd(id, 8, "sixsix", 0);
  say("缓冲太小（3 字节装 6 字节）: %s\n", rcv(id, 3, 0, IPC_NOWAIT));
  stat_line(id, "那一条还在");
  say("带 MSG_NOERROR: %s\n", rcv(id, 3, 0, IPC_NOWAIT | MSG_NOERROR));
  say("空了: %s\n", rcv(id, 100, 0, IPC_NOWAIT));
  say("空了、MSG_EXCEPT: %s\n", rcv(id, 100, 7, IPC_NOWAIT | MSG_EXCEPT));
  rc = msgrcv(id + 12345678, (void *)8, 4, 0, IPC_NOWAIT);
  say("msgrcv 不存在的 id: %s\n", E(rc));
  rc = msgrcv(-1, (void *)8, 4, 0, IPC_NOWAIT);
  say("msgrcv id=-1: %s\n", E(rc));
  {
    struct mbuf m;
    rc = msgrcv(id, &m, (size_t)-1, 0, IPC_NOWAIT);
    say("msgrcv 长度是负的: %s\n", E(rc));
  }
  snd(id, 4, "lost", 0);
  rc = msgrcv(id, (void *)8, 100, 0, IPC_NOWAIT);
  say("msgrcv 坏指针: %s\n", E(rc));
  stat_line(id, "坏指针那一条（Linux 上取走了、丢了）");

  /* ── msgctl ── */
  msgctl(id, IPC_STAT, &ds);
  ds.msg_perm.mode = 0640;
  ds.msg_qbytes = 10;
  rc = msgctl(id, IPC_SET, &ds);
  memset(&ds, 0, sizeof ds);
  msgctl(id, IPC_STAT, &ds);
  say("IPC_SET mode=0640 qbytes=10: %s → %o %lu\n", ok(rc), ds.msg_perm.mode & 0777, (unsigned long)ds.msg_qbytes);
  rc = snd(id, 1, "0123456789", IPC_NOWAIT);
  say("正好 10 字节: %s\n", ok(rc));
  rc = snd(id, 1, "", IPC_NOWAIT);
  say("再来 0 字节: %s\n", ok(rc));
  rc = snd(id, 1, "x", IPC_NOWAIT);
  say("再来 1 字节: %s\n", E(rc));
  say("收: %s\n", rcv(id, 100, 0, IPC_NOWAIT));
  say("收: %s\n", rcv(id, 100, 0, IPC_NOWAIT));
  rc = msgctl(id, IPC_STAT, (void *)8);
  say("IPC_STAT 坏指针: %s\n", E(rc));
  rc = msgctl(id, IPC_SET, (void *)8);
  say("IPC_SET 坏指针: %s\n", E(rc));
  rc = msgctl(id + 12345678, IPC_SET, (void *)8);
  say("IPC_SET 坏指针 + id 不对: %s\n", E(rc));
  rc = msgctl(id, 9999, &ds);
  say("msgctl 没有的命令: %s\n", E(rc));
  rc = msgctl(-1, IPC_STAT, &ds);
  say("msgctl id=-1: %s\n", E(rc));
  rc = msgctl(id + 12345678, IPC_STAT, &ds);
  say("msgctl 不存在的 id: %s\n", E(rc));
  {
    struct msginfo mi;
    memset(&mi, 0, sizeof mi);
    rc = msgctl(0, IPC_INFO, (struct msqid_ds *)&mi);
    say("IPC_INFO: %s msgmax=%d msgmnb=%d msgmni=%d msgssz=%d msgseg=%u msgpool=%d msgmap=%d msgtql=%d\n", rc >= 0 ? "ok" : E(rc), mi.msgmax, mi.msgmnb, mi.msgmni,
        mi.msgssz, (unsigned)mi.msgseg, mi.msgpool, mi.msgmap, mi.msgtql);
    struct msginfo a, b;
    msgctl(0, MSG_INFO, (struct msqid_ds *)&a);
    int extra = msgget(IPC_PRIVATE, 0600);
    snd(extra, 1, "12345", 0);
    snd(extra, 1, "678", 0);
    rc = msgctl(0, MSG_INFO, (struct msqid_ds *)&b);
    say("MSG_INFO: %s 多建一个队列、放两条共 8 字节：队列 +%d、条数 +%d、字节 +%d\n", rc >= 0 ? "ok" : E(rc), b.msgpool - a.msgpool, b.msgmap - a.msgmap, b.msgtql - a.msgtql);
    msgctl(extra, IPC_RMID, NULL);
    msgctl(0, MSG_INFO, (struct msqid_ds *)&b);
    say("删掉之后：队列 +%d、条数 +%d、字节 +%d\n", b.msgpool - a.msgpool, b.msgmap - a.msgmap, b.msgtql - a.msgtql);
    int found = 0;
    for (int i = 0; i < 4096 && !found; i++) found = msgctl(i, MSG_STAT, &ds) == id;
    say("MSG_STAT 找得到我们那个队列: %d qbytes=%lu\n", found, found ? (unsigned long)ds.msg_qbytes : 0ul);
  }
  msgctl(id, IPC_STAT, &ds);
  ds.msg_qbytes = 16384;
  rc = msgctl(id, IPC_SET, &ds);
  say("qbytes 调回 16384: %s\n", ok(rc));

  /* ── 等：收的人等消息 ── */
  pid_t p = fork();
  if (!p) {
    say("  孩子收到: %s\n", rcv(id, 100, 7, 0));
    _exit(0);
  }
  msleep(120);
  snd(id, 6, "not-for-you", 0);
  msleep(40);
  say("发了一条别的类型：孩子还等着: %d\n", alive(p));
  rc = snd(id, 7, "for-you", 0);
  int ex = reap(p);
  msgctl(id, IPC_STAT, &ds);
  say("发了它要的: %s；孩子退出 %d；队列里还剩 %lu 条；lrpid 是孩子: %d；lspid 是我: %d\n", ok(rc), ex, (unsigned long)ds.msg_qnum, ds.msg_lrpid == p, ds.msg_lspid == getpid());
  say("剩下那条: %s\n", rcv(id, 100, 0, IPC_NOWAIT));

  /* 等的人缓冲太小：它得 E2BIG，消息留在队列里 */
  p = fork();
  if (!p) {
    say("  孩子（缓冲 2 字节）: %s\n", rcv(id, 2, 0, 0));
    _exit(0);
  }
  msleep(120);
  snd(id, 1, "too-long-for-it", 0);
  ex = reap(p);
  stat_line(id, "那条消息");
  say("孩子退出 %d；我来收: %s\n", ex, rcv(id, 100, 0, IPC_NOWAIT));
  /* 同样的缓冲、带 MSG_NOERROR：截短了给它 */
  p = fork();
  if (!p) {
    say("  孩子（缓冲 2 字节、NOERROR）: %s\n", rcv(id, 2, 0, MSG_NOERROR));
    _exit(0);
  }
  msleep(120);
  snd(id, 1, "truncated", 0);
  ex = reap(p);
  stat_line(id, "给了它之后");

  /* 两个人等不同的类型，各拿各的 */
  pid_t p1 = fork();
  if (!p1) {
    say("  甲收到: %s\n", rcv(id, 100, 11, 0));
    _exit(0);
  }
  msleep(100);
  pid_t p2 = fork();
  if (!p2) {
    msleep(150); /* 等甲先打完它那一行 */
    say("  乙收到: %s\n", rcv(id, 100, -12, 0));
    _exit(0);
  }
  msleep(60);
  snd(id, 11, "for-a", 0);
  reap(p1);
  msleep(250);
  snd(id, 12, "for-b", 0);
  reap(p2);
  stat_line(id, "两个人各拿各的之后");

  /* ── 等：发的人等地方 ── */
  msgctl(id, IPC_STAT, &ds);
  ds.msg_qbytes = 8;
  msgctl(id, IPC_SET, &ds);
  snd(id, 1, "AAAAAAAA", 0);
  p = fork();
  if (!p) {
    rc = snd(id, 2, "BBBB", 0);
    _exit(rc == 0 ? 0 : 100 + errno % 100);
  }
  msleep(120);
  msgctl(id, IPC_STAT, &ds);
  say("队列满着、孩子在发：队列里 %lu 条；孩子还等着: %d\n", (unsigned long)ds.msg_qnum, alive(p));
  say("我收走一条: %s\n", rcv(id, 100, 0, 0));
  ex = reap(p);
  msgctl(id, IPC_STAT, &ds);
  say("孩子发成了: %d；队列里 %lu 条；lspid 是孩子: %d\n", ex, (unsigned long)ds.msg_qnum, ds.msg_lspid == p);
  say("收: %s\n", rcv(id, 100, 0, IPC_NOWAIT));
  /* 发的人等着、队列调大了就放得下 */
  snd(id, 1, "CCCCCCCC", 0);
  p = fork();
  if (!p) {
    rc = snd(id, 2, "DDDD", 0);
    _exit(rc == 0 ? 0 : 100 + errno % 100);
  }
  msleep(120);
  msgctl(id, IPC_STAT, &ds);
  ds.msg_qbytes = 100;
  rc = msgctl(id, IPC_SET, &ds);
  ex = reap(p);
  msgctl(id, IPC_STAT, &ds);
  say("队列调大: %s；孩子发成了: %d；队列里 %lu 条\n", ok(rc), ex, (unsigned long)ds.msg_qnum);
  rcv(id, 100, 0, IPC_NOWAIT);
  rcv(id, 100, 0, IPC_NOWAIT);

  /* ── 信号 ── */
  /* 处理函数 / 忽略都在 fork **之前**设好、孩子继承：原来孩子自己设，而这边睡 120 毫秒就开始发 —— 机器忙的时候信号先到、
     孩子照默认动作被杀，判据红在一个跟模拟无关的竞争上（svstress 在 2026-11-19 的完整检查里撞到过一次） */
  struct sigaction usr1;
  for (int restart = 0; restart < 2; restart++) {
    memset(&usr1, 0, sizeof usr1);
    usr1.sa_handler = on_sig;
    usr1.sa_flags = restart ? SA_RESTART : 0;
    sigaction(SIGUSR1, &usr1, NULL);
    p = fork();
    if (!p) {
      struct mbuf m;
      rc = msgrcv(id, &m, 100, 0, 0);
      int en = errno;
      msgctl(id, IPC_STAT, &ds); /* 处理函数回来之后再做一条系统调用：寄存器得是对的 */
      say("  孩子（%s）：msgrcv 回 %s，处理函数跑过: %d，队列还问得到: %d\n", restart ? "SA_RESTART" : "不带 SA_RESTART", rc < 0 && en == EINTR ? "EINTR" : rc >= 0 ? "一条消息" : "别的",
          g_hits > 0, ds.msg_qbytes == 100);
      _exit(0);
    }
    msleep(120);
    while (alive(p)) { /* 没法问「它睡下了没有」：隔一会儿发一次，直到它出来 */
      kill(p, SIGUSR1);
      msleep(30);
    }
    say("有处理函数的信号打断等着的 msgrcv：孩子出来了\n");
  }
  signal(SIGUSR2, SIG_IGN);
  p = fork();
  if (!p) {
    say("  孩子收到: %s\n", rcv(id, 100, 0, 0));
    _exit(0);
  }
  msleep(120);
  kill(p, SIGUSR2);
  kill(p, SIGUSR2);
  msleep(60);
  say("被忽略的信号：还等着: %d\n", alive(p));
  if (!nostop) {
    kill(p, SIGSTOP);
    msleep(40);
    kill(p, SIGCONT);
  }
  msleep(60);
  say("停下又继续（msgrcv 不像 semop，接着等）：还等着: %d\n", alive(p));
  snd(id, 9, "after-all-that", 0);
  say("发一条：孩子退出 %d\n", reap(p));
  /* 发的人等着的时候被打断 */
  msgctl(id, IPC_STAT, &ds);
  ds.msg_qbytes = 4;
  msgctl(id, IPC_SET, &ds);
  snd(id, 1, "FULL", 0);
  memset(&usr1, 0, sizeof usr1);
  usr1.sa_handler = on_sig;
  sigaction(SIGUSR1, &usr1, NULL);
  p = fork();
  if (!p) {
    rc = snd(id, 2, "Z", 0);
    say("  孩子：msgsnd 回 %s\n", rc == 0 ? "ok" : E(rc));
    _exit(0);
  }
  msleep(120);
  while (alive(p)) {
    kill(p, SIGUSR1);
    msleep(30);
  }
  stat_line(id, "发的人被打断之后（那条没进去）");
  p = fork();
  if (!p) {
    struct mbuf m;
    msgrcv(id, &m, 100, 77, 0);
    _exit(0);
  }
  msleep(120);
  kill(p, SIGTERM);
  say("等着的时候被 SIGTERM 杀掉：%d\n", reap(p));

  /* ── IPC_RMID ── */
  p1 = fork();
  if (!p1) {
    struct mbuf m;
    rc = msgrcv(id, &m, 100, 77, 0);
    _exit(rc < 0 && errno == EIDRM ? 0 : rc >= 0 ? 1 : 100 + errno % 100);
  }
  p2 = fork();
  if (!p2) {
    rc = snd(id, 3, "WON'T-FIT", 0);
    _exit(rc < 0 && errno == EIDRM ? 0 : rc == 0 ? 1 : 100 + errno % 100);
  }
  msleep(150);
  rc = msgctl(id, IPC_RMID, NULL);
  int e1 = reap(p1);
  int e2 = reap(p2);
  say("等着的时候队列被删：RMID %s；收的人拿到 EIDRM: %d；发的人拿到 EIDRM: %d\n", ok(rc), e1 == 0, e2 == 0);
  rc = msgctl(id, IPC_STAT, &ds);
  say("删掉之后 IPC_STAT: %s\n", E(rc));
  rc = snd(id, 1, "x", IPC_NOWAIT);
  say("删掉之后 msgsnd: %s\n", E(rc));
  say("删掉之后 msgrcv: %s\n", rcv(id, 100, 0, IPC_NOWAIT));
  rc = msgctl(id, IPC_RMID, NULL);
  say("再删一次: %s\n", E(rc));
  rc = msgget(base + 1, 0);
  say("那个键没了: %s\n", E(rc));
  int id2 = msgget(base + 1, IPC_CREAT | 0600);
  msgctl(id2, IPC_STAT, &ds);
  say("同一个键再建：id 跟原来不一样: %d；是空的: %d\n", id2 >= 0 && id2 != id, ds.msg_qnum == 0);
  msgctl(id2, IPC_RMID, NULL);
  rc = msgctl(priv, IPC_RMID, NULL);
  say("删私有的那个: %s\n", ok(rc));
  return 0;
}

/* semtab.c / msgtab.c 的单元测试：System V 信号量、消息队列的规矩（宿主中立核心层）。
   跟真内核逐行比的那一份在 test/guest/svsem.c、svmsg.c（宿主考卷和 QEMU 里跑）—— 那边测不到的在这里：
   换一个身份之后的权限、两种架构各自的结构布局、上限、MSG_COPY、等的人被别人「替它做完」的每一种结局。期望值照内核 ipc/sem.c、ipc/msg.c 推的。 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "leanroot/core/msgtab.h"
#include "leanroot/core/semtab.h"
#include "leanroot/core/shmtab.h"

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else { printf("✗ %s\n", what); fails++; }
}

static int g_sem_wakes, g_msg_wakes;
static void sem_wake(lr_sem_waiter_t *w, void *ctx) {
  (void)ctx;
  g_sem_wakes++;
  *(int *)w->ctx += 1; /* ctx：这个等的人被叫了几次 */
}
static void msg_wake(lr_msg_waiter_t *w, void *ctx) {
  (void)ctx;
  (void)w;
  g_msg_wakes++;
}

static lr_creds_t user(uint32_t uid, uint32_t gid) {
  lr_creds_t c;
  lr_creds_init(&c);
  lr_creds_setid(&c, LR_ID_GID, LR_SETRES, gid, gid, gid);
  lr_creds_setid(&c, LR_ID_UID, LR_SETRES, uid, uid, uid);
  return c;
}

static long one(lr_sem_tab_t *t, const lr_creds_t *c, lr_sem_undos_t *u, int id, lr_sembuf_t *b, int num, int op, int flg, lr_sem_waiter_t *w) {
  *b = (lr_sembuf_t){(uint16_t)num, (int16_t)op, (int16_t)flg};
  return lr_sem_op(t, c, 100, u, id, b, 1, 1000, w);
}
/* 读的那个所在的 pid 命名空间：200 在这一层是 2，别的看不见 */
static int32_t view_200(int32_t pid) { return pid == 200 ? 2 : 0; }
static long ctl(lr_sem_tab_t *t, const lr_creds_t *c, int id, int num, int cmd, unsigned long arg) {
  uint8_t io[256];
  size_t out;
  return lr_sem_ctl(t, c, 100, id, num, cmd, arg, io, 1, &out, 2000);
}

static void test_sem(void) {
  lr_sem_tab_t t;
  lr_creds_t root, alice = user(1000, 1000), bob = user(1001, 1001), carol = user(1002, 1000);
  lr_creds_init(&root);
  lr_sem_tab_init(&t, 0, sem_wake, NULL);
  lr_sembuf_t b[4];
  lr_sem_waiter_t w1, w2;
  int n1 = 0, n2 = 0;
  uint8_t io[256];
  size_t out;

  /* 权限：alice 建的 0640，同组的 carol 只能读，别人 bob 什么都不行，root 都行 */
  int id = (int)lr_sem_get(&t, &alice, 77, 2, LR_IPC_CREAT | 0640, 10);
  ok(id >= 0, "alice 建一组（0640）");
  ok(lr_sem_get(&t, &bob, 77, 2, 0600, 10) == -EACCES, "bob 用同一个键来拿（要读写）→ EACCES");
  ok(lr_sem_get(&t, &bob, 77, 2, 0, 10) == id, "bob 什么权限都不要地拿 → 拿得到 id");
  ok(lr_sem_get(&t, &carol, 77, 2, 0040, 10) == id, "同组的 carol 要读 → 成");
  ok(lr_sem_get(&t, &carol, 77, 2, 0060, 10) == -EACCES, "同组的 carol 要读写 → EACCES");
  ok(one(&t, &bob, NULL, id, b, 0, 1, 0, &w1) == -EACCES, "bob semop +1 → EACCES");
  ok(one(&t, &carol, NULL, id, b, 0, 1, 0, &w1) == -EACCES, "carol semop +1（要写）→ EACCES");
  ok(one(&t, &carol, NULL, id, b, 0, 0, LR_IPC_NOWAIT, &w1) == 0, "carol 等 0（只要读）→ 成");
  ok(one(&t, &bob, NULL, id, b, 0, 0, LR_IPC_NOWAIT, &w1) == -EACCES, "bob 等 0 → EACCES");
  ok(one(&t, &root, NULL, id, b, 0, 1, 0, &w1) == 0, "root +1 → 成");
  ok(ctl(&t, &bob, id, 0, LR_SEM_GETVAL, 0) == -EACCES && ctl(&t, &carol, id, 0, LR_SEM_GETVAL, 0) == 1, "GETVAL：bob EACCES、carol 读得到 1");
  ok(ctl(&t, &carol, id, 0, LR_SEM_SETVAL, 3) == -EACCES, "carol SETVAL → EACCES");
  ok(ctl(&t, &bob, id, 0, LR_IPC_STAT, 0) == -EACCES && ctl(&t, &bob, 7, 0, LR_SEM_STAT_ANY, 0) == -EINVAL, "bob IPC_STAT → EACCES；SEM_STAT_ANY 给的是槽号，空槽 → EINVAL");
  ok(lr_sem_ctl(&t, &bob, 100, 0, 0, LR_SEM_STAT_ANY, 0, io, 1, &out, 0) == id && out == 88, "bob SEM_STAT_ANY（槽 0）不查权限、回 id、88 字节");
  ok(lr_sem_ctl(&t, &bob, 100, 0, 0, LR_SEM_STAT, 0, io, 1, &out, 0) == -EACCES, "bob SEM_STAT → EACCES");
  ok(ctl(&t, &bob, id, 0, LR_IPC_RMID, 0) == -EPERM && ctl(&t, &carol, id, 0, LR_IPC_RMID, 0) == -EPERM, "不是属主的 IPC_RMID → EPERM");
  memset(io, 0, sizeof io);
  ok(lr_sem_ctl(&t, &bob, 100, id, 0, LR_IPC_SET, 0, io, 1, &out, 0) == -EPERM, "不是属主的 IPC_SET → EPERM");

  /* 布局：asm-generic（88 字节）和 x86_64（104 字节） */
  ok(lr_sem_ctl(&t, &alice, 100, id, 0, LR_IPC_STAT, 0, io, 1, &out, 0) == 0 && out == 88, "IPC_STAT（aarch64 的布局）88 字节");
  {
    int32_t key;
    uint32_t uid, mode;
    int64_t otime, ctime;
    uint64_t nsems;
    memcpy(&key, io, 4), memcpy(&uid, io + 4, 4), memcpy(&mode, io + 20, 4), memcpy(&otime, io + 48, 8), memcpy(&ctime, io + 56, 8), memcpy(&nsems, io + 64, 8);
    ok(key == 77 && uid == 1000 && mode == 0640 && otime == 1000 && ctime == 10 && nsems == 2, "键 / uid / mode / otime / ctime / nsems 各在各的位置");
  }
  t.x86_layout = 1;
  ok(lr_sem_ctl(&t, &alice, 100, id, 0, LR_IPC_STAT, 0, io, 1, &out, 0) == 0 && out == 104, "IPC_STAT（x86_64 的布局）104 字节");
  {
    int64_t otime, ctime;
    uint64_t nsems, pad;
    memcpy(&otime, io + 48, 8), memcpy(&pad, io + 56, 8), memcpy(&ctime, io + 64, 8), memcpy(&nsems, io + 80, 8);
    ok(otime == 1000 && pad == 0 && ctime == 10 && nsems == 2, "x86_64：两个时间后面各空一格");
  }
  int in = 0;
  ok(lr_sem_ctl_io(&t, id, LR_IPC_SET, &in) == 104 && in == 1, "IPC_SET 要先读 104 字节");
  t.x86_layout = 0;
  ok(lr_sem_ctl_io(&t, id, LR_SEM_SETALL, &in) == 4 && in == 1 && lr_sem_ctl_io(&t, id, LR_SEM_GETALL, &in) == 4 && in == 0, "SETALL / GETALL 的缓冲 = 个数 × 2");
  ok(lr_sem_ctl_io(&t, 12345, LR_SEM_GETALL, &in) == 0, "id 不对：缓冲 0（EINVAL 留给 semctl 报）");
  ok(lr_sem_ctl(&t, &alice, 100, id, 0, LR_SEM_SETALL, 0, io, 0, &out, 0) == -EFAULT, "SETALL 读不进来 → EFAULT");
  ok(lr_sem_ctl(&t, &bob, 100, id, 0, LR_SEM_SETALL, 0, io, 0, &out, 0) == -EACCES, "SETALL 读不进来 + 没权限 → 先 EACCES（内核是查完权限才去拷）");
  ok(lr_sem_ctl(&t, &bob, 100, id, 0, LR_IPC_SET, 0, io, 0, &out, 0) == -EFAULT, "IPC_SET 读不进来 + 没权限 → 先 EFAULT（内核先拷）");

  /* 等的人被替着做完：每一种结局 */
  ctl(&t, &alice, id, 0, LR_SEM_SETVAL, 0);
  g_sem_wakes = 0;
  ok(one(&t, &alice, NULL, id, b, 0, -2, 0, &w1) == LR_IPC_BLOCKED, "要 2 个、现在 0 → 排上队");
  w1.ctx = &n1;
  lr_sembuf_t b2[1];
  ok(one(&t, &alice, NULL, id, b2, 0, 0, 0, &w2) == 0, "值是 0 的时候等 0：当场成（不排队）");
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETNCNT, 0) == 1 && ctl(&t, &alice, id, 0, LR_SEM_GETZCNT, 0) == 0, "GETNCNT 1、GETZCNT 0");
  lr_sembuf_t b3[1];
  ok(one(&t, &alice, NULL, id, b3, 0, 1, 0, &w2) == 0 && !w1.done && n1 == 0, "放 1 个：不够，还排着、没人叫它");
  ok(one(&t, &alice, NULL, id, b3, 0, 1, 0, &w2) == 0 && w1.done && w1.result == 0 && n1 == 1, "再放 1 个：替它做完了（done、result 0、叫了一次）");
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETVAL, 0) == 0 && ctl(&t, &alice, id, 0, LR_SEM_GETNCNT, 0) == 0, "值被它拿成 0、队里没人了");
  /* 排着的时候值涨到会溢出：它得 ERANGE */
  ctl(&t, &alice, id, 0, LR_SEM_SETVAL, 5);
  n1 = 0;
  lr_sembuf_t two[2] = {{1, -1, 0}, {0, 32767, 0}};
  ok(lr_sem_op(&t, &alice, 100, NULL, id, two, 2, 0, &w1) == LR_IPC_BLOCKED, "两步：第 1 格 -1（卡住）、第 0 格 +32767");
  w1.ctx = &n1;
  ok(one(&t, &alice, NULL, id, b3, 1, 1, 0, &w2) == 0 && w1.done && w1.result == -ERANGE, "第 1 格放了：它的第二步溢出 → 它得 ERANGE");
  ok(ctl(&t, &alice, id, 1, LR_SEM_GETVAL, 0) == 1, "它那两步一步没做（第 1 格的 1 还在）");
  /* 不等了 */
  ok(one(&t, &alice, NULL, id, b, 1, -5, 0, &w1) == LR_IPC_BLOCKED, "再排一个");
  w1.ctx = &n1;
  lr_sem_cancel(&w1);
  ok(ctl(&t, &alice, id, 1, LR_SEM_GETNCNT, 0) == 0 && w1.set == NULL, "cancel：从队里拿掉");
  lr_sem_cancel(&w1);
  ok(1, "cancel 两次不出事");

  /* SEM_UNDO：两个进程各一份账 */
  lr_sem_undos_t *ua = lr_sem_undos_new(&t), *ub = lr_sem_undos_new(&t);
  ctl(&t, &alice, id, 0, LR_SEM_SETVAL, 10);
  ok(one(&t, &alice, NULL, id, b, 0, -1, LR_SEM_UNDO, &w1) == -ENOMEM, "带 UNDO 可没有账 → ENOMEM");
  ok(one(&t, &alice, ua, id, b, 0, -3, LR_SEM_UNDO, &w1) == 0 && one(&t, &alice, ub, id, b, 0, -2, LR_SEM_UNDO, &w1) == 0, "甲 -3、乙 -2（都带 UNDO）");
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETVAL, 0) == 5, "值 5");
  ua->refs++; /* 甲有两条线程 */
  lr_sem_undos_unref(&t, ua, 200, 3000);
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETVAL, 0) == 5, "甲的一条线程没了：不动");
  lr_sem_undos_unref(&t, ua, 200, 3000);
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETVAL, 0) == 8 && ctl(&t, &alice, id, 0, LR_SEM_GETPID, 0) == 200, "甲最后一条线程没了：+3，sempid 是甲");
  lr_ipc_pid_view = view_200;
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETPID, 0) == 2, "GETPID 照读的那一层翻（ipcperm.h 的 lr_ipc_pid_view）");
  lr_ipc_pid_view = NULL;
  ok(one(&t, &alice, ub, id, b, 0, 32767, LR_SEM_UNDO | LR_IPC_NOWAIT, &w1) == -ERANGE, "+32767 值溢出 → ERANGE");
  ctl(&t, &alice, id, 0, LR_SEM_SETVAL, 0); /* 乙对这一格的账清了 */
  ok(one(&t, &alice, ub, id, b, 0, 32767, LR_SEM_UNDO, &w1) == 0 && one(&t, &alice, ub, id, b, 0, -32767, LR_SEM_UNDO, &w1) == 0, "乙 +32767 再 -32767（账回到 0）");
  ok(one(&t, &alice, ub, id, b, 0, 32767, LR_SEM_UNDO, &w1) == 0 && ctl(&t, &alice, id, 0, LR_SEM_SETVAL, 1) == 0, "乙 +32767（账 -32767）；SETVAL 把账清掉");
  ok(one(&t, &alice, ub, id, b, 0, -1, LR_SEM_UNDO, &w1) == 0, "乙 -1（账 +1）");
  /* 那一组删了：账跟着作废，乙没了的时候不碰新建的同一个槽 */
  ok(ctl(&t, &alice, id, 0, LR_IPC_RMID, 0) == 0 && ub->head == NULL, "IPC_RMID：乙对它的账没了");
  int id2 = (int)lr_sem_get(&t, &alice, 77, 2, LR_IPC_CREAT | 0600, 10);
  ok(id2 >= 0 && id2 != id && lr_ipc_slot_of(id2) == lr_ipc_slot_of(id), "同一个键再建：同一个槽、id 不一样（序号 +1）");
  lr_sem_undos_unref(&t, ub, 300, 4000);
  ok(ctl(&t, &alice, id2, 0, LR_SEM_GETVAL, 0) == 0, "乙没了：新的那一组没被动");
  ok(ctl(&t, &alice, id, 0, LR_SEM_GETVAL, 0) == -EINVAL, "旧 id → EINVAL");

  /* 删的时候还有人排着：EIDRM */
  n1 = n2 = 0;
  ok(one(&t, &alice, NULL, id2, b, 0, -1, 0, &w1) == LR_IPC_BLOCKED && one(&t, &alice, NULL, id2, b2, 1, -1, 0, &w2) == LR_IPC_BLOCKED, "两个人排着");
  w1.ctx = &n1, w2.ctx = &n2;
  ok(ctl(&t, &alice, id2, 0, LR_IPC_RMID, 0) == 0 && w1.done && w1.result == -EIDRM && w2.done && w2.result == -EIDRM && n1 == 1 && n2 == 1, "IPC_RMID：两个都得 EIDRM、各叫一次");

  /* 上限 */
  ok(lr_sem_get(&t, &root, LR_IPC_PRIVATE, LR_SEMMSL + 1, 0600, 0) == -EINVAL, "一组超过 SEMMSL → EINVAL");
  ok(lr_sem_get(&t, &root, LR_IPC_PRIVATE, 0, 0600, 0) == -EINVAL, "私有的 0 个 → EINVAL");
  int ids[40];
  for (int i = 0; i < 40; i++) ids[i] = (int)lr_sem_get(&t, &root, LR_IPC_PRIVATE, 1, 0600, 0);
  int distinct = 1;
  for (int i = 0; i < 40; i++)
    for (int k = 0; k < i; k++)
      if (ids[i] < 0 || ids[i] == ids[k]) distinct = 0;
  ok(distinct && t.used == 40 && t.used_sems == 40, "连建 40 组（表自己长）：id 各不相同");
  lr_sembuf_t many[LR_SEMOPM + 1];
  memset(many, 0, sizeof many);
  ok(lr_sem_op(&t, &root, 1, NULL, ids[0], many, LR_SEMOPM + 1, 0, &w1) == -E2BIG && lr_sem_op(&t, &root, 1, NULL, ids[0], many, 0, 0, &w1) == -EINVAL, "步数 501 → E2BIG、0 → EINVAL");
  ok(lr_sem_op(&t, &root, 1, NULL, ids[0], many, LR_SEMOPM, 0, &w1) == 0, "500 步（都是等 0）→ 成");
  lr_sem_tab_free(&t);
  ok(t.cap == 0 && t.set == NULL, "tab_free");
  lr_creds_free(&alice), lr_creds_free(&bob), lr_creds_free(&carol), lr_creds_free(&root);
}

static lr_msg_t *mk(int64_t type, const char *text) {
  lr_msg_t *m = lr_msg_new(type, (uint32_t)strlen(text));
  memcpy(m->text, text, strlen(text));
  return m;
}
static int is(const lr_msg_t *m, int64_t type, const char *text) {
  return m && m->type == type && m->size == strlen(text) && !memcmp(m->text, text, m->size);
}

static void test_msg(void) {
  lr_msg_tab_t t;
  lr_creds_t root, alice = user(1000, 1000), bob = user(1001, 1001);
  lr_creds_init(&root);
  lr_msg_tab_init(&t, msg_wake, NULL);
  lr_msg_waiter_t w1, w2, w3;
  lr_msg_t *m = NULL;
  uint8_t io[LR_MSQDS_SIZE];
  size_t out;

  int id = (int)lr_msg_get(&t, &alice, 55, LR_IPC_CREAT | 0620, 10);
  ok(id >= 0, "alice 建队列（0620）");
  ok(lr_msg_get(&t, &bob, 55, 0600, 10) == -EACCES && lr_msg_get(&t, &bob, 55, 0, 10) == id, "bob：要读写 EACCES、什么都不要拿得到");
  lr_msg_t *x = mk(1, "hi");
  ok(lr_msg_snd(&t, &bob, 7, id, x, 0, 20, &w1) == -EACCES, "bob msgsnd → EACCES（消息还是调用方的）");
  ok(lr_msg_rcv(&t, &bob, 7, id, 10, 0, LR_IPC_NOWAIT, 20, &w1, &m) == -EACCES, "bob msgrcv → EACCES");
  ok(lr_msg_snd(&t, &alice, 5, id, x, 0, 20, &w1) == 0, "alice msgsnd → 成（消息归表了）");
  ok(lr_msg_ctl(&t, &bob, id, LR_IPC_STAT, io, 1, &out, 0) == -EACCES && lr_msg_ctl(&t, &bob, 0, LR_MSG_STAT_ANY, io, 1, &out, 0) == id, "bob IPC_STAT EACCES；MSG_STAT_ANY 不查权限");
  ok(lr_msg_ctl(&t, &bob, id, LR_IPC_RMID, io, 1, &out, 0) == -EPERM, "bob IPC_RMID → EPERM");

  /* 布局（120 字节，两个架构一样） */
  ok(lr_msg_ctl(&t, &alice, id, LR_IPC_STAT, io, 1, &out, 0) == 0 && out == 120, "IPC_STAT 120 字节");
  {
    int64_t stime, rtime, ctime;
    uint64_t cbytes, qnum, qbytes;
    int32_t lspid, lrpid;
    memcpy(&stime, io + 48, 8), memcpy(&rtime, io + 56, 8), memcpy(&ctime, io + 64, 8), memcpy(&cbytes, io + 72, 8), memcpy(&qnum, io + 80, 8), memcpy(&qbytes, io + 88, 8);
    memcpy(&lspid, io + 96, 4), memcpy(&lrpid, io + 100, 4);
    ok(stime == 20 && rtime == 0 && ctime == 10 && cbytes == 2 && qnum == 1 && qbytes == LR_MSGMNB && lspid == 5 && lrpid == 0, "各格在各的位置");
    lr_ipc_pid_view = view_200; /* 5 在读的那一层看不见：0 */
    lr_msg_ctl(&t, &alice, id, LR_IPC_STAT, io, 1, &out, 0);
    memcpy(&lspid, io + 96, 4);
    lr_ipc_pid_view = NULL;
    ok(lspid == 0, "msg_lspid 照读的那一层翻：看不见的 0");
  }
  /* IPC_SET：不是 root 不能把队列调到默认上限以上 */
  uint64_t qb = LR_MSGMNB + 1;
  memcpy(io + 88, &qb, 8);
  ok(lr_msg_ctl(&t, &alice, id, LR_IPC_SET, io, 1, &out, 30) == -EPERM, "alice 把 qbytes 调到 16385 → EPERM");
  ok(lr_msg_ctl(&t, &root, id, LR_IPC_SET, io, 1, &out, 30) == 0, "root 调 → 成");
  ok(lr_msg_ctl(&t, &alice, id, LR_IPC_SET, io, 0, &out, 30) == -EFAULT, "IPC_SET 读不进来 → EFAULT");

  /* MSG_COPY：第 n 条的一份拷贝，队列不动 */
  lr_msg_snd(&t, &alice, 5, id, mk(9, "second"), 0, 20, &w1);
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 1, LR_MSG_COPY | LR_IPC_NOWAIT, 40, &w1, &m) == 0 && is(m, 9, "second"), "MSG_COPY 第 1 条");
  free(m);
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 0, LR_MSG_COPY | LR_IPC_NOWAIT, 40, &w1, &m) == 0 && is(m, 1, "hi"), "MSG_COPY 第 0 条");
  free(m);
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 2, LR_MSG_COPY | LR_IPC_NOWAIT, 40, &w1, &m) == -ENOMSG, "MSG_COPY 第 2 条（没有）→ ENOMSG");
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 0, LR_MSG_COPY, 40, &w1, &m) == -EINVAL, "MSG_COPY 不带 IPC_NOWAIT → EINVAL");
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 0, LR_MSG_COPY | LR_IPC_NOWAIT | LR_MSG_EXCEPT, 40, &w1, &m) == -EINVAL, "MSG_COPY + MSG_EXCEPT → EINVAL");
  ok(t.q[0]->qnum == 2 && t.hdrs == 2 && t.bytes == 8, "队列没动（2 条 8 字节）");
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, INT64_MIN, LR_IPC_NOWAIT, 40, &w1, &m) == 0 && is(m, 1, "hi"), "msgtyp = LONG_MIN：当成「不超过 LONG_MAX 的里面最小的」");
  free(m);
  lr_msg_rcv(&t, &alice, 6, id, 100, 0, LR_IPC_NOWAIT, 40, &w1, &m);
  free(m);

  /* 直接交到等的人手上：三个人等，消息挑对的那个；缓冲小的那个得 E2BIG、消息接着找 */
  g_msg_wakes = 0;
  ok(lr_msg_rcv(&t, &alice, 11, id, 100, 4, 0, 50, &w1, &m) == LR_IPC_BLOCKED, "甲等类型 4");
  ok(lr_msg_rcv(&t, &alice, 12, id, 3, 0, 0, 50, &w2, &m) == LR_IPC_BLOCKED, "乙等任何一条（缓冲 3 字节）");
  ok(lr_msg_rcv(&t, &alice, 13, id, 3, 0, LR_MSG_NOERROR, 50, &w3, &m) == LR_IPC_BLOCKED, "丙等任何一条（缓冲 3 字节、NOERROR）");
  ok(lr_msg_snd(&t, &alice, 5, id, mk(8, "long-one"), 0, 60, &w1) == 0, "发一条类型 8 的 8 字节");
  ok(!w1.done && w2.done && w2.result == -E2BIG && w3.done && w3.result == 0 && is(w3.got, 8, "long-one"), "甲不动；乙 E2BIG；丙拿到（截不截由调用方拷的时候定）");
  ok(t.q[0]->qnum == 0 && t.q[0]->lrpid == 13 && t.q[0]->rtime == 60 && g_msg_wakes == 2, "没进队列；lrpid 是丙；叫了两次");
  free(w3.got);
  ok(lr_msg_snd(&t, &alice, 5, id, mk(4, "for-a"), 0, 61, &w2) == 0 && w1.done && is(w1.got, 4, "for-a"), "发类型 4：甲拿到");
  free(w1.got);

  /* 发的人排队：腾出地方之后替它放进去；一条放不下的不挡后面放得下的 */
  qb = 10;
  lr_msg_ctl(&t, &alice, id, LR_IPC_STAT, io, 1, &out, 0);
  memcpy(io + 88, &qb, 8);
  lr_msg_ctl(&t, &alice, id, LR_IPC_SET, io, 1, &out, 70);
  ok(lr_msg_snd(&t, &alice, 5, id, mk(1, "12345678"), 0, 71, &w1) == 0, "队列 10 字节：先放 8 字节");
  lr_msg_t *big = mk(2, "ABCDEFG"), *small = mk(3, "xy");
  ok(lr_msg_snd(&t, &alice, 21, id, big, LR_IPC_NOWAIT, 72, &w1) == -EAGAIN, "再放 7 字节 NOWAIT → EAGAIN");
  ok(lr_msg_snd(&t, &alice, 21, id, big, 0, 72, &w1) == LR_IPC_BLOCKED && w1.msg == big, "不带 NOWAIT → 排队（消息挂在 waiter 上）");
  ok(lr_msg_snd(&t, &alice, 22, id, small, 0, 73, &w2) == 0, "后来的 2 字节放得下：直接进（不排在 7 字节的后面）");
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 3, LR_IPC_NOWAIT, 74, &w3, &m) == 0 && is(m, 3, "xy") && !w1.done, "收走 2 字节那条：7 字节的还是放不下");
  free(m);
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 1, LR_IPC_NOWAIT, 75, &w3, &m) == 0 && w1.done && w1.result == 0 && w1.msg == NULL, "收走 8 字节那条：7 字节的被替着放进去了");
  free(m);
  ok(t.q[0]->qnum == 1 && t.q[0]->lspid == 21 && t.q[0]->stime == 75, "队列里是它；lspid 是那个排队的人");
  /* 发的人排着、同时有人等着收它那种：腾地方的时候直接交过去 */
  lr_msg_t *big2 = mk(6, "1234567");
  ok(lr_msg_snd(&t, &alice, 23, id, big2, 0, 76, &w1) == LR_IPC_BLOCKED, "又一个 7 字节的排队");
  ok(lr_msg_rcv(&t, &alice, 31, id, 100, 6, 0, 77, &w2, &m) == LR_IPC_BLOCKED, "有人等类型 6");
  ok(lr_msg_rcv(&t, &alice, 6, id, 100, 2, LR_IPC_NOWAIT, 78, &w3, &m) == 0 && is(m, 2, "ABCDEFG"), "收走队列里那条");
  free(m);
  ok(w1.done && w1.result == 0 && w2.done && is(w2.got, 6, "1234567") && t.q[0]->qnum == 0, "排队的那条直接到了等的人手上，没进队列");
  free(w2.got);
  /* 不等了：消息还在 waiter 上，调用方自己放 */
  lr_msg_snd(&t, &alice, 5, id, mk(1, "12345678"), 0, 80, &w1);
  lr_msg_t *big3 = mk(2, "ABCDEFG");
  ok(lr_msg_snd(&t, &alice, 24, id, big3, 0, 81, &w1) == LR_IPC_BLOCKED, "排队");
  lr_msg_cancel(&w1);
  ok(w1.q == NULL && w1.msg == big3 && t.q[0]->sq_head == NULL, "cancel：从队里拿掉，消息还在手上");
  free(big3);
  /* 调大队列：排着的进得去 */
  lr_msg_t *big4 = mk(2, "ABCDEFG");
  lr_msg_snd(&t, &alice, 25, id, big4, 0, 82, &w1);
  qb = 100;
  lr_msg_ctl(&t, &alice, id, LR_IPC_STAT, io, 1, &out, 0);
  memcpy(io + 88, &qb, 8);
  ok(lr_msg_ctl(&t, &alice, id, LR_IPC_SET, io, 1, &out, 83) == 0 && w1.done && w1.result == 0 && t.q[0]->qnum == 2, "IPC_SET 调大：排着的放进去了");

  /* 删：收的、发的都得 EIDRM；发的人那条消息还在它手上 */
  qb = 15;
  lr_msg_ctl(&t, &alice, id, LR_IPC_STAT, io, 1, &out, 0);
  memcpy(io + 88, &qb, 8);
  lr_msg_ctl(&t, &alice, id, LR_IPC_SET, io, 1, &out, 84);
  lr_msg_t *big5 = mk(2, "ABCDEFG");
  ok(lr_msg_snd(&t, &alice, 26, id, big5, 0, 85, &w1) == LR_IPC_BLOCKED && lr_msg_rcv(&t, &alice, 27, id, 100, 99, 0, 85, &w2, &m) == LR_IPC_BLOCKED, "一个发的、一个收的排着");
  ok(lr_msg_ctl(&t, &alice, id, LR_IPC_RMID, io, 1, &out, 86) == 0 && w1.done && w1.result == -EIDRM && w1.msg == big5 && w2.done && w2.result == -EIDRM, "IPC_RMID：两个都 EIDRM");
  free(big5);
  ok(t.used == 0 && t.hdrs == 0 && t.bytes == 0, "表空了（条数、字节数归零）");
  ok(lr_msg_snd_check(1, LR_MSGMAX + 1, 1) == -EINVAL && lr_msg_snd_check(1, LR_MSGMAX, 0) == -EINVAL && lr_msg_snd_check(-1, 1, 1) == -EINVAL && lr_msg_snd_check(1, LR_MSGMAX, 1) == 0, "msgsnd 的前置检查");
  lr_msg_tab_free(&t);
  lr_creds_free(&alice), lr_creds_free(&bob), lr_creds_free(&root);
}

/* /proc/sysvipc/{sem,msg,shm} 的排版：跟内核（6.x）逐字节一样的一行（2026-11-19 在真内核上抄下来的样子） */
static void test_proc_text(void) {
  lr_creds_t root;
  lr_creds_init(&root);
  lr_sem_tab_t st;
  lr_sem_tab_init(&st, 0, NULL, NULL);
  int sid = (int)lr_sem_get(&st, &root, 305441741, 3, LR_IPC_CREAT | 0640, 1795059419);
  char *s = lr_sem_proc_text(&st), want[512];
  snprintf(want, sizeof want, "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n"
                              " 305441741 %10d   640          3     0     0     0     0          0 1795059419\n", sid);
  ok(s && !strcmp(s, want), "/proc/sysvipc/sem 的表头和一行");
  free(s);
  lr_sem_tab_free(&st);
  lr_msg_tab_t mt;
  lr_msg_tab_init(&mt, NULL, NULL);
  lr_msg_waiter_t w;
  int qid = (int)lr_msg_get(&mt, &root, 305441742, LR_IPC_CREAT | 0600, 1795059419);
  lr_msg_snd(&mt, &root, 14696, qid, mk(7, "abcde"), 0, 1795059419, &w);
  s = lr_msg_proc_text(&mt);
  snprintf(want, sizeof want, "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n"
                              " 305441742 %10d   600           5          1 14696     0     0     0     0     0 1795059419          0 1795059419\n", qid);
  ok(s && !strcmp(s, want), "/proc/sysvipc/msg 的表头和一行");
  free(s);
  lr_msg_tab_free(&mt);
  lr_shm_tab_t ht;
  lr_shm_tab_init(&ht, 4096, NULL, NULL, NULL);
  int hid = (int)lr_shm_get(&ht, &root, 14696, 305441743, 5000, LR_IPC_CREAT | 0644, 1795059419);
  lr_shm_attached(&ht, hid, 14696, 1795059419);
  s = lr_shm_proc_text(&ht);
  snprintf(want, sizeof want,
           "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n"
           " 305441743 %10d   644                  5000 14696 14696      1     0     0     0     0 1795059419          0 1795059419                     0                     0\n", hid);
  ok(s && !strcmp(s, want), "/proc/sysvipc/shm 的表头和一行");
  free(s);
  lr_shm_tab_free(&ht);
  lr_creds_free(&root);
}

int main(void) {
  test_sem();
  test_msg();
  test_proc_text();
  if (fails) printf("\n%d 项失败\n", fails);
  return fails ? 1 : 0;
}

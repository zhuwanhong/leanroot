/* tracee.c 里 scratch 区那套账的单元测试。
 *
 * 判据是那套账要守的几条：别的 tracee 手上的段没收回之前分不出去（原来连着建的线程拿到同一个地址）；
 * 主人自己上一轮的段也要等这一轮处理完才收（重启的系统调用入口还要读）；首次适配；区头那 4KB 不进账；
 * 放不下 / 没有区时返回 0 并置 scratch_oom；共用的区按引用计数活着。
 * 「tracee」用的是这个测试进程自己（pid = getpid，process_vm_writev 写自己），区是自己 malloc 的一块。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tracee.h"

static int fails = 0;
static void checkl(const char *what, unsigned long got, unsigned long want) {
  if (got != want) {
    printf("✗ %s\n  got  %#lx\n  want %#lx\n", what, got, want);
    fails++;
  } else {
    printf("✓ %s\n", what);
  }
}

int main(void) {
  const size_t LEN = 64 * 1024;
  char *mem = aligned_alloc(4096, LEN);
  memset(mem, 0, LEN);
  unsigned long base = (unsigned long)mem, first = base + LR_SCRATCH_PIN;

  lr_tracees_t ts = { 0 };
  lr_tracee_t *a = lr_tracee_add(&ts, getpid(), 1);
  lr_tracee_t *b = lr_tracee_add(&ts, getpid() + 1, 0); /* 只当账上的另一个主人，不往它那儿写 */
  checkl("没有区：返回 0", lr_tracee_scratch(a, 16), 0);
  checkl("没有区：置 scratch_oom", (unsigned long)a->scratch_oom, 1);

  checkl("attach", (unsigned long)lr_tracee_scratch_attach(a, base, LEN), 0);
  lr_tracee_scratch_share(b, a);
  checkl("共用同一块", (unsigned long)(a->scratch == b->scratch), 1);
  checkl("引用计数 2", (unsigned long)a->scratch->refs, 2);

  /* 一轮：A、B 各分一段 —— 首次适配、16 对齐、区头不进账 */
  lr_tracee_scratch_begin(a);
  unsigned long a1 = lr_tracee_scratch_put(a, "/host/a", 8);
  checkl("A 的第一段在区头 4KB 之后", a1, first);
  checkl("写进去了", (unsigned long)strcmp(mem + (a1 - base), "/host/a"), 0);
  lr_tracee_scratch_end(a);
  lr_tracee_scratch_begin(b);
  unsigned long b1 = lr_tracee_scratch(b, 100);
  checkl("B 分到 A 后面（A 那段还没收回）", b1, first + 16);
  lr_tracee_scratch_end(b);

  /* A 下一轮：这一轮处理的时候上一轮的段还占着；处理完才收 */
  lr_tracee_scratch_begin(a);
  unsigned long a2 = lr_tracee_scratch(a, 16);
  checkl("A 的这一轮避开自己上一轮的、也避开 B 的", a2, first + 16 + 112);
  lr_tracee_scratch_end(a);
  lr_tracee_scratch_begin(a);
  unsigned long a3 = lr_tracee_scratch(a, 16);
  checkl("上一轮的收回了：区头第一格又能用", a3, first);
  lr_tracee_scratch_end(a);

  /* B 一直没停下（还在系统调用里 / 被信号停着）：它那段谁也分不到 */
  unsigned long clobbered = 0;
  for (int i = 0; i < 50; i++) {
    lr_tracee_scratch_begin(a);
    unsigned long x = lr_tracee_scratch(a, 4000);
    if (x < b1 + 112 && x + 4000 > b1) clobbered = x;
    lr_tracee_scratch_end(a);
  }
  checkl("A 转了 50 轮，B 那段始终没被分出去", clobbered, 0);

  /* 放不下。先空转两轮，A 手上什么都不留：账上只剩 B 那一段 [first+16, first+128) */
  lr_tracee_scratch_begin(a);
  lr_tracee_scratch_end(a);
  lr_tracee_scratch_begin(a);
  lr_tracee_scratch_end(a);
  const size_t BIG = LEN - LR_SCRATCH_PIN - 64; /* 整块放得下，B 那段把它切开之后放不下 */
  lr_tracee_scratch_begin(a);
  checkl("比区还大：返回 0", lr_tracee_scratch(a, LEN), 0);
  checkl("比区还大：置 scratch_oom", (unsigned long)a->scratch_oom, 1);
  lr_tracee_scratch_begin(a);
  checkl("begin 清掉 scratch_oom", (unsigned long)a->scratch_oom, 0);
  checkl("B 占着一段时，剩下的空当放不下", lr_tracee_scratch(a, BIG), 0);
  lr_tracee_scratch_end(a);

  /* 区头：pin 不进账、同一个地址、轮转不碰它 */
  unsigned long p = lr_tracee_scratch_pin(a, "/guest/exe");
  checkl("pin 在区头", p, base);
  lr_tracee_scratch_begin(a);
  lr_tracee_scratch(a, 16);
  lr_tracee_scratch_end(a);
  checkl("轮转之后 pin 的内容还在", (unsigned long)strcmp(mem, "/guest/exe"), 0);

  /* B 死掉（detach）：它那段收回、引用计数减一；A 能分到 B 原来的地方 */
  lr_tracee_scratch_detach(b);
  checkl("B 走了：引用计数 1", (unsigned long)a->scratch->refs, 1);
  lr_tracee_scratch_begin(a); /* 空转一轮，收掉 A 上一轮那 16 字节 */
  lr_tracee_scratch_end(a);
  lr_tracee_scratch_begin(a);
  unsigned long a4 = lr_tracee_scratch(a, BIG);
  checkl("B 那段收回之后整块都能分", a4, first);
  lr_tracee_scratch_end(a);

  lr_tracee_del(&ts, a->pid);
  lr_tracee_del(&ts, b->pid);
  free(mem);
  printf(fails ? "\n%d 条没过\n" : "\n全过\n", fails);
  return fails != 0;
}

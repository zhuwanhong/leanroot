/* seccomp 的经典 BPF：宿主中立核心层实现 —— 非 Linux 宿主可直接用来过滤；
   leanroot 拿它看客体装的过滤器怎么说（宿主内核那一份是真的在生效的；tracer 要知道它的决定：纯 ptrace 下先看一眼，不许的整条原样交给内核；
   SIGSYS 是客体自己的 TRAP 还是安卓给 App 的那个）。检查照内核 bpf_check_classic + seccomp_check_filter，跑照经典 BPF 的语义。 */
#ifndef LEANROOT_CORE_BPF_H
#define LEANROOT_CORE_BPF_H

#include <stdint.h>

typedef struct {
  uint16_t code;
  uint8_t jt, jf;
  uint32_t k;
} lr_bpf_insn_t;

typedef struct lr_bpf_prog {
  int refs;
  struct lr_bpf_prog *prev; /* 先装的那些（拿着一个引用） */
  int len;
  lr_bpf_insn_t insn[];
} lr_bpf_prog_t;

#define LR_SECCOMP_RET_KILL_PROCESS 0x80000000u
#define LR_SECCOMP_RET_KILL_THREAD 0x00000000u
#define LR_SECCOMP_RET_TRAP 0x00030000u
#define LR_SECCOMP_RET_ERRNO 0x00050000u
#define LR_SECCOMP_RET_USER_NOTIF 0x7fc00000u
#define LR_SECCOMP_RET_TRACE 0x7ff00000u
#define LR_SECCOMP_RET_LOG 0x7ffc0000u
#define LR_SECCOMP_RET_ALLOW 0x7fff0000u
#define LR_SECCOMP_RET_ACTION_FULL 0xffff0000u
#define LR_SECCOMP_RET_DATA 0x0000ffffu

/* 客体给的 n 条（struct sock_filter 的样子）建一个新过滤器挂在 prev 上面（prev 多一个引用）。不合规矩的 *err = -EINVAL 回 NULL；内存不够 -ENOMEM */
lr_bpf_prog_t *lr_bpf_new(const void *raw, int n, lr_bpf_prog_t *prev, int *err);
lr_bpf_prog_t *lr_bpf_get(lr_bpf_prog_t *p);
void lr_bpf_put(lr_bpf_prog_t *p);
int lr_bpf_count(const lr_bpf_prog_t *p); /* 链上几个（/proc/<pid>/status 的 Seccomp_filters） */
/* struct seccomp_data（64 字节）：nr、arch、instruction_pointer、args[6] */
void lr_seccomp_data(uint8_t out[64], int nr, uint32_t arch, uint64_t ip, const uint64_t args[6]);
/* 整条链跑一遍，取最「重」的（内核 seccomp_run_filters：动作按有符号比，KILL_PROCESS 最重；同一档取后装的） */
uint32_t lr_seccomp_eval(const lr_bpf_prog_t *chain, const uint8_t data[64]);

#endif

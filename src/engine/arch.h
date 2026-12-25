// 寄存器访问：aarch64 / x86_64 两套 ABI 封装成一个接口。
//
// 结构手写：PTRACE_GETREGSET +
// NT_PRSTATUS 给的数据就是内核 UAPI 里的这两个结构，而 musl 的头文件里
// 没有它们（glibc / Android NDK 才有）。这里按内核 UAPI 的公开布局写死：
//   · aarch64: struct user_pt_regs = regs[31] + sp + pc + pstate（272 字节）
//   · x86_64:  struct user_regs_struct = 27 个 64 位寄存器（216 字节）
// 系统调用号用编译器的 <asm/unistd.h>（__NR_*）—— 这份源码只在 Linux 上编。
#ifndef LEANROOT_ARCH_H
#define LEANROOT_ARCH_H

#include <stdint.h>
#include <sys/ptrace.h>

#if defined(__aarch64__)
#define LEANROOT_AARCH64 1

typedef struct {
  uint64_t regs[31];
  uint64_t sp;
  uint64_t pc;
  uint64_t pstate;
} lr_regs_t;

static inline unsigned long lr_syscall(const lr_regs_t *r) { return (unsigned long)r->regs[8]; }
static inline void lr_set_syscall(lr_regs_t *r, unsigned long n) { r->regs[8] = n; }
static inline unsigned long lr_arg(const lr_regs_t *r, int i) { return (unsigned long)r->regs[i]; }
static inline void lr_set_arg(lr_regs_t *r, int i, unsigned long v) { r->regs[i] = v; }
static inline void lr_set_ret(lr_regs_t *r, long v) { r->regs[0] = (uint64_t)v; }
static inline long lr_ret(const lr_regs_t *r) { return (long)r->regs[0]; }
/* 出口时被返回值盖掉的那一格参数寄存器（x0）：入口改过它也不改回去 —— 内核本来就不保它，guest 不会指望它。 */
#define LR_ARG_CLOBBERED_BY_RET 0
static inline unsigned long lr_ip(const lr_regs_t *r) { return (unsigned long)r->pc; }
static inline unsigned long lr_sp(const lr_regs_t *r) { return (unsigned long)r->sp; }
/* 把 PC 挪回刚停下来的那条 svc：劫持完原 syscall 后要原样重来。 */
static inline void lr_syscall_rewind(lr_regs_t *r) { r->pc -= 4; }
/* 把 PC 挪过刚停下来的那条 svc：让被 seccomp 拦下的 syscall 不执行就返回。 */
static inline void lr_syscall_advance(lr_regs_t *r) { r->pc += 4; }

#elif defined(__x86_64__)
#define LEANROOT_X86_64 1

typedef struct {
  uint64_t r15, r14, r13, r12, rbp, rbx, r11, r10;
  uint64_t r9, r8, rax, rcx, rdx, rsi, rdi, orig_rax;
  uint64_t rip, cs, eflags, rsp, ss, fs_base, gs_base;
  uint64_t ds, es, fs, gs;
} lr_regs_t;

static inline unsigned long lr_syscall(const lr_regs_t *r) { return (unsigned long)r->orig_rax; }
static inline void lr_set_syscall(lr_regs_t *r, unsigned long n) { r->orig_rax = n; r->rax = n; }
static inline unsigned long lr_arg(const lr_regs_t *r, int i) {
  switch (i) {
    case 0: return (unsigned long)r->rdi;
    case 1: return (unsigned long)r->rsi;
    case 2: return (unsigned long)r->rdx;
    case 3: return (unsigned long)r->r10;
    case 4: return (unsigned long)r->r8;
    case 5: return (unsigned long)r->r9;
    default: return 0;
  }
}
static inline void lr_set_arg(lr_regs_t *r, int i, unsigned long v) {
  switch (i) {
    case 0: r->rdi = v; break;
    case 1: r->rsi = v; break;
    case 2: r->rdx = v; break;
    case 3: r->r10 = v; break;
    case 4: r->r8 = v; break;
    case 5: r->r9 = v; break;
  }
}
static inline void lr_set_ret(lr_regs_t *r, long v) { r->rax = (uint64_t)v; }
static inline long lr_ret(const lr_regs_t *r) { return (long)r->rax; }
/* 返回值在 rax，不在任何一格参数寄存器里：六格都保。 */
#define LR_ARG_CLOBBERED_BY_RET (-1)
static inline unsigned long lr_ip(const lr_regs_t *r) { return (unsigned long)r->rip; }
static inline unsigned long lr_sp(const lr_regs_t *r) { return (unsigned long)r->rsp; }
/* 把 PC 挪回刚停下来的那条 syscall 指令：劫持完原 syscall 后要原样重来。 */
static inline void lr_syscall_rewind(lr_regs_t *r) { r->rip -= 2; }
/* 把 PC 挪过刚停下来的那条 syscall：让被 seccomp 拦下的 syscall 不执行就返回。 */
static inline void lr_syscall_advance(lr_regs_t *r) { r->rip += 2; }

#elif defined(__riscv) && (__riscv_xlen == 64)
#define LEANROOT_RISCV64 1

/* Linux arch/riscv/include/uapi/asm/ptrace.h struct user_regs_struct (256 bytes). */
typedef struct {
  uint64_t pc;
  uint64_t ra, sp, gp, tp;
  uint64_t t0, t1, t2;
  uint64_t s0, s1;
  uint64_t a0, a1, a2, a3, a4, a5, a6, a7;
  uint64_t s2, s3, s4, s5, s6, s7, s8, s9, s10, s11;
  uint64_t t3, t4, t5, t6;
} lr_regs_t;

static inline unsigned long lr_syscall(const lr_regs_t *r) { return (unsigned long)r->a7; }
static inline void lr_set_syscall(lr_regs_t *r, unsigned long n) { r->a7 = n; }
static inline unsigned long lr_arg(const lr_regs_t *r, int i) {
  switch (i) {
    case 0: return (unsigned long)r->a0;
    case 1: return (unsigned long)r->a1;
    case 2: return (unsigned long)r->a2;
    case 3: return (unsigned long)r->a3;
    case 4: return (unsigned long)r->a4;
    case 5: return (unsigned long)r->a5;
    default: return 0;
  }
}
static inline void lr_set_arg(lr_regs_t *r, int i, unsigned long v) {
  switch (i) {
    case 0: r->a0 = v; break;
    case 1: r->a1 = v; break;
    case 2: r->a2 = v; break;
    case 3: r->a3 = v; break;
    case 4: r->a4 = v; break;
    case 5: r->a5 = v; break;
  }
}
static inline void lr_set_ret(lr_regs_t *r, long v) { r->a0 = (uint64_t)v; }
static inline long lr_ret(const lr_regs_t *r) { return (long)r->a0; }
/* Return value shares a0 with argument 0. */
#define LR_ARG_CLOBBERED_BY_RET 0
static inline unsigned long lr_ip(const lr_regs_t *r) { return (unsigned long)r->pc; }
static inline unsigned long lr_sp(const lr_regs_t *r) { return (unsigned long)r->sp; }
/* Rewind pc across the 4-byte ecall instruction to re-execute a syscall. */
static inline void lr_syscall_rewind(lr_regs_t *r) { r->pc -= 4; }
/* Advance pc past the 4-byte ecall instruction to skip a syscall. */
static inline void lr_syscall_advance(lr_regs_t *r) { r->pc += 4; }

#else
#error "leanroot supports aarch64, x86_64, and riscv64"
#endif

/*
 * tracee 的 struct stat 布局（musl 和 glibc 在这两个字段上跟内核 asm-generic
 * 布局一致，两个架构同值）：stat 出口造假时按这些偏移写。
 */
#if defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define LR_STAT_MODE_OFF 16
#define LR_STAT_NLINK_OFF 20
#define LR_STAT_NLINK_SIZE 4
#define LR_STAT_UID_OFF 24
#define LR_STAT_GID_OFF 28
#define LR_KSTAT_SIZE 128 /* asm-generic struct stat size */
#elif defined(__x86_64__)
#define LR_STAT_MODE_OFF 24
#define LR_STAT_NLINK_OFF 16
#define LR_STAT_NLINK_SIZE 8
#define LR_STAT_UID_OFF 28
#define LR_STAT_GID_OFF 32
#define LR_KSTAT_SIZE 144 /* x86_64 内核的 struct stat 一整个 */
#endif

#define LR_DT_REG 8
#define LR_DT_LNK 10

/* musl 不给 __NR_prctl / __NR_seccomp 宏：按内核 UAPI 手写。 */
#if defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define LR_NR_PRCTL 167
#define LR_NR_SECCOMP 277
#define LR_PR_SET_NO_NEW_PRIVS 38
#elif defined(__x86_64__)
#define LR_NR_PRCTL 157
#define LR_NR_SECCOMP 317
#define LR_PR_SET_NO_NEW_PRIVS 38
#endif

/* struct statx 的公开 UAPI 布局（linux/stat.h）—— musl 的头里没有它。 */
#define LR_STATX_NLINK_OFF 16 /* u32 */
#define LR_STATX_MODE_OFF 28  /* u16 */
#define LR_STATX_UID_OFF 20   /* u32 */
#define LR_STATX_GID_OFF 24   /* u32 */
#define LR_STATX_MODE 0x0002
#define LR_STATX_NLINK 0x0004
#define LR_STATX_UID 0x0008
#define LR_STATX_GID 0x0010

/* stat 出口造假要读写的字节数（mode/nlink/uid/gid 字段的最大覆盖范围） */
#if LR_STAT_NLINK_OFF + LR_STAT_NLINK_SIZE > LR_STAT_MODE_OFF + 4
#define LR_STAT_BUF_SIZE (LR_STAT_NLINK_OFF + LR_STAT_NLINK_SIZE)
#else
#define LR_STAT_BUF_SIZE (LR_STAT_MODE_OFF + 4)
#endif
#if LR_STAT_BUF_SIZE < LR_STAT_GID_OFF + 4
#undef LR_STAT_BUF_SIZE
#define LR_STAT_BUF_SIZE (LR_STAT_GID_OFF + 4)
#endif

#endif

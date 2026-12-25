/* seccomp 的经典 BPF：检查、跑（文件头在 bpf.h）。纯逻辑、不碰 ptrace，宿主中立核心层实现。 */
#include "../../include/leanroot/core/bpf.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define C_CLASS(c) ((c) & 0x07)
#define C_LD 0x00
#define C_LDX 0x01
#define C_ST 0x02
#define C_STX 0x03
#define C_ALU 0x04
#define C_JMP 0x05
#define C_RET 0x06
#define C_MISC 0x07
#define C_MODE(c) ((c) & 0xe0)
#define C_IMM 0x00
#define C_ABS 0x20
#define C_MEM 0x60
#define C_OP(c) ((c) & 0xf0)
#define C_SRC(c) ((c) & 0x08)
#define C_X 0x08
#define C_RVAL(c) ((c) & 0x18)
#define C_A 0x10

static const uint32_t DATA_LEN = 64;

/* 内核 seccomp_check_filter 认的那些（取数只许从 seccomp_data 里 4 字节对齐地读；LEN 换成数据的长度）+ bpf_check_classic 的跳转、除以常数 0 */
static int insn_ok(lr_bpf_insn_t *in, int pc, int len) {
  const uint16_t c = in->code;
  switch (c) {
    case C_LD | 0x00 /* W */ | C_ABS: return in->k < DATA_LEN && !(in->k & 3);
    case C_LD | 0x80 /* W | LEN */:
      in->code = C_LD | C_IMM, in->k = DATA_LEN;
      return 1;
    case C_LDX | 0x80 /* W | LEN */:
      in->code = C_LDX | C_IMM, in->k = DATA_LEN;
      return 1;
    case C_RET | 0x00 /* K */:
    case C_RET | C_A:
    case C_LD | C_IMM:
    case C_LDX | C_IMM:
    case C_MISC | 0x00 /* TAX */:
    case C_MISC | 0x80 /* TXA */: return 1;
    case C_LD | C_MEM:
    case C_LDX | C_MEM:
    case C_ST:
    case C_STX: return in->k < 16;
    default: break;
  }
  if (C_CLASS(c) == C_ALU) {
    const int op = C_OP(c);
    if (op > 0xa0) return 0; /* ADD SUB MUL DIV OR AND LSH RSH NEG MOD XOR */
    if (op == 0x80) return C_SRC(c) == 0;
    if ((op == 0x30 || op == 0x90) && C_SRC(c) == 0 && in->k == 0) return 0; /* 除以常数 0 */
    if ((op == 0x60 || op == 0x70) && C_SRC(c) == 0 && in->k >= 32) return 0;
    return 1;
  }
  if (C_CLASS(c) == C_JMP) {
    const int op = C_OP(c);
    if (op == 0x00) return C_SRC(c) == 0 && in->k < (uint32_t)(len - pc - 1); /* JA */
    if (op != 0x10 && op != 0x20 && op != 0x30 && op != 0x40) return 0;    /* JEQ JGT JGE JSET */
    return pc + 1 + in->jt < len && pc + 1 + in->jf < len;
  }
  return 0;
}

lr_bpf_prog_t *lr_bpf_new(const void *raw, int n, lr_bpf_prog_t *prev, int *err) {
  *err = 0;
  if (n <= 0 || n > 4096) {
    *err = -EINVAL;
    return NULL;
  }
  lr_bpf_prog_t *p = malloc(sizeof *p + (size_t)n * sizeof(lr_bpf_insn_t));
  if (!p) {
    *err = -ENOMEM;
    return NULL;
  }
  p->refs = 1;
  p->len = n;
  memcpy(p->insn, raw, (size_t)n * sizeof(lr_bpf_insn_t));
  for (int i = 0; i < n; i++)
    if (!insn_ok(&p->insn[i], i, n)) {
      free(p);
      *err = -EINVAL;
      return NULL;
    }
  if (C_CLASS(p->insn[n - 1].code) != C_RET) {
    free(p);
    *err = -EINVAL;
    return NULL;
  }
  p->prev = lr_bpf_get(prev);
  return p;
}

lr_bpf_prog_t *lr_bpf_get(lr_bpf_prog_t *p) {
  if (p) __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
  return p;
}
void lr_bpf_put(lr_bpf_prog_t *p) {
  while (p && __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) == 0) {
    lr_bpf_prog_t *prev = p->prev;
    free(p);
    p = prev;
  }
}
int lr_bpf_count(const lr_bpf_prog_t *p) {
  int n = 0;
  for (; p; p = p->prev) n++;
  return n;
}

void lr_seccomp_data(uint8_t out[64], int nr, uint32_t arch, uint64_t ip, const uint64_t args[6]) {
  const int32_t n32 = nr;
  memcpy(out, &n32, 4);
  memcpy(out + 4, &arch, 4);
  memcpy(out + 8, &ip, 8);
  memcpy(out + 16, args, 48);
}

static uint32_t run(const lr_bpf_prog_t *f, const uint8_t *data) {
  uint32_t A = 0, X = 0, M[16] = {0};
  for (int pc = 0; pc < f->len; pc++) {
    const lr_bpf_insn_t *in = &f->insn[pc];
    const uint32_t K = in->k;
    switch (C_CLASS(in->code)) {
      case C_LD:
        if (C_MODE(in->code) == C_ABS) memcpy(&A, data + K, 4);
        else if (C_MODE(in->code) == C_MEM) A = M[K];
        else A = K;
        break;
      case C_LDX: X = C_MODE(in->code) == C_MEM ? M[K] : K; break;
      case C_ST: M[K] = A; break;
      case C_STX: M[K] = X; break;
      case C_ALU: {
        const uint32_t v = C_SRC(in->code) == C_X ? X : K;
        switch (C_OP(in->code)) {
          case 0x00: A += v; break;
          case 0x10: A -= v; break;
          case 0x20: A *= v; break;
          case 0x30:
            if (!v) return 0; /* 运行时除以 0：程序回 0（KILL_THREAD；内核经典 BPF 就是这样） */
            A /= v;
            break;
          case 0x40: A |= v; break;
          case 0x50: A &= v; break;
          case 0x60: A = v >= 32 ? 0 : A << v; break;
          case 0x70: A = v >= 32 ? 0 : A >> v; break;
          case 0x80: A = (uint32_t)-(int32_t)A; break;
          case 0x90:
            if (!v) return 0;
            A %= v;
            break;
          case 0xa0: A ^= v; break;
        }
        break;
      }
      case C_JMP: {
        const uint32_t v = C_SRC(in->code) == C_X ? X : K;
        int cond;
        switch (C_OP(in->code)) {
          case 0x00: pc += (int)K; continue;
          case 0x10: cond = A == v; break;
          case 0x20: cond = A > v; break;
          case 0x30: cond = A >= v; break;
          default: cond = (A & v) != 0; break;
        }
        pc += cond ? in->jt : in->jf;
        break;
      }
      case C_RET: return C_RVAL(in->code) == C_A ? A : K;
      case C_MISC:
        if (in->code & 0x80) A = X;
        else X = A;
        break;
    }
  }
  return 0; /* 跑出了末尾（检查过最后一条是 RET，到不了这里） */
}

uint32_t lr_seccomp_eval(const lr_bpf_prog_t *chain, const uint8_t data[64]) {
  uint32_t ret = LR_SECCOMP_RET_ALLOW;
  for (const lr_bpf_prog_t *f = chain; f; f = f->prev) {
    const uint32_t cur = run(f, data);
    if ((int32_t)(cur & LR_SECCOMP_RET_ACTION_FULL) < (int32_t)(ret & LR_SECCOMP_RET_ACTION_FULL)) ret = cur;
  }
  return ret;
}

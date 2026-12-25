// seccomp-BPF syscall acceleration filter (from public seccomp(2) docs):
// 给 tracee 装一个 classic BPF 过滤器 —— 需要翻译的系统调用返回
// SECCOMP_RET_TRACE（tracer 收到 PTRACE_EVENT_SECCOMP 入口事件、翻译后放行、
// 出口再用 PTRACE_SYSCALL 收），其余系统调用 SECCOMP_RET_ALLOW 原生跑掉，
// 不再每个都停在 ptrace 上。
//
// 安装失败任何一步都回退普通跟踪。LEANROOT_SECCOMP=0 强制关。
//
// 谁来装（2026-10-28 起）：tracer fork 出来的子进程在 raise(SIGSTOP)、execve(loader) 之前
// 自己调 prctl(PR_SET_NO_NEW_PRIVS, 1) + seccomp(SECCOMP_SET_MODE_FILTER, 0, &fprog)，结果经管道报给 tracer
// （tracer.c 的 spawn_child / child_install_seccomp）。原来是 tracer 往 tracee 里注入这两个系统调用 ——
// 注入点的选法改过两次，都有前提（docs/ARCHITECTURE.md「seccomp 加速」）；子进程自己调就没有。
#ifndef LEANROOT_SECCOMP_H
#define LEANROOT_SECCOMP_H

#include <stddef.h>
#include <stdint.h>

/* musl 没有 <linux/filter.h> / <linux/seccomp.h>：手写公开的 UAPI 定义
   （跟 arch.h 的 struct stat 布局同一个理由）。 */

struct sock_filter { /* BPF 指令的公开格式 */
  uint16_t code;
  uint8_t jt;
  uint8_t jf;
  uint32_t k;
};
struct sock_fprog {
  uint16_t len;
  struct sock_filter *filter;
};

#define BPF_LD 0x00u
#define BPF_W 0x00u
#define BPF_ABS 0x20u
#define BPF_JMP 0x05u
#define BPF_JEQ 0x10u
#define BPF_JSET 0x40u
#define BPF_K 0x00u
#define BPF_RET 0x06u
#define BPF_ALU 0x04u /* nsfs ioctl 那一条按请求号筛 */
#define BPF_AND 0x50u

#define SECCOMP_RET_KILL_PROCESS 0x80000000u
#define SECCOMP_RET_TRAP 0x00030000u
#define SECCOMP_RET_TRACE 0x7ff00000u
#define SECCOMP_RET_ALLOW 0x7fff0000u
#define SECCOMP_RET_ERRNO 0x00050000u
#define SECCOMP_RET_DATA 0x0000ffffu
#define SECCOMP_SET_MODE_FILTER 1

/* time 命名空间里 vDSO 换上的那一段（syscalls.c 的 timens_stub）进 clock_gettime 时第三个参数带的暗号（内核不看这个参数）：
   过滤器见了它放行（那一段自己加偏移），纯 ptrace 下 tracer 的入口见了它不管 */
#define LR_TIMENS_MAGIC 0x5054494d454e5321ull

/* 给当前架构的 BPF 程序（malloc）。*len 收指令数。失败返回 NULL。
   fake_root：-0 打开时把 set* 和 chown 族设成 RET_TRAP（no-op）、id 族设成
   TRACE（出口改 0）。 */
/* trace_nlsock：最外面那一层的 netlink 也换成我们答的时候—— socket 的第一个参数是 AF_NETLINK 才停 */
struct sock_filter *lr_seccomp_prog(size_t *len, int fake_root, int trace_uname, int trace_nlsock);

#endif

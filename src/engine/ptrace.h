// ptrace 包装：读寄存器、读写 tracee 内存、读字符串和指针数组。
#ifndef LEANROOT_PTRACE_H
#define LEANROOT_PTRACE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "arch.h"

/* 读寄存器。失败返回 -1 并置 errno。 */
int lr_getregs(pid_t pid, lr_regs_t *r);
int lr_setregs(pid_t pid, const lr_regs_t *r);

/* 读 tracee 内存（process_vm_readv；不支持的旧内核退回 ptrace PEEKDATA）。 */
int lr_read_mem(pid_t pid, unsigned long addr, void *buf, size_t len);
int lr_write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len);

/* 读 tracee 内存里以 NUL 结尾的字符串，malloc；失败返回 NULL。 */
char *lr_read_str(pid_t pid, unsigned long addr);
void lr_invalidate_read_cache(void);

/* 读 tracee 内存里的 char* 数组（到 NULL 为止），返回指针数组（每项 malloc）。
   *n 收个数。失败返回 NULL。 */
char **lr_read_strv(pid_t pid, unsigned long addr, size_t *n);

#endif

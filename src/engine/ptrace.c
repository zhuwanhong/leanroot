#define _GNU_SOURCE
#include "ptrace.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* musl 头里没有 NT_PRSTATUS（ELF note type，内核 UAPI 的公开值） */
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

int lr_getregs(pid_t pid, lr_regs_t *r) {
  struct iovec io = { r, sizeof *r };
  return (int)ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &io);
}

int lr_setregs(pid_t pid, const lr_regs_t *r) {
  struct iovec io = { (void *)r, sizeof *r };
  return (int)ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &io);
}

int lr_read_mem(pid_t pid, unsigned long addr, void *buf, size_t len) {
  size_t done = 0;
  while (done < len) {
    size_t k = len - done;
    /* 逐页读：一次 iovec 跨页时，跨进未映射页会变成部分读+peek 失败(EIO)。
       单页内的读要么全成，要么 EFAULT = 真没映射。 */
    size_t page_left = 4096 - ((addr + done) & 4095);
    if (k > page_left) k = page_left;
    struct iovec local = { (char *)buf + done, k };
    struct iovec remote = { (void *)(addr + done), k };
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n == (ssize_t)k) { done += k; continue; }
    if (n < 0 && errno != ENOSYS && errno != EPERM && errno != EACCES) return -1;
    /* 部分读、没有 readv、或无 CAP_SYS_PTRACE（如客体设了 PR_SET_DUMPABLE(0) 回 EPERM/EACCES）：用 peek 补 */
    if (n > 0) done += (size_t)n;
    /* 部分读或没有 readv：用 peek 补（word 对齐取，再切出需要的字节） */
    while (done < len) {
      unsigned long base = addr + done;
      size_t off = base % sizeof(long);
      errno = 0;
      long w = ptrace(PTRACE_PEEKDATA, pid, base - off, NULL);
      if (errno) return -1;
      const unsigned char *wp = (const unsigned char *)&w;
      size_t kk = len - done;
      if (kk > sizeof(long) - off) kk = sizeof(long) - off;
      memcpy((char *)buf + done, wp + off, kk);
      done += kk;
    }
  }
  return 0;
}

int lr_write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len) {
  size_t done = 0;
  while (done < len) {
    size_t k = len - done;
    struct iovec local = { (char *)buf + done, k };
    struct iovec remote = { (void *)(addr + done), k };
    ssize_t n = process_vm_writev(pid, &local, 1, &remote, 1, 0);
    if (n > 0) {
      done += (size_t)n;
      continue;
    }
    if (n < 0 && errno != ENOSYS && errno != EFAULT && errno != EPERM && errno != EACCES) return -1;
    /* 部分写入或没有 writev：逐字 poke。写不满一个字时先读回来再改。 */
    while (done < len) {
      size_t step = len - done < sizeof(long) ? len - done : sizeof(long);
      unsigned long base = addr + done;
      unsigned long w = 0;
      if (step < sizeof w) {
        errno = 0;
        w = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, base, NULL);
        if (errno) return -1;
      }
      memcpy(&w, (const char *)buf + done, step);
      if (ptrace(PTRACE_POKEDATA, pid, base, (void *)w) != 0) return -1;
      done += step;
    }
    lr_invalidate_read_cache();
    return 0;
  }
  lr_invalidate_read_cache();
  return 0;
}

static pid_t cache_pid = 0;
static unsigned long cache_page_base = 0;
static unsigned char cache_page[4096];
static int cache_valid = 0;

void lr_invalidate_read_cache(void) {
  cache_pid = 0;
  cache_page_base = 0;
  cache_valid = 0;
}

char *lr_read_str(pid_t pid, unsigned long addr) {
  if (addr == 0) return NULL;
  size_t len = 0, cap = 256;
  char *out = malloc(cap);
  if (!out) return NULL;
  unsigned long cur = addr;
  for (;;) {
    unsigned long page = cur & ~4095UL;
    size_t page_off = cur & 4095;
    size_t page_left = 4096 - page_off;

    /* 单页缓存：连续读环境变量/参数大多位于同页或紧邻页，命中则 0 次系统调用 */
    if (!cache_valid || cache_pid != pid || cache_page_base != page) {
      cache_pid = pid;
      cache_page_base = page;
      cache_valid = 0;
      if (lr_read_mem(pid, page, cache_page, 4096) != 0) {
        free(out);
        return NULL;
      }
      cache_valid = 1;
    }

    const unsigned char *src = cache_page + page_off;
    for (size_t i = 0; i < page_left; i++) {
      if (len >= cap - 1) {
        cap *= 2;
        char *g = realloc(out, cap);
        if (!g) { free(out); return NULL; }
        out = g;
      }
      if (src[i] == '\0') {
        out[len] = '\0';
        return out;
      }
      out[len++] = src[i];
    }
    cur += page_left;
  }
}

char **lr_read_strv(pid_t pid, unsigned long addr, size_t *n) {
  if (addr == 0) { *n = 0; return NULL; }
  size_t cap = 64, cnt = 0;
  char **v = malloc(cap * sizeof(char *));
  if (!v) return NULL;
  unsigned long ptr_buf[32];
  size_t buf_pos = 0, buf_cnt = 0;
  for (;;) {
    if (buf_pos >= buf_cnt) {
      buf_pos = 0;
      buf_cnt = 0;
      unsigned long cur = addr + cnt * sizeof(unsigned long);
      size_t left_in_page = (4096 - (cur & 4095)) / sizeof(unsigned long);
      if (left_in_page == 0) left_in_page = 1;
      if (left_in_page > sizeof(ptr_buf) / sizeof(ptr_buf[0]))
        left_in_page = sizeof(ptr_buf) / sizeof(ptr_buf[0]);
      if (lr_read_mem(pid, cur, ptr_buf, left_in_page * sizeof(unsigned long)) != 0)
        goto bad;
      buf_cnt = left_in_page;
    }
    unsigned long p = ptr_buf[buf_pos++];
    if (p == 0) break;
    if (cnt + 1 >= cap) {
      cap *= 2;
      char **g = realloc(v, cap * sizeof(char *));
      if (!g) goto bad;
      v = g;
    }
    v[cnt] = lr_read_str(pid, p);
    if (!v[cnt]) goto bad;
    cnt++;
  }
  v[cnt] = NULL;
  *n = cnt;
  return v;
bad:
  for (size_t i = 0; i < cnt; i++) free(v[i]);
  free(v);
  return NULL;
}

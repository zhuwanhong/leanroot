// loader：把一个 ELF（和它的动态加载器）mmap 进自己的地址空间，搭好初始栈，
// 跳进它的入口。这是整条链上唯一被真正 execve 的二进制 —— guest 的每一个
// 二进制都经它 mmap 进来，从头到尾不经过 execve（安卓 W^X 只拦 execve，
// 不拦 mmap）。
//
// 纯静态、无 libc 依赖（-static -nostdlib）：
// 消除 Android 系统动态链接器 (/system/bin/linker64) 和 bionic libc 的全部初始化开销，
// 启动直接进代码段，单次起进程开销达到微秒/毫秒级。

#include <elf.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>

typedef long ssize_t;

/* 页大小**问内核**（初始栈上的 AT_PAGESZ，loader_main 一进来就读），不写死 4096。
   原来这里是 `& ~0xfff`、交给 guest 的 AT_PAGESZ 也写死 4096：16 KB 页设备（如 Android 15+）上，
   段的起点按 4 KB 取整出来不是 16 KB 的倍数，mmap(MAP_FIXED) 当场 EINVAL —— musl 的动态链接器（可写段在 0xbfb00，
   取整到 0xbf000）就是这样，于是每一个动态链接的程序都起不来，guest 里一条命令都跑不了。链接参数里的
   `-z max-page-size=16384` 管的只是 loader **自己**那几段，管不了它替 guest 铺的。 */
static uintptr_t g_page = 4096;
#define PAGE_ALIGN_DOWN(x) ((uintptr_t)(x) & ~(g_page - 1))
#define PAGE_ALIGN_UP(x) (((uintptr_t)(x) + g_page - 1) & ~(g_page - 1))
#define MMAP_FAILED(p) ((unsigned long)(p) >= (unsigned long)-4095UL)

/* ── 极简基础函数（不引 libc，防止编译器把循环替换为递归自调用） ──── */

void *memcpy(void *dest, const void *src, size_t n) {
  volatile unsigned char *d = (volatile unsigned char *)dest;
  const volatile unsigned char *s = (const volatile unsigned char *)src;
  while (n--) *d++ = *s++;
  return dest;
}

void *memset(void *s, int c, size_t n) {
  volatile unsigned char *p = (volatile unsigned char *)s;
  while (n--) *p++ = (unsigned char)c;
  return s;
}

int memcmp(const void *s1, const void *s2, size_t n) {
  const unsigned char *p1 = (const unsigned char *)s1;
  const unsigned char *p2 = (const unsigned char *)s2;
  for (size_t i = 0; i < n; i++) {
    if (p1[i] != p2[i]) return (int)p1[i] - (int)p2[i];
  }
  return 0;
}

size_t strlen(const char *s) {
  size_t len = 0;
  while (s[len]) len++;
  return len;
}

int strcmp(const char *s1, const char *s2) {
  while (*s1 && (*s1 == *s2)) { s1++; s2++; }
  return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}

int strncmp(const char *s1, const char *s2, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (s1[i] != s2[i] || s1[i] == '\0')
      return (unsigned char)s1[i] - (unsigned char)s2[i];
  }
  return 0;
}

/* ── 直接系统调用（内联汇编） ────────────────────────────────────── */

#ifndef EM_RISCV
#define EM_RISCV 243
#endif

static inline long sys_openat(int dirfd, const char *path, int flags, int mode) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_openat;
  register long x0 __asm__("x0") = dirfd;
  register long x1 __asm__("x1") = (long)path;
  register long x2 __asm__("x2") = flags;
  register long x3 __asm__("x3") = mode;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_openat;
  register long rdi __asm__("rdi") = dirfd;
  register long rsi __asm__("rsi") = (long)path;
  register long rdx __asm__("rdx") = flags;
  register long r10 __asm__("r10") = mode;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_openat;
  register long a0 __asm__("a0") = dirfd;
  register long a1 __asm__("a1") = (long)path;
  register long a2 __asm__("a2") = flags;
  register long a3 __asm__("a3") = mode;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2), "r"(a3) : "memory");
  return a0;
#endif
}

static inline long sys_close(int fd) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_close;
  register long x0 __asm__("x0") = fd;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_close;
  register long rdi __asm__("rdi") = fd;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_close;
  register long a0 __asm__("a0") = fd;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7) : "memory");
  return a0;
#endif
}

static inline long sys_pread64(int fd, void *buf, size_t count, off_t offset) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_pread64;
  register long x0 __asm__("x0") = fd;
  register long x1 __asm__("x1") = (long)buf;
  register long x2 __asm__("x2") = count;
  register long x3 __asm__("x3") = offset;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_pread64;
  register long rdi __asm__("rdi") = fd;
  register long rsi __asm__("rsi") = (long)buf;
  register long rdx __asm__("rdx") = count;
  register long r10 __asm__("r10") = offset;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_pread64;
  register long a0 __asm__("a0") = fd;
  register long a1 __asm__("a1") = (long)buf;
  register long a2 __asm__("a2") = count;
  register long a3 __asm__("a3") = offset;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2), "r"(a3) : "memory");
  return a0;
#endif
}

static inline void *sys_mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_mmap;
  register long x0 __asm__("x0") = (long)addr;
  register long x1 __asm__("x1") = length;
  register long x2 __asm__("x2") = prot;
  register long x3 __asm__("x3") = flags;
  register long x4 __asm__("x4") = fd;
  register long x5 __asm__("x5") = offset;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
  return (void *)x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_mmap;
  register long rdi __asm__("rdi") = (long)addr;
  register long rsi __asm__("rsi") = length;
  register long rdx __asm__("rdx") = prot;
  register long r10 __asm__("r10") = flags;
  register long r8  __asm__("r8")  = fd;
  register long r9  __asm__("r9")  = offset;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
  return (void *)rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_mmap;
  register long a0 __asm__("a0") = (long)addr;
  register long a1 __asm__("a1") = length;
  register long a2 __asm__("a2") = prot;
  register long a3 __asm__("a3") = flags;
  register long a4 __asm__("a4") = fd;
  register long a5 __asm__("a5") = offset;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a5) : "memory");
  return (void *)a0;
#endif
}

static inline long sys_munmap(void *addr, size_t length) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_munmap;
  register long x0 __asm__("x0") = (long)addr;
  register long x1 __asm__("x1") = length;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_munmap;
  register long rdi __asm__("rdi") = (long)addr;
  register long rsi __asm__("rsi") = length;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_munmap;
  register long a0 __asm__("a0") = (long)addr;
  register long a1 __asm__("a1") = length;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1) : "memory");
  return a0;
#endif
}

static inline long sys_mprotect(void *addr, size_t length, int prot) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_mprotect;
  register long x0 __asm__("x0") = (long)addr;
  register long x1 __asm__("x1") = length;
  register long x2 __asm__("x2") = prot;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_mprotect;
  register long rdi __asm__("rdi") = (long)addr;
  register long rsi __asm__("rsi") = length;
  register long rdx __asm__("rdx") = prot;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_mprotect;
  register long a0 __asm__("a0") = (long)addr;
  register long a1 __asm__("a1") = length;
  register long a2 __asm__("a2") = prot;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  return a0;
#endif
}

static inline long sys_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4, unsigned long arg5) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_prctl;
  register long x0 __asm__("x0") = option;
  register long x1 __asm__("x1") = arg2;
  register long x2 __asm__("x2") = arg3;
  register long x3 __asm__("x3") = arg4;
  register long x4 __asm__("x4") = arg5;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_prctl;
  register long rdi __asm__("rdi") = option;
  register long rsi __asm__("rsi") = arg2;
  register long rdx __asm__("rdx") = arg3;
  register long r10 __asm__("r10") = arg4;
  register long r8  __asm__("r8")  = arg5;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_prctl;
  register long a0 __asm__("a0") = option;
  register long a1 __asm__("a1") = arg2;
  register long a2 __asm__("a2") = arg3;
  register long a3 __asm__("a3") = arg4;
  register long a4 __asm__("a4") = arg5;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2), "r"(a3), "r"(a4) : "memory");
  return a0;
#endif
}

static inline void sys_exit_group(int status) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_exit_group;
  register long x0 __asm__("x0") = status;
  __asm__ volatile("svc #0" : : "r"(x8), "r"(x0));
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_exit_group;
  register long rdi __asm__("rdi") = status;
  __asm__ volatile("syscall" : : "r"(rax), "r"(rdi));
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_exit_group;
  register long a0 __asm__("a0") = status;
  __asm__ volatile("ecall" : : "r"(a7), "r"(a0));
#endif
  __builtin_unreachable();
}

static inline long sys_write(int fd, const void *buf, size_t count) {
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_write;
  register long x0 __asm__("x0") = fd;
  register long x1 __asm__("x1") = (long)buf;
  register long x2 __asm__("x2") = count;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_write;
  register long rdi __asm__("rdi") = fd;
  register long rsi __asm__("rsi") = (long)buf;
  register long rdx __asm__("rdx") = count;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx) : "rcx", "r11", "memory");
  return rax;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_write;
  register long a0 __asm__("a0") = fd;
  register long a1 __asm__("a1") = (long)buf;
  register long a2 __asm__("a2") = count;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  return a0;
#endif
}

static void print_err(const char *msg) {
  sys_write(2, msg, strlen(msg));
}

static int prot_of(uint32_t flags) {
  int p = 0;
  if (flags & PF_R) p |= PROT_READ;
  if (flags & PF_W) p |= PROT_WRITE;
  if (flags & PF_X) p |= PROT_EXEC;
  return p;
}

static int read_elf(int fd, Elf64_Ehdr *eh, Elf64_Phdr *phs, size_t max_ph) {
  if (sys_pread64(fd, eh, sizeof *eh, 0) != sizeof *eh) return -1;
  if (memcmp(eh->e_ident, "\x7f\x45\x4c\x46", 4) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64)
    return -1;
#if defined(__aarch64__)
  if (eh->e_machine != EM_AARCH64) return -1;
#elif defined(__x86_64__)
  if (eh->e_machine != EM_X86_64) return -1;
#elif defined(__riscv) && (__riscv_xlen == 64)
  if (eh->e_machine != EM_RISCV) return -1;
#else
  return -1;
#endif
  if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0 || eh->e_phnum > max_ph) return -1;
  size_t phs_size = (size_t)eh->e_phnum * sizeof(Elf64_Phdr);
  if (sys_pread64(fd, phs, phs_size, eh->e_phoff) != (ssize_t)phs_size) return -1;
  return 0;
}

/* 这份 ELF 的段能不能直接 mmap 文件：每个 PT_LOAD 的「地址 − 文件偏移」得是页的整数倍，而且两段不许落在同一页里。
   aarch64 的链接器默认按 64 KB 排段，4 KB / 16 KB / 64 KB 页的内核上都成立；按 4 KB 排的（x86 的习惯、老工具链）
   到了 16 KB 页的内核上不成立 —— 那种走下面的 load_copied。 */
static int segments_mappable(const Elf64_Ehdr *eh, const Elf64_Phdr *phs) {
  uintptr_t prev_end = 0;
  int have_prev = 0;
  for (int i = 0; i < eh->e_phnum; i++) {
    if (phs[i].p_type != PT_LOAD) continue;
    if ((phs[i].p_vaddr - phs[i].p_offset) & (g_page - 1)) return 0;
    uintptr_t s = PAGE_ALIGN_DOWN(phs[i].p_vaddr), e2 = PAGE_ALIGN_UP(phs[i].p_vaddr + phs[i].p_memsz);
    if (have_prev && s < prev_end) return 0;
    prev_end = e2;
    have_prev = 1;
  }
  return 1;
}

static long read_all(int fd, void *buf, size_t n, off_t off) {
  size_t done = 0;
  while (done < n) {
    long r = sys_pread64(fd, (char *)buf + done, n - done, off + (off_t)done);
    if (r == -4 /* EINTR */) continue;
    if (r <= 0) return -1;
    done += (size_t)r;
  }
  return 0;
}

/* 段跟页对不齐的 ELF（见 segments_mappable）：整块匿名内存，把每段的内容读进去，再按页收紧权限 ——
   一页里有几段的，权限取它们的并集（会出现又能写又能执行的页；安卓的 16 KB 兼容模式也是这个办法）。
   比直接映射多占内存（不跟别的进程共享这几页），只有老式排法的程序走到。 */
static int load_copied(int fd, const Elf64_Ehdr *eh, const Elf64_Phdr *phs, uintptr_t bias, uintptr_t lo, uintptr_t hi) {
  void *r = sys_mmap((void *)(bias + lo), hi - lo, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (MMAP_FAILED(r)) return -1;
  for (int i = 0; i < eh->e_phnum; i++) {
    if (phs[i].p_type != PT_LOAD || phs[i].p_filesz == 0) continue;
    if (read_all(fd, (void *)(bias + phs[i].p_vaddr), phs[i].p_filesz, (off_t)phs[i].p_offset) != 0) return -1;
  }
  for (uintptr_t pg = lo; pg < hi; pg += g_page) {
    int prot = 0, any = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
      if (phs[i].p_type != PT_LOAD) continue;
      if (phs[i].p_vaddr < pg + g_page && phs[i].p_vaddr + phs[i].p_memsz > pg) { prot |= prot_of(phs[i].p_flags); any = 1; }
    }
    if (!any) prot = PROT_NONE;
    if (prot != (PROT_READ | PROT_WRITE)) sys_mprotect((void *)(bias + pg), g_page, prot);
  }
  return 0;
}

static uintptr_t load_segments(int fd, const Elf64_Ehdr *eh, const Elf64_Phdr *phs,
                               uintptr_t base, uintptr_t *entry_out, uintptr_t *phdr_out) {
  uintptr_t lo = UINTPTR_MAX, hi = 0, phdr_vaddr = 0;
  int have_phdr = 0;
  for (int i = 0; i < eh->e_phnum; i++) {
    if (phs[i].p_type == PT_LOAD) {
      if (phs[i].p_vaddr < lo) lo = phs[i].p_vaddr;
      if (phs[i].p_vaddr + phs[i].p_memsz > hi) hi = phs[i].p_vaddr + phs[i].p_memsz;
    } else if (phs[i].p_type == PT_PHDR) {
      phdr_vaddr = phs[i].p_vaddr;
      have_phdr = 1;
    }
  }
  if (lo == UINTPTR_MAX) return 0;
  if (!have_phdr) {
    for (int i = 0; i < eh->e_phnum; i++) {
      if (phs[i].p_type == PT_LOAD && phs[i].p_offset <= eh->e_phoff &&
          eh->e_phoff < phs[i].p_offset + phs[i].p_filesz) {
        phdr_vaddr = phs[i].p_vaddr + (eh->e_phoff - phs[i].p_offset);
        break;
      }
    }
  }
  lo = PAGE_ALIGN_DOWN(lo);
  hi = PAGE_ALIGN_UP(hi);

  uintptr_t bias = 0;
  if (eh->e_type == ET_DYN) bias = base - lo;

  if (!segments_mappable(eh, phs)) {
    if (load_copied(fd, eh, phs, bias, lo, hi) != 0) return 0;
    *entry_out = bias + eh->e_entry;
    *phdr_out = bias + phdr_vaddr;
    return bias;
  }

  for (int i = 0; i < eh->e_phnum; i++) {
    if (phs[i].p_type != PT_LOAD) continue;
    uintptr_t start = bias + phs[i].p_vaddr;
    uintptr_t fstart = PAGE_ALIGN_DOWN(start);
    uintptr_t fend = PAGE_ALIGN_UP(start + phs[i].p_filesz);
    uintptr_t end = PAGE_ALIGN_UP(start + phs[i].p_memsz);
    int prot = prot_of(phs[i].p_flags);

    if (fend > fstart) {
      int p2 = prot | PROT_WRITE;
      /* 文件偏移跟着地址一起往下取整（segments_mappable 保证两边差的是页的整数倍） */
      void *r = sys_mmap((void *)fstart, fend - fstart, p2, MAP_PRIVATE | MAP_FIXED, fd,
                         (off_t)(phs[i].p_offset - (start - fstart)));
      if (MMAP_FAILED(r)) return 0;
      uintptr_t file_end = start + phs[i].p_filesz;
      if (file_end < fend) memset((void *)file_end, 0, fend - file_end);
      if (p2 != prot) sys_mprotect((void *)fstart, fend - fstart, prot);
    }
    if (end > fend) {
      void *r = sys_mmap((void *)fend, end - fend, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
      if (MMAP_FAILED(r)) return 0;
    }
  }
  *entry_out = bias + eh->e_entry;
  *phdr_out = bias + phdr_vaddr;
  return bias;
}

static uintptr_t find_free(uintptr_t size, uintptr_t align) {
  uintptr_t want = 0x10000000ull;
  void *p = sys_mmap((void *)want, size + align, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if ((unsigned long)p >= (unsigned long)-4095UL || (uintptr_t)p != want) {
    if ((unsigned long)p < (unsigned long)-4095UL) sys_munmap(p, size + align);
    p = sys_mmap(0, size + align, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)p >= (unsigned long)-4095UL) return 0;
  }
  uintptr_t got = (uintptr_t)p;
  uintptr_t a = (got + align - 1) & ~(align - 1);
  if (a != got) sys_munmap((void *)got, a - got);
  uintptr_t end = got + size + align;
  if (end > a + size) sys_munmap((void *)(a + size), end - (a + size));
  return a;
}

static const char *getenv_name(char *const envp[], const char *name) {
  size_t l = strlen(name);
  for (char *const *p = envp; p && *p; p++) {
    if (strncmp(*p, name, l) == 0 && (*p)[l] == '=') return *p + l + 1;
  }
  return 0;
}

static uintptr_t push(uintptr_t sp, const void *p, size_t n) {
  sp -= n;
  memcpy((void *)sp, p, n);
  return sp;
}

/* ── 入口与主流程 ────────────────────────────────────────────────── */

void loader_main(void *stack_ptr) {
  unsigned long *init_sp = (unsigned long *)stack_ptr;
  int argc = (int)init_sp[0];
  char **argv = (char **)&init_sp[1];
  char **envp = (char **)&init_sp[argc + 2];

  if (argc < 3) {
    print_err("loader: no program given\n");
    sys_exit_group(127);
  }

  /* 提取初始栈中的 auxv 获取 hwcap / hwcap2 */
  char **ep = envp;
  while (*ep) ep++;
  ep++;
  Elf64_auxv_t *auxv = (Elf64_auxv_t *)ep;
  unsigned long hwcap = 0, hwcap2 = 0, clktck = 100;
  unsigned long k_uid = 0, k_euid = 0, k_gid = 0, k_egid = 0, k_secure = 0;
  /* 内核给 loader 的、对 guest 一样成立的那几项，原样带过去（有才带）：
       AT_SYSINFO_EHDR（33）vDSO —— 原来没带，guest 的 clock_gettime / gettimeofday 每次都是一条真的系统调用；
       AT_MINSIGSTKSZ（51）信号栈最小多大（带 SVE / SME 的机器上比编译期那个常数大）；
       AT_HWCAP3 / AT_HWCAP4（29 / 30）、AT_RSEQ_FEATURE_SIZE / AT_RSEQ_ALIGN（27 / 28）。 */
  static const unsigned long pass_types[] = { 33, 51, 29, 30, 27, 28 };
  unsigned long pass_val[sizeof pass_types / sizeof pass_types[0]];
  int pass_have[sizeof pass_types / sizeof pass_types[0]];
  for (size_t i = 0; i < sizeof pass_types / sizeof pass_types[0]; i++) pass_have[i] = 0;
  for (Elf64_auxv_t *av = auxv; av->a_type != AT_NULL; av++) {
    if (av->a_type == AT_HWCAP) hwcap = av->a_un.a_val;
    else if (av->a_type == AT_HWCAP2) hwcap2 = av->a_un.a_val;
    else if (av->a_type == AT_PAGESZ) {
      unsigned long pz = av->a_un.a_val;
      if (pz >= 4096 && pz <= (1ul << 20) && (pz & (pz - 1)) == 0) g_page = pz;
    }
    else if (av->a_type == AT_CLKTCK) clktck = av->a_un.a_val;
    else if (av->a_type == AT_UID) k_uid = av->a_un.a_val;
    else if (av->a_type == AT_EUID) k_euid = av->a_un.a_val;
    else if (av->a_type == AT_GID) k_gid = av->a_un.a_val;
    else if (av->a_type == AT_EGID) k_egid = av->a_un.a_val;
    else
      for (size_t i = 0; i < sizeof pass_types / sizeof pass_types[0]; i++)
        if (av->a_type == pass_types[i]) { pass_val[i] = av->a_un.a_val; pass_have[i] = 1; }
  }
  if (!(hwcap & (1u << 0))) hwcap |= 1u << 0;

  const char *host_path = argv[2];
  const char *fast_interp = getenv_name(envp, "_LEANROOT_INTERP");
  /* tracer 给的：guest 眼里这个程序是照哪条路径执行的（AT_EXECFN；不给就是宿主路径，原来一律是它）、
     假身份（AT_UID / AT_EUID / AT_GID / AT_EGID："真uid:有效uid:真gid:有效gid"；不给就是内核给 loader 的那四个 —— 原来一律写死 0，
     没开 -0 的时候也是） */
  const char *execfn = getenv_name(envp, "_LEANROOT_EXECFN");
  if (!execfn || !execfn[0]) execfn = host_path;
  {
    const char *ids = getenv_name(envp, "_LEANROOT_IDS");
    unsigned long v[5] = { k_uid, k_euid, k_gid, k_egid, 0 }; /* 第五格：AT_SECURE（setuid / 文件能力提了权） */
    if (ids) {
      for (int i = 0; i < 5 && *ids >= '0' && *ids <= '9'; i++) {
        unsigned long n = 0;
        while (*ids >= '0' && *ids <= '9') n = n * 10 + (unsigned long)(*ids++ - '0');
        v[i] = n;
        if (*ids == ':') ids++;
      }
    }
    k_uid = v[0]; k_euid = v[1]; k_gid = v[2]; k_egid = v[3];
    k_secure = v[4];
  }

  int fd = sys_openat(AT_FDCWD, host_path, O_RDONLY | O_CLOEXEC, 0);
  if (fd < 0) {
    print_err("loader: cannot open program\n");
    sys_exit_group(127);
  }

  Elf64_Ehdr eh;
  Elf64_Phdr phs[64];
  if (read_elf(fd, &eh, phs, 64) != 0) {
    print_err("loader: invalid ELF binary\n");
    sys_close(fd);
    sys_exit_group(126);
  }
  if (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) {
    print_err("loader: ELF not executable\n");
    sys_close(fd);
    sys_exit_group(126);
  }

  uintptr_t main_size = 0;
  if (eh.e_type == ET_DYN) {
    uintptr_t lo = UINTPTR_MAX, hi = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
      if (phs[i].p_type == PT_LOAD) {
        if (phs[i].p_vaddr < lo) lo = phs[i].p_vaddr;
        if (phs[i].p_vaddr + phs[i].p_memsz > hi) hi = phs[i].p_vaddr + phs[i].p_memsz;
      }
    }
    main_size = PAGE_ALIGN_UP(hi) - PAGE_ALIGN_DOWN(lo) + 0x10000;
  }
  uintptr_t main_base = (eh.e_type == ET_DYN) ? find_free(main_size, 0x10000) : 0;
  uintptr_t main_entry = 0, main_phdr = 0;
  load_segments(fd, &eh, phs, main_base, &main_entry, &main_phdr);
  if (main_entry == 0) {
    print_err("loader: no loadable segments\n");
    sys_close(fd);
    sys_exit_group(126);
  }

  /* interp */
  uintptr_t interp_bias = 0, interp_entry = 0;
  char interp_path[256];
  int has_interp = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (phs[i].p_type != PT_INTERP) continue;
    if (phs[i].p_filesz == 0 || phs[i].p_filesz >= sizeof(interp_path)) {
      sys_close(fd);
      sys_exit_group(126);
    }
    if (sys_pread64(fd, interp_path, phs[i].p_filesz, phs[i].p_offset) != (ssize_t)phs[i].p_filesz) {
      sys_close(fd);
      sys_exit_group(126);
    }
    interp_path[phs[i].p_filesz] = '\0';
    has_interp = 1;
    break;
  }

  if (has_interp) {
    const char *ih = fast_interp;
    if (!ih) {
      print_err("loader: no host interp path configured\n");
      sys_close(fd);
      sys_exit_group(127);
    }
    int ifd = sys_openat(AT_FDCWD, ih, O_RDONLY | O_CLOEXEC, 0);
    if (ifd < 0) {
      print_err("loader: cannot open interp\n");
      sys_close(fd);
      sys_exit_group(127);
    }
    Elf64_Ehdr ieh;
    Elf64_Phdr iphs[64];
    if (read_elf(ifd, &ieh, iphs, 64) != 0) {
      sys_close(fd);
      sys_close(ifd);
      sys_exit_group(126);
    }
    uintptr_t ilo = UINTPTR_MAX, ihi = 0;
    for (int i = 0; i < ieh.e_phnum; i++) {
      if (iphs[i].p_type == PT_LOAD) {
        if (iphs[i].p_vaddr < ilo) ilo = iphs[i].p_vaddr;
        if (iphs[i].p_vaddr + iphs[i].p_memsz > ihi) ihi = iphs[i].p_vaddr + iphs[i].p_memsz;
      }
    }
    uintptr_t isize = PAGE_ALIGN_UP(ihi) - PAGE_ALIGN_DOWN(ilo) + 0x10000;
    uintptr_t ibase = find_free(isize, 0x10000);
    if (!ibase) {
      sys_close(fd);
      sys_close(ifd);
      sys_exit_group(126);
    }
    uintptr_t iphdr = 0;
    interp_bias = load_segments(ifd, &ieh, iphs, ibase, &interp_entry, &iphdr);
    sys_close(ifd);
    if (!interp_entry) {
      sys_close(fd);
      sys_exit_group(126);
    }
  }
  sys_close(fd);

  /* 初始栈 */
  const size_t STACK_SIZE = 8u << 20;
  const size_t STACK_GUARD = 0x10000;
  void *stack_area = sys_mmap(0, STACK_SIZE + STACK_GUARD, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if ((unsigned long)stack_area >= (unsigned long)-4095UL) sys_exit_group(126);
  uintptr_t stack_top = (uintptr_t)stack_area + STACK_SIZE + STACK_GUARD;
  uintptr_t sp = stack_top;

  /* 收集新 argv */
  size_t nargv = 0;
  unsigned long arg_addrs[argc > 2 ? argc - 2 : 1];
  arg_addrs[nargv++] = (unsigned long)argv[0];
  for (int i = 3; i < argc; i++) arg_addrs[nargv++] = (unsigned long)argv[i];

  /* Strip internal tracer/loader environment variables before entering guest. */
  size_t ec = 0;
  for (char **p = envp; *p; p++) ec++;
  size_t nenv = 0;
  unsigned long env_addrs[ec + 1];
  for (char **p = envp; *p; p++) {
    if ((strncmp(*p, "_LEANROOT_", 10) == 0 || strncmp(*p, "LEANROOT_", 9) == 0 || strncmp(*p, "PROOT_", 6) == 0) &&
        !(strncmp(*p, "_LEANROOT_DEBUG", 15) == 0 && ((*p)[15] == '=' || (*p)[15] == '\0'))) continue;
    env_addrs[nenv++] = (unsigned long)*p;
  }

  uint8_t rnd[16];
#if defined(__NR_getrandom)
#if defined(__aarch64__)
  register long x8 __asm__("x8") = __NR_getrandom;
  register long x0 __asm__("x0") = (long)rnd;
  register long x1 __asm__("x1") = 16;
  register long x2 __asm__("x2") = 1;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  if (x0 != 16) {
#elif defined(__x86_64__)
  register long rax __asm__("rax") = __NR_getrandom;
  register long rdi __asm__("rdi") = (long)rnd;
  register long rsi __asm__("rsi") = 16;
  register long rdx __asm__("rdx") = 1;
  __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx) : "rcx", "r11", "memory");
  if (rax != 16) {
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = __NR_getrandom;
  register long a0 __asm__("a0") = (long)rnd;
  register long a1 __asm__("a1") = 16;
  register long a2 __asm__("a2") = 1;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  if (a0 != 16) {
#endif
#endif
    for (int i = 0; i < 16; i++) rnd[i] = (uint8_t)(i * 37 + 11);
#if defined(__NR_getrandom)
  }
#endif

  sp = push(sp, rnd, 16);
  unsigned long at_random = sp;
  sp = push(sp, "\0", 1);
#if defined(__aarch64__)
  const char *platform = "aarch64";
#elif defined(__riscv) && (__riscv_xlen == 64)
  const char *platform = "riscv64";
#else
  const char *platform = "x86_64";
#endif
  sp = push(sp, platform, strlen(platform) + 1);
  unsigned long at_platform = sp;
  sp = push(sp, execfn, strlen(execfn) + 1);
  unsigned long at_execfn = sp;
  sp &= ~(unsigned long)0xf;

  unsigned long aux[32][2] = {
      {AT_PHDR, main_phdr},
      {AT_PHENT, sizeof(Elf64_Phdr)},
      {AT_PHNUM, eh.e_phnum},
      {AT_PAGESZ, g_page},
      {AT_BASE, interp_bias},
      {AT_FLAGS, 0},
      {AT_ENTRY, main_entry},
      {AT_UID, k_uid}, {AT_EUID, k_euid}, {AT_GID, k_gid}, {AT_EGID, k_egid},
      {AT_SECURE, k_secure},
      {AT_RANDOM, at_random},
      {AT_HWCAP, hwcap},
      {AT_HWCAP2, hwcap2},
      {AT_CLKTCK, clktck},
      {AT_EXECFN, at_execfn},
      {AT_PLATFORM, at_platform},
  };
  size_t naux = 18;
  for (size_t i = 0; i < sizeof pass_types / sizeof pass_types[0]; i++) {
    if (!pass_have[i]) continue;
    aux[naux][0] = pass_types[i];
    aux[naux][1] = pass_val[i];
    naux++;
  }
  aux[naux][0] = AT_NULL;
  aux[naux][1] = 0;
  naux++;
  size_t auxwords = naux * 2;
  size_t words = 1 + nargv + 1 + nenv + 1 + auxwords;
  sp -= words * sizeof(unsigned long);
  sp &= ~(unsigned long)0xf;

  unsigned long *w = (unsigned long *)sp;
  size_t k = 0;
  w[k++] = nargv;
  for (size_t i = 0; i < nargv; i++) w[k++] = arg_addrs[i];
  w[k++] = 0;
  for (size_t i = 0; i < nenv; i++) w[k++] = env_addrs[i];
  w[k++] = 0;
  memcpy(&w[k], aux, naux * sizeof aux[0]);

  uintptr_t entry = interp_entry ? interp_entry : main_entry;

  const size_t SCRATCH_SIZE = 1u << 20;
  void *scratch = sys_mmap(0, SCRATCH_SIZE, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  /* 要不到就停在这里，跟上面 guest 栈一个处理：tracer 没有别的地方可写翻译后的路径
     （原来会把 -ENOMEM 当地址报上去，tracer 再去 guest 正在用的内存里凑一块） */
  if ((unsigned long)scratch >= (unsigned long)-4095UL) {
    print_err("loader: cannot map scratch area\n");
    sys_exit_group(126);
  }

  /* comm（/proc/<pid>/comm、stat 的第 2 格、status 的 Name、ps 的那一列）：内核 exec 时取执行的那条路径的最后一段（begin_new_exec 的
     kbasename(bprm->filename)，#! 脚本也是脚本自己）—— 宿主上执行的是 loader，不改的话一律是 loader 的名字（顺手） */
  {
    const char *b = execfn;
    for (const char *q = execfn; *q; q++)
      if (*q == '/') b = q + 1;
    char comm[16];
    size_t k = 0;
    while (b[k] && k < sizeof comm - 1) comm[k] = b[k], k++;
    comm[k] = 0;
    if (k) sys_prctl(15 /* PR_SET_NAME */, (unsigned long)comm, 0, 0, 0);
  }
  sys_prctl(0x6c726f74 /* LEANROOT_ENTER */, (unsigned long)scratch, SCRATCH_SIZE,
            (unsigned long)sp, (unsigned long)entry);

#if defined(__aarch64__)
  __asm__ volatile("mov x0, #0\n\tmov sp, %0\n\tbr %1" ::"r"(sp), "r"(entry) : "memory");
#elif defined(__x86_64__)
  __asm__ volatile("xor %%edx, %%edx\n\tmov %0, %%rsp\n\tjmp *%1" ::"r"(sp), "r"(entry) : "memory");
#elif defined(__riscv) && (__riscv_xlen == 64)
  __asm__ volatile("mv a0, zero\n\tmv sp, %0\n\tjr %1" ::"r"(sp), "r"(entry) : "memory");
#endif
  __builtin_unreachable();
}

#if defined(__aarch64__)
__asm__(
    ".text\n"
    ".global _start\n"
    "_start:\n"
    "    mov x0, sp\n"
    "    b loader_main\n"
);
#elif defined(__x86_64__)
__asm__(
    ".text\n"
    ".global _start\n"
    "_start:\n"
    "    mov %rsp, %rdi\n"
    /* 进 C 函数时栈要像刚被 call 过的样子（rsp+8 是 16 的倍数）：内核给的 rsp 本身是 16 的倍数，原来直接 jmp 进去就差了 8 ——
       编译器一旦往栈上的局部变量发对齐的 SSE 存（movaps）就段错误（2026-11-19 加了几个数组之后撞上的；之前只是碰巧没发）。 */
    "    and $-16, %rsp\n"
    "    call loader_main\n"
    "    hlt\n"
);
#elif defined(__riscv) && (__riscv_xlen == 64)
__asm__(
    ".text\n"
    ".global _start\n"
    "_start:\n"
    "    mv a0, sp\n"
    "    tail loader_main\n"
);
#endif

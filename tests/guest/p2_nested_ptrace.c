/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif
#ifndef PTRACE_GET_SYSCALL_INFO
#define PTRACE_GET_SYSCALL_INFO 0x420e
#endif

static int g_ok = 0, g_fail = 0;

static void check(int cond, const char *name) {
  if (cond) {
    g_ok++;
    printf("PASS: %s\n", name);
  } else {
    g_fail++;
    printf("FAIL: %s\n", name);
  }
}

static int read_tracer_pid(pid_t pid) {
  char path[64], line[256];
  snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  int tpid = -1;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "TracerPid:", 10) == 0) {
      tpid = atoi(line + 10);
      break;
    }
  }
  fclose(f);
  return tpid;
}

static unsigned long get_nr(const struct user_regs_struct *r) {
#if defined(__x86_64__)
  return (unsigned long)r->orig_rax;
#elif defined(__aarch64__)
  return (unsigned long)r->regs[8];
#elif defined(__riscv) && (__riscv_xlen == 64)
  return (unsigned long)r->a7;
#endif
}

static long get_ret(const struct user_regs_struct *r) {
#if defined(__x86_64__)
  return (long)r->rax;
#elif defined(__aarch64__)
  return (long)r->regs[0];
#elif defined(__riscv) && (__riscv_xlen == 64)
  return (long)r->a0;
#endif
}

static void set_ret(struct user_regs_struct *r, long v) {
#if defined(__x86_64__)
  r->rax = (unsigned long)v;
#elif defined(__aarch64__)
  r->regs[0] = (unsigned long)v;
#elif defined(__riscv) && (__riscv_xlen == 64)
  r->a0 = (unsigned long)v;
#endif
}

static int gp_getregs(pid_t pid, struct user_regs_struct *r) {
#if defined(__x86_64__) && defined(PTRACE_GETREGS)
  return (int)ptrace(PTRACE_GETREGS, pid, NULL, r);
#else
  struct iovec iov = { r, sizeof *r };
  return (int)ptrace(PTRACE_GETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
#endif
}

static int gp_setregs(pid_t pid, const struct user_regs_struct *r) {
#if defined(__x86_64__) && defined(PTRACE_SETREGS)
  return (int)ptrace(PTRACE_SETREGS, pid, NULL, (void *)r);
#else
  struct iovec iov = { (void *)r, sizeof *r };
  return (int)ptrace(PTRACE_SETREGSET, pid, (void *)(long)NT_PRSTATUS, &iov);
#endif
}

static void test_auxv_and_untraced_status(void) {
  int fd = open("/proc/self/auxv", O_RDONLY);
  check(fd >= 0, "open /proc/self/auxv");
  if (fd >= 0) {
    uint64_t kv[2];
    int saw_phdr = 0, saw_entry = 0, saw_null = 0;
    for (int i = 0; i < 128; i++) {
      ssize_t n = read(fd, kv, sizeof kv);
      if (n != (ssize_t)sizeof kv) break;
      if (kv[0] == AT_PHDR && kv[1] != 0) saw_phdr = 1;
      if (kv[0] == AT_ENTRY && kv[1] != 0) saw_entry = 1;
      if (kv[0] == AT_NULL) { saw_null = 1; break; }
    }
    close(fd);
    check(saw_phdr && saw_entry && saw_null, "auxv contains AT_PHDR, AT_ENTRY, AT_NULL");
  }
  check(read_tracer_pid(getpid()) == 0, "untraced TracerPid is 0");
}

static volatile long g_magic = 0x1122334455667788L;

static void write_all(int fd, const void *buf, size_t n) {
  ssize_t w = write(fd, buf, n);
  (void)w;
}

static void test_traceme_syscall_regs_mem(void) {
  int pfd[2];
  if (pipe(pfd) != 0) { check(0, "pipe"); return; }
  pid_t child = fork();
  if (child == 0) {
    close(pfd[0]);
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(10);
    raise(SIGSTOP);
    long gp = syscall(SYS_getpid);
    long out[2] = { gp, g_magic };
    write_all(pfd[1], out, sizeof out);
    _exit(0);
  }
  close(pfd[1]);
  int st = 0;
  pid_t w = waitpid(child, &st, 0);
  check(w == child && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "TRACEME initial SIGSTOP");
  check(read_tracer_pid(child) == getpid(), "TracerPid equals tracer pid while traced");
  check(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(long)PTRACE_O_TRACESYSGOOD) == 0,
        "SETOPTIONS TRACESYSGOOD");

  /* PEEKDATA / POKEDATA */
  errno = 0;
  long orig = ptrace(PTRACE_PEEKDATA, child, (void *)&g_magic, NULL);
  check(errno == 0 && orig == 0x1122334455667788L, "PEEKDATA reads child global");
  check(ptrace(PTRACE_POKEDATA, child, (void *)&g_magic, (void *)0x5566778811223344L) == 0,
        "POKEDATA writes child global");

  /* Step syscalls, inspect GET_SYSCALL_INFO and GETREGSET(NT_PRSTATUS), tamper getpid return. */
  int saw_getpid_enter = 0, saw_getpid_exit = 0, saw_regset = 0;
  int in_sc = 0;
  unsigned long cur_nr = 0;
  while (1) {
    if (ptrace(PTRACE_SYSCALL, child, NULL, NULL) != 0) break;
    w = waitpid(child, &st, 0);
    if (w != child) break;
    if (WIFEXITED(st) || WIFSIGNALED(st)) break;
    if (!WIFSTOPPED(st)) continue;
    int sig = WSTOPSIG(st);
    if (sig != (SIGTRAP | 0x80)) continue;
    struct user_regs_struct regs;
    memset(&regs, 0, sizeof regs);
    if (gp_getregs(child, &regs) != 0) break;
    if (!in_sc) {
      in_sc = 1;
      cur_nr = get_nr(&regs);
      if (cur_nr == SYS_getpid) {
        uint8_t info[88];
        memset(info, 0, sizeof info);
        long rsz = ptrace(PTRACE_GET_SYSCALL_INFO, child, (void *)(long)sizeof info, info);
        uint64_t inr = 0;
        memcpy(&inr, info + 24, 8);
        saw_getpid_enter = (rsz == 80 && info[0] == 1 && inr == SYS_getpid);
        struct user_regs_struct r2;
        memset(&r2, 0, sizeof r2);
        struct iovec iov = { &r2, sizeof r2 };
        if (ptrace(PTRACE_GETREGSET, child, (void *)(long)NT_PRSTATUS, &iov) == 0 &&
            get_nr(&r2) == SYS_getpid) {
          saw_regset = 1;
        }
      }
    } else {
      in_sc = 0;
      if (cur_nr == SYS_getpid) {
        uint8_t info[88];
        memset(info, 0, sizeof info);
        long rsz = ptrace(PTRACE_GET_SYSCALL_INFO, child, (void *)(long)sizeof info, info);
        int64_t irval = 0;
        memcpy(&irval, info + 24, 8);
        saw_getpid_exit = (rsz == 33 && info[0] == 2 && irval == (int64_t)child &&
                           get_ret(&regs) == (long)child);
        set_ret(&regs, 31337);
        check(gp_setregs(child, &regs) == 0, "SETREGS tampers getpid return");
      }
    }
  }
  long out[2] = { 0, 0 };
  ssize_t nr = read(pfd[0], out, sizeof out);
  close(pfd[0]);
  check(saw_getpid_enter, "GET_SYSCALL_INFO ENTRY sees getpid");
  check(saw_regset, "GETREGSET NT_PRSTATUS reads regs");
  check(saw_getpid_exit, "GET_SYSCALL_INFO EXIT sees getpid return");
  check(nr == (ssize_t)sizeof out && out[0] == 31337, "child observed tampered getpid=31337");
  check(nr == (ssize_t)sizeof out && out[1] == 0x5566778811223344L, "child observed POKEDATA value");
  check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "TRACEME child exited 0");
}

static void test_attach_detach(void) {
  int go[2];
  if (pipe(go) != 0) { check(0, "pipe attach"); return; }
  pid_t child = fork();
  if (child == 0) {
    close(go[1]);
    char c = 0;
    while (read(go[0], &c, 1) < 0 && errno == EINTR) {}
    close(go[0]);
    _exit(19);
  }
  close(go[0]);
  usleep(20000);
  check(ptrace(PTRACE_ATTACH, child, NULL, NULL) == 0, "PTRACE_ATTACH succeeds");
  int st = 0;
  pid_t w = waitpid(child, &st, 0);
  check(w == child && WIFSTOPPED(st), "PTRACE_ATTACH stops child");
  check(read_tracer_pid(child) == getpid(), "TracerPid set after ATTACH");
  check(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0, "PTRACE_DETACH succeeds");
  check(read_tracer_pid(child) == 0, "TracerPid cleared after DETACH");
  char b = 'x';
  write_all(go[1], &b, 1);
  close(go[1]);
  w = waitpid(child, &st, 0);
  check(w == child && WIFEXITED(st) && WEXITSTATUS(st) == 19, "detached child exited 19");
}

static void test_seize_interrupt_listen(void) {
  int go[2];
  if (pipe(go) != 0) { check(0, "pipe seize"); return; }
  pid_t child = fork();
  if (child == 0) {
    close(go[1]);
    char c = 0;
    while (read(go[0], &c, 1) < 0 && errno == EINTR) {}
    close(go[0]);
    _exit(23);
  }
  close(go[0]);
  usleep(20000);
  check(ptrace(PTRACE_SEIZE, child, NULL, (void *)0) == 0, "PTRACE_SEIZE succeeds");
  check(ptrace(PTRACE_INTERRUPT, child, NULL, NULL) == 0, "PTRACE_INTERRUPT succeeds");
  int st = 0;
  pid_t w = waitpid(child, &st, 0);
  check(w == child && WIFSTOPPED(st) && ((st >> 16) == PTRACE_EVENT_STOP),
        "PTRACE_INTERRUPT reports PTRACE_EVENT_STOP");
  check(ptrace(PTRACE_LISTEN, child, NULL, NULL) == 0, "PTRACE_LISTEN succeeds");
  check(ptrace(PTRACE_INTERRUPT, child, NULL, NULL) == 0, "PTRACE_INTERRUPT wakes from LISTEN");
  w = waitpid(child, &st, 0);
  check(w == child && WIFSTOPPED(st) && ((st >> 16) == PTRACE_EVENT_STOP),
        "second PTRACE_INTERRUPT reports PTRACE_EVENT_STOP");
  check(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0, "DETACH after SEIZE succeeds");
  char b = 'y';
  write_all(go[1], &b, 1);
  close(go[1]);
  w = waitpid(child, &st, 0);
  check(w == child && WIFEXITED(st) && WEXITSTATUS(st) == 23, "seized child exited 23");
}

static void test_trace_fork_exec_exit(void) {
  pid_t child = fork();
  if (child == 0) {
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(11);
    raise(SIGSTOP);
    pid_t gc = fork();
    if (gc == 0) {
      char *av[] = { (char *)"/bin/true", NULL };
      char *ev[] = { NULL };
      execve("/bin/true", av, ev);
      _exit(12);
    }
    int cst = 0;
    waitpid(gc, &cst, 0);
    _exit(WIFEXITED(cst) ? WEXITSTATUS(cst) : 99);
  }
  int st = 0;
  waitpid(child, &st, 0);
  long opts = PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT;
  check(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)opts) == 0,
        "SETOPTIONS TRACEFORK|TRACEEXEC|TRACEEXIT");
  int saw_fork = 0, saw_exec = 0, saw_exit = 0;
  pid_t gc_pid = 0;
  unsigned long exit_msg = 0;
  ptrace(PTRACE_CONT, child, NULL, NULL);
  while (1) {
    pid_t w = waitpid(-1, &st, __WALL);
    if (w < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
      if (w == child) break;
      continue;
    }
    if (!WIFSTOPPED(st)) continue;
    int ev = st >> 16;
    if (ev == PTRACE_EVENT_FORK && w == child) {
      unsigned long msg = 0;
      if (ptrace(PTRACE_GETEVENTMSG, w, NULL, &msg) == 0 && msg > 0) {
        gc_pid = (pid_t)msg;
        saw_fork = 1;
      }
    } else if (ev == PTRACE_EVENT_EXEC && w == gc_pid) {
      saw_exec = 1;
    } else if (ev == PTRACE_EVENT_EXIT && w == child) {
      ptrace(PTRACE_GETEVENTMSG, w, NULL, &exit_msg);
      saw_exit = 1;
    }
    ptrace(PTRACE_CONT, w, NULL, NULL);
  }
  check(saw_fork && gc_pid > 0, "PTRACE_EVENT_FORK reports grandchild pid");
  check(saw_exec, "PTRACE_EVENT_EXEC fires on grandchild execve");
  check(saw_exit && WEXITSTATUS((int)exit_msg) == 0, "PTRACE_EVENT_EXIT reports child exit code 0");
}

static void test_exitkill(void) {
  int pfd[2];
  if (pipe(pfd) != 0) { check(0, "pipe exitkill"); return; }
  pid_t mid = fork();
  if (mid == 0) {
    close(pfd[0]);
    pid_t gc = fork();
    if (gc == 0) {
      close(pfd[1]);
      if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(10);
      raise(SIGSTOP);
      sleep(30);
      _exit(0);
    }
    int st = 0;
    waitpid(gc, &st, 0);
    ptrace(PTRACE_SETOPTIONS, gc, NULL, (void *)(long)PTRACE_O_EXITKILL);
    ptrace(PTRACE_CONT, gc, NULL, NULL);
    write_all(pfd[1], &gc, sizeof gc);
    close(pfd[1]);
    _exit(0); /* Tracer dies while grandchild sleeps; EXITKILL should kill grandchild. */
  }
  close(pfd[1]);
  pid_t gc = 0;
  ssize_t nr = read(pfd[0], &gc, sizeof gc);
  close(pfd[0]);
  int mst = 0;
  waitpid(mid, &mst, 0);
  int killed = 0;
  if (nr == (ssize_t)sizeof gc && gc > 0) {
    for (int i = 0; i < 40; i++) {
      if (kill(gc, 0) != 0 && errno == ESRCH) { killed = 1; break; }
      usleep(25000);
    }
  }
  check(killed, "PTRACE_O_EXITKILL terminates grandchild when tracer exits");
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  test_auxv_and_untraced_status();
  test_traceme_syscall_regs_mem();
  test_attach_detach();
  test_seize_interrupt_listen();
  test_trace_fork_exec_exit();
  test_exitkill();
  printf("SUMMARY: %d ok, %d fail\n", g_ok, g_fail);
  return g_fail ? 1 : 0;
}

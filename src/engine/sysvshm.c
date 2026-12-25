#include "sysvshm.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "ipcd.h"
#include "ptrace.h"
#include "leanroot/core/shmtab.h"
#include "leanroot/core/userns.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef CLONE_VM
#define CLONE_VM 0x00000100
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x00004000
#endif
#define L_IPC_64 0x100

enum { LR_SHMOP_IDLE = 0, LR_SHMOP_NOOP, LR_SHMOP_ENTRY, LR_SHMOP_EXIT };
enum { KIND_AT = 1, KIND_DT, KIND_RESULT };
enum { STEP_OPEN = 1, STEP_MMAP, STEP_UNMAP_BAD, STEP_CLOSE, STEP_UNMAP };

/* 段背后：一个文件 */
typedef struct {
  char *path;
  ino_t ino;
} backing_t;

static int64_t now_s(void) { return (int64_t)time(NULL); }

static void *backing_make(uint64_t size, void *ctx) {
  lr_tracer_t *t = ctx;
  static unsigned serial;
  backing_t *b = calloc(1, sizeof *b);
  char p[PATH_MAX];
  snprintf(p, sizeof p, "%s/%u", t->shm_dir, serial++);
  int fd = b ? open(p, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;
  struct stat st;
  if (fd < 0 || ftruncate(fd, (off_t)size) != 0 || fstat(fd, &st) != 0 || !(b->path = strdup(p))) {
    if (fd >= 0) {
      close(fd);
      unlink(p);
    }
    free(b);
    return NULL;
  }
  close(fd);
  b->ino = st.st_ino;
  return b;
}

static void backing_drop(void *v, void *ctx) {
  (void)ctx;
  backing_t *b = v;
  if (!b) return;
  unlink(b->path);
  free(b->path);
  free(b);
}

/* 上一回崩掉的 tracer 留下的目录（sysv-<pid>，那个 pid 已经不在了）：顺手删。pid 被复用了的话就留着 —— 宁可留不可错删 */
static void sweep_stale(const char *tmp) {
  DIR *d = opendir(tmp);
  if (!d) return;
  struct dirent *de;
  while ((de = readdir(d))) {
    int pid;
    char tail;
    if (sscanf(de->d_name, "sysv-%d%c", &pid, &tail) != 1 || pid <= 0) continue;
    if (kill(pid, 0) == 0 || errno != ESRCH) continue;
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%s/%s", tmp, de->d_name);
    DIR *s = opendir(dir);
    struct dirent *f;
    while (s && (f = readdir(s))) {
      if (f->d_name[0] == '.') continue;
      char fp[PATH_MAX + 260]; /* 目录 + 「/」+ 文件名（最长 255） */
      snprintf(fp, sizeof fp, "%s/%s", dir, f->d_name);
      unlink(fp);
    }
    if (s) closedir(s);
    rmdir(dir);
  }
  closedir(d);
}

/* 这条线程所在的 IPC 命名空间的段表：最初那个是 t->shm；后来建的挂在 lr_ipcns_t 上，头一回用到时建（同一个目录、同一套背后的文件） */
lr_shm_tab_t *lr_shm_tab_of(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e || !e->ipc || !e->ipc->priv) return &t->shm;
  lr_ipcns_t *x = e->ipc->priv;
  if (!x->shm_ready) {
    lr_shm_tab_init(&x->shm, (uint64_t)sysconf(_SC_PAGESIZE), backing_make, backing_drop, t);
    x->shm.owner = e->ipc->owner;
    x->shm_ready = 1;
  }
  return &x->shm;
}

int lr_sysvshm_init(lr_tracer_t *t) {
  char dir[PATH_MAX];
  snprintf(dir, sizeof dir, "%s/sysv-%d", t->tmp_dir, (int)getpid());
  t->shm_dir = strdup(dir);
  lr_shm_tab_init(&t->shm, (uint64_t)sysconf(_SC_PAGESIZE), backing_make, backing_drop, t);
  return t->shm_dir ? 0 : -1;
}

static int ensure_dir(lr_tracer_t *t) {
  static int done;
  if (done) return 0;
  sweep_stale(t->tmp_dir);
  if (mkdir(t->shm_dir, 0700) != 0 && errno != EEXIST) return -1;
  done = 1;
  return 0;
}

void lr_sysvshm_free(lr_tracer_t *t) {
  lr_shm_tab_free(&t->shm);
  if (t->shm_dir) rmdir(t->shm_dir);
  free(t->shm_dir);
  t->shm_dir = NULL;
  while (t->shm_mms) {
    lr_shm_mm_t *m = t->shm_mms;
    t->shm_mms = m->next_mm;
    free(m->att);
    free(m);
  }
}

int lr_sysvshm_nr(unsigned long nr) {
  return nr == __NR_shmget || nr == __NR_shmat || nr == __NR_shmdt || nr == __NR_shmctl;
}

/* ── 地址空间的账 ─────────────────────────────────────────────────────── */

static lr_shm_mm_t *mm_new(lr_tracer_t *t, pid_t pid) {
  lr_shm_mm_t *m = calloc(1, sizeof *m);
  if (!m) return NULL;
  m->refs = 1;
  m->pid = pid;
  m->next_mm = t->shm_mms;
  t->shm_mms = m;
  return m;
}

static lr_shm_mm_t *mm_of(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e->shm_mm) e->shm_mm = mm_new(t, e->pid);
  return e->shm_mm;
}

static int att_add(lr_shm_mm_t *m, lr_shm_att_t a) {
  if (m->n == m->cap) {
    size_t cap = m->cap ? m->cap * 2 : 4;
    lr_shm_att_t *v = realloc(m->att, cap * sizeof *v);
    if (!v) return -1;
    m->att = v;
    m->cap = cap;
  }
  m->att[m->n++] = a;
  return 0;
}

/* 摘掉第 i 条（计数 −1，标了删除又没人挂着的段当场删） */
static void att_drop(lr_tracer_t *t, lr_shm_mm_t *m, size_t i, pid_t pid) {
  lr_shm_att_t a = m->att[i];
  m->att[i] = m->att[--m->n];
  if (a.remote) {
    if (t->ipcd) lr_ipcd_shm_detach(t->ipcd, a.remote_att_id, pid);
    return;
  }
  lr_shm_detached(a.tab, a.id, pid, now_s());
  lr_nsobj_unref(a.ns); /* 最后一个引用：那个命名空间的表一起放 */
}

/* 这个地址空间整个没了（exec、最后一条线程死了）：全摘 */
static void mm_release(lr_tracer_t *t, lr_shm_mm_t *m) {
  while (m->n) att_drop(t, m, m->n - 1, 0);
}

static void mm_unref(lr_tracer_t *t, lr_shm_mm_t *m) {
  if (!m || --m->refs > 0) return;
  mm_release(t, m);
  for (lr_shm_mm_t **pp = &t->shm_mms; *pp; pp = &(*pp)->next_mm)
    if (*pp == m) {
      *pp = m->next_mm;
      break;
    }
  free(m->att);
  free(m);
}

/* 客体自己 munmap / MAP_FIXED 盖掉的：读 /proc/<pid>/maps，挂载记录对应的那个映射（起点、那个文件的 inode）不在了就摘。
   读不到 / 读出来一行都没有（进程刚没、组长先退了）：什么都不动 —— 宁可多算一个挂着的，也不错摘 */
static void reconcile(lr_tracer_t *t) {
  for (lr_shm_mm_t *m = t->shm_mms; m; m = m->next_mm) {
    if (!m->n) continue;
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/maps", (int)m->pid);
    FILE *f = fopen(p, "r");
    if (!f) continue;
    size_t cap = 64, nl = 0;
    struct { unsigned long start; unsigned long ino; } *lines = malloc(cap * sizeof *lines);
    char buf[1024];
    while (lines && fgets(buf, sizeof buf, f)) {
      unsigned long lo, hi, off, ino;
      char perms[8], dev[16];
      if (sscanf(buf, "%lx-%lx %7s %lx %15s %lu", &lo, &hi, perms, &off, dev, &ino) != 6) continue;
      if (nl == cap) {
        cap *= 2;
        void *v = realloc(lines, cap * sizeof *lines);
        if (!v) break;
        lines = v;
      }
      lines[nl].start = lo;
      lines[nl].ino = ino;
      nl++;
    }
    fclose(f);
    if (lines && nl) {
      for (size_t i = 0; i < m->n;) {
        unsigned long want = 0;
        if (m->att[i].remote) {
          want = (unsigned long)m->att[i].remote_ino;
        } else {
          lr_shm_seg_t *s = lr_shm_find(m->att[i].tab, m->att[i].id, NULL);
          want = s && s->backing ? (unsigned long)((backing_t *)s->backing)->ino : 0;
        }
        int found = 0;
        for (size_t k = 0; k < nl && !found; k++) found = lines[k].start == m->att[i].start && lines[k].ino == want;
        if (!found) att_drop(t, m, i, 0);
        else i++;
      }
    }
    free(lines);
  }
}

void lr_sysvshm_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, unsigned long flags) {
  lr_shm_mm_t *pm = mm_of(t, parent);
  if (!pm) return;
  mm_unref(t, child->shm_mm);
  child->shm_mm = NULL;
  if ((flags & CLONE_VM) && !(flags & CLONE_VFORK)) { /* 线程（或者共用地址空间的进程）：同一份账 */
    pm->refs++;
    child->shm_mm = pm;
    return;
  }
  lr_shm_mm_t *cm = mm_new(t, child->pid); /* fork / vfork：抄一份，每一段计数 +1（Linux 的 shm_open） */
  child->shm_mm = cm;
  for (size_t i = 0; cm && i < pm->n; i++) {
    lr_shm_att_t a = pm->att[i];
    if (a.remote) {
      uint64_t new_att = 0;
      if (t->ipcd && lr_ipcd_shm_fork(t->ipcd, a.remote_att_id, &new_att) == 0) {
        a.remote_att_id = new_att;
        if (att_add(cm, a) != 0) lr_ipcd_shm_detach(t->ipcd, new_att, 0);
      }
      continue;
    }
    if (!lr_shm_find(a.tab, a.id, NULL)) continue;
    a.ns = lr_nsobj_ref(a.ns);
    if (att_add(cm, a) == 0) lr_shm_forked(a.tab, a.id);
    else lr_nsobj_unref(a.ns);
  }
}

void lr_sysvshm_exec(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e->shm_mm) return;
  mm_release(t, e->shm_mm); /* 旧的地址空间没了；同组别的线程随 exec 一起没了，它们 unref 的时候这份已经是空的 */
  mm_unref(t, e->shm_mm);
  e->shm_mm = NULL;
}

void lr_sysvshm_gone(lr_tracer_t *t, lr_tracee_t *e) {
  lr_shm_mm_t *m = e->shm_mm;
  if (m && m->pid == e->pid && m->refs > 1) /* 读 maps 用的那条线程没了：换成同一份账上还活着的一条 */
    for (lr_tracee_t *q = t->tracees.head; q; q = q->next)
      if (q != e && q->shm_mm == m && !q->exited) {
        m->pid = q->pid;
        break;
      }
  mm_unref(t, m);
  e->shm_mm = NULL;
  if (e->shm_op) free(e->shm_op->remote_path);
  free(e->shm_op);
  e->shm_op = NULL;
}

/* ── 替客体执行 ───────────────────────────────────────────────────────── */

int lr_sysvshm_busy(const lr_tracee_t *e) { return e->shm_op && e->shm_op->state != LR_SHMOP_IDLE; }

/* 让客体执行下一条：寄存器照接管时的、换上号和参数、PC 退回那条 svc；放走，等它的入口停 */
static void inject(lr_tracee_t *e, unsigned long nr, unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3,
                   unsigned long a4, unsigned long a5) {
  lr_shm_op_t *op = e->shm_op;
  lr_regs_t r = op->orig;
  lr_set_syscall(&r, nr);
  lr_set_arg(&r, 0, a0);
  lr_set_arg(&r, 1, a1);
  lr_set_arg(&r, 2, a2);
  lr_set_arg(&r, 3, a3);
  lr_set_arg(&r, 4, a4);
  lr_set_arg(&r, 5, a5);
  lr_syscall_rewind(&r);
  lr_setregs(e->pid, &r);
  op->inj_nr = nr;
  op->state = LR_SHMOP_ENTRY;
  ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
}

/* 做完了：寄存器恢复成接管那一刻的、换上返回值；扣下的信号补发。回 0（调用方按平常的规矩放走） */
static int finish(lr_tracer_t *t, lr_tracee_t *e, long result) {
  lr_shm_op_t *op = e->shm_op;
  lr_regs_t r = op->orig;
  lr_set_ret(&r, result);
  lr_setregs(e->pid, &r);
  op->state = LR_SHMOP_IDLE;
  e->in_syscall = 0;
  free(op->remote_path);
  op->remote_path = NULL;
  if (op->deferred) {
    pid_t tg = lr_tgid_of(e->pid);
    for (int s = 1; s <= 64; s++)
      if (op->deferred & (1ull << (s - 1))) syscall(SYS_tgkill, tg > 0 ? tg : e->pid, e->pid, s);
    op->deferred = 0;
  }
  if (t->verbose >= 2)
    fprintf(stderr, "[tracer] pid %d: sysv shm %s -> %ld\n", e->pid, op->kind == KIND_AT ? "shmat" : op->kind == KIND_DT ? "shmdt" : "shmget/shmctl", result);
  return 0;
}

static void start_shmat(lr_tracer_t *t, lr_tracee_t *e) {
  lr_shm_op_t *op = e->shm_op;
  const char *path = NULL;
  if (op->remote) {
    path = op->remote_path;
    if (!path) {
      finish(t, e, -EIDRM);
      return;
    }
  } else {
    lr_shm_seg_t *s = lr_shm_find(op->tab, op->id, NULL);
    if (!s) { /* 接管和开始之间（纯 ptrace 下隔了一个 getpid）被删了 */
      finish(t, e, -EIDRM);
      return;
    }
    path = ((backing_t *)s->backing)->path;
  }
  lr_tracee_scratch_begin(e);
  op->scratch = lr_tracee_scratch_put(e, path, strlen(path) + 1);
  if (!op->scratch) {
    finish(t, e, -ENOMEM);
    return;
  }
  op->step = STEP_OPEN;
  int acc = (op->flg & LR_SHM_RDONLY) ? O_RDONLY : O_RDWR;
  inject(e, __NR_openat, (unsigned long)AT_FDCWD, op->scratch, (unsigned long)(acc | O_CLOEXEC), 0, 0, 0);
}

static int is_err(unsigned long v) { return v >= (unsigned long)-4095; }

/* 替它执行的那一条的出口停：按这一步的结果走下一步 */
static int step_done(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  lr_shm_op_t *op = e->shm_op;
  switch (op->step) {
    case STEP_OPEN: {
      if (rc < 0) return finish(t, e, rc);
      op->fd = rc;
      op->step = STEP_MMAP;
      int prot = PROT_READ | ((op->flg & LR_SHM_RDONLY) ? 0 : PROT_WRITE) | ((op->flg & LR_SHM_EXEC) ? PROT_EXEC : 0);
      int fl = MAP_SHARED | (op->addr ? ((op->flg & LR_SHM_REMAP) ? MAP_FIXED : MAP_FIXED_NOREPLACE) : 0);
      inject(e, __NR_mmap, op->addr, op->len, (unsigned long)prot, (unsigned long)fl, (unsigned long)op->fd, 0);
      return -1;
    }
    case STEP_MMAP: {
      unsigned long v = (unsigned long)rc;
      if (is_err(v)) {
        op->result = rc == -EEXIST ? -EINVAL : rc; /* 盖到已有的映射上又没给 SHM_REMAP：Linux 回 EINVAL */
      } else if (op->addr && !(op->flg & LR_SHM_REMAP) && v != op->addr) {
        op->mapped = v; /* 老内核（< 4.17）不认 MAP_FIXED_NOREPLACE、当成提示放到了别处：拆掉、回 EINVAL */
        op->step = STEP_UNMAP_BAD;
        inject(e, __NR_munmap, v, op->len, 0, 0, 0, 0);
        return -1;
      } else {
        lr_shm_mm_t *m = mm_of(t, e);
        if (m) {
          for (size_t i = 0; i < m->n;) /* SHM_REMAP 盖掉的旧挂载 */
            if (m->att[i].start >= v && m->att[i].start + m->att[i].len <= v + op->len) att_drop(t, m, i, 0);
            else i++;
        }
        if (op->remote) {
          uint64_t att_id = 0;
          long arc = t->ipcd ? lr_ipcd_shm_attach(t->ipcd, op->id, lr_tgid_of(e->pid), &att_id) : -EIO;
          if (!m || arc != 0 ||
              att_add(m, (lr_shm_att_t){v, op->len, op->id, NULL, NULL, 1, att_id, op->remote_ino}) != 0) {
            if (arc == 0 && t->ipcd) lr_ipcd_shm_detach(t->ipcd, att_id, 0);
            op->result = arc ? arc : -ENOMEM;
            op->mapped = v;
            op->step = STEP_UNMAP_BAD;
            inject(e, __NR_munmap, v, op->len, 0, 0, 0, 0);
            return -1;
          }
          op->result = (long)v;
        } else {
          if (!m || att_add(m, (lr_shm_att_t){v, op->len, op->id, op->tab, lr_nsobj_ref(op->ns), 0, 0, 0}) != 0) {
            if (m) lr_nsobj_unref(op->ns);
            op->result = -ENOMEM;
            op->mapped = v;
            op->step = STEP_UNMAP_BAD;
            inject(e, __NR_munmap, v, op->len, 0, 0, 0, 0);
            return -1;
          }
          lr_shm_attached(op->tab, op->id, lr_tgid_of(e->pid), now_s());
          op->result = (long)v;
        }
      }
      op->step = STEP_CLOSE;
      inject(e, __NR_close, (unsigned long)op->fd, 0, 0, 0, 0, 0);
      return -1;
    }
    case STEP_UNMAP_BAD:
      if (!op->result || op->result > 0) op->result = -EINVAL;
      op->step = STEP_CLOSE;
      inject(e, __NR_close, (unsigned long)op->fd, 0, 0, 0, 0, 0);
      return -1;
    case STEP_CLOSE: return finish(t, e, op->result);
    case STEP_UNMAP: return finish(t, e, rc < 0 ? rc : 0);
  }
  return finish(t, e, -EINVAL);
}

static void begin(lr_tracer_t *t, lr_tracee_t *e) {
  lr_shm_op_t *op = e->shm_op;
  if (op->kind == KIND_AT) {
    start_shmat(t, e);
  } else {
    op->step = STEP_UNMAP;
    inject(e, __NR_munmap, op->addr, op->len, 0, 0, 0, 0);
  }
}

static int take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int at_entry, long *ret);

int lr_sysvshm_take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int at_entry, long *ret) {
  int k = take(t, e, r, at_entry, ret);
  if (k || !at_entry) return k;
  /* 纯 ptrace 的入口停、当场就有结果的：也走「换成 getpid、出口停上填结果」这条 —— 不借 pending_ret
     （写这段的时候它拿 -1 当「没有」，而 -EPERM 正好是 -1：非属主 IPC_RMID 就该回它。那个记号 2026-11-19 换掉了，tracee.h 的 LR_NO_PENDING；
     这条路照旧自己管结果） */
  if (!e->shm_op && !(e->shm_op = calloc(1, sizeof *e->shm_op))) return 0;
  free(e->shm_op->remote_path);
  memset(e->shm_op, 0, sizeof *e->shm_op);
  e->shm_op->orig = *r;
  e->shm_op->kind = KIND_RESULT;
  e->shm_op->result = *ret;
  e->shm_op->state = LR_SHMOP_NOOP;
  return 1;
}

static int take(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int at_entry, long *ret) {
  unsigned long nr = lr_syscall(r);
  const lr_creds_t *c = &e->cred;
  const int use_remote = (t->ipcd != NULL && !e->ipc);
  if (!use_remote && ensure_dir(t) != 0) {
    *ret = -ENOMEM;
    return 0;
  }
  if (nr == __NR_shmget) {
    *ret = use_remote
               ? lr_ipcd_shm_get(t->ipcd, c, lr_tgid_of(e->pid), (int32_t)lr_arg(r, 0), (uint64_t)lr_arg(r, 1), (int)lr_arg(r, 2))
               : lr_shm_get(lr_shm_tab_of(t, e), c, lr_tgid_of(e->pid), (int32_t)lr_arg(r, 0), (uint64_t)lr_arg(r, 1), (int)lr_arg(r, 2), now_s());
    return 0;
  }
  if (nr == __NR_shmctl) {
    int cmd = (int)lr_arg(r, 1) & ~L_IPC_64;
    unsigned long buf = lr_arg(r, 2);
    uint8_t io[LR_SHMDS_SIZE];
    memset(io, 0, sizeof io);
    size_t in = lr_shm_ctl_in(cmd), out = 0;
    if (in && lr_read_mem(e->pid, buf, io, in) != 0) {
      *ret = -EFAULT;
      return 0;
    }
    reconcile(t);
    long rc = use_remote
                  ? lr_ipcd_shm_ctl(t->ipcd, c, (int)lr_arg(r, 0), cmd, io, &out)
                  : lr_shm_ctl(lr_shm_tab_of(t, e), c, (int)lr_arg(r, 0), cmd, io, &out, now_s());
    if (rc >= 0 && out && lr_write_mem(e->pid, buf, io, out) != 0) rc = -EFAULT;
    *ret = rc;
    return 0;
  }
  if (!e->shm_op && !(e->shm_op = calloc(1, sizeof *e->shm_op))) {
    *ret = -ENOMEM;
    return 0;
  }
  lr_shm_op_t *op = e->shm_op;
  free(op->remote_path);
  memset(op, 0, sizeof *op);
  op->orig = *r;
  op->fd = -1;
  if (nr == __NR_shmdt) {
    reconcile(t);
    lr_shm_mm_t *m = mm_of(t, e);
    size_t i = 0;
    while (m && i < m->n && m->att[i].start != lr_arg(r, 0)) i++;
    if (!m || i == m->n) {
      *ret = -EINVAL;
      return 0;
    }
    op->kind = KIND_DT;
    op->addr = m->att[i].start;
    op->len = m->att[i].len;
    att_drop(t, m, i, lr_tgid_of(e->pid)); /* 账先摘：映射马上就拆 */
  } else { /* shmat */
    uint64_t addr = lr_arg(r, 1), len = 0;
    if (use_remote) {
      char rpath[PATH_MAX];
      long rc = lr_ipcd_shm_at_check(t->ipcd, c, (int)lr_arg(r, 0), (int)lr_arg(r, 2), &addr, &len, rpath, sizeof rpath);
      if (rc) {
        *ret = rc;
        return 0;
      }
      struct stat st;
      if (stat(rpath, &st) != 0) {
        *ret = -EIDRM;
        return 0;
      }
      op->remote = 1;
      op->remote_path = strdup(rpath);
      op->remote_ino = st.st_ino;
      if (!op->remote_path) {
        *ret = -ENOMEM;
        return 0;
      }
    } else {
      lr_shm_seg_t *s = NULL;
      long rc = lr_shm_at_check(lr_shm_tab_of(t, e), c, (int)lr_arg(r, 0), (int)lr_arg(r, 2), &addr, &s, &len);
      if (rc) {
        *ret = rc;
        return 0;
      }
      op->tab = lr_shm_tab_of(t, e);
      op->ns = e->ipc; /* 挂上的时候拿引用（op 活不过这个 tracee，它手上那个引用够用） */
    }
    op->kind = KIND_AT;
    op->id = (int)lr_arg(r, 0);
    op->flg = (int)lr_arg(r, 2);
    op->addr = addr;
    op->len = len;
  }
  if (at_entry) { /* 纯 ptrace：调用方把这一条换成 getpid，它的出口停上再开始（lr_sysvshm_stop） */
    op->state = LR_SHMOP_NOOP;
    return 1;
  }
  begin(t, e);
  return 2;
}

int lr_sysvshm_stop(lr_tracer_t *t, lr_tracee_t *e, int event, int sig) {
  lr_shm_op_t *op = e->shm_op;
  if (sig == (SIGTRAP | 0x80)) { /* 系统调用停 */
    lr_regs_t r;
    memset(&r, 0, sizeof r);
    lr_getregs(e->pid, &r);
    switch (op->state) {
      case LR_SHMOP_NOOP: /* 换成的那个 getpid 的出口：PC 在 svc 后面、那条已经算执行完了，从这里开始 */
        e->pending_ret = LR_NO_PENDING;
        if (op->kind == KIND_RESULT) return finish(t, e, op->result);
        begin(t, e);
        return lr_sysvshm_busy(e) ? -1 : 0;
      case LR_SHMOP_ENTRY:
        if (lr_syscall(&r) != op->inj_nr && t->verbose >= 1)
          fprintf(stderr, "leanroot warning: pid %d: expected injected syscall %lu, got %lu\n", e->pid, op->inj_nr, lr_syscall(&r));
        op->state = LR_SHMOP_EXIT;
        ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
        return -1;
      case LR_SHMOP_EXIT: {
        int rr = step_done(t, e, lr_ret(&r));
        return rr;
      }
    }
  }
  if (event == PTRACE_EVENT_SECCOMP) { /* 替它执行的 openat 也在我们的过滤器里（路径翻译）：这一回不翻，接着走 */
    ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
    return -1;
  }
  if (sig > 0 && sig <= 64 && sig != SIGTRAP && event == 0) { /* 信号：扣下，做完补发 */
    op->deferred |= 1ull << (sig - 1);
    ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL);
    return -1;
  }
  ptrace(PTRACE_SYSCALL, e->pid, NULL, NULL); /* 别的（不该有）：照旧往下走 */
  return -1;
}

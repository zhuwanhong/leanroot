// 系统调用翻译：入口改参数、出口改返回值。
//
// Implemented strictly from public Linux syscall manual pages.
// 范围写在 docs/ARCHITECTURE.md「系统调用翻译表」和它后面按日期补的那几段（最近一次大的：「2026-11-19 补上的那一批」）。
// _GNU_SOURCE：AT_EMPTY_PATH 在 glibc 上要它（musl / bionic 默认就有）。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <limits.h>
#include <signal.h>
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>


#include "l2s.h"
#include "cow.h"
#include "mounts.h"
#include "procstat.h"
#include "ptrace.h"
#include "sysvipc.h"
#include "sysvshm.h"
#include "tracer.h"
#include "pidns.h"
#include "env.h"
#include "netns.h"
#include "procfd.h"
#include "unixsock.h"
#include "peercred.h"
#include "leanroot/core/bpf.h"
#include "gptrace.h"
#include "ipcd.h"
#include "qemu.h"
#include "seccomp.h"

/* 这个进程眼里的根（chroot / pivot_root 之后不是会话的 /）。 */
static lr_fsroot_t *fs_of(lr_tracer_t *t, const lr_tracee_t *e) { return e && e->fs ? e->fs : t->fs0; }

/* 这个进程眼里的翻译配置：没换过根就是会话那份；换过就照它的根从会话那份算（挂载表一变就重算）。
   路径翻译一律走它 —— 会话那份只给 tracer 自己首启时用。 */
/* 这个进程的挂载命名空间：挂载表、会话坐标的翻译配置（unshare(CLONE_NEWNS) 之前都是 tracer 里那一份）。 */
static lr_mnttab_t *mnt_of(lr_tracer_t *t, const lr_tracee_t *e) { return e && e->ns ? &e->ns->mnt : &t->mnt; }
static lr_pathcfg_t *cfg_of(lr_tracer_t *t, lr_tracee_t *e) { return e && e->ns ? &e->ns->cfg : &t->cfg; }

static const lr_pathcfg_t *view_of(lr_tracer_t *t, lr_tracee_t *e) {
  const lr_pathcfg_t *v = lr_fsroot_view(fs_of(t, e), mnt_of(t, e));
  return v ? v : cfg_of(t, e);
}

/* 规范化过的客体路径 g 落在哪一层 pid 命名空间里挂的 proc 上（那个绑定的 pidview；不是 NULL —— 最外面那一层的 /proc 也是 NULL） */
static const lr_nsobj_t *proc_view(lr_tracer_t *t, lr_tracee_t *e, const char *g) {
  const lr_pathcfg_t *cfg = view_of(t, e);
  const lr_binding_t *best = NULL;
  for (size_t i = 0; cfg && i < cfg->nbind; i++) {
    const lr_binding_t *b = &cfg->binds[i];
    if (strncmp(g, b->guest, b->guest_len) != 0 || (g[b->guest_len] != 0 && g[b->guest_len] != '/' && b->guest_len > 1)) continue;
    if (!best || b->guest_len >= best->guest_len) best = b;
  }
  return best ? (const lr_nsobj_t *)best->pidview : NULL;
}
/* /proc/<a>/… 里的 a 是谁（宿主的号）：self / thread-self 是 e；数字照 view 那一层翻（找不到 0） */
static pid_t proc_num_host(const lr_nsobj_t *view, lr_tracee_t *e, const char *a) {
  if (!strcmp(a, "self")) return lr_tgid_of(e->pid) > 0 ? lr_tgid_of(e->pid) : e->pid;
  if (!strcmp(a, "thread-self")) return e->pid;
  char *end = NULL;
  long v = strtol(a, &end, 10);
  if (!end || *end || v <= 0) return 0;
  pid_t h = view ? lr_pidns_v2h(view, (int)v) : (pid_t)v;
  return h > 0 ? h : 0;
}

/* 假身份下「有特权」= 在自己那一层有 cap 那一样能力（creds.h一位一位地算 —— 原来是「有效 uid 是 0 就什么都有」）。
   mount / umount / chroot / pivot_root / unshare(CLONE_NEWNS) 这些只在有特权时模拟；降了权的（su 之后、-i 给的不是 0、capset 丢掉了那一位）
   照内核回 EPERM —— 原来只看开没开 -0，`su guest -c "mount -t tmpfs x /mnt"` 也成。 */
static int privileged(const lr_tracer_t *t, const lr_tracee_t *e, int cap) { return t->cli->fake_root && lr_creds_capable(&e->cred, cap); }
/* 用户命名空间：上面那个看的是「在自己那一层有没有能力」（chroot、unshare(CLONE_NEWNS)）；mount / umount / pivot_root
   看的是「在这个挂载命名空间归的那一层有没有能力」（内核 may_mount）—— unshare -U 之后没跟着 unshare -m 的，挂载命名空间还归外面，挂不了 */
static int may_mount(lr_tracer_t *t, lr_tracee_t *e) { return t->cli->fake_root && lr_creds_ns_capable(&e->cred, mnt_of(t, e)->uowner, LR_CAP_SYS_ADMIN); }

/* ── 小工具 ─────────────────────────────────────────────────────────── */

/* /proc/<pid>/cwd：tracee 的真实 cwd（宿主路径）。 */
static char *tracee_cwd(pid_t pid) {
  char link[64];
  snprintf(link, sizeof link, "/proc/%d/cwd", pid);
  char buf[4096];
  ssize_t n = readlink(link, buf, sizeof buf - 1);
  if (n < 0) return NULL;
  buf[n] = '\0';
  return strdup(buf);
}

static int unixsock_read_cb(void *ctx, unsigned long addr, void *buf, size_t len) {
  lr_tracee_t *e = (lr_tracee_t *)ctx;
  return lr_read_mem(e->pid, addr, buf, len);
}

static int unixsock_write_cb(void *ctx, unsigned long addr, const void *buf, size_t len) {
  lr_tracee_t *e = (lr_tracee_t *)ctx;
  return lr_write_mem(e->pid, addr, buf, len);
}

static unsigned long unixsock_scratch_cb(void *ctx, const void *buf, size_t len) {
  lr_tracee_t *e = (lr_tracee_t *)ctx;
  return lr_tracee_scratch_put(e, buf, len);
}

static const lr_unixsock_mem_t k_unixsock_mem = {
  unixsock_read_cb, unixsock_write_cb, unixsock_scratch_cb
};

/* ── AF_UNIX pathname socket translation (unix(7)) ────────────────────────
   unix(7)：AF_UNIX 地址的 sun_path 是一条普通文件路径（最多 108 字节，可以不带结尾 NUL），
   可它装在 sockaddr 里、不是单独的路径参数，xlate_path 碰不到它。原来 bind("/tmp/x/s") 原样
   交给内核，内核在**宿主**的 /tmp 下找那个目录 → ENOENT（selftest F1f）。
   只翻**绝对**路径：相对的由内核按 tracee 真实的 cwd 解析，本来就落在对的宿主目录里，
   getsockname 也原样报回那条相对的（跟原生一样）。抽象地址（sun_path[0] == 0）、未命名的不碰。 */
static void noop(pid_t pid, lr_regs_t *r, long rc, long *pending_ret); /* 定义在下面 */
static char *ns_proc_redirect(lr_tracer_t *t, lr_tracee_t *e, const char *g, int follow); /* /proc/<pid>/ns/mnt 的替身（定义在 setns 旁边） */
static char *proc_task_collapse(const char *g); /* /proc/<pid>/task/<tid>/<exe|ns/…> → /proc/<pid>/<…>（定义在 proc_pid_of 旁边） */

/* fchmodat2（Linux 6.6）：老一点的内核头里没有这个号；6.x 起新加的系统调用号各架构统一，都是 452。 */
#ifdef __NR_fchmodat2
#define LR_NR_FCHMODAT2 __NR_fchmodat2
#else
#define LR_NR_FCHMODAT2 452
#endif

/* io_uring_setup / io_uring_enter / io_uring_register（Linux 5.1）：425 / 426 / 427，各架构统一。 */
#define LR_NR_IO_URING_SETUP 425


static unsigned long mflags_of_guest(lr_tracer_t *t, lr_tracee_t *e, int dirfd, const char *g, int follow, char **host); /* 定义在下面 */

/* bind 一个 Unix socket 要在那个路径上建文件：落在只读的一层上（mount -o ro）就该 EROFS。相对路径照当前目录算。 */
static int sockaddr_ro(lr_tracer_t *t, lr_tracee_t *e, unsigned long addr, unsigned long len) {
  if (!(e && (e->ns ? e->ns->mnt.enforce : t->mnt.enforce) & LR_MF_RDONLY)) return 0;
  if (!addr || len <= LR_SUN_OFF + 1 || len > sizeof(struct sockaddr_un)) return 0;
  struct sockaddr_un su;
  memset(&su, 0, sizeof su);
  if (lr_read_mem(e->pid, addr, &su, len) != 0 || su.sun_family != AF_UNIX || !su.sun_path[0]) return 0;
  char g[LR_SUN_MAX + 1];
  size_t gl = strnlen(su.sun_path, len - LR_SUN_OFF);
  memcpy(g, su.sun_path, gl);
  g[gl] = '\0';
  return (mflags_of_guest(t, e, AT_FDCWD, g, 0, NULL) & LR_MF_RDONLY) != 0;
}

/* connect / 发数据报给一个 Unix 路径：要对那个 socket 文件有写权限（内核 unix_find_bsd 的 MAY_WRITE，先于「是不是 socket」查——
   原来不查：宿主上那个文件归 App、宿主不替客体拦，uid 1001 连 root 的 0755 的照连上）。回 0 / -EACCES；不是路径的、读不出来的回 0 */
static const lr_creds_t *perm_who(lr_tracer_t *t, const lr_tracee_t *e);
static long perm_host(const lr_creds_t *c, const char *host, int mask);
static long unix_dest_perm(lr_tracer_t *t, lr_tracee_t *e, unsigned long addr, unsigned long len) {
  const lr_creds_t *c = perm_who(t, e);
  if (!c || !addr || len <= LR_SUN_OFF + 1 || len > sizeof(struct sockaddr_un)) return 0;
  struct sockaddr_un su;
  memset(&su, 0, sizeof su);
  if (lr_read_mem(e->pid, addr, &su, len) != 0 || su.sun_family != AF_UNIX || !su.sun_path[0]) return 0;
  char g[LR_SUN_MAX + 1];
  const size_t gl = strnlen(su.sun_path, len - LR_SUN_OFF);
  memcpy(g, su.sun_path, gl);
  g[gl] = '\0';
  char *h = NULL;
  if (g[0] == '/') {
    h = lr_resolve(view_of(t, e), t->io, g, 0);
  } else if ((h = malloc(PATH_MAX))) { /* 相对的：宿主内核照这个进程的当前目录找 */
    snprintf(h, PATH_MAX, "/proc/%d/cwd/%s", (int)e->pid, g);
  }
  const long rc = h ? perm_host(c, h, LR_MAY_WRITE) : 0;
  free(h);
  return rc;
}

/* bind / connect 入口：改参数 1 和 2。 */
static void xlate_sockaddr(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int is_bind, long *pending_ret) {
  unsigned long na = 0, nl = 0;
  if (is_bind && sockaddr_ro(t, e, lr_arg(r, 1), lr_arg(r, 2))) { noop(e->pid, r, -EROFS, pending_ret); return; }
  const long pe = is_bind ? 0 : unix_dest_perm(t, e, lr_arg(r, 1), lr_arg(r, 2));
  if (pe) { noop(e->pid, r, pe, pending_ret); return; }
  int rc = lr_unixsock_rewrite_in(&k_unixsock_mem, e, t->tmp_dir, view_of(t, e), t->io,
                                  lr_arg(r, 1), lr_arg(r, 2), is_bind, &na, &nl);
  if (rc < 0) { noop(e->pid, r, rc, pending_ret); return; }
  if (rc == 0) return;
  lr_set_arg(r, 1, na);
  lr_set_arg(r, 2, nl);
}

/* ── Unix datagram pathname send/receive translation (unix(7)) ──────────────
   sendto(fd, buf, len, flags, addr, addrlen)：目的地址在参数 4、5，跟 connect 一个翻法。seccomp 加速下过滤器只在
   地址不是 NULL 时才停（seccomp.c）—— 连好的 socket 上的 send 是它的热路径，那种一下都不停。
   sendmsg(fd, msghdr, flags)：目的地址在 msghdr.msg_name 里。翻的话把整个 msghdr 抄一份到 scratch（名字换成翻好的那份）、
   参数 1 指过去 —— 不动客体自己那份（它是 const 的，别的线程可能正看着）。
   sendmmsg(fd, mmsghdr[], vlen, flags)：同理抄整个数组；内核把每条发了多少字节写在数组里（msg_len），出口抄回客体那份。
   msghdr 的布局（64 位，aarch64 / x86_64 一样）：msg_name@0、msg_namelen@8（4 字节）、…… 一共 56 字节；mmsghdr = 它 + msg_len@56，64 字节。 */
#define LR_MSGHDR_SIZE 56
#define LR_MMSGHDR_SIZE 64
#define LR_MMSG_MAX 1024 /* 内核的 UIO_MAXIOV：sendmmsg / recvmmsg 一次最多这么多条 */

static void xlate_sendto(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending_ret) {
  unsigned long na = 0, nl = 0;
  const long pe = unix_dest_perm(t, e, lr_arg(r, 4), lr_arg(r, 5));
  if (pe) { noop(e->pid, r, pe, pending_ret); return; }
  int rc = lr_unixsock_rewrite_in(&k_unixsock_mem, e, t->tmp_dir, view_of(t, e), t->io,
                                  lr_arg(r, 4), lr_arg(r, 5), 0, &na, &nl);
  if (rc < 0) { noop(e->pid, r, rc, pending_ret); return; }
  if (rc == 0) return;
  lr_set_arg(r, 4, na);
  lr_set_arg(r, 5, nl);
}

/* 一份 msghdr（已经读进 mh）里的名字要不要翻；翻了就改 mh 里的指针和长度，返回 1。0 = 不用动；负数 = -errno。
   p：发的那个 socket 归别的网络命名空间的话（netns.c 记着的）：抽象名字垫前缀、数据报的目标照表换 */
static int net_msg_name(lr_tracee_t *e, lr_psock_t *p, unsigned long name, uint32_t namelen, unsigned long *na, unsigned long *nl);
static int xlate_msg_name(lr_tracer_t *t, lr_tracee_t *e, unsigned char *mh, lr_psock_t *p) {
  unsigned long name;
  uint32_t namelen;
  memcpy(&name, mh, sizeof name);
  memcpy(&namelen, mh + 8, sizeof namelen);
  unsigned long na = 0, nl = 0;
  const long pe = unix_dest_perm(t, e, name, namelen);
  if (pe) return (int)pe;
  int rc = lr_unixsock_rewrite_in(&k_unixsock_mem, e, t->tmp_dir, view_of(t, e), t->io,
                                  name, namelen, 0, &na, &nl);
  if (rc == 0 && p && name) rc = net_msg_name(e, p, name, namelen, &na, &nl);
  if (rc <= 0) return rc;
  namelen = (uint32_t)nl;
  memcpy(mh, &na, sizeof na);
  memcpy(mh + 8, &namelen, sizeof namelen);
  return 1;
}

/* ── SCM_CREDENTIALS────────────────────────────────────────────────
   客体自己填的 ucred 是假身份的（uid 0 之类）、pid 是它那一层的号 —— 宿主内核拿 App 的真 uid 去核，对不上 EPERM（判据 pidns2 的 C0：发不出去，后面整段卡住）。
   发：入口照假身份核（内核 scm_check_creds：uid / gid 在自己那一层翻不出来 EINVAL；pid 不是自己那一层的线程组号、又没有那一层的 CAP_SYS_ADMIN，
   uid 不是真 / 有效 / 保存的之一、又没有 CAP_SETUID，gid 同理 CAP_SETGID —— EPERM；那个号没有这个进程 ESRCH），核过了控制缓冲区抄一份进 scratch、
   ucred 换成宿主认的（自己的线程组号、App 的真 uid / gid）。收：出口照收件人那一层翻回来 —— pid 照它的 pid 命名空间（看不见的 0），uid / gid 是发件人的真 uid / gid
   （SO_PASSCRED 时内核自动填的是 current_uid_gid —— 真的；原来这里写成有效的改），在收件人那一层用户命名空间里看；发件人不是我们跟着的：App 自己的号算最外面那一层的 root，别的 65534 */
#define LR_SCM_CREDENTIALS 2
#define LR_CTL_MAX 4096
static pid_t tg_of(const lr_tracee_t *e);
/* 有能力的进程替别人填的：宿主只认自己的号、App 的 uid —— 发的时候换掉了，填的那个记在这里（按发件人的线程组号、先来先用）；
   收件人那边收到这个号发的、带着身份的，先拿这里的。跟内核自动填的一样的不记 */
static struct {
  pid_t tg, ph;
  uint32_t ku, kg;
  unsigned long seq;
} g_claim[128];
static unsigned long g_claim_seq;
static void claim_put(pid_t tg, pid_t ph, uint32_t ku, uint32_t kg) {
  unsigned k = 0;
  for (unsigned i = 1; i < sizeof g_claim / sizeof *g_claim; i++)
    if (g_claim[i].seq < g_claim[k].seq) k = i; /* 空的（seq 0）或者最老的 */
  g_claim[k].tg = tg, g_claim[k].ph = ph, g_claim[k].ku = ku, g_claim[k].kg = kg, g_claim[k].seq = ++g_claim_seq;
}
static int claim_take(pid_t tg, pid_t *ph, uint32_t *ku, uint32_t *kg) {
  int k = -1;
  for (unsigned i = 0; i < sizeof g_claim / sizeof *g_claim; i++)
    if (g_claim[i].seq && g_claim[i].tg == tg && (k < 0 || g_claim[i].seq < g_claim[k].seq)) k = (int)i;
  if (k < 0) return 0;
  *ph = g_claim[k].ph, *ku = g_claim[k].ku, *kg = g_claim[k].kg;
  g_claim[k].seq = 0;
  return 1;
}
static long scm_send(lr_tracee_t *e, unsigned char *mh, int *changed) {
  unsigned long ctl;
  uint64_t clen;
  memcpy(&ctl, mh + 32, 8);
  memcpy(&clen, mh + 40, 8);
  if (!ctl || clen < 28 || clen > LR_CTL_MAX) return 0;
  unsigned char buf[LR_CTL_MAX];
  if (lr_read_mem(e->pid, ctl, buf, clen) != 0) return 0;
  int any = 0;
  const lr_creds_t *c = &e->cred;
  for (uint64_t off = 0; off + 16 <= clen;) {
    uint64_t len;
    int32_t lvl, type;
    memcpy(&len, buf + off, 8);
    memcpy(&lvl, buf + off + 8, 4);
    memcpy(&type, buf + off + 12, 4);
    if (len < 16 || len > clen - off) break;
    if (lvl == 1 /* SOL_SOCKET */ && type == LR_SCM_CREDENTIALS && len >= 28) {
      int32_t pid;
      uint32_t uid, gid;
      memcpy(&pid, buf + off + 16, 4);
      memcpy(&uid, buf + off + 20, 4);
      memcpy(&gid, buf + off + 24, 4);
      const uint32_t ku = lr_userns_make_k(c->ns, LR_UNS_UID, uid), kg = lr_userns_make_k(c->ns, LR_UNS_GID, gid);
      if (ku == LR_NO_ID || kg == LR_NO_ID) return -EINVAL;
      const pid_t mine = e->pidns ? (pid_t)lr_pidns_h2v(e->pidns, tg_of(e)) : tg_of(e);
      const int pid_ok = pid == mine || lr_creds_ns_capable(c, e->pidns ? e->pidns->owner : NULL, LR_CAP_SYS_ADMIN);
      const int uid_ok = ku == c->uid.r || ku == c->uid.e || ku == c->uid.s || lr_creds_capable(c, LR_CAP_SETUID);
      const int gid_ok = kg == c->gid.r || kg == c->gid.e || kg == c->gid.s || lr_creds_capable(c, LR_CAP_SETGID);
      if (!pid_ok || !uid_ok || !gid_ok) return -EPERM;
      const pid_t ph = pid <= 0 ? 0 : e->pidns ? lr_pidns_v2h(e->pidns, pid) : pid;
      if (ph <= 0 || (kill(ph, 0) != 0 && errno == ESRCH)) return -ESRCH;
      const int32_t hp = (int32_t)tg_of(e);
      const uint32_t hu = (uint32_t)getuid(), hg = (uint32_t)getgid();
      if (ph != hp || ku != c->uid.r || kg != c->gid.r) claim_put(hp, ph, ku, kg); /* 填的跟内核自动填的（自己的号、真 uid / gid）不一样：记下来 */
      memcpy(buf + off + 16, &hp, 4);
      memcpy(buf + off + 20, &hu, 4);
      memcpy(buf + off + 24, &hg, 4);
      any = 1;
    }
    off += (len + 7) & ~(uint64_t)7;
  }
  if (!any) return 0;
  const unsigned long a = lr_tracee_scratch_put(e, buf, clen);
  if (!a) return -ENOMEM;
  memcpy(mh + 32, &a, 8);
  *changed = 1;
  return 0;
}
static void scm_fix(lr_tracer_t *t, lr_tracee_t *e, unsigned long msg);
static void scm_recv_exit(lr_tracer_t *t, lr_tracee_t *e, int ok) {
  const unsigned long msg = e->cm_msg;
  e->cm_msg = 0;
  if (ok && msg) scm_fix(t, e, msg);
}
/* 收到的一个 msghdr（recvmsg 的、recvmmsg 的每一条）里的 SCM_CREDENTIALS 照收件人那一层翻回来 */
static void scm_fix(lr_tracer_t *t, lr_tracee_t *e, unsigned long msg) {
  unsigned char mh[LR_MSGHDR_SIZE];
  if (lr_read_mem(e->pid, msg, mh, sizeof mh) != 0) return;
  unsigned long ctl;
  uint64_t clen;
  memcpy(&ctl, mh + 32, 8);
  memcpy(&clen, mh + 40, 8);
  if (!ctl || clen < 28 || clen > LR_CTL_MAX) return;
  unsigned char buf[LR_CTL_MAX];
  if (lr_read_mem(e->pid, ctl, buf, clen) != 0) return;
  int any = 0;
  for (uint64_t off = 0; off + 16 <= clen;) {
    uint64_t len;
    int32_t lvl, type;
    memcpy(&len, buf + off, 8);
    memcpy(&lvl, buf + off + 8, 4);
    memcpy(&type, buf + off + 12, 4);
    if (len < 16 || len > clen - off) break;
    if (lvl == 1 && type == LR_SCM_CREDENTIALS && len >= 28) {
      int32_t hp;
      uint32_t hu;
      memcpy(&hp, buf + off + 16, 4);
      memcpy(&hu, buf + off + 20, 4);
      /* 号是 0 的：发的时候没记身份（{0, 溢出的 uid / gid}）、读到头的那一格（{0, 0, 0}）—— 内核原样给 */
      if (hp <= 0) {
        off += (len + 7) & ~(uint64_t)7;
        continue;
      }
      /* 替别人填的（claim_take）→ 发件人还在：它现在的**真** uid / gid（内核自动填的是 current_uid_gid —— 真的，不是有效的 当成了有效的）
         → 退出了：退出前的（原来当成 root —— 孩子发完就退出的，收件人看见的是 0）→ App 自己的号：最外面那一层的 root */
      pid_t ph = (pid_t)hp;
      uint32_t ku = 0, kg = 0, ou, og;
      const lr_tracee_t *s = NULL;
      if (claim_take((pid_t)hp, &ph, &ku, &kg) || (s = lr_tracee_find(&t->tracees, (pid_t)hp)) != NULL || lr_tracee_ghost((pid_t)hp, &ku, &kg)) {
        if (s) ku = s->cred.uid.r, kg = s->cred.gid.r;
        ou = lr_creds_show(&e->cred, LR_ID_UID, ku);
        og = lr_creds_show(&e->cred, LR_ID_GID, kg);
      } else if (hu == (uint32_t)getuid()) {
        ou = lr_creds_show(&e->cred, LR_ID_UID, 0);
        og = lr_creds_show(&e->cred, LR_ID_GID, 0);
      } else {
        ou = og = 65534;
      }
      const int32_t vp = ph > 0 && e->pidns ? (int32_t)lr_pidns_h2v(e->pidns, ph) : (int32_t)ph;
      memcpy(buf + off + 16, &vp, 4);
      memcpy(buf + off + 20, &ou, 4);
      memcpy(buf + off + 24, &og, 4);
      any = 1;
    }
    off += (len + 7) & ~(uint64_t)7;
  }
  if (any) lr_write_mem(e->pid, ctl, buf, clen);
}

static void xlate_sendmsg(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending_ret) {
  unsigned char mh[LR_MSGHDR_SIZE];
  if (!lr_arg(r, 1) || lr_read_mem(e->pid, lr_arg(r, 1), mh, sizeof mh) != 0) return;
  int changed = 0;
  if (t->cli->fake_root) {
    const long sc = scm_send(e, mh, &changed);
    if (sc < 0) { noop(e->pid, r, sc, pending_ret); return; }
  }
  int rc = xlate_msg_name(t, e, mh, t->cli->fake_root ? lr_net_sock(e->pid, (int)lr_arg(r, 0)) : NULL);
  if (rc < 0) { noop(e->pid, r, rc, pending_ret); return; }
  if (rc == 0 && !changed) return;
  unsigned long a = lr_tracee_scratch_put(e, mh, sizeof mh);
  if (a) lr_set_arg(r, 1, a);
}

/* 返回 1 = 数组抄到 scratch 了，出口要把 msg_len 抄回去（e->mm_* 记着）。 */
static int xlate_sendmmsg(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending_ret) {
  unsigned long vec = lr_arg(r, 1);
  unsigned long n = (unsigned int)lr_arg(r, 2);
  e->mm_orig = e->mm_copy = 0;
  e->mm_n = 0;
  if (!vec || n == 0) return 0;
  if (n > LR_MMSG_MAX) n = LR_MMSG_MAX; /* 内核也是截到这么多 */
  unsigned char *buf = malloc(n * LR_MMSGHDR_SIZE);
  if (!buf) return 0;
  int any = 0;
  lr_psock_t *p = t->cli->fake_root ? lr_net_sock(e->pid, (int)lr_arg(r, 0)) : NULL;
  if (lr_read_mem(e->pid, vec, buf, n * LR_MMSGHDR_SIZE) == 0) {
    for (unsigned long i = 0; i < n; i++) {
      if (t->cli->fake_root) { /* 每一条的 SCM_CREDENTIALS 照 sendmsg 那样核、换；第 i 条不行：前面的照发、报发了 i 条（内核一样），第一条就不行回错 */
        int changed = 0;
        const long sc = scm_send(e, buf + i * LR_MMSGHDR_SIZE, &changed);
        if (sc < 0 && i == 0) { free(buf); noop(e->pid, r, sc, pending_ret); return 0; }
        if (sc < 0) { n = i; any = 1; break; }
        any |= changed;
      }
      int rc = xlate_msg_name(t, e, buf + i * LR_MMSGHDR_SIZE, p);
      if (rc < 0) { free(buf); noop(e->pid, r, rc, pending_ret); return 0; }
      any |= rc;
    }
  }
  unsigned long a = any ? lr_tracee_scratch_put(e, buf, n * LR_MMSGHDR_SIZE) : 0;
  free(buf);
  if (!a) return 0;
  e->mm_orig = vec;
  e->mm_copy = a;
  e->mm_n = (unsigned)n;
  lr_set_arg(r, 1, a);
  lr_set_arg(r, 2, n);
  return 1;
}

/* 归别的网络命名空间的 socket 发的名字：抽象名字垫前缀；数据报的目标照表换（没人的发进黑洞）。回 1 = *na / *nl 是换好的那份 */
static int net_msg_name(lr_tracee_t *e, lr_psock_t *p, unsigned long name, uint32_t namelen, unsigned long *na, unsigned long *nl) {
  unsigned char sa[LR_NET_SA_MAX];
  if (namelen < 2 || namelen > 128 || lr_read_mem(e->pid, name, sa, namelen) != 0) return 0;
  unsigned l = namelen;
  if (p->domain == AF_UNIX) {
    lr_net_abs_in(p->ns, sa, &l);
    if (l == namelen) return 0;
  } else {
    const int f = sa[0] | sa[1] << 8;
    if (p->proto != LR_NP_UDP || !((f == AF_INET && l >= 16) || (f == AF_INET6 && l >= 24))) return 0;
    uint16_t g = 0;
    int sfam = 0;
    uint8_t src[16];
    long dr = lr_netns_dest_src6(p->ns, p->proto, sa, l, &g, &sfam, src);
    if (dr < 0) return (int)dr;
    if (p->bound) lr_netns_port_src6(p->ino, sfam, src, 0);
    if (dr > 0) {
      const unsigned short h = lr_net_hole_of(lr_netns_sa_v4(sa, l), (int)dr);
      if (!h) return -ENETUNREACH;
      lr_netns_sa_set_port(sa, h);
    }
  }
  unsigned long a = lr_tracee_scratch_put(e, sa, l);
  if (!a) return 0;
  *na = a;
  *nl = l;
  return 1;
}

static void sendmmsg_exit(lr_tracee_t *e, long rc) {
  unsigned long orig = e->mm_orig, copy = e->mm_copy;
  unsigned n = e->mm_n;
  e->mm_orig = e->mm_copy = 0;
  e->mm_n = 0;
  if (!orig || !copy || rc <= 0) return;
  for (unsigned i = 0; i < n && (long)i < rc; i++) {
    uint32_t sent;
    if (lr_read_mem(e->pid, copy + (unsigned long)i * LR_MMSGHDR_SIZE + LR_MSGHDR_SIZE, &sent, sizeof sent) != 0) break;
    lr_write_mem(e->pid, orig + (unsigned long)i * LR_MMSGHDR_SIZE + LR_MSGHDR_SIZE, &sent, sizeof sent);
  }
}

/* getsockname / getpeername / accept / accept4 / recvfrom 出口：入口存的那一组（e->sa_*）。ok = 这条调用成功了。 */
static void sockname_exit(lr_tracer_t *t, lr_tracee_t *e, int ok) {
  unsigned long buf = e->sa_buf, lenp = e->sa_lenp;
  uint32_t cap = e->sa_cap;
  e->sa_buf = e->sa_lenp = 0;
  e->sa_cap = 0;
  if (ok) lr_unixsock_rewrite_out(&k_unixsock_mem, e, t->tmp_dir, view_of(t, e), buf, lenp, cap);
}

/* recvmsg 入口：msghdr 里要了对方地址（msg_name 不是 NULL、给了地方）才等出口。msg_namelen 那一格内核出口会改成真长度，
   所以容量在入口记。 */
static int stash_recvmsg(lr_tracee_t *e, unsigned long msg, int fake_root) {
  unsigned char mh[LR_MSGHDR_SIZE];
  e->sa_buf = e->sa_lenp = 0;
  e->sa_cap = 0;
  e->cm_msg = 0;
  if (!msg || lr_read_mem(e->pid, msg, mh, sizeof mh) != 0) return 0;
  {  /* 要了控制消息、放得下一个 ucred 的：出口看看有没有 SCM_CREDENTIALS */
    unsigned long ctl;
    uint64_t clen;
    memcpy(&ctl, mh + 32, 8);
    memcpy(&clen, mh + 40, 8);
    if (fake_root && ctl && clen >= 28) e->cm_msg = msg;
  }
  unsigned long name;
  uint32_t namelen;
  memcpy(&name, mh, sizeof name);
  memcpy(&namelen, mh + 8, sizeof namelen);
  if (!name || namelen <= LR_SUN_OFF + 1) return e->cm_msg != 0;
  e->sa_buf = name;
  e->sa_lenp = msg + 8;
  e->sa_cap = namelen;
  return 1;
}

/* recvmmsg 入口：每一条的容量记下来（出口时那一格已经是真长度了）。有一条要了地址就等出口；
   假 root 下要了控制消息的也等（SCM_CREDENTIALS 照收件人那一层翻：容量记成 UINT32_MAX 表示只看控制消息） */
static int stash_recvmmsg(lr_tracee_t *e, unsigned long vec, unsigned long n, int fake_root) {
  free(e->mm_cap);
  e->mm_cap = NULL;
  e->mm_orig = 0;
  e->mm_n = 0;
  if (!vec || n == 0) return 0;
  if (n > LR_MMSG_MAX) n = LR_MMSG_MAX;
  unsigned char *buf = malloc(n * LR_MMSGHDR_SIZE);
  uint32_t *cap = calloc(n, sizeof *cap);
  int any = 0;
  if (buf && cap && lr_read_mem(e->pid, vec, buf, n * LR_MMSGHDR_SIZE) == 0) {
    for (unsigned long i = 0; i < n; i++) {
      unsigned long name;
      uint32_t namelen;
      memcpy(&name, buf + i * LR_MMSGHDR_SIZE, sizeof name);
      memcpy(&namelen, buf + i * LR_MMSGHDR_SIZE + 8, sizeof namelen);
      if (name && namelen > LR_SUN_OFF + 1) { cap[i] = namelen; any = 1; }
      unsigned long ctl;
      uint64_t clen;
      memcpy(&ctl, buf + i * LR_MMSGHDR_SIZE + 32, 8);
      memcpy(&clen, buf + i * LR_MMSGHDR_SIZE + 40, 8);
      if (fake_root && ctl && clen >= 28) { any = 1; if (!cap[i]) cap[i] = UINT32_MAX; }
    }
  }
  free(buf);
  if (!any) { free(cap); return 0; }
  e->mm_cap = cap;
  e->mm_orig = vec;
  e->mm_n = (unsigned)n;
  return 1;
}

static void recvmmsg_exit(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  uint32_t *cap = e->mm_cap;
  unsigned long vec = e->mm_orig;
  unsigned n = e->mm_n;
  e->mm_cap = NULL;
  e->mm_orig = 0;
  e->mm_n = 0;
  if (cap && vec && rc > 0) {
    for (unsigned i = 0; i < n && (long)i < rc; i++) {
      unsigned long name;
      unsigned long at = vec + (unsigned long)i * LR_MMSGHDR_SIZE;
      if (!cap[i]) continue;
      if (t->cli->fake_root) scm_fix(t, e, at); /**/
      if (cap[i] == UINT32_MAX || lr_read_mem(e->pid, at, &name, sizeof name) != 0) continue;
      lr_unixsock_rewrite_out(&k_unixsock_mem, e, t->tmp_dir, view_of(t, e), name, at + 8, cap[i]);
    }
  }
  free(cap);
}

/* ── Descriptor and cwd mount-layer tracking───────────────────────
   内核对每个打开的文件记着「经哪一层挂载开的」：remount 成只读那一刻那一层上有开着写的 → EBUSY；fchmod 这些描述符上的改动
   看那一层只读不只读；umount 时那一层上有开着的、有进程的当前目录 / 根在上面 → EBUSY。ptrace 看不见「打开文件描述」，
   宿主路径又分不出同一个目录 bind 出来的两层（a、b 背后是同一个宿主目录）—— 所以**打开的时候记一笔**：
   (线程组, 描述符号, 设备号, inode) → (哪张表, 哪一层, 会话坐标的路径)；chdir 记一笔当前目录（号记成 -100）。
   用的时候照 /proc/<tgid>/fd 现照：号和 inode 都对得上的那一笔最准；对不上的（dup 出来的、fork 给孩子的、fchdir 过去的）
   找 inode 一样的那一笔；都没有就照宿主路径推（那个进程的命名空间里落在哪一层）。开着写不记：照 fdinfo 现读。
   只在这一趟有过模拟出来的挂载之后才记（g_rec_on）—— 一次都没 mount 过的会话一个字节都不多做；账大了照 /proc 重排一遍（只留还开着的）。 */
typedef struct {
  pid_t tgid;
  int fd; /* LR_REC_CWD = 当前目录 */
  dev_t dev;
  ino_t ino;
  unsigned long long ns;
  unsigned id;
  char *guest; /* 会话坐标 */
  int writer;  /* 开着写（普通文件带写权限）：映射着它的那几段照它算 */
} fdrec_t;
#define LR_REC_CWD (-100)
#define LR_REC_MAP (-200) /* 映射着的文件（/proc/<tgid>/maps 里的一段；描述符可能早关了） */
static fdrec_t *g_rec;
static size_t g_nrec, g_caprec, g_rec_since;
static int g_rec_on;

static void rec_free_all(fdrec_t *v, size_t n) {
  for (size_t i = 0; i < n; i++) free(v[i].guest);
  free(v);
}

/* ── -l 的打开描述符反查表（/proc/self/fd/<N> 与 fexecve）──────────────────────
   realpath(musl) 先 open(O_PATH) 再 readlink("/proc/self/fd/N")；被打开的文件若是 -l
   hard link or cow file, host fd points inside LEANROOT_L2S_DIR. Because l2s is bind-mounted identically,
   lr_host_to_guest 会把 <l2s>/.l2s.<name>.<n> 原样报回 guest（如 gcc 的 make_relative_prefix
   因此把 libexec 前缀算到 l2s 目录里，找不到 cc1/cc1plus）。仅在打开 l2s/cow 目标时记一笔
   (tgid, fd, dev, ino, host, target)，readlink(/proc/.../fd/<N>) 与 fexecve 出口按它还原。 */
typedef struct {
  pid_t tgid;
  int fd;
  dev_t dev;
  ino_t ino;
  int has_st;
  char *host;
  char *target;
} l2s_fdrec_t;
static l2s_fdrec_t *g_l2s_fd;
static size_t g_nl2s_fd, g_capl2s_fd, g_l2s_fd_since;

static void l2s_fd_free_all(void) {
  for (size_t i = 0; i < g_nl2s_fd; i++) {
    free(g_l2s_fd[i].host);
    free(g_l2s_fd[i].target);
  }
  free(g_l2s_fd);
  g_l2s_fd = NULL;
  g_nl2s_fd = g_capl2s_fd = g_l2s_fd_since = 0;
}

/* 安卓上 /proc/.../fd/<N> 的读回路径可能是 /data/data/<pkg>/...（l2s 配置通常是 /data/user/0/<pkg>/...）。 */
static int in_l2s_norm(const lr_pathcfg_t *v, const char *p, char *norm, size_t nlen) {
  if (!v || !p || !norm || nlen == 0) return 0;
  if (lr_in_l2s(v, p)) {
    snprintf(norm, nlen, "%s", p);
    return 1;
  }
  if (strncmp(p, "/data/data/", 11) == 0) {
    snprintf(norm, nlen, "/data/user/0/%s", p + 11);
    if (lr_in_l2s(v, norm)) return 1;
  }
  norm[0] = '\0';
  return 0;
}

static int live_stat(pid_t pid, int fd, struct stat *st);

static void l2s_fd_reconcile(void) {
  size_t w = 0;
  for (size_t i = 0; i < g_nl2s_fd; i++) {
    l2s_fdrec_t *r = &g_l2s_fd[i];
    struct stat cur;
    int alive = (kill(r->tgid, 0) == 0 || errno != ESRCH) &&
                live_stat(r->tgid, r->fd, &cur) == 0 &&
                (!r->has_st || (cur.st_dev == r->dev && cur.st_ino == r->ino));
    if (alive) {
      g_l2s_fd[w++] = *r;
    } else {
      free(r->host);
      free(r->target);
    }
  }
  g_nl2s_fd = w;
  g_l2s_fd_since = 0;
}

static void l2s_fd_add(pid_t tgid, int fd, const char *host, const char *target) {
  if (tgid <= 0 || fd < 0 || !host || !target) return;
  struct stat st;
  int has_st = (stat(host, &st) == 0 || stat(target, &st) == 0);
  dev_t dev = has_st ? st.st_dev : 0;
  ino_t ino = has_st ? st.st_ino : 0;
  for (size_t i = 0; i < g_nl2s_fd; i++) {
    if (g_l2s_fd[i].tgid == tgid && g_l2s_fd[i].fd == fd) {
      char *h = strdup(host), *t = strdup(target);
      if (!h || !t) { free(h); free(t); return; }
      free(g_l2s_fd[i].host);
      free(g_l2s_fd[i].target);
      g_l2s_fd[i] = (l2s_fdrec_t){ tgid, fd, dev, ino, has_st, h, t };
      return;
    }
  }
  if (++g_l2s_fd_since > 256 && g_nl2s_fd > 256) l2s_fd_reconcile();
  for (size_t i = 0; i < g_nl2s_fd; i++) {
    if (g_l2s_fd[i].tgid == tgid && g_l2s_fd[i].fd == fd) {
      char *h = strdup(host), *t = strdup(target);
      if (!h || !t) { free(h); free(t); return; }
      free(g_l2s_fd[i].host);
      free(g_l2s_fd[i].target);
      g_l2s_fd[i] = (l2s_fdrec_t){ tgid, fd, dev, ino, has_st, h, t };
      return;
    }
  }
  if (g_nl2s_fd == g_capl2s_fd) {
    size_t nc = g_capl2s_fd ? g_capl2s_fd * 2 : 32;
    l2s_fdrec_t *n = realloc(g_l2s_fd, nc * sizeof *n);
    if (!n) return;
    g_l2s_fd = n;
    g_capl2s_fd = nc;
  }
  char *h = strdup(host), *t = strdup(target);
  if (!h || !t) { free(h); free(t); return; }
  g_l2s_fd[g_nl2s_fd++] = (l2s_fdrec_t){ tgid, fd, dev, ino, has_st, h, t };
}

static const char *l2s_fd_lookup(const lr_pathcfg_t *v, pid_t tgid, int fd, const char *h_clean) {
  if (!g_nl2s_fd || !h_clean) return NULL;
  char norm[4096];
  int has_norm = in_l2s_norm(v, h_clean, norm, sizeof norm);
  struct stat st;
  int have_st = stat(h_clean, &st) == 0 || (tgid > 0 && fd >= 0 && live_stat(tgid, fd, &st) == 0);
  const char *best_exact = NULL, *best_tg = NULL, *best_fd = NULL, *best_any = NULL;
  for (size_t i = g_nl2s_fd; i-- > 0;) {
    const l2s_fdrec_t *r = &g_l2s_fd[i];
    int match = (have_st && r->has_st && r->dev == st.st_dev && r->ino == st.st_ino) ||
                (has_norm && strcmp(r->target, norm) == 0);
    if (!match) continue;
    if (tgid > 0 && r->tgid == tgid && r->fd == fd) { best_exact = r->host; break; }
    if (tgid > 0 && r->tgid == tgid && !best_tg) best_tg = r->host;
    if (r->fd == fd && !best_fd) best_fd = r->host;
    if (!best_any) best_any = r->host;
  }
  return best_exact ? best_exact : best_tg ? best_tg : best_fd ? best_fd : best_any;
}

/* /proc/<pid>/fd/<fd>（LR_REC_CWD：/proc/<pid>/cwd）跟过去的那个东西 */
static int live_stat(pid_t pid, int fd, struct stat *st) {
  char p[64];
  if (fd == LR_REC_CWD) snprintf(p, sizeof p, "/proc/%d/cwd", (int)pid);
  else snprintf(p, sizeof p, "/proc/%d/fd/%d", (int)pid, fd);
  return stat(p, st);
}

static const fdrec_t *rec_find(pid_t tgid, int fd, dev_t dev, ino_t ino) {
  const fdrec_t *same_tg = NULL, *any = NULL;
  for (size_t i = 0; i < g_nrec; i++) {
    const fdrec_t *r = &g_rec[i];
    if (r->dev != dev || r->ino != ino) continue;
    if (r->tgid == tgid && r->fd == fd) return r;
    if (r->tgid == tgid && !same_tg) same_tg = r;
    if (!any) any = r;
  }
  return same_tg ? same_tg : any;
}

static void rec_reconcile(lr_tracer_t *t);

static void rec_add(lr_tracer_t *t, pid_t tgid, int fd, const struct stat *st, unsigned long long ns, unsigned id, const char *guest, int writer) {
  for (size_t i = 0; i < g_nrec; i++)
    if (g_rec[i].tgid == tgid && g_rec[i].fd == fd) { /* 同一个号又开了一个：换掉 */
      char *g = strdup(guest);
      if (!g) return;
      free(g_rec[i].guest);
      g_rec[i] = (fdrec_t){ tgid, fd, st->st_dev, st->st_ino, ns, id, g, writer };
      return;
    }
  if (g_nrec == g_caprec) {
    size_t nc = g_caprec ? g_caprec * 2 : 64;
    fdrec_t *n = realloc(g_rec, nc * sizeof *n);
    if (!n) return;
    g_rec = n;
    g_caprec = nc;
  }
  char *g = strdup(guest);
  if (!g) return;
  g_rec[g_nrec++] = (fdrec_t){ tgid, fd, st->st_dev, st->st_ino, ns, id, g, writer };
  if (++g_rec_since > 1024 && g_nrec > 2048) rec_reconcile(t); /* 账大了：照 /proc 重排（关掉了的划掉） */
}

/* tgid 的 fd（LR_REC_CWD：当前目录）落在哪一层：先看账，再照宿主路径推（rep 是那个线程组里的一个 tracee：用它的命名空间）。
   落不到任何一层（管子、socket、客体外面的）返回 0 */
static int live_layer_h(lr_tracer_t *t, lr_tracee_t *rep, pid_t tgid, int fd, const struct stat *st, const char *hpath, unsigned long long *ns,
                        unsigned *id, char **guest, int *rwriter) {
  if (guest) *guest = NULL;
  if (rwriter) *rwriter = -1;
  const fdrec_t *r = rec_find(tgid, fd, st->st_dev, st->st_ino);
  if (r && lr_mnt_by_serial(r->ns)) {
    *ns = r->ns;
    *id = r->id;
    if (guest) *guest = strdup(r->guest);
    if (rwriter) *rwriter = r->writer;
    return 1;
  }
  char p[64], h[4096];
  if (hpath) {
    snprintf(h, sizeof h, "%s", hpath);
  } else {
    if (fd == LR_REC_CWD) snprintf(p, sizeof p, "/proc/%d/cwd", (int)tgid);
    else snprintf(p, sizeof p, "/proc/%d/fd/%d", (int)tgid, fd);
    ssize_t k = readlink(p, h, sizeof h - 1);
    if (k <= 0) return 0;
    h[k] = '\0';
  }
  if (h[0] != '/') return 0;
  lr_mnttab_t *m = mnt_of(t, rep);
  int matched = 0;
  char *g = lr_host_to_guest_m(m->cfg, h, &matched);
  if (!g || !matched || g[0] != '/') { free(g); return 0; }
  *ns = m->serial;
  *id = lr_mnt_cover(m, g);
  if (guest) *guest = g;
  else free(g);
  return 1;
}
static int live_layer(lr_tracer_t *t, lr_tracee_t *rep, pid_t tgid, int fd, const struct stat *st, unsigned long long *ns, unsigned *id,
                      char **guest) {
  return live_layer_h(t, rep, tgid, fd, st, NULL, ns, id, guest, NULL);
}

/* /proc/<tgid>/fdinfo/<fd> 的 flags（八进制）；读不出来 -1 */
static long fd_flags(pid_t tgid, int fd) {
  char p[64], line[128];
  snprintf(p, sizeof p, "/proc/%d/fdinfo/%d", (int)tgid, fd);
  FILE *f = fopen(p, "r");
  if (!f) return -1;
  long v = -1;
  while (fgets(line, sizeof line, f))
    if (strncmp(line, "flags:", 6) == 0) { v = strtol(line + 6, NULL, 8); break; }
  fclose(f);
  return v;
}

/* 照 /proc 现照一份「谁占着哪一层」：每个线程组开着的描述符（开着写的标出来）、当前目录、根。顺手把账重排成只剩还开着的。
   *out malloc 的；返回条数 */
static size_t collect_uses(lr_tracer_t *t, lr_mnt_use_t **out) {
  size_t n = 0, cap = 64;
  lr_mnt_use_t *v = malloc(cap * sizeof *v);
  fdrec_t *nr = NULL;
  size_t nnr = 0, capnr = 0;
  pid_t *seen = NULL;
  size_t nseen = 0, capseen = 0;
#define USE_ADD(NS, ID, W) do { \
    if (v && n == cap) { lr_mnt_use_t *nv = realloc(v, cap * 2 * sizeof *nv); if (nv) { v = nv; cap *= 2; } } \
    if (v && n < cap) v[n++] = (lr_mnt_use_t){ (NS), (ID), (W) }; } while (0)
#define REC_KEEP(TG, FD, ST, NS, ID, G, W) do { \
    if (nnr == capnr) { size_t nc = capnr ? capnr * 2 : 64; fdrec_t *x = realloc(nr, nc * sizeof *x); if (x) { nr = x; capnr = nc; } } \
    if (nnr < capnr && (G)) nr[nnr++] = (fdrec_t){ (TG), (FD), (ST)->st_dev, (ST)->st_ino, (NS), (ID), (G), (W) }; else free(G); } while (0)
  for (lr_tracee_t *e = t->tracees.head; e; e = e->next) {
    if (e->exited) continue;
    pid_t tg = lr_tgid_of(e->pid);
    if (tg <= 0) continue;
    int dup = 0;
    for (size_t i = 0; i < nseen; i++) dup |= seen[i] == tg;
    if (dup) continue;
    if (nseen == capseen) {
      size_t nc = capseen ? capseen * 2 : 16;
      pid_t *x = realloc(seen, nc * sizeof *x);
      if (!x) continue;
      seen = x;
      capseen = nc;
    }
    seen[nseen++] = tg;
    char dp[64];
    snprintf(dp, sizeof dp, "/proc/%d/fd", (int)tg);
    DIR *d = opendir(dp);
    struct dirent *de;
    while (d && (de = readdir(d)) != NULL) {
      char *end = NULL;
      long fd = strtol(de->d_name, &end, 10);
      if (!end || *end || de->d_name[0] < '0' || de->d_name[0] > '9') continue;
      struct stat st;
      if (live_stat(tg, (int)fd, &st) != 0) continue;
      unsigned long long ns;
      unsigned id;
      char *g = NULL;
      if (!live_layer(t, e, tg, (int)fd, &st, &ns, &id, &g)) continue;
      long fl = fd_flags(tg, (int)fd);
      int writer = fl >= 0 && (fl & O_ACCMODE) != O_RDONLY && !(fl & O_PATH) && S_ISREG(st.st_mode);
      USE_ADD(ns, id, writer);
      REC_KEEP(tg, (int)fd, &st, ns, id, g, writer);
    }
    if (d) closedir(d);
    /* 映射着的文件：描述符关了、映射还在，那个文件就还开着（内核的 vma 拿着 struct file）——
       umount 算它「在用」；开它的时候是带写权限的（账上记着）就算开着写。账上没有的：共享可写的那种算写 */
    snprintf(dp, sizeof dp, "/proc/%d/maps", (int)tg);
    FILE *mf = fopen(dp, "r");
    char ml[4600];
    while (mf && fgets(ml, sizeof ml, mf)) {
      char perms[8] = "", path[4096] = "";
      unsigned maj = 0, mnr = 0;
      unsigned long long ino = 0;
      if (sscanf(ml, "%*x-%*x %7s %*x %x:%x %llu %4095[^\n]", perms, &maj, &mnr, &ino, path) < 4 || !ino) continue;
      char *pp = path;
      while (*pp == ' ') pp++;
      if (pp[0] != '/') continue;
      size_t pl = strlen(pp);
      if (pl > 10 && !strcmp(pp + pl - 10, " (deleted)")) pp[pl - 10] = '\0';
      struct stat mst;
      memset(&mst, 0, sizeof mst);
      mst.st_dev = makedev(maj, mnr);
      mst.st_ino = (ino_t)ino;
      int dupm = 0;
      for (size_t i = 0; i < nnr && !dupm; i++)
        dupm = nr[i].tgid == tg && nr[i].fd == LR_REC_MAP && nr[i].dev == mst.st_dev && nr[i].ino == mst.st_ino;
      if (dupm) continue;
      unsigned long long ns2;
      unsigned id2;
      char *g2 = NULL;
      int rw = -1;
      if (!live_layer_h(t, e, tg, LR_REC_MAP, &mst, pp, &ns2, &id2, &g2, &rw)) continue;
      int w2 = rw >= 0 ? rw : (perms[1] == 'w' && perms[3] == 's');
      USE_ADD(ns2, id2, w2);
      REC_KEEP(tg, LR_REC_MAP, &mst, ns2, id2, g2, w2);
    }
    if (mf) fclose(mf);
    /* 正在跑的客体程序：经 loader 起的，loader 映射它之前那一小段 maps 里还没有它（父进程看见 exec 成功时就可能是这一刻）——
       tracer 自己记着是哪个文件（guest_exe，execve 入口记的），照它算「在用」 */
    struct stat xst;
    if (e->guest_exe && stat(e->guest_exe, &xst) == 0) {
      unsigned long long ns3;
      unsigned id3;
      char *g3 = NULL;
      if (live_layer_h(t, e, tg, LR_REC_MAP, &xst, e->guest_exe, &ns3, &id3, &g3, NULL)) {
        USE_ADD(ns3, id3, 0);
        free(g3);
      }
    }
    struct stat cst;
    unsigned long long ns;
    unsigned id;
    char *g = NULL;
    if (live_stat(tg, LR_REC_CWD, &cst) == 0 && live_layer(t, e, tg, LR_REC_CWD, &cst, &ns, &id, &g)) {
      USE_ADD(ns, id, 0);
      REC_KEEP(tg, LR_REC_CWD, &cst, ns, id, g, 0);
    }
    lr_mnttab_t *m = mnt_of(t, e);
    USE_ADD(m->serial, lr_mnt_cover(m, fs_of(t, e)->root), 0); /* 根 */
  }
#undef USE_ADD
#undef REC_KEEP
  free(seen);
  rec_free_all(g_rec, g_nrec);
  g_rec = nr;
  g_nrec = nnr;
  g_caprec = capnr;
  g_rec_since = 0;
  *out = v;
  return v ? n : 0;
}

static void rec_reconcile(lr_tracer_t *t) {
  lr_mnt_use_t *u = NULL;
  collect_uses(t, &u);
  free(u);
}

/* 描述符上的改动（fchmod、fchown、futimens）：描述符是从只读的那一层开的 → -EROFS（内核看的是打开时那一层，不是路径现在落在哪） */
static int fd_ro(lr_tracer_t *t, lr_tracee_t *e, int fd) {
  if (fd < 0 || !lr_mnt_any_ro()) return 0;
  struct stat st;
  if (live_stat(e->pid, fd, &st) != 0) return 0;
  unsigned long long ns;
  unsigned id;
  pid_t tg = lr_tgid_of(e->pid);
  if (!live_layer(t, e, tg > 0 ? tg : e->pid, fd, &st, &ns, &id, NULL)) return 0;
  lr_mnttab_t *m = lr_mnt_by_serial(ns);
  return m && (lr_mnt_eflags_of(m, id) & LR_MF_RDONLY) ? -EROFS : 0;
}

/* ── 别名绑定下的目录 fd 偏好表与当前目录偏好（2026-12-22）────────────────────
   同宿主挂在多个不同深度客体路径时（如安卓终端同时挂 /root/projects/<名> 与 /work），
   反翻译只用它挑选绑定前缀，后缀仍实时取自内核 /proc（rename 安全）。 */
typedef struct {
  pid_t tgid;
  int fd;
  dev_t dev;
  ino_t ino;
  char *guest; /* 规范会话坐标 */
} alias_fd_t;

#define LR_ALIAS_FD_MAX 4096
static alias_fd_t *g_alias_fd;
static size_t g_nalias_fd, g_capalias_fd;

static void alias_fd_free_all(void) {
  for (size_t i = 0; i < g_nalias_fd; i++) free(g_alias_fd[i].guest);
  free(g_alias_fd);
  g_alias_fd = NULL;
  g_nalias_fd = g_capalias_fd = 0;
}

static int alias_fd_any(pid_t tg) {
  for (size_t i = 0; i < g_nalias_fd; i++)
    if (g_alias_fd[i].tgid == tg) return 1;
  return 0;
}

static void alias_fd_drop_tg(pid_t tg) {
  size_t w = 0;
  for (size_t i = 0; i < g_nalias_fd; i++) {
    if (g_alias_fd[i].tgid == tg) {
      free(g_alias_fd[i].guest);
      continue;
    }
    g_alias_fd[w++] = g_alias_fd[i];
  }
  g_nalias_fd = w;
}

static void alias_fd_prune(void) {
  size_t w = 0;
  for (size_t i = 0; i < g_nalias_fd; i++) {
    struct stat st;
    if (live_stat(g_alias_fd[i].tgid, g_alias_fd[i].fd, &st) == 0 &&
        S_ISDIR(st.st_mode) &&
        st.st_dev == g_alias_fd[i].dev &&
        st.st_ino == g_alias_fd[i].ino) {
      g_alias_fd[w++] = g_alias_fd[i];
    } else {
      free(g_alias_fd[i].guest);
    }
  }
  g_nalias_fd = w;
}

static void alias_fd_add(pid_t tgid, int fd, const struct stat *st, const char *guest) {
  if (tgid <= 0 || fd < 0 || !guest || !guest[0]) return;
  for (size_t i = 0; i < g_nalias_fd; i++) {
    if (g_alias_fd[i].tgid == tgid && g_alias_fd[i].fd == fd) {
      char *g = strdup(guest);
      if (!g) return;
      free(g_alias_fd[i].guest);
      g_alias_fd[i] = (alias_fd_t){ tgid, fd, st->st_dev, st->st_ino, g };
      return;
    }
  }
  if (g_nalias_fd >= LR_ALIAS_FD_MAX) {
    alias_fd_prune();
    if (g_nalias_fd >= LR_ALIAS_FD_MAX) {
      free(g_alias_fd[0].guest);
      memmove(&g_alias_fd[0], &g_alias_fd[1], (g_nalias_fd - 1) * sizeof *g_alias_fd);
      g_nalias_fd--;
    }
  }
  if (g_nalias_fd == g_capalias_fd) {
    size_t nc = g_capalias_fd ? g_capalias_fd * 2 : 32;
    if (nc > LR_ALIAS_FD_MAX) nc = LR_ALIAS_FD_MAX;
    alias_fd_t *n = realloc(g_alias_fd, nc * sizeof *n);
    if (!n) return;
    g_alias_fd = n;
    g_capalias_fd = nc;
  }
  char *g = strdup(guest);
  if (!g) return;
  g_alias_fd[g_nalias_fd++] = (alias_fd_t){ tgid, fd, st->st_dev, st->st_ino, g };
}

static const alias_fd_t *alias_fd_find(pid_t tgid, int fd, dev_t dev, ino_t ino) {
  if (tgid <= 0) return NULL;
  const alias_fd_t *same_tg = NULL;
  for (size_t i = 0; i < g_nalias_fd; i++) {
    const alias_fd_t *a = &g_alias_fd[i];
    if (a->tgid != tgid || a->dev != dev || a->ino != ino) continue;
    if (a->fd == fd) return a;
    if (!same_tg) same_tg = a;
  }
  return same_tg;
}

void lr_syscalls_alias_fd_fork(lr_tracee_t *parent, lr_tracee_t *child, int same_group) {
  if (same_group || !g_nalias_fd || !parent || !child) return;
  pid_t ptg = tg_of(parent);
  pid_t ctg = child->pid;
  if (ptg <= 0 || ctg <= 0 || ptg == ctg) return;
  size_t n = g_nalias_fd;
  for (size_t i = 0; i < n && i < g_nalias_fd; i++) {
    if (g_alias_fd[i].tgid != ptg) continue;
    struct stat st = { .st_dev = g_alias_fd[i].dev, .st_ino = g_alias_fd[i].ino };
    int fd = g_alias_fd[i].fd;
    char *g = strdup(g_alias_fd[i].guest);
    if (!g) break;
    alias_fd_add(ctg, fd, &st, g);
    free(g);
  }
}

static char *session_to_view(lr_tracer_t *t, const lr_tracee_t *e, const char *sp) {
  if (!sp || !sp[0]) return NULL;
  const char *root = fs_of(t, e)->root;
  size_t rl = strlen(root);
  if (strcmp(root, "/") == 0) return strdup(sp);
  if (strncmp(sp, root, rl) != 0 || (sp[rl] && sp[rl] != '/')) return NULL;
  return strdup(sp[rl] ? sp + rl : "/");
}

static char *cwd_pref_in_view(lr_tracer_t *t, const lr_tracee_t *e) {
  return (e && e->cwd_guest) ? session_to_view(t, e, e->cwd_guest) : NULL;
}

static char *alias_dir_session(lr_tracer_t *t, const lr_tracee_t *e, int dirfd) {
  if (!e) return NULL;
  if (dirfd == AT_FDCWD) return e->cwd_guest ? strdup(e->cwd_guest) : NULL;
  if (dirfd < 0) return NULL;
  if (!g_nalias_fd && !g_nrec) return NULL;
  struct stat st;
  if (live_stat(e->pid, dirfd, &st) != 0 || !S_ISDIR(st.st_mode)) return NULL;
  pid_t tg = tg_of(e);
  if (g_nalias_fd) {
    const alias_fd_t *a = alias_fd_find(tg, dirfd, st.st_dev, st.st_ino);
    if (a) return strdup(a->guest);
  }
  if (g_nrec) {
    const fdrec_t *r = rec_find(tg, dirfd, st.st_dev, st.st_ino);
    if (r && r->ns == mnt_of(t, e)->serial) return strdup(r->guest);
  }
  return NULL;
}

static char *dir_pref_in_view(lr_tracer_t *t, const lr_tracee_t *e, int dirfd) {
  if (dirfd == AT_FDCWD) return cwd_pref_in_view(t, e);
  char *sp = alias_dir_session(t, e, dirfd);
  if (!sp) return NULL;
  char *vp = session_to_view(t, e, sp);
  free(sp);
  return vp;
}

static void set_cwd_of_group(lr_tracer_t *t, lr_tracee_t *e, const char *session_path) {
  pid_t tg = tg_of(e);
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
    if (q != e && (tg <= 0 || tg_of(q) != tg)) continue;
    free(q->cwd_guest);
    q->cwd_guest = session_path ? strdup(session_path) : NULL;
  }
}

/* /proc/<pid>/fd/<fd>：tracee 的目录 fd（宿主路径）。 */
static char *tracee_dirfd(pid_t pid, int dirfd) {
  if (dirfd == AT_FDCWD) return tracee_cwd(pid);
  if (dirfd < 0) return NULL;
  char link[64];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", pid, dirfd);
  char buf[4096];
  ssize_t n = readlink(link, buf, sizeof buf - 1);
  if (n < 0) return NULL;
  buf[n] = '\0';
  return strdup(buf);
}

/* 账上记着的那个目录描述符（AT_FDCWD = 当前目录）在这个进程眼里的客体路径（malloc）；账上没有 NULL。
   b 是 a bind 出来的：经 b 开的目录，宿主路径跟 a 的一样 —— 只有账记得「是经 b 开的」（只读的是 b 时 mkdirat
   不能漏的 W5）。
   ★ 账**只当候选**：返回之前要拿它现在翻出来的宿主路径跟内核说的那条（bh）逐字对一遍，对不上（目录改名了、
   删掉了、inode 被新目录复用了、记录是别的进程的）就当账上没有 —— 基准目录永远是内核那一条（tests/guest/stalebase.c）。 */
static char *rec_dir_view_checked(lr_tracer_t *t, lr_tracee_t *e, int dirfd, const char *bh) {
  if (!g_nrec) return NULL;
  int fd = dirfd == AT_FDCWD ? LR_REC_CWD : dirfd;
  struct stat st;
  if (fd != LR_REC_CWD && fd < 0) return NULL;
  if (live_stat(e->pid, fd, &st) != 0 || !S_ISDIR(st.st_mode)) return NULL;
  pid_t tg = lr_tgid_of(e->pid);
  const fdrec_t *r = rec_find(tg > 0 ? tg : e->pid, fd, st.st_dev, st.st_ino);
  if (!r || r->ns != mnt_of(t, e)->serial) return NULL; /* 别的命名空间里记的（setns 之前）：不拿 */
  const char *root = fs_of(t, e)->root;
  size_t rl = strlen(root);
  char *cand;
  if (strcmp(root, "/") == 0) cand = strdup(r->guest);
  else if (strncmp(r->guest, root, rl) != 0 || (r->guest[rl] && r->guest[rl] != '/')) return NULL;
  else cand = strdup(r->guest[rl] ? r->guest + rl : "/");
  if (!cand) return NULL;
  char *h = lr_resolve(view_of(t, e), t->io, cand, 0);
  int same = h && strcmp(h, bh) == 0;
  free(h);
  if (!same) {
    free(cand);
    return NULL;
  }
  return cand;
}

/* 目录描述符（AT_FDCWD = 当前目录）在这个进程眼里的客体绝对路径（malloc）。读不出来、落在客体外面
   （chroot 之后留在新根外面的 cwd、外面带进来的描述符）返回 NULL。

   ★ **基准目录一律实时问内核**（/proc/<pid>/cwd、/proc/<pid>/fd/<n>）；账（g_rec、别名 fd 表、cwd_guest）
   只经 `dir_pref_in_view` 拿去在别名绑定里挑前缀，**不当成答案**（2026-12-23）。
   账按 (dev, ino) 记开 / chdir 那一刻的路径，目录改名、删掉、进程退出之后都不改，inode 还会被新目录复用；
   `rec_find` 又会退到别的进程的记录上。照账答过一次（89e9b11）：模拟挂载一开（g_rec_on），继承当前目录的
   子进程（自己没 chdir 过、账上没有它的当前目录）就落到了「改名前的旧名字」或「已经删掉的目录」上 ——
   相对路径 ENOENT，或者写进别的目录（tests/guest/stalebase.c）。实时路径 + 偏好挑前缀：偏好再旧，
   挑出来的绑定也必须同时盖住内核给的那条宿主路径，宿主路径永远是内核那一条。 */
static char *guest_dir_of(lr_tracer_t *t, lr_tracee_t *e, int dirfd) {
  char *bh = tracee_dirfd(e->pid, dirfd);
  if (!bh) return NULL;
  char *rv = rec_dir_view_checked(t, e, dirfd, bh); /* 账说的那一层，且跟内核说的宿主路径对得上才用 */
  if (rv) {
    free(bh);
    return rv;
  }
  int m = 0;
  char *pref = dir_pref_in_view(t, e, dirfd);
  char *bg = lr_host_to_guest_pref(view_of(t, e), bh, pref, &m);
  free(pref);
  free(bh);
  if (!bg || !m || bg[0] != '/') { free(bg); return NULL; }
  return bg;
}

static int dirfd_for_arg(lr_regs_t *r, int argi) {
  unsigned long nr = lr_syscall(r);
  if (argi == 1) {
    if (nr == __NR_inotify_add_watch) return AT_FDCWD; /* 参数 0 是 inotify 的描述符，不是目录 */
    if (nr == __NR_quotactl) return AT_FDCWD;          /* 参数 0 是命令 */
#ifdef __NR_symlink
    if (nr == __NR_symlink) return AT_FDCWD; /* 参数 0 是链接内容 */
#endif
#ifdef __NR_rename
    if (nr == __NR_rename) return AT_FDCWD;
#endif
#ifdef __NR_link
    if (nr == __NR_link) return AT_FDCWD;
#endif
    return (int)lr_arg(r, 0);
  }
  if (argi == 2 && nr == __NR_symlinkat) return (int)lr_arg(r, 1);
  if (argi == 3) return (int)lr_arg(r, 2);
  if (argi == 4 && nr == __NR_fanotify_mark) return (int)lr_arg(r, 3); /* (fanotify_fd, flags, mask, dirfd, path) */
  return AT_FDCWD;
}

/* 把第 argi 个参数当 guest 路径翻译，结果写进 tracee 的 scratch 并改写参数。
   follow = 0 时不追最后一段符号链接（unlink、symlink、lstat 那族）。
   成功返回 0；读不出路径或翻译不了返回 -1（原样放行，让内核报它该报的）。
   翻译好了却没地方写（scratch_oom）也返回 -1，但那条系统调用**不会**原样放行：
   lr_syscall_enter 收尾时把它改成回 ENOMEM —— 没翻译的 guest 路径交给内核，落在宿主上。 */
/* 路径以 / 或 /. 结尾（不算根本身）：POSIX 说最后一段必须是目录（不是就 ENOTDIR），而且符号链接要跟到底。 */
static int ends_dir_only(const char *g) {
  size_t n = strlen(g);
  if (n >= 2 && g[n - 1] == '/') return 1;
  if (n >= 2 && g[n - 1] == '.' && g[n - 2] == '/') return 1;
  return 0;
}

static int xlate_path_ex(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int argi, int follow, int track_l2s) {
  const lr_pathcfg_t *v = view_of(t, e);
  char *g = lr_read_str(e->pid, lr_arg(r, argi));
  if (!g) return -1;
  if (g[0] == '\0') {
    free(g);
    return 0;
  }
  /* 结尾的 / 原来在 lr_resolve 规范化时丢了：`file.txt/` 成了 `file.txt`，shell 里「星号加斜杠」那个 glob
     把普通文件也匹配上、`[ -e file.txt/ ]` 说有。照 POSIX 跟到底、翻完补回一个 /，让内核去判「是不是目录」。 */
  int dir_only = ends_dir_only(g);
  if (dir_only) follow = 1;
  char *h = NULL;
  char *abs_g = NULL;
  int tried_guest = 0; /* 相对路径：是不是真去解了「客体里的那个绝对路径」——
                          解了却 NULL = 翻译失败，fail-closed；没解（基目录本来就在客体外）= 相对透传，照旧 */
  if (g[0] == '/') {
    char *gc = proc_task_collapse(g); /* /proc/<pid>/task/<tid>/ns/… 一样 */
    h = ns_proc_redirect(t, e, gc ? gc : g, follow); /* /proc/<pid>/ns/mnt：我们模拟的那个命名空间的替身 */
    free(gc);
    if (!h) h = lr_resolve(v, t->io, g, !follow);
  } else {
    int dirfd = dirfd_for_arg(r, argi);
    char *base_g = guest_dir_of(t, e, dirfd);
    if (base_g && base_g[0] == '/') {
      tried_guest = 1; /* 这条相对路径的基目录在客体里：下面要把它接成客体绝对路径去解，失败就 fail-closed（不透传给内核） */
      size_t bl = strlen(base_g);
      size_t gl = strlen(g);
      abs_g = malloc(bl + 1 + gl + 1);
      if (abs_g) {
        if (bl == 1 && base_g[0] == '/')
          snprintf(abs_g, bl + 1 + gl + 1, "/%s", g);
        else
          snprintf(abs_g, bl + 1 + gl + 1, "%s/%s", base_g, g);
        h = lr_resolve(v, t->io, abs_g, !follow);
      }
    }
    free(base_g);
    if (!h) {
      free(abs_g);
      free(g);
      /* 基目录在客体里、却没能把它解成宿主路径（内存不足等）：**不把没翻译的相对路径交给内核**（它会拿真 cwd 解、`..` climb 出 rootfs）——
         让这条系统调用失败。基目录本来就在客体外（透传那种）才照旧返回 0。 */
      if (tried_guest) { e->xlate_fail = -ENAMETOOLONG; return -1; }
      return 0;
    }
  }
  /* 绝对路径翻译不出来（walk 返回 NULL：内存不足 / 魔术链接读不出）：**绝不原样放行**——
     leanroot 不 chroot，客体 `/` 就是宿主 `/`，没翻译的绝对路径会落到 rootfs 外面。让它回错，像 scratch_oom 那样。 */
  if (!h) { free(abs_g); free(g); e->xlate_fail = -ENAMETOOLONG; return -1; }
  if (track_l2s && t->cli->link2symlink && follow && lr_in_l2s(v, h)) {
    const char *gabs = abs_g ? abs_g : g;
    char *pre_h = gabs ? lr_resolve_name(v, t->io, gabs, 0) : NULL;
    if (pre_h && !lr_in_l2s(v, pre_h)) {
      free(e->l2s_open_host);
      free(e->l2s_open_target);
      e->l2s_open_host = pre_h;
      e->l2s_open_target = strdup(h);
      if (!e->l2s_open_target) {
        free(e->l2s_open_host);
        e->l2s_open_host = NULL;
      }
    } else {
      free(pre_h);
    }
  }
  free(abs_g);
  if (dir_only) {
    size_t hl = strlen(h);
    if (hl > 0 && h[hl - 1] != '/') {
      char *hs = realloc(h, hl + 2);
      if (!hs) { free(h); free(g); return -1; }
      h = hs;
      h[hl] = '/';
      h[hl + 1] = '\0';
    }
  }
  if (t->verbose >= 3) fprintf(stderr, "[tracer]   xlate %s -> %s\n", g, h);
  free(g);
  size_t need = strlen(h) + 1;
  unsigned long a = lr_tracee_scratch_put(e, h, need);
  if (!a) { free(h); return -1; }
  if (t->verbose >= 3) {
    char *back = lr_read_str(e->pid, a);
    char mp[64];
    snprintf(mp, sizeof mp, "/proc/%d/maps", e->pid);
    FILE *mf = fopen(mp, "r");
    char line[512];
    const char *vma = "?";
    while (mf && fgets(line, sizeof line, mf)) {
      unsigned long s, e2;
      if (sscanf(line, "%lx-%lx", &s, &e2) == 2 && a >= s && a < e2) { vma = line; break; }
    }
    if (mf) fclose(mf);
    fprintf(stderr, "[tracer]   scratch=%lx wrote=%s readback=%s vma=%s", a, h, back ? back : "(null)", vma);
    free(back);
  }
  free(h);
  lr_set_arg(r, argi, a);
  return 0;
}

static int xlate_path(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int argi, int follow) {
  return xlate_path_ex(t, e, r, argi, follow, 0);
}

/* 让这次系统调用不执行、返回 rc。
   x86_64：改 orig_rax 为 -1 在 entry stop 有效（内核 dispatch 重读寄存器直接返回 ENOSYS，
   出口再由 pending_ret 改写为 rc）。
   aarch64：改 syscall 序号为 __NR_getpid（安全无害的只读系统调用，绝不触发安卓 seccomp），
   出口 stop 再由 pending_ret 把 x0（返回值）改写为 rc。
   注：必须用 NT_ARM_SYSTEM_CALL 改 syscall 序号，仅改 regs[8] 内核 dispatch 时不认。
   绝对不能设 -1：安卓的 BPF seccomp 对负数系统调用号报 SECCOMP_RET_TRAP（SIGSYS）。 */
static void noop(pid_t pid, lr_regs_t *r, long rc, long *pending_ret) {
  (void)pid;
#if defined(__aarch64__)
  int scno = __NR_getpid;
  struct iovec iov = { .iov_base = &scno, .iov_len = sizeof(scno) };
  ptrace(PTRACE_SETREGSET, pid, (void *)0x404 /* NT_ARM_SYSTEM_CALL */, &iov);
  lr_set_syscall(r, __NR_getpid);
#elif defined(__x86_64__)
  lr_set_syscall(r, -1);
#else
  lr_set_syscall(r, __NR_getpid);
#endif
  *pending_ret = rc;
}

/* /proc/self/exe 或 /proc/<pid>/exe？（guest 里 /proc 是宿主的，pid 同数） */
static int is_proc_exe_path(const char *p) {
  if (strcmp(p, "/proc/self/exe") == 0 || strcmp(p, "/proc/thread-self/exe") == 0) return 1;
  if (strncmp(p, "/proc/", 6) != 0) return 0;
  const char *q = p + 6;
  if (*q < '1' || *q > '9') return 0;
  while (*q >= '0' && *q <= '9') q++;
  return strcmp(q, "/exe") == 0;
}

/* /proc/<a>/task/<b>/<exe|cmdline|maps|smaps|ns/…> → /proc/<a>/<…>（malloc；不是这样的 NULL）：task 那一层底下这几样跟进程那一层是同一个东西，
   我们替换的那几处原来只认 /proc/<a>/<…> —— task 那一层的露出宿主上 loader 的程序和命令行、宿主的命名空间 */
static char *proc_task_collapse(const char *g) {
  if (!g || strncmp(g, "/proc/", 6) != 0) return NULL;
  const char *a = g + 6, *s1 = strchr(a, '/');
  if (!s1 || strncmp(s1, "/task/", 6) != 0) return NULL;
  const char *b = s1 + 6, *s2 = b;
  while (*s2 >= '0' && *s2 <= '9') s2++;
  if (s2 == b || *s2 != '/') return NULL;
  const char *rest = s2 + 1;
  static const char *const W[] = {"exe", "cmdline", "maps", "smaps", "ns", NULL};
  const size_t k = strcspn(rest, "/");
  int ok = 0;
  for (int i = 0; W[i] && !ok; i++) ok = strlen(W[i]) == k && !strncmp(rest, W[i], k);
  if (!ok) return NULL;
  const size_t la = (size_t)(s1 - a), n = 6 + la + 1 + strlen(rest) + 1;
  char *out = malloc(n);
  if (out) snprintf(out, n, "/proc/%.*s/%s", (int)la, a, rest);
  return out;
}
/* 读到的客体路径 g 要是能折（上面那个）：换成折过的（g 放掉）；put_back：也写回 tracee 的那个参数（后面还有别处从 tracee 里再读它） */
static char *collapse_task_path(lr_tracee_t *e, lr_regs_t *r, int argi, char *g, int put_back) {
  char *c = proc_task_collapse(g);
  if (!c) return g;
  if (put_back) {
    const unsigned long a = lr_tracee_scratch_put(e, c, strlen(c) + 1);
    if (!a) {
      free(c);
      return g;
    }
    lr_set_arg(r, argi, a);
    lr_setregs(e->pid, r);
  }
  free(g);
  return c;
}

/* /proc/<self|thread-self|pid>[/task/<tid>]/fd/<n>？是的话 *out_pid 填号（self/thread-self 用 self），*out_fd 填 n，返回 1。 */
static int parse_proc_fd_link(const char *p, pid_t self, pid_t *out_pid, int *out_fd) {
  if (!p || strncmp(p, "/proc/", 6) != 0) return 0;
  const char *q = p + 6;
  pid_t who = 0;
  if (strncmp(q, "self/", 5) == 0) {
    who = self;
    q += 4;
  } else if (strncmp(q, "thread-self/", 12) == 0) {
    who = self;
    q += 11;
  } else {
    if (*q < '1' || *q > '9') return 0;
    long v = 0;
    while (*q >= '0' && *q <= '9') {
      if (v > (0x7fffffffL - (*q - '0')) / 10) return 0;
      v = v * 10 + (*q++ - '0');
    }
    if (*q != '/' || v <= 0) return 0;
    who = (pid_t)v;
  }
  if (strncmp(q, "/task/", 6) == 0) {
    q += 6;
    if (*q < '1' || *q > '9') return 0;
    while (*q >= '0' && *q <= '9') q++;
    if (*q != '/') return 0;
  }
  if (strncmp(q, "/fd/", 4) != 0) return 0;
  q += 4;
  if (*q < '0' || *q > '9') return 0;
  long fd = 0;
  while (*q >= '0' && *q <= '9') {
    if (fd > (0x7fffffffL - (*q - '0')) / 10) return 0;
    fd = fd * 10 + (*q++ - '0');
  }
  if (*q != '\0') return 0;
  *out_pid = who;
  *out_fd = (int)fd;
  return 1;
}

/* /proc/self/… → self；/proc/<pid>/… → pid；别的 → 0。 */
static pid_t proc_pid_of(const char *p, pid_t self) {
  if (strncmp(p, "/proc/self/", 11) == 0 || strncmp(p, "/proc/thread-self/", 18) == 0) return self;
  if (strncmp(p, "/proc/", 6) != 0) return 0;
  long pid = atol(p + 6);
  return pid > 0 ? (pid_t)pid : 0;
}

/* readlink 的那条在 pid 命名空间里挂的 proc 上：/proc/self、/proc/thread-self 当场答那一层的号（回 1；*out 是长度或者 -errno）；
   /proc/<号>/… 的号换成宿主的（rl_pid 照它找）。rg 是客体给的路径 */
static int pid_readlink(lr_tracer_t *t, lr_tracee_t *e, const char *rg, unsigned long buf, size_t bufsiz, long *out) {
  if (!t->cli->fake_root || !rg || rg[0] != '/') return 0;
  const lr_nsobj_t *pv = proc_view(t, e, rg);
  if (!pv) return 0;
  const char *last = strrchr(rg, '/');
  if (last && (!strcmp(last, "/self") || !strcmp(last, "/thread-self")) && strncmp(rg, "/proc", 5) == 0) {
    char v[48];
    pid_t tg = lr_tgid_of(e->pid) > 0 ? lr_tgid_of(e->pid) : e->pid;
    int n = !strcmp(last, "/self") ? snprintf(v, sizeof v, "%d", lr_pidns_h2v(pv, tg))
                                    : snprintf(v, sizeof v, "%d/task/%d", lr_pidns_h2v(pv, tg), lr_pidns_h2v(pv, e->pid));
    if ((size_t)n > bufsiz) n = (int)bufsiz;
    *out = lr_write_mem(e->pid, buf, v, (size_t)n) == 0 ? n : -EFAULT;
    return 1;
  }
  if (e->rl_pid > 0 && e->rl_pid != e->pid) {
    pid_t h = lr_pidns_v2h(pv, e->rl_pid);
    e->rl_pid = h > 0 ? h : 0;
  }
  return 0;
}

/* /proc/self/cwd 或 /proc/<pid>/cwd？ */
static int is_proc_cwd_path(const char *p) {
  if (strcmp(p, "/proc/self/cwd") == 0 || strcmp(p, "/proc/thread-self/cwd") == 0) return 1;
  if (strncmp(p, "/proc/", 6) != 0) return 0;
  const char *q = p + 6;
  if (*q < '1' || *q > '9') return 0;
  while (*q >= '0' && *q <= '9') q++;
  return strcmp(q, "/cwd") == 0;
}

static char *guest_dir_of(lr_tracer_t *t, lr_tracee_t *e, int dirfd);
static int guest_regular_link(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi);

/* readlink(at) 入口共用逻辑：拦截 -l/cow 链接报 -EINVAL、标记 exe/cwd/fd/<n> 及 pidns 号。已直接 noop 回 1，否则 0。 */
static int readlink_prepare(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, int buf_arg, int bufsiz_arg, long *pending) {
  if (guest_regular_link(t, e, r, dirfd_arg, path_arg)) {
    noop(e->pid, r, -EINVAL, pending);
    return 1;
  }
  char *rg = lr_read_str(e->pid, lr_arg(r, path_arg));
  if (rg) rg = collapse_task_path(e, r, path_arg, rg, 1); /* /proc/<pid>/task/<tid>/exe、ns/… 跟进程那一层一样 */
  if (t->verbose >= 3) fprintf(stderr, "[tracer] readlink%s ENTER path=%s\n", dirfd_arg >= 0 ? "at" : "", rg ? rg : "(unreadable)");
  e->rl_is_exe = rg && is_proc_exe_path(rg);
  e->rl_is_cwd = rg && is_proc_cwd_path(rg);
  e->rl_pid = rg ? proc_pid_of(rg, e->pid) : 0;
  e->rl_fd = -1;
  if (rg) {
    pid_t fp = 0;
    int fnum = -1;
    if (parse_proc_fd_link(rg, e->pid, &fp, &fnum)) {
      e->rl_pid = fp;
      e->rl_fd = fnum;
    } else if (rg[0] != '/') {
      int all_dig = rg[0] >= '0' && rg[0] <= '9';
      for (const char *q = rg; all_dig && *q; q++) if (*q < '0' || *q > '9') all_dig = 0;
      if (all_dig || strncmp(rg, "fd/", 3) == 0) {
        int dirfd = dirfd_arg >= 0 ? (int)lr_arg(r, dirfd_arg) : AT_FDCWD;
        char *bg = guest_dir_of(t, e, dirfd);
        if (bg) {
          size_t bl = strlen(bg), rl = strlen(rg);
          char *full = malloc(bl + 1 + rl + 1);
          if (full) {
            snprintf(full, bl + 1 + rl + 1, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, rg);
            if (parse_proc_fd_link(full, e->pid, &fp, &fnum)) {
              e->rl_pid = fp;
              e->rl_fd = fnum;
            }
            free(full);
          }
          free(bg);
        }
      }
    }
  }
  e->rl_buf = lr_arg(r, buf_arg);
  e->rl_bufsiz = (size_t)lr_arg(r, bufsiz_arg);
  long plr = 0;
  if (pid_readlink(t, e, rg, e->rl_buf, e->rl_bufsiz, &plr)) {
    free(rg);
    noop(e->pid, r, plr, pending);
    return 1;
  }
  free(rg);
  return 0;
}

/* open/stat 族入口：path 是 /proc/self/exe（或某个 tracee 的 /proc/<pid>/exe）时，
   把 path 换成那个 tracee 的 guest_exe 宿主路径。内核把 exe 链接指向 loader，
   stat/open 它会拿到 loader 的 inode —— uutils coreutils 靠 inode 认自己是谁，
   必须在这里换成 guest 程序。改好返回 1（path 已是宿主路径，跳过 xlate）。 */
static char *open_canon_guest(lr_tracer_t *t, lr_tracee_t *e, long dirfd, const char *raw, const char *pre_canon);

static int xlate_proc_exe_path(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, const char *pre_canon) {
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) {
    free(raw);
    return 0;
  }
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  if (strcmp(last, "exe") != 0) {
    free(raw);
    return 0;
  }
  char *g = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!g) return 0;
  char *gc = proc_task_collapse(g); /* Normalize /proc/<pid>/task/<tid>/exe to /proc/<pid>/exe */
  if (gc) {
    free(g);
    g = gc;
  }
  const char *exe = NULL;
  if (is_proc_exe_path(g)) {
    if (strcmp(g, "/proc/self/exe") == 0 || strcmp(g, "/proc/thread-self/exe") == 0) {
      exe = e->guest_exe;
    } else {
      char pidbuf[32];
      const char *p = g + 6;
      const char *slash = strchr(p, '/');
      size_t plen = slash ? (size_t)(slash - p) : 0;
      if (plen > 0 && plen < sizeof(pidbuf)) {
        memcpy(pidbuf, p, plen);
        pidbuf[plen] = '\0';
        const lr_nsobj_t *pv = t->cli->fake_root ? proc_view(t, e, g) : NULL;
        pid_t h = proc_num_host(pv, e, pidbuf);
        if (h > 0) {
          lr_tracee_t *who = lr_tracee_find(&t->tracees, h);
          exe = who ? who->guest_exe : NULL;
        }
      }
    }
  }
  free(g);
  if (!exe) return 0;
  unsigned long a = lr_tracee_scratch_put(e, exe, strlen(exe) + 1);
  if (!a) return 0;
  lr_set_arg(r, path_arg, a);
  if (t->verbose >= 3) fprintf(stderr, "[tracer]   proc-exe xlate -> %s\n", exe);
  return 1;
}

/* ── execve 改写 ────────────────────────────────────────────────────── */

/* ── #!（内核的 binfmt_script）──────────────────────────────────────────
   一行 #! 怎么解（256 个字节、行尾空白、一个参数、哪些情况 ENOEXEC / EACCES）在宿主中立共用的 creds.c（lr_binfmt_line —— 其他宿主的
   proc.c 用的是同一份）；这里是leanroot「一层层开解释器、数层数、拼 argv」那一半。 */

/* 把 guest 路径翻译成宿主路径；失败返回 NULL。gpath 以 '/' 开头。
   用 lr_resolve_name 停在 l2s/cow 链接本身上，避免 guest_exe 报进 l2s 仓库路径。 */
static char *resolve_abs(lr_tracer_t *t, lr_tracee_t *e, const char *gpath) {
  return lr_resolve_name(view_of(t, e), t->io, gpath, 0);
}

/* 内核 open_exec 的那几条：开得了（ENOENT / ENOTDIR / ELOOP / ENAMETOOLONG 照报，别的 EACCES）、是普通文件、有执行位。
   成功返回描述符（读文件头用），失败 -errno。
   带 O_NONBLOCK 开：要执行的是一个带执行位的 FIFO（`mkfifo -m 755`）时，不带它的 open 一直等写的那一头 ——
   **tracer 自己**堵在这儿，整个会话停住，SIGTERM 也收不掉（tracer 忽略它）。原来就是这样（先 open 再看类型）。内核是 EACCES */
static int binfmt_open(const char *host) {
  int fd = open(host, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) {
    int er = errno;
    return er == ENOENT || er == ENOTDIR || er == ELOOP || er == ENAMETOOLONG ? -er : -EACCES;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || !(st.st_mode & 0111)) {
    close(fd);
    return -EACCES;
  }
  return fd;
}

/* #! 行上的解释器 → 宿主路径。相对的从当前目录算（内核就是这样 —— open_exec 拿的是那一行的原样）：客体里的从这个进程的 cwd，
   首启的从 -w。算不出当前目录（chroot 之后留在新根外面）就当不在。noexec 的一层上 EACCES。 */
static long binfmt_interp(lr_tracer_t *t, lr_tracee_t *e, const char *interp, char **host) {
  *host = NULL;
  char *abs = NULL;
  if (interp[0] == '/') {
    abs = strdup(interp);
  } else {
    char *cwd = e ? guest_dir_of(t, e, AT_FDCWD) : strdup(t->cli->cwd ? t->cli->cwd : "/");
    if (!cwd) return -ENOENT;
    size_t n = strlen(cwd) + strlen(interp) + 3;
    abs = malloc(n);
    if (abs) snprintf(abs, n, "%s%s/%s", cwd[0] == '/' ? "" : "/", strcmp(cwd, "/") == 0 ? "" : cwd, interp);
    free(cwd);
  }
  if (!abs) return -ENOMEM;
  if ((mnt_of(t, e)->enforce & LR_MF_NOEXEC) && (mflags_of_guest(t, e, AT_FDCWD, abs, 1, NULL) & LR_MF_NOEXEC)) {
    free(abs);
    return -EACCES;
  }
  *host = resolve_abs(t, e, abs);
  free(abs);
  return *host ? 0 : -ENOENT;
}

void lr_binfmt_free(lr_binfmt_t *b) {
  if (!b) return;
  free(b->host);
  free(b->guest);
  if (b->argv) for (size_t i = 0; i < b->argc; i++) free(b->argv[i]);
  free(b->argv);
  memset(b, 0, sizeof *b);
}

/* 先后次序跟内核一样：开这个文件（上面那几条）→ 数层数（第 6 层脚本 ELOOP）→ 读 #! 行 → 开解释器 → 下一层。
   所以第 5 层脚本的解释器不在报的是 ENOENT，不是 ELOOP。最后落到的不是 ELF 也不是 #! → ENOEXEC。
   argv：每一层把 argv[0] 换成 [解释器（#! 行上原样写的）, (参数), 这一层的路径] —— 最外层的路径是调用方给的 gpath，
   里面几层的是上一层 #! 行上写的那个（内核的 bprm->interp）。 */
long lr_exec_binfmt(lr_tracer_t *t, lr_tracee_t *e, const char *host, const char *gpath, lr_binfmt_t *out) {
  memset(out, 0, sizeof *out);
  char *lv_interp[LR_BINFMT_MAX_SCRIPTS + 1], *lv_arg[LR_BINFMT_MAX_SCRIPTS + 1];
  size_t nlv = 0;
  long rc = 0;
  char *cur = strdup(host);
  if (!cur) return -ENOMEM;
  int fd = binfmt_open(cur);
  if (fd < 0) { free(cur); return fd; }
  for (int depth = 0;; depth++) {
    if (depth > LR_BINFMT_MAX_SCRIPTS) { rc = -ELOOP; break; }
    unsigned char buf[LR_BINPRM_BUF];
    memset(buf, 0, sizeof buf);
    ssize_t n = pread(fd, buf, sizeof buf, 0);
    close(fd);
    fd = -1;
    if (n < 0) { rc = -EIO; break; }
    char *interp = NULL, *arg = NULL;
    int s = lr_binfmt_line(buf, &interp, &arg);
    if (s < 0) { rc = s; break; }
    if (s == 0) {
      int foreign = 0;
      if (lr_elf_probe_header(buf, (size_t)n, NULL, &foreign) != 0) {
        rc = -ENOEXEC;
      } else if (foreign) {
        if (!t->qemu_host) rc = -ENOEXEC;
        else out->foreign_elf = 1;
      }
      break;
    }
    lv_interp[nlv] = interp;
    lv_arg[nlv] = arg;
    nlv++;
    char *ih = NULL;
    rc = binfmt_interp(t, e, interp, &ih);
    if (rc) break;
    free(cur);
    cur = ih;
    fd = binfmt_open(cur);
    if (fd < 0) { rc = fd; break; }
  }
  if (fd >= 0) close(fd);
  if (rc == 0 && nlv > 0) {
    size_t cnt = 1;
    for (size_t i = 0; i < nlv; i++) cnt += (lv_arg[i] ? 1 : 0) + 1;
    out->argv = calloc(cnt + 1, sizeof(char *));
    out->guest = strdup(lv_interp[nlv - 1]);
    if (!out->argv || !out->guest) {
      rc = -ENOMEM;
    } else {
      size_t k = 0;
      out->argv[k++] = strdup(lv_interp[nlv - 1]);
      for (size_t i = nlv; i-- > 0;) {
        if (lv_arg[i]) out->argv[k++] = strdup(lv_arg[i]);
        out->argv[k++] = strdup(i == 0 ? gpath : lv_interp[i - 1]);
      }
      out->argc = k;
      for (size_t i = 0; i < k; i++) if (!out->argv[i]) rc = -ENOMEM;
    }
  }
  for (size_t i = 0; i < nlv; i++) { free(lv_interp[i]); free(lv_arg[i]); }
  if (rc == 0) {
    out->host = cur;
  } else {
    free(cur);
    lr_binfmt_free(out);
  }
  return rc;
}

static char *tracee_cwd(pid_t pid);
static char *interp_of(lr_tracer_t *t, lr_tracee_t *e, const char *host_prog); /* 定义在 mount 那一族旁边 */

static void free_strv(char **v) {
  if (!v) return;
  for (char **p = v; *p; p++) free(*p);
  free(v);
}

/* execve / execveat 的改写。is_at：参数形状是 execveat(dirfd, path, argv, envp, flags)。 */
static int own_lookup(const char *host, int follow, const struct stat *st, lr_owner_t *o); /* 文件的属主那一段（下面） */
static lr_tracer_t *g_own_t;        /* 这一停是谁（own_proc 用） */
static const lr_tracee_t *g_own_e;
static const lr_nsobj_t *g_ipc_view; /* System V 记下的号照它翻（ipcperm.h 的 lr_ipc_pid_view） */
static int32_t ipc_view_h2v(int32_t h) { return lr_pidns_h2v(g_ipc_view, (pid_t)h); }
static char *path_dir_pref_cb(pid_t pid, int fd) {
  if (!g_own_t || pid <= 0) return NULL;
  const lr_tracee_t *who = (g_own_e && g_own_e->pid == pid) ? g_own_e : lr_tracee_find(&g_own_t->tracees, pid);
  if (!who) return NULL;
  const lr_tracee_t *viewer = g_own_e ? g_own_e : who;
  char *sp = alias_dir_session(g_own_t, who, fd < 0 ? AT_FDCWD : fd);
  if (!sp) return NULL;
  char *vp = session_to_view(g_own_t, viewer, sp);
  free(sp);
  return vp;
}
static void own_set_current(lr_tracer_t *t, const lr_tracee_t *e) {
  g_own_t = t, g_own_e = e;
  g_ipc_view = e && t->cli->fake_root ? e->pidns : NULL;
  lr_ipc_pid_view = g_ipc_view ? ipc_view_h2v : NULL;
  lr_path_dir_pref = t ? path_dir_pref_cb : NULL;
}
void lr_syscalls_set_current(lr_tracer_t *t, const lr_tracee_t *e) { own_set_current(t, e); }
typedef struct {
  const lr_pathcfg_t *view;
  pid_t tgid;
} exec_l2s_ctx_t;

static const char *exec_l2s_alias_cb(void *ctx, int fd, const char *resolved_host_path) {
  exec_l2s_ctx_t *lc = (exec_l2s_ctx_t *)ctx;
  char norm[4096];
  if (!in_l2s_norm(lc->view, resolved_host_path, norm, sizeof norm)) return NULL;
  return l2s_fd_lookup(lc->view, lc->tgid, fd, resolved_host_path);
}

static void do_execve(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int is_at, long *pending_ret) {
  int argi = is_at ? 1 : 0;
  char *gpath = lr_read_str(e->pid, lr_arg(r, argi));
  /* execveat(dirfd, path, argv, envp, flags) per execveat(2) and fexecve(3):
       · empty path + AT_EMPTY_PATH: lower to /proc/self/fd/<dirfd> via lr_procfd_self_path
         and resolve via lr_procfd_resolve_exec below;
       · 相对路径 + dirfd 不是 AT_FDCWD：从那个目录算，不是从当前目录；
       · AT_SYMLINK_NOFOLLOW：最后一段是符号链接就 ELOOP。 */
  const int at_flags = is_at ? (int)lr_arg(r, 4) : 0;
  const int at_dirfd = is_at ? (int)lr_arg(r, 0) : AT_FDCWD;
  if (is_at && gpath && !gpath[0] && (at_flags & AT_EMPTY_PATH) && at_dirfd >= 0) {
    char *fdp = lr_procfd_self_path(at_dirfd);
    if (fdp) {
      free(gpath);
      gpath = fdp;
    }
  }
  if (!gpath || !gpath[0]) {
    noop(e->pid, r, -ENOENT, pending_ret);
    free(gpath);
    return;
  }

  /* loader 自己 exec 自己那一次放行 —— 要在 resolve **之前**比：
     loader 路径是宿主路径，resolve 会给它加 rootfs 前缀。 */
  if (t->loader_path && (strcmp(gpath, t->loader_path) == 0 ||
                         (t->comm_dir && !strncmp(gpath, t->comm_dir, strlen(t->comm_dir)) && gpath[strlen(t->comm_dir)] == '/'))) {
    free(gpath);
    return;
  }

  /* execve("/proc/self/exe")（或者某个 tracee 的 /proc/<pid>/exe）：「把自己再跑一遍」—— busybox 的 applet、Go / Rust 写的工具、
     容器那一类程序常这么干。内核眼里那个链接指的是 loader（每个 guest 程序都是 loader 铺起来的），原样交下去就成了让 loader 去开
     「/proc/self/exe」：开到的是它自己，报「cannot open program」（2026-11-19 实测；open / stat / readlink 早就换成 guest 程序了，
     就差 execve）。换成那个程序在客体里的路径，走下面平常的路 */
  {
    char *gc = proc_task_collapse(gpath); /* /proc/<pid>/task/<tid>/exe 一样 */
    if (gc) free(gpath), gpath = gc;
  }
  if (is_proc_exe_path(gpath)) {
    pid_t wp = proc_pid_of(gpath, e->pid);
    lr_tracee_t *who = wp == e->pid ? e : lr_tracee_find(&t->tracees, wp);
    char *ge = who && who->guest_exe ? lr_host_to_guest(view_of(t, e), who->guest_exe) : NULL;
    if (ge) {
      free(gpath);
      gpath = ge;
    }
  }

  char *abs_gpath = NULL;
  char *hcwd = NULL;
  int base_in_guest = 1;
  if (gpath[0] == '/') {
    abs_gpath = strdup(gpath);
  } else {
    hcwd = tracee_dirfd(e->pid, at_dirfd); /* AT_FDCWD 就是当前目录 */
    char *pref = dir_pref_in_view(t, e, at_dirfd);
    char *gcwd = hcwd ? lr_host_to_guest_pref(view_of(t, e), hcwd, pref, &base_in_guest) : NULL;
    free(pref);
    if (gcwd) {
      size_t gn = strlen(gcwd) + 1 + strlen(gpath) + 1;
      abs_gpath = malloc(gn);
      if (abs_gpath)
        snprintf(abs_gpath, gn, "%s/%s", strcmp(gcwd, "/") == 0 ? "" : gcwd, gpath);
      free(gcwd);
    }
  }
  if (abs_gpath && (at_flags & 0x100 /* AT_SYMLINK_NOFOLLOW */)) {
    char *lh = lr_resolve_name(view_of(t, e), t->io, abs_gpath, 1);
    struct stat lst;
    int is_link = lh && lstat(lh, &lst) == 0 && S_ISLNK(lst.st_mode);
    if (is_link && t->cli->link2symlink) {
      char tgt[4096];
      uint64_t n;
      if (lr_l2s_lookup(&t->l2s, lh, tgt, sizeof tgt, &n) || lr_cow_link_of(&t->cow, lh, tgt, sizeof tgt))
        is_link = 0;
    }
    free(lh);
    if (is_link) {
      noop(e->pid, r, -ELOOP, pending_ret);
      free(abs_gpath); free(hcwd); free(gpath);
      return;
    }
  }

  /* 落在 noexec 的一层上（mount -o noexec、remount,noexec）：照内核 EACCES */
  if (abs_gpath && (mnt_of(t, e)->enforce & LR_MF_NOEXEC) &&
      (mflags_of_guest(t, e, AT_FDCWD, abs_gpath, !(at_flags & 0x100), NULL) & LR_MF_NOEXEC)) {
    noop(e->pid, r, -EACCES, pending_ret);
    free(abs_gpath); free(hcwd); free(gpath);
    return;
  }
  char *hpath = abs_gpath ? resolve_abs(t, e, abs_gpath) : NULL;
  /* 相对于一个目录描述符执行的脚本：交给解释器的得是它找得到的路径（内核给的是 /dev/fd/N/名字；这里给客体的绝对路径） */
  if (is_at && at_dirfd != AT_FDCWD && gpath[0] != '/' && abs_gpath) {
    free(gpath);
    gpath = abs_gpath;
    abs_gpath = NULL;
  }
  free(abs_gpath);
  /* Resolve procfs fd references (fexecve(3) / execveat(2)) via clean-room procfd module. */
  if (hpath) {
    exec_l2s_ctx_t lctx = { view_of(t, e), tg_of(e) };
    char *fdh = lr_procfd_resolve_exec(hpath, e->pid, lr_tgid_of(e->pid),
                                       t->cli->link2symlink ? exec_l2s_alias_cb : NULL,
                                       &lctx);
    if (fdh) {
      free(hpath);
      hpath = fdh;
    }
  }

  struct stat st;
  /* 退路「宿主上的目录 + 原样的相对路径」只给起点在客体外面的那种（chroot 之后留在新根外面的 cwd）：起点在客体里的，
     上面照客体语义解不出来就是没有 —— 原来一律退到这里，`execve("../../<rootfs 外面>/…")` 由内核照宿主去解 ".." */
  if ((!hpath || stat(hpath, &st) != 0) && hcwd && !base_in_guest) {
    size_t fn = strlen(hcwd) + 1 + strlen(gpath) + 1;
    char *fb = malloc(fn);
    if (fb) {
      snprintf(fb, fn, "%s/%s", hcwd, gpath);
      if (stat(fb, &st) == 0) {
        free(hpath);
        hpath = fb;
      } else {
        free(fb);
      }
    }
  }
  free(hcwd);
  if (!hpath) {
    noop(e->pid, r, -ENOENT, pending_ret);
    free(gpath);
    return;
  }

  /* #!：解释器在 tracer 这边展开（lr_exec_binfmt，首启那个程序也走它），loader 只管 ELF。
     存不存在、是不是普通文件、有没有执行位、套了几层、最后是不是 ELF，都在那里照内核的次序判。 */
  lr_binfmt_t bf;
  long brc = lr_exec_binfmt(t, e, hpath, gpath, &bf);
  if (brc) {
    noop(e->pid, r, brc, pending_ret);
    free(hpath);
    free(gpath);
    return;
  }
  const char *prog = bf.host;                       /* 真去跑的那一个（#! 脚本的是最里面那层解释器） */
  const char *gprog = bf.guest ? bf.guest : gpath;  /* 它的客体名字 */

  size_t argc = 0, envc = 0;
  char **oargv = lr_read_strv(e->pid, lr_arg(r, is_at ? 2 : 1), &argc);
  char **oenvp = lr_read_strv(e->pid, lr_arg(r, is_at ? 3 : 2), &envc);
  if (!oargv) {
    noop(e->pid, r, -EFAULT, pending_ret);
    free(hpath); free(gpath); lr_binfmt_free(&bf); free_strv(oenvp); return;
  }

  /* Build argv for loader: native ELFs run directly, foreign ELFs run via emulator. */
  char *gargv0 = bf.argv ? bf.argv[0] : (oargv[0] ? oargv[0] : gpath);
  size_t nargv_count = (bf.foreign_elf ? (t->qemu_argc + 2 + (t->qemu_is_qemu ? 2 : 0) + 1) : 3) +
                       (bf.argv ? bf.argc - 1 : 0) + (argc > 1 ? argc - 1 : 0);
  char **nargv = calloc(nargv_count + 1, sizeof(char *));
  if (!nargv) {
    noop(e->pid, r, -ENOMEM, pending_ret);
    goto out_free;
  }
  size_t k = 0;
  if (bf.foreign_elf) {
    nargv[k++] = t->qemu_argv[0];
    nargv[k++] = t->loader_path;
    nargv[k++] = t->qemu_host;
    for (size_t i = 1; i < t->qemu_argc; i++) nargv[k++] = t->qemu_argv[i];
    if (t->qemu_is_qemu) {
      nargv[k++] = (char *)"-0";
      nargv[k++] = gargv0;
    }
    nargv[k++] = (char *)gprog;
  } else {
    nargv[k++] = gargv0;
    nargv[k++] = t->loader_path;
    nargv[k++] = bf.host;
  }
  for (size_t i = 1; i < bf.argc; i++) nargv[k++] = bf.argv[i]; /* (参数)、脚本客体路径：解释器在 guest 里 open 它，传 guest 路径 */
  for (size_t i = 1; i < argc; i++) nargv[k++] = oargv[i];       /* argv[0] 已经换掉了 */
  /* 文件能力：真去跑的那一个（#! 脚本的是解释器）带着 security.capability、又不在 nosuid 的一层上 —— 要的给不全、
     又带 effective 的照内核 EPERM；算得上的留给 exec 成了那一停（tracer.c 的 lr_creds_exec） */
  e->exec_fc_set = 0;
  e->exec_mode = 0;
  e->exec_has_owner = e->exec_nosuid = 0;
  if (t->cli->fake_root) { /* setuid / setgid：真去跑的那一个（#! 脚本的是解释器 —— 脚本自己的 setuid 位内核不认） */
    struct stat pst;
    if (stat(prog, &pst) == 0) {
      e->exec_mode = (uint32_t)pst.st_mode;
      e->exec_has_owner = own_lookup(prog, 1, &pst, &e->exec_owner);
      e->exec_nosuid = gprog[0] == '/' && (mflags_of_guest(t, e, AT_FDCWD, gprog, 1, NULL) & LR_MF_NOSUID) != 0;
    }
  }
  if (t->cli->fake_root) {
    unsigned char raw[32];
    ssize_t fn = getxattr(prog, LR_XATTR_MAPPED "security.capability", raw, sizeof raw);
    lr_fcaps_t fc;
    if (fn > 0 && !(gprog[0] == '/' && (mflags_of_guest(t, e, AT_FDCWD, gprog, 1, NULL) & LR_MF_NOSUID)) &&
        lr_fcaps_for_exec(&e->cred, raw, (size_t)fn, &fc)) {
      lr_creds_t dry;
      memset(&dry, 0, sizeof dry);
      long erc = 0;
      if (lr_creds_copy(&dry, &e->cred) == 0) {
        lr_creds_exec_setid(&dry, e->exec_has_owner ? &e->exec_owner : NULL, e->exec_mode, e->exec_nosuid);
        erc = lr_creds_exec(&dry, &fc, NULL);
      }
      lr_creds_free(&dry);
      if (erc) {
        noop(e->pid, r, erc, pending_ret);
        goto out_free;
      }
      e->exec_fc = fc;
      e->exec_fc_set = 1;
    }
  }

  /* New envp: strip internal LEANROOT_*, _LEANROOT_*, and PROOT_* vars, then append loader config. */
  size_t nenv = 0;
  for (size_t i = 0; i < envc; i++) {
    if (lr_is_internal_env(oenvp[i])) continue;
    nenv++;
  }
  /* loader 的配置；chroot 过的进程换掉 _LEANROOT_INTERP（照这个程序的 PT_INTERP 在它的根里找） */
  const char *conf[10];
  size_t conf_len[10];
  size_t nconf = t->nconf;
  for (size_t i = 0; i < nconf; i++) { conf[i] = t->conf_env[i]; conf_len[i] = t->conf_len[i]; }
  char *ov_interp = NULL;
  /* 给 loader 铺 auxv 用的两样（loader.c）：guest 眼里是照哪条路径执行的（AT_EXECFN）、这条线程的假身份（AT_UID 那四个） */
  char idbuf[96];
  char *execfn_env = NULL;
  {
    const char *ov_interp_src = NULL;
    char *ih2 = NULL;
    if (bf.foreign_elf && t->qemu_interp) {
      ov_interp_src = t->qemu_interp;
    } else if (view_of(t, e) != &t->cfg) {
      ih2 = interp_of(t, e, prog);
      ov_interp_src = ih2;
    }
    if (ov_interp_src) {
      size_t n = strlen(ov_interp_src) + 20;
      ov_interp = malloc(n);
      if (ov_interp) {
        snprintf(ov_interp, n, "_LEANROOT_INTERP=%s", ov_interp_src);
        size_t i = 0;
        while (i < nconf && strncmp(conf[i], "_LEANROOT_INTERP=", 17) != 0) i++;
        if (i == nconf && nconf < 8) nconf++;
        else if (i == nconf) i = nconf + 1; /* 放不下：不覆盖别的 */
        if (i < nconf) { conf[i] = ov_interp; conf_len[i] = strlen(ov_interp); }
      }
    }
    free(ih2);
  }
  if (t->cli->fake_root) { /* AT_UID / AT_EUID / AT_GID / AT_EGID 照 exec 之后的身份、AT_SECURE 照内核那几条（setuid / 文件能力提了权） */
    lr_creds_t dry;
    memset(&dry, 0, sizeof dry);
    int sec = 0, csec = 0;
    if (lr_creds_copy(&dry, &e->cred) == 0) {
      sec = lr_creds_exec_setid(&dry, e->exec_has_owner ? &e->exec_owner : NULL, e->exec_mode, e->exec_nosuid);
      lr_creds_exec(&dry, e->exec_fc_set ? &e->exec_fc : NULL, &csec);
    }
    snprintf(idbuf, sizeof idbuf, "_LEANROOT_IDS=%u:%u:%u:%u:%d", lr_creds_show(&dry, LR_UNS_UID, dry.uid.r), lr_creds_show(&dry, LR_UNS_UID, dry.uid.e),
             lr_creds_show(&dry, LR_UNS_GID, dry.gid.r), lr_creds_show(&dry, LR_UNS_GID, dry.gid.e), sec || csec);
    lr_creds_free(&dry);
    conf[nconf] = idbuf;
    conf_len[nconf] = strlen(idbuf);
    nconf++;
  }
  {
    size_t n = strlen(gpath) + 20;
    execfn_env = malloc(n);
    if (execfn_env) {
      snprintf(execfn_env, n, "_LEANROOT_EXECFN=%s", gpath);
      conf[nconf] = execfn_env;
      conf_len[nconf] = strlen(execfn_env);
      nconf++;
    }
  }
  size_t nenv_new = nenv + nconf;

  /* 写进 scratch：字符串 → 指针数组（地址单独记，不借 nargv 数组） */
  size_t strbytes = 0;
  char xbuf[PATH_MAX];
  const char *xpath = lr_tracer_exec_path(t, gpath, xbuf, sizeof xbuf); /* 真去 exec 的：跟程序同名、指着 loader 的符号链接（进程名从 exec 那一刻起就对） */
  strbytes += strlen(xpath) + 1; /* str_at 单独放的 exec 路径 */
  for (size_t i = 0; i < nargv_count; i++) strbytes += strlen(nargv[i]) + 1;
  for (size_t i = 0; i < envc; i++) {
    if (lr_is_internal_env(oenvp[i])) continue;
    strbytes += strlen(oenvp[i]) + 1;
  }
  for (size_t i = 0; i < nconf; i++) strbytes += conf_len[i] + 1;
  strbytes = (strbytes + 15) & ~(size_t)15;
  size_t arrbytes = (nargv_count + 1 + nenv_new + 1) * sizeof(unsigned long);
  size_t total = strbytes + arrbytes + 16;
  unsigned long *argv_addrs = malloc(nargv_count * sizeof(unsigned long));
  unsigned long *env_addrs = malloc((nenv_new + 1) * sizeof(unsigned long));
  if (!argv_addrs || !env_addrs) {
    free(argv_addrs);
    free(env_addrs);
    free(ov_interp);
    free(execfn_env);
    goto out_free;
  }

  {
    unsigned long base = lr_tracee_scratch(e, total);
    if (!base) goto bad_write;
    unsigned long str_at = base; /* 第一个字符串就是 loader 路径（nargv[0]） */
    unsigned long argv_at = base + strbytes;
    unsigned long envp_at = argv_at + (nargv_count + 1) * sizeof(unsigned long);

    char *blob = malloc(total);
    if (!blob) goto bad_write;
    memset(blob, 0, total);

    size_t cur = 0;
    size_t ll = strlen(xpath) + 1;
    memcpy(blob + cur, xpath, ll);
    cur += ll;

    for (size_t i = 0; i < nargv_count; i++) {
      size_t l = strlen(nargv[i]) + 1;
      argv_addrs[i] = base + cur;
      memcpy(blob + cur, nargv[i], l);
      cur += l;
    }

    size_t ne = 0;
    for (size_t i = 0; i < envc; i++) {
      if (lr_is_internal_env(oenvp[i])) continue;
      size_t l = strlen(oenvp[i]) + 1;
      env_addrs[ne++] = base + cur;
      memcpy(blob + cur, oenvp[i], l);
      cur += l;
    }
    for (size_t i = 0; i < nconf; i++) {
      size_t l = conf_len[i] + 1;
      env_addrs[ne++] = base + cur;
      memcpy(blob + cur, conf[i], l);
      cur += l;
    }
    env_addrs[ne] = 0;

    /* 铺指针数组到 blob */
    size_t argv_off = strbytes;
    memcpy(blob + argv_off, argv_addrs, nargv_count * sizeof(unsigned long));
    *(unsigned long *)(blob + argv_off + nargv_count * sizeof(unsigned long)) = 0;

    size_t envp_off = argv_off + (nargv_count + 1) * sizeof(unsigned long);
    memcpy(blob + envp_off, env_addrs, (ne + 1) * sizeof(unsigned long));

    size_t write_sz = envp_off + (ne + 1) * sizeof(unsigned long);
    int w_ok = (lr_write_mem(e->pid, base, blob, write_sz) == 0);
    free(blob);
    if (!w_ok) goto bad_write;

    /* 内核 exec 的是 loader（str_at = nargv[0]），argv/envp 换成新的 */
    lr_set_arg(r, argi, str_at);
    lr_set_arg(r, is_at ? 2 : 1, argv_at);
    lr_set_arg(r, is_at ? 3 : 2, envp_at);
    if (is_at) lr_set_arg(r, 4, 0); /* flags 是说 guest 那条路径的；现在交给内核的是 loader 的绝对路径 */
  }
  if (t->verbose >= 3) {
    fprintf(stderr, "[tracer] execve %s -> %s\n", gpath, hpath);
    for (size_t i = 0; i < nargv_count; i++) fprintf(stderr, "[tracer]   argv[%zu] = %s\n", i, nargv[i]);
  }
  /* 记住这个 tracee 现在跑的 guest 程序（/proc/self/exe 要报它，见 readlink 出口） */
  free(e->guest_exe);
  e->guest_exe = strdup(prog);
  /* Record original guest argv (excluding loader and emulator wrapper arguments). */
  {
    size_t cl = strlen(gargv0) + 1;
    for (size_t i = 1; i < bf.argc; i++) cl += strlen(bf.argv[i]) + 1;
    for (size_t i = 1; i < argc; i++) cl += strlen(oargv[i]) + 1;
    char *gc = malloc(cl ? cl : 1);
    if (gc) {
      char *q = gc;
      size_t l = strlen(gargv0) + 1;
      memcpy(q, gargv0, l);
      q += l;
      for (size_t i = 1; i < bf.argc; i++) {
        l = strlen(bf.argv[i]) + 1;
        memcpy(q, bf.argv[i], l);
        q += l;
      }
      for (size_t i = 1; i < argc; i++) {
        l = strlen(oargv[i]) + 1;
        memcpy(q, oargv[i], l);
        q += l;
      }
      if (q == gc) *q++ = '\0';
      free(e->guest_cmdline);
      e->guest_cmdline = gc;
      e->guest_cmdline_len = (size_t)(q - gc);
    }
  }
  free(argv_addrs);
  free(env_addrs);
  free(ov_interp);
  free(execfn_env);
  free_strv(oargv);
  free_strv(oenvp);
  free(nargv);
  lr_binfmt_free(&bf);
  free(hpath);
  free(gpath);
  return;

bad_write:
  noop(e->pid, r, -ENOMEM, pending_ret);
  free(argv_addrs);
  free(env_addrs);
  free(ov_interp);
  free(execfn_env);
out_free:
  free(nargv); /* 只 free 指针数组：元素指向 bf / oargv / loader_path 里的东西，归各自的 owner */
  lr_binfmt_free(&bf);
  free_strv(oargv);
  free_strv(oenvp);
  free(hpath);
  free(gpath);
}

/* ── /proc/stat、/proc/uptime 合成 ──────────────────────────────────── */

static void proc_read_stat(lr_tracer_t *t, unsigned long long *user, unsigned long long *sys,
                           int *procs, int *running) {
  (void)t;
  *user = *sys = 0;
  *procs = *running = 0;
  DIR *d = opendir("/proc");
  if (!d) return;
  struct dirent *de;
  while ((de = readdir(d))) {
    char *end;
    long pid = strtol(de->d_name, &end, 10);
    if (*end || pid <= 0) continue;
    (*procs)++;
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) continue;
    char line[1024];
    if (fgets(line, sizeof line, f)) {
      /* comm 可以带空格：从最后一个 ')' 往后读 state 和 utime/stime */
      char *st = strrchr(line, ')');
      if (st) {
        char state;
        unsigned long long u = 0, s = 0;
        /* state 之后：ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime */
        if (sscanf(st + 2, "%c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu", &state, &u, &s) == 3) {
          *user += u;
          *sys += s;
          if (state == 'R') (*running)++;
        }
      }
    }
    fclose(f);
  }
  closedir(d);
}

char *lr_procstat_synthesize(lr_tracer_t *t, const char *guest) {
  unsigned long long user = 0, sys = 0;
  int procs = 0, running = 0;
  proc_read_stat(t, &user, &sys, &procs, &running);
  struct sysinfo si;
  if (sysinfo(&si) != 0) return NULL;
  long hz = sysconf(_SC_CLK_TCK);
  if (hz <= 0) hz = 100;
  struct timespec ts;
  uint64_t up_sec = (uint64_t)si.uptime;
  uint64_t up_csec = 0;
#ifdef CLOCK_BOOTTIME
  if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
    up_sec = (uint64_t)ts.tv_sec;
    up_csec = (uint64_t)(ts.tv_nsec / 10000000);
  } else
#endif
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    up_sec = (uint64_t)ts.tv_sec;
    up_csec = (uint64_t)(ts.tv_nsec / 10000000);
  }
  lr_procstat_t d = {
      .up_sec = up_sec,
      .up_csec = up_csec,
      .user_ticks = user,
      .sys_ticks = sys,
      .idle_ticks = (up_sec * hz) > user + sys ? (up_sec * hz) - user - sys : 0,
      .nproc = (int)sysconf(_SC_NPROCESSORS_CONF),
      .btime = (long long)time(NULL) - (long long)up_sec,
      .processes = procs,
      .procs_running = running,
  };
  char *text = strcmp(guest, "/proc/uptime") == 0 ? lr_procstat_uptime(&d) : lr_procstat_stat(&d);
  if (!text) return NULL;
  char path[4096];
  snprintf(path, sizeof path, "%s/leanroot-procstat-%d-%s", t->tmp_dir, (int)getpid(),
           strcmp(guest, "/proc/uptime") == 0 ? "uptime" : "stat");
  FILE *f = fopen(path, "w");
  if (!f) { free(text); return NULL; }
  fputs(text, f);
  fclose(f);
  free(text);
  return strdup(path);
}

/* /proc/stat、/proc/uptime：宿主那份**打不开**时换成合成文件（0003 的行为）。
   在 openat 的路径翻译**之前**调用，自己翻译；只认这两个文件、只在
   打开失败（EACCES/EPERM）时接手，别的错误照实交给内核。
   返回 1 = 已改成合成文件（路径已是宿主路径，**别再 xlate**）；
   返回 0 = 没动（照常翻译）。 */
/* 相对路径、dirfd 拼成 guest 的绝对路径：宿主上 /proc/<pid>/cwd、/proc/<pid>/fd/<n> 读出来再反翻译。失败返回 NULL */
static char *guest_abs_at(lr_tracer_t *t, lr_tracee_t *e, long dirfd, const char *p) {
  if (p[0] == '/') return strdup(p);
  char link[64], host[PATH_MAX];
  if (dirfd == AT_FDCWD) snprintf(link, sizeof link, "/proc/%d/cwd", (int)e->pid);
  else snprintf(link, sizeof link, "/proc/%d/fd/%ld", (int)e->pid, dirfd);
  ssize_t n = readlink(link, host, sizeof host - 1);
  if (n <= 0) return NULL;
  host[n] = 0;
  char *base = lr_host_to_guest(view_of(t, e), host);
  if (!base) return NULL;
  size_t l = strlen(base) + strlen(p) + 2;
  char *out = malloc(l);
  if (out) snprintf(out, l, "%s/%s", strcmp(base, "/") ? base : "", p);
  free(base);
  return out;
}

/* time 命名空间里读的：/proc/uptime 照 BOOTTIME 的偏移（内核 uptime_proc_show 的 timens_add_boottime；空闲那一半照宿主的）、
   /proc/<pid>[/task/<tid>]/stat 的 starttime（第 22 格，内核 do_task_stat 的 timens_add_boottime_ns，照**读的那个**的偏移）。
   不在别的 time 命名空间里（偏移是 0）的不经过这里。malloc；不归这里管 NULL */
static pid_t tg_of(const lr_tracee_t *e);
static char *read_whole(const char *path);
static char *timens_uptime_text(lr_tracer_t *t, long long boff) {
  struct timespec b;
  clock_gettime(CLOCK_BOOTTIME, &b);
  long long ns = (long long)b.tv_sec * 1000000000ll + b.tv_nsec + boff;
  if (ns < 0) ns = 0;
  char idle[64] = "0.00";
  char *h = read_whole("/proc/uptime"), *syn = h ? NULL : lr_procstat_synthesize(t, "/proc/uptime");
  if (syn) h = read_whole(syn);
  free(syn);
  const char *sp = h ? strchr(h, ' ') : NULL;
  if (sp) {
    snprintf(idle, sizeof idle, "%s", sp + 1);
    idle[strcspn(idle, "\n")] = 0;
  }
  free(h);
  char *out = malloc(128);
  if (out) snprintf(out, 128, "%lld.%02lld %s\n", ns / 1000000000ll, ns % 1000000000ll / 10000000ll, idle);
  return out;
}
static char *timens_pid_stat_text(lr_tracee_t *e, const char *g, long long boff, const lr_nsobj_t *view) {
  char a[32], b[32], host[96];
  int n = 0;
  if (sscanf(g, "/proc/%31[^/]/task/%31[0-9]/stat%n", a, b, &n) == 2 && !g[n]) {
    pid_t ha = proc_num_host(view, e, !strcmp(a, "thread-self") ? "self" : a), hb = proc_num_host(view, e, b);
    if (!ha || !hb) return NULL;
    snprintf(host, sizeof host, "/proc/%d/task/%d/stat", (int)ha, (int)hb);
  } else if (n = 0, sscanf(g, "/proc/%31[^/]/stat%n", a, &n) == 1 && n && !g[n]) {
    pid_t ha = proc_num_host(view, e, a);
    if (!ha) return NULL;
    if (!strcmp(a, "thread-self")) snprintf(host, sizeof host, "/proc/%d/task/%d/stat", (int)tg_of(e), (int)e->pid);
    else snprintf(host, sizeof host, "/proc/%d/stat", (int)ha);
  } else {
    return NULL;
  }
  char *st = lr_pidns_fix_stat(view, read_whole(host)); /* pid 命名空间里挂的 proc：号照那一层 */
  if (!boff) return st;
  char *rp = st ? strrchr(st, ')') : NULL;
  if (!rp) { free(st); return NULL; }
  char *out = malloc(strlen(st) + 32);
  if (!out) { free(st); return NULL; }
  char *q = rp + 1;
  for (int k = 0; k < 20 && *q; k++) { /* 「)」后面第 20 格是 starttime（第 3 格 state 是第 1 个） */
    while (*q == ' ') q++;
    if (k == 19) break;
    while (*q && *q != ' ') q++;
  }
  char *qe = q;
  while (*qe >= '0' && *qe <= '9') qe++;
  if (qe == q) { free(out); free(st); return NULL; }
  const unsigned long long ticks = strtoull(q, NULL, 10);
  const unsigned long long v = (unsigned long long)((long long)ticks * 10000000ll + boff) / 10000000ull; /* USER_HZ 100；内核是 u64 相加 */
  snprintf(out, strlen(st) + 32, "%.*s%llu%s", (int)(q - st), st, v, qe);
  free(st);
  return out;
}
/* pid 命名空间里挂的 proc：/proc/<号>/sched 第一行「名字 (号, #threads: N)」、/proc/<号>/task/<号>/sched、/proc/<号>/task/<号>/children
   （孩子的号，空格隔开）里的号照那一层报（宿主那份拿来改）。不是这几种回 NULL */
static char *pidns_proc_text(lr_tracee_t *e, const char *g, const lr_nsobj_t *view) {
  char a[32], b[32], host[96], leaf[16];
  int n = 0;
  if (sscanf(g, "/proc/%31[^/]/task/%31[0-9]/%15[a-z]%n", a, b, leaf, &n) == 3 && !g[n] && (!strcmp(leaf, "sched") || !strcmp(leaf, "children"))) {
    pid_t ha = proc_num_host(view, e, !strcmp(a, "thread-self") ? "self" : a), hb = proc_num_host(view, e, b);
    if (!ha || !hb) return NULL;
    snprintf(host, sizeof host, "/proc/%d/task/%d/%s", (int)ha, (int)hb, leaf);
  } else if (n = 0, sscanf(g, "/proc/%31[^/]/sched%n", a, &n) == 1 && n && !g[n]) {
    pid_t ha = proc_num_host(view, e, a);
    if (!ha) return NULL;
    if (!strcmp(a, "thread-self")) snprintf(host, sizeof host, "/proc/%d/task/%d/sched", (int)tg_of(e), (int)e->pid);
    else snprintf(host, sizeof host, "/proc/%d/sched", (int)ha);
    snprintf(leaf, sizeof leaf, "sched");
  } else {
    return NULL;
  }
  char *t = read_whole(host);
  if (!t) return NULL;
  const size_t tl = strlen(t);
  char *out = malloc(tl + 256);
  if (!out) {
    free(t);
    return NULL;
  }
  if (!strcmp(leaf, "children")) { /* 「号 号 号 」：一个一个翻（看不见的不报） */
    size_t w = 0;
    for (char *q = t; *q;) {
      while (*q == ' ' || *q == '\n') q++;
      if (!*q) break;
      const long h = strtol(q, &q, 10);
      const int v = lr_pidns_h2v(view, (pid_t)h);
      if (v > 0) w += (size_t)snprintf(out + w, tl + 256 - w, "%d ", v);
    }
    out[w] = 0;
  } else { /* sched：第一行最后那个「(号,」 */
    const char *nl = strchr(t, '\n');
    const size_t l1 = nl ? (size_t)(nl - t) : tl;
    char *lp = NULL; /* 程序名里也可能有括号：取第一行最后一个 */
    for (size_t i = 0; i < l1; i++)
      if (t[i] == '(') lp = t + i;
    long h = lp ? strtol(lp + 1, NULL, 10) : 0;
    char *after = lp ? strchr(lp, ',') : NULL;
    if (!lp || !after) {
      memcpy(out, t, tl + 1);
    } else {
      snprintf(out, tl + 256, "%.*s(%d%s", (int)(lp - t), t, lr_pidns_h2v(view, (pid_t)h), after);
    }
  }
  free(t);
  return out;
}
/* /proc/loadavg 最后那个号：读的那个进程自己那一层最近给出去的号（内核 task_active_pid_ns(current)，跟 /proc 挂在哪一层无关） */
static char *pidns_loadavg_text(lr_tracee_t *e) {
  char *t = read_whole("/proc/loadavg");
  if (!t || !e->pidns) return t;
  char *sp = strrchr(t, ' ');
  if (!sp) return t;
  char *out = malloc(strlen(t) + 32);
  if (!out) return t;
  snprintf(out, strlen(t) + 32, "%.*s %d\n", (int)(sp - t), t, e->pidns->pnext > 1 ? e->pidns->pnext - 1 : 0);
  free(t);
  return out;
}

/* Write raw bytes to a unique temp file and redirect the open syscall to it.
 * The file is unlinked on syscall exit while the returned fd remains readable. */
static int serve_bytes(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int path_arg, const void *buf, size_t len) {
  static unsigned serial;
  char path[4096];
  snprintf(path, sizeof path, "%s/leanroot-proc-%d-%u", t->tmp_dir, (int)getpid(), ++serial);
  int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return 0;
  const unsigned char *p = buf;
  size_t rem = len;
  while (rem > 0) {
    ssize_t w = write(fd, p, rem);
    if (w < 0) {
      if (errno == EINTR) continue;
      break;
    }
    p += (size_t)w;
    rem -= (size_t)w;
  }
  close(fd);
  if (rem > 0) { unlink(path); return 0; }
  unsigned long a = lr_tracee_scratch_put(e, path, strlen(path) + 1);
  if (!a) { unlink(path); return 0; }
  lr_set_arg(r, path_arg, a);
  free(e->idf_unlink);
  e->idf_unlink = strdup(path);
  return 1;
}

static int serve_text(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int path_arg, char *text) {
  int ok = text ? serve_bytes(t, e, r, path_arg, text, strlen(text)) : 0;
  free(text);
  return ok;
}

static char *open_canon_guest(lr_tracer_t *t, lr_tracee_t *e, long dirfd, const char *raw, const char *pre_canon) {
  if (pre_canon) return strdup(pre_canon);
  if (!raw) return NULL;
  char *abs = guest_abs_at(t, e, dirfd, raw);
  char *c = abs ? lr_canon(view_of(t, e), t->io, abs, 0) : NULL;
  free(abs);
  return c;
}

/* Keep /proc/sys/kernel/osrelease and /proc/version consistent with -k. */
static int open_proc_kernel_release(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, long fl, const char *pre_canon) {
  if (!t->cli->kernel_release || (fl & O_ACCMODE) != O_RDONLY) return 0;
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  if (strcmp(last, "osrelease") != 0 && strcmp(last, "version") != 0) { free(raw); return 0; }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!c) return 0;
  int is_osrel = strcmp(c, "/proc/sys/kernel/osrelease") == 0;
  int is_ver = strcmp(c, "/proc/version") == 0;
  free(c);
  if (!is_osrel && !is_ver) return 0;
  char *h = lr_resolve(view_of(t, e), t->io, is_osrel ? "/proc/sys/kernel/osrelease" : "/proc/version", 1);
  struct stat st;
  int present = h && (lstat(h, &st) == 0 || errno == EACCES || errno == EPERM);
  free(h);
  if (!present) {
    char *hp = lr_resolve(view_of(t, e), t->io, "/proc/self", 0);
    present = hp && lstat(hp, &st) == 0;
    free(hp);
  }
  if (!present) return 0;
  const char *rel = t->cli->kernel_release;
  if (is_osrel) {
    size_t n = strlen(rel) + 2;
    char *txt = malloc(n);
    if (!txt) return 0;
    snprintf(txt, n, "%s\n", rel);
    return serve_text(t, e, r, path_arg, txt);
  }
  char *hv = read_whole("/proc/version");
  static const char k_prefix[] = "Linux version ";
  if (hv && strncmp(hv, k_prefix, sizeof(k_prefix) - 1) == 0) {
    const char *rest = hv + sizeof(k_prefix) - 1;
    while (*rest && *rest != ' ' && *rest != '\n') rest++;
    size_t n = (sizeof(k_prefix) - 1) + strlen(rel) + strlen(rest) + 1;
    char *txt = malloc(n);
    if (!txt) { free(hv); return 0; }
    snprintf(txt, n, "%s%s%s", k_prefix, rel, rest);
    free(hv);
    return serve_text(t, e, r, path_arg, txt);
  }
  free(hv);
  size_t n = strlen(rel) + 48;
  char *txt = malloc(n);
  if (!txt) return 0;
  snprintf(txt, n, "Linux version %s (leanroot) #1 SMP\n", rel);
  return serve_text(t, e, r, path_arg, txt);
}

/* /proc/net/<名字>、/proc/<self|thread-self|号>/net/<名字>、/proc/<号>/task/<号>/net/<名字> 说的是哪个 tracee（不是这几种、不是我们的：NULL） */
static lr_tracee_t *net_dev_owner(lr_tracer_t *t, lr_tracee_t *e, const char *g, const char *name) {
  char a[32], b[32], fmt[64], top[48];
  int n = 0;
  snprintf(top, sizeof top, "/proc/net/%s", name);
  if (!strcmp(g, top)) return e;
  snprintf(fmt, sizeof fmt, "/proc/%%31[^/]/task/%%31[0-9]/net/%s%%n", name);
  if (sscanf(g, fmt, a, b, &n) == 2 && n && !g[n]) {
    pid_t h = proc_num_host(proc_view(t, e, g), e, b);
    return h ? lr_tracee_find(&t->tracees, h) : NULL;
  }
  n = 0;
  snprintf(fmt, sizeof fmt, "/proc/%%31[^/]/net/%s%%n", name);
  if (sscanf(g, fmt, a, &n) != 1 || !n || g[n]) return NULL;
  if (!strcmp(a, "self") || !strcmp(a, "thread-self")) return e;
  pid_t h = proc_num_host(proc_view(t, e, g), e, a);
  return h ? lr_tracee_find(&t->tracees, h) : NULL;
}

static char *procnet_text(lr_tracer_t *t, lr_tracee_t *rd, const lr_tracee_t *who, int which); /* 下面网络那一段 */
static int openat_procstat(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, long fl, const char *pre_canon) {
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  /* Fast basename filter (called on every open). */
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  static const char *const pnames[] = {"tcp", "tcp6", "udp", "udp6", "unix"}; /* LR_PN_* 的次序 */
  int pn = -1;
  for (int k = 0; k < 5 && pn < 0; k++)
    if (!strcmp(last, pnames[k])) pn = k;
  if (strcmp(last, "stat") != 0 && strcmp(last, "uptime") != 0 && strcmp(last, "dev") != 0 && strcmp(last, "sched") != 0 && strcmp(last, "children") != 0 &&
      strcmp(last, "loadavg") != 0 && pn < 0) { free(raw); return 0; }
  const int want_dev = strcmp(last, "dev") == 0; /* last may point inside raw before free(raw). */
  /* Match on the canonicalized guest path so relative opens under /proc work. */
  char *g = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!g) return 0;
  if (pn >= 0) { /* /proc/<pid>/net/tcp 那几个：那个进程所在的网络命名空间里我们跟着的 socket，现拼 */
    lr_tracee_t *who = t->cli->fake_root ? net_dev_owner(t, e, g, pnames[pn]) : NULL;
    free(g);
    if (!who || (fl & O_ACCMODE) != O_RDONLY) return 0;
    char *text = procnet_text(t, e, who, pn);
    return text ? serve_text(t, e, r, path_arg, text) : 0;
  }
  if (want_dev) { /* /proc/<pid>/net/dev（/proc/net 指着 self/net）：那个进程在别的网络命名空间里 —— 只有 lo */
    lr_tracee_t *who = t->cli->fake_root ? net_dev_owner(t, e, g, "dev") : NULL;
    free(g);
    if (!who || !who->netns || (fl & O_ACCMODE) != O_RDONLY) return 0;
    lr_netif_t ifs[LR_NETIF_MAX];
    const int n = lr_netns_ifs(who->netns, ifs, LR_NETIF_MAX);
    char *text = malloc(8192);
    if (!text) return 0;
    if (lr_netif_dev_text(ifs, n, text, 8192) <= 0) text[0] = 0;
    return serve_text(t, e, r, path_arg, text);
  }
  if (t->cli->fake_root && e->pidns && !strcmp(g, "/proc/loadavg") && (fl & O_ACCMODE) == O_RDONLY) {
    free(g);
    char *text = pidns_loadavg_text(e);
    return text ? serve_text(t, e, r, path_arg, text) : 0;
  }
  {
    const lr_nsobj_t *pv0 = t->cli->fake_root ? proc_view(t, e, g) : NULL;
    if (pv0 && (fl & O_ACCMODE) == O_RDONLY) {
      char *text = pidns_proc_text(e, g, pv0);
      if (text) {
        free(g);
        return serve_text(t, e, r, path_arg, text);
      }
    }
  }
  int is_stat = strcmp(g, "/proc/stat") == 0;
  int is_uptime = strcmp(g, "/proc/uptime") == 0;
  const long long boff = t->cli->fake_root && e->tns ? lr_timens_off(e->tns, 7) : 0;
  const lr_nsobj_t *pv = t->cli->fake_root ? proc_view(t, e, g) : NULL; /* pid 命名空间里挂的 proc */
  if ((boff || (pv && !is_uptime)) && !is_stat && (fl & O_ACCMODE) == O_RDONLY) { /* time 命名空间（见上） */
    char *text = is_uptime ? timens_uptime_text(t, boff) : timens_pid_stat_text(e, g, boff, pv);
    if (text) {
      free(g);
      return serve_text(t, e, r, path_arg, text);
    }
  }
  if (!is_stat && !is_uptime) { free(g); return 0; }
  char *h = lr_resolve(view_of(t, e), t->io, g, 1);
  free(g);
  if (!h) return 0;
  int probe_fd = open(h, O_RDONLY | O_CLOEXEC);
  if (probe_fd >= 0) {
    close(probe_fd); /* Host file is readable; leave it untouched. */
    free(h);
    return 0;
  }
  /* Synthesize when host /proc/stat or /proc/uptime cannot be opened (e.g., LSM denial). */
  free(h);
  char *syn = lr_procstat_synthesize(t, is_uptime ? "/proc/uptime" : "/proc/stat");
  if (!syn) return 0;
  unsigned long a = lr_tracee_scratch_put(e, syn, strlen(syn) + 1);
  free(syn);
  if (!a) return 0;
  lr_set_arg(r, path_arg, a);
  return 1;
}

/* Match a trailing loader path in a /proc/<pid>/{maps,smaps} line when preceded by whitespace. */
static size_t match_loader_suffix(const char *line, size_t n, const char *path) {
  if (!path || !path[0]) return 0;
  size_t plen = strlen(path);
  if (n > plen && strcmp(line + n - plen, path) == 0 &&
      (line[n - plen - 1] == ' ' || line[n - plen - 1] == '\t')) {
    return plen;
  }
  return 0;
}

/* Rewrite loader pathname entries in /proc/<pid>/{maps,smaps} to the guest executable path
 * of the target tracee `who` (not the calling tracee `e`). */
static int serve_proc_maps(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int path_arg,
                           const lr_tracee_t *who, const char *leaf) {
  if (!who || !who->guest_exe || !t->loader_path || !t->loader_path[0]) return 0;
  char host_path[64];
  snprintf(host_path, sizeof host_path, "/proc/%d/%s", (int)who->pid, leaf);
  FILE *f = fopen(host_path, "r");
  if (!f) return 0;
  char real_buf[PATH_MAX];
  const char *loader_real = realpath(t->loader_path, real_buf);
  if (loader_real && strcmp(loader_real, t->loader_path) == 0) loader_real = NULL;
  char *guest_rep = lr_host_to_guest(view_of(t, e), who->guest_exe);
  const char *rep = guest_rep ? guest_rep : who->guest_exe;

  static unsigned serial;
  char path[4096];
  snprintf(path, sizeof path, "%s/leanroot-maps-%d-%u", t->tmp_dir, (int)getpid(), ++serial);
  FILE *out = fopen(path, "w");
  if (!out) {
    fclose(f);
    free(guest_rep);
    return 0;
  }
  char line[8192];
  while (fgets(line, sizeof line, f)) {
    size_t n = strlen(line);
    while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
    size_t mlen = match_loader_suffix(line, n, t->loader_path);
    if (!mlen) mlen = match_loader_suffix(line, n, loader_real);
    if (mlen) {
      fwrite(line, 1, n - mlen, out);
      fputs(rep, out);
      fputc('\n', out);
    } else {
      fputs(line, out);
      fputc('\n', out);
    }
  }
  fclose(f);
  int werr = ferror(out);
  if (fclose(out) != 0) werr = 1;
  free(guest_rep);
  if (werr) { unlink(path); return 0; }
  unsigned long a = lr_tracee_scratch_put(e, path, strlen(path) + 1);
  if (!a) { unlink(path); return 0; }
  lr_set_arg(r, path_arg, a);
  free(e->idf_unlink);
  e->idf_unlink = strdup(path);
  return 1;
}

static int open_proc_maps(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, long fl, const char *pre_canon) {
  if ((fl & O_ACCMODE) != O_RDONLY || !t->loader_path || !t->loader_path[0]) return 0;
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  if (strcmp(last, "maps") != 0 && strcmp(last, "smaps") != 0) { free(raw); return 0; }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!c) return 0;
  char a[32], b[32], leaf[16];
  int n = 0;
  const lr_nsobj_t *pv = t->cli->fake_root ? proc_view(t, e, c) : NULL;
  const lr_tracee_t *who = NULL;
  if (sscanf(c, "/proc/%31[^/]/task/%31[0-9]/%15[a-z]%n", a, b, leaf, &n) == 3 && n && !c[n] &&
      (!strcmp(leaf, "maps") || !strcmp(leaf, "smaps"))) {
    pid_t ha = proc_num_host(pv, e, !strcmp(a, "thread-self") ? "self" : a);
    pid_t hb = proc_num_host(pv, e, b);
    if (ha > 0 && hb > 0) {
      who = lr_tracee_find(&t->tracees, hb);
      if (!who) who = lr_tracee_find(&t->tracees, ha);
    }
  } else if (n = 0, sscanf(c, "/proc/%31[^/]/%15[a-z]%n", a, leaf, &n) == 2 && n && !c[n] &&
             (!strcmp(leaf, "maps") || !strcmp(leaf, "smaps"))) {
    if (!strcmp(a, "self") || !strcmp(a, "thread-self")) {
      who = e;
    } else {
      pid_t ha = proc_num_host(pv, e, a);
      if (ha > 0) who = lr_tracee_find(&t->tracees, ha);
    }
  }
  free(c);
  if (!who || !who->guest_exe) return 0;
  int ok = serve_proc_maps(t, e, r, path_arg, who, leaf);
  if (t->verbose >= 3)
    fprintf(stderr, "[tracer] open_proc_maps target=%d leaf=%s ok=%d\n", (int)who->pid, leaf, ok);
  return ok;
}

/* Synthesize /proc/<pid>[/task/<tid>]/cmdline with the guest argv (NUL-separated). */
static int open_proc_cmdline(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, long fl, const char *pre_canon) {
  if ((fl & O_ACCMODE) != O_RDONLY) return 0;
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  if (strcmp(last, "cmdline") != 0) { free(raw); return 0; }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!c) return 0;
  char a[32], b[32], leaf[16];
  int n = 0;
  const lr_nsobj_t *pv = t->cli->fake_root ? proc_view(t, e, c) : NULL;
  const lr_tracee_t *who = NULL;
  if (sscanf(c, "/proc/%31[^/]/task/%31[0-9]/%15[a-z]%n", a, b, leaf, &n) == 3 && n && !c[n] &&
      !strcmp(leaf, "cmdline")) {
    pid_t ha = proc_num_host(pv, e, !strcmp(a, "thread-self") ? "self" : a);
    pid_t hb = proc_num_host(pv, e, b);
    if (ha > 0 && hb > 0) {
      who = lr_tracee_find(&t->tracees, hb);
      if (!who) who = lr_tracee_find(&t->tracees, ha);
    }
  } else if (n = 0, sscanf(c, "/proc/%31[^/]/%15[a-z]%n", a, leaf, &n) == 2 && n && !c[n] &&
             !strcmp(leaf, "cmdline")) {
    if (!strcmp(a, "self") || !strcmp(a, "thread-self")) {
      who = e;
    } else {
      pid_t ha = proc_num_host(pv, e, a);
      if (ha > 0) who = lr_tracee_find(&t->tracees, ha);
    }
  }
  free(c);
  if (!who || !who->guest_cmdline || !who->guest_cmdline_len) return 0;
  return serve_bytes(t, e, r, path_arg, who->guest_cmdline, who->guest_cmdline_len);
}

/* Synthesize /proc/<pid>[/task/<tid>]/auxv from the guest ELF auxiliary vector. */
static int open_proc_auxv(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, long fl, const char *pre_canon) {
  if ((fl & O_ACCMODE) != O_RDONLY) return 0;
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  if (strcmp(last, "auxv") != 0) { free(raw); return 0; }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!c) return 0;
  char a[32], b[32], leaf[16];
  int n = 0;
  const lr_nsobj_t *pv = t->cli->fake_root ? proc_view(t, e, c) : NULL;
  const lr_tracee_t *who = NULL;
  if (sscanf(c, "/proc/%31[^/]/task/%31[0-9]/%15[a-z]%n", a, b, leaf, &n) == 3 && n && !c[n] &&
      !strcmp(leaf, "auxv")) {
    pid_t ha = proc_num_host(pv, e, !strcmp(a, "thread-self") ? "self" : a);
    pid_t hb = proc_num_host(pv, e, b);
    if (ha > 0 && hb > 0) {
      who = lr_tracee_find(&t->tracees, hb);
      if (!who) who = lr_tracee_find(&t->tracees, ha);
    }
  } else if (n = 0, sscanf(c, "/proc/%31[^/]/%15[a-z]%n", a, leaf, &n) == 2 && n && !c[n] &&
             !strcmp(leaf, "auxv")) {
    if (!strcmp(a, "self") || !strcmp(a, "thread-self")) {
      who = e;
    } else {
      pid_t ha = proc_num_host(pv, e, a);
      if (ha > 0) who = lr_tracee_find(&t->tracees, ha);
    }
  }
  free(c);
  if (!who || !who->guest_auxv || !who->guest_auxv_len) return 0;
  return serve_bytes(t, e, r, path_arg, who->guest_auxv, who->guest_auxv_len);
}

/* openat 打开 loader 路径时换成 guest_exe（glibc 的 PR_SET_AUXV 没被拦到时的兜底）。 */
static int open_loader_path_as_guest(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int path_arg) {
  if (!t->loader_path || !e->guest_exe) return 0;
  char *g = lr_read_str(e->pid, lr_arg(r, path_arg));
  if (!g) return 0;
  int is = strcmp(g, t->loader_path) == 0;
  free(g);
  if (!is) return 0;
  unsigned long a = lr_tracee_scratch_put(e, e->guest_exe, strlen(e->guest_exe) + 1);
  if (!a) return 0;
  lr_set_arg(r, path_arg, a);
  if (t->verbose >= 3) fprintf(stderr, "[tracer] open loader-as-guest -> %s\n", e->guest_exe);
  return 1;
}

/* ── -l（link2symlink）的接线 ───────────────────────────────────────── */

/* syscall 的路径参数 → **这个名字**的宿主绝对路径（tracer 自己要对它动手时用：-l 的记账、拆开写时复制的共享文件、stat 造假）。
   绝对的、相对的都照客体语义逐段解（lr_resolve_name）：相对的先接在那个目录描述符 / 当前目录的**客体**路径后面。
   follow = 1 时跟最后一段的符号链接 —— 可指进 l2s 仓库的那种（客体眼里的普通文件）不跟，停在名字上。
   空串（AT_EMPTY_PATH）、起点落在客体外面（guest_dir_of 说的那两种）返回 NULL —— 没有名字可给，交给内核。

   ★ 相对路径原来是「宿主上的 cwd + "/" + 原样的路径」：".." 和中间段的符号链接由**内核照宿主**去解。
   -l 的硬链接是 tracer 自己 rename 那个文件进 l2s 仓库 —— 客体里一条 `link("../../<rootfs 外面的文件>", "/tmp/x")`
   就能把 rootfs 外面的宿主文件挪进仓库、换成链接，`/tmp/x` 读得到、写得进。 */
static char *path_of(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi, int follow) {
  char *g = lr_read_str(e->pid, lr_arg(r, argi));
  if (!g) return NULL;
  char *h = NULL;
  if (g[0] == '/') {
    h = lr_resolve_name(view_of(t, e), t->io, g, !follow);
  } else if (g[0] != '\0') {
    int dirfd = dirfd_arg >= 0 ? (int)lr_arg(r, dirfd_arg) : AT_FDCWD;
    char *bg = guest_dir_of(t, e, dirfd);
    if (bg) {
      size_t n = strlen(bg) + 1 + strlen(g) + 1;
      char *abs = malloc(n);
      if (abs) {
        snprintf(abs, n, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, g);
        h = lr_resolve_name(view_of(t, e), t->io, abs, !follow);
        free(abs);
      }
      free(bg);
    }
  }
  free(g);
  return h;
}

/* stat 族入口：记下宿主路径和 statbuf 地址。出口按 buf 核对再用 ——
   多线程交错时 buf 对不上就跳过造假（宁可不假，不要假错）。
   path_arg < 0 = 无路径（fstat）：只有 buf 可核对，l2s 造假跳过（无路径）。
   AT_EMPTY_PATH 之类空路径也不记（当无路径处理）。 */
static void stash_stat(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, int buf_arg) {
  if (!t->cli->link2symlink && !t->cli->fake_root) return;
  free(e->st_path);
  e->st_path = NULL;
  e->st_fd = -1;
  e->st_buf = lr_arg(r, buf_arg);
  if (t->cli->link2symlink && path_arg >= 0)
    e->st_path = path_of(t, e, r, dirfd_arg, path_arg, 0);
  /* 没有路径的那种（fstat；fstatat / statx 带空路径 + AT_EMPTY_PATH —— musl 的 fstat 就这么调）：记下描述符，
     它背后是写时复制仓库里的一份内容的话，出口把 mode 换回原来的（cow.h：仓库里的真文件是只读的）。不然 `cp` 照 fstat 的 mode 建目标，拷出来是只读的 */
  if (t->cli->link2symlink && !e->st_path) {
    if (path_arg < 0) e->st_fd = (int)lr_arg(r, 0);
    else if (dirfd_arg >= 0) {
      char *g = lr_read_str(e->pid, lr_arg(r, path_arg));
      if (g && !g[0]) e->st_fd = (int)lr_arg(r, dirfd_arg);
      free(g);
    }
  }
}

/* ── 写时复制（cow.h）的接线 ───────────────────────────────────────────
   会话副本里没改过的文件是指向共享仓库（<l2s>/.cow）的符号链接；guest 眼里它们一直是普通文件。规矩只有两条：
   **会改内容或属性的，先拆开**（拷一份它自己的盖掉链接，再让那个操作落在它自己那份上）；**会看出它是链接的，报回普通文件**。
   漏了的那条路撞上的是只读的真文件（EACCES）—— 是报错、不是串改别的副本。 */

/* 描述符 fd 背后是不是共享仓库里的一份内容（是就把那份的宿主路径写进 tgt）。 */
static int cow_fd(lr_tracer_t *t, lr_tracee_t *e, int fd, char *tgt, size_t tlen) {
  if (!t->cli->link2symlink || fd < 0) return 0;
  char link[64];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", e->pid, fd);
  ssize_t n = readlink(link, tgt, tlen - 1);
  if (n <= 0) return 0;
  tgt[n] = '\0';
  return lr_cow_target_in(&t->cow, tgt);
}

/* 第 argi 个参数（guest 路径，最后一段不追）指着一个共享链接的话，先拆开。0 / -errno（调用方让这条系统调用失败）。 */
static int cow_break_arg(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi) {
  if (!t->cli->link2symlink || !lr_arg(r, argi)) return 0;
  char *h = path_of(t, e, r, dirfd_arg, argi, 0);
  if (!h) return 0;
  int rc = lr_cow_break(&t->cow, h);
  free(h);
  return rc;
}

/* 第 argi 个参数是不是一个共享链接（最后一段不追）。 */
static int cow_link_arg(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi, char *tgt, size_t tlen) {
  if (!t->cli->link2symlink || !lr_arg(r, argi)) return 0;
  char *h = path_of(t, e, r, dirfd_arg, argi, 0);
  if (!h) return 0;
  int is = lr_cow_link_of(&t->cow, h, tgt, tlen);
  free(h);
  return is;
}

/* open 一族：要写（O_WRONLY / O_RDWR / O_TRUNC；creat 永远是）就先拆开。只读却带 O_NOFOLLOW 的把 O_NOFOLLOW 摘掉 ——
   不摘的话内核撞上的是那个符号链接（ELOOP），而 guest 眼里它是个普通文件。patch_arg < 0 = flags 不在寄存器里（openat2、creat），不摘。 */
static int cow_open(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, long flags, int patch_arg) {
  if (!t->cli->link2symlink) return 0;
  int writes = (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC);
  int nofollow = patch_arg >= 0 && (flags & O_NOFOLLOW);
  if (!writes && !nofollow) return 0;
  char tgt[4096];
  if (!cow_link_arg(t, e, r, dirfd_arg, path_arg, tgt, sizeof tgt)) return 0;
  if (writes) return cow_break_arg(t, e, r, dirfd_arg, path_arg);
  lr_set_arg(r, patch_arg, (unsigned long)(flags & ~(long)O_NOFOLLOW));
  return 0;
}

/* 第 argi 个参数的名字（最后一段不追）是不是「客体眼里的普通文件、宿主上其实是个链接」：-l 的硬链接、写时复制的共享文件。 */
static int guest_regular_link(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi) {
  if (!t->cli->link2symlink || !lr_arg(r, argi)) return 0;
  char *h = path_of(t, e, r, dirfd_arg, argi, 0);
  if (!h) return 0;
  if (strncmp(h, "/proc/", 6) == 0) { free(h); return 0; }
  char tgt[4096];
  uint64_t n;
  int is = lr_l2s_lookup(&t->l2s, h, tgt, sizeof tgt, &n) || lr_cow_link_of(&t->cow, h, tgt, sizeof tgt);
  free(h);
  return is;
}

static void stash_l2s_if_link(lr_tracer_t *t, lr_tracee_t *e, const char *host) {
  if (!t->cli->link2symlink || !host || strncmp(host, "/proc/", 6) == 0 || lr_in_l2s(view_of(t, e), host)) return;
  char tgt[4096];
  uint64_t n;
  if (lr_l2s_lookup(&t->l2s, host, tgt, sizeof tgt, &n) || lr_cow_link_of(&t->cow, host, tgt, sizeof tgt)) {
    free(e->l2s_open_host);
    free(e->l2s_open_target);
    e->l2s_open_host = strdup(host);
    e->l2s_open_target = strdup(tgt);
    if (!e->l2s_open_host || !e->l2s_open_target) {
      free(e->l2s_open_host);
      free(e->l2s_open_target);
      e->l2s_open_host = e->l2s_open_target = NULL;
    }
  }
}

static int open_proc_exe_or_loader(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, const char *pre_canon, int *needs_exit) {
  if (xlate_proc_exe_path(t, e, r, dirfd, path_arg, pre_canon) || open_loader_path_as_guest(t, e, r, path_arg)) {
    if (t->cli->link2symlink) {
      char *h = lr_read_str(e->pid, lr_arg(r, path_arg));
      if (h) {
        stash_l2s_if_link(t, e, h);
        if (e->l2s_open_host) *needs_exit = 1;
        free(h);
      }
    }
    return 1;
  }
  return 0;
}

/* open 一族：路径翻译时最后一段的符号链接跟不跟（1 = 跟）。照 open(2)：
     · O_CREAT|O_EXCL：不跟 —— 那个名字已经是个符号链接（哪怕指向不存在的东西）就得 EEXIST。原来一律跟：翻译出来的是链接
       **指向**的那条路径，内核在那儿建出了文件、回成功（实测）—— 靠 O_EXCL 防「别人先放了个链接」的程序防了个空；
     · O_NOFOLLOW：不跟 —— 内核自己在那个链接上回 ELOOP（带 O_PATH 就是打开链接本身）。原来一律跟：打开的是它指向的文件。
       例外是上面说的那两种链接：客体眼里它们是普通文件，照样得打得开 —— 把 O_NOFOLLOW 摘掉、跟进去（*flags 改了，调用方写回去）。
   mkdir / mknod 同理一律不跟（syscalls 里那几格）：名字是个悬空的链接时内核回 EEXIST，原来是在链接指向的地方建出了目录。 */
static int open_follows(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, long *flags) {
  if ((*flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) return 0;
  if (!(*flags & O_NOFOLLOW)) return 1;
  if (guest_regular_link(t, e, r, dirfd_arg, path_arg)) {
    *flags &= ~(long)O_NOFOLLOW;
    return 1;
  }
  return 0;
}

/* openat2 的 RESOLVE_NO_XDEV / NO_SYMLINKS / BENEATH / IN_ROOT（linux/openat2.h：0x01 / 0x04 / 0x08 / 0x10）。
   NO_MAGICLINKS（0x02）、CACHED（0x20）照旧交给内核。 */
#define LR_RESOLVE_NO_XDEV 0x01u
#define LR_RESOLVE_NO_SYMLINKS 0x04u
#define LR_RESOLVE_BENEATH 0x08u
#define LR_RESOLVE_IN_ROOT 0x10u
#define LR_RESOLVE_EMULATED (LR_RESOLVE_NO_XDEV | LR_RESOLVE_NO_SYMLINKS | LR_RESOLVE_BENEATH | LR_RESOLVE_IN_ROOT)

/* Resolve path under openat2(2) RESOLVE_{NO_XDEV,NO_SYMLINKS,BENEATH,IN_ROOT}
 * constraints into a canonical guest path.
 * Returns 1 with *out_canon set on success, 0 if base directory is outside guest,
 * or negative -errno when the lookup violates a constraint or fails. */
static int openat2_resolve_guest(lr_tracer_t *t, lr_tracee_t *e, int dirfd,
                                 const char *g, int follow_last, uint64_t resolve,
                                 char **out_canon) {
  *out_canon = NULL;
  if (!g || !g[0]) return 0;
  const lr_pathcfg_t *v = view_of(t, e);
  const int confined = (resolve & (LR_RESOLVE_BENEATH | LR_RESOLVE_IN_ROOT)) != 0;
  char *bg = (g[0] == '/' && !confined) ? strdup("/") : guest_dir_of(t, e, dirfd);
  if (!bg) return 0;
  int dir_only = ends_dir_only(g);
  int wf = ((follow_last || dir_only) ? 0 : LR_W_NOFOLLOW_LAST) | LR_W_STOP_AT_L2S;
  if (resolve & LR_RESOLVE_BENEATH) wf |= LR_W_BENEATH;
  if (resolve & LR_RESOLVE_IN_ROOT) wf |= LR_W_IN_ROOT;
  if (resolve & LR_RESOLVE_NO_SYMLINKS) wf |= LR_W_NO_SYMLINKS;
  int err = 0, rc = 1;
  char *c = lr_canon_at(v, t->io, bg, g, wf, &err);
  if (!c) {
    rc = (err == -EXDEV || err == -ELOOP || err == -ENOENT) ? err : -ENAMETOOLONG;
  } else if (resolve & LR_RESOLVE_NO_XDEV) {
    lr_fsroot_t *f = fs_of(t, e);
    char *cs = lr_fsroot_to_session(f, c), *bs = lr_fsroot_to_session(f, bg);
    if (!cs || !bs) rc = -ENOMEM;
    else if (lr_mnt_cover(mnt_of(t, e), cs) != lr_mnt_cover(mnt_of(t, e), bs)) rc = -EXDEV;
    free(cs);
    free(bs);
  }
  free(bg);
  if (rc == 1) *out_canon = c;
  else free(c);
  return rc;
}

/* ── 挂载的选项：只读 / 不许执行 / 不许设备（mounts.h 的 LR_MF_*）────────────────────
   mount -o ro、remount,ro 之后那一层真的是只读的：会改东西的、带路径的系统调用回 EROFS —— 不是「回成功、其实没管」。
   只在这个命名空间里真有哪一层带着这几位时才查（mnt->enforce），平时一条都不多做。
   已经开着的描述符（原来「管不到」）：照内核在 remount 成只读那一刻看有没有人开着写（EBUSY），fchmod / fchown / futimens
   看描述符是从哪一层开的（fd_ro，见「描述符、当前目录落在哪一层」）—— 所以「开着写、只读了接着写」不会发生。
   **管不到的**：noexec 只拦 execve，不拦 mmap(PROT_EXEC)（动态库照样映射得进来）。 */

/* 一条路径参数（绝对的，或者相对 dirfd / 当前目录）在会话坐标里是哪条（规范的，符号链接按客体语义追完）。malloc；解不出来 NULL */
static char *session_of_arg(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi, int follow) {
  char *g = lr_arg(r, argi) ? lr_read_str(e->pid, lr_arg(r, argi)) : NULL;
  if (!g || !g[0]) { free(g); return NULL; }
  char *abs = NULL;
  if (g[0] == '/') {
    abs = g;
    g = NULL;
  } else {
    char *bg = guest_dir_of(t, e, dirfd_arg >= 0 ? (int)lr_arg(r, dirfd_arg) : AT_FDCWD);
    if (bg) {
      size_t n = strlen(bg) + 1 + strlen(g) + 1;
      abs = malloc(n);
      if (abs) snprintf(abs, n, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, g);
      free(bg);
    }
  }
  free(g);
  if (!abs) return NULL;
  char *c = lr_canon(view_of(t, e), t->io, abs, !follow);
  free(abs);
  char *sp = c ? lr_fsroot_to_session(fs_of(t, e), c) : NULL;
  free(c);
  return sp;
}

/* open 一族 / chdir 的入口：这一趟有过模拟出来的挂载的话，记下它落在哪一层（出口成功了进账）。返回 1 = 要出口停 */
static int op_stash(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi, int follow, int kind) {
  if (!g_rec_on && !lr_mnt_any_ro()) return 0;
  char *sp = session_of_arg(t, e, r, dirfd_arg, argi, follow);
  if (!sp) return 0;
  lr_mnttab_t *m = mnt_of(t, e);
  free(e->op_guest);
  e->op_guest = sp;
  e->op_ns = m->serial;
  e->op_id = lr_mnt_cover(m, sp);
  e->op_kind = kind;
  return 1;
}

static void op_exit(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  int fd = e->op_kind == 1 ? (int)rc : LR_REC_CWD;
  struct stat st;
  if ((e->op_kind == 1 && rc >= 0) || (e->op_kind == 2 && rc == 0))
    if (live_stat(e->pid, fd, &st) == 0) {
      pid_t tg = lr_tgid_of(e->pid);
      long fl = e->op_kind == 1 ? fd_flags(tg > 0 ? tg : e->pid, fd) : -1;
      int writer = fl >= 0 && (fl & O_ACCMODE) != O_RDONLY && !(fl & O_PATH) && S_ISREG(st.st_mode);
      rec_add(t, tg > 0 ? tg : e->pid, fd, &st, e->op_ns, e->op_id, e->op_guest, writer);
    }
  free(e->op_guest);
  e->op_guest = NULL;
}

/* 别名绑定内打开目录时记录规范会话坐标（非别名、写模式、普通文件全部提前短路，零额外出口停顿）。返回 1 = 要出口停 */
static int alias_dir_open_stash(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, long flags, int follow) {
  const lr_pathcfg_t *v = view_of(t, e);
  if (!lr_pathcfg_has_host_alias(v)) return 0;
  if ((flags & O_ACCMODE) != O_RDONLY && !(flags & O_PATH)) return 0;
  char *g = lr_arg(r, path_arg) ? lr_read_str(e->pid, lr_arg(r, path_arg)) : NULL;
  if (!g || !g[0]) { free(g); return 0; }
  char *abs = NULL;
  if (g[0] == '/') {
    abs = g;
    g = NULL;
  } else {
    char *bg = guest_dir_of(t, e, dirfd_arg >= 0 ? (int)lr_arg(r, dirfd_arg) : AT_FDCWD);
    if (bg) {
      size_t n = strlen(bg) + 1 + strlen(g) + 1;
      abs = malloc(n);
      if (abs) snprintf(abs, n, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, g);
      free(bg);
    }
  }
  free(g);
  if (!abs) return 0;
  char *c = lr_canon(v, t->io, abs, !follow);
  free(abs);
  if (!c || !lr_pathcfg_guest_in_host_alias(v, c)) { free(c); return 0; }
  char *h = lr_guest_to_host(v, c);
  struct stat st;
  int is_dir = h && (follow ? stat(h, &st) : lstat(h, &st)) == 0 && S_ISDIR(st.st_mode);
  free(h);
  if (!is_dir) { free(c); return 0; }
  char *sp = lr_fsroot_to_session(fs_of(t, e), c);
  free(c);
  if (!sp) return 0;
  free(e->dir_open_guest);
  e->dir_open_guest = sp;
  return 1;
}

/* 一条 guest 路径（绝对的，或者相对 dirfd / 当前目录）落在的那一层的选项。follow：跟不跟最后一段。解不出来按没有选项算。
   host 不是 NULL 时把那个名字的宿主路径也给出来（malloc，可能是 NULL）。 */
static unsigned long mflags_of_guest(lr_tracer_t *t, lr_tracee_t *e, int dirfd, const char *g, int follow, char **host) {
  if (host) *host = NULL;
  if (!g || !g[0]) return 0;
  const lr_pathcfg_t *v = view_of(t, e);
  char *abs = NULL;
  if (g[0] == '/') {
    abs = strdup(g);
  } else {
    char *bg = guest_dir_of(t, e, dirfd);
    if (bg) {
      size_t n = strlen(bg) + 1 + strlen(g) + 1;
      abs = malloc(n);
      if (abs) snprintf(abs, n, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, g);
      free(bg);
    }
  }
  if (!abs) return 0;
  char *c = lr_canon(v, t->io, abs, !follow);
  free(abs);
  if (!c) return 0;
  char *sp = lr_fsroot_to_session(fs_of(t, e), c);
  unsigned long f = sp ? lr_mnt_flags_at(mnt_of(t, e), sp) : 0;
  if (host) *host = lr_guest_to_host(v, c);
  free(sp);
  free(c);
  return f;
}

static unsigned long mflags_of_arg(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi, int follow, char **host) {
  if (host) *host = NULL;
  if (!lr_arg(r, argi)) return 0;
  char *g = lr_read_str(e->pid, lr_arg(r, argi));
  if (!g) return 0;
  unsigned long f = mflags_of_guest(t, e, dirfd_arg >= 0 ? (int)lr_arg(r, dirfd_arg) : AT_FDCWD, g, follow, host);
  free(g);
  return f;
}

/* 宿主路径 h 的上一级在不在（建新名字、删名字时，上一级不在内核先报 ENOENT） */
static int parent_exists(const char *h) {
  const char *sl = h ? strrchr(h, '/') : NULL;
  if (!sl) return 1;
  if (sl == h) return 1;
  char *d = strndup(h, (size_t)(sl - h));
  struct stat st;
  int ok = d && stat(d, &st) == 0;
  free(d);
  return ok;
}

/* 第 argi 个参数那个名字在只读的一层上（这条系统调用要改它）→ 1。
   跟「在不在」谁先报照内核（真内核上量的；原来一律先报 EROFS）：
     建新名字的（mkdir、mknod、symlink、link 的新名字）：上一级不在 ENOENT、名字已经有了 EEXIST，都在 EROFS 前面（link 还要旧名字在）；
     删的、改名的（unlink、rmdir、rename）：EROFS 在前，不管名字在不在（上一级不在照旧 ENOENT）；
     改已有的（chmod、chown、truncate、utimes、xattr、access(W_OK)……）：名字不在先报 ENOENT。
   不挡的时候交给内核（它自己报那个 ENOENT / EEXIST）。 */
enum { RO_MODIFY = 0, RO_CREATE, RO_REMOVE };
static int ro_kind(unsigned long nr) {
  switch (nr) {
    case __NR_mkdirat:
    case __NR_mknodat:
    case __NR_symlinkat:
    case __NR_linkat:
#ifdef __NR_mkdir
    case __NR_mkdir:
#endif
#ifdef __NR_mknod
    case __NR_mknod:
#endif
#ifdef __NR_symlink
    case __NR_symlink:
#endif
#ifdef __NR_link
    case __NR_link:
#endif
      return RO_CREATE;
    case __NR_unlinkat:
    case __NR_renameat:
#ifdef __NR_renameat2
    case __NR_renameat2:
#endif
#ifdef __NR_unlink
    case __NR_unlink:
#endif
#ifdef __NR_rmdir
    case __NR_rmdir:
#endif
#ifdef __NR_rename
    case __NR_rename:
#endif
      return RO_REMOVE;
    default: return RO_MODIFY;
  }
}
static int ro_blocks(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int argi, int follow) {
  if (!(mnt_of(t, e)->enforce & LR_MF_RDONLY)) return 0;
  char *h = NULL;
  if (!(mflags_of_arg(t, e, r, dirfd_arg, argi, follow, &h) & LR_MF_RDONLY)) {
    free(h);
    return 0;
  }
  unsigned long nr = lr_syscall(r);
  int kind = ro_kind(nr), block = 1;
  struct stat st;
  int exists = h && lstat(h, &st) == 0;
  if (h && kind != RO_MODIFY && !parent_exists(h)) block = 0;
  else if (kind == RO_CREATE && exists) block = 0;
  else if (kind == RO_MODIFY && h && !exists) block = 0;
  if (block && kind == RO_CREATE) { /* link 的旧名字得在（内核最先查它） */
    int od = -2, oa = -1, of = 0;
    if (nr == __NR_linkat) od = 0, oa = 1, of = ((int)lr_arg(r, 4) & 0x400 /* AT_SYMLINK_FOLLOW */) != 0;
#ifdef __NR_link
    if (nr == __NR_link) od = -1, oa = 0, of = 0;
#endif
    if (oa >= 0) {
      char *oh = NULL;
      mflags_of_arg(t, e, r, od, oa, of, &oh);
      if (oh && lstat(oh, &st) != 0) block = 0;
      free(oh);
    }
  }
  free(h);
  return block;
}
/* rename / link 的两头落在两层不同的挂载上：内核回 EXDEV，哪怕底下是同一个盘（mv 见了它退成拷贝 + 删）。
   只管 mount 模拟出来的那些层 —— -b 来的（项目目录、/dev…）跟 rootfs 之间照旧交给内核判（同一个盘上的照样直接改名）。 */
static int cross_mount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int d1, int a1, int d2, int a2) {
  lr_mnttab_t *m = mnt_of(t, e);
  if (!m->nemu || !lr_arg(r, a1) || !lr_arg(r, a2)) return 0;
  unsigned id[2] = { 0, 0 };
  const int da[2] = { d1, d2 }, aa[2] = { a1, a2 };
  for (int k = 0; k < 2; k++) {
    char *g = lr_read_str(e->pid, lr_arg(r, aa[k]));
    if (!g || !g[0]) { free(g); return 0; }
    char *abs = NULL;
    if (g[0] == '/') abs = strdup(g);
    else {
      char *bg = guest_dir_of(t, e, da[k] >= 0 ? (int)lr_arg(r, da[k]) : AT_FDCWD);
      if (bg) {
        size_t n = strlen(bg) + 1 + strlen(g) + 1;
        abs = malloc(n);
        if (abs) snprintf(abs, n, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, g);
        free(bg);
      }
    }
    free(g);
    char *c = abs ? lr_canon(view_of(t, e), t->io, abs, 1) : NULL;
    free(abs);
    char *sp = c ? lr_fsroot_to_session(fs_of(t, e), c) : NULL;
    free(c);
    if (!sp) return 0;
    id[k] = lr_mnt_cover(m, sp);
    free(sp);
  }
  return id[0] != id[1] && (lr_mnt_is_emulated(m, id[0]) || lr_mnt_is_emulated(m, id[1]));
}
#define XDEV_CHECK(d1, a1, d2, a2) \
  if (cross_mount(t, e, &r, d1, a1, d2, a2)) { noop(e->pid, &r, -EXDEV, &pending); break; }

#define RO_CHECK(dirfd_arg, argi, follow) \
  if (ro_blocks(t, e, &r, dirfd_arg, argi, follow)) { noop(e->pid, &r, -EROFS, &pending); break; }

/* open 一族撞上挂载的选项：0 = 放行；-EROFS（只读的层上要写 / 要建）；-EACCES（nodev 的层上开设备）。
   照内核：只读的文件系统上的设备节点、FIFO、socket 照样能开着写（写的不是这个文件系统）。 */
static int open_mount_check(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, long flags, int follow) {
  unsigned long en = mnt_of(t, e)->enforce;
  if (!(en & (LR_MF_RDONLY | LR_MF_NODEV))) return 0;
  char *h = NULL;
  unsigned long f = mflags_of_arg(t, e, r, dirfd_arg, path_arg, follow, &h);
  int rc = 0;
  struct stat st;
  int exists = h && stat(h, &st) == 0;
  if ((f & LR_MF_NODEV) && exists && (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode))) rc = -EACCES;
  else if (f & LR_MF_RDONLY) {
    int writes = (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC);
    /* 先后照内核：要建、上一级不在 ENOENT；已经有了又要「新建」（O_CREAT|O_EXCL）EEXIST —— 都交给内核报 */
    if (!exists) { if ((flags & O_CREAT) && parent_exists(h)) rc = -EROFS; }
    else if ((flags & O_CREAT) && (flags & O_EXCL)) rc = 0;
    else if (writes && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode))) rc = -EROFS;
  }
  free(h);
  return rc;
}

/* ── /proc/mounts、/proc/<pid>/mounts、mountinfo（2026-11-19那时写的「没做」）──────────
   App 给的 /proc/mounts 是一份写死的文件（-b 文件:/proc/mounts!，CLI options）：mount 模拟出来的那几层不在里面 ——
   `mount`（不带参数）、`df`、`findmnt` 看不见它们。而 /proc/self/mounts、/proc/self/mountinfo 没被那条绑定盖住，
   读到的是**宿主**（安卓）的整张挂载表，一百多行在 guest 里不存在的路径 —— GNU 的 df、findmnt 读的正是 mountinfo。
   现在这几个文件一起给同一份答案：App 那份（没有那条绑定就用宿主这个进程的）当底，接上这个进程所在命名空间里模拟出来的、
   它眼里的根底下的那几层（mounts.c 的 lr_mnt_render）。
   什么时候换：字面的 /proc/mounts（App 绑着的那个）只在真有模拟出来的挂载时才换（没有就让内核照旧开 App 那份，一个字都不碰）；
   self / <pid> 的 mounts、mountinfo 在「App 绑了那份」或者「有模拟出来的挂载」时换。问的是别的进程（不是我们跟着的）不换。 */
static char *read_whole(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f) return NULL;
  size_t n = 0, cap = 4096;
  char *b = malloc(cap);
  while (b) {
    size_t got = fread(b + n, 1, cap - n - 1, f);
    n += got;
    if (got == 0) break;
    if (n + 1 >= cap) {
      char *nb = realloc(b, cap * 2);
      if (!nb) { free(b); b = NULL; break; }
      b = nb;
      cap *= 2;
    }
  }
  fclose(f);
  if (b) b[n] = '\0';
  return b;
}

static char *guest_abs_at(lr_tracer_t *t, lr_tracee_t *e, long dirfd, const char *p); /* 定义在下面 */

static int open_proc_mounts(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, const char *pre_canon) {
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  /* Fast basename filter (called on every open). */
  const char *last = strrchr(probe, '/');
  last = last ? last + 1 : probe;
  if (strcmp(last, "mounts") != 0 && strcmp(last, "mountinfo") != 0 && strcmp(last, "mtab") != 0) { free(raw); return 0; }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!c) return 0;
  /* Match /proc/mounts and /proc/<self|thread-self|pid>[/task/<tid>]/<mounts|mountinfo>. */
  int literal = strcmp(c, "/proc/mounts") == 0, info = 0;
  lr_tracee_t *who = e;
  if (!literal) {
    char a[32], b[32], d[32];
    int n = 0;
    const lr_nsobj_t *pv = t->cli->fake_root ? proc_view(t, e, c) : NULL;
    if (sscanf(c, "/proc/%31[^/]/task/%31[0-9]/%31[a-z]%n", a, b, d, &n) == 3 && c[n] == '\0') {
      pid_t h = proc_num_host(pv, e, b);
      who = h ? lr_tracee_find(&t->tracees, h) : NULL;
    } else if (sscanf(c, "/proc/%31[^/]/%31[a-z]%n", a, d, &n) == 2 && c[n] == '\0') {
      if (strcmp(a, "self") != 0 && strcmp(a, "thread-self") != 0) {
        pid_t h = proc_num_host(pv, e, a);
        who = h ? lr_tracee_find(&t->tracees, h) : NULL;
      }
    } else {
      who = NULL;
    }
    if (who && strcmp(d, "mountinfo") == 0) info = 1;
    else if (!who || strcmp(d, "mounts") != 0) { free(c); return 0; }
  }
  free(c);
  const lr_mnttab_t *m = mnt_of(t, who);
  const char *app_file = NULL; /* App 绑在 /proc/mounts 上的那份文件（宿主路径） */
  int emulated = 0;
  for (size_t i = 0; i < m->cfg->nbind; i++) {
    if (m->info[i].kind != LR_MNT_APP || (m->info[i].flags & LR_MF_RDONLY)) emulated = 1;
    else if (strcmp(m->cfg->binds[i].guest, "/proc/mounts") == 0) app_file = m->cfg->binds[i].host;
  }
  if (literal ? !emulated : !(emulated || app_file)) return 0;
  char hostp[64];
  snprintf(hostp, sizeof hostp, "/proc/%d/mounts", (int)who->pid);
  char *base = read_whole(app_file ? app_file : hostp);
  if (!base) return 0;
  char *text = lr_mnt_render(m, fs_of(t, who)->root, base, info);
  free(base);
  return text ? serve_text(t, e, r, path_arg, text) : 0;
}

/* /proc/sysvipc/{sem,msg,shm}：给模拟出来的那三张表（semtab / msgtab / shmtab），不是宿主内核的。
   util-linux 的 ipcs 先读这三个文件、读不到才退回 *ctl：安卓上没有这个目录（内核没开 System V IPC），它走的是 *ctl、看见的是我们的；
   可在内核开着 System V 的机器上（容器、考卷），原样放过去它读到的是**宿主内核**的那几项 —— 跟 ipcmk 刚建的对不上，ipcrm 照着删还删不掉
   （2026-11-19 量到的）。两种机器上都给同一份：这台 Linux 自己的。 */
static int open_proc_sysvipc(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, const char *pre_canon) {
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) { free(raw); return 0; }
  const char *last = strrchr(probe, '/'); /* Fast basename filter (called on every open). */
  last = last ? last + 1 : probe;
  if (strcmp(last, "sem") != 0 && strcmp(last, "msg") != 0 && strcmp(last, "shm") != 0) { free(raw); return 0; }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  free(raw);
  if (!c) return 0;
  int which = strcmp(c, "/proc/sysvipc/sem") == 0 ? 1 : strcmp(c, "/proc/sysvipc/msg") == 0 ? 2 : strcmp(c, "/proc/sysvipc/shm") == 0 ? 3 : 0;
  free(c);
  if (!which) return 0;
  char *text = (t->ipcd && !e->ipc)
                   ? (which == 1 ? lr_ipcd_sem_proc(t->ipcd) : which == 2 ? lr_ipcd_msg_proc(t->ipcd) : lr_ipcd_shm_proc(t->ipcd))
                   : (which == 1 ? lr_sem_proc_text(lr_sem_tab_of(t, e)) : which == 2 ? lr_msg_proc_text(lr_msg_tab_of(t, e)) : lr_shm_proc_text(lr_shm_tab_of(t, e)));
  return text ? serve_text(t, e, r, path_arg, text) : 0;
}

/* ── 模拟的 tmpfs 的设备号（mounts.h 的 lr_tmpfs_t）──────────────────────────────
   stat 族：问的那个名字（或描述符）在一个模拟的 tmpfs 里，出口把 st_dev 换成那个 tmpfs 的号。入口记宿主路径（e->stat_host）：
   带路径的在翻译之后读回参数里那条（已经是宿主的绝对路径），没有路径的读 /proc/<pid>/fd/<n>。一个 tmpfs 都没挂着时什么都不做。 */
static void stash_stat_host(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int path_arg, int fd, int follow) {
  free(e->stat_host);
  e->stat_host = NULL;
  e->stat_follow = follow;
  if (!lr_tmpfs_any() && !t->cli->fake_root) return; /* -0：出口要报记下的属主 */
  if (path_arg >= 0) {
    char *h = lr_read_str(e->pid, lr_arg(r, path_arg));
    if (h && h[0] == '/') { e->stat_host = h; return; }
    free(h);
  }
  if (fd >= 0) {
    char link[64], buf[4096];
    snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)e->pid, fd);
    ssize_t n = readlink(link, buf, sizeof buf - 1);
    if (n > 0) { buf[n] = '\0'; e->stat_host = strdup(buf); }
    e->stat_follow = 1;
  }
}

/* 内核往 struct stat 的 st_dev 里写的那个编码（new_encode_dev）：主设备号 0、次设备号 minor。 */
static uint64_t encode_dev0(unsigned long minor) { return (minor & 0xff) | ((uint64_t)(minor & ~0xfful) << 12); }

/* access 一族问 W_OK：仓库里的真文件是只读的，内核会说不能写 —— 按原来的权限答（原来属主能写就把 W_OK 摘掉，剩下的交给内核）。 */
static void cow_access(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int dirfd_arg, int path_arg, int mode_arg) {
  long mode = (long)lr_arg(r, mode_arg);
  if (!(mode & W_OK)) return;
  char tgt[4096];
  if (cow_link_arg(t, e, r, dirfd_arg, path_arg, tgt, sizeof tgt) && (lr_cow_mode(tgt) & 0200))
    lr_set_arg(r, mode_arg, (unsigned long)(mode & ~(long)W_OK));
}

/* tracer 的 struct stat = tracee 拿到的内核那份（l2s 链接的 stat 原样写过去靠的就是这一条）。
   bionic / musl / glibc 在 aarch64、x86_64 上都照内核布局定义；对不上就编不过，不会悄悄写坏 guest 的内存。 */
_Static_assert(sizeof(struct stat) == LR_KSTAT_SIZE, "struct stat 跟内核的不一样大");
_Static_assert(offsetof(struct stat, st_mode) == LR_STAT_MODE_OFF, "st_mode 偏移跟内核的不一样");
_Static_assert(offsetof(struct stat, st_nlink) == LR_STAT_NLINK_OFF, "st_nlink 偏移跟内核的不一样");
_Static_assert(sizeof(((struct stat *)0)->st_nlink) == LR_STAT_NLINK_SIZE, "st_nlink 宽度跟内核的不一样");
_Static_assert(offsetof(struct stat, st_uid) == LR_STAT_UID_OFF, "st_uid 偏移跟内核的不一样");

/* -0 下 stat 报的属主：**问的那条线程自己的文件系统身份**（fsuid / fsgid，平时就是有效的那个）。
   真文件全归 App 那一个真 uid，没有第二个身份可记；所以 guest 里谁问都答「是你的」——
   root 问照旧是 0（sshd 那类按属主认 root 的：/var/empty 不假的话报宿主 uid 而挂），
   降了权的问是它自己：PostgreSQL 核「数据目录的属主 == 有效 uid」，原来一律报 0，
   `su postgres -c initdb` 跑到 bootstrap 就「data directory has wrong ownership」。
   跟内核的出入：A 建的文件 B 来问也说是 B 的（没有属主表）；chown 照旧是 no-op。
   （上面是那时候的 起属主记下来了 起没记过的归 root —— 见下面「文件的属主」那一段。） */
/***记下了的报记下的**（文件的属主那一段）；没记过的照上面这样。在问的那个那一层里看 */
static int own_get(const char *host, int follow, lr_owner_t *o, struct stat *stp);
static void owner_of(const lr_tracee_t *e, const char *host, int follow, uint32_t *u, uint32_t *g) {
  lr_owner_t o;
  lr_owner_show(&e->cred, own_get(host, follow, &o, NULL) ? &o : NULL, u, g);
}

/* stat 族出口：
   - -l：l2s 链接报回普通文件 + 记账数（mode/nlink）。
   - -0：假 root —— st_uid/st_gid 报问的那条线程自己的 fsuid / fsgid（owner_uid 上面那段）。
   写之前先按 st_buf 核对（入口 stash 的地址跟出口参数一致才写）。 */
static void fake_stat_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int buf_arg) {
  if (!t->cli->link2symlink && !t->cli->fake_root) return;
  if (lr_ret(r) != 0) return;
  if (lr_arg(r, buf_arg) != e->st_buf) return; /* 别的线程先交了差 */
  unsigned char b[LR_STAT_BUF_SIZE];
  if (lr_read_mem(e->pid, e->st_buf, b, sizeof b) != 0) return;
  int dirty = 0;
  if (t->cli->link2symlink && e->st_path) {
    /* l2s 链接：整份换成真文件的 stat（只改 mode / nlink 的话，大小、inode 还是符号链接自己的）。
       tracer 自己的 struct stat 就是内核那份布局（下面的 _Static_assert 钉着），原样写过去。 */
    struct stat st;
    if (lr_l2s_fake_stat(&t->l2s, e->st_path, &st)) {
      if (t->cli->fake_root) {
        char tgt[4096];
        uint64_t nl;
        uint32_t u, g; /* 硬链接（l2s）：几个名字是同一个文件 —— 属主记在背后那份真文件上 */
        owner_of(e, lr_l2s_lookup(&t->l2s, e->st_path, tgt, sizeof tgt, &nl) ? tgt : NULL, 1, &u, &g);
        st.st_uid = u;
        st.st_gid = g;
      }
      lr_write_mem(e->pid, e->st_buf, &st, sizeof st);
      free(e->st_path);
      e->st_path = NULL;
      return;
    }
  }
  if (t->cli->link2symlink && e->st_path) {
    /* 写时复制的共享链接：整份换成那份内容的 stat，mode 换回原来的、nlink 报 1（每个名字逻辑上是它自己的文件） */
    struct stat st;
    if (lr_cow_fake_stat(&t->cow, e->st_path, &st)) {
      if (t->cli->fake_root) {
        uint32_t u, g; /* 写时复制：每个名字是它自己的文件 —— 属主记在那个链接自己身上 */
        owner_of(e, e->st_path, 0, &u, &g);
        st.st_uid = u;
        st.st_gid = g;
      }
      lr_write_mem(e->pid, e->st_buf, &st, sizeof st);
      free(e->st_path);
      e->st_path = NULL;
      return;
    }
  }
  {
    /* 没有路径的 stat，描述符背后是共享仓库里的一份内容：mode 换回原来的、nlink 报 1 */
    char tgt[4096];
    if (e->st_fd >= 0 && cow_fd(t, e, e->st_fd, tgt, sizeof tgt)) {
      uint32_t m = S_IFREG | (uint32_t)(lr_cow_mode(tgt) & 07777);
      memcpy(b + LR_STAT_MODE_OFF, &m, 4);
      uint64_t one = 1;
      memcpy(b + LR_STAT_NLINK_OFF, &one, LR_STAT_NLINK_SIZE);
      dirty = 1;
    }
    e->st_fd = -1;
  }
  if (t->cli->fake_root) {
    uint32_t u, g;
    owner_of(e, e->stat_host, e->stat_follow, &u, &g);
    memcpy(b + LR_STAT_UID_OFF, &u, 4);
    memcpy(b + LR_STAT_GID_OFF, &g, 4);
    dirty = 1;
  }
  if (e->stat_host) {
    const lr_tmpfs_t *tf = lr_tmpfs_of_host(e->stat_host);
    if (tf) {
      uint64_t dev = encode_dev0(tf->dev);
      memcpy(b, &dev, 8); /* st_dev 在最前面，两个架构都是 8 字节 */
      dirty = 1;
    }
    free(e->stat_host);
    e->stat_host = NULL;
  }
  if (dirty) lr_write_mem(e->pid, e->st_buf, b, sizeof b);
  free(e->st_path);
  e->st_path = NULL;
}

/* statx 出口：mask 里要了哪几个字段才写哪几个（内核只保证 mask 里的有效）。
   -l 报 mode/nlink，-0 报 uid/gid = 问的那条线程的 fsuid / fsgid。 */
static void statx_apply_mnt_id(lr_tracer_t *t, lr_tracee_t *e, unsigned long mask, unsigned char *sx) {
  if (!e->st_mnt_sess) return;
  if (mask & (0x1000ul | 0x4000ul)) {
    uint64_t uniq_id = 0;
    uint32_t old_id = 0;
    lr_mnt_cover_uniq(mnt_of(t, e), e->st_mnt_sess, &uniq_id, &old_id);
    uint64_t mval = (mask & 0x4000ul) ? uniq_id : (uint64_t)old_id;
    uint32_t mbit = (mask & 0x4000ul) ? 0x4000u : 0x1000u;
    if (sx) {
      uint32_t sm = 0;
      memcpy(&sm, sx, 4);
      sm = (sm & ~0x5000u) | mbit;
      memcpy(sx, &sm, 4);
      memcpy(sx + 144, &mval, 8);
    } else {
      uint32_t sm = 0;
      if (lr_read_mem(e->pid, e->st_buf, &sm, 4) == 0) {
        sm = (sm & ~0x5000u) | mbit;
        lr_write_mem(e->pid, e->st_buf, &sm, 4);
        lr_write_mem(e->pid, e->st_buf + 144, &mval, 8);
      }
    }
  }
  free(e->st_mnt_sess);
  e->st_mnt_sess = NULL;
}

static void fake_statx_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!t->cli->link2symlink && !t->cli->fake_root && !e->st_mnt_sess) return;
  if (lr_ret(r) != 0) { free(e->st_mnt_sess); e->st_mnt_sess = NULL; return; }
  if (lr_arg(r, 4) != e->st_buf) { free(e->st_mnt_sess); e->st_mnt_sess = NULL; return; }
  unsigned long mask = lr_arg(r, 3); /* statx(dirfd, path, flags, mask, buf) */
  int wrote = 0;
  if (t->cli->link2symlink && e->st_path) {
    /* l2s 链接：按 guest 要的那几格问内核一遍真文件，整份写过去，nlink 换成记账数 */
    char tgt[4096];
    uint64_t nlink;
    unsigned char sx[256]; /* struct statx 的公开 UAPI 大小 */
    if (lr_l2s_lookup(&t->l2s, e->st_path, tgt, sizeof tgt, &nlink) &&
        syscall(__NR_statx, AT_FDCWD, tgt, 0, (unsigned)mask, sx) == 0) {
      uint32_t nl = (uint32_t)nlink;
      memcpy(sx + LR_STATX_NLINK_OFF, &nl, 4);
      if (t->cli->fake_root) {
        uint32_t u, g;
        owner_of(e, tgt, 1, &u, &g);
        memcpy(sx + LR_STATX_UID_OFF, &u, 4);
        memcpy(sx + LR_STATX_GID_OFF, &g, 4);
      }
      statx_apply_mnt_id(t, e, mask, sx);
      lr_write_mem(e->pid, e->st_buf, sx, sizeof sx);
      free(e->st_path);
      e->st_path = NULL;
      return;
    }
  }
  if (t->cli->link2symlink) {
    /* 写时复制的共享链接（有路径）或者描述符背后是共享仓库里的一份内容（AT_EMPTY_PATH）：按 guest 要的那几格问那份内容，
       mode 换回原来的、nlink 报 1 */
    char tgt[4096];
    int hit = 0;
    if (e->st_path) hit = lr_cow_link_of(&t->cow, e->st_path, tgt, sizeof tgt);
    else if (e->st_fd >= 0) hit = cow_fd(t, e, e->st_fd, tgt, sizeof tgt);
    e->st_fd = -1;
    unsigned char sx[256];
    if (hit && syscall(__NR_statx, AT_FDCWD, tgt, 0, (unsigned)mask, sx) == 0) {
      uint16_t m16 = (uint16_t)(S_IFREG | (lr_cow_mode(tgt) & 07777));
      memcpy(sx + LR_STATX_MODE_OFF, &m16, 2);
      uint32_t one = 1;
      memcpy(sx + LR_STATX_NLINK_OFF, &one, 4);
      if (t->cli->fake_root) {
        uint32_t u, g;
        owner_of(e, e->st_path, 0, &u, &g);
        memcpy(sx + LR_STATX_UID_OFF, &u, 4);
        memcpy(sx + LR_STATX_GID_OFF, &g, 4);
      }
      statx_apply_mnt_id(t, e, mask, sx);
      lr_write_mem(e->pid, e->st_buf, sx, sizeof sx);
      free(e->st_path);
      e->st_path = NULL;
      return;
    }
  }
  if (t->cli->fake_root) {
    uint32_t u, g;
    owner_of(e, e->stat_host, e->stat_follow, &u, &g);
    if (mask & LR_STATX_UID) {
      lr_write_mem(e->pid, e->st_buf + LR_STATX_UID_OFF, &u, 4);
      wrote = 1;
    }
    if (mask & LR_STATX_GID) {
      lr_write_mem(e->pid, e->st_buf + LR_STATX_GID_OFF, &g, 4);
      wrote = 1;
    }
  }
  if (e->stat_host) {
    const lr_tmpfs_t *tf = lr_tmpfs_of_host(e->stat_host);
    if (tf) {
      uint32_t mm[2] = { 0, (uint32_t)tf->dev }; /* stx_dev_major@136、stx_dev_minor@140 */
      lr_write_mem(e->pid, e->st_buf + 136, mm, sizeof mm);
    }
    free(e->stat_host);
    e->stat_host = NULL;
  }
  statx_apply_mnt_id(t, e, mask, NULL);
  (void)wrote;
  free(e->st_path);
  e->st_path = NULL;
}

/* renameat 入口：new 现在是 l2s 链接的话记下 target，出口 rc==0 时记账。 */
static void stash_rename_over(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int new_dirfd_arg, int new_arg) {
  if (!t->cli->link2symlink) return;
  free(e->ren_ov);
  e->ren_ov = NULL;
  char *nh = path_of(t, e, r, new_dirfd_arg, new_arg, 0);
  if (!nh) return;
  char tgt[4096];
  ssize_t tl = readlink(nh, tgt, sizeof tgt - 1);
  free(nh);
  if (tl < 0) return;
  tgt[tl] = '\0';
  if (lr_l2s_target_in(&t->l2s, tgt)) e->ren_ov = strdup(tgt);
}

/* getdents 出口：pid 命名空间里挂的 proc 的根、/proc/<号>/task —— 进程（线程）的目录名换成那一层的号、看不见的去掉。
   是哪一个挂载开的照描述符的账（g_rec，第一次 mount 之后才记 —— 挂 proc 就是一次 mount）。这一批一个都没剩（还没读完）：寄存器换回去、
   pc 退回 svc，这一条重来（回 1）—— 回 0 的话程序以为读完了 */
static void restore_args(lr_tracee_t *e, lr_regs_t *r, unsigned long nr);
static int pid_dirent_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int legacy) {
  long rc = lr_ret(r);
  if (!t->cli->fake_root || !g_rec_on || rc <= 0 || rc > (1 << 20) || e->gd_fd < 0) return 0;
  struct stat st;
  pid_t tg = tg_of(e);
  if (live_stat(e->pid, e->gd_fd, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
  const fdrec_t *rec = rec_find(tg, e->gd_fd, st.st_dev, st.st_ino);
  if (!rec || !rec->guest) return 0;
  const lr_nsobj_t *pv = proc_view(t, e, rec->guest);
  if (!pv) return 0;
  /* 根（挂载点本身）或者 <号>/task：看宿主那条路径 */
  char link[64], dir[4096];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)e->pid, e->gd_fd);
  ssize_t dl = readlink(link, dir, sizeof dir - 1);
  if (dl <= 0) return 0;
  dir[dl] = 0;
  char *end = NULL;
  if (strcmp(dir, "/proc") != 0 && !(strncmp(dir, "/proc/", 6) == 0 && strtol(dir + 6, &end, 10) > 0 && end && !strcmp(end, "/task"))) return 0;
  unsigned char *buf = malloc((size_t)rc);
  if (!buf) return 0;
  if (lr_read_mem(e->pid, lr_arg(r, 1), buf, (size_t)rc) != 0) { free(buf); return 0; }
  long w = lr_pidns_fix_dirents(pv, buf, rc, legacy);
  if (w > 0) lr_write_mem(e->pid, lr_arg(r, 1), buf, (size_t)w);
  free(buf);
  if (w == 0) { /* 一个都没剩：重来 */
    restore_args(e, r, lr_syscall(r));
    lr_set_arg(r, 0, (unsigned long)e->gd_fd);
    lr_set_syscall(r, lr_syscall(r));
    lr_syscall_rewind(r);
    lr_setregs(e->pid, r);
    return 1;
  }
  lr_set_ret(r, w);
  lr_setregs(e->pid, r);
  return 0;
}

/* getdents 出口：DT_LNK 的目录项 readlink 一看指向 l2s 就改成 DT_REG（0004 的行为）。
   d_type 跟着 lstat 走 —— 真的符号链接不动。 */
static void fake_dirent_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int legacy) {
  if (!t->cli->link2symlink) return;
  long rc = lr_ret(r);
  if (t->verbose >= 3)
    fprintf(stderr, "[tracer] getdents exit pid=%d legacy=%d rc=%ld rsi=%lx fd=%d\n",
            e->pid, legacy, rc, lr_arg(r, 1), e->gd_fd);
  if (rc <= 0 || rc > (1 << 20) || e->gd_fd < 0) return;
  char link[64];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", e->pid, e->gd_fd);
  char dir[4096];
  ssize_t dl = readlink(link, dir, sizeof dir - 1);
  if (dl < 0) return;
  dir[dl] = '\0';
  unsigned char *buf = malloc((size_t)rc);
  if (!buf) return;
  if (lr_read_mem(e->pid, lr_arg(r, 1), buf, (size_t)rc) != 0) { free(buf); return; }
  long o = 0;
  while (o + (legacy ? 18 : 20) <= rc) {
    unsigned short reclen;
    /* 两种格式的 d_reclen 都在 +16（老格式的 ino/off 是 unsigned long） */
    memcpy(&reclen, buf + o + 16, 2);
    size_t name_off = legacy ? 18 : 19;
    if (reclen < name_off + 1 || o + reclen > rc) break;
    unsigned char *type = legacy ? buf + o + reclen - 1 : buf + o + 18;
    if (*type == LR_DT_LNK) {
      const char *name = (const char *)(buf + o + name_off);
      size_t nl = 0;
      while (name[nl] && nl < (size_t)reclen - name_off) nl++;
      char *full = malloc((size_t)dl + 1 + nl + 1);
      if (full) {
        snprintf(full, (size_t)dl + 2 + nl, "%s/%s", dir, name);
        char tgt[4096];
        ssize_t tl = readlink(full, tgt, sizeof tgt - 1);
        if (tl > 0) {
          tgt[tl] = '\0';
          if (lr_l2s_target_in(&t->l2s, tgt) || lr_cow_target_in(&t->cow, tgt)) *type = LR_DT_REG;
        }
        free(full);
      }
    }
    o += reclen;
  }
  lr_write_mem(e->pid, lr_arg(r, 1), buf, (size_t)rc);
  free(buf);
}

/* ── 假 root 下的 mount / umount / chroot / pivot_root─────────────────────────
   Unprivileged host processes receive EPERM from the kernel; under fake root
   的样子做 —— 原版这几个都回「成功」（黑盒量的）—— **但 mount 不学原版的「装成功」**（同一天改的）。规矩是：
   真 root 会失败的（路径不存在、类型根本不存在、不是挂载点……）照样失败；真 root 会成功、模拟得出来的就真做
   （bind、rbind、tmpfs、proc 那类、chroot、pivot_root）；**模拟不出来的（挂一块磁盘、overlay、remount 改选项……）
   回 EPERM** —— 那是这个 App 的用户在内核上本来就拿到的答案；原版回「成功」却什么都没挂，程序会被骗着往下走。
   App 自己的绑定（-b 来的 /proc、/dev、项目目录、l2s）不许卸、不许搬：EBUSY —— 原版会真卸掉，
   整个会话（连外面的 shell）的 /proc 就没了。语义在 mounts.h。 */

#define LR_MS_REMOUNT 32ul
#define LR_MS_BIND 4096ul
#define LR_MS_MOVE 8192ul
#define LR_MS_REC 16384ul
#define LR_MS_PROPAGATION ((1ul << 17) | (1ul << 18) | (1ul << 19) | (1ul << 20)) /* UNBINDABLE PRIVATE SLAVE SHARED */
#define LR_MNT_FORCE 1
#define LR_MNT_DETACH 2
#define LR_MNT_EXPIRE 4
#define LR_UMOUNT_NOFOLLOW 8

/* 路径参数 → 这个进程眼里规范的 guest 路径（符号链接按 guest 语义追完）。相对的接在 cwd 后面。
   失败返回 NULL，*err 填错误码（读不出 -EFAULT；空串、cwd 在根外面 -ENOENT）。 */
static char *canon_arg(lr_tracer_t *t, lr_tracee_t *e, unsigned long addr, int follow, int *err) {
  char *g = addr ? lr_read_str(e->pid, addr) : NULL;
  if (!g) { *err = -EFAULT; return NULL; }
  if (!g[0]) { free(g); *err = -ENOENT; return NULL; }
  const lr_pathcfg_t *v = view_of(t, e);
  char *abs = g;
  if (g[0] != '/') {
    char *bg = guest_dir_of(t, e, AT_FDCWD); /* 账上记着 chdir 进去的是哪一层的话照它（bind 出来的两层宿主路径一样） */
    if (!bg) { free(g); *err = -ENOENT; return NULL; }
    size_t n = strlen(bg) + 1 + strlen(g) + 1;
    abs = malloc(n);
    if (abs) snprintf(abs, n, "%s/%s", strcmp(bg, "/") == 0 ? "" : bg, g);
    free(bg);
    free(g);
    if (!abs) { *err = -ENOMEM; return NULL; }
  }
  char *c = lr_canon(v, t->io, abs, !follow);
  free(abs);
  if (!c) *err = -ENOENT;
  return c;
}

/* 规范的 guest 路径在宿主上 stat（follow = 0 时 lstat）。0 或 -errno。 */
static int guest_stat(lr_tracer_t *t, lr_tracee_t *e, const char *c, int follow, struct stat *st) {
  char *h = lr_guest_to_host(view_of(t, e), c);
  if (!h) return -ENOMEM;
  int rc = (follow ? stat(h, st) : lstat(h, st)) == 0 ? 0 : -errno;
  free(h);
  return rc;
}

/* 一个线程组（共用 fs 的那一伙，CLONE_FS）换一个新根。 */
static int set_root_of_group(lr_tracer_t *t, lr_tracee_t *e, const char *root) {
  lr_fsroot_t *nf = lr_fsroot_new(root);
  if (!nf) return -ENOMEM;
  pid_t tg = lr_tgid_of(e->pid);
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
    if (q != e && (tg <= 0 || lr_tgid_of(q->pid) != tg)) continue;
    lr_fsroot_unref(q->fs);
    q->fs = lr_fsroot_ref(nf);
  }
  lr_fsroot_unref(nf);
  return 0;
}

static int do_chroot(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!privileged(t, e, LR_CAP_SYS_CHROOT)) return -EPERM;
  int err = 0;
  char *c = canon_arg(t, e, lr_arg(r, 0), 1, &err);
  if (!c) return err;
  struct stat st;
  int rc = guest_stat(t, e, c, 1, &st);
  if (rc == 0 && !S_ISDIR(st.st_mode)) rc = -ENOTDIR;
  if (rc == 0) {
    char *s = lr_fsroot_to_session(fs_of(t, e), c);
    rc = s ? set_root_of_group(t, e, s) : -ENOMEM;
    if (rc == 0 && t->verbose >= 2) fprintf(stderr, "leanroot: chroot %s（会话坐标 %s）\n", c, s);
    free(s);
  }
  free(c);
  return rc;
}

/* 伪文件系统那类：挂的是会话里那个目录对应的宿主路径。 */
static const char *pseudo_fs_dir(const char *type) {
  static const char *const map[][2] = {
      {"proc", "/proc"},          {"sysfs", "/sys"},
      {"devtmpfs", "/dev"},       {"devpts", "/dev/pts"},
      {"mqueue", "/dev/mqueue"},  {"hugetlbfs", "/dev/hugepages"},
      {"cgroup", "/sys/fs/cgroup"}, {"cgroup2", "/sys/fs/cgroup"},
      {"securityfs", "/sys/kernel/security"}, {"debugfs", "/sys/kernel/debug"},
      {"tracefs", "/sys/kernel/tracing"}, {"pstore", "/sys/fs/pstore"},
      {"bpf", "/sys/fs/bpf"},     {"configfs", "/sys/kernel/config"},
      {"fusectl", "/sys/fs/fuse/connections"}, {"efivarfs", "/sys/firmware/efi/efivars"},
      {"binfmt_misc", "/proc/sys/fs/binfmt_misc"},
  };
  for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
    if (strcmp(type, map[i][0]) == 0) return map[i][1];
  return NULL;
}

/* /proc/filesystems 里这个类型：0 没有；1 有、不要设备（行首 nodev）；2 有、要一块设备（ext4 那类）。
   读不了算 1（不拿读不了当证据）。 */
static int fs_type_kind(const char *type) {
  FILE *f = fopen("/proc/filesystems", "r");
  if (!f) return 1;
  char line[256];
  int kind = 0;
  while (!kind && fgets(line, sizeof line, f)) {
    char *tab = strrchr(line, '\t');
    char *name = tab ? tab + 1 : line;
    name[strcspn(name, "\n")] = '\0';
    if (strcmp(name, type) == 0) kind = strncmp(line, "nodev", 5) == 0 ? 1 : 2;
  }
  fclose(f);
  return kind;
}

/* `<tmp>/m/<tracer 的 pid>-<号>` 是模拟的 tmpfs 背后的目录，tracer 收场时删。被 SIGKILL 掉的 tracer 来不及删（App 划掉、系统回收）——
   名字里那个 pid 已经不在了的，连内容一起删（跟 sysvshm.c 收拾 `sysv-<pid>` 同一个办法）。还在的、认不出的不碰。 */
static void sweep_stale_tmpfs(const char *mdir) {
  DIR *d = opendir(mdir);
  if (!d) return;
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    char *end = NULL;
    long pid = strtol(de->d_name, &end, 10);
    if (pid <= 0 || !end || *end != '-' || end[1] < '0' || end[1] > '9') continue;
    if (pid == (long)getpid() || kill((pid_t)pid, 0) == 0 || errno != ESRCH) continue;
    char p[4096];
    if (snprintf(p, sizeof p, "%s/%s", mdir, de->d_name) < (int)sizeof p) lr_rm_rf(p);
  }
  closedir(d);
}

/* 新挂一个文件系统（不是 bind / move / remount / 改传播属性）。ts 是挂载点的会话坐标；mflags 是这一层的选项（LR_MF_*）。 */
static int new_mount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, const char *ts, const char *type, const char *data, unsigned long mflags) {
  if (!type || !type[0]) return -EINVAL;
  lr_mnttab_t *m = mnt_of(t, e);
  /* Match Linux mount_capable() / filesystem get_tree() semantics:
     tmpfs/ramfs/devpts/overlay/fuse require CAP_SYS_ADMIN in the caller's userns;
     proc/sysfs/mqueue/cgroup require CAP_SYS_ADMIN in the userns owning the
     corresponding active namespace; all other types require the initial userns. */
  if (!strcmp(type, "tmpfs") || !strcmp(type, "ramfs") || pseudo_fs_dir(type) || fs_type_kind(type)) {
    lr_userns_t *need_ns = NULL;
    if (!strcmp(type, "tmpfs") || !strcmp(type, "ramfs") || !strcmp(type, "devpts") ||
        !strcmp(type, "overlay") || !strcmp(type, "fuse")) {
      need_ns = e->cred.ns;
    } else if (!strcmp(type, "proc")) {
      need_ns = e->pidns ? e->pidns->owner : NULL;
    } else if (!strcmp(type, "sysfs")) {
      need_ns = e->netns ? e->netns->owner : NULL;
    } else if (!strcmp(type, "mqueue")) {
      need_ns = e->ipc ? e->ipc->owner : NULL;
    } else if (!strcmp(type, "cgroup") || !strcmp(type, "cgroup2")) {
      need_ns = e->cgns ? e->cgns->owner : NULL;
    }
    if (!lr_creds_ns_capable(&e->cred, need_ns, LR_CAP_SYS_ADMIN)) return -EPERM;
  }
  /* 列表（/proc/mounts）第一列：照调用者给的那个「设备」名；没给就用类型名 */
  char *srcname = lr_arg(r, 0) ? lr_read_str(e->pid, lr_arg(r, 0)) : NULL;
  const char *label = srcname && srcname[0] ? srcname : type;
  int rc;
  if (strcmp(type, "tmpfs") == 0 || strcmp(type, "ramfs") == 0) {
    /* tmp 下一个新的空目录，卸掉时连内容一起删。权限照 mode= 选项，默认跟内核一样 */
    mode_t mode = strcmp(type, "tmpfs") == 0 ? 01777 : 0755;
    const char *mo = data ? strstr(data, "mode=") : NULL;
    if (mo && (mo == data || mo[-1] == ',')) mode = (mode_t)strtoul(mo + 5, NULL, 8) & 07777;
    static unsigned serial; /* 目录名：tracer 的 pid + 一个只增的号（两个命名空间各挂一个也不撞） */
    char dir[4096];
    snprintf(dir, sizeof dir, "%s/m", t->tmp_dir);
    mkdir(dir, 0700);
    if (serial == 0) sweep_stale_tmpfs(dir); /* 这个 tracer 头一回挂 tmpfs：上一回被杀掉的 tracer 留下的（它来不及删）顺手收掉 */
    snprintf(dir, sizeof dir, "%s/m/%d-%u", t->tmp_dir, (int)getpid(), ++serial);
    if (mkdir(dir, 0700) != 0 || chmod(dir, mode) != 0) { rc = -errno; goto out; }
    lr_tmpfs_t *tf = lr_tmpfs_new(dir);
    lr_mntopt_t opt = { tf, mflags, type, label, NULL, 0, { 0, 0, 0 } };
    if (!tf) { lr_rm_rf(dir); rc = -ENOMEM; goto out; }
    tf->owner = lr_userns_ref(e->cred.ns); /* 归挂它的那一层（不带 MS_BIND 的 remount 要在那一层有能力） */
    long at = lr_mnt_add(m, ts, dir, LR_MNT_TMPFS, &opt);
    rc = at < 0 ? -ENOMEM : 0;
    lr_tmpfs_unref(tf); /* 挂上了的话那一层自己拿着一个；没挂上这就是最后一个，目录一起删 */
    if (at >= 0) {
      unsigned id = m->info[at].id;
      g_rec_on = 1;
      if (lr_mnt_propagate(m, &id, 1) != 0) rc = -ENOMEM; /* 挂在 shared 的层上：往同组、下级传 */
    }
    goto out;
  }
  const char *pd = pseudo_fs_dir(type);
  if (pd) {
    char *h = lr_resolve(cfg_of(t, e), t->io, pd, 0);
    lr_mntopt_t opt = { NULL, mflags, type, label, NULL, lr_mnt_sb_at(m, pd), { 0, 0, 0 } };
    long at = h ? lr_mnt_add(m, ts, h, LR_MNT_BIND, &opt) : -1;
    rc = at >= 0 ? 0 : -ENOMEM;
    free(h);
    /* 在别的 pid 命名空间里挂的 proc：那一层的（目录名、号照它翻） */
    if (at >= 0 && !strcmp(type, "proc") && e->pidns) m->cfg->binds[at].pidview = e->pidns;
    if (at >= 0) {
      unsigned id = m->info[at].id;
      g_rec_on = 1;
      if (lr_mnt_propagate(m, &id, 1) != 0) rc = -ENOMEM;
    }
    goto out;
  }
  int kind = fs_type_kind(type);
  if (kind == 0) { rc = -ENODEV; goto out; }
  if (kind == 2) {
    /* 要一块设备的（ext4、vfat……）：设备得在、得是块设备 —— 真 root 也是先查这个 */
    int err = 0;
    char *src = canon_arg(t, e, lr_arg(r, 0), 1, &err);
    if (!src) { rc = err == -EFAULT ? -ENOTBLK : err; goto out; }
    struct stat st;
    rc = guest_stat(t, e, src, 1, &st);
    free(src);
    if (rc != 0) goto out;
    if (!S_ISBLK(st.st_mode)) { rc = -ENOTBLK; goto out; }
  }
  /* 模拟不出来（挂一块磁盘、overlay、fuse……）：不装成功（用户定的「mount 不学」），回内核本来就给这个用户的 EPERM */
  if (t->verbose >= 1) fprintf(stderr, "leanroot: mount -t %s %s：模拟不出来，回 EPERM\n", type, ts);
  rc = -EPERM;
out:
  free(srcname);
  return rc;
}

static int do_mount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  unsigned long flags = lr_arg(r, 3);
  /* 这一趟头一回要往表里加一层（bind、新挂、搬）：先照**现在的**表把已经开着的描述符、当前目录记进账——
     现在宿主路径还认得准是哪一层；挂上之后同一个目录 bind 出来的两层宿主路径一样，再推就可能认错（原来就这么认错过） */
  if (!g_rec_on && !(flags & (LR_MS_REMOUNT | LR_MS_PROPAGATION))) {
    rec_reconcile(t);
    g_rec_on = 1;
  }
  lr_mnttab_t *m = mnt_of(t, e);
  int err = 0, rc = 0;
  char *tgt = canon_arg(t, e, lr_arg(r, 1), 1, &err);
  if (!tgt) return err;
  struct stat tst;
  rc = guest_stat(t, e, tgt, 1, &tst);
  lr_fsroot_t *f = fs_of(t, e);
  char *ts = rc == 0 ? lr_fsroot_to_session(f, tgt) : NULL;
  if (rc == 0 && !ts) rc = -ENOMEM;
  char *type = NULL, *data = NULL, *src = NULL, *ss = NULL, *sh = NULL;
  if (rc != 0) goto out;
  /* mount(2) 判断「这次是干什么」的顺序：REMOUNT、BIND、传播属性、MOVE，都不是才是新挂 */
  if (flags & LR_MS_REMOUNT) {
    /* 改一层已经挂着的选项（2026-11-19；原来一律 EPERM）。只读 / 不许执行 / 不许设备是真执行的（ro_blocks、do_execve、open）；
       nosuid 在 ptrace 下本来就成立；时间戳那几个记下来、列出来。不是挂载点照内核 EINVAL（这个进程眼里的根也算挂载点）。
       带着文件系统自己的选项（data）的：tmpfs 的 size= / mode= 之类认下不管（目录还是那个目录）；别的文件系统的选项
       （proc 的 hidepid=……）模拟不出来 —— 照旧 EPERM，不装成功。 */
    long top = lr_mnt_top(m, ts);
    data = lr_arg(r, 4) ? lr_read_str(e->pid, lr_arg(r, 4)) : NULL;
    int is_tmpfs = top >= 0 && m->info[top].tmp != NULL;
    int bind = (flags & LR_MS_BIND) != 0; /* 带 MS_BIND：只改这一层；不带：整个文件系统 */
    if (top < 0 && strcmp(tgt, "/") != 0) rc = -EINVAL;
    else if (!bind && data && data[0] && !is_tmpfs) rc = -EPERM;
    /* 这个进程眼里的根、上面没挂着东西：会话的 rootfs 本身（没换过根），或者 chroot 进去的一个普通目录 ——
       后一种在内核上不是挂载点（EINVAL） */
    else if (top < 0 && strcmp(ts, "/") != 0) rc = -EINVAL;
    /* 不带 MS_BIND：要在那个文件系统的属主那一层有能力（内核 do_remount 的 sb->s_user_ns；只有模拟的 tmpfs 记着属主，
       别的归最外面那一层 —— 用户命名空间里改不了外面挂的） */
    else if (!bind && !lr_creds_ns_capable(&e->cred, lr_mnt_sb_owner_at(m, top >= 0 ? ts : "/"), LR_CAP_SYS_ADMIN)) rc = -EPERM;
    else {
      lr_mnt_use_t *u = NULL;
      size_t nu = (flags & LR_MF_RDONLY) ? collect_uses(t, &u) : 0; /* 变只读那一刻有没有开着写的 */
      rc = lr_mnt_remount_x(m, top >= 0 ? ts : "/", flags, bind, u, nu);
      free(u);
    }
  } else if (flags & LR_MS_BIND) {
    src = canon_arg(t, e, lr_arg(r, 0), 1, &err);
    if (!src) { rc = err; goto out; }
    sh = lr_guest_to_host(view_of(t, e), src);
    ss = lr_fsroot_to_session(f, src);
    struct stat sst;
    lr_mprop_t sprop = ss ? lr_mnt_prop_at(m, ss) : (lr_mprop_t){ 0, 0, 0 };
    if (!sh || !ss) rc = -ENOMEM;
    else if (stat(sh, &sst) != 0) rc = -errno;
    else if (sprop.unbind) rc = -EINVAL; /* unbindable 的不许 bind（内核的 do_loopback） */
    else if (!(flags & LR_MS_REC) && lr_mnt_has_locked_children(m, ss)) rc = -EINVAL; /* 下面有锁住的、又不带 MS_REC */
    else if (!S_ISDIR(sst.st_mode) != !S_ISDIR(tst.st_mode)) rc = -ENOTDIR; /* 目录对文件、文件对目录 */
    else {
      /* 新的这一层跟源那一层是同一个东西：选项照源落在的那一层（内核也是：bind 出来的继承只读之类）；
         源是个模拟的 tmpfs 里的目录就共用那个 tmpfs（设备号一样、它还挂着就不删） */
      long si = -1;
      for (size_t i = m->cfg->nbind; i-- > 0;)
        if (m->info[i].id == lr_mnt_cover(m, ss)) { si = (long)i; break; }
      /* 传播属性也照源那一层：shared 的同组、slave 的同一个上级（内核的 clone_mnt） */
      lr_mntopt_t opt = { si >= 0 ? m->info[si].tmp : NULL, lr_mnt_mflags_at(m, ss), NULL, NULL, ss, lr_mnt_sb_at(m, ss),
                          { sprop.shared, sprop.master, 0 } };
      long top = lr_mnt_add(m, ts, sh, opt.tmp ? LR_MNT_TMPFS : LR_MNT_BIND, &opt);
      if (top >= 0) m->info[top].flags &= ~LR_MF_LOCKED; /* 选项的锁跟着源走，「不许单独卸」不跟（内核 do_loopback；跟着复制的下面那几层照旧锁着） */
      if (top < 0) rc = -ENOMEM;
      else if ((flags & LR_MS_REC) && lr_mnt_copy_under(m, ss, ts, top, NULL) != 0) rc = -ENOMEM;
      if (top >= 0) {
        g_rec_on = 1;
        size_t k = 0, n = m->cfg->nbind - (size_t)top;
        unsigned *ids = malloc(n * sizeof *ids);
        for (size_t i = (size_t)top; ids && i < m->cfg->nbind; i++) ids[k++] = m->info[i].id;
        if (rc == 0 && ids && lr_mnt_propagate(m, ids, k) != 0) rc = -ENOMEM; /* 挂在 shared 的层上：这一棵往外传 */
        free(ids);
      }
    }
  } else if (flags & LR_MS_PROPAGATION) {
    /* 只改传播属性（原来回成功、什么都不做）：除了 MS_REC、MS_SILENT（和分派之前就去掉的那几位）只许带一种 ——
       不然 EINVAL（内核的 flags_to_propagation_type）；不是挂载点 EINVAL */
    unsigned long ty = flags & ~(LR_MS_REC | 32768ul /* MS_SILENT */ | LR_MF_NOSUID | LR_MF_NODEV | LR_MF_NOEXEC | LR_MF_NOSYMFOLLOW |
                                 LR_MF_NOATIME | LR_MF_NODIRATIME | LR_MF_RELATIME | LR_MF_STRICTATIME | (1ul << 22) | (1ul << 27) |
                                 (1ul << 29) | (1ul << 30));
    if (ty != (1ul << 17) && ty != (1ul << 18) && ty != (1ul << 19) && ty != (1ul << 20)) rc = -EINVAL;
    else rc = lr_mnt_change_prop(m, ts, ty, (flags & LR_MS_REC) != 0);
  } else if (flags & LR_MS_MOVE) {
    src = canon_arg(t, e, lr_arg(r, 0), 1, &err);
    if (!src) { rc = err; goto out; }
    ss = lr_fsroot_to_session(f, src);
    rc = ss ? lr_mnt_move(m, ss, ts) : -ENOMEM;
  } else {
    type = lr_arg(r, 2) ? lr_read_str(e->pid, lr_arg(r, 2)) : NULL;
    data = lr_arg(r, 4) ? lr_read_str(e->pid, lr_arg(r, 4)) : NULL;
    rc = new_mount(t, e, r, ts, type, data, flags & LR_MF_ALL);
  }
out:
  if (t->verbose >= 2) fprintf(stderr, "leanroot: mount %s %s flags=%#lx → %d\n", src ? src : "-", tgt, flags, rc);
  free(tgt); free(ts); free(type); free(data); free(src); free(ss); free(sh);
  return rc;
}

static int do_umount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  int flags = (int)lr_arg(r, 1);
  if (flags & ~(LR_MNT_FORCE | LR_MNT_DETACH | LR_MNT_EXPIRE | LR_UMOUNT_NOFOLLOW)) return -EINVAL;
  if ((flags & LR_MNT_EXPIRE) && (flags & (LR_MNT_FORCE | LR_MNT_DETACH))) return -EINVAL;
  int follow = !(flags & LR_UMOUNT_NOFOLLOW), err = 0;
  char *c = canon_arg(t, e, lr_arg(r, 0), follow, &err);
  if (!c) return err;
  struct stat st;
  int rc = guest_stat(t, e, c, follow, &st);
  char *s = rc == 0 ? lr_fsroot_to_session(fs_of(t, e), c) : NULL;
  if (rc == 0 && !s) rc = -ENOMEM;
  if (rc == 0) {
    /* 不带 MNT_DETACH：上面有开着的描述符、有进程的当前目录 / 根 → EBUSY */
    lr_mnt_use_t *u = NULL;
    size_t nu = (flags & LR_MNT_DETACH) ? 0 : collect_uses(t, &u);
    rc = lr_mnt_umount_x(mnt_of(t, e), s, flags & LR_MNT_DETACH, u, nu);
    free(u);
    if (rc == -EINVAL && strcmp(c, "/") == 0 && !(mnt_of(t, e)->root_flags & LR_MF_LOCKED)) rc = -EBUSY; /* 根：真内核上一直在用（锁住的照内核 EINVAL） */
  }
  if (t->verbose >= 2) fprintf(stderr, "leanroot: umount %s → %d\n", c, rc);
  free(c);
  free(s);
  return rc;
}

/* pivot_root(new_root, put_old)：new_root 成了根，旧根挂到 put_old。**同一个挂载命名空间里**所有用旧根的进程一起换 ——
   那正是 pivot_root 的语义（原版也这样；子进程调一下，外面的 shell 也跟着换，跟真内核一样）。 */
static int do_pivot_root(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  lr_mnttab_t *m = mnt_of(t, e);
  int err = 0, rc = 0;
  char *nc = canon_arg(t, e, lr_arg(r, 0), 1, &err);
  if (!nc) return err;
  char *pc = canon_arg(t, e, lr_arg(r, 1), 1, &err);
  if (!pc) { free(nc); return err; }
  struct stat st;
  if ((rc = guest_stat(t, e, nc, 1, &st)) == 0 && !S_ISDIR(st.st_mode)) rc = -ENOTDIR;
  if (rc == 0 && (rc = guest_stat(t, e, pc, 1, &st)) == 0 && !S_ISDIR(st.st_mode)) rc = -ENOTDIR;
  lr_fsroot_t *f = fs_of(t, e);
  char *old = strdup(f->root);
  char *ns = lr_fsroot_to_session(f, nc), *ps = lr_fsroot_to_session(f, pc);
  if (rc == 0 && (!old || !ns || !ps)) rc = -ENOMEM;
  size_t nl = ns ? strlen(ns) : 0;
  if (rc != 0) {
  } else if (strcmp(ns, old) == 0) {
    rc = -EBUSY; /* 新根就是现在的根 */
  } else if (lr_mnt_top(m, ns) < 0) {
    rc = -EINVAL; /* 新根得是一个挂载点（容器的做法是先 mount --bind 它到它自己） */
  } else if (!(strcmp(ps, ns) == 0 || (strncmp(ps, ns, nl) == 0 && ps[nl] == '/'))) {
    rc = -EINVAL; /* put_old 得在新根下面（或就是它） */
  } else if ((rc = lr_mnt_pivot_ok(m, ns, old, ps)) != 0) {
    /* 新根挂在 shared 的层上、put_old 落在 shared 的层上、现在的根是 shared 的：内核 EINVAL（容器先 make-rprivate /） */
  } else if (m->info[lr_mnt_top(m, ns)].flags & LR_MF_LOCKED) {
    rc = -EINVAL; /* 新根是锁住的（内核一样） */
  } else {
    char *oh = lr_guest_to_host(cfg_of(t, e), old);
    const unsigned long of = lr_mnt_mflags_at(m, old);
    lr_mntopt_t opt = { NULL, of & ~LR_MF_LOCKED, NULL, NULL, old, lr_mnt_sb_at(m, old), { 0, 0, 0 } };
    long top = oh ? lr_mnt_add(m, ps, oh, LR_MNT_BIND, &opt) : -1;
    free(oh);
    if (top >= 0 && (of & LR_MF_LOCKED)) m->info[lr_mnt_top(m, ns)].flags |= LR_MF_LOCKED; /* 旧根锁着的话锁转到新根上 */
    /* 旧根下面挂着的跟着到 put_old 下面（新根下面那些留在新根里） */
    if (top < 0 || lr_mnt_copy_under(m, old, ps, top, ns) != 0) rc = -ENOMEM;
    else {
      if (!e->ns && strcmp(t->fs0->root, old) == 0) lr_fsroot_set(t->fs0, ns);
      if (strcmp(m->nsroot ? m->nsroot : "/", old) == 0) { /* 命名空间的根也换（setns 进来的落在新根上） */
        char *nr = strdup(ns);
        if (nr) { free(m->nsroot); m->nsroot = nr; }
      }
      for (lr_tracee_t *q = t->tracees.head; q; q = q->next)
        if (q->ns == e->ns && q->fs && strcmp(q->fs->root, old) == 0) lr_fsroot_set(q->fs, ns);
      if (t->verbose >= 2) fprintf(stderr, "leanroot: pivot_root %s %s（会话坐标 %s，旧根 %s → %s）\n", nc, pc, ns, old, ps);
    }
  }
  free(nc); free(pc); free(old); free(ns); free(ps);
  return rc;
}

/* unshare(flags) 带着 CLONE_NEWNS（2026-11-19；原来交给内核，App 的用户拿到 EPERM）：这条线程得到它自己的一份挂载表
   （从现在这份抄；之后两边各挂各的，互相看不见）、它自己的根（内核：CLONE_NEWNS 连带着不再跟别人共用 fs）。
   返回 1 = 命名空间这一位办完了（*rest 是剩下那几位：0 就整条不用进内核，不是 0 的交给内核接着办 —— CLONE_FS、CLONE_FILES、CLONE_SYSVSEM
   普通用户也办得了）；0 = 不归这里管（没有特权、没带这一位、带着别的命名空间 —— pid / 网络 / 用户……那些模拟不出来，整条交给内核）；
   负数 = -errno。 */
#define LR_CLONE_NEWNS 0x00020000ul
#define LR_CLONE_NEWUSER 0x10000000ul
#define LR_CLONE_NEWNET 0x40000000ul /*：模拟的（netns.c） */
#define LR_CLONE_MISC_NS (0x02000000ul /* cgroup */ | 0x04000000ul /* uts */ | 0x08000000ul /* ipc */ | LR_CLONE_NEWNET) /*：模拟的 */
#define LR_CLONE_NEWTIME 0x00000080ul /*：模拟的（clone 那一格是退出信号，只有 unshare / setns 认它） */
#define LR_CLONE_NEWPID 0x20000000ul /*：模拟的（pidns.c） */
static int unshare_user(lr_tracer_t *t, lr_tracee_t *e); /* 用户命名空间那一段 */
static int unshare_time(lr_tracer_t *t, lr_tracee_t *e); /* time */
static int unshare_misc(lr_tracer_t *t, lr_tracee_t *e, unsigned long flags); /* UTS / IPC / cgroup */
/* CLONE_NEWUSER：这条线程的假身份换到新的一层（unshare_user）；跟 CLONE_NEWNS 一起的话新的挂载表归新的这一层
   （shared 的变 slave、每一层锁住 —— mounts.c）。降了权的也能建用户命名空间（内核不要能力）；CLONE_NEWNS 要在（新的）那一层有能力 */
static int do_unshare_ns(lr_tracer_t *t, lr_tracee_t *e, unsigned long flags, unsigned long *rest) {
  if (!t->cli->fake_root || !(flags & (LR_CLONE_NEWNS | LR_CLONE_NEWUSER | LR_CLONE_MISC_NS | LR_CLONE_NEWTIME | LR_CLONE_NEWPID)))
    return 0;
  if (flags & LR_CLONE_NEWUSER) {
    int urc = unshare_user(t, e);
    if (urc) return urc;
  }
  *rest = flags & ~(LR_CLONE_NEWNS | LR_CLONE_NEWUSER | LR_CLONE_MISC_NS | LR_CLONE_NEWTIME | LR_CLONE_NEWPID);
  if ((flags & (LR_CLONE_NEWNS | LR_CLONE_MISC_NS | LR_CLONE_NEWTIME | LR_CLONE_NEWPID)) && !privileged(t, e, LR_CAP_SYS_ADMIN)) return -EPERM;
  if (flags & LR_CLONE_NEWPID) { /* 只换孩子进的那一层（已经换过一次的 EINVAL、太深 ENOSPC） */
    long pe = 0;
    lr_nsobj_t *n = lr_pidns_new(e->pidns, e->pidns_c, e->cred.ns, &pe);
    if (!n) return (int)pe;
    lr_pidns_keep(n);
    lr_nsobj_unref(e->pidns_c);
    e->pidns_c = n;
  }
  if (flags & LR_CLONE_MISC_NS) {
    int mrc = unshare_misc(t, e, flags);
    if (mrc) return mrc;
  }
  if (flags & LR_CLONE_NEWTIME) {
    int trc = unshare_time(t, e);
    if (trc) return trc;
  }
  if (!(flags & LR_CLONE_NEWNS)) return 1;
  lr_mntns_t *nn = lr_mntns_clone(mnt_of(t, e), e->cred.ns);
  lr_fsroot_t *nf = lr_fsroot_new(fs_of(t, e)->root);
  if (!nn || !nf) {
    lr_mntns_unref(nn);
    lr_fsroot_unref(nf);
    return -ENOMEM;
  }
  lr_mntns_unref(e->ns);
  e->ns = nn;
  lr_fsroot_unref(e->fs);
  e->fs = nf;
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d unshare(CLONE_NEWNS)：它自己的一份挂载表\n", e->pid);
  return 1;
}


/* ── /proc/<pid>/ns/mnt 和 setns──────────────────────────────
   宿主的 /proc/<pid>/ns/mnt 说的是宿主的命名空间（所有 tracee 都一样）；我们的挂载命名空间是 tracer 里的表。每张表第一次被问到时，
   在 tmp 下建一个替身：一个空文件（开它、stat 它 —— st_ino 就是这个命名空间的号）、一个指着「mnt:[号]」的符号链接（readlink、lstat）。
   路径翻译把 /proc/<self|thread-self|pid>/ns/mnt 换成它们；setns 照描述符的 inode 认出是哪一张表。
   被问过的命名空间留到这一趟收场：内核是「有描述符开着就还在」，描述符什么时候关我们看不见（多留着几张表，不错过） */
static lr_mnttab_t **g_exposed;
static size_t g_nexposed;

static int ns_placeholder(lr_tracer_t *t, lr_mnttab_t *m) {
  if (m->nsfile) return 0;
  char dir[4096], f[4096], l[4200], tgt[64];
  snprintf(dir, sizeof dir, "%s/ns", t->tmp_dir);
  if (mkdir(dir, 0700) == 0) sweep_stale_tmpfs(dir); /* 头一回：上一回被杀掉的 tracer 留下的收掉（名字一样是 <pid>-<号>） */
  snprintf(f, sizeof f, "%s/ns/%d-%llu", t->tmp_dir, (int)getpid(), m->serial);
  snprintf(l, sizeof l, "%s.l", f);
  int fd = open(f, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0444);
  if (fd < 0) return -1;
  close(fd);
  struct stat st;
  if (stat(f, &st) != 0) return -1;
  snprintf(tgt, sizeof tgt, "mnt:[%lu]", (unsigned long)st.st_ino);
  unlink(l);
  if (symlink(tgt, l) != 0) { unlink(f); return -1; }
  lr_mnttab_t **nx = realloc(g_exposed, (g_nexposed + 1) * sizeof *nx);
  if (!nx || !(m->nsfile = strdup(f)) || !(m->nslink = strdup(l))) {
    if (nx) g_exposed = nx;
    free(m->nsfile);
    m->nsfile = NULL;
    unlink(f);
    unlink(l);
    return -1;
  }
  g_exposed = nx;
  g_exposed[g_nexposed++] = m;
  m->nsino = (unsigned long)st.st_ino;
  m->nsdev = (unsigned long)st.st_dev;
  if (m->owner) lr_mntns_ref(m->owner); /* 留到收场（见上） */
  return 0;
}

/* ── New mount API (Linux 5.2+) and statmount(2)/listmount(2) ────────────── */
enum { LR_MFD_FSCTX = 1, LR_MFD_TREE = 2 };
typedef struct {
  char *path;
  unsigned long dev, ino;
  int kind;
  /* LR_MFD_FSCTX fields */
  char *fsname, *source, *host;
  lr_tmpfs_t *tmp;
  unsigned mode;
  int ro, has_ro, has_mode, created, mounted, is_pick;
  unsigned long long pick_serial;
  char *pick_sess;
  /* LR_MFD_TREE fields */
  lr_mnt_tree_t *tree;
  int attached;
  int is_proc;
} lr_mntfd_t;

static lr_mntfd_t *g_mntfds;
static size_t g_nmntfds, g_capmntfds;
static unsigned g_mntfd_serial;
static unsigned g_fsopen_tmp_serial;

static void mntfd_free_all(void) {
  for (size_t i = 0; i < g_nmntfds; i++) {
    if (g_mntfds[i].path) { unlink(g_mntfds[i].path); free(g_mntfds[i].path); }
    free(g_mntfds[i].fsname);
    free(g_mntfds[i].source);
    free(g_mntfds[i].host);
    free(g_mntfds[i].pick_sess);
    lr_tmpfs_unref(g_mntfds[i].tmp);
    lr_mnt_tree_free(g_mntfds[i].tree);
  }
  free(g_mntfds);
  g_mntfds = NULL;
  g_nmntfds = g_capmntfds = 0;
}

static lr_mntfd_t *mntfd_alloc(lr_tracer_t *t, int kind) {
  if (g_nmntfds == g_capmntfds) {
    size_t nc = g_capmntfds ? g_capmntfds * 2 : 16;
    lr_mntfd_t *nv = realloc(g_mntfds, nc * sizeof *nv);
    if (!nv) return NULL;
    g_mntfds = nv;
    g_capmntfds = nc;
  }
  char dir[4096], path[4096];
  snprintf(dir, sizeof dir, "%s/mntfd", t->tmp_dir);
  mkdir(dir, 0700);
  snprintf(path, sizeof path, "%s/mntfd/%d-%u", t->tmp_dir, (int)getpid(), ++g_mntfd_serial);
  int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
  if (fd < 0) return NULL;
  struct stat st;
  if (fstat(fd, &st) != 0) { close(fd); unlink(path); return NULL; }
  close(fd);
  lr_mntfd_t *mf = &g_mntfds[g_nmntfds];
  memset(mf, 0, sizeof *mf);
  mf->path = strdup(path);
  if (!mf->path) { unlink(path); return NULL; }
  mf->dev = (unsigned long)st.st_dev;
  mf->ino = (unsigned long)st.st_ino;
  mf->kind = kind;
  g_nmntfds++;
  return mf;
}

static lr_mntfd_t *mntfd_by_fd(lr_tracee_t *e, int fd) {
  if (fd < 0 || !g_nmntfds) return NULL;
  struct stat st;
  if (live_stat(e->pid, fd, &st) != 0) return NULL;
  for (size_t i = 0; i < g_nmntfds; i++) {
    if (g_mntfds[i].dev == (unsigned long)st.st_dev && g_mntfds[i].ino == (unsigned long)st.st_ino)
      return &g_mntfds[i];
  }
  return NULL;
}

static void retarget(pid_t pid, lr_regs_t *r, unsigned long nr);

static int mntfd_retarget_open(lr_tracee_t *e, lr_regs_t *r, const lr_mntfd_t *mf, int cloexec) {
  unsigned long a = lr_tracee_scratch_put(e, mf->path, strlen(mf->path) + 1);
  if (!a) return -ENOMEM;
  lr_set_arg(r, 0, (unsigned long)(long)AT_FDCWD);
  lr_set_arg(r, 1, a);
  lr_set_arg(r, 2, (unsigned long)(O_RDONLY | (cloexec ? O_CLOEXEC : 0)));
  lr_set_arg(r, 3, 0);
  retarget(e->pid, r, __NR_openat);
  return 0;
}

static int mount_attr_bits_to_lr(uint64_t ma, unsigned long *out_mf, int *has_atime, unsigned long *atime_mf) {
  const uint64_t known = 0x01ULL | 0x02ULL | 0x04ULL | 0x08ULL | 0x70ULL | 0x80ULL | 0x100000ULL | 0x200000ULL;
  if (ma & ~known) return -EINVAL;
  if (ma & 0x100000ULL /* MOUNT_ATTR_IDMAP */) return -EOPNOTSUPP;
  unsigned long f = 0;
  if (ma & 0x01ULL) f |= LR_MF_RDONLY;
  if (ma & 0x02ULL) f |= LR_MF_NOSUID;
  if (ma & 0x04ULL) f |= LR_MF_NODEV;
  if (ma & 0x08ULL) f |= LR_MF_NOEXEC;
  if (ma & 0x80ULL) f |= LR_MF_NODIRATIME;
  if (ma & 0x200000ULL) f |= LR_MF_NOSYMFOLLOW;
  if (out_mf) *out_mf = f;
  if (has_atime && atime_mf) {
    uint64_t at = ma & 0x70ULL;
    if (at == 0x10ULL) { *has_atime = 1; *atime_mf = LR_MF_NOATIME; }
    else if (at == 0x20ULL) { *has_atime = 1; *atime_mf = LR_MF_STRICTATIME; }
    else if (at == 0) { *has_atime = 0; *atime_mf = 0; }
    else return -EINVAL;
  }
  return 0;
}

static int parse_mount_attr(pid_t pid, unsigned long uaddr, unsigned long usize,
                            unsigned long *set_mf, unsigned long *clr_mf,
                            int *has_atime, unsigned long *atime_mf, unsigned long *prop) {
  *set_mf = *clr_mf = *atime_mf = *prop = 0;
  *has_atime = 0;
  if (!uaddr && !usize) return 0;
  if (usize < 32 /* MOUNT_ATTR_SIZE_VER0 */) return -EINVAL;
  if (usize > 4096) return -E2BIG;
  unsigned char buf[256];
  size_t rlen = usize < sizeof buf ? usize : sizeof buf;
  if (lr_read_mem(pid, uaddr, buf, rlen) != 0) return -EFAULT;
  for (size_t i = 32; i < rlen; i++)
    if (buf[i] != 0) return -E2BIG;
  if (usize > sizeof buf) {
    unsigned char *tail = malloc(usize - sizeof buf);
    if (!tail) return -ENOMEM;
    int bad = 0;
    if (lr_read_mem(pid, uaddr + sizeof buf, tail, usize - sizeof buf) != 0) { free(tail); return -EFAULT; }
    for (size_t i = 0; i < usize - sizeof buf; i++)
      if (tail[i] != 0) { bad = 1; break; }
    free(tail);
    if (bad) return -E2BIG;
  }
  uint64_t attr_set, attr_clr, propagation;
  memcpy(&attr_set, buf, 8);
  memcpy(&attr_clr, buf + 8, 8);
  memcpy(&propagation, buf + 16, 8);
  int rc = mount_attr_bits_to_lr(attr_set, set_mf, has_atime, atime_mf);
  if (rc) return rc;
  int dummy_at = 0;
  unsigned long clr_at = 0;
  rc = mount_attr_bits_to_lr(attr_clr, clr_mf, &dummy_at, &clr_at);
  if (rc) return rc;
  if ((attr_clr & 0x70ULL) == 0x70ULL && (attr_set & 0x70ULL) == 0) {
    *has_atime = 1;
    *atime_mf = LR_MF_RELATIME;
  }
  if (propagation != 0 && propagation != (1ul << 17) && propagation != (1ul << 18) &&
      propagation != (1ul << 19) && propagation != (1ul << 20))
    return -EINVAL;
  *prop = (unsigned long)propagation;
  return 0;
}

static char *session_of_fd(lr_tracer_t *t, lr_tracee_t *e, int fd) {
  if (fd == AT_FDCWD) return strdup(e->cwd_guest ? e->cwd_guest : "/");
  if (fd < 0) return NULL;
  struct stat st;
  if (live_stat(e->pid, fd, &st) == 0) {
    const fdrec_t *rec = rec_find(tg_of(e), fd, st.st_dev, st.st_ino);
    if (rec && rec->guest) return strdup(rec->guest);
  }
  char *sp = alias_dir_session(t, e, fd);
  if (sp) return sp;
  char link[64], hbuf[4096];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)e->pid, fd);
  ssize_t n = readlink(link, hbuf, sizeof hbuf - 1);
  if (n <= 0) return NULL;
  hbuf[n] = '\0';
  char *g = lr_host_to_guest(view_of(t, e), hbuf);
  if (!g) return NULL;
  char *ss = lr_fsroot_to_session(fs_of(t, e), g);
  free(g);
  return ss;
}

static int resolve_mnt_target(lr_tracer_t *t, lr_tracee_t *e, int dirfd, unsigned long upath,
                              int follow, int empty_path, char **out_sess, char **out_host, struct stat *out_st) {
  *out_sess = *out_host = NULL;
  char *raw = upath ? lr_read_str(e->pid, upath) : NULL;
  if (upath && !raw) return -EFAULT;
  int rc = 0;
  char *sess = NULL, *host = NULL;
  if (!raw || raw[0] == '\0') {
    if (!empty_path) { free(raw); return -ENOENT; }
    sess = session_of_fd(t, e, dirfd);
    if (!sess) { free(raw); return -EBADF; }
    host = lr_guest_to_host(cfg_of(t, e), sess);
    if (!host) { free(raw); free(sess); return -ENOENT; }
    if (live_stat(e->pid, dirfd, out_st) != 0) {
      if ((follow ? stat(host, out_st) : lstat(host, out_st)) != 0) rc = -errno;
    }
  } else {
    char *g = guest_abs_at(t, e, dirfd, raw);
    if (!g) { free(raw); return -ENOMEM; }
    char *cg = lr_canon(view_of(t, e), t->io, g, !follow);
    free(g);
    if (!cg) { free(raw); return -ENOMEM; }
    sess = lr_fsroot_to_session(fs_of(t, e), cg);
    host = lr_guest_to_host(view_of(t, e), cg);
    free(cg);
    if (!sess || !host) rc = -ENOMEM;
    else if ((follow ? stat(host, out_st) : lstat(host, out_st)) != 0) rc = -errno;
  }
  free(raw);
  if (rc) { free(sess); free(host); return rc; }
  *out_sess = sess;
  *out_host = host;
  return 0;
}

static int do_open_tree_common(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int with_attr) {
  unsigned int flags = (unsigned int)lr_arg(r, 2);
  const unsigned int allowed = 1u /* OPEN_TREE_CLONE */ | (unsigned int)O_CLOEXEC |
                               (unsigned int)AT_EMPTY_PATH | 0x800u /* AT_NO_AUTOMOUNT */ |
                               0x8000u /* AT_RECURSIVE */ | 0x100u /* AT_SYMLINK_NOFOLLOW */;
  if (flags & ~allowed) return -EINVAL;
  if (!may_mount(t, e)) return -EPERM;
  unsigned long set_mf = 0, clr_mf = 0, atime_mf = 0, prop = 0;
  int has_atime = 0;
  if (with_attr) {
    int arc = parse_mount_attr(e->pid, lr_arg(r, 3), lr_arg(r, 4), &set_mf, &clr_mf, &has_atime, &atime_mf, &prop);
    if (arc) return arc;
  }
  char *sess = NULL, *host = NULL;
  struct stat st;
  int rc = resolve_mnt_target(t, e, (int)lr_arg(r, 0), lr_arg(r, 1),
                              !(flags & 0x100u), (flags & (unsigned int)AT_EMPTY_PATH) != 0,
                              &sess, &host, &st);
  if (rc) return rc;
  int err = 0;
  lr_mnt_tree_t *tr = lr_mnt_tree_clone(mnt_of(t, e), sess, host,
                                        (flags & 0x8000u) != 0, S_ISDIR(st.st_mode), &err);
  free(sess);
  free(host);
  if (!tr) return err ? err : -ENOMEM;
  if (with_attr && (lr_arg(r, 3) || lr_arg(r, 4))) {
    rc = lr_mnt_tree_setattr(tr, set_mf, clr_mf, has_atime, atime_mf, prop, (flags & 0x8000u) != 0);
    if (rc) { lr_mnt_tree_free(tr); return rc; }
  }
  lr_mntfd_t *mf = mntfd_alloc(t, LR_MFD_TREE);
  if (!mf) { lr_mnt_tree_free(tr); return -ENOMEM; }
  mf->tree = tr;
  rc = mntfd_retarget_open(e, r, mf, (flags & (unsigned int)O_CLOEXEC) != 0);
  if (rc) return rc;
  return 1; /* retargeted to openat */
}

static int do_fsopen(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  unsigned int flags = (unsigned int)lr_arg(r, 1);
  if (flags & ~1u /* FSOPEN_CLOEXEC */) return -EINVAL;
  char *fsname = lr_read_str(e->pid, lr_arg(r, 0));
  if (!fsname) return -EFAULT;
  int is_tmp = !strcmp(fsname, "tmpfs") || !strcmp(fsname, "ramfs");
  const char *pd = pseudo_fs_dir(fsname);
  if (!is_tmp && !pd) {
    int kind = fs_type_kind(fsname);
    free(fsname);
    return kind == 0 ? -ENODEV : -EPERM;
  }
  lr_mntfd_t *mf = mntfd_alloc(t, LR_MFD_FSCTX);
  if (!mf) { free(fsname); return -ENOMEM; }
  mf->fsname = fsname;
  mf->mode = !strcmp(fsname, "tmpfs") ? 01777u : 0755u;
  int rc = mntfd_retarget_open(e, r, mf, (flags & 1u) != 0);
  if (rc) return rc;
  return 1;
}

static int do_fspick(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  unsigned int flags = (unsigned int)lr_arg(r, 2);
  if (flags & ~0x0fu) return -EINVAL;
  char *sess = NULL, *host = NULL;
  struct stat st;
  int rc = resolve_mnt_target(t, e, (int)lr_arg(r, 0), lr_arg(r, 1),
                              !(flags & 0x2u), (flags & 0x8u) != 0,
                              &sess, &host, &st);
  free(host);
  if (rc) { free(sess); return rc; }
  lr_mntfd_t *mf = mntfd_alloc(t, LR_MFD_FSCTX);
  if (!mf) { free(sess); return -ENOMEM; }
  mf->is_pick = 1;
  mf->pick_serial = mnt_of(t, e)->serial;
  mf->pick_sess = sess;
  rc = mntfd_retarget_open(e, r, mf, (flags & 1u) != 0);
  if (rc) return rc;
  return 1;
}

static int do_fsconfig(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  int fd = (int)lr_arg(r, 0);
  unsigned int cmd = (unsigned int)lr_arg(r, 1);
  lr_mntfd_t *mf = mntfd_by_fd(e, fd);
  if (!mf || mf->kind != LR_MFD_FSCTX) return -EINVAL;
  if (cmd == 0 /* FSCONFIG_SET_FLAG */ || cmd == 1 /* FSCONFIG_SET_STRING */) {
    char *key = lr_arg(r, 2) ? lr_read_str(e->pid, lr_arg(r, 2)) : NULL;
    char *val = (cmd == 1 && lr_arg(r, 3)) ? lr_read_str(e->pid, lr_arg(r, 3)) : NULL;
    if (!key) { free(val); return -EINVAL; }
    if (!strcmp(key, "ro")) { mf->ro = 1; mf->has_ro = 1; }
    else if (!strcmp(key, "rw")) { mf->ro = 0; mf->has_ro = 1; }
    else if (!strcmp(key, "source") && val) { free(mf->source); mf->source = val; val = NULL; }
    else if (!strcmp(key, "mode") && val) { mf->mode = (unsigned)strtoul(val, NULL, 8) & 07777u; mf->has_mode = 1; }
    free(key);
    free(val);
    return 0;
  }
  if (cmd == 6 /* FSCONFIG_CMD_CREATE */ || cmd == 8 /* FSCONFIG_CMD_CREATE_EXCL */) {
    if (mf->is_pick) return -EINVAL;
    if (mf->created) return -EBUSY;
    lr_userns_t *need_ns = e->cred.ns;
    if (!strcmp(mf->fsname, "proc")) need_ns = e->pidns ? e->pidns->owner : NULL;
    else if (!strcmp(mf->fsname, "sysfs")) need_ns = e->netns ? e->netns->owner : NULL;
    else if (!strcmp(mf->fsname, "cgroup2")) need_ns = e->cgns ? e->cgns->owner : NULL;
    if (!lr_creds_ns_capable(&e->cred, need_ns, LR_CAP_SYS_ADMIN)) return -EPERM;
    if (!strcmp(mf->fsname, "tmpfs") || !strcmp(mf->fsname, "ramfs")) {
      char dir[4096];
      snprintf(dir, sizeof dir, "%s/m", t->tmp_dir);
      mkdir(dir, 0700);
      snprintf(dir, sizeof dir, "%s/m/%d-f%u", t->tmp_dir, (int)getpid(), ++g_fsopen_tmp_serial);
      if (mkdir(dir, 0700) != 0 || chmod(dir, (mode_t)mf->mode) != 0) return -errno;
      lr_tmpfs_t *tf = lr_tmpfs_new(dir);
      if (!tf) { lr_rm_rf(dir); return -ENOMEM; }
      tf->owner = lr_userns_ref(e->cred.ns);
      tf->ro = mf->ro;
      mf->tmp = tf;
      mf->host = strdup(dir);
      if (!mf->host) return -ENOMEM;
    } else {
      const char *pd = pseudo_fs_dir(mf->fsname);
      if (!pd) return -ENODEV;
      mf->host = lr_resolve(cfg_of(t, e), t->io, pd, 0);
      if (!mf->host) return -ENOMEM;
      mf->is_proc = !strcmp(mf->fsname, "proc");
    }
    mf->created = 1;
    return 0;
  }
  if (cmd == 7 /* FSCONFIG_CMD_RECONFIGURE */) {
    if (!mf->is_pick) {
      if (!mf->created) return -EINVAL;
      if (mf->tmp && mf->has_ro) mf->tmp->ro = mf->ro;
      return 0;
    }
    lr_mnttab_t *pm = lr_mnt_by_serial(mf->pick_serial);
    if (!pm || !mf->pick_sess) return -EINVAL;
    long top = lr_mnt_top(pm, mf->pick_sess);
    const char *at = top >= 0 ? mf->pick_sess : "/";
    if (!lr_creds_ns_capable(&e->cred, lr_mnt_sb_owner_at(pm, at), LR_CAP_SYS_ADMIN)) return -EPERM;
    unsigned long fl = lr_mnt_mflags_at(pm, at);
    if (mf->has_ro) {
      if (mf->ro) fl |= LR_MF_RDONLY;
      else fl &= ~LR_MF_RDONLY;
    }
    lr_mnt_use_t *u = NULL;
    size_t nu = (fl & LR_MF_RDONLY) ? collect_uses(t, &u) : 0;
    int rc = lr_mnt_remount_x(pm, at, fl, 0, u, nu);
    free(u);
    return rc;
  }
  return -EOPNOTSUPP;
}

static int do_fsmount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  int fs_fd = (int)lr_arg(r, 0);
  unsigned int flags = (unsigned int)lr_arg(r, 1);
  unsigned long attr_flags = lr_arg(r, 2);
  if (flags & ~1u /* FSMOUNT_CLOEXEC */) return -EINVAL;
  lr_mntfd_t *ctx = mntfd_by_fd(e, fs_fd);
  if (!ctx || ctx->kind != LR_MFD_FSCTX || ctx->is_pick || !ctx->created || ctx->mounted) return -EINVAL;
  unsigned long mf_bits = 0, atime_mf = 0;
  int has_atime = 0;
  int rc = mount_attr_bits_to_lr(attr_flags, &mf_bits, &has_atime, &atime_mf);
  if (rc) return rc;
  if (has_atime) mf_bits |= atime_mf;
  if (ctx->ro) mf_bits |= LR_MF_RDONLY;
  lr_mntopt_t opt = {
    ctx->tmp, mf_bits, ctx->fsname,
    ctx->source && ctx->source[0] ? ctx->source : ctx->fsname,
    NULL, ctx->tmp ? 0 : lr_mnt_sb_at(mnt_of(t, e), pseudo_fs_dir(ctx->fsname) ? pseudo_fs_dir(ctx->fsname) : "/"),
    {0, 0, 0}
  };
  lr_mnt_tree_t *tr = lr_mnt_tree_new_single(ctx->host, ctx->tmp ? LR_MNT_TMPFS : LR_MNT_BIND, &opt, 1);
  if (!tr) return -ENOMEM;
  lr_mntfd_t *mf = mntfd_alloc(t, LR_MFD_TREE);
  if (!mf) { lr_mnt_tree_free(tr); return -ENOMEM; }
  mf->tree = tr;
  mf->is_proc = ctx->is_proc;
  ctx->mounted = 1;
  rc = mntfd_retarget_open(e, r, mf, (flags & 1u) != 0);
  if (rc) return rc;
  return 1;
}

static int do_mount_setattr(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  int dirfd = (int)lr_arg(r, 0);
  unsigned long upath = lr_arg(r, 1);
  unsigned int flags = (unsigned int)lr_arg(r, 2);
  const unsigned int allowed = (unsigned int)AT_EMPTY_PATH | 0x100u /* AT_SYMLINK_NOFOLLOW */ |
                               0x800u /* AT_NO_AUTOMOUNT */ | 0x8000u /* AT_RECURSIVE */;
  if (flags & ~allowed) return -EINVAL;
  unsigned long set_mf = 0, clr_mf = 0, atime_mf = 0, prop = 0;
  int has_atime = 0;
  int rc = parse_mount_attr(e->pid, lr_arg(r, 3), lr_arg(r, 4), &set_mf, &clr_mf, &has_atime, &atime_mf, &prop);
  if (rc) return rc;
  if (flags & (unsigned int)AT_EMPTY_PATH) {
    char *raw = upath ? lr_read_str(e->pid, upath) : NULL;
    int empty = !raw || raw[0] == '\0';
    free(raw);
    if (empty) {
      lr_mntfd_t *mf = mntfd_by_fd(e, dirfd);
      if (mf && mf->kind == LR_MFD_TREE && !mf->attached) {
        return lr_mnt_tree_setattr(mf->tree, set_mf, clr_mf, has_atime, atime_mf, prop, (flags & 0x8000u) != 0);
      }
    }
  }
  char *sess = NULL, *host = NULL;
  struct stat st;
  rc = resolve_mnt_target(t, e, dirfd, upath, !(flags & 0x100u), (flags & (unsigned int)AT_EMPTY_PATH) != 0,
                          &sess, &host, &st);
  free(host);
  if (rc) { free(sess); return rc; }
  lr_mnt_use_t *u = NULL;
  size_t nu = (set_mf & LR_MF_RDONLY) ? collect_uses(t, &u) : 0;
  rc = lr_mnt_setattr(mnt_of(t, e), sess, set_mf, clr_mf, has_atime, atime_mf, prop, (flags & 0x8000u) != 0, u, nu);
  free(u);
  free(sess);
  return rc;
}

static int do_move_mount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  if (!may_mount(t, e)) return -EPERM;
  int fdirfd = (int)lr_arg(r, 0), tdirfd = (int)lr_arg(r, 2);
  unsigned long fpath = lr_arg(r, 1), tpath = lr_arg(r, 3);
  unsigned int flags = (unsigned int)lr_arg(r, 4);
  if (flags & ~0x377u /* MOVE_MOUNT__MASK */) return -EINVAL;
  if (flags & 0x100u /* MOVE_MOUNT_SET_GROUP */) return -EOPNOTSUPP;
  if (!g_rec_on) { rec_reconcile(t); g_rec_on = 1; }
  char *dsess = NULL, *dhost = NULL;
  struct stat dst;
  int rc = resolve_mnt_target(t, e, tdirfd, tpath, (flags & 0x10u) != 0, (flags & 0x40u) != 0,
                              &dsess, &dhost, &dst);
  free(dhost);
  if (rc) { free(dsess); return rc; }
  if (flags & 0x04u /* MOVE_MOUNT_F_EMPTY_PATH */) {
    char *raw = fpath ? lr_read_str(e->pid, fpath) : NULL;
    int empty = !raw || raw[0] == '\0';
    free(raw);
    if (empty) {
      lr_mntfd_t *mf = mntfd_by_fd(e, fdirfd);
      if (mf && mf->kind == LR_MFD_TREE && !mf->attached) {
        lr_mnttab_t *m = mnt_of(t, e);
        rc = lr_mnt_tree_attach(m, mf->tree, dsess, S_ISDIR(dst.st_mode), (flags & 0x200u) != 0);
        if (!rc) {
          mf->attached = 1;
          if (mf->is_proc && e->pidns) {
            long top = lr_mnt_top(m, dsess);
            if (top >= 0) m->cfg->binds[top].pidview = e->pidns;
          }
        }
        free(dsess);
        return rc;
      }
    }
  }
  if (flags & 0x200u /* MOVE_MOUNT_BENEATH */) { free(dsess); return -EINVAL; }
  char *ssess = NULL, *shost = NULL;
  struct stat sst;
  rc = resolve_mnt_target(t, e, fdirfd, fpath, (flags & 0x01u) != 0, (flags & 0x04u) != 0,
                          &ssess, &shost, &sst);
  free(shost);
  if (!rc) rc = lr_mnt_move(mnt_of(t, e), ssess, dsess);
  free(ssess);
  free(dsess);
  return rc;
}

static int read_mnt_id_req(pid_t pid, unsigned long uaddr, uint64_t *mnt_id, uint64_t *param) {
  unsigned char buf[256];
  if (!uaddr || lr_read_mem(pid, uaddr, buf, 24) != 0) return -EFAULT;
  uint32_t sz, spare;
  memcpy(&sz, buf, 4);
  memcpy(&spare, buf + 4, 4);
  if (sz < 24 || spare != 0) return -EINVAL;
  if (sz > 4096) return -E2BIG;
  if (sz > 24) {
    size_t extra = sz - 24;
    size_t chk = extra < sizeof buf ? extra : sizeof buf;
    if (lr_read_mem(pid, uaddr + 24, buf, chk) != 0) return -EFAULT;
    for (size_t i = 0; i < chk; i++)
      if (buf[i] != 0) return -E2BIG;
  }
  unsigned char hdr[24];
  if (lr_read_mem(pid, uaddr, hdr, 24) != 0) return -EFAULT;
  memcpy(mnt_id, hdr + 8, 8);
  memcpy(param, hdr + 16, 8);
  return 0;
}

static long do_statmount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  unsigned long req_addr = lr_arg(r, 0), buf_addr = lr_arg(r, 1), bufsize = lr_arg(r, 2);
  unsigned int flags = (unsigned int)lr_arg(r, 3);
  if (flags != 0) return -EINVAL;
  uint64_t mnt_id = 0, req_mask = 0;
  int rc = read_mnt_id_req(e->pid, req_addr, &mnt_id, &req_mask);
  if (rc) return rc;
  lr_mnt_stat_t st;
  rc = lr_mnt_stat(mnt_of(t, e), fs_of(t, e)->root, mnt_id, &st);
  if (rc) return rc;
  if (bufsize < 512) return -EOVERFLOW;

  unsigned char out[512 + PATH_MAX * 2 + 128];
  memset(out, 0, 512);
  uint32_t soff = 0;
  uint64_t got_mask = 0;
  if (req_mask & 0x01ULL /* STATMOUNT_SB_BASIC */) {
    memcpy(out + 16, &st.sb_dev_major, 4);
    memcpy(out + 20, &st.sb_dev_minor, 4);
    memcpy(out + 24, &st.sb_magic, 8);
    memcpy(out + 32, &st.sb_flags, 4);
    got_mask |= 0x01ULL;
  }
  if (req_mask & 0x02ULL /* STATMOUNT_MNT_BASIC */) {
    memcpy(out + 40, &st.mnt_id, 8);
    memcpy(out + 48, &st.mnt_parent_id, 8);
    memcpy(out + 56, &st.mnt_id_old, 4);
    memcpy(out + 60, &st.mnt_parent_id_old, 4);
    memcpy(out + 64, &st.mnt_attr, 8);
    memcpy(out + 72, &st.mnt_propagation, 8);
    memcpy(out + 80, &st.mnt_peer_group, 8);
    memcpy(out + 88, &st.mnt_master, 8);
    got_mask |= 0x02ULL;
  }
  if (req_mask & 0x04ULL /* STATMOUNT_PROPAGATE_FROM */) {
    memcpy(out + 96, &st.propagate_from, 8);
    got_mask |= 0x04ULL;
  }
  if (req_mask & 0x20ULL /* STATMOUNT_FS_TYPE */) {
    size_t l = strlen(st.fstype) + 1;
    if (512 + soff + l > bufsize || 512 + soff + l > sizeof out) return -EOVERFLOW;
    memcpy(out + 36, &soff, 4);
    memcpy(out + 512 + soff, st.fstype, l);
    soff += (uint32_t)l;
    got_mask |= 0x20ULL;
  }
  if (req_mask & 0x08ULL /* STATMOUNT_MNT_ROOT */) {
    size_t l = strlen(st.mnt_root) + 1;
    if (512 + soff + l > bufsize || 512 + soff + l > sizeof out) return -EOVERFLOW;
    memcpy(out + 104, &soff, 4);
    memcpy(out + 512 + soff, st.mnt_root, l);
    soff += (uint32_t)l;
    got_mask |= 0x08ULL;
  }
  if (req_mask & 0x10ULL /* STATMOUNT_MNT_POINT */) {
    size_t l = strlen(st.mnt_point) + 1;
    if (512 + soff + l > bufsize || 512 + soff + l > sizeof out) return -EOVERFLOW;
    memcpy(out + 108, &soff, 4);
    memcpy(out + 512 + soff, st.mnt_point, l);
    soff += (uint32_t)l;
    got_mask |= 0x10ULL;
  }
  uint32_t total = 512u + soff;
  memcpy(out, &total, 4);
  memcpy(out + 8, &got_mask, 8);
  return lr_write_mem(e->pid, buf_addr, out, total) == 0 ? 0 : -EFAULT;
}

static long do_listmount(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  unsigned long req_addr = lr_arg(r, 0), ids_addr = lr_arg(r, 1), nr = lr_arg(r, 2);
  unsigned int flags = (unsigned int)lr_arg(r, 3);
  if (flags & ~1u /* LISTMOUNT_REVERSE */) return -EINVAL;
  uint64_t mnt_id = 0, last_id = 0;
  int rc = read_mnt_id_req(e->pid, req_addr, &mnt_id, &last_id);
  if (rc) return rc;
  if (nr == 0) return 0;
  size_t cap = nr > 4096 ? 4096 : (size_t)nr;
  uint64_t *ids = malloc(cap * sizeof *ids);
  if (!ids) return -ENOMEM;
  ssize_t got = lr_mnt_list(mnt_of(t, e), fs_of(t, e)->root, mnt_id, last_id, (flags & 1u) != 0, ids, cap);
  if (got > 0 && lr_write_mem(e->pid, ids_addr, ids, (size_t)got * sizeof *ids) != 0) got = -EFAULT;
  free(ids);
  return (long)got;
}

static void uns_free_all(void); /* 用户命名空间那一段 */
void lr_syscalls_free(lr_tracer_t *t) {
  (void)t;
  for (size_t i = 0; i < g_nexposed; i++)
    if (g_exposed[i]->owner) lr_mntns_unref(g_exposed[i]->owner); /* 会话最初那张由 tracer 自己放（lr_mnt_free 删替身） */
  free(g_exposed);
  g_exposed = NULL;
  g_nexposed = 0;
  rec_free_all(g_rec, g_nrec);
  g_rec = NULL;
  g_nrec = g_caprec = 0;
  alias_fd_free_all();
  lr_path_dir_pref = NULL;
  l2s_fd_free_all();
  uns_free_all();
  mntfd_free_all();
}

/* /proc/<self|thread-self|pid>/ns/mnt（pid 是我们跟着的）→ 那个进程所在命名空间的替身（follow：文件；不跟：链接）。malloc；不是这条 NULL */
/* /proc/<pid>/ns/user 的替身（用户命名空间那一段） */
typedef struct uph {
  lr_userns_t *ns; /* 拿着一个引用；NULL = 最外面那一层 */
  char *file, *link;
  unsigned long ino, dev;
} uph_t;
static uph_t *uns_placeholder(lr_tracer_t *t, lr_userns_t *ns);
static lr_nsobj_t *misc_of(lr_tracer_t *t, lr_tracee_t *e, int type);
static lr_nsobj_t *init_ns(lr_tracer_t *t, int type);
static int misc_placeholder(lr_tracer_t *t, lr_nsobj_t *o);
static char *ns_proc_redirect(lr_tracer_t *t, lr_tracee_t *e, const char *g, int follow) {
  if (strncmp(g, "/proc/", 6) != 0) return NULL;
  const char *p = g + 6, *sl = strchr(p, '/');
  int user = sl && strcmp(sl, "/ns/user") == 0 && t->cli->fake_root; /* /proc/<pid>/ns/user：它那一层的替身 */
  int misc = !sl || !t->cli->fake_root ? 0 : !strcmp(sl, "/ns/uts") ? LR_NS_UTS : !strcmp(sl, "/ns/ipc") ? LR_NS_IPC : !strcmp(sl, "/ns/cgroup") ? LR_NS_CGROUP
             : !strcmp(sl, "/ns/time") ? LR_NS_TIME : !strcmp(sl, "/ns/pid") ? LR_NS_PID : !strcmp(sl, "/ns/net") ? LR_NS_NET : 0;
  int tfc = sl && t->cli->fake_root && !strcmp(sl, "/ns/time_for_children"); /* 孩子进的那一个 */
  int pfc = sl && t->cli->fake_root && !strcmp(sl, "/ns/pid_for_children"); /**/
  if (!sl || (strcmp(sl, "/ns/mnt") != 0 && !user && !misc && !tfc && !pfc)) return NULL;
  lr_tracee_t *who = NULL;
  if ((sl - p == 4 && !strncmp(p, "self", 4)) || (sl - p == 11 && !strncmp(p, "thread-self", 11))) {
    who = e;
  } else {
    char *end = NULL;
    long pid = strtol(p, &end, 10);
    if (end != sl || pid <= 0) return NULL;
    const lr_nsobj_t *pv = proc_view(t, e, g); /* pid 命名空间里挂的 proc：号照那一层 */
    if (pv) pid = lr_pidns_v2h(pv, (int)pid);
    who = pid > 0 ? lr_tracee_find(&t->tracees, (pid_t)pid) : NULL;
    if (!who || who->exited) return NULL;
  }
  if (user) {
    uph_t *u = uns_placeholder(t, who->cred.ns);
    return u ? strdup(follow ? u->file : u->link) : NULL;
  }
  if (misc || tfc || pfc) { /* UTS / IPC / cgroup、time / time_for_children、pid / pid_for_children */
    lr_nsobj_t *o = tfc ? (who->tnsc ? who->tnsc : init_ns(t, LR_NS_TIME)) : pfc ? (who->pidns_c ? who->pidns_c : init_ns(t, LR_NS_PID)) : misc_of(t, who, misc);
    return o && misc_placeholder(t, o) == 0 ? strdup(follow ? o->phfile : o->phlink) : NULL;
  }
  lr_mnttab_t *m = mnt_of(t, who);
  if (ns_placeholder(t, m) != 0) return NULL;
  return strdup(follow ? m->nsfile : m->nslink);
}

/* 线程组里有几条线程（/proc/<pid>/status 的 Threads）；读不到 1 */
static int threads_of(pid_t pid) {
  char p[64], line[128];
  snprintf(p, sizeof p, "/proc/%d/status", (int)pid);
  FILE *f = fopen(p, "r");
  int n = 1;
  while (f && fgets(line, sizeof line, f))
    if (strncmp(line, "Threads:", 8) == 0) { n = atoi(line + 8); break; }
  if (f) fclose(f);
  return n;
}

/* 这一条换成另一个系统调用（参数调用方填）：aarch64 得经 NT_ARM_SYSTEM_CALL 改（只改 x8 内核不认，见 noop） */
static void retarget(pid_t pid, lr_regs_t *r, unsigned long nr) {
#if defined(__aarch64__)
  int scno = (int)nr;
  struct iovec iov = { .iov_base = &scno, .iov_len = sizeof(scno) };
  ptrace(PTRACE_SETREGSET, pid, (void *)0x404 /* NT_ARM_SYSTEM_CALL */, &iov);
#else
  (void)pid;
#endif
  lr_set_syscall(r, nr);
}

/* setns(fd, nstype)：fd 是我们的替身 → 进那个命名空间（返回 1：这一条已经换成 chdir 到那边的根，出口回 0）；
   不是替身返回 0（交给内核：不是命名空间的描述符 EINVAL、宿主真的命名空间 EPERM）；负数 = -errno。
   照内核的顺序：类型对不上 EINVAL、降了权的 EPERM、还有别的线程（共用根和当前目录）EINVAL；进去之后根和当前目录换成那边的根 */
static int do_setns(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending) {
  int fd = (int)lr_arg(r, 0), type = (int)lr_arg(r, 1);
  struct stat st;
  if (fd < 0 || live_stat(e->pid, fd, &st) != 0) return 0;
  lr_mnttab_t *tm = NULL;
  for (size_t i = 0; i < g_nexposed; i++)
    if (g_exposed[i]->nsino == (unsigned long)st.st_ino && g_exposed[i]->nsdev == (unsigned long)st.st_dev) tm = g_exposed[i];
  if (!tm) return 0;
  if (type && type != (int)LR_CLONE_NEWNS) return -EINVAL;
  /* 要在那个命名空间归的那一层有 CAP_SYS_ADMIN、自己这一层有 CAP_SYS_CHROOT 和 CAP_SYS_ADMIN（内核 mntns_install） */
  if (!lr_creds_ns_capable(&e->cred, tm->uowner, LR_CAP_SYS_ADMIN) || !privileged(t, e, LR_CAP_SYS_CHROOT) || !privileged(t, e, LR_CAP_SYS_ADMIN))
    return -EPERM;
  pid_t tg = lr_tgid_of(e->pid);
  if (threads_of(tg > 0 ? tg : e->pid) > 1) return -EINVAL;
  const char *nr = tm->nsroot ? tm->nsroot : "/";
  lr_fsroot_t *nf = lr_fsroot_new(nr);
  char *h = lr_guest_to_host(tm->cfg, nr);
  unsigned long a = h ? lr_tracee_scratch_put(e, h, strlen(h) + 1) : 0;
  free(h);
  if (!nf || !a) { lr_fsroot_unref(nf); return -ENOMEM; }
  lr_mntns_t *nn = tm->owner ? lr_mntns_ref(tm->owner) : NULL;
  lr_mntns_unref(e->ns);
  e->ns = nn;
  lr_fsroot_unref(e->fs);
  e->fs = nf;
  free(e->cwd_guest);
  e->cwd_guest = strdup(nr);
  lr_set_arg(r, 0, a);
  retarget(e->pid, r, __NR_chdir); /* 当前目录换成那边的根：让它自己 chdir 过去（宿主路径；改了号的这一条不会再停下来翻译） */
  *pending = 0;
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d setns 进挂载命名空间 %lu\n", e->pid, tm->nsino);
  return 1;
}

/* ── 用户命名空间──────────────────────────────────────
   规矩在 creds.c / userns.c（跟 其他宿主共用）；这里是接法。宿主的内核一点不动：unshare / clone 的 CLONE_NEWUSER 那一位摘掉，
   这条线程的假身份换到新的一层；/proc/<pid>/ns/user 换成替身（跟 ns/mnt 一样）；/proc/<pid>/uid_map、gid_map、setgroups、status
   读的是合成的；带着写开 uid_map 那几个的，写进去的照规矩办（下面「带着写开的」那一段）。 */

/* /proc/<pid>/ns/user 的替身：一层一个（最外面那一层也有一个），被问过的留到这一趟收场（同 ns/mnt 的道理） */
static uph_t *g_uph;
static size_t g_nuph;

static uph_t *uns_placeholder(lr_tracer_t *t, lr_userns_t *ns) {
  for (size_t i = 0; i < g_nuph; i++)
    if (g_uph[i].ns == ns) return &g_uph[i];
  char dir[4096], f[4096], l[4200], tgt[64];
  snprintf(dir, sizeof dir, "%s/ns", t->tmp_dir);
  if (mkdir(dir, 0700) == 0) sweep_stale_tmpfs(dir);
  snprintf(f, sizeof f, "%s/ns/%d-u%llu", t->tmp_dir, (int)getpid(), ns ? ns->serial : 0ull);
  snprintf(l, sizeof l, "%s.l", f);
  int fd = open(f, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0444);
  if (fd < 0) return NULL;
  close(fd);
  struct stat st;
  if (stat(f, &st) != 0) return NULL;
  snprintf(tgt, sizeof tgt, "user:[%lu]", (unsigned long)st.st_ino);
  unlink(l);
  if (symlink(tgt, l) != 0) { unlink(f); return NULL; }
  uph_t *nx = realloc(g_uph, (g_nuph + 1) * sizeof *nx);
  if (!nx) { unlink(f); unlink(l); return NULL; }
  g_uph = nx;
  uph_t *u = &g_uph[g_nuph];
  u->file = strdup(f);
  u->link = strdup(l);
  if (!u->file || !u->link) { free(u->file); free(u->link); unlink(f); unlink(l); return NULL; }
  u->ns = lr_userns_ref(ns);
  u->ino = (unsigned long)st.st_ino;
  u->dev = (unsigned long)st.st_dev;
  g_nuph++;
  return u;
}

static void uph_free_all(void) {
  for (size_t i = 0; i < g_nuph; i++) {
    unlink(g_uph[i].file);
    unlink(g_uph[i].link);
    free(g_uph[i].file);
    free(g_uph[i].link);
    lr_userns_unref(g_uph[i].ns);
  }
  free(g_uph);
  g_uph = NULL;
  g_nuph = 0;
}

/* 根是不是挂载命名空间的根（内核 current_chrooted 的反面）：chroot 过的不许建新的一层 */
static int chrooted(lr_tracer_t *t, lr_tracee_t *e) {
  const lr_mnttab_t *m = mnt_of(t, e);
  return strcmp(fs_of(t, e)->root, m->nsroot ? m->nsroot : "/") != 0;
}

/* setns 进一层用户命名空间（fd 是 ns/user 的替身；不是返回 0）：照内核 userns_install 的顺序 —— 类型对不上 EINVAL、就是自己现在那一层
   EINVAL、还有别的线程 EINVAL、在那一层没能力 EPERM；进去之后在那一层什么能力都有。成了 1（这一条不进内核，回 0） */
static int setns_user(lr_tracer_t *t, lr_tracee_t *e, int fd, int type, int *rc) {
  struct stat st;
  if (fd < 0 || live_stat(e->pid, fd, &st) != 0) return 0;
  uph_t *u = NULL;
  for (size_t i = 0; i < g_nuph && !u; i++)
    if (g_uph[i].ino == (unsigned long)st.st_ino && g_uph[i].dev == (unsigned long)st.st_dev) u = &g_uph[i];
  if (!u) return 0;
  (void)t;
  if (type && type != 0x10000000 /* CLONE_NEWUSER */) { *rc = -EINVAL; return 1; }
  if (u->ns == e->cred.ns) { *rc = -EINVAL; return 1; }
  pid_t tg = lr_tgid_of(e->pid);
  if (threads_of(tg > 0 ? tg : e->pid) > 1) { *rc = -EINVAL; return 1; }
  *rc = (int)lr_creds_setns_user(&e->cred, u->ns);
  if (*rc == 0 && t->verbose >= 2) fprintf(stderr, "leanroot: pid %d setns 进用户命名空间（第 %d 层）\n", e->pid, lr_userns_level(u->ns));
  return 1;
}

/* ── 带着写开的 /proc/<pid>/uid_map、gid_map、setgroups ────────────────────────────
   tracee 手上拿到的是一个替身文件（tmp 下）的描述符；往它上面写的（write、pwrite64、writev、pwritev）不进内核，照内核 map_write /
   proc_setgroups_write 的规矩当场办、回它的答案（EPERM、EINVAL……）。seccomp 加速下 write 平时不停：这个线程组手上有这种描述符的时候，
   它的线程每条系统调用都停（tracee.h 的 trace_all），关掉了就恢复。dup 出来的、fork 出去的（shell 的 `echo … > /proc/self/uid_map`
   就是 dup2 到 1 号、关掉原来那个、再让 echo 写 1 号）共用同一份「打开文件描述」。认描述符：/proc/<pid>/fd/<n> 指着的还是那个替身 */
typedef struct idf {
  int refs;
  int which;         /* 0 uid_map、1 gid_map、2 projid_map、3 setgroups、4 /proc/sys/kernel/hostname、5 domainname（跟 其他宿主同一套号） */
  lr_userns_t *ns;   /* 那个进程那一层（引用；NULL = 最外面那一层） */
  struct lr_nsobj *uts; /* 4 / 5：开它的那个所在的 UTS 命名空间（引用） */
  lr_creds_t opener; /* 开它那一刻的身份（内核 map_write 看 file->f_cred） */
  long long off;     /* 写到哪儿了（成了挪到写的长度那儿：再写一次 EINVAL） */
  char *host;        /* 替身文件 */
} idf_t;
typedef struct {
  pid_t tg;
  int fd;
  idf_t *f;
} idfd_t;
static idfd_t *g_idfd;
static size_t g_nidfd, g_capidfd;

static void idf_unref(idf_t *f) {
  if (!f || --f->refs > 0) return;
  lr_userns_unref(f->ns);
  lr_nsobj_unref(f->uts);
  lr_creds_free(&f->opener);
  if (f->host) unlink(f->host);
  free(f->host);
  free(f);
}
static idf_t *idf_at(pid_t tg, int fd) {
  for (size_t i = 0; i < g_nidfd; i++)
    if (g_idfd[i].tg == tg && g_idfd[i].fd == fd) return g_idfd[i].f;
  return NULL;
}
static void idfd_drop(pid_t tg, int fd) {
  for (size_t i = 0; i < g_nidfd; i++)
    if (g_idfd[i].tg == tg && g_idfd[i].fd == fd) {
      idf_unref(g_idfd[i].f);
      g_idfd[i] = g_idfd[--g_nidfd];
      return;
    }
}
static void idfd_add(pid_t tg, int fd, idf_t *f) {
  idfd_drop(tg, fd);
  if (g_nidfd == g_capidfd) {
    size_t nc = g_capidfd ? g_capidfd * 2 : 8;
    idfd_t *n = realloc(g_idfd, nc * sizeof *n);
    if (!n) return;
    g_idfd = n;
    g_capidfd = nc;
  }
  f->refs++;
  g_idfd[g_nidfd++] = (idfd_t){ tg, fd, f };
}
static int idfd_any(pid_t tg) {
  for (size_t i = 0; i < g_nidfd; i++)
    if (g_idfd[i].tg == tg) return 1;
  return 0;
}
static void idfd_drop_tg(pid_t tg) { /* 线程组没了：它那几笔放手（最后一个放手的把替身文件删掉） */
  for (size_t i = 0; i < g_nidfd;)
    if (g_idfd[i].tg == tg) {
      idf_unref(g_idfd[i].f);
      g_idfd[i] = g_idfd[--g_nidfd];
    } else i++;
}
/* 这个线程组还有没有这种描述符：有的话它的每条线程都「每条系统调用都停」。刚打开的那一刻，同组别的线程可能早就照 seccomp 加速放走了
   （PTRACE_CONT：只有过滤器里那几个号才停）—— 它们手上要是已经有了这个号（另一条线程开的、马上交给它），往上写的那一下就不停了。
   所以那几条叫停一下（PTRACE_INTERRUPT；回来那一停照常放 —— 这回用 PTRACE_SYSCALL）。号是开的那条线程出口之后才交得出去的：
   这时它还停在出口上，叫停的几条一定先停下 */
static void idfd_sync(lr_tracer_t *t, lr_tracee_t *self, pid_t tg) {
  int any = 0;
  for (size_t i = 0; i < g_nidfd && !any; i++) any = g_idfd[i].tg == tg;
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next)
    if (q->pid == tg || lr_tgid_of(q->pid) == tg) {
      /* 开的那条线程自己不叫停：它就停在出口上，放走的时候照「每条都停」放（原来连它自己也叫停一下 —— 多一停） */
      if (any && q != self && !q->trace_all && t->seccomp_on && t->seized && !q->stopped && !q->exited) ptrace(PTRACE_INTERRUPT, q->pid, NULL, NULL);
      q->trace_all = any;
    }
}
static pid_t tg_of(const lr_tracee_t *e) {
  if (e->tgid > 0) return e->tgid; /* fork / clone 事件那一刻记下的（原来每次都去读 /proc/<pid>/status —— 读 signalfd 的那一停也是） */
  pid_t tg = lr_tgid_of(e->pid);
  return tg > 0 ? tg : e->pid;
}
/* 描述符还指着那个替身吗（exec 关掉了的、号被别的文件占了的不算） */
static int idfd_live(pid_t pid, int fd, const idf_t *f) {
  char link[64], buf[4096];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)pid, fd);
  ssize_t n = readlink(link, buf, sizeof buf - 1);
  if (n <= 0) return 0;
  buf[n] = 0;
  return strcmp(buf, f->host) == 0;
}

/* 新进程（fork、不共用线程组的 clone）：父进程手上的这种描述符孩子也有一份（同一份打开文件描述）；新线程跟着线程组 */
static void fdtab_fork(lr_tracee_t *parent, lr_tracee_t *child, int same_group);
void lr_syscalls_idfd_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, int same_group) {
  fdtab_fork(parent, child, same_group); /* signalfd / netlink 的号、身上的过滤器 */
  if (same_group) { child->trace_all = parent->trace_all; return; }
  if (!g_nidfd) return;
  pid_t ptg = tg_of(parent);
  size_t n = g_nidfd;
  for (size_t i = 0; i < n; i++)
    if (g_idfd[i].tg == ptg) idfd_add(child->pid, g_idfd[i].fd, g_idfd[i].f);
  idfd_sync(t, child, child->pid);
}

/* 入口：往这种描述符上写的当场办（回 1：这一条已经换成 noop）；关掉、dup 的记账（回 0：照常进内核） */
static int idf_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *pending) {
  pid_t tg = tg_of(e);
  int is_write = nr == __NR_write || nr == __NR_pwrite64 || nr == __NR_writev || nr == __NR_pwritev;
  if (is_write) {
    int fd = (int)lr_arg(r, 0);
    idf_t *f = idf_at(tg, fd);
    if (!f) return 0;
    if (!idfd_live(e->pid, fd, f)) { idfd_drop(tg, fd); idfd_sync(t, e, tg); return 0; }
    int vec = nr == __NR_writev || nr == __NR_pwritev, positioned = nr == __NR_pwrite64 || nr == __NR_pwritev;
    long long at = positioned ? (long long)lr_arg(r, 3) : f->off;
    if (nr == __NR_pwrite64) at = (long long)lr_arg(r, 3);
    char buf[4096];
    size_t total = 0, got = 0;
    long res = 0;
    if (!vec) {
      total = (size_t)lr_arg(r, 2);
      got = total < sizeof buf ? total : sizeof buf;
      if (got && lr_read_mem(e->pid, lr_arg(r, 1), buf, got) != 0) res = -EFAULT;
    } else {
      unsigned long cnt = lr_arg(r, 2);
      for (unsigned long k = 0; k < cnt && k < 1024 && !res; k++) {
        unsigned long iov[2];
        if (lr_read_mem(e->pid, lr_arg(r, 1) + k * sizeof iov, iov, sizeof iov) != 0) { res = -EFAULT; break; }
        size_t take = got < sizeof buf ? (iov[1] < sizeof buf - got ? iov[1] : sizeof buf - got) : 0;
        if (take && lr_read_mem(e->pid, iov[0], buf + got, take) != 0) res = -EFAULT;
        got += take;
        total += iov[1];
      }
    }
    if (!res) {
      /* 内核先查「哪一层、谁开的、写的位置、长度」再拷数据：长度超过一页的不读也知道是 EINVAL（got 只是读进来的那一截） */
      if (f->which == 8) { /* timens_offsets（creds.c 的 lr_timens_write）：不动文件位置（内核那个写不碰 *ppos） */
        struct timespec m, b;
        clock_gettime(CLOCK_MONOTONIC, &m);
        clock_gettime(CLOCK_BOOTTIME, &b);
        res = lr_timens_write(f->uts, &f->opener, buf, total < sizeof buf ? total : sizeof buf, at, (long long)m.tv_sec * 1000000000ll + m.tv_nsec,
                              (long long)b.tv_sec * 1000000000ll + b.tv_nsec);
      } else if (f->which >= 4) { /* 主机名 / 域名：到换行为止、最多 64 个字节（内核 proc_dostring：多的不要；不另外看能力） */
        size_t k = 0;
        while (k < got && k < LR_UTS_LEN && buf[k] && buf[k] != '\n') k++;
        if (at == 0 && f->uts) {
          if (t->ipcd && f->uts == t->uts0) {
            long urc = lr_ipcd_uts_set(t->ipcd, &e->cred, f->which == 5, buf, k);
            if (urc != 0) { res = urc; goto idf_done; }
          }
          char *dst = f->which == 4 ? f->uts->nodename : f->uts->domainname;
          memcpy(dst, buf, k);
          dst[k] = 0;
        }
        res = (long)total;
      } else {
        res = f->which == 3 ? lr_userns_write_setgroups(f->ns, buf, total < sizeof buf ? total : 8, at)
                            : lr_creds_write_map(f->ns, f->which, &f->opener, &e->cred, buf, total < sizeof buf ? total : sizeof buf, at);
        if (res > 0 && !positioned) f->off = res;
        if (res > 0) res = (long)total;
      }
    }
idf_done:
    if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d 写第 %d 个（%zu 字节）→ %ld\n", e->pid, f->which, total, res);
    noop(e->pid, r, res, pending);
    return 1;
  }
  switch (nr) {
    case __NR_close: {
      int fd = (int)lr_arg(r, 0);
      if (idf_at(tg, fd)) { idfd_drop(tg, fd); idfd_sync(t, e, tg); }
      return 0;
    }
    case __NR_dup:
#ifdef __NR_dup2
    case __NR_dup2:
#endif
    case __NR_dup3:
    case __NR_fcntl: {
      int old = (int)lr_arg(r, 0);
      if (nr == __NR_fcntl && lr_arg(r, 1) != 0 /* F_DUPFD */ && lr_arg(r, 1) != 1030 /* F_DUPFD_CLOEXEC */) return 0;
      if (nr != __NR_dup && nr != __NR_fcntl) {
        int nfd = (int)lr_arg(r, 1);
        if (nfd != old && idf_at(tg, nfd)) { idfd_drop(tg, nfd); idfd_sync(t, e, tg); } /* 盖掉的那个号先关 */
      }
      idf_t *f = idf_at(tg, old);
      if (f) { f->refs++; e->idf_dup = f; }
      return 0;
    }
    default:
      return 0;
  }
}

/* 出口：open / dup 成了的登记（回的就是描述符号）；合成文件删掉（描述符开着照样读得到） */
static void idf_exit(lr_tracer_t *t, lr_tracee_t *e, long rc, int ran) {
  pid_t tg = tg_of(e);
  idf_t *f = e->idf_open ? e->idf_open : e->idf_dup;
  if (f) {
    if (ran && rc >= 0) idfd_add(tg, (int)rc, f);
    idf_unref(f);
    e->idf_open = e->idf_dup = NULL;
    idfd_sync(t, e, tg);
  }
  if (e->idf_unlink) {
    unlink(e->idf_unlink);
    free(e->idf_unlink);
    e->idf_unlink = NULL;
  }
}

/* /proc/<self|thread-self|pid>[/task/<tid>]/<uid_map|gid_map|projid_map|setgroups|status|cgroup|timens_offsets>、/proc/sys/kernel/<hostname|domainname>：
   是哪个进程的哪一个（号见 idf_t；status 6、cgroup 7、timens_offsets 8）。不是 NULL */
static const lr_nsobj_t *g_idpath_view; /* proc_idpath 刚认出来的那个路径落在哪一层的 proc 上 */
static lr_tracee_t *proc_idpath(lr_tracer_t *t, lr_tracee_t *e, long dirfd, const char *raw, const char *pre_canon, int *which) {
  g_idpath_view = NULL;
  const char *probe = pre_canon ? pre_canon : raw;
  if (!probe) return NULL;
  const char *last = strrchr(probe, '/'); /* Fast basename filter (called on every open). */
  last = last ? last + 1 : probe;
  if (strcmp(last, "uid_map") && strcmp(last, "gid_map") && strcmp(last, "projid_map") && strcmp(last, "setgroups") && strcmp(last, "status") &&
      strcmp(last, "cgroup") && strcmp(last, "hostname") && strcmp(last, "domainname") && strcmp(last, "timens_offsets")) {
    return NULL;
  }
  char *c = open_canon_guest(t, e, dirfd, raw, pre_canon);
  if (!c) return NULL;
  if (!strcmp(c, "/proc/sys/kernel/hostname") || !strcmp(c, "/proc/sys/kernel/domainname")) {
    *which = c[17] == 'h' ? 4 : 5;
    free(c);
    return e;
  }
  char a[32], b[32], d[32];
  int n = 0;
  lr_tracee_t *who = NULL;
  const lr_nsobj_t *pv = proc_view(t, e, c); /* pid 命名空间里挂的 proc：号照那一层 */
  g_idpath_view = pv;
  if (sscanf(c, "/proc/%31[^/]/task/%31[0-9]/%31[a-z_]%n", a, b, d, &n) == 3 && c[n] == '\0') {
    pid_t h = proc_num_host(pv, e, b);
    who = h ? lr_tracee_find(&t->tracees, h) : NULL;
  } else if (sscanf(c, "/proc/%31[^/]/%31[a-z_]%n", a, d, &n) == 2 && c[n] == '\0') {
    if (!strcmp(a, "self") || !strcmp(a, "thread-self")) who = e;
    else {
      pid_t h = proc_num_host(pv, e, a);
      who = h ? lr_tracee_find(&t->tracees, h) : NULL;
    }
  }
  free(c);
  if (!who || who->exited) return NULL;
  *which = !strcmp(d, "uid_map") ? 0 : !strcmp(d, "gid_map") ? 1 : !strcmp(d, "projid_map") ? 2 : !strcmp(d, "setgroups") ? 3 : !strcmp(d, "status") ? 6
           : !strcmp(d, "cgroup") ? 7 : !strcmp(d, "timens_offsets") ? 8 : -1;
  return *which >= 0 ? who : NULL;
}

/* /proc/<pid>/status：宿主那份，Uid / Gid / Groups 三行换成那个进程的假身份（照读的那个所在的那一层翻）；
   CapInh … CapAmb、NoNewPrivs 换成它的假能力（—— 宿主那份是 App 的：能力全是 0、NoNewPrivs 是我们装 seccomp 时开的 1） */
static char *synth_status(lr_tracee_t *reader, lr_tracee_t *who) {
  char hp[64];
  snprintf(hp, sizeof hp, "/proc/%d/status", (int)who->pid);
  char *base = read_whole(hp);
  if (!base) return NULL;
  const lr_userns_t *rn = reader->cred.ns;
  const lr_creds_t *c = &who->cred;
  size_t cap = strlen(base) + 64 + (size_t)c->ngroups * 12;
  char *out = malloc(cap);
  if (!out) { free(base); return NULL; }
  size_t w = 0;
  for (char *line = base, *nl; line && *line; line = nl) {
    nl = strchr(line, '\n');
    if (nl) *nl++ = 0;
    if (!strncmp(line, "Uid:", 4)) {
      w += (size_t)snprintf(out + w, cap - w, "Uid:\t%u\t%u\t%u\t%u\n", lr_userns_from_k_munged(rn, LR_UNS_UID, c->uid.r),
                            lr_userns_from_k_munged(rn, LR_UNS_UID, c->uid.e), lr_userns_from_k_munged(rn, LR_UNS_UID, c->uid.s),
                            lr_userns_from_k_munged(rn, LR_UNS_UID, c->uid.fs));
    } else if (!strncmp(line, "Gid:", 4)) {
      w += (size_t)snprintf(out + w, cap - w, "Gid:\t%u\t%u\t%u\t%u\n", lr_userns_from_k_munged(rn, LR_UNS_GID, c->gid.r),
                            lr_userns_from_k_munged(rn, LR_UNS_GID, c->gid.e), lr_userns_from_k_munged(rn, LR_UNS_GID, c->gid.s),
                            lr_userns_from_k_munged(rn, LR_UNS_GID, c->gid.fs));
    } else if (!strncmp(line, "CapInh:", 7) || !strncmp(line, "CapPrm:", 7) || !strncmp(line, "CapEff:", 7) || !strncmp(line, "CapBnd:", 7) ||
               !strncmp(line, "CapAmb:", 7) || !strncmp(line, "NoNewPrivs:", 11)) {
      const uint64_t v = line[3] == 'I' ? c->cap_inh : line[3] == 'P' ? c->cap_prm : line[3] == 'E' ? c->cap_eff : line[3] == 'B' ? c->cap_bnd
                         : line[3] == 'A' ? c->cap_amb : c->nnp;
      if (line[0] == 'N') w += (size_t)snprintf(out + w, cap - w, "NoNewPrivs:\t%d\n", (int)v);
      else w += (size_t)snprintf(out + w, cap - w, "%.7s\t%016llx\n", line, (unsigned long long)v);
    } else if (!strncmp(line, "Seccomp:", 8)) { /* 客体自己的（宿主那份里有我们的过滤器） */
      w += (size_t)snprintf(out + w, cap - w, "Seccomp:\t%d\n", who->sec_strict ? 1 : who->sec_chain ? 2 : 0);
    } else if (!strncmp(line, "Seccomp_filters:", 16)) {
      w += (size_t)snprintf(out + w, cap - w, "Seccomp_filters:\t%d\n", lr_bpf_count(who->sec_chain));
    } else if (!strncmp(line, "Groups:", 7)) {
      w += (size_t)snprintf(out + w, cap - w, "Groups:\t");
      for (uint32_t i = 0; i < c->ngroups; i++) w += (size_t)snprintf(out + w, cap - w, "%u ", lr_userns_from_k_munged(rn, LR_UNS_GID, c->groups[i]));
      w += (size_t)snprintf(out + w, cap - w, "\n");
    } else {
      w += (size_t)snprintf(out + w, cap - w, "%s\n", line);
    }
    if (w >= cap) w = cap - 1;
  }
  free(base);
  return out;
}

static lr_nsobj_t *misc_of(lr_tracer_t *t, lr_tracee_t *e, int type);                /* 别的命名空间那一段 */
static lr_nsobj_t *time_for_children(lr_tracer_t *t, lr_tracee_t *e);                /* time 那一段 */
static char *synth_cgroup(lr_tracer_t *t, lr_tracee_t *reader, lr_tracee_t *who);

static char *rewrite_status_fields(char *base, int set_tracer, pid_t tracer_pid, int set_stopped) {
  if (!base) return NULL;
  size_t cap = strlen(base) + 96;
  char *out = malloc(cap);
  if (!out) { free(base); return NULL; }
  size_t w = 0;
  for (char *line = base, *nl; line && *line; line = nl) {
    nl = strchr(line, '\n');
    if (nl) *nl++ = 0;
    if (set_tracer && !strncmp(line, "TracerPid:", 10)) {
      w += (size_t)snprintf(out + w, cap - w, "TracerPid:\t%d\n", (int)(tracer_pid > 0 ? tracer_pid : 0));
    } else if (set_stopped && !strncmp(line, "State:", 6)) {
      w += (size_t)snprintf(out + w, cap - w, "State:\tt (tracing stop)\n");
    } else {
      w += (size_t)snprintf(out + w, cap - w, "%s\n", line);
    }
    if (w >= cap) w = cap - 1;
  }
  free(base);
  return out;
}

static char *read_status_tracer_only(lr_tracee_t *who, pid_t tracer_pid, int stopped) {
  char hp[64];
  snprintf(hp, sizeof hp, "/proc/%d/status", (int)who->pid);
  char *base = read_whole(hp);
  if (!base) return NULL;
  return rewrite_status_fields(base, 1, tracer_pid, stopped);
}

/* open 一族的入口：上面那几个文件换成合成的 / 替身。回 1 = 换了（这条已经是宿主路径，跳过翻译）；0 不归这里管；负数 = -errno */
static int open_proc_ids(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long dirfd, int path_arg, long fl, const char *pre_canon) {
  char *raw = pre_canon ? NULL : lr_read_str(e->pid, lr_arg(r, path_arg));
  if (!pre_canon && !raw) return 0;
  int which = -1;
  lr_tracee_t *who = proc_idpath(t, e, dirfd, raw, pre_canon, &which);
  free(raw);
  if (!who) return 0;
  if (!t->cli->fake_root && !(t->ipcd && !e->uts && (which == 4 || which == 5)) && which != 6) return 0;
  const int acc = (int)(fl & O_ACCMODE);
  char *text = NULL;
  idf_t *f = NULL;
  char line[80];
  lr_nsobj_t *uts = which == 4 || which == 5 ? misc_of(t, e, LR_NS_UTS) : NULL;
  if (uts) {
    if (t->ipcd && !e->uts) {
      char nn[LR_IPCD_UTS_LEN + 1], dn[LR_IPCD_UTS_LEN + 1];
      if (lr_ipcd_uts_get(t->ipcd, nn, dn) == 0) {
        memcpy(uts->nodename, nn, sizeof uts->nodename);
        memcpy(uts->domainname, dn, sizeof uts->domainname);
      }
    }
    snprintf(line, sizeof line, "%s\n", which == 4 ? uts->nodename : uts->domainname);
  }
  if (which == 8) { /* timens_offsets：那个进程孩子进的那一个；带着写开的照 proc 的 0644 判，写的时候照开的人的能力（内核 file_ns_capable） */
    lr_nsobj_t *tn = time_for_children(t, who);
    char o[160];
    lr_timens_show(tn, o, sizeof o);
    if (acc != O_RDONLY) {
      long rc = lr_creds_may_open_idfile(&e->cred, &who->cred, 0);
      if (rc) return (int)rc;
      f = calloc(1, sizeof *f);
      if (!f || lr_creds_copy(&f->opener, &e->cred) != 0) { free(f); return -ENOMEM; }
      f->refs = 1;
      f->which = which;
      f->ns = lr_userns_ref(who->cred.ns);
      f->uts = lr_nsobj_ref(tn);
    }
    if (acc != O_WRONLY) text = strdup(o);
  } else if (which == 6 || which == 7) {
    if (acc != O_RDONLY) return 0; /* 往 status / cgroup 里写：交给宿主（它说什么就是什么） */
    if (which == 6 && !t->cli->fake_root) {
      text = read_status_tracer_only(who, lr_gptrace_tracer_of(who), lr_gptrace_is_stopped(who));
      if (!text) return 0;
    } else {
      text = which == 6 ? synth_status(e, who) : synth_cgroup(t, e, who);
      if (which == 6) { /* 号照这个 proc 那一层（最外面那一层也要：在里面那几层的进程的 NSpid 有好几个号；TracerPid 报虚拟调试器） */
        if (lr_gptrace_is_stopped(who)) text = rewrite_status_fields(text, 0, 0, 1);
        text = lr_pidns_fix_status(g_idpath_view, lr_tgid_of(who->pid) > 0 ? lr_tgid_of(who->pid) : who->pid, who->pid,
                                   lr_gptrace_tracer_of(who), text);
      }
      if (!text && which == 7) return 0; /* 最初那个 cgroup 命名空间：宿主的原样 */
    }
  } else if (acc == O_RDONLY) {
    text = uts ? strdup(line) : which == 3 ? strdup(lr_userns_show_setgroups(who->cred.ns)) : lr_userns_show_map(who->cred.ns, which, e->cred.ns);
  } else {
    /* 主机名、域名（0644、属主是最外面那一层的 root）：有效 uid 不是它的 EACCES；uid_map 那几个照 proc 的规矩 */
    long rc = uts ? (e->cred.uid.e == 0 ? 0 : -EACCES) : lr_creds_may_open_idfile(&e->cred, &who->cred, which == 3);
    if (rc) return (int)rc;
    f = calloc(1, sizeof *f);
    if (!f || lr_creds_copy(&f->opener, &e->cred) != 0) { free(f); return -ENOMEM; }
    f->refs = 1;
    f->which = which;
    f->ns = lr_userns_ref(who->cred.ns);
    f->uts = lr_nsobj_ref(uts);
    if (acc == O_RDWR)
      text = uts ? strdup(line) : which == 3 ? strdup(lr_userns_show_setgroups(who->cred.ns)) : lr_userns_show_map(who->cred.ns, which, e->cred.ns);
  }
  static unsigned serial;
  char path[4096];
  snprintf(path, sizeof path, "%s/leanroot-ids-%d-%u", t->tmp_dir, (int)getpid(), ++serial);
  int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) { free(text); idf_unref(f); return 0; }
  if (text && write(fd, text, strlen(text)) < 0) { /* 写不全就是个短的文件 */ }
  close(fd);
  free(text);
  unsigned long a = lr_tracee_scratch_put(e, path, strlen(path) + 1);
  if (!a) { unlink(path); idf_unref(f); return 0; }
  lr_set_arg(r, path_arg, a);
  if (f) {
    f->host = strdup(path);
    e->idf_open = f; /* 出口拿到描述符号再登记 */
  } else {
    e->idf_unlink = strdup(path); /* 出口删掉（开着的描述符照样读得到） */
  }
  return 1;
}

static void misc_free_all(void); /* 别的命名空间那一段 */
static void uns_free_all(void) {
  misc_free_all();
  for (size_t i = 0; i < g_nidfd; i++) idf_unref(g_idfd[i].f);
  free(g_idfd);
  g_idfd = NULL;
  g_nidfd = g_capidfd = 0;
  uph_free_all();
}

/* unshare(flags) 带着 CLONE_NEWUSER：这条线程换到新的一层（还有别的线程 EINVAL —— 内核：CLONE_NEWUSER 连带着 CLONE_THREAD）。0 / -errno */
static int unshare_user(lr_tracer_t *t, lr_tracee_t *e) {
  pid_t tg = lr_tgid_of(e->pid);
  if (threads_of(tg > 0 ? tg : e->pid) > 1) return -EINVAL;
  int rc = (int)lr_creds_unshare_user(&e->cred, chrooted(t, e));
  if (rc == 0 && t->verbose >= 2) fprintf(stderr, "leanroot: pid %d unshare(CLONE_NEWUSER)：第 %d 层\n", e->pid, lr_userns_level(e->cred.ns));
  return rc;
}

/* ── 别的命名空间：UTS、IPC、cgroup────────────────────────────
   规矩在 creds.c 下半段（跟 其他宿主共用）。宿主的内核一点不动：unshare / clone 的 CLONE_NEWUTS / NEWIPC / NEWCGROUP 那几位摘掉，
   这条线程换一个模拟的（lr_nsobj_t）；uname 的出口照它的 UTS 写主机名、域名，sethostname / setdomainname 不进内核；
   System V 的表按 IPC 命名空间分（sysvipc.c / sysvshm.c）；/proc/<pid>/cgroup 照读的那个所在的 cgroup 命名空间的根重写；
   /proc/<pid>/ns/uts、ipc、cgroup 换成替身（跟 ns/mnt 一样）。最初那几个：主机名照宿主的 uname，表就是 t->sem / msg / shm，
   cgroup 照宿主的原样。 */
static void ipcns_free(void *p) {
  lr_ipcns_t *x = p;
  if (!x) return;
  if (x->sv_ready) {
    lr_sem_tab_free(&x->sem);
    lr_msg_tab_free(&x->msg);
  }
  if (x->shm_ready) lr_shm_tab_free(&x->shm);
  free(x);
}

static lr_nsobj_t *g_init_ns[6]; /* 最初那个 UTS、IPC、cgroup、time、pid、网络（第一次用到才建，收场放；pid、网络那两个只当替身用 —— 进程上记的是 NULL） */
static int misc_idx(int type) { return type == LR_NS_UTS ? 0 : type == LR_NS_IPC ? 1 : type == LR_NS_TIME ? 3 : type == LR_NS_PID ? 4 : type == LR_NS_NET ? 5 : 2; }
static lr_nsobj_t *init_ns(lr_tracer_t *t, int type) {
  int i = misc_idx(type);
  if (!g_init_ns[i] && type == LR_NS_TIME) {
    if ((g_init_ns[i] = lr_nsobj_new(type, NULL, NULL))) g_init_ns[i]->tfrozen = 1; /* 内核的 init_time_ns：偏移从来改不了 */
  } else if (!g_init_ns[i] && (g_init_ns[i] = lr_nsobj_new(type, NULL, NULL)) && type == LR_NS_UTS) {
    struct utsname u;
    int ok = uname(&u) == 0;
    snprintf(g_init_ns[i]->nodename, sizeof g_init_ns[i]->nodename, "%s", ok ? u.nodename : "localhost");
#ifdef _GNU_SOURCE
    snprintf(g_init_ns[i]->domainname, sizeof g_init_ns[i]->domainname, "%s", ok ? u.domainname : "(none)");
#else
    snprintf(g_init_ns[i]->domainname, sizeof g_init_ns[i]->domainname, "(none)");
#endif
    t->uts0 = g_init_ns[i];
  }
  return g_init_ns[i];
}
static lr_nsobj_t **misc_slot(lr_tracee_t *e, int type) {
  return type == LR_NS_UTS ? &e->uts : type == LR_NS_IPC ? &e->ipc : type == LR_NS_TIME ? &e->tns : type == LR_NS_PID ? &e->pidns : type == LR_NS_NET ? &e->netns : &e->cgns;
}
static lr_nsobj_t *misc_of(lr_tracer_t *t, lr_tracee_t *e, int type) {
  lr_nsobj_t *o = *misc_slot(e, type);
  return o ? o : init_ns(t, type);
}

/* 照 e 现在那一个抄一个新的（UTS 的名字照抄；IPC 的表空的；cgroup 的根 = 它这一刻在的那一组，宿主 /proc/<pid>/cgroup 的原样） */
static lr_nsobj_t *misc_new(lr_tracer_t *t, lr_tracee_t *e, int type, lr_userns_t *owner) {
  lr_nsobj_t *n = lr_nsobj_new(type, owner, type == LR_NS_UTS ? misc_of(t, e, LR_NS_UTS) : NULL);
  if (!n) return NULL;
  if (type == LR_NS_IPC) {
    n->priv = calloc(1, sizeof(lr_ipcns_t));
    n->free_priv = ipcns_free;
    if (!n->priv) { lr_nsobj_unref(n); return NULL; }
  } else if (type == LR_NS_CGROUP) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/cgroup", (int)e->pid);
    n->cgroot = read_whole(p);
    if (!n->cgroot && !(n->cgroot = strdup(""))) { lr_nsobj_unref(n); return NULL; }
  }
  return n;
}

static void misc_install(lr_tracer_t *t, lr_tracee_t *e, lr_nsobj_t *n) {
  if (n->type == LR_NS_IPC) lr_sysvipc_leave(t, e); /* 换 IPC 命名空间之前欠着的 SEM_UNDO 结清（内核的 exit_sem） */
  lr_nsobj_t **sl = misc_slot(e, n->type);
  lr_nsobj_unref(*sl);
  *sl = n;
}

static int unshare_misc(lr_tracer_t *t, lr_tracee_t *e, unsigned long flags) {
  static const int TY[] = { LR_NS_UTS, LR_NS_IPC, LR_NS_CGROUP, LR_NS_NET };
  for (int i = 0; i < 4; i++) {
    if (!(flags & (unsigned long)TY[i])) continue;
    lr_nsobj_t *n = misc_new(t, e, TY[i], e->cred.ns);
    if (!n) return -ENOMEM;
    misc_install(t, e, n);
  }
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d unshare(%#lx)：新的 UTS / IPC / cgroup 命名空间\n", e->pid, flags & LR_CLONE_MISC_NS);
  return 0;
}

void lr_syscalls_ns_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child) {
  static const int TY[] = { LR_NS_UTS, LR_NS_IPC, LR_NS_CGROUP, LR_NS_NET };
  lr_bpf_put(child->sec_chain); /* 客体自己的 seccomp 过滤器跟着（宿主上的本来就跟着） */
  child->sec_chain = lr_bpf_get(parent->sec_chain);
  child->sec_strict = parent->sec_strict;
  child->netfilt = parent->netfilt; /* 过滤器跟着孩子 */
  for (int i = 0; i < 4; i++) {
    lr_nsobj_t **cs = misc_slot(child, TY[i]);
    lr_nsobj_unref(*cs);
    *cs = (parent->clone_nsflags & (unsigned long)TY[i]) ? misc_new(t, parent, TY[i], child->cred.ns) : lr_nsobj_ref(*misc_slot(parent, TY[i]));
  }
  parent->clone_nsflags = 0;
}

/* /proc/<pid>/ns/uts、ipc、cgroup 的替身（跟 ns/mnt、ns/user 一样：一个空文件 + 指着「种类:[号]」的链接；被问过的留到收场） */
static lr_nsobj_t **g_nph;
static size_t g_nnph;
static const char *misc_kind(int type) {
  return type == LR_NS_UTS ? "uts" : type == LR_NS_IPC ? "ipc" : type == LR_NS_TIME ? "time" : type == LR_NS_PID ? "pid" : type == LR_NS_NET ? "net" : "cgroup";
}
static int misc_placeholder(lr_tracer_t *t, lr_nsobj_t *o) {
  if (o->phfile) return 0;
  char dir[4096], f[4096], l[4200], tgt[64];
  snprintf(dir, sizeof dir, "%s/ns", t->tmp_dir);
  if (mkdir(dir, 0700) == 0) sweep_stale_tmpfs(dir);
  snprintf(f, sizeof f, "%s/ns/%d-%s%llu", t->tmp_dir, (int)getpid(), misc_kind(o->type), o->serial);
  snprintf(l, sizeof l, "%s.l", f);
  int fd = open(f, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0444);
  if (fd < 0) return -1;
  close(fd);
  struct stat st;
  if (stat(f, &st) != 0) return -1;
  snprintf(tgt, sizeof tgt, "%s:[%lu]", misc_kind(o->type), (unsigned long)st.st_ino);
  unlink(l);
  if (symlink(tgt, l) != 0) { unlink(f); return -1; }
  lr_nsobj_t **nx = realloc(g_nph, (g_nnph + 1) * sizeof *nx);
  if (!nx || !(o->phfile = strdup(f)) || !(o->phlink = strdup(l))) {
    if (nx) g_nph = nx;
    free(o->phfile);
    o->phfile = NULL;
    unlink(f);
    unlink(l);
    return -1;
  }
  g_nph = nx;
  g_nph[g_nnph++] = lr_nsobj_ref(o);
  o->phino = (unsigned long)st.st_ino;
  o->phdev = (unsigned long)st.st_dev;
  return 0;
}
static void ptimer_free_all(void);
static void misc_free_all(void) {
  for (size_t i = 0; i < g_nnph; i++) {
    if (g_nph[i]->phfile) unlink(g_nph[i]->phfile);
    if (g_nph[i]->phlink) unlink(g_nph[i]->phlink);
    lr_nsobj_unref(g_nph[i]);
  }
  free(g_nph);
  g_nph = NULL;
  g_nnph = 0;
  for (int i = 0; i < 6; i++) {
    lr_nsobj_unref(g_init_ns[i]);
    g_init_ns[i] = NULL;
  }
  ptimer_free_all();
  lr_pidns_free_all();
  lr_net_free_all();
}
static lr_nsobj_t *misc_by_fd(lr_tracee_t *e, int fd) {
  struct stat st;
  if (fd < 0 || !g_nnph || live_stat(e->pid, fd, &st) != 0) return NULL;
  for (size_t i = 0; i < g_nnph; i++)
    if (g_nph[i]->phino == (unsigned long)st.st_ino && g_nph[i]->phdev == (unsigned long)st.st_dev) return g_nph[i];
  return NULL;
}

/* ── time 命名空间──────────────────────────────────────
   跟 UTS 那几个一样是 tracer 里的一个对象（userns.h 的 lr_nsobj_t：toff 两个偏移、tfrozen「有进程进去过了」），每条线程记两个：
   自己在的（tns）、孩子进的（tnsc，/proc/<pid>/ns/time_for_children）；NULL = 最初那一个（偏移 0、永远冻着）。
   内核的规矩（kernel/time/namespace.c、nsproxy.c）：unshare 只换 tnsc（照它现在的 tnsc 抄偏移）；fork 不带 CLONE_VM 的孩子进 tnsc、带的跟父一样；
   execve 那一下自己进 tnsc；setns 两个都换。进去那一刻偏移冻住（再写 timens_offsets EACCES）。
   宿主的钟不知道这些：问 MONOTONIC / BOOTTIME 的那几条在出口加偏移、给绝对时刻的那几条入口减偏移（clock_nanosleep、timer_settime、
   timerfd_settime、futex）、sysinfo 和 /proc/uptime 照 BOOTTIME 的偏移、/proc/<pid>/stat 的 starttime 照读的那个的。
   vDSO：clock_gettime 平时根本不进内核（vDSO 里读共享页），进了别的 time 命名空间的地址空间，把 vDSO 里那个函数开头换成真系统调用
   （内核的 vDSO 自己的回退路径就是这三条指令：结果、错误码的约定一样）—— 只有这样的进程的 clock_gettime 才停（seccomp.c 按钟号筛）。
   原来每次 clock_gettime 都停两下（几十微秒；事件循环、游戏、跑分一秒问几万次）。现在换成一小段（timens_stub_*）：
   带着暗号（第三个参数 LR_TIMENS_MAGIC，内核不看）进真系统调用 —— 过滤器见了暗号放行，不停 —— 成了照钟号自己加偏移（偏移写在那一段后面）。
   纯 ptrace 下照样停，入口见了暗号不管（那一段自己加）。函数小得放不下那一段的照原来换成三条指令、停下来加。偏移变了（setns、
   fork 出来进了别的那一个）重写那一段后面的偏移。 */
static lr_nsobj_t *time_for_children(lr_tracer_t *t, lr_tracee_t *e) { return e->tnsc ? e->tnsc : init_ns(t, LR_NS_TIME); }
static void timens_vdso(lr_tracer_t *t, lr_tracee_t *e);

static int unshare_time(lr_tracer_t *t, lr_tracee_t *e) { /* 内核 copy_time_ns：新的归（可能刚建的）那一层，偏移照现在孩子进的那一个抄 */
  lr_nsobj_t *n = lr_nsobj_new(LR_NS_TIME, e->cred.ns, time_for_children(t, e));
  if (!n) return -ENOMEM;
  lr_nsobj_unref(e->tnsc);
  e->tnsc = n;
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d unshare(CLONE_NEWTIME)：孩子进新的 time 命名空间\n", e->pid);
  return 0;
}
static void timens_install(lr_tracer_t *t, lr_tracee_t *e, lr_nsobj_t *o) { /* setns：两个都换、偏移冻住、当场生效 */
  lr_nsobj_t *a = e->tns, *b = e->tnsc;
  e->tns = lr_nsobj_ref(o);
  e->tnsc = lr_nsobj_ref(o);
  if (o) o->tfrozen = 1;
  lr_nsobj_unref(a);
  lr_nsobj_unref(b);
  timens_vdso(t, e);
}
/* fork / clone 出来那一下（tracer.c）：孩子进 tnsc，带 CLONE_VM 的（线程、vfork）跟父一样（内核 copy_namespaces / timens_on_fork）。
   地址空间是抄的（或者就是同一个）：vDSO 换没换跟着父；要换的等孩子第一停（这时它还不在 ptrace 停里） */
void lr_syscalls_timens_fork(lr_tracer_t *t, lr_tracee_t *parent, lr_tracee_t *child, int clone_vm) {
  (void)t;
  lr_nsobj_unref(child->tns);
  lr_nsobj_unref(child->tnsc);
  child->tnsc = lr_nsobj_ref(parent->tnsc);
  child->tns = lr_nsobj_ref(clone_vm ? parent->tns : parent->tnsc);
  if (child->tns) child->tns->tfrozen = 1;
  child->vdso_patched = parent->vdso_patched;
  child->vdso_off[0] = parent->vdso_off[0], child->vdso_off[1] = parent->vdso_off[1];
  /* 没换过的进了别的那一个、换成那一段的偏移可能不一样（进了 time_for_children）：第一停的时候看（一样的 timens_vdso 不动） */
  child->vdso_pending = (child->tns && !child->vdso_patched) || child->vdso_patched == 1;
}
void lr_syscalls_timens_settle(lr_tracer_t *t, lr_tracee_t *e) {
  if (!e->vdso_pending) return;
  e->vdso_pending = 0;
  timens_vdso(t, e);
}
/* execve 成功那一停（tracer.c）：新的地址空间（vDSO 是新的）；自己进 tnsc（内核 exec_task_namespaces）。src：发起 execve 的那条线程（多线程的
   进程由别的线程 execve 时，命名空间是那条线程的） */
void lr_syscalls_timens_exec(lr_tracer_t *t, lr_tracee_t *e, lr_tracee_t *src) {
  if (src && src != e) {
    lr_nsobj_t *a = e->tns, *b = e->tnsc;
    e->tns = lr_nsobj_ref(src->tns);
    e->tnsc = lr_nsobj_ref(src->tnsc);
    lr_nsobj_unref(a);
    lr_nsobj_unref(b);
  }
  e->vdso_patched = e->vdso_pending = 0;
  if (e->tnsc != e->tns) {
    lr_nsobj_unref(e->tns);
    e->tns = lr_nsobj_ref(e->tnsc);
    if (e->tns) e->tns->tfrozen = 1;
  }
  if (e->tns) timens_vdso(t, e);
}

/* vDSO 里 clock_gettime 的开头换成「系统调用号进寄存器、svc / syscall、返回」。[vdso] 在 /proc/<pid>/maps 里；照 ELF 的动态符号表找函数
   （aarch64：__kernel_clock_gettime；x86_64：__vdso_clock_gettime 和它的别名 clock_gettime）。vDSO 是只读的：lr_write_mem 退到 POKEDATA
   （内核替调试器写只读的私有映射：这个进程自己的一份，fork 照抄、execve 换新的；aarch64 上内核顺手刷指令缓存）。换不了的照旧（偏移就没了）。 */
static int vdso_range(pid_t pid, unsigned long *lo, unsigned long *hi) {
  char p[64], line[512];
  snprintf(p, sizeof p, "/proc/%d/maps", (int)pid);
  FILE *f = fopen(p, "r");
  int ok = 0;
  while (f && !ok && fgets(line, sizeof line, f))
    if (strstr(line, "[vdso]") && sscanf(line, "%lx-%lx", lo, hi) == 2) ok = 1;
  if (f) fclose(f);
  return ok;
}
/* Compare ELF magic byte-by-byte via volatile to keep extra ELF headers out of .rodata. */
static int is_elf64(const unsigned char *p) {
  static volatile const unsigned char m0 = 0x7f;
  return p[0] == m0 && p[1] == 'E' && p[2] == 'L' && p[3] == 'F' && p[EI_CLASS] == ELFCLASS64;
}
/* 那一段：x0 / rdi 钟号、x1 / rsi 结果。暗号进第三个参数、真 clock_gettime；成了的 MONOTONIC / _RAW / _COARSE 加
   第一组偏移、BOOTTIME / _ALARM 加第二组（秒、纳秒；纳秒满了进一）。只用调用方可以随便用的寄存器、只按 PC 相对取数（放在哪儿都行）。
   下面的机器码是这两段汇编（aarch64-linux-gnu-as / as 汇编、objcopy -O binary -j .text 取出来；偏移那两组汇编时填的是占位，这里是 0）：
     aarch64:                                       x86_64:
       mov  w9, w0                                    movabs $LR_TIMENS_MAGIC, %rdx
       ldr  x2, magic                                 mov $228, %eax
       mov  x8, #113          // clock_gettime        syscall
       svc  #0                                        test %rax, %rax
       cbnz x0, out                                   jnz 9f
       adr  x12, mono                                 lea mono(%rip), %rcx
       cmp w9, #1 / b.eq add（4、6 一样）             cmp $1, %edi / je 1f（4、6 一样）
       adr  x12, boot                                 lea boot(%rip), %rcx
       cmp w9, #7 / b.eq add（9 一样）                cmp $7, %edi / je 1f（9 一样）
       ret                                            ret
     add: ldp x10, x11, [x12]                       1: mov (%rcx), %r8 ; add %r8, (%rsi)
       ldp  x13, x14, [x1]                            mov 8(%rcx), %r8 ; add 8(%rsi), %r8
       add  x13, x13, x10 ; add x14, x14, x11         cmp $1000000000, %r8 ; jl 2f
       movz x15, #0xca00 ; movk x15, #0x3b9a, lsl 16  sub $1000000000, %r8 ; incq (%rsi)
       cmp  x14, x15 ; b.lt st                      2: mov %r8, 8(%rsi)
       sub  x14, x14, x15 ; add x13, x13, #1          xor %eax, %eax
     st: stp x13, x14, [x1] ; mov x0, #0            9: ret
     out: ret                                         .balign 8
       .balign 8                                    mono: .quad 秒, 纳秒（0x68）
     magic: .quad LR_TIMENS_MAGIC（0x80）           boot: .quad 秒, 纳秒（0x78）
     mono: .quad 秒, 纳秒（0x88）
     boot: .quad 秒, 纳秒（0x98） */
#if defined(__aarch64__)
static const uint32_t timens_stub[42] = {
    0x2a0003e9u, 0x580003e2u, 0xd2800e28u, 0xd4000001u, 0xb5000340u, 0x100003acu, 0x7100053fu, 0x54000160u, 0x7100113fu, 0x54000120u,
    0x7100193fu, 0x540000e0u, 0x1000034cu, 0x71001d3fu, 0x54000080u, 0x7100253fu, 0x54000040u, 0xd65f03c0u, 0xa9402d8au, 0xa940382du,
    0x8b0a01adu, 0x8b0b01ceu, 0xd299400fu, 0xf2a7734fu, 0xeb0f01dfu, 0x5400006bu, 0xcb0f01ceu, 0x910005adu, 0xa900382du, 0xd2800000u,
    0xd65f03c0u, 0xd503201fu, 0x454e5321u, 0x5054494du, 0, 0, 0, 0, 0, 0, 0, 0,
};
enum { TIMENS_STUB_MONO = 0x88, TIMENS_STUB_BOOT = 0x98 };
#elif defined(__riscv) && (__riscv_xlen == 64)
/* riscv64 uses the 3-instruction trap-back stub below rather than an inline table. */
#else
static const unsigned char timens_stub[136] = {
    0x48, 0xba, 0x21, 0x53, 0x4e, 0x45, 0x4d, 0x49, 0x54, 0x50, 0xb8, 0xe4, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x85, 0xc0, 0x75, 0x4f, 0x48,
    0x8d, 0x0d, 0x4b, 0x00, 0x00, 0x00, 0x83, 0xff, 0x01, 0x74, 0x1c, 0x83, 0xff, 0x04, 0x74, 0x17, 0x83, 0xff, 0x06, 0x74, 0x12, 0x48, 0x8d,
    0x0d, 0x45, 0x00, 0x00, 0x00, 0x83, 0xff, 0x07, 0x74, 0x06, 0x83, 0xff, 0x09, 0x74, 0x01, 0xc3, 0x4c, 0x8b, 0x01, 0x4c, 0x01, 0x06, 0x4c,
    0x8b, 0x41, 0x08, 0x4c, 0x03, 0x46, 0x08, 0x49, 0x81, 0xf8, 0x00, 0xca, 0x9a, 0x3b, 0x7c, 0x0a, 0x49, 0x81, 0xe8, 0x00, 0xca, 0x9a, 0x3b,
    0x48, 0xff, 0x06, 0x4c, 0x89, 0x46, 0x08, 0x31, 0xc0, 0xc3, 0x66, 0x90,
};
enum { TIMENS_STUB_MONO = 0x68, TIMENS_STUB_BOOT = 0x78 };
#endif
#if !(defined(__riscv) && (__riscv_xlen == 64))
static void timens_stub_fill(unsigned char *out, long long mono, long long boot) {
  memcpy(out, timens_stub, sizeof timens_stub);
  const long long v[2] = {mono, boot};
  for (int k = 0; k < 2; k++) {
    long long sec = v[k] / 1000000000ll, nsec = v[k] % 1000000000ll;
    if (nsec < 0) nsec += 1000000000ll, sec--;
    const long long pair[2] = {sec, nsec};
    memcpy(out + (k ? TIMENS_STUB_BOOT : TIMENS_STUB_MONO), pair, sizeof pair);
  }
}
#endif
static void timens_vdso(lr_tracer_t *t, lr_tracee_t *e) {
  const long long want0 = e->tns ? e->tns->toff[0] : 0, want1 = e->tns ? e->tns->toff[1] : 0;
  if (e->vdso_patched >= 2) return;                                                    /* 三条指令的（停下来加）、换不成的：不再试 */
  if (e->vdso_patched == 1 && e->vdso_off[0] == want0 && e->vdso_off[1] == want1) return; /* 偏移一样 */
  if (!e->vdso_patched && !e->tns) return;                                               /* 最初那一个、没换过：vDSO 原样 */
  const int had = e->vdso_patched;
  e->vdso_patched = 3; /* 换不了也不再试（每次 setns / 第一停都来一遍没有意思） */
  unsigned long lo = 0, hi = 0;
  if (!vdso_range(e->pid, &lo, &hi) || hi <= lo || hi - lo > (1ul << 20)) return;
  const size_t len = hi - lo;
  unsigned char *img = malloc(len);
  if (!img || lr_read_mem(e->pid, lo, img, len) != 0) { free(img); return; }
  const Elf64_Ehdr *eh = (const Elf64_Ehdr *)img;
  int done = 0, full_ok = 0;
  if (len >= sizeof *eh && is_elf64(eh->e_ident) && eh->e_phoff < len &&
      eh->e_phnum < 64 && eh->e_phoff + (size_t)eh->e_phnum * sizeof(Elf64_Phdr) <= len) {
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(img + eh->e_phoff);
    long long base = -1;
    const Elf64_Dyn *dyn = NULL;
    size_t ndyn = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
      if (ph[i].p_type == PT_LOAD && base < 0) base = (long long)ph[i].p_vaddr - (long long)ph[i].p_offset;
      if (ph[i].p_type == PT_DYNAMIC && ph[i].p_offset < len && ph[i].p_offset + ph[i].p_filesz <= len) {
        dyn = (const Elf64_Dyn *)(img + ph[i].p_offset);
        ndyn = ph[i].p_filesz / sizeof *dyn;
      }
    }
    unsigned long long symtab = 0, strtab = 0, hash = 0, gnuhash = 0, strsz = 0;
    for (size_t i = 0; dyn && i < ndyn && dyn[i].d_tag != DT_NULL; i++) {
      if (dyn[i].d_tag == DT_SYMTAB) symtab = dyn[i].d_un.d_ptr;
      else if (dyn[i].d_tag == DT_STRTAB) strtab = dyn[i].d_un.d_ptr;
      else if (dyn[i].d_tag == DT_HASH) hash = dyn[i].d_un.d_ptr;
      else if (dyn[i].d_tag == DT_GNU_HASH) gnuhash = dyn[i].d_un.d_ptr;
      else if (dyn[i].d_tag == DT_STRSZ) strsz = dyn[i].d_un.d_val;
    }
    /* 地址是链接时的：减 base 就是映像里的偏移 */
#define VOFF(a) ((unsigned long long)(a) - (unsigned long long)(base < 0 ? 0 : base))
    size_t nsym = 0;
    if (hash && VOFF(hash) + 8 <= len) nsym = ((const uint32_t *)(img + VOFF(hash)))[1]; /* nchain */
    else if (gnuhash && VOFF(gnuhash) + 16 <= len) {                                     /* 没有 DT_HASH：照 GNU 散列表的桶、链数出最大的那个号 */
      const uint32_t *gh = (const uint32_t *)(img + VOFF(gnuhash));
      const uint32_t nb = gh[0], so = gh[1], bw = gh[2];
      const size_t bk = VOFF(gnuhash) + 16 + (size_t)bw * 8;
      if (bk + (size_t)nb * 4 <= len) {
        const uint32_t *b = (const uint32_t *)(img + bk), *ch = b + nb;
        uint32_t mx = 0;
        for (uint32_t i = 0; i < nb; i++)
          if (b[i] > mx) mx = b[i];
        if (mx >= so) {
          while ((size_t)((const unsigned char *)&ch[mx - so + 1] - img) <= len && !(ch[mx - so] & 1)) mx++;
          nsym = mx + 1;
        }
      }
    }
    if (symtab && strtab && VOFF(symtab) < len && VOFF(strtab) < len) {
      if (strsz == 0 || VOFF(strtab) + strsz > len) strsz = len - VOFF(strtab);
      const Elf64_Sym *sy = (const Elf64_Sym *)(img + VOFF(symtab));
      if (VOFF(symtab) + nsym * sizeof *sy > len) nsym = (len - VOFF(symtab)) / sizeof *sy;
      unsigned long long seen[4];
      int nseen = 0;
      for (size_t i = 0; i < nsym; i++) {
        if (sy[i].st_name >= strsz || !sy[i].st_value || ELF64_ST_TYPE(sy[i].st_info) != STT_FUNC) continue;
        const char *nm = (const char *)img + VOFF(strtab) + sy[i].st_name;
#if defined(__aarch64__)
        if (strcmp(nm, "__kernel_clock_gettime")) continue;
        static const uint32_t stub[3] = { 0xd2800e28u /* mov x8, #113（clock_gettime） */, 0xd4000001u /* svc #0 */, 0xd65f03c0u /* ret */ };
#elif defined(__riscv) && (__riscv_xlen == 64)
        if (strcmp(nm, "__vdso_clock_gettime")) continue;
        /* li a7, 113 (__NR_clock_gettime); ecall; ret */
        static const uint32_t stub[3] = { 0x07100893u, 0x00000073u, 0x00008067u };
#else
        if (strcmp(nm, "__vdso_clock_gettime") && strcmp(nm, "clock_gettime")) continue;
        static const unsigned char stub[8] = { 0xb8, 0xe4, 0x00, 0x00, 0x00 /* mov eax, 228（clock_gettime） */, 0x0f, 0x05 /* syscall */, 0xc3 /* ret */ };
#endif
        const unsigned long long at = VOFF(sy[i].st_value);
        int dup = 0;
        for (int k = 0; k < nseen; k++) dup |= seen[k] == at;
        if (dup || at + sizeof stub > len || nseen == 4) continue;
        seen[nseen++] = at;
#if !(defined(__riscv) && (__riscv_xlen == 64))
        if (sy[i].st_size >= sizeof timens_stub && at + sizeof timens_stub <= len) { /* 放得下那一段 */
          unsigned char full[sizeof timens_stub];
          timens_stub_fill(full, want0, want1);
          /* 已经是那一段的只改后面的偏移（同一个地址空间别的线程可能正在里面跑：指令不动） */
          const size_t from = had == 1 ? TIMENS_STUB_MONO : 0;
          if (lr_write_mem(e->pid, lo + at + from, full + from, sizeof full - from) == 0) done++, full_ok++;
        } else
#endif
        if (had != 1 && lr_write_mem(e->pid, lo + at, stub, sizeof stub) == 0) {
          done++;
        }
      }
    }
#undef VOFF
  }
  free(img);
  if (done) e->vdso_patched = full_ok == done ? 1 : 2;
  else if (had == 1) e->vdso_patched = 1; /* 这一趟没改成：那一段还在、带着原来的偏移（vdso_off 照旧 —— 下次还试） */
  if (e->vdso_patched == 1 && done) e->vdso_off[0] = want0, e->vdso_off[1] = want1;
  if (t->verbose >= 2)
    fprintf(stderr, "leanroot: pid %d time 命名空间：vDSO 的 clock_gettime %s\n", e->pid,
            e->vdso_patched == 1 ? "换成了自己加偏移的那一段" : done ? "换成了真系统调用" : "没换成");
}

/* 给绝对时刻的那几条：照它所在的 time 命名空间换成宿主的钟（内核 timens_ktime_to_host：只换 MONOTONIC、BOOTTIME、BOOTTIME_ALARM；
   比偏移还早的算已经过了 → 0）。纳秒 */
static long long timens_to_host(lr_tracee_t *e, int clk, long long tim) {
  if (clk != 1 && clk != 7 && clk != 9) return tim;
  const long long off = lr_timens_off(e->tns, clk);
  if (tim < off) return 0;
  long long h;
  return __builtin_sub_overflow(tim, off, &h) ? LLONG_MAX : h;
}
/* 参数 arg 指着的那个结构里 at 字节处的 timespec 换成宿主的钟（整个结构抄进 scratch、参数指过去；出口 save_args 改回来）。
   timespec 不合法（内核先查、EINVAL）的不动；keep：换完是 0 的写成 1 纳秒（timer_settime / timerfd_settime 的 0 是「停掉」，内核那边是「已经到了」） */
static void timens_abs_arg(lr_tracee_t *e, lr_regs_t *r, int arg, int clk, size_t size, size_t at, int keep) {
  unsigned char buf[32];
  const unsigned long a = lr_arg(r, arg);
  if (!a || size > sizeof buf || at + 16 > size || lr_read_mem(e->pid, a, buf, size) != 0) return;
  long long ts[2];
  memcpy(ts, buf + at, 16);
  if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000ll) return;
  if (keep && !ts[0] && !ts[1]) return; /* 停掉的那个不换 */
  if (!lr_timens_off(e->tns, clk) || (clk != 1 && clk != 7 && clk != 9)) return;
  long long ns = ts[0] > LLONG_MAX / 1000000000ll - 1 ? LLONG_MAX : ts[0] * 1000000000ll + ts[1];
  ns = timens_to_host(e, clk, ns);
  if (keep && ns == 0) ns = 1;
  ts[0] = ns / 1000000000ll;
  ts[1] = ns % 1000000000ll;
  memcpy(buf + at, ts, 16);
  const unsigned long s = lr_tracee_scratch_put(e, buf, size);
  if (s) lr_set_arg(r, arg, s);
}
/* 宿主 /proc/<tgid>/<file> 里「key: 数」的那一个数（timerfd 的 fdinfo「clockid:」、posix 定时器的 timers「ClockID:」）。没有 -1。
   timers 里一个定时器一段：先找到「ID: <id>」那一段 */
static int host_proc_num(const char *path, const char *idkey, long id, const char *key) {
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  char line[256];
  int in = idkey == NULL, v = -1;
  const size_t kl = strlen(key), il = idkey ? strlen(idkey) : 0;
  while (fgets(line, sizeof line, f)) {
    if (idkey && !strncmp(line, idkey, il)) in = atol(line + il) == id;
    else if (in && !strncmp(line, key, kl)) { v = atoi(line + kl); break; }
  }
  fclose(f);
  return v;
}
/* posix 定时器是哪个钟（timer_settime 的绝对时刻要知道）：timer_create 的出口记下（进程, 号）→ 钟。号是一个进程自己的、从 0 起、删了会再用：
   同一个号新建的那一下覆盖（execve 把定时器全删了，之后新建的也覆盖）。不管在不在 time 命名空间里都记（之后 setns 进去的也要用）。
   宿主 /proc/<pid>/timers 要内核开着 CONFIG_CHECKPOINT_RESTORE，安卓上不一定有 —— 所以自己记 */
typedef struct { pid_t tg; int id, clk; } ptimer_t;
static ptimer_t *g_ptimer;
static size_t g_nptimer, g_capptimer;
static void ptimer_set(pid_t tg, int id, int clk) {
  for (size_t i = 0; i < g_nptimer; i++)
    if (g_ptimer[i].tg == tg && g_ptimer[i].id == id) { g_ptimer[i].clk = clk; return; }
  if (g_nptimer >= 256) { /* 收掉已经没了的进程的 */
    size_t w = 0;
    for (size_t i = 0; i < g_nptimer; i++)
      if (kill(g_ptimer[i].tg, 0) == 0 || errno != ESRCH) g_ptimer[w++] = g_ptimer[i];
    g_nptimer = w;
  }
  if (g_nptimer == g_capptimer) {
    size_t nc = g_capptimer ? g_capptimer * 2 : 16;
    ptimer_t *n = realloc(g_ptimer, nc * sizeof *n);
    if (!n) return;
    g_ptimer = n;
    g_capptimer = nc;
  }
  g_ptimer[g_nptimer++] = (ptimer_t){ tg, id, clk };
}
static int ptimer_clk(pid_t tg, int id) {
  for (size_t i = 0; i < g_nptimer; i++)
    if (g_ptimer[i].tg == tg && g_ptimer[i].id == id) return g_ptimer[i].clk;
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/timers", (int)tg);
  return host_proc_num(p, "ID:", id, "ClockID:");
}
static void ptimer_free_all(void) {
  free(g_ptimer);
  g_ptimer = NULL;
  g_nptimer = g_capptimer = 0;
}

/* 入口：time 命名空间里的这几条（不在别的 time 命名空间里的、偏移是 0 的照常进内核）。回 1 = 要出口停 */
static int timens_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr) {
  (void)t;
  e->tclock = 0;
  if (nr == __NR_timer_create) { /* 记它是哪个钟（上面）：1000 + 钟号（不换算的钟记成 1000） */
    const int clk = (int)lr_arg(r, 0);
    e->tclock = 1000 + (clk == 1 || clk == 7 || clk == 9 ? clk : 0);
    e->tbuf = lr_arg(r, 2);
    return e->tbuf != 0;
  }
  if (!e->tns || (!e->tns->toff[0] && !e->tns->toff[1])) return 0;
  if (nr == __NR_clock_gettime && lr_arg(r, 2) == LR_TIMENS_MAGIC) return 0; /* vDSO 里换上的那一段：它自己加（纯 ptrace 下才停到这儿） */
  if (nr == __NR_clock_gettime) {
    const int clk = (int)lr_arg(r, 0);
    if (!lr_timens_off(e->tns, clk)) return 0;
    e->tclock = clk + 1;
    e->tbuf = lr_arg(r, 1);
    return 1;
  }
  if (nr == __NR_sysinfo) {
    e->tclock = 100;
    e->tbuf = lr_arg(r, 0);
    return 1;
  }
  if (nr == __NR_clock_nanosleep) {
    if (lr_arg(r, 1) & 1 /* TIMER_ABSTIME */) timens_abs_arg(e, r, 2, (int)lr_arg(r, 0), 16, 0, 0);
    return 0;
  }
  if (nr == __NR_timer_settime || nr == __NR_timerfd_settime) {
    if (!(lr_arg(r, 1) & 1)) return 0;
    char p[96];
    int clk;
    if (nr == __NR_timerfd_settime) {
      snprintf(p, sizeof p, "/proc/%d/fdinfo/%d", (int)e->pid, (int)lr_arg(r, 0));
      clk = host_proc_num(p, NULL, 0, "clockid:");
    } else {
      clk = ptimer_clk(tg_of(e), (int)lr_arg(r, 0));
    }
    if (clk >= 0) timens_abs_arg(e, r, 2, clk, 32, 16, 1); /* struct itimerspec：it_interval、it_value */
    return 0;
  }
  if (nr == __NR_futex) { /* 过滤器只放「绝对时刻、单调钟、带着时刻」的停下来；纯 ptrace 下这里再筛一遍 */
    const unsigned op = (unsigned)lr_arg(r, 1), cmd = op & 0x7f;
    if ((cmd == 9 || cmd == 11 || cmd == 13) && !(op & 256)) timens_abs_arg(e, r, 3, 1, 16, 0, 0);
    return 0;
  }
  return 0;
}
/* 出口：clock_gettime 的结果加偏移（内核 timens_add_monotonic / _boottime）；sysinfo 的 uptime 照 BOOTTIME（内核 do_sysinfo：秒、有零头进一） */
static void timens_exit(lr_tracee_t *e, long rc) {
  const int k = e->tclock;
  e->tclock = 0;
  if (rc != 0 || !k || !e->tbuf) return;
  if (k >= 1000) { /* timer_create：记号 → 钟 */
    int id;
    if (lr_read_mem(e->pid, e->tbuf, &id, sizeof id) == 0) ptimer_set(tg_of(e), id, k - 1000);
    return;
  }
  if (k == 100) {
    struct timespec b;
    clock_gettime(CLOCK_BOOTTIME, &b);
    long long ns = (long long)b.tv_sec * 1000000000ll + b.tv_nsec + lr_timens_off(e->tns, 7);
    if (ns < 0) ns = 0;
    long up = (long)(ns / 1000000000ll) + (ns % 1000000000ll ? 1 : 0);
    lr_write_mem(e->pid, e->tbuf, &up, sizeof up); /* struct sysinfo 第一格 */
    return;
  }
  long long ts[2];
  if (lr_read_mem(e->pid, e->tbuf, ts, sizeof ts) != 0) return;
  long long ns = lr_timens_off(e->tns, k - 1);
  ts[0] += ns / 1000000000ll;
  ts[1] += ns % 1000000000ll;
  if (ts[1] >= 1000000000ll) ts[0]++, ts[1] -= 1000000000ll;
  else if (ts[1] < 0) ts[0]--, ts[1] += 1000000000ll;
  lr_write_mem(e->pid, e->tbuf, ts, sizeof ts);
}

/* setns 进 UTS / IPC / cgroup 的替身（不是替身返回 0）：类型对不上 EINVAL；要在它归的那一层、自己这一层都有能力（EPERM） */
static void misc_set(lr_tracer_t *t, lr_tracee_t *e, int type, lr_nsobj_t *n) {
  if (type == LR_NS_IPC) lr_sysvipc_leave(t, e);
  lr_nsobj_t **sl = misc_slot(e, type);
  lr_nsobj_unref(*sl);
  *sl = lr_nsobj_ref(n);
}
static int setns_misc(lr_tracer_t *t, lr_tracee_t *e, int fd, int type, int *rc) {
  lr_nsobj_t *o = misc_by_fd(e, fd);
  if (!o) return 0;
  if (type && type != o->type) { *rc = -EINVAL; return 1; }
  if (o->type == LR_NS_PID) { /* 内核 pidns_install：两边的能力、只能进自己在的或者它下面的；只换孩子进的那个 */
    lr_nsobj_t *target = o == g_init_ns[4] ? NULL : o;
    *rc = (int)lr_pidns_setns_ok(&e->cred, e->pidns, target);
    if (*rc == 0) {
      lr_nsobj_unref(e->pidns_c);
      e->pidns_c = lr_nsobj_ref(target);
    }
    return 1;
  }
  if (o->type == LR_NS_TIME) { /* 内核 timens_install：别的线程（共用地址空间的）还在 EUSERS、再看能力；自己的、孩子的两个都换，当场生效 */
    if (threads_of(e->pid) > 1) { *rc = -EUSERS; return 1; }
    *rc = (int)lr_timens_setns_ok(&e->cred, o);
    if (*rc == 0) timens_install(t, e, o == g_init_ns[3] ? NULL : o);
    return 1;
  }
  *rc = (int)lr_creds_setns_ok(&e->cred, o->owner);
  /* Restore NULL when re-entering an initial namespace placeholder so
     initial IPC/net/UTS/cgroup state is not confused with a child namespace. */
  if (*rc == 0) misc_set(t, e, o->type, o == g_init_ns[misc_idx(o->type)] ? NULL : o);
  return 1;
}

#define LR_CLONE_ALL_NS (LR_CLONE_NEWNS | LR_CLONE_NEWUSER | LR_CLONE_NEWPID | LR_CLONE_NEWNET | \
                         LR_NS_UTS | LR_NS_IPC | LR_NS_CGROUP | LR_NS_TIME)

/* Detect whether fd is a pidfd (Linux 5.8+ setns(2)) and resolve its target tracee.
 * Returns 1 if fd is a pidfd (*out is NULL if the process exited or is untraced), 0 otherwise. */
static int pidfd_target(lr_tracer_t *t, lr_tracee_t *e, int fd, lr_tracee_t **out) {
  if (out) *out = NULL;
  if (fd < 0) return 0;
  char link[64], buf[64];
  snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)e->pid, fd);
  ssize_t n = readlink(link, buf, sizeof buf - 1);
  if (n <= 0) return 0;
  buf[n] = '\0';
  if (strcmp(buf, "anon_inode:[pidfd]") != 0) return 0;
  char p[64], line[128];
  snprintf(p, sizeof p, "/proc/%d/fdinfo/%d", (int)e->pid, fd);
  FILE *f = fopen(p, "r");
  long pid = 0;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "Pid:", 4)) { pid = strtol(line + 4, NULL, 10); break; }
  if (f) fclose(f);
  if (pid > 0 && out) {
    lr_tracee_t *q = lr_tracee_find(&t->tracees, (pid_t)pid);
    if (q && !q->exited) *out = q;
  }
  return 1;
}

/* Atomically join the namespaces specified by nstype via a pidfd (setns(2)).
 * Validates all requested namespaces (starting with CLONE_NEWUSER) and allocates
 * mount-namespace state before mutating any caller state. */
static int setns_pidfd(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, lr_tracee_t *target, int nstype, long *pending) {
  if (nstype == 0 || ((unsigned)nstype & ~LR_CLONE_ALL_NS)) {
    noop(e->pid, r, -EINVAL, pending);
    return 1;
  }
  if (!target) {
    noop(e->pid, r, -ESRCH, pending);
    return 1;
  }
  lr_creds_t eff = {0};
  if (lr_creds_copy(&eff, &e->cred) != 0) {
    noop(e->pid, r, -ENOMEM, pending);
    return 1;
  }
  int rc = 0;
  int multi = threads_of(tg_of(e)) > 1;
  lr_mnttab_t *tm = NULL;
  lr_fsroot_t *nf = NULL;
  const char *nr = NULL;
  unsigned long chdir_arg = 0;

  /* Phase 1: validate every requested namespace before mutating anything. */
  if (nstype & (int)LR_CLONE_NEWUSER) {
    if (target->cred.ns == e->cred.ns || multi) { rc = -EINVAL; goto fail; }
    rc = (int)lr_creds_setns_user(&eff, target->cred.ns);
    if (rc) goto fail;
  }
  if (nstype & (int)LR_CLONE_NEWNS) {
    tm = mnt_of(t, target);
    if (!lr_creds_ns_capable(&eff, tm->uowner, LR_CAP_SYS_ADMIN) ||
        !lr_creds_capable(&eff, LR_CAP_SYS_CHROOT) ||
        !lr_creds_capable(&eff, LR_CAP_SYS_ADMIN)) { rc = -EPERM; goto fail; }
    if (multi) { rc = -EINVAL; goto fail; }
  }
  static const int MISC_TY[] = { LR_NS_UTS, LR_NS_IPC, LR_NS_CGROUP, (int)LR_CLONE_NEWNET };
  for (int i = 0; i < 4; i++) {
    if (!(nstype & MISC_TY[i])) continue;
    lr_nsobj_t *o = misc_of(t, target, MISC_TY[i]);
    rc = (int)lr_creds_setns_ok(&eff, o ? o->owner : NULL);
    if (rc) goto fail;
  }
  if (nstype & (int)LR_CLONE_NEWPID) {
    rc = (int)lr_pidns_setns_ok(&eff, e->pidns, target->pidns);
    if (rc) goto fail;
  }
  if (nstype & LR_NS_TIME) {
    if (multi) { rc = -EUSERS; goto fail; }
    lr_nsobj_t *to = misc_of(t, target, LR_NS_TIME);
    rc = (int)lr_timens_setns_ok(&eff, to);
    if (rc) goto fail;
  }
  if (nstype & (int)LR_CLONE_NEWNS) {
    nr = tm->nsroot ? tm->nsroot : "/";
    nf = lr_fsroot_new(nr);
    char *h = lr_guest_to_host(tm->cfg, nr);
    chdir_arg = h ? lr_tracee_scratch_put(e, h, strlen(h) + 1) : 0;
    free(h);
    if (!nf || !chdir_arg) { rc = -ENOMEM; goto fail; }
  }

  /* Phase 2: commit all validated namespace transitions. */
  if (nstype & (int)LR_CLONE_NEWUSER) {
    lr_creds_free(&e->cred);
    e->cred = eff;
  } else {
    lr_creds_free(&eff);
  }
  for (int i = 0; i < 4; i++) {
    if (nstype & MISC_TY[i]) misc_set(t, e, MISC_TY[i], *misc_slot(target, MISC_TY[i]));
  }
  if (nstype & (int)LR_CLONE_NEWPID) {
    lr_nsobj_unref(e->pidns_c);
    e->pidns_c = lr_nsobj_ref(target->pidns);
  }
  if (nstype & LR_NS_TIME) {
    timens_install(t, e, target->tns);
  }
  if (nstype & (int)LR_CLONE_NEWNS) {
    lr_mntns_t *nn = tm->owner ? lr_mntns_ref(tm->owner) : NULL;
    lr_mntns_unref(e->ns);
    e->ns = nn;
    lr_fsroot_unref(e->fs);
    e->fs = nf;
    free(e->cwd_guest);
    e->cwd_guest = strdup(nr);
    lr_set_arg(r, 0, chdir_arg);
    retarget(e->pid, r, __NR_chdir);
    *pending = 0;
    return 1;
  }
  noop(e->pid, r, 0, pending);
  return 1;

fail:
  lr_creds_free(&eff);
  lr_fsroot_unref(nf);
  noop(e->pid, r, rc, pending);
  return 1;
}

/* nsfs 的 ioctl（NS_GET_USERNS / NS_GET_PARENT / NS_GET_NSTYPE / NS_GET_OWNER_UID，内核 fs/nsfs.c）：fd 是我们的替身才管（回 1）。
   要回一个新描述符的（USERNS / PARENT）：这一条改成 openat 那一层的替身（retarget）；别的当场答（noop） */
static int ns_ioctl(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *pending) {
  const int fd = (int)lr_arg(r, 0);
  const unsigned long req = lr_arg(r, 1) & 0xffffffffu;
  struct stat st;
  if (fd < 0 || live_stat(e->pid, fd, &st) != 0) return 0;
  int type = 0, have = 0;
  lr_userns_t *uns = NULL, *owner = NULL;
  for (size_t i = 0; i < g_nuph && !have; i++)
    if (g_uph[i].ino == (unsigned long)st.st_ino && g_uph[i].dev == (unsigned long)st.st_dev) type = 0x10000000, uns = g_uph[i].ns, have = 1;
  for (size_t i = 0; i < g_nexposed && !have; i++)
    if (g_exposed[i]->nsino == (unsigned long)st.st_ino && g_exposed[i]->nsdev == (unsigned long)st.st_dev)
      type = (int)LR_CLONE_NEWNS, owner = g_exposed[i]->uowner, have = 1;
  lr_nsobj_t *o = have ? NULL : misc_by_fd(e, fd);
  if (o) type = o->type, owner = o->owner, have = 1;
  if (!have) return 0;
  long res;
  if (req == 0xb703) res = type; /* NS_GET_NSTYPE */
  else if (req == 0xb704) {        /* NS_GET_OWNER_UID：只有用户命名空间有 */
    uint32_t uid = lr_creds_show(&e->cred, LR_ID_UID, uns ? uns->owner : 0);
    res = type != 0x10000000 ? -EINVAL : lr_write_mem(e->pid, lr_arg(r, 2), &uid, sizeof uid) == 0 ? 0 : -EFAULT;
  } else if (req == 0xb702 && type == LR_NS_PID) {
    /* NS_GET_PARENT on a PID namespace (ioctl_ns(2)): fail with EPERM at the
     * initial namespace or when the parent lies outside the caller's PID ns. */
    if (!o || o == g_init_ns[4] || o->plevel == 0) { noop(e->pid, r, -EPERM, pending); return 1; }
    lr_nsobj_t *par = o->pparent;
    if (!lr_pidns_covers(e->pidns, par)) { noop(e->pid, r, -EPERM, pending); return 1; }
    lr_nsobj_t *pobj = par ? par : init_ns(t, LR_NS_PID);
    if (!pobj || misc_placeholder(t, pobj) != 0) { noop(e->pid, r, -ENOMEM, pending); return 1; }
    unsigned long a = lr_tracee_scratch_put(e, pobj->phfile, strlen(pobj->phfile) + 1);
    if (!a) { noop(e->pid, r, -ENOMEM, pending); return 1; }
    lr_set_arg(r, 0, (unsigned long)(long)AT_FDCWD);
    lr_set_arg(r, 1, a);
    lr_set_arg(r, 2, O_RDONLY | O_CLOEXEC);
    lr_set_arg(r, 3, 0);
    retarget(e->pid, r, __NR_openat);
    return 1;
  } else if (req == 0xb702 && type != 0x10000000) {
    res = -EINVAL; /* Only user and PID namespaces have a parent namespace. */
  } else {
    if (type == 0x10000000) {
      if (!uns) { noop(e->pid, r, -EPERM, pending); return 1; } /* 最外面那一层：没有上一层 */
      owner = uns->parent;
    }
    if (!lr_creds_sees(&e->cred, owner)) { noop(e->pid, r, -EPERM, pending); return 1; } /* 只给自己这一层或者下面的 */
    uph_t *u = uns_placeholder(t, owner);
    unsigned long a = u ? lr_tracee_scratch_put(e, u->file, strlen(u->file) + 1) : 0;
    if (!a) { noop(e->pid, r, -ENOMEM, pending); return 1; }
    lr_set_arg(r, 0, (unsigned long)(long)AT_FDCWD);
    lr_set_arg(r, 1, a);
    lr_set_arg(r, 2, O_RDONLY | O_CLOEXEC);
    lr_set_arg(r, 3, 0);
    retarget(e->pid, r, __NR_openat); /* 开出一个新的描述符：就是那一层的替身 */
    return 1;
  }
  noop(e->pid, r, res, pending);
  return 1;
}

/* sethostname / setdomainname（假 root 下不进内核）：照内核先查能力（那个 UTS 归的那一层）、再查长度、再拷名字 */
static long do_sethostname(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int domain) {
  lr_nsobj_t *u = misc_of(t, e, LR_NS_UTS);
  size_t len = (size_t)lr_arg(r, 1);
  if (!lr_creds_ns_capable(&e->cred, u ? u->owner : NULL, LR_CAP_SYS_ADMIN)) return -EPERM;
  if (len > LR_UTS_LEN) return -EINVAL;
  char name[LR_UTS_LEN + 1];
  if (len && lr_read_mem(e->pid, lr_arg(r, 0), name, len) != 0) return -EFAULT;
  if (t->ipcd && !e->uts) {
    long urc = lr_ipcd_uts_set(t->ipcd, &e->cred, domain, name, len);
    if (urc != 0) return urc;
  }
  return lr_creds_set_uts(&e->cred, u, domain, name, len);
}

/* /proc/<pid>/cgroup 一行一个层级（「层级号:控制器:路径」）：照读的那个所在的 cgroup 命名空间的根（建它那一刻在的那一组）写成相对的
   （内核 cgroup_path_ns：在根下面的去掉前缀、就是根的写 /、在外面的从根往上 /.. 走到公共的那一级再往下） */
static void cg_rel(const char *root, const char *path, char *out, size_t n) {
  size_t i = 0, last = 0;
  while (root[i] && path[i] && root[i] == path[i]) {
    if (root[i] == '/') last = i;
    i++;
  }
  if (!root[i] && (!path[i] || path[i] == '/')) { snprintf(out, n, "%s", path[i] ? path + i : "/"); return; }
  if (!path[i] && root[i] == '/') last = i;
  size_t w = 0;
  for (const char *p = root + last; *p; p++)
    if (*p == '/' && p[1] && w + 4 < n) w += (size_t)snprintf(out + w, n - w, "/..");
  snprintf(out + w, n - w, "%s", path[last] ? path + last : "");
  if (!out[0]) snprintf(out, n, "/");
}
static char *synth_cgroup(lr_tracer_t *t, lr_tracee_t *reader, lr_tracee_t *who) {
  lr_nsobj_t *cg = misc_of(t, reader, LR_NS_CGROUP);
  if (!cg || !cg->cgroot) return NULL; /* 最初那个：照宿主的原样 */
  char hp[64];
  snprintf(hp, sizeof hp, "/proc/%d/cgroup", (int)who->pid);
  char *base = read_whole(hp);
  if (!base) return NULL;
  size_t cap = strlen(base) * 2 + 256, w = 0;
  char *out = malloc(cap);
  for (char *line = base, *nl; out && line && *line; line = nl) {
    nl = strchr(line, '\n');
    if (nl) *nl++ = 0;
    char *c2 = strchr(line, ':'), *c3 = c2 ? strchr(c2 + 1, ':') : NULL;
    if (!c3) continue;
    size_t key = (size_t)(c3 - line) + 1; /* 「层级号:控制器:」 */
    const char *root = NULL;
    for (const char *r0 = cg->cgroot; r0 && *r0;) {
      const char *e0 = strchr(r0, '\n');
      size_t ll = e0 ? (size_t)(e0 - r0) : strlen(r0);
      if (ll > key && !strncmp(r0, line, key)) {
        static char rb[4096];
        snprintf(rb, sizeof rb, "%.*s", (int)(ll - key), r0 + key);
        root = rb;
      }
      r0 = e0 ? e0 + 1 : NULL;
    }
    char rel[4096];
    if (root) cg_rel(root, c3 + 1, rel, sizeof rel);
    else snprintf(rel, sizeof rel, "%s", c3 + 1);
    w += (size_t)snprintf(out + w, cap - w, "%.*s%s\n", (int)key, line, rel);
    if (w >= cap) w = cap - 1;
  }
  free(base);
  return out;
}

/* 安卓给 App 的 seccomp 对 mount、umount2、chroot（还有 acct、swapon）回 TRAP（bionic 的 SECCOMP_BLOCKLIST_APP.TXT）。
   它比我们自己过滤器的 TRACE 优先：seccomp 加速下这几个到不了 lr_syscall_enter，内核直接给 SIGSYS ——
   只在纯 ptrace 下（入口停在 seccomp 之前，noop 换掉了号）才走得到上面那条路。tracer 在 SIGSYS 那一停
   （系统调用没执行，参数原样在寄存器里）调这里：假 root 下模拟的那几个照样模拟，返回 1、结果填进 *ret。 */
int lr_syscall_sigsys(lr_tracer_t *t, lr_tracee_t *e, long *ret) {
  own_set_current(t, e); /* own_proc、System V 记下的号 */
  lr_path_set_tracee(e->pid); /* 路径解析要知道是替谁解的（/proc/self/cwd、fd 后面还有段时，path.c） */
  if (!t->cli->fake_root) return 0;
  lr_regs_t r;
  if (lr_getregs(e->pid, &r) != 0) return 0;
  switch (lr_syscall(&r)) {
    case __NR_mount: *ret = do_mount(t, e, &r); return 1;
    case __NR_umount2: *ret = do_umount(t, e, &r); return 1;
    case __NR_chroot: *ret = do_chroot(t, e, &r); return 1;
    case __NR_pivot_root: *ret = do_pivot_root(t, e, &r); return 1; /* 安卓放行它；别的环境万一拦了也接得住 */
    case __NR_sethostname: *ret = do_sethostname(t, e, &r, 0); return 1; /* 安卓给 App 的过滤器要是 TRAP 了它们 */
    case __NR_setdomainname: *ret = do_sethostname(t, e, &r, 1); return 1;
    default: return 0;
  }
}

/* chroot 之后 exec：动态链接器照这个程序的 PT_INTERP 在它眼里的根里找（loader 默认拿会话那份）。
   不是 ELF、没有 PT_INTERP、找不到就返回 NULL（照旧用默认那份）。 */
static char *interp_of(lr_tracer_t *t, lr_tracee_t *e, const char *host_prog) {
  int fd = open(host_prog, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  Elf64_Ehdr eh;
  char *out = NULL;
  if (pread(fd, &eh, sizeof eh, 0) == (ssize_t)sizeof eh && memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
      eh.e_phentsize == sizeof(Elf64_Phdr) && eh.e_phnum <= 64) {
    for (int i = 0; i < eh.e_phnum && !out; i++) {
      Elf64_Phdr ph;
      if (pread(fd, &ph, sizeof ph, (off_t)(eh.e_phoff + (Elf64_Off)i * sizeof ph)) != (ssize_t)sizeof ph) break;
      if (ph.p_type != PT_INTERP || ph.p_filesz < 2 || ph.p_filesz > 255) continue;
      char g[256];
      if (pread(fd, g, ph.p_filesz, (off_t)ph.p_offset) != (ssize_t)ph.p_filesz) break;
      g[ph.p_filesz] = '\0';
      if (g[0] != '/') break;
      char *h = lr_resolve(view_of(t, e), t->io, g, 0);
      struct stat st;
      if (h && stat(h, &st) == 0 && S_ISREG(st.st_mode)) out = h;
      else free(h);
    }
  }
  close(fd);
  return out;
}

/* ── 文件的属主（规矩在 creds.c 的 lr_owner_*，跟 其他宿主同一份）──────────────────
   真文件全归 App 那一个宿主 uid。原来谁问都答「是你的」、chown 不记（owner_uid 下面那段）。现在 chown 了的、客体里新建的记下来：
   宿主那个文件的扩展属性（LR_OWNER_XATTR）；存不了的（符号链接、FIFO、套接字 —— Linux 只许普通文件、目录有 user. 扩展属性；
   别人的文件 —— 绑进来的系统目录）记在内存里那张表上（这一趟有效）。stat 报记下的；没记过的（rootfs 自带的、老环境的、App 写的）**归 root**（2026-11-20 起；原来谁问都答「是你的」）。
   /proc/<pid>/ 底下归那个进程（own_proc）。root（0 / 0）建的不用记。 */
/* 宿主上属主位没有 r / w（客体 chmod 成 0044、0444 之类）：读写 user.* 扩展属性要读 / 写权限 —— 临时开出那一位、读写完改回去（读不回来就落成「没记过」= 归 root，原来「谁问都是你的」把这个盖住了）。st 是 host 本身（follow 的是目标）的；符号链接上本来就存不了 */
static int own_xbit(const char *host, const struct stat *st, mode_t bit) {
  return !S_ISLNK(st->st_mode) && !(st->st_mode & bit) && chmod(host, (st->st_mode & 07777) | bit) == 0;
}
/* /proc/<pid>/ 底下（内核 task_dump_owner）：归那条线程的有效 uid / gid —— 不是「没记过的归 root」（降了权的写自己的 /proc/self/uid_map、comm、读自己的 environ 要它）。宿主路径里 self / thread-self 是留了字面的（path.c）：照问的那条线程。
   g_own_t / g_own_e：这一停是谁（lr_syscall_enter / exit / sigsys / fakeid 一进来就设） */
static int own_proc(const char *host, int follow, lr_owner_t *o) {
  if (strncmp(host, "/proc/", 6) || !g_own_t) return 0;
  const char *p = host + 6;
  char *end;
  pid_t pid;
  if (!strncmp(p, "self", 4) && (p[4] == '/' || !p[4])) pid = g_own_e ? tg_of(g_own_e) : 0, p += 4;
  else if (!strncmp(p, "thread-self", 11) && (p[11] == '/' || !p[11])) pid = g_own_e ? g_own_e->pid : 0, p += 11;
  else if (*p >= '1' && *p <= '9') {
    pid = (pid_t)strtol(p, &end, 10);
    if (*end && *end != '/') return 0;
    p = end;
  } else return 0;
  if (!strncmp(p, "/task/", 6) && p[6] >= '1' && p[6] <= '9') {
    pid = (pid_t)strtol(p + 6, &end, 10);
    p = end;
  }
  /* 跟着魔术链接走的（fd/<n>、cwd、root、exe、map_files/…）是那头的那个文件 —— 我们拿描述符办事就是这么去的（fd_host） */
  if (follow && (!strncmp(p, "/fd/", 4) || !strncmp(p, "/cwd", 4) || !strncmp(p, "/root", 5) || !strncmp(p, "/exe", 4) || !strncmp(p, "/map_files/", 11))) return 0;
  const lr_tracee_t *q = pid > 0 ? lr_tracee_find(&g_own_t->tracees, pid) : NULL;
  if (!q) return 0; /* 不是我们跟着的（宿主上别的进程）：归 root */
  o->uid = q->cred.uid.e, o->gid = q->cred.gid.e;
  return 1;
}
static int own_lookup(const char *host, int follow, const struct stat *st, lr_owner_t *o) {
  if (own_proc(host, follow, o)) return 1;
  if (lr_owner_mem_get((uint64_t)st->st_dev, (uint64_t)st->st_ino, o)) return 1;
  unsigned char b[LR_OWNER_LEN + 4];
  ssize_t n = follow ? getxattr(host, LR_OWNER_XATTR, b, sizeof b) : lgetxattr(host, LR_OWNER_XATTR, b, sizeof b);
  if (n < 0 && errno == EACCES && own_xbit(host, st, S_IRUSR)) {
    n = getxattr(host, LR_OWNER_XATTR, b, sizeof b);
    chmod(host, st->st_mode & 07777);
  }
  return n > 0 && lr_owner_decode(b, n, o);
}
/* 宿主路径上那个东西记下的属主（没记过 / 没有那个东西 0）；*stp 是它的 stat（给得了的话） */
static int own_get(const char *host, int follow, lr_owner_t *o, struct stat *stp) {
  struct stat st;
  if (!host || (follow ? stat(host, &st) : lstat(host, &st)) != 0) return 0;
  if (stp) *stp = st;
  return own_lookup(host, follow, &st, o);
}
static void own_set(const char *host, int follow, const struct stat *st, const lr_owner_t *o) {
  unsigned char b[LR_OWNER_LEN];
  lr_owner_encode(o, b);
  int r = follow ? setxattr(host, LR_OWNER_XATTR, b, sizeof b, 0) : lsetxattr(host, LR_OWNER_XATTR, b, sizeof b, 0);
  if (r != 0 && errno == EACCES && own_xbit(host, st, S_IWUSR)) {
    r = setxattr(host, LR_OWNER_XATTR, b, sizeof b, 0);
    chmod(host, st->st_mode & 07777);
  }
  if (r == 0) lr_owner_mem_forget((uint64_t)st->st_dev, (uint64_t)st->st_ino);
  else lr_owner_mem_set((uint64_t)st->st_dev, (uint64_t)st->st_ino, o);
}
/* 客体刚建出来的那个（宿主路径，最后一段本身）：归建的那个；setgid 的上级目录底下跟目录的组（内核 inode_init_owner） */
static void own_created(const lr_tracee_t *e, const char *host) {
  struct stat st, pst;
  if (lstat(host, &st) != 0) return;
  char dir[PATH_MAX];
  snprintf(dir, sizeof dir, "%s", host);
  char *sl = strrchr(dir, '/');
  if (!sl) return;
  if (sl == dir) sl[1] = 0;
  else *sl = 0;
  lr_owner_t po;
  int has = 0;
  uint32_t pmode = 0;
  if (stat(dir, &pst) == 0) {
    pmode = pst.st_mode;
    has = own_lookup(dir, 1, &pst, &po);
  }
  const lr_owner_t o = lr_owner_new(&e->cred, has ? &po : NULL, pmode);
  if (lr_owner_is_default(&o)) lr_owner_mem_forget((uint64_t)st.st_dev, (uint64_t)st.st_ino); /* 归 root = 没记过的那样：不用写 */
  else own_set(host, 0, &st, &o);

  if (!S_ISLNK(st.st_mode)) {
    unsigned char dbuf[4 + LR_ACL_MAX_ENTRIES * 8];
    ssize_t dn = getxattr(dir, LR_XATTR_MAPPED LR_ACL_XATTR_DEFAULT, dbuf, sizeof dbuf);
    if (dn > 0) {
      unsigned char abuf[4 + LR_ACL_MAX_ENTRIES * 8];
      uint32_t cmode = e->own_has_mode ? (e->own_create_mode & 07777u) : (uint32_t)(st.st_mode & 07777u);
      uint32_t out_mode = cmode;
      int has_ext = 0;
      long alen = lr_acl_inherit(dbuf, (size_t)dn, cmode, S_ISDIR(st.st_mode),
                                 &out_mode, abuf, sizeof abuf, &has_ext);
      if (alen > 0) {
        uint32_t final_mode = (uint32_t)(st.st_mode & 07000u) | (out_mode & 0777u);
        (void)chmod(host, (mode_t)final_mode);
        if (has_ext) (void)setxattr(host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, abuf, (size_t)alen, 0);
        if (S_ISDIR(st.st_mode)) (void)setxattr(host, LR_XATTR_MAPPED LR_ACL_XATTR_DEFAULT, dbuf, (size_t)dn, 0);
      }
    }
  }
}
/* 翻译过的路径参数（已经是宿主的绝对路径）读回来；不是绝对路径的 NULL */
static char *host_of_arg(lr_tracee_t *e, const lr_regs_t *r, int arg) {
  char *h = lr_read_str(e->pid, lr_arg(r, arg));
  if (h && h[0] == '/') return h;
  free(h);
  return NULL;
}
/* Track a newly created entry for ownership assignment and default ACL inheritance. */
static int own_stash_new_mode(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int arg,
                              uint32_t mode, int has_mode) {
  if (!t->cli->fake_root) return 0;
  free(e->own_new);
  e->own_new = host_of_arg(e, r, arg);
  e->own_create_mode = mode;
  e->own_has_mode = has_mode;
  struct stat st;
  if (e->own_new && lstat(e->own_new, &st) == 0) { /* 已经有了：不是新建 */
    free(e->own_new);
    e->own_new = NULL;
  }
  /* Skip exit stop for root in a non-setgid dir only when no default ACL exists. */
  if (e->own_new && e->cred.uid.fs == 0 && e->cred.gid.fs == 0) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%s", e->own_new);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) *sl = 0;
    else if (sl) sl[1] = 0;
    if (stat(dir, &st) == 0 && !(st.st_mode & S_ISGID) &&
        getxattr(dir, LR_XATTR_MAPPED LR_ACL_XATTR_DEFAULT, NULL, 0) < 0) {
      free(e->own_new);
      e->own_new = NULL;
    }
  }
  return e->own_new != NULL;
}
static int own_stash_new(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int arg) {
  return own_stash_new_mode(t, e, r, arg, 0, 0);
}
/* 入口（翻译之后）：要删掉 arg 那个名字 —— 它是内存那张表里记着的、最后一个名字的话，出口成了作废 */
static int own_stash_gone(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int arg) {
  e->own_gone = 0;
  if (!t->cli->fake_root) return 0;
  char *h = host_of_arg(e, r, arg);
  struct stat st;
  lr_owner_t o;
  if (h && lstat(h, &st) == 0 && (st.st_nlink <= 1 || S_ISDIR(st.st_mode)) && lr_owner_mem_get((uint64_t)st.st_dev, (uint64_t)st.st_ino, &o)) {
    e->own_gone = 1;
    e->own_gone_dev = (unsigned long long)st.st_dev;
    e->own_gone_ino = (unsigned long long)st.st_ino;
  }
  free(h);
  return e->own_gone;
}
/* 一个描述符背后的那个文件在 tracer 这边怎么找：/proc/<pid>/fd/<n>（跟着它走到打开的那个文件上） */
static void fd_host(const lr_tracee_t *e, int fd, char *out, size_t n) { snprintf(out, n, "/proc/%d/fd/%d", (int)e->pid, fd); }
/* chmod 一族的入口（翻译之后）：不是属主、又没有 CAP_FOWNER 的 EPERM；不在文件的属组里的 setgid 位去掉（改 mode 参数）。
   host 是 NULL 的（读不到）不管 */
static int g_nkeep;
static void suid_keep_chmod(dev_t dev, ino_t ino, uint32_t mode);
static long own_chmod_check(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, const char *host, int follow, int mode_arg) {
  if (!t->cli->fake_root || !host) return 0;
  lr_owner_t cur;
  struct stat st;
  int has = own_get(host, follow, &cur, &st);
  if (!has && (follow ? stat(host, &st) : lstat(host, &st)) != 0) return 0; /* 不在：交给内核报 ENOENT */
  uint32_t m = (uint32_t)lr_arg(r, mode_arg);
  long rc = lr_owner_chmod(&e->cred, has ? &cur : NULL, &m);
  if (!rc && m != (uint32_t)lr_arg(r, mode_arg)) lr_set_arg(r, mode_arg, m);
  if (!rc && g_nkeep) suid_keep_chmod(st.st_dev, st.st_ino, m); /* 写过的 setuid 文件：先补完，这一个以客体的 chmod 为准 */
  if (!rc && !S_ISLNK(st.st_mode)) {
    ssize_t an = follow ? getxattr(host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, NULL, 0)
                        : lgetxattr(host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, NULL, 0);
    if (an > 0) {
      free(e->acl_chmod_host);
      e->acl_chmod_host = strdup(host);
      e->acl_chmod_follow = follow;
      e->acl_chmod_mode = m;
    }
  }
  /* Android SELinux 禁 untrusted_app 对 devpts:chr_file 做 setattr（chmod），内核回 -EACCES 而非 -EPERM；
     入口 perm_check + own_chmod_check 已按 Linux DAC 放行且 stat 证为可达字符设备，出口遇 -EACCES 才装成功 */
  if (!rc && S_ISCHR(st.st_mode)) e->chmod_chr_ok = 1;
  return rc;
}
/* chown 一族的本体（假 root 下不进内核）：照记下的属主判（没记过的当成自己的），成了记下新的，setuid / setgid 位照内核去掉
   （root 改也去掉；目录不动）。host 是 NULL 的（宿主上找不到 —— 合成的、/proc 里的）只判、不记。两个都是 -1 的不记 */
static long own_chown(lr_tracee_t *e, const char *host, int follow, uint32_t uid, uint32_t gid) {
  lr_owner_t cur, out;
  struct stat st;
  int real = host && (follow ? stat(host, &st) : lstat(host, &st)) == 0;
  int has = real && own_lookup(host, follow, &st, &cur);
  long rc = lr_owner_chown(&e->cred, has ? &cur : NULL, uid, gid, &out);
  if (rc || !real) return rc;
  if (uid != LR_ID_UNCHANGED || gid != LR_ID_UNCHANGED) own_set(host, follow, &st, &out);
  if (!S_ISLNK(st.st_mode)) {
    const uint32_t nm = lr_owner_chown_mode(&e->cred, has ? &cur : NULL, (uint32_t)st.st_mode) & 07777;
    if (nm != (st.st_mode & 07777)) (void)chmod(host, (mode_t)nm);
  }
  if (!S_ISDIR(st.st_mode)) /* 文件能力也去掉（内核 ATTR_KILL_PRIV） */
    (void)(follow ? removexattr(host, LR_XATTR_MAPPED "security.capability") : lremovexattr(host, LR_XATTR_MAPPED "security.capability"));
  return 0;
}

/* ── Mapped extended attributes: security.*, trusted.*, and POSIX ACLs ───────
 * Stores privileged attributes under LR_XATTR_MAPPED + name on host files and
 * hides LR_XATTR_PRIV attributes from guest processes. */
#define LR_XATTR_SIZE_MAX 65536
static long xattr_emulate(lr_tracee_t *e, int op, const char *host, int follow, unsigned long uname, unsigned long uval,
                          unsigned long size, int flags, int *handled) {
  *handled = 0;
  if (!host) return 0;
  if (op == 2) { /* listxattr */
    *handled = 1;
    ssize_t hn = follow ? listxattr(host, NULL, 0) : llistxattr(host, NULL, 0);
    if (hn < 0) return -errno;
    char *hl = malloc((size_t)hn + 1), *gl = malloc((size_t)hn * 2 + 64);
    long rc = 0;
    if (!hl || !gl) rc = -ENOMEM;
    if (!rc && (hn = follow ? listxattr(host, hl, (size_t)hn) : llistxattr(host, hl, (size_t)hn)) < 0) rc = -errno;
    size_t gn = 0;
    for (ssize_t i = 0; !rc && i < hn; i += (ssize_t)strlen(hl + i) + 1) {
      const char *g = lr_xattr_guest_name(&e->cred, hl + i);
      if (!g) continue;
      size_t k = strlen(g) + 1;
      memcpy(gl + gn, g, k);
      gn += k;
    }
    if (!rc) {
      if (size > LR_XATTR_SIZE_MAX) size = LR_XATTR_SIZE_MAX;
      if (size == 0) rc = (long)gn;
      else if (size < gn) rc = -ERANGE;
      else rc = lr_write_mem(e->pid, uval, gl, gn) == 0 ? (long)gn : -EFAULT;
    }
    free(hl);
    free(gl);
    return rc;
  }
  char *name = uname ? lr_read_str(e->pid, uname) : NULL;
  if (!name) return 0;
  char hname[320];
  const int kind = strlen(name) == 0 || strlen(name) > 255 ? 0 : lr_xattr_host_name(name, hname, sizeof hname);
  if (kind == 0 || kind == -2) {
    free(name);
    return 0;
  }
  *handled = 1;
  long rc = 0;
  unsigned char *buf = NULL;
  const int is_acl_acc = !strcmp(name, LR_ACL_XATTR_ACCESS);
  const int is_acl_def = !strcmp(name, LR_ACL_XATTR_DEFAULT);
  const int is_acl = is_acl_acc || is_acl_def;
  struct stat st;
  if (is_acl) {
    if ((follow ? stat(host, &st) : lstat(host, &st)) != 0) {
      free(name);
      return -errno;
    }
    if (S_ISLNK(st.st_mode)) {
      free(name);
      return -EOPNOTSUPP;
    }
    if (is_acl_def && !S_ISDIR(st.st_mode)) {
      free(name);
      return op == 1 ? -EACCES : -ENODATA;
    }
  }
  if (kind == -1) {
    rc = op == 1 ? -EPERM : -ENODATA;
  } else if (op == 0) {
    if (!lr_xattr_may_read(&e->cred, name)) rc = -ENODATA;
    buf = rc ? NULL : malloc(LR_XATTR_SIZE_MAX);
    ssize_t n = 0;
    if (!rc && !buf) rc = -ENOMEM;
    if (!rc && (n = follow ? getxattr(host, hname, buf, LR_XATTR_SIZE_MAX) : lgetxattr(host, hname, buf, LR_XATTR_SIZE_MAX)) < 0) rc = -errno;
    if (!rc && !strcmp(name, "security.capability")) {
      unsigned char cv[24];
      long cn = lr_fcaps_from_disk(&e->cred, buf, (size_t)n, cv);
      if (cn < 0) rc = cn;
      else memcpy(buf, cv, (size_t)(n = cn));
    } else if (!rc && is_acl) {
      unsigned char *av = malloc((size_t)n);
      if (!av) rc = -ENOMEM;
      else {
        long an = lr_acl_from_disk(&e->cred, buf, (size_t)n, av, (size_t)n);
        if (an < 0) rc = an;
        else memcpy(buf, av, (size_t)(n = an));
        free(av);
      }
    }
    if (!rc) {
      if (size > LR_XATTR_SIZE_MAX) size = LR_XATTR_SIZE_MAX;
      if (size == 0) rc = (long)n;
      else if (size < (unsigned long)n) rc = -ERANGE;
      else rc = lr_write_mem(e->pid, uval, buf, (size_t)n) == 0 ? (long)n : -EFAULT;
    }
  } else if (op == 1) {
    lr_owner_t o;
    const int has = own_get(host, follow, &o, NULL);
    if (flags & ~3) rc = -EINVAL;
    else if (size > LR_XATTR_SIZE_MAX) rc = -E2BIG;
    buf = rc ? NULL : malloc(size ? size : 1);
    if (!rc && !buf) rc = -ENOMEM;
    if (!rc && size && lr_read_mem(e->pid, uval, buf, size) != 0) rc = -EFAULT;
    if (!rc && is_acl) {
      int exists = (follow ? getxattr(host, hname, NULL, 0) : lgetxattr(host, hname, NULL, 0)) >= 0;
      if ((flags & 1 /* XATTR_CREATE */) && exists) rc = -EEXIST;
      else if ((flags & 2 /* XATTR_REPLACE */) && !exists) rc = -ENODATA;
      if (!rc) {
        size_t cap = size ? size : 4;
        unsigned char *abuf = malloc(cap);
        if (!abuf) rc = -ENOMEM;
        else {
          uint32_t new_mode = (uint32_t)(st.st_mode & 07777u);
          int do_rm = 0;
          long an = lr_acl_to_disk(&e->cred, has ? &o : NULL, is_acl_def, buf, size,
                                   (uint32_t)(st.st_mode & 07777u), &new_mode, abuf, cap, &do_rm);
          if (an < 0) {
            rc = an;
          } else {
            if (is_acl_acc && new_mode != (uint32_t)(st.st_mode & 07777u)) {
              if (chmod(host, (mode_t)new_mode) != 0) rc = -errno;
            }
            if (!rc) {
              if (do_rm) {
                if ((follow ? removexattr(host, hname) : lremovexattr(host, hname)) != 0 && errno != ENODATA)
                  rc = -errno;
              } else if ((follow ? setxattr(host, hname, abuf, (size_t)an, flags)
                                 : lsetxattr(host, hname, abuf, (size_t)an, flags)) != 0) {
                rc = -errno;
              }
            }
          }
          free(abuf);
        }
      }
    } else {
      if (!rc && strcmp(name, "security.capability")) rc = lr_xattr_may_write(&e->cred, has ? &o : NULL, name);
      unsigned char cv[24];
      if (!rc && !strcmp(name, "security.capability")) {
        long cn = lr_fcaps_to_disk(&e->cred, has ? &o : NULL, buf, size, cv);
        if (cn < 0) rc = cn;
        else memcpy(buf, cv, (size_t)(size = (unsigned long)cn));
      }
      if (!rc && (follow ? setxattr(host, hname, buf, size, flags) : lsetxattr(host, hname, buf, size, flags)) != 0) rc = -errno;
    }
  } else {
    lr_owner_t o;
    const int has = own_get(host, follow, &o, NULL);
    rc = lr_xattr_may_write(&e->cred, has ? &o : NULL, name);
    if (!rc && (follow ? removexattr(host, hname) : lremovexattr(host, hname)) != 0) rc = -errno;
  }
  free(buf);
  free(name);
  return rc;
}
/* 扩展属性那十二个的入口（路径的已经翻好）：参数在哪几格、这边接不接（接了 noop 掉，返回值交给出口） */
static void xattr_enter(lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *pending) {
  int op = -1, follow = 1, fd = -1;
  if (nr == __NR_getxattr || nr == __NR_lgetxattr || nr == __NR_fgetxattr) op = 0;
  else if (nr == __NR_setxattr || nr == __NR_lsetxattr || nr == __NR_fsetxattr) op = 1;
  else if (nr == __NR_listxattr || nr == __NR_llistxattr || nr == __NR_flistxattr) op = 2;
  else op = 3;
  if (nr == __NR_lgetxattr || nr == __NR_lsetxattr || nr == __NR_llistxattr || nr == __NR_lremovexattr) follow = 0;
  if (nr == __NR_fgetxattr || nr == __NR_fsetxattr || nr == __NR_flistxattr || nr == __NR_fremovexattr) fd = (int)lr_arg(r, 0);
  char fh[64], *host = NULL;
  if (fd >= 0) {
    fd_host(e, fd, fh, sizeof fh);
    host = fh;
  } else {
    host = host_of_arg(e, r, 0);
  }
  int handled = 0;
  long rc = op == 2 ? xattr_emulate(e, 2, host, follow, 0, lr_arg(r, 1), lr_arg(r, 2), 0, &handled)
                    : xattr_emulate(e, op, host, follow, lr_arg(r, 1), lr_arg(r, 2), lr_arg(r, 3), (int)lr_arg(r, 4), &handled);
  if (host != fh) free(host);
  if (handled) noop(e->pid, r, rc, pending);
}

/* ── 假 root 的身份（creds.c）──────────────────────────────── */

/* set*id 那一族：照内核规矩改这条线程的假身份，回系统调用的返回值。不是这一族 → *handled = 0。 */
static long fakeid_set(lr_tracee_t *e, const lr_regs_t *r, unsigned long nr, int *handled) {
  const uint32_t a = (uint32_t)lr_arg(r, 0), b = (uint32_t)lr_arg(r, 1), d = (uint32_t)lr_arg(r, 2);
  const uint32_t U = LR_ID_UNCHANGED;
  lr_creds_t *c = &e->cred;
  *handled = 1;
  switch (nr) {
#ifdef __NR_setuid
    case __NR_setuid: return lr_creds_setid(c, LR_ID_UID, LR_SET, a, U, U);
#endif
#ifdef __NR_setgid
    case __NR_setgid: return lr_creds_setid(c, LR_ID_GID, LR_SET, a, U, U);
#endif
#ifdef __NR_setreuid
    case __NR_setreuid: return lr_creds_setid(c, LR_ID_UID, LR_SETRE, a, b, U);
#endif
#ifdef __NR_setregid
    case __NR_setregid: return lr_creds_setid(c, LR_ID_GID, LR_SETRE, a, b, U);
#endif
#ifdef __NR_setresuid
    case __NR_setresuid: return lr_creds_setid(c, LR_ID_UID, LR_SETRES, a, b, d);
#endif
#ifdef __NR_setresgid
    case __NR_setresgid: return lr_creds_setid(c, LR_ID_GID, LR_SETRES, a, b, d);
#endif
#ifdef __NR_setfsuid
    case __NR_setfsuid: return lr_creds_setid(c, LR_ID_UID, LR_SETFS, a, U, U);
#endif
#ifdef __NR_setfsgid
    case __NR_setfsgid: return lr_creds_setid(c, LR_ID_GID, LR_SETFS, a, U, U);
#endif
#ifdef __NR_setgroups
    case __NR_setgroups: {
      const long n = (long)(int)lr_arg(r, 0);
      if (!lr_creds_may_setgroups(c)) return -EPERM; /* 内核先判权限（用户命名空间里还要 gid_map 写过、没 deny），再判个数、再读 guest 的内存 */
      if (n < 0 || n > LR_NGROUPS_MAX) return -EINVAL;
      if (n == 0) return lr_creds_setgroups(c, NULL, 0);
      uint32_t *g = malloc((size_t)n * sizeof *g);
      if (!g) return -ENOMEM;
      long rc = lr_read_mem(e->pid, lr_arg(r, 1), g, (size_t)n * sizeof *g) == 0 ? lr_creds_setgroups(c, g, (size_t)n) : -EFAULT;
      free(g);
      return rc;
    }
#endif
    default:
      *handled = 0;
      return 0;
  }
}

/* capget / capset：这条线程的假能力（creds.c）。宿主上 App 一样能力都没有 —— 原来 capget 交给内核，客体的 root 看见的是全 0、
   capset 想丢一位也丢不了（EPERM）。头 {u32 版本号, s32 pid}、数据 1 或 2 组 {effective, permitted, inheritable}，顺序照内核 kernel/capability.c */
static long caps_hdr(lr_tracee_t *e, unsigned long uh, int *n, int32_t *pid) {
  uint32_t h[2];
  if (!uh || lr_read_mem(e->pid, uh, h, sizeof h) != 0) return -EFAULT;
  memcpy(pid, &h[1], 4);
  if ((*n = lr_caps_u32s(h[0]))) return 0;
  const uint32_t v3 = LR_CAP_VERSION_3;
  if (lr_write_mem(e->pid, uh, &v3, sizeof v3) != 0) return -EFAULT;
  return -EINVAL;
}
static long do_capget(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r) {
  const unsigned long uh = lr_arg(r, 0), ud = lr_arg(r, 1);
  int n = 0;
  int32_t pid = 0;
  long rc = caps_hdr(e, uh, &n, &pid);
  if (!ud || rc) return !ud && rc == -EINVAL ? 0 : rc;
  if (pid < 0) return -EINVAL;
  const lr_tracee_t *who = pid == 0 || pid == e->pid ? e : lr_tracee_find(&t->tracees, pid); /* 号是 tid（内核 find_task_by_vpid） */
  if (!who || who->exited) return -ESRCH;
  const lr_creds_t *c = &who->cred;
  const uint32_t d[6] = {(uint32_t)c->cap_eff, (uint32_t)c->cap_prm, (uint32_t)c->cap_inh,
                         (uint32_t)(c->cap_eff >> 32), (uint32_t)(c->cap_prm >> 32), (uint32_t)(c->cap_inh >> 32)};
  return lr_write_mem(e->pid, ud, d, (size_t)n * 12) == 0 ? 0 : -EFAULT;
}
static long do_capset(lr_tracee_t *e, const lr_regs_t *r) {
  const unsigned long uh = lr_arg(r, 0), ud = lr_arg(r, 1);
  int n = 0;
  int32_t pid = 0;
  long rc = caps_hdr(e, uh, &n, &pid);
  if (rc) return rc;
  if (pid != 0 && pid != e->pid) return -EPERM; /* 只能改自己（这条线程） */
  uint32_t d[6] = {0};
  if (!ud || lr_read_mem(e->pid, ud, d, (size_t)n * 12) != 0) return -EFAULT;
  return lr_creds_capset(&e->cred, d[0] | (uint64_t)d[3] << 32, d[1] | (uint64_t)d[4] << 32, d[2] | (uint64_t)d[5] << 32);
}

/* 往 guest 的一个 uid_t / gid_t 指针里写（NULL 的不写）。写不进去回 -EFAULT。 */
static long put_id(pid_t pid, unsigned long p, uint32_t v) {
  if (!p) return 0;
  return lr_write_mem(pid, p, &v, sizeof v) == 0 ? 0 : -EFAULT;
}

/* get*id 那一族：报这条线程的假身份（getres* / getgroups 往 guest 的缓冲区里写），回系统调用的返回值。不是这一族 → *handled = 0。 */
static long fakeid_get(lr_tracee_t *e, const lr_regs_t *r, unsigned long nr, int *handled) {
  const lr_creds_t *c = &e->cred;
  *handled = 1;
  switch (nr) {
    /* 用户命名空间里：照那一层的表翻（翻不出来 65534） */
    case __NR_getuid: return lr_creds_show(c, LR_ID_UID, c->uid.r);
    case __NR_geteuid: return lr_creds_show(c, LR_ID_UID, c->uid.e);
    case __NR_getgid: return lr_creds_show(c, LR_ID_GID, c->gid.r);
    case __NR_getegid: return lr_creds_show(c, LR_ID_GID, c->gid.e);
#ifdef __NR_getresuid
    case __NR_getresuid:
#endif
#ifdef __NR_getresgid
    case __NR_getresgid:
#endif
#if defined(__NR_getresuid) || defined(__NR_getresgid)
    {
      const lr_idset_t *s = nr == __NR_getresuid ? &c->uid : &c->gid;
      const int w = nr == __NR_getresuid ? LR_ID_UID : LR_ID_GID;
      long rc = put_id(e->pid, lr_arg(r, 0), lr_creds_show(c, w, s->r));
      if (!rc) rc = put_id(e->pid, lr_arg(r, 1), lr_creds_show(c, w, s->e));
      if (!rc) rc = put_id(e->pid, lr_arg(r, 2), lr_creds_show(c, w, s->s));
      return rc;
    }
#endif
    case __NR_getgroups: {
      const long size = (long)(int)lr_arg(r, 0);
      const long rc = lr_creds_getgroups(c, size);
      if (rc > 0 && size > 0) {
        uint32_t *g = malloc((size_t)rc * sizeof *g);
        if (!g) return -ENOMEM;
        for (long i = 0; i < rc; i++) g[i] = lr_creds_show(c, LR_ID_GID, c->groups[i]);
        int bad = lr_write_mem(e->pid, lr_arg(r, 1), g, (size_t)rc * sizeof *g) != 0;
        free(g);
        if (bad) return -EFAULT;
      }
      return rc;
    }
    default:
      *handled = 0;
      return 0;
  }
}

long lr_syscall_chown(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  /* fchownat(dirfd, path, uid, gid, flags)：第 2、3 格；chown / lchown / fchown：第 1、2 格 */
  const unsigned long nr = lr_syscall(r);
  const int at = nr == __NR_fchownat;
  /* Read-only mounts return -EROFS before permission checks; fchown and
     fchownat(AT_EMPTY_PATH) check the mount captured at open time via fd_ro(). */
  int nofollow = at && ((int)lr_arg(r, 4) & 0x100 /* AT_SYMLINK_NOFOLLOW */);
#ifdef __NR_lchown
  if (nr == __NR_lchown) nofollow = 1;
#endif
  int has_path = at;
#ifdef __NR_chown
  if (nr == __NR_chown) has_path = 1;
#endif
#ifdef __NR_lchown
  if (nr == __NR_lchown) has_path = 1;
#endif
  /* 描述符上的（fchown、fchownat 带 AT_EMPTY_PATH 和空路径）：看描述符是从哪一层开的 */
  {
    char *pp = at && lr_arg(r, 1) ? lr_read_str(e->pid, lr_arg(r, 1)) : NULL;
    int on_fd = (!at && !has_path) || (at && ((int)lr_arg(r, 4) & 0x1000 /* AT_EMPTY_PATH */) && pp && !pp[0]);
    free(pp);
    if (on_fd) {
      int ro = fd_ro(t, e, (int)lr_arg(r, 0));
      if (ro) return ro;
      char fh[64];
      fd_host(e, (int)lr_arg(r, 0), fh, sizeof fh);
      return own_chown(e, fh, 1, (uint32_t)lr_arg(r, at ? 2 : 1), (uint32_t)lr_arg(r, at ? 3 : 2));
    }
  }
  /* 名字得在（ENOENT 照常，内核最先查它 —— 原来不执行、直接回假身份的答案，连不存在的文件也「成」）；然后才是只读 */
  if (has_path && lr_arg(r, at ? 1 : 0)) {
    char *h = NULL;
    unsigned long f = mflags_of_arg(t, e, r, at ? 0 : -1, at ? 1 : 0, !nofollow, &h);
    struct stat st;
    long rc = 0;
    if (h && lstat(h, &st) != 0) rc = -errno;
    else if (f & LR_MF_RDONLY) rc = -EROFS;
    if (!rc) rc = own_chown(e, h, 0, (uint32_t)lr_arg(r, at ? 2 : 1), (uint32_t)lr_arg(r, at ? 3 : 2)); /* h 是最后一段本身 */
    free(h);
    return rc;
  }
  return lr_creds_chown(&e->cred, (uint32_t)lr_arg(r, at ? 2 : 1), (uint32_t)lr_arg(r, at ? 3 : 2));
}

int lr_syscall_fakeid(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, long *ret) {
  own_set_current(t, e); /* own_proc、System V 记下的号 */
  if (!t->cli->fake_root) return 0;
  int handled = 0;
  *ret = fakeid_set(e, r, lr_syscall(r), &handled);
  return handled;
}

/*
 * 入口改过的参数寄存器，出口改回原值。
 *
 * 内核保证系统调用不动参数寄存器（x86_64 只动 rax / rcx / r11；aarch64 只动 x0），编译器据此把同一个值留在寄存器里
 * 接着用 —— musl 的 remove 就是 `unlink(path)` 回 EISDIR 再 `rmdir(path)`，第二次直接复用寄存器里那个指针。
 * 入口把路径翻成 scratch 里的宿主路径、出口不改回来的话，第二次拿到的就是宿主路径，再翻一遍成了
 * `<rootfs><rootfs>/…`（不存在）。表现：node 24 的 fs.rmSync(dir, {recursive:true})（libstdc++ 的 remove_all
 * → remove）一个字都不删、也不报错；git、tar 这类 C 程序同理。
 *
 * 改过就要出口停一次（seccomp 加速下原来翻完路径就不停出口了）。execve 成功不改：寄存器已经是新程序的了。
 */
static int save_args(lr_tracee_t *e, const lr_regs_t *before, const lr_regs_t *after) {
  e->arg_saved = 0;
  e->arg_nr = lr_syscall(before);
  for (int i = 0; i < 6; i++) {
    if (i == LR_ARG_CLOBBERED_BY_RET) continue;
    if (lr_arg(before, i) != lr_arg(after, i)) {
      e->arg_orig[i] = lr_arg(before, i);
      e->arg_set[i] = lr_arg(after, i);
      e->arg_saved |= 1u << i;
    }
  }
  return e->arg_saved != 0;
}

/* 只撤销「我们的改动还原样在」的那几格：同一条系统调用、寄存器里还是入口写进去的值。对不上就一格都不动 ——
   纯 ptrace 下「入口 / 出口」记反了的时候（记着），这一停其实是下一条系统调用的入口，
   照着改回去会把上一条的参数塞给它（考卷的停止信号那几格就是这么段错误的）。 */
static void restore_args(lr_tracee_t *e, lr_regs_t *r, unsigned long nr) {
  unsigned m = e->arg_saved;
  e->arg_saved = 0;
  if (!m) return;
  if (nr != e->arg_nr) return;
  if ((nr == __NR_execve || nr == __NR_execveat) && lr_ret(r) == 0) return;
  for (int i = 0; i < 6; i++)
    if ((m & (1u << i)) && lr_arg(r, i) != e->arg_set[i]) return;
  for (int i = 0; i < 6; i++)
    if (m & (1u << i)) lr_set_arg(r, i, e->arg_orig[i]);
}

/* 没有出口停的那几条路（安卓的 seccomp TRAP 掉、tracer 在 SIGSYS 上替它返回的）也要改回去。 */
void lr_syscall_restore_args(lr_tracee_t *e, lr_regs_t *r) { restore_args(e, r, lr_syscall(r)); }

/* ── Unix socket 的「对方是谁」（表在 peercred.c）──────────────────────────────────────────
   宿主内核在 listen / connect / socketpair 那一刻记下了号（对的）和 App 的 uid（不对）：假身份在这几条的出口拍快照，
   问的时候（getsockopt 的出口）拿宿主报的号 + 问的那个 socket 的 inode 去找。SO_PEERGROUPS 宿主报的是 App 的附加组、也不报号：
   入口换成问 SO_PEERCRED（写到 scratch 里），出口照找到的快照把组写进客体的缓冲区（不够的 ERANGE、没有对方的 ENODATA）。 */
/* listen 给的 backlog（内核照 somaxconn 截）：Unix 的宿主那边问不到（TCP 的问 TCP_INFO） —— 按 inode 记一笔 */
static struct {
  unsigned long ino;
  uint32_t backlog;
} *g_backlog;
static size_t g_nbacklog, g_capbacklog;
static void backlog_note(unsigned long ino, int bl) {
  if (!ino) return;
  static int somax = -1;
  if (somax < 0) {
    char *v = read_whole("/proc/sys/net/core/somaxconn");
    somax = v ? atoi(v) : 4096;
    free(v);
    if (somax <= 0) somax = 4096;
  }
  const uint32_t b = (unsigned)bl > (unsigned)somax ? (uint32_t)somax : (uint32_t)bl;
  for (size_t i = 0; i < g_nbacklog; i++)
    if (g_backlog[i].ino == ino) {
      g_backlog[i].backlog = b;
      return;
    }
  if (g_nbacklog == g_capbacklog) {
    const size_t nc = g_capbacklog ? g_capbacklog * 2 : 16;
    void *n = realloc(g_backlog, nc * sizeof *g_backlog);
    if (!n) return;
    g_backlog = n, g_capbacklog = nc;
  }
  g_backlog[g_nbacklog].ino = ino, g_backlog[g_nbacklog++].backlog = b;
}
static uint32_t backlog_of(unsigned long ino) {
  for (size_t i = 0; i < g_nbacklog; i++)
    if (g_backlog[i].ino == ino) return g_backlog[i].backlog;
  return 0;
}
enum { PC_LISTEN = 1, PC_CONNECT, PC_PAIR, PC_GROUPS, PC_ACCEPT };
/* 这个进程的 fd 那个 Unix socket 在宿主上的名字（peer：对面的）—— sun_path 那几个字节（路径的去掉结尾的 \0），几个；0 = 没名字 / 不是 Unix / 拿不到 */
static int unix_host_name(pid_t tg, int fd, int peer, char out[110]) {
  const int pfd = (int)syscall(434 /* pidfd_open */, tg, 0);
  if (pfd < 0) return 0;
  const int h = (int)syscall(438 /* pidfd_getfd */, pfd, fd, 0);
  close(pfd);
  if (h < 0) return 0;
  struct sockaddr_un su;
  socklen_t l = sizeof su;
  memset(&su, 0, sizeof su);
  int n = 0;
  if ((peer ? getpeername : getsockname)(h, (struct sockaddr *)&su, &l) == 0 && su.sun_family == AF_UNIX && l > LR_SUN_OFF) {
    n = (int)(l - LR_SUN_OFF);
    if (n > (int)LR_SUN_MAX) n = (int)LR_SUN_MAX;
    memcpy(out, su.sun_path, (size_t)n);
    if (out[0]) n = (int)strnlen(out, (size_t)n);
  }
  close(h);
  return n;
}
static int nlfd_has(pid_t tg, int fd);
static int pc_enter(lr_tracee_t *e, lr_regs_t *r, unsigned long nr) {
  if (nr == __NR_getsockopt && lr_arg(r, 1) == 1 /* SOL_SOCKET */ && (int)lr_arg(r, 2) == 17 /* SO_PEERCRED */ && lr_arg(r, 3)) {
    e->peercred_buf = lr_arg(r, 3), e->pc_fd = (int)lr_arg(r, 0), e->pc_lenp = lr_arg(r, 4);
    return 1;
  }
  if (nr == __NR_getsockopt && lr_arg(r, 1) == 1 && (int)lr_arg(r, 2) == 59 /* SO_PEERGROUPS */ && e->scratch && !nlfd_has(tg_of(e), (int)lr_arg(r, 0))) {
    int32_t len;
    if (lr_read_mem(e->pid, lr_arg(r, 4), &len, sizeof len) != 0 || len < 0) return 0; /* 内核自己回 EFAULT / EINVAL */
    const int oom = e->scratch_oom;
    const unsigned long s = lr_tracee_scratch(e, 16);
    e->scratch_oom = oom; /* 要不到不算错：照宿主的答 */
    const int32_t l12 = 12;
    if (!s || lr_write_mem(e->pid, s + 12, &l12, sizeof l12) != 0) return 0;
    e->pc_op = PC_GROUPS, e->pc_fd = (int)lr_arg(r, 0), e->pc_buf = lr_arg(r, 3), e->pc_lenp = lr_arg(r, 4), e->pc_scratch = s;
    lr_set_arg(r, 2, 17), lr_set_arg(r, 3, s), lr_set_arg(r, 4, s + 12);
    return 1;
  }
  if (nr == __NR_listen) {
    e->pc_op = PC_LISTEN, e->pc_fd = (int)lr_arg(r, 0);
    return 1;
  }
  if (nr == __NR_accept4
#ifdef __NR_accept
      || nr == __NR_accept
#endif
  ) { /* 接出来的那个配上 connect 那一刻的身份（按监听的名字先进先出） */
    e->pc_op = PC_ACCEPT, e->pc_fd = (int)lr_arg(r, 0);
    return 1;
  }
  if (nr == __NR_socketpair && lr_arg(r, 0) == AF_UNIX && lr_arg(r, 3)) {
    e->pc_op = PC_PAIR, e->pc_buf = lr_arg(r, 3);
    return 1;
  }
  uint16_t fam = 0;
  if (nr == __NR_connect && lr_arg(r, 1) && lr_arg(r, 2) >= 2 && lr_read_mem(e->pid, lr_arg(r, 1), &fam, sizeof fam) == 0 && fam == AF_UNIX) {
    e->pc_op = PC_CONNECT, e->pc_fd = (int)lr_arg(r, 0);
    return 1;
  }
  return 0;
}
static void pc_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  const int op = e->pc_op;
  e->pc_op = 0;
  long rc = (long)lr_ret(r);
  if (op == PC_LISTEN && rc == 0) {
    const unsigned long ino = lr_net_ino(e->pid, e->pc_fd);
    lr_pc_listen(tg_of(e), ino, &e->cred);
    backlog_note(ino, (int)lr_arg(r, 1)); /* SOCK_DIAG 的发队列那一格（Unix 的宿主问不到） */
    if (lr_net_sock_by_ino(ino)) lr_netns_port_listen(ino); /* 别的网络命名空间里的：SO_REUSEADDR 的绑跟监听着的冲突 */
  }
  char nm[110];
  int nl;
  if (op == PC_LISTEN && rc == 0 && (nl = unix_host_name(tg_of(e), e->pc_fd, 0, nm)) > 0) lr_pc_listen_named(nm, nl, &e->cred);
  if (op == PC_CONNECT && rc == 0) {
    const unsigned long ino = lr_net_ino(e->pid, e->pc_fd);
    lr_pc_connect(tg_of(e), ino, &e->cred);
    if ((nl = unix_host_name(tg_of(e), e->pc_fd, 1, nm)) > 0) lr_pc_connect_named(ino, &e->cred, nm, nl);
  }
  if (op == PC_ACCEPT && rc >= 0 && (nl = unix_host_name(tg_of(e), (int)rc, 0, nm)) > 0) lr_pc_accepted(lr_net_ino(e->pid, (int)rc), nm, nl);
  int32_t sv[2];
  if (op == PC_PAIR && rc == 0 && lr_read_mem(e->pid, e->pc_buf, sv, sizeof sv) == 0) {
    lr_pc_pair(lr_net_ino(e->pid, sv[0]), lr_net_ino(e->pid, sv[1]), &e->cred);
    /* 别的网络命名空间里建的：记进「哪个 socket 归哪一个」那本账（/proc/net/unix 照它分） */
    if (e->netns) lr_net_sock_add(e->pid, sv[0], e->netns, AF_UNIX, SOCK_STREAM, 0), lr_net_sock_add(e->pid, sv[1], e->netns, AF_UNIX, SOCK_STREAM, 0);
  }
  if (op != PC_GROUPS || rc != 0) return; /* EBADF、ENOTSOCK 之类照宿主的 */
  struct { int32_t pid; uint32_t uid, gid; } uc;
  int32_t have = 0;
  if (lr_read_mem(e->pid, e->pc_scratch, &uc, sizeof uc) != 0 || lr_read_mem(e->pid, e->pc_lenp, &have, sizeof have) != 0) {
    rc = -EFAULT;
  } else if (uc.pid <= 0) {
    rc = -ENODATA; /* 没连上的、数据报的、TCP 的：长度不动 */
  } else {
    const lr_pcsnap_t *s = lr_pc_find(uc.pid, lr_net_ino(e->pid, e->pc_fd));
    const lr_tracee_t *q = s ? NULL : lr_tracee_find(&t->tracees, uc.pid);
    const uint32_t ng = s ? s->ngroups : q ? q->cred.ngroups : 0, *g = s ? s->groups : q ? q->cred.groups : NULL; /* 不知道的：它现在的；也不是我们跟着的：0 个 */
    const int32_t need = (int32_t)(ng * 4);
    if (have < need) {
      rc = lr_write_mem(e->pid, e->pc_lenp, &need, sizeof need) == 0 ? -ERANGE : -EFAULT;
    } else {
      uint32_t *o = malloc(ng ? ng * 4 : 4);
      for (uint32_t i = 0; o && i < ng; i++) o[i] = lr_creds_show(&e->cred, LR_ID_GID, g[i]);
      rc = !o ? -ENOMEM : (ng && lr_write_mem(e->pid, e->pc_buf, o, ng * 4) != 0) || lr_write_mem(e->pid, e->pc_lenp, &need, sizeof need) != 0 ? -EFAULT : 0;
      free(o);
    }
  }
  lr_set_ret(r, rc);
}

/* ── 前面插一条──────────────────────────────────────────────────────
   客体的这一条（入口停上）先换成我们替它做的一条：寄存器存下、换号换参数、要出口停；出口那一停把寄存器换回去、pc 退回 svc，原来那一条重新进来
   （seccomp 加速下它重新过一遍过滤器、照常停；纯 ptrace 下下一停就是它的入口）。
   1：装 pid 命名空间那一层的过滤器（pidns.c 的 lr_pidns_filter —— 进了别的那一层的进程 getpid 那一类才停；装在发起 unshare / setns / clone 的那条线程上，孩子们跟着）；
   2：一层的 1 号要收孤儿：prctl(PR_SET_CHILD_SUBREAPER, 1)（它第一条系统调用之前；孤儿只能是它的后代 —— 后代都是 clone 出来的，clone 一定停） */
static int need_pidfilt(lr_tracer_t *t, lr_tracee_t *e) { return t->seccomp_on && !e->pidfilt && !e->pid_traceall && !e->trace_all; }
/* 3：装网络命名空间那一层的过滤器（netns.c 的 lr_net_filter —— socket、listen、accept、网卡的 ioctl 才停）；
   4：没绑过的 socket 先替它绑一下（connect / 发数据报 / listen 之前：本机地址、宿主上挑好的端口 —— 内核自己挑的号我们不知道） */
static int need_netfilt(lr_tracer_t *t, lr_tracee_t *e) { return t->seccomp_on && !e->netfilt && !e->pid_traceall && !e->trace_all; }
/* ── 出口补一条（prelude 6 / 7 / 8）的那一段挡住信号───────────────────────────────
   这三种都是在一条系统调用的**出口**把 pc 退回 svc、换成另一条（close / seccomp），等「下一条」的出口再把原来那一条的结果还回去。
   退回去之后要回一趟用户态才执行到补的那一条 —— **内核正好在这一下投递信号**：先进信号处理函数，处理函数里的第一条系统调用
   （7 是 PTRACE_SYSCALL 放的，什么都停）就被当成了补的那一条，它的出口一到，寄存器整个换回原来那一条出口的样子 ——
   **线程被从信号处理函数里拽出来**：处理函数没做完、掩码停在处理函数的「全挡」、拿走的东西没还。
   典型场景：libuv 的 SIGCHLD 处理函数刚从锁管道里读走那 1 个字节就被拽走，
   之后这个进程里谁碰那把锁（下一个 SIGCHLD、spawnSync、退出时关信号句柄）都永远等。安卓上读网卡走的就是 7 / 8（SELinux 不让 App 用 netlink，leanroot 自己答），
   所以任何一个 node 程序一边读网卡、一边有子进程退出就可能这样卡死。
   修：补的那一串做完之前，这个线程的信号全挡上（PTRACE_SETSIGMASK，挡不住 SIGKILL / SIGSTOP —— 那两样不进处理函数），做完还原。
   来了的信号照样在内核里排着、siginfo 原样（不像 sysvshm 那样扣下再 tgkill —— 那会丢发件人）；进程级的可以由别的线程接，这本来就合法。 */
#ifndef PTRACE_GETSIGMASK
#define PTRACE_GETSIGMASK 0x420a
#endif
#ifndef PTRACE_SETSIGMASK
#define PTRACE_SETSIGMASK 0x420b
#endif
static void post_mask_on(lr_tracer_t *t, lr_tracee_t *e) {
  if (e->post_masked) return; /* 7 → 8 接着补：还在挡着 */
  uint64_t old = 0, all = ~(uint64_t)0;
  if (ptrace(PTRACE_GETSIGMASK, e->pid, (void *)sizeof old, &old) != 0 || ptrace(PTRACE_SETSIGMASK, e->pid, (void *)sizeof all, &all) != 0) {
    if (t->verbose) fprintf(stderr, "leanroot: pid %d 补一条之前挡不住信号（%s）—— 这一下要是来了信号，处理函数会被当成补的那一条\n", e->pid, strerror(errno));
    return;
  }
  e->post_oldmask = old;
  e->post_masked = 1;
}
static void post_mask_off(lr_tracee_t *e) {
  if (!e->post_masked) return;
  e->post_masked = 0;
  ptrace(PTRACE_SETSIGMASK, e->pid, (void *)sizeof e->post_oldmask, &e->post_oldmask);
}
/* ── signalfd────────────────────────────────────────────────────────
   读出来的 signalfd_siginfo 是宿主内核填的：ssi_uid 是 App 那一个 uid、ssi_pid 是宿主上的号 —— 照收件人那一层翻（同投递信号那一停，pidns.c）。
   read 不停（热路径）：signalfd4 出口记下这个进程的那个号（g_sfd），seccomp 加速下接着替它装一层「read / readv 这个号才停」的过滤器
   （出口那一停把 svc 退回去、换成一次 seccomp —— 「后面补一条」prelude 6；装完把 signalfd 的返回值原样还给它）。读的出口先 readlink 核一下真是 signalfd。
   这张表（还有 netlink 那张）原来是 64 格的环、进程退出不清、fork 不抄：一趟里一共建过 64 个以后最早那几个被挤掉
   （长跑着的守护进程的 —— 它再读就没人翻了）；fork 出来的孩子读继承来的那个也没人翻（过滤器跟着孩子、停是停了，表里没有它）。
   现在不限量、fork 抄给孩子、线程组的最后一条线程没了清掉；同一条线程同一个号的过滤器不重复装（signalfd(fd, 新掩码) 每改一次掩码原来都多装一层） */
typedef struct {
  pid_t tg;
  int fd;
} tgfd_t;
typedef struct {
  tgfd_t *v;
  size_t n, cap;
} tgfd_set_t;
static tgfd_set_t g_sfd, g_nlfd;
static int tgfd_has(const tgfd_set_t *s, pid_t tg, int fd) {
  for (size_t i = 0; i < s->n; i++)
    if (s->v[i].tg == tg && s->v[i].fd == fd && tg > 0) return 1;
  return 0;
}
static void tgfd_add(tgfd_set_t *s, pid_t tg, int fd) {
  if (tg <= 0 || tgfd_has(s, tg, fd)) return;
  if (s->n == s->cap) {
    const size_t nc = s->cap ? s->cap * 2 : 16;
    tgfd_t *n = realloc(s->v, nc * sizeof *n);
    if (!n) return;
    s->v = n, s->cap = nc;
  }
  s->v[s->n++] = (tgfd_t){tg, fd};
}
static void tgfd_drop_tg(tgfd_set_t *s, pid_t tg) {
  for (size_t i = 0; i < s->n;)
    if (s->v[i].tg == tg) s->v[i] = s->v[--s->n];
    else i++;
}
static int tgfd_any(const tgfd_set_t *s, pid_t tg) {
  for (size_t i = 0; i < s->n; i++)
    if (s->v[i].tg == tg) return 1;
  return 0;
}
static void tgfd_fork(tgfd_set_t *s, pid_t ptg, pid_t ctg) {
  tgfd_drop_tg(s, ctg); /* 号以前的主人留下的（不该有：没了的时候清过） */
  const size_t n = s->n;
  for (size_t i = 0; i < n; i++)
    if (s->v[i].tg == ptg) tgfd_add(s, ctg, s->v[i].fd);
}
static int sfd_has(pid_t tg, int fd) { return tgfd_has(&g_sfd, tg, fd); }
static void sfd_note(pid_t tg, int fd) { tgfd_add(&g_sfd, tg, fd); }
/* 这条线程身上有没有我们替它装的「这个号才停」（kind 0：signalfd 的读；1：netlink 的发） */
static int fdfilt_has(const lr_tracee_t *e, int fd, int kind) {
  for (unsigned i = 0; i < e->nfdfilt; i++)
    if (e->fdfilt[i] == fd * 2 + kind) return 1;
  return 0;
}
static void fdfilt_add(lr_tracee_t *e, int fd, int kind) {
  if (fd < 0 || fdfilt_has(e, fd, kind)) return;
  if (e->nfdfilt == e->capfdfilt) {
    const unsigned nc = e->capfdfilt ? e->capfdfilt * 2 : 8;
    int *n = realloc(e->fdfilt, nc * sizeof *n);
    if (!n) return;
    e->fdfilt = n, e->capfdfilt = nc;
  }
  e->fdfilt[e->nfdfilt++] = fd * 2 + kind;
}
/* fork / clone 的事件（lr_syscalls_idfd_fork 叫）：线程组号；身上的过滤器内核抄给孩子了（clone 出来的线程、fork 出来的进程都是）；
   新进程手上有父进程那些号（同一份打开文件描述）—— 表里抄一份给它 */
static void fdtab_fork(lr_tracee_t *parent, lr_tracee_t *child, int same_group) {
  child->tgid = same_group ? tg_of(parent) : child->pid;
  free(child->fdfilt);
  child->fdfilt = NULL, child->nfdfilt = child->capfdfilt = 0;
  if (parent->nfdfilt && (child->fdfilt = malloc(parent->nfdfilt * sizeof *child->fdfilt))) {
    memcpy(child->fdfilt, parent->fdfilt, parent->nfdfilt * sizeof *child->fdfilt);
    child->nfdfilt = child->capfdfilt = parent->nfdfilt;
  }
  if (same_group) return;
  const pid_t ptg = tg_of(parent);
  tgfd_fork(&g_sfd, ptg, child->pid);
  tgfd_fork(&g_nlfd, ptg, child->pid);
}
static void idfd_drop_tg(pid_t tg);
/* 一条线程没了（tracer.c，摘掉它之后）：它那一组要是一条都不剩了，按线程组记的号清掉（signalfd、netlink、写 uid_map 那种 ——：
   原来不清，进程一个一个退出、表越攒越多；signalfd / netlink 那两张 64 格的环还会把活着的挤掉）。
   还剩没剩看我们这儿登记着的线程、宿主上还在不在（别的线程 execve 的时候它的 tid 换成了组长的、原来那个号不报退出 —— 登记还留着） */
void lr_syscalls_tg_left(lr_tracer_t *t, pid_t tg) {
  if (tg <= 0 || (!tgfd_any(&g_sfd, tg) && !tgfd_any(&g_nlfd, tg) && !idfd_any(tg) && !alias_fd_any(tg))) return;
  for (lr_tracee_t *q = t->tracees.head; q; q = q->next) {
    if (q->exited || tg_of(q) != tg) continue;
    char p[64];
    struct stat st;
    snprintf(p, sizeof p, "/proc/%d/task/%d", (int)tg, (int)q->pid);
    if (stat(p, &st) == 0) return;
  }
  tgfd_drop_tg(&g_sfd, tg);
  tgfd_drop_tg(&g_nlfd, tg);
  idfd_drop_tg(tg);
  alias_fd_drop_tg(tg);
}
/* 不经投递那一停收到的一个信号（signalfd 读出来的、rt_sigtimedwait 填的）：发件人照收件人看——
   tracer 替谁发的（SI_USER、号是 tracer 自己的）先取回那一笔（真发件人、他那一刻的真 uid —— 投递那一停也是这样换，pidns.c）；
   uid 换成发件人的假身份（宿主上是 App 那一个 uid）、在收件人那一层用户命名空间里看；号照收件人那一层 pid 命名空间翻。改了回 1 */
static int fix_sender(lr_tracer_t *t, lr_tracee_t *e, uint32_t signo, int32_t code, uint32_t *pid, uint32_t *uid) {
  const int has = (signo == SIGCHLD && code > 0) || code == SI_USER || (code < 0 && code != SI_TIMER && code != SI_SIGIO && code != SI_ASYNCIO);
  if (!has || *pid == 0) return 0;
  uint32_t ku = 0, np = *pid, nu = *uid;
  int known = 0;
  pid_t from;
  if (code == SI_USER && *pid == (uint32_t)getpid() && lr_pidns_relay_take(tg_of(e), (int)signo, &from, &ku)) np = (uint32_t)from, known = 1;
  if (known || lr_cred_of_hostpid(t, (pid_t)np, *uid, &ku)) nu = lr_creds_show(&e->cred, LR_ID_UID, ku);
  if (e->pidns) np = (uint32_t)lr_pidns_h2v(e->pidns, (pid_t)np);
  if (nu == *uid && np == *pid) return 0;
  *pid = np, *uid = nu;
  return 1;
}
static void sfd_fix_records(lr_tracer_t *t, lr_tracee_t *e, unsigned long buf, long n) {
  for (long off = 0; off + 128 <= n; off += 128) {
    unsigned char rec[128];
    if (lr_read_mem(e->pid, buf + (unsigned long)off, rec, sizeof rec) != 0) return;
    uint32_t signo, pid, uid;
    int32_t code;
    memcpy(&signo, rec, 4);
    memcpy(&code, rec + 8, 4);
    memcpy(&pid, rec + 12, 4);
    memcpy(&uid, rec + 16, 4);
    if (!fix_sender(t, e, signo, code, &pid, &uid)) continue;
    memcpy(rec + 12, &pid, 4);
    memcpy(rec + 16, &uid, 4);
    lr_write_mem(e->pid, buf + (unsigned long)off, rec, sizeof rec);
  }
}
/* rt_sigtimedwait（sigwaitinfo / sigtimedwait / sigwait）的出口：收到的那一个照上面翻（siginfo 里 si_pid @16、si_uid @20）。
   没给 info 的：tracer 替发的那一笔照样取走（不然它留到下一个同样的信号上、发件人认错） ——*/
static void stw_exit(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  const unsigned long buf = e->stw_buf;
  e->stw_on = 0;
  if (rc <= 0 || rc > 64) return;
  if (!buf) {
    pid_t from;
    uint32_t ku;
    lr_pidns_relay_take(tg_of(e), (int)rc, &from, &ku);
    return;
  }
  int32_t hdr[6]; /* si_signo si_errno si_code 补齐 si_pid si_uid */
  if (lr_read_mem(e->pid, buf, hdr, sizeof hdr) != 0) return;
  uint32_t pid = (uint32_t)hdr[4], uid = (uint32_t)hdr[5];
  if (!fix_sender(t, e, (uint32_t)hdr[0], hdr[2], &pid, &uid)) return;
  hdr[4] = (int32_t)pid, hdr[5] = (int32_t)uid;
  lr_write_mem(e->pid, buf + 16, &hdr[4], 8);
}
static void sfd_read_exit(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  const unsigned long buf = e->sfd_buf, n = e->sfd_n;
  const int fd = e->sfd_fd, iov = e->sfd_iov;
  e->sfd_buf = 0;
  if (rc < 128) return;
  char p[64], l[64];
  snprintf(p, sizeof p, "/proc/%d/fd/%d", (int)e->pid, fd);
  const ssize_t k = readlink(p, l, sizeof l - 1);
  if (k <= 0 || (l[k] = 0, !strstr(l, "signalfd"))) return;
  if (!iov) {
    sfd_fix_records(t, e, buf, rc);
    return;
  }
  long left = rc; /* readv：一格一格（每格整条整条地填） */
  for (unsigned long i = 0; i < n && i < 64 && left > 0; i++) {
    uint64_t v[2];
    if (lr_read_mem(e->pid, buf + i * 16, v, sizeof v) != 0) return;
    const long got = (long)v[1] < left ? (long)v[1] : left;
    sfd_fix_records(t, e, (unsigned long)v[0], got - got % 128);
    left -= got;
  }
}
/* 6（出口那一停用）：signalfd4 返回了 fd —— 替它装「read / readv 这个 fd 才停」的过滤器，装完照原样返回 fd */
static int start_postlude_sfd(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int fd) {
  lr_bpf_insn_t sf[] = {
      {0x20, 0, 0, 0},                          /* LD nr */
      {0x15, 1, 0, (uint32_t)__NR_read},        /* read → 3 */
      {0x15, 0, 3, (uint32_t)__NR_readv},       /* readv → 3，别的 → 6 */
      {0x20, 0, 0, 16},                         /* LD args[0]（低 32 位） */
      {0x15, 0, 1, (uint32_t)fd},
      {0x06, 0, 0, LR_SECCOMP_RET_TRACE},
      {0x06, 0, 0, LR_SECCOMP_RET_ALLOW},
  };
  const unsigned long fa = lr_tracee_scratch_put(e, sf, sizeof sf);
  struct { uint16_t len, pad[3]; uint64_t filter; } prog = {(uint16_t)(sizeof sf / sizeof *sf), {0, 0, 0}, fa};
  const unsigned long pa = fa ? lr_tracee_scratch_put(e, &prog, sizeof prog) : 0;
  if (!pa) return 0;
  e->pre_regs = *r;
  lr_set_arg(r, 0, 1 /* SECCOMP_SET_MODE_FILTER */);
  lr_set_arg(r, 1, 0);
  lr_set_arg(r, 2, pa);
  lr_set_syscall(r, __NR_seccomp);
  lr_syscall_rewind(r);
  lr_setregs(e->pid, r);
  post_mask_on(t, e); /*：退回 svc 到补的那一条执行之间不许进信号处理函数 */
  e->prelude = 6;
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d signalfd %d：替它装「读它才停」的过滤器\n", e->pid, fd);
  return 1;
}

static int start_prelude(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int kind) {
  (void)t;
  e->pre_regs = *r;
  unsigned long nr, a0, a1, a2;
  if (kind == 1 || kind == 3) {
    size_t n = 0;
    void *f = kind == 1 ? lr_pidns_filter(&n) : lr_net_filter(&n);
    unsigned long fa = f ? lr_tracee_scratch_put(e, f, n * 8) : 0; /* struct sock_filter 一条 8 个字节 */
    free(f);
    struct { uint16_t len, pad[3]; uint64_t filter; } prog = {(uint16_t)n, {0, 0, 0}, fa}; /* 内核的 struct sock_fprog（64 位） */
    unsigned long pa = fa ? lr_tracee_scratch_put(e, &prog, sizeof prog) : 0;
    if (!pa) { /* 装不上：这个线程从此每条都停（慢，号照样翻） */
      e->pid_traceall = e->trace_all = 1;
      return 0;
    }
    nr = __NR_seccomp, a0 = 1 /* SECCOMP_SET_MODE_FILTER */, a1 = 0, a2 = pa;
  } else if (kind == 4) {
    nr = __NR_bind, a0 = (unsigned long)e->nb_fd, a1 = e->nb_addr, a2 = e->nb_len;
  } else if (kind == 5) { /* 严格模式：宿主上已经有我们的过滤器，内核不让进严格模式 —— 装一个一样意思的：read / write / exit / rt_sigreturn 放行，别的停给我们（停下来的我们 SIGKILL） */
    lr_bpf_insn_t sf[] = {
        {0x20, 0, 0, 0}, /* LD nr */
        {0x15, 4, 0, (uint32_t)__NR_read},  {0x15, 3, 0, (uint32_t)__NR_write}, {0x15, 2, 0, (uint32_t)__NR_exit},
        {0x15, 1, 0, (uint32_t)__NR_rt_sigreturn}, {0x06, 0, 0, LR_SECCOMP_RET_TRACE}, {0x06, 0, 0, LR_SECCOMP_RET_ALLOW},
    };
    unsigned long fa = lr_tracee_scratch_put(e, sf, sizeof sf);
    struct { uint16_t len, pad[3]; uint64_t filter; } prog = {(uint16_t)(sizeof sf / sizeof *sf), {0, 0, 0}, fa};
    unsigned long pa = fa ? lr_tracee_scratch_put(e, &prog, sizeof prog) : 0;
    if (!pa) return 0;
    nr = __NR_seccomp, a0 = 1 /* SECCOMP_SET_MODE_FILTER */, a1 = 0, a2 = pa;
  } else {
    nr = __NR_prctl, a0 = 36 /* PR_SET_CHILD_SUBREAPER */, a1 = 1, a2 = 0;
  }
  lr_set_arg(r, 0, a0);
  lr_set_arg(r, 1, a1);
  lr_set_arg(r, 2, a2);
  retarget(e->pid, r, nr);
  lr_setregs(e->pid, r);
  e->prelude = kind;
  e->arg_saved = 0;
  if (t->verbose >= 2)
    fprintf(stderr, "leanroot: pid %d 这一条之前先替它做一条（%s）\n", e->pid,
            kind == 1 ? "pid 命名空间那一层的过滤器" : kind == 3 ? "网络命名空间那一层的过滤器" : kind == 4 ? "bind" : kind == 5 ? "严格模式的过滤器" : "PR_SET_CHILD_SUBREAPER");
  return 1;
}
static int start_postlude_nlfilt(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int fd);
static int nlfd_has(pid_t tg, int fd);
static void nlfd_note(pid_t tg, int fd);
static void finish_prelude(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r) {
  const int kind = e->prelude;
  e->prelude = 0;
  const long rc = lr_ret(r);
  if (kind == 7) { /* 后面补的 close（netlink）做完了：seccomp 加速下接着补一层过滤器；不然 socket 的出口原样还回去 */
    e->sys_stop_next = 0;
    lr_regs_t x = *r;
    if (t->seccomp_on && !e->trace_all && !e->pid_traceall && e->nl_newfd >= 0 && fdfilt_has(e, e->nl_newfd, 1)) nlfd_note(tg_of(e), e->nl_newfd); /* 身上已经有这个号的了 */
    else if (t->seccomp_on && !e->trace_all && !e->pid_traceall && e->nl_newfd >= 0 && start_postlude_nlfilt(t, e, &x, e->nl_newfd))
      return;
    lr_regs_t o = e->pre_regs;
    lr_setregs(e->pid, &o);
    post_mask_off(e);
    return;
  }
  if (kind == 8) { /* 过滤器装上了（没装上的也一样往下）：socket 的出口原样还回去 */
    if (rc == 0) nlfd_note(tg_of(e), e->nl_newfd), fdfilt_add(e, e->nl_newfd, 1);
    lr_regs_t o = e->pre_regs;
    lr_setregs(e->pid, &o);
    post_mask_off(e);
    return;
  }
  if (kind == 6) { /* 后面补的那一条装完了（装没装上都一样）：signalfd4 的出口原样还回去（pc 已经在 svc 后面、返回值是那个 fd） */
    if (rc == 0) fdfilt_add(e, (int)lr_ret(&e->pre_regs), 0); /* 这条线程身上有了（同一个号不再装第二层） */
    lr_regs_t o = e->pre_regs;
    lr_setregs(e->pid, &o);
    post_mask_off(e);
    return;
  }
  if (kind == 1 || kind == 3) {
    if (rc == 0) *(kind == 1 ? &e->pidfilt : &e->netfilt) = 1;
    else e->pid_traceall = e->trace_all = 1;
  } else if (kind == 5) { /* 严格模式装上了：原来那一条（seccomp / prctl 进严格模式）就当成了 —— 回 0、不再重来 */
    if (rc == 0) e->sec_strict = 2; /* 2：我们替它装的（停下来的不许的我们 SIGKILL）；1：宿主内核自己的 */
    lr_regs_t o = e->pre_regs;
    lr_set_ret(&o, rc == 0 ? 0 : rc);
    lr_setregs(e->pid, &o);
    return;
  } else if (kind == 4) { /* 替它绑上了：记表（客体眼里的端口就是宿主那个号）。没绑上的也不再替它绑（内核自己挑） */
    lr_psock_t *p = lr_net_sock_by_ino(e->nb_ino);
    if (p && rc == 0) {
      lr_netns_port_add(p->ns, p->proto, 0, e->nb_hport, p->ino);
      p->any = e->nb_any;
    }
    if (p) p->bound = 1;
  }
  lr_regs_t o = e->pre_regs;
  lr_set_syscall(&o, lr_syscall(&e->pre_regs)); /* x86_64：rax 要是号（入口那一停它是 -ENOSYS） */
  lr_syscall_rewind(&o);
  lr_setregs(e->pid, &o);
}

/* ── 网络命名空间（规矩在 creds.c 的 lr_netns_*、socket 的账在 netns.c）──────────────────────────
   归别的网络命名空间的 socket（netns.c 照 inode 记；最初那个的不记、照旧交给内核）：
   · bind：宿主上挑一个空着的端口（127.0.0.1 / ::1；v6 的「任意」照「任意」），地址换成它；出口成了记表（客体的端口 → 宿主的）。
   · 没绑过的 connect / 发数据报 / listen：先替它绑一下（前面插一条 bind，prelude 4）—— 内核自己挑的临时端口我们不知道是几号，
     报回来的地址、往回发的就对不上。
   · connect / sendto / sendmsg / sendmmsg 的目标照表换（lo 没起来、不是本机的 ENETUNREACH；没人的 TCP ECONNREFUSED、数据报发进 tracer 的黑洞）。
   · getsockname / getpeername / accept / recvfrom / recvmsg / recvmmsg 报回来的宿主端口换回客体的；绑了「任意」的报「任意」。
   · 抽象 Unix 名字前面垫上那个命名空间的号（两边同名的是两个）；报回来的去掉。
   · 网卡的 ioctl（SIOCGIF* / SIOCSIFFLAGS / SIOCGIFCONF）当场答：只有 lo。 */
enum { NOP_SOCKET = 1, NOP_BIND, NOP_CONNECT, NOP_NAME, NOP_ACCEPT, NOP_RECVMMSG };

static int sa_is_inet(const unsigned char *sa, unsigned len) {
  const int f = sa[0] | sa[1] << 8;
  return (f == AF_INET && len >= 16) || (f == AF_INET6 && len >= 24);
}

/* 替它绑一下（prelude 4）：本机地址（v4 的 127.0.0.1；v6 的 ::1、目标是 v4 映射地址的 ::ffff:127.0.0.1；listen 的报「任意」）、宿主上挑好的端口。
   回 1 = 前面插了一条（这一停就到这儿）；0 = 没插（挑不出端口、要不到 scratch —— 不再替它绑，内核自己挑） */
static int net_autobind(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, lr_psock_t *p, int fd, const unsigned char *dest, unsigned dlen, int any) {
  unsigned char sa[28];
  memset(sa, 0, sizeof sa);
  unsigned len;
  if (p->domain == AF_INET) {
    sa[0] = AF_INET, sa[4] = 127, sa[7] = 1;
    len = 16;
  } else {
    sa[0] = AF_INET6;
    len = 28;
    if (dest && lr_netns_sa_v4(dest, dlen)) sa[18] = sa[19] = 0xff, sa[20] = 127, sa[23] = 1;
    else if (any != 1) sa[23] = 1; /* 2：发数据报自动绑的 —— 宿主上照本机绑，只是报「任意」 */
  }
  const unsigned short h = lr_net_pick_port(p->proto, sa, len, 0);
  unsigned long a = 0;
  if (h) {
    lr_netns_sa_set_port(sa, h);
    a = lr_tracee_scratch_put(e, sa, len);
  }
  if (!a) {
    p->bound = 1;
    return 0;
  }
  e->nb_fd = fd, e->nb_addr = a, e->nb_len = len, e->nb_ino = p->ino, e->nb_hport = h, e->nb_any = any;
  return start_prelude(t, e, r, 4);
}

/* 客体那个 socket 的 SO_REUSEADDR(1) / SO_REUSEPORT(2)、v6 的收不收 v4：pidfd_getfd 拿一份问宿主。拿不到（内核 5.6 以前）：都当没设、v6 双栈 */
static void net_sockopts(lr_tracee_t *e, int fd, int *reuse, int *dual) {
  *reuse = 0, *dual = 1;
  if (!lr_nl_ok()) return;
  const int pfd = (int)syscall(434 /* pidfd_open */, tg_of(e), 0);
  if (pfd < 0) return;
  const int h = (int)syscall(438 /* pidfd_getfd */, pfd, fd, 0);
  close(pfd);
  if (h < 0) return;
  int v = 0;
  socklen_t l = sizeof v;
  if (getsockopt(h, SOL_SOCKET, SO_REUSEADDR, &v, &l) == 0 && v) *reuse |= 1;
  l = sizeof v, v = 0;
  if (getsockopt(h, SOL_SOCKET, SO_REUSEPORT, &v, &l) == 0 && v) *reuse |= 2;
  l = sizeof v, v = 0;
  if (getsockopt(h, IPPROTO_IPV6, IPV6_V6ONLY, &v, &l) == 0 && v) *dual = 0;
  close(h);
}
/* accept 出来的那一个的本地地址（客体眼里的）：对面连的是哪个就是哪个。拿不到描述符的不算 */
static void net_accept_loc(lr_tracee_t *e, lr_psock_t *p, int fd) {
  if (!lr_nl_ok()) return;
  const int pfd = (int)syscall(434 /* pidfd_open */, tg_of(e), 0);
  if (pfd < 0) return;
  const int h = (int)syscall(438 /* pidfd_getfd */, pfd, fd, 0);
  close(pfd);
  if (h < 0) return;
  unsigned char sa[LR_NET_SA_MAX], pa[LR_NET_SA_MAX];
  socklen_t sl = sizeof sa, pl = sizeof pa;
  memset(sa, 0, sizeof sa), memset(pa, 0, sizeof pa);
  if (getsockname(h, (struct sockaddr *)sa, &sl) == 0 && getpeername(h, (struct sockaddr *)pa, &pl) == 0 && sl <= sizeof p->loc && sa_is_inet(sa, sl)) {
    const uint16_t peer = lr_netns_sa_port(pa);
    lr_netns_sa_back(p->ns, p->proto, sa, sl);
    lr_netns_local_fix(p->ns, p->proto, sa, sl, peer);
    memcpy(p->loc, sa, sl);
    p->locl = (unsigned char)sl;
  }
  close(h);
}

/* 往外的目标（客体内存 addr 起 len 字节）照表换：换好的那份写进 scratch、*na / *nl 是它。
   回 0 = 不用动，1 = 换了，2 = 前面插了一条 bind（这一停就到这儿），负数 = -errno。*gp / *hole：客体要的端口、是不是发进了黑洞 */
static int net_dest(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, lr_psock_t *p, int fd, unsigned long addr, unsigned long len, int udp_only,
                    unsigned long *na, unsigned long *nl, unsigned short *gp, int *hole) {
  unsigned char sa[LR_NET_SA_MAX];
  *hole = 0;
  if (!addr || len < 2 || len > 128 || lr_read_mem(e->pid, addr, sa, len) != 0) return 0;
  unsigned l = (unsigned)len;
  if (p->domain == AF_UNIX) {
    lr_net_abs_in(p->ns, sa, &l);
    if (l == len) return 0;
  } else {
    if (!sa_is_inet(sa, l) || (udp_only && p->proto != LR_NP_UDP)) return 0;
    uint16_t g = 0;
    int sfam = 0;
    uint8_t src[16];
    long dr = lr_netns_dest_src6(p->ns, p->proto, sa, l, &g, &sfam, src);
    if (dr < 0) return (int)dr;
    e->net_src_fam = sfam;
    memcpy(e->net_src6, src, 16);
    e->net_src = sfam == 4 ? ((uint32_t)src[0] << 24 | (uint32_t)src[1] << 16 | (uint32_t)src[2] << 8 | src[3]) : 0;
    if (p->bound && dr == 0) lr_netns_port_src6(p->ino, sfam, src, 0);
    if (!p->bound) {
      unsigned char o[LR_NET_SA_MAX];
      if (lr_read_mem(e->pid, addr, o, len) == 0 && net_autobind(t, e, r, p, fd, o, l, udp_only ? 2 : 0)) return 2; /* sendto 自动绑的报「任意」 */
    }
    if (dr > 0) {
      const unsigned short h = lr_net_hole_of(lr_netns_sa_v4(sa, l), (int)dr);
      if (!h) return -ENETUNREACH;
      lr_netns_sa_set_port(sa, h);
      *hole = 1;
    }
    *gp = g;
  }
  unsigned long a = lr_tracee_scratch_put(e, sa, l);
  if (!a) return 0;
  *na = a;
  *nl = l;
  return 1;
}

/* 报地址的那几条：内核会写在哪、容量多少（入口记）。回 1 = 要出口 */
static int net_stash(lr_tracee_t *e, lr_psock_t *p, unsigned long buf, unsigned long lenp, int local, int op) {
  uint32_t cap = 0;
  e->net_buf = e->net_lenp = 0;
  e->net_cap = 0;
  if (buf && lenp && lr_read_mem(e->pid, lenp, &cap, sizeof cap) == 0) {
    e->net_buf = buf;
    e->net_lenp = lenp;
    e->net_cap = cap;
  }
  if (!e->net_buf && op != NOP_ACCEPT) return 0;
  e->net_op = op, e->net_ino = p->ino, e->net_local = local;
  return 1;
}
/* 内核写回来的一个地址：宿主端口换回客体的（绑了「任意」、还没连的报「任意」；连到黑洞的报客体要的那个端口）、抽象名字的前缀去掉 */
static void net_name_out(lr_tracee_t *e, const lr_psock_t *p, unsigned long buf, unsigned long lenp, unsigned cap, int local) {
  uint32_t got;
  if (!buf || !lenp || lr_read_mem(e->pid, lenp, &got, sizeof got) != 0) return;
  const unsigned n = got < cap ? got : cap;
  unsigned char sa[LR_NET_SA_MAX];
  if (n < 2 || n > 128 || lr_read_mem(e->pid, buf, sa, n) != 0) return;
  const int fam = sa[0] | sa[1] << 8;
  if (fam == AF_UNIX) {
    unsigned l = got;
    if (n != got || !lr_net_abs_out(sa, &l)) return; /* 截断了的：认不全，不动 */
    lr_write_mem(e->pid, buf, sa, l < cap ? l : cap);
    uint32_t nl = l;
    lr_write_mem(e->pid, lenp, &nl, sizeof nl);
    return;
  }
  if (!sa_is_inet(sa, n)) return;
  lr_netns_sa_back(p->ns, p->proto, sa, n);
  const unsigned short pp = lr_netns_sa_port(sa);
  if (local != 1 && p->gpeer && lr_net_is_hole(pp)) lr_netns_sa_set_port(sa, p->gpeer);
  if (local == 1 && p->any) memset(sa + (fam == AF_INET ? 4 : 8), 0, fam == AF_INET ? 4 : 16);
  if (local == 1 && p->locl && p->locl == n) memcpy(sa, p->loc, n); /* accept 出来的：对面连的那个地址 */
  if (local == 2) { /* getpeername：客体 connect 给的那个（「任意」上听的宿主上是 127.0.0.1） */
    unsigned char d[LR_NET_SA_MAX];
    const size_t dl = lr_netns_dst_key(p->ino, d, sizeof d);
    if (dl == n) memcpy(sa, d, n);
  }
  lr_write_mem(e->pid, buf, sa, n);
}

/* ── /proc/net/{tcp,tcp6,udp,udp6,unix}──────────────────────
   安卓 10 起 App 读不了宿主的 /proc/net（SELinux：EACCES）；读得了也是整台机器的。照内核的样子现拼：who 那个进程所在的网络命名空间里、
   我们跟着的进程开着的 socket（/proc/<号>/fd 里的 socket:[inode]，按 inode 去重），pidfd_getfd 拿一份问宿主：地址（归别的网络命名空间的照
   getsockname 出口那一套换回客体眼里的）、TCP 的状态（TCP_INFO）、收 / 发队列（SIOCINQ / SIOCOUTQ；监听着的收队列是等着 accept 的个数）、
   Unix 的路径（宿主路径换回 guest 的、抽象名字去掉命名空间的前缀）、监听着没有、连上没有。排版宿主中立共用（creds.c 的 lr_procnet_text）。
   uid 那一列：内核记的是建它那一刻的 fsuid，这里用拿着它的那个进程现在的假 fsuid（事后换了身份的会不一样）；对面的 FIN 到了、还没读到头的
   （CLOSE_WAIT / LAST_ACK / CLOSING）收队列照内核多算 1（FIN 占一个序号，SIOCINQ 不算它 —— 已经读到头了的内核报 0，这里分不出来）。
   宿主没有 pidfd_getfd（内核 5.6 以前、或者 App 的 seccomp 不放）：只有表头 */
/* Unix 的地址 → 客体眼里的名字（写进 out，108 个字节；回几个字节，抽象名字 out[0] == 0）：宿主路径换回 guest 的、抽象名字去掉命名空间的前缀 */
static int unix_guest_name(lr_tracer_t *t, lr_tracee_t *rd, const lr_psock_t *ps, unsigned char *sa, socklen_t sl, char out[108]) {
  unsigned ul = sl;
  if (sa[LR_SUN_OFF] == 0) { /* 抽象名字：命名空间的前缀去掉 */
    if (ps) lr_net_abs_out(sa, &ul);
    const int n = (int)(ul - LR_SUN_OFF) < 108 ? (int)(ul - LR_SUN_OFF) : 108;
    memcpy(out, sa + LR_SUN_OFF, (size_t)n);
    return n;
  }
  int n = lr_unixsock_format_guest_path(t->tmp_dir, view_of(t, rd), sa, (size_t)sl, out, 108);
  return n < 0 ? 0 : n;
}
/* pname / pnlen（可以是 NULL）：Unix 的连上了的话对面的名字（配对用） */
static int procnet_fill(lr_tracer_t *t, lr_tracee_t *rd, const lr_tracee_t *x, const lr_psock_t *ps, int fd, lr_pnent_t *en, char *pname, int *pnlen) {
  int dom = 0, type = 0;
  socklen_t l = sizeof dom;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &l) != 0) return 0;
  l = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &l) != 0) return 0;
  if (dom != AF_INET && dom != AF_INET6 && dom != AF_UNIX) return 0;
  en->family = dom == AF_INET ? LR_PN_AF_INET : dom == AF_INET6 ? LR_PN_AF_INET6 : LR_PN_AF_UNIX;
  en->type = type;
  en->uid = lr_creds_show(&rd->cred, LR_ID_UID, x->cred.uid.fs);
  unsigned char sa[LR_NET_SA_MAX], ra[LR_NET_SA_MAX];
  socklen_t sl = sizeof sa, rl = sizeof ra;
  memset(sa, 0, sizeof sa), memset(ra, 0, sizeof ra);
  const int named = getsockname(fd, (struct sockaddr *)sa, &sl) == 0;
  const int conn = getpeername(fd, (struct sockaddr *)ra, &rl) == 0;
  if (dom == AF_UNIX) {
    int acc = 0;
    l = sizeof acc;
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &l) != 0) acc = 0;
    en->state = acc ? 10 : conn ? 1 : 7;
    { /* 收着没读的、发出去还占着的（SOCK_DIAG 的 RQLEN）；监听着的：backlog（等着的个数平台配对的时候数） */
      int q = 0;
      if (!acc && ioctl(fd, 0x541B /* SIOCINQ */, &q) == 0 && q > 0) en->rxq = (uint32_t)q;
      q = 0;
      if (!acc && ioctl(fd, 0x5411 /* SIOCOUTQ */, &q) == 0 && q > 0) en->txq = (uint32_t)q;
    }
    if (conn && pname && rl > LR_SUN_OFF) *pnlen = unix_guest_name(t, rd, ps, ra, rl, pname); /* 对面的名字：配对用 */
    if (!named || sl <= LR_SUN_OFF) return 1;
    en->ulen = unix_guest_name(t, rd, ps, sa, sl, en->upath);
    return 1;
  }
  if (!named) return 0;
  const int proto = type == SOCK_STREAM ? LR_NP_TCP : LR_NP_UDP;
  if (ps) {
    const uint16_t hpeer = conn ? lr_netns_sa_port(ra) : 0;
    lr_netns_sa_back(ps->ns, proto, sa, sl);
    if (ps->any) memset(sa + (dom == AF_INET ? 4 : 8), 0, dom == AF_INET ? 4 : 16);
    else if (hpeer) lr_netns_local_fix(ps->ns, proto, sa, sl, hpeer); /* 接进来的：对面连的那个地址 */
    if (conn) {
      lr_netns_sa_back(ps->ns, proto, ra, rl);
      const unsigned short pp = lr_netns_sa_port(ra);
      if (ps->gpeer && lr_net_is_hole(pp)) lr_netns_sa_set_port(ra, ps->gpeer);
      unsigned char d[LR_NET_SA_MAX];
      if (lr_netns_dst_key(ps->ino, d, sizeof d) == rl) memcpy(ra, d, rl); /* 连出去的：客体连的那个 */
    }
  }
  const size_t off = dom == AF_INET ? 4 : 8, al = dom == AF_INET ? 4 : 16;
  memcpy(en->laddr, sa + off, al);
  en->lport = lr_netns_sa_port(sa);
  if (conn) {
    memcpy(en->raddr, ra + off, al);
    en->rport = lr_netns_sa_port(ra);
  }
  int q = 0;
  if (type == SOCK_STREAM) {
    /* struct tcp_info 照 uapi 的偏移读（libc 那份老、没有 tcpi_bytes_acked）：0 状态、24 unacked、28 sacked、120 bytes_acked */
    uint8_t ti[256];
    memset(ti, 0, sizeof ti);
    l = sizeof ti;
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, ti, &l) != 0) return 0;
    en->state = ti[0];
    uint32_t un = 0, sk = 0;
    memcpy(&un, ti + 24, 4), memcpy(&sk, ti + 28, 4);
    if (l >= 128) memcpy(&en->acked, ti + 120, 8);
    if (en->state == 10) {
      en->rxq = un, en->backlog = sk; /* 监听着的：等着 accept 的个数、backlog（tcp_get_info） */
    } else {
      if (ioctl(fd, 0x541B /* SIOCINQ */, &q) == 0 && q > 0) en->rxq = (uint32_t)q;
      if (en->state == 8 || en->state == 9 || en->state == 11) {
        /* 对面的 FIN 到了：还没读到头的话 FIN 占一个序号、收队列多算 1；读到头了的那个 FIN 的 skb 已经放了 —— 收缓冲占的内存是 0（SO_MEMINFO 的第一格：原来一律多算 1）。问不到的照旧多算 */
        uint32_t mi[9];
        socklen_t ml = sizeof mi;
        memset(mi, 0, sizeof mi);
        if (q > 0 || getsockopt(fd, SOL_SOCKET, 55 /* SO_MEMINFO */, mi, &ml) != 0 || mi[0] > 0) en->rxq++;
      }
      q = 0;
      if (ioctl(fd, 0x5411 /* SIOCOUTQ */, &q) == 0 && q > 0) en->txq = (uint32_t)q;
    }
    en->shut = en->state == 4 || en->state == 5 ? 2 : en->state == 8 ? 1 : en->state == 9 || en->state == 11 ? 3 : 0;
    return 1;
  }
  if (type != SOCK_DGRAM) return 0;
  en->state = conn ? 1 : 7;
  if (ioctl(fd, 0x5411 /* SIOCOUTQ */, &q) == 0 && q > 0) en->txq = (uint32_t)q;
  q = 0;
  if (ioctl(fd, 0x541B /* SIOCINQ */, &q) == 0 && q > 0) en->rxq = (uint32_t)q;
  return 1;
}
static int tw_held(uint16_t hport) { return lr_net_port_alive(LR_NP_TCP, hport, 0); } /* 不带 SO_REUSEADDR 试绑：TIME_WAIT 算占着 */
/* 这个命名空间里我们跟着的那几个 socket（/proc/net 和 SOCK_DIAG 同一份）。malloc 的，*nout 是几行 */
static lr_pnent_t *procnet_rows(lr_tracer_t *t, lr_tracee_t *rd, const lr_tracee_t *who, size_t *nout) {
  const lr_nsobj_t *ns = who->netns;
  lr_pnent_t *v = NULL;
  lr_pnpeer_t *peer = NULL;
  pid_t *holder = NULL; /* 每一个是从哪个进程那儿看见的：号最小的那个（多半是建它的 —— fork 出来的孩子也拿着同一个） */
  size_t n = 0, cap = 0;
  const int can = lr_nl_ok();
  for (lr_tracee_t *x = t->tracees.head; x && can; x = x->next) {
    if (x->exited || syscall(SYS_tgkill, x->pid, x->pid, 0) != 0) continue; /* 进程一个看一回（线程共用描述符表） */
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/fd", (int)x->pid);
    DIR *d = opendir(p);
    if (!d) continue;
    int pfd = -1;
    struct dirent *de;
    while ((de = readdir(d))) {
      if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
      char q[320], lk[64];
      snprintf(q, sizeof q, "/proc/%d/fd/%s", (int)x->pid, de->d_name);
      const ssize_t k = readlink(q, lk, sizeof lk - 1);
      unsigned long ino;
      if (k <= 0) continue;
      lk[k] = 0;
      if (sscanf(lk, "socket:[%lu]", &ino) != 1) continue;
      size_t seen = n;
      for (size_t i = 0; i < n && seen == n; i++)
        if (v[i].ino == ino) seen = i;
      if (seen < n) {
        if (x->pid < holder[seen]) holder[seen] = x->pid, v[seen].uid = lr_creds_show(&rd->cred, LR_ID_UID, x->cred.uid.fs);
        continue;
      }
      const lr_psock_t *ps = lr_net_sock_by_ino(ino);
      if ((ps ? ps->ns : NULL) != ns) continue;
      if (pfd < 0 && (pfd = (int)syscall(434 /* pidfd_open */, x->pid, 0)) < 0) break;
      const int hfd = (int)syscall(438 /* pidfd_getfd */, pfd, atoi(de->d_name), 0);
      if (hfd < 0) continue;
      if (n == cap) {
        const size_t nc = cap ? cap * 2 : 16;
        lr_pnent_t *nv = realloc(v, (nc + nc / 2) * sizeof *v); /* 多留一半：还没 accept 的、TIME_WAIT 的补在后面 */
        if (nv) v = nv;
        pid_t *nh = nv ? realloc(holder, nc * sizeof *holder) : NULL;
        if (nh) holder = nh;
        lr_pnpeer_t *np = nh ? realloc(peer, nc * sizeof *peer) : NULL;
        if (np) peer = np;
        if (!nv || !nh || !np) {
          close(hfd);
          break;
        }
        cap = nc;
      }
      memset(&v[n], 0, sizeof v[n]);
      peer[n].len = 0;
      if (procnet_fill(t, rd, x, ps, hfd, &v[n], peer[n].name, &peer[n].len)) holder[n] = x->pid, v[n++].ino = ino;
      close(hfd);
    }
    closedir(d);
    if (pfd >= 0) close(pfd);
  }
  for (size_t i = 0; i < n; i++)
    if (v[i].family == LR_PN_AF_UNIX && v[i].state == 10) v[i].backlog = backlog_of(v[i].ino);
  if (n) lr_procnet_unix_pair(v, peer, n);
  if (cap) n = lr_procnet_unaccepted(v, n, cap + cap / 2);
  if (cap && ns) n += lr_netns_lingering(ns, v, n, v + n, cap + cap / 2 - n, tw_held, 1); /* TIME_WAIT（别的网络命名空间里才有端口表） */
  free(holder);
  free(peer);
  *nout = n;
  return v;
}
static char *procnet_text(lr_tracer_t *t, lr_tracee_t *rd, const lr_tracee_t *who, int which) {
  static int v6 = -1; /* 宿主有没有 IPv6：没有的话内核那边根本没有 tcp6 / udp6 这两个文件（交给宿主 —— ENOENT） */
  if (v6 < 0) {
    const int s6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    v6 = s6 >= 0;
    if (s6 >= 0) close(s6);
  }
  if (!v6 && (which == LR_PN_TCP6 || which == LR_PN_UDP6)) return NULL;
  size_t n = 0;
  lr_pnent_t *v = procnet_rows(t, rd, who, &n);
  char *txt = lr_procnet_text(which, v, n);
  free(v);
  return txt;
}

/* 网卡的 ioctl（只有 lo；creds.c 的 lr_netif_*）。不认识的回 1（交给内核） */
static long net_ifioctl(lr_tracee_t *e, lr_psock_t *p, unsigned long req, unsigned long arg) {
  lr_netif_t ifs[LR_NETIF_MAX];
  const int n = lr_netns_ifs(p->ns, ifs, LR_NETIF_MAX);
  if (req == 0x8912) { /* SIOCGIFCONF：struct ifconf（长度、指针） */
    unsigned char c[16];
    if (lr_read_mem(e->pid, arg, c, sizeof c) != 0) return -EFAULT;
    int32_t len;
    uint64_t ptr;
    memcpy(&len, c, 4);
    memcpy(&ptr, c + 8, 8);
    if (!ptr) {
      len = lr_netif_conf(ifs, n, NULL, 0);
    } else {
      unsigned char tmp[80];
      const int w = lr_netif_conf(ifs, n, tmp, len < 0 ? 0 : len > (int)sizeof tmp ? (int)sizeof tmp : len);
      if (w && lr_write_mem(e->pid, (unsigned long)ptr, tmp, (size_t)w) != 0) return -EFAULT;
      len = w;
    }
    return lr_write_mem(e->pid, arg, &len, 4) == 0 ? 0 : -EFAULT;
  }
  unsigned char b[40];
  if (lr_read_mem(e->pid, arg, b, sizeof b) != 0) return -EFAULT;
  if (LR_NETIF_SET_REQ(req)) { /* SIOCSIFFLAGS / NAME / MTU / HWADDR / ADDR / NETMASK / BRDADDR */
    const long rc = lr_netns_setif(p->ns, &e->cred, req, b);
    lr_rtnl_deliver(); /* 改了的事件 */
    return rc;
  }
  const long rc = lr_netif_ioctl(ifs, n, req, b);
  if (rc) return rc;
  return lr_write_mem(e->pid, arg, b, sizeof b) == 0 ? 0 : -EFAULT;
}

/* 入口。回 -1 = 前面插了一条（这一停就到这儿）、1 = 要出口、0 = 不用。当场答了的 noop 进 *pending */
static int net_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *pending) {
  e->net_op = 0;
  switch (nr) {
    case __NR_socket: {
      const int dom = (int)lr_arg(r, 0);
      if (!e->netns || (dom != AF_UNIX && dom != AF_INET && dom != AF_INET6)) return 0;
      e->net_op = NOP_SOCKET, e->net_dom = dom, e->net_type = (int)lr_arg(r, 1);
      return 1;
    }
    case __NR_listen: {
      const int fd = (int)lr_arg(r, 0);
      lr_psock_t *p = lr_net_sock(e->pid, fd);
      if (p && p->domain != AF_UNIX && !p->bound && net_autobind(t, e, r, p, fd, NULL, 0, 1)) return -1;
      return 0;
    }
    case __NR_bind: {
      const int fd = (int)lr_arg(r, 0);
      lr_psock_t *p = lr_net_sock(e->pid, fd);
      if (!p) return 0;
      unsigned char sa[LR_NET_SA_MAX];
      const unsigned long len = lr_arg(r, 2);
      if (len < 2 || len > 128 || lr_read_mem(e->pid, lr_arg(r, 1), sa, len) != 0) return 0;
      unsigned l = (unsigned)len;
      if (p->domain == AF_UNIX) { /* 抽象名字：垫上前缀 */
        lr_net_abs_in(p->ns, sa, &l);
        unsigned long a = l != len ? lr_tracee_scratch_put(e, sa, l) : 0;
        if (a) lr_set_arg(r, 1, a), lr_set_arg(r, 2, l);
        return 0;
      }
      if (!sa_is_inet(sa, l) || p->bound) return 0; /* 绑过了的：宿主上那一个也绑着，内核给 EINVAL */
      uint16_t gp = lr_netns_sa_port(sa);
      int any = 0, reuse, dual;
      uint16_t share = 0;
      net_sockopts(e, fd, &reuse, &dual);
      memcpy(e->net_gsa, sa, l < sizeof e->net_gsa ? l : sizeof e->net_gsa);
      e->net_gsal = l < sizeof e->net_gsa ? l : (unsigned)sizeof e->net_gsa;
      unsigned char sa0[LR_NET_SA_MAX];
      memcpy(sa0, sa, l);
      long rc = lr_netns_bind_prep_r(p->ns, p->proto, sa, l, dual, reuse, e->cred.uid.fs, &gp, &any, &share);
      /* 冲突了：表里那几个宿主上是不是早没人了（socket 关了、账还没收）—— 没人了的划掉再判一次 */
      for (int k = 0, h0; rc == -EADDRINUSE && k < 64 && gp && (h0 = lr_netns_port_find(p->ns, p->proto, gp)) && !lr_net_port_alive(p->proto, (unsigned short)h0, reuse & 1); k++) {
        lr_netns_port_drop(p->ns, p->proto, gp);
        memcpy(sa, sa0, l);
        rc = lr_netns_bind_prep_r(p->ns, p->proto, sa, l, dual, reuse, e->cred.uid.fs, &gp, &any, &share);
      }
      if (rc) {
        noop(e->pid, r, rc, pending);
        return 0;
      }
      /* 同一个地址同一个端口能复用的：照那一组的宿主端口绑（宿主内核判 SO_REUSEADDR 的 listen 冲突、SO_REUSEPORT 的分流） */
      const unsigned short h = share ? share : lr_net_pick_port(p->proto, sa, l, gp);
      if (!h) {
        noop(e->pid, r, -EADDRINUSE, pending);
        return 0;
      }
      lr_netns_sa_set_port(sa, h);
      unsigned long a = lr_tracee_scratch_put(e, sa, l);
      if (!a) return 0;
      lr_set_arg(r, 1, a);
      e->net_op = NOP_BIND, e->net_ino = p->ino, e->net_gport = gp, e->net_hport = h, e->net_any = any;
      e->net_reuse = reuse, e->net_dual = dual, e->net_uid = e->cred.uid.fs;
      return 1;
    }
    case __NR_connect:
    case __NR_sendto: {
      const int fd = (int)lr_arg(r, 0);
      const int ai = nr == __NR_connect ? 1 : 4;
      if (!lr_arg(r, ai)) return 0;
      lr_psock_t *p = lr_net_sock(e->pid, fd);
      if (!p) return 0;
      unsigned long na = 0, nl = 0;
      unsigned short gp = 0;
      int hole = 0;
      e->net_dst_addr = lr_arg(r, ai);
      const int dr = net_dest(t, e, r, p, fd, lr_arg(r, ai), lr_arg(r, ai + 1), nr == __NR_sendto, &na, &nl, &gp, &hole);
      if (dr == 2) return -1;
      if (dr < 0) {
        noop(e->pid, r, dr, pending);
        return 0;
      }
      if (dr == 1) lr_set_arg(r, ai, na), lr_set_arg(r, ai + 1, nl);
      if (nr == __NR_connect && p->domain != AF_UNIX && dr == 1) {
        e->net_op = NOP_CONNECT, e->net_ino = p->ino, e->net_gport = gp, e->net_hole = hole;
        const unsigned long gl = lr_arg(r, ai + 1) < sizeof e->net_gsa ? lr_arg(r, ai + 1) : sizeof e->net_gsa;
        e->net_gsal = 0;
        if (e->net_dst_addr && lr_read_mem(e->pid, e->net_dst_addr, e->net_gsa, gl) == 0) e->net_gsal = (unsigned)gl; /* 客体给的那个（换之前的） */
        return 1;
      }
      return 0;
    }
    case __NR_sendmsg:
    case __NR_sendmmsg: { /* 名字在 xlate_msg_name 里换；这里只管「没绑过的先替它绑」 */
      const int fd = (int)lr_arg(r, 0);
      lr_psock_t *p = lr_net_sock(e->pid, fd);
      unsigned char mh[LR_MSGHDR_SIZE];
      if (!p || p->bound || p->domain == AF_UNIX || p->proto != LR_NP_UDP || !lr_arg(r, 1) || lr_read_mem(e->pid, lr_arg(r, 1), mh, sizeof mh) != 0) return 0;
      unsigned long name;
      uint32_t namelen;
      memcpy(&name, mh, sizeof name);
      memcpy(&namelen, mh + 8, sizeof namelen);
      unsigned char sa[LR_NET_SA_MAX];
      if (!name || namelen < 2 || namelen > 128 || lr_read_mem(e->pid, name, sa, namelen) != 0 || !sa_is_inet(sa, namelen)) return 0;
      unsigned char d[LR_NET_SA_MAX];
      memcpy(d, sa, namelen);
      uint16_t g = 0;
      if (lr_netns_dest(p->ns, p->proto, d, namelen, &g) < 0) return 0; /* 发不出去：错在 xlate_msg_name 里给 */
      return net_autobind(t, e, r, p, fd, sa, namelen, 2) ? -1 : 0;
    }
    case __NR_getsockname:
    case __NR_getpeername: {
      lr_psock_t *p = lr_net_sock(e->pid, (int)lr_arg(r, 0));
      return p ? net_stash(e, p, lr_arg(r, 1), lr_arg(r, 2), nr == __NR_getsockname ? 1 : 2, NOP_NAME) : 0; /* 2：getpeername */
    }
#ifdef __NR_accept
    case __NR_accept:
#endif
    case __NR_accept4: {
      lr_psock_t *p = lr_net_sock(e->pid, (int)lr_arg(r, 0));
      return p ? net_stash(e, p, lr_arg(r, 1), lr_arg(r, 2), 0, NOP_ACCEPT) : 0;
    }
    case __NR_recvfrom: {
      lr_psock_t *p = lr_arg(r, 4) ? lr_net_sock(e->pid, (int)lr_arg(r, 0)) : NULL;
      return p ? net_stash(e, p, lr_arg(r, 4), lr_arg(r, 5), 0, NOP_NAME) : 0;
    }
    case __NR_recvmsg: {
      lr_psock_t *p = lr_net_sock(e->pid, (int)lr_arg(r, 0));
      unsigned char mh[LR_MSGHDR_SIZE];
      if (!p || !lr_arg(r, 1) || lr_read_mem(e->pid, lr_arg(r, 1), mh, sizeof mh) != 0) return 0;
      unsigned long name;
      memcpy(&name, mh, sizeof name);
      return name ? net_stash(e, p, name, lr_arg(r, 1) + 8, 0, NOP_NAME) : 0;
    }
    case __NR_recvmmsg: {
      lr_psock_t *p = lr_net_sock(e->pid, (int)lr_arg(r, 0));
      unsigned long vec = lr_arg(r, 1), n = (unsigned int)lr_arg(r, 2);
      if (!p || !vec || !n) return 0;
      if (n > LR_MMSG_MAX) n = LR_MMSG_MAX;
      unsigned char *buf = malloc(n * LR_MMSGHDR_SIZE);
      unsigned *cap = calloc(n, sizeof *cap);
      if (!buf || !cap || lr_read_mem(e->pid, vec, buf, n * LR_MMSGHDR_SIZE) != 0) {
        free(buf);
        free(cap);
        return 0;
      }
      for (unsigned long i = 0; i < n; i++) {
        uint32_t nl;
        memcpy(&nl, buf + i * LR_MMSGHDR_SIZE + 8, sizeof nl);
        cap[i] = nl;
      }
      free(buf);
      free(e->net_caps);
      e->net_caps = cap, e->net_vec = vec, e->net_n = (unsigned)n;
      e->net_op = NOP_RECVMMSG, e->net_ino = p->ino;
      return 1;
    }
    case __NR_ioctl: {
      const unsigned long req = lr_arg(r, 1) & 0xffffffffu;
      if ((req & 0xffffff00u) != 0x8900) return 0;
      lr_psock_t *p = lr_net_sock(e->pid, (int)lr_arg(r, 0));
      if (!p) return 0;
      const long rc = net_ifioctl(e, p, req, lr_arg(r, 2));
      if (rc != 1) noop(e->pid, r, rc, pending);
      return 0;
    }
  }
  return 0;
}

/* 一个 socket（宿主上的 inode）在哪个 tracee 手里：拿一份它的描述符（pidfd_getfd；拿不到 -1） */
static int sock_dup_by_ino(lr_tracer_t *t, unsigned long ino) {
  for (lr_tracee_t *x = t ? t->tracees.head : NULL; x; x = x->next) {
    if (x->exited) continue;
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/fd", (int)x->pid);
    DIR *d = opendir(p);
    if (!d) continue;
    struct dirent *de;
    int got = -1;
    while (got < 0 && (de = readdir(d))) {
      if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
      char q[320], lk[64];
      snprintf(q, sizeof q, "/proc/%d/fd/%s", (int)x->pid, de->d_name);
      const ssize_t k = readlink(q, lk, sizeof lk - 1);
      unsigned long i;
      if (k <= 0) continue;
      lk[k] = 0;
      if (sscanf(lk, "socket:[%lu]", &i) != 1 || i != ino) continue;
      const int pfd = (int)syscall(434 /* pidfd_open */, x->pid, 0);
      if (pfd >= 0) got = (int)syscall(438 /* pidfd_getfd */, pfd, atoi(de->d_name), 0), close(pfd);
    }
    closedir(d);
    if (got >= 0) return got;
  }
  return -1;
}
/* UDP 这个端口刚有人绑上：这个命名空间里 connect 着它的那几个（当时没人 —— 宿主上连的是「回绝」那个；或者原来那个关了）在宿主上重新 connect
   到新的这个：内核里 connect 的是地址，后来谁绑上了就发给谁、也只收它的。tracer 拿一份那个 socket 的描述符替它 connect（同一个 socket） */
static void net_udp_rebind(lr_tracer_t *t, const lr_nsobj_t *ns, uint16_t gport, unsigned long self) {
  enum { CAP = 64 };
  uintptr_t keys[CAP];
  uint8_t dsa[CAP][28];
  size_t dl[CAP];
  const size_t k = lr_netns_udp_peers(ns, gport, keys, dsa, dl, CAP);
  for (size_t j = 0; j < k; j++) {
    if (keys[j] == self) continue;
    uint8_t d[28];
    memcpy(d, dsa[j], dl[j]);
    uint16_t g = 0;
    if (lr_netns_dest(ns, LR_NP_UDP, d, dl[j], &g) != 0) continue;
    const int h = sock_dup_by_ino(t, (unsigned long)keys[j]);
    if (h < 0) continue;
    if (connect(h, (struct sockaddr *)d, (socklen_t)dl[j]) == 0) {
      lr_psock_t *q = lr_net_sock_by_ino((unsigned long)keys[j]);
      if (q) q->gpeer = 0;
    }
    close(h);
  }
}

/* 出口（rc：这条的返回值；被我们当场答了的是 -1） */
static void net_exit(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  const int op = e->net_op;
  e->net_op = 0;
  lr_psock_t *p = op == NOP_SOCKET ? NULL : lr_net_sock_by_ino(e->net_ino);
  switch (op) {
    case NOP_SOCKET:
      if (rc >= 0) lr_net_sock_add(e->pid, (int)rc, e->netns, e->net_dom, e->net_type, 0);
      break;
    case NOP_BIND:
      if (p && rc == 0) {
        const uint16_t g = lr_netns_port_add_at(p->ns, p->proto, e->net_gport, e->net_hport, p->ino, e->net_gsa, e->net_gsal, e->net_dual, e->net_reuse, e->net_uid);
        p->bound = 1;
        p->any = e->net_any;
        if (p->proto == LR_NP_UDP && g) net_udp_rebind(t, p->ns, g, p->ino);
      }
      break;
    case NOP_CONNECT:
      if (p && (rc == 0 || rc == -EINPROGRESS)) {
        p->any = 0;
        p->gpeer = e->net_hole ? e->net_gport : 0;
        lr_netns_port_src6(p->ino, e->net_src_fam, e->net_src6, 1);
        if (e->net_gsal) lr_netns_port_dst(p->ino, e->net_gsa, e->net_gsal); /* getpeername 报客体连的那个；接进来的那一头的本地地址也看它 */
      }
      break;
    case NOP_NAME:
      if (p && rc >= 0) net_name_out(e, p, e->net_buf, e->net_lenp, e->net_cap, e->net_local);
      break;
    case NOP_ACCEPT:
      if (p && rc >= 0) {
        const lr_psock_t l = *p; /* 下面加一条可能挪了表 */
        if (e->net_buf) net_name_out(e, &l, e->net_buf, e->net_lenp, e->net_cap, 0);
        lr_net_sock_add(e->pid, (int)rc, l.ns, l.domain, l.proto == LR_NP_TCP ? SOCK_STREAM : SOCK_DGRAM, 1);
        lr_psock_t *np = l.domain != AF_UNIX ? lr_net_sock(e->pid, (int)rc) : NULL;
        if (np) net_accept_loc(e, np, (int)rc);
      }
      break;
    case NOP_RECVMMSG:
      for (unsigned i = 0; p && e->net_caps && i < e->net_n && (long)i < rc; i++) {
        unsigned long name, at = e->net_vec + (unsigned long)i * LR_MMSGHDR_SIZE;
        if (e->net_caps[i] && lr_read_mem(e->pid, at, &name, sizeof name) == 0 && name) net_name_out(e, p, name, at + 8, e->net_caps[i], 0);
      }
      free(e->net_caps);
      e->net_caps = NULL;
      break;
  }
}

/* ── rtnetlink（规矩在宿主中立共用的 rtnl.c、那张表在 netns.c）─────────────────────────────────
   别的网络命名空间里的 socket(AF_NETLINK, *, NETLINK_ROUTE)（最初那一个照旧交给宿主内核）：
   · 入口换成 socketpair(AF_UNIX, SOCK_SEQPACKET | 它要的旗, 0, scratch)；出口 tracer 用 pidfd_getfd 拿走第二个、记表，
     接着「后面补一条」close(第二个)（prelude 7；close 不在过滤器里 —— 这一下照纯 ptrace 放，好停在它的出口），
     seccomp 加速下再补一层「这个号上的 sendto / write / writev / setsockopt / getsockopt 才停」的过滤器（prelude 8），最后返回第一个。
   · 发（write / writev / send / sendto / sendmsg / sendmmsg）：入口核地址（不对 EINVAL、发给别人 EPERM / ECONNREFUSED、没号的先挑号），
     出口把 tracer 那一头收到的当场照规矩答、写回去。收、poll、read 宿主原样办；recvfrom / recvmsg 的来源出口改成 { AF_NETLINK, 0, 0 }。
   · bind / connect / getsockname / getpeername / SOL_NETLINK 的选项 / SO_TYPE · SO_PROTOCOL · SO_DOMAIN / 网卡的 ioctl：入口当场答。 */
enum { NL_SOCKET = 1, NL_SEND, NL_RECV };

/* IFLA_NET_NS_PID / IFLA_NET_NS_FD：进程号照发请求的那个所在的 pid 命名空间看；描述符得是 /proc/<pid>/ns/net 的替身 */
typedef struct {
  lr_tracer_t *t;
  lr_tracee_t *e;
} nl_nsctx_t;
static long nl_ns_of(void *ctx, int kind, int32_t v, lr_nsobj_t **out) {
  const nl_nsctx_t *c = ctx;
  *out = NULL;
  if (kind == 0) {
    const pid_t h = c->e->pidns ? lr_pidns_v2h(c->e->pidns, v) : (pid_t)v;
    lr_tracee_t *who = h > 0 ? lr_tracee_find(&c->t->tracees, h) : NULL;
    if (!who) return -ESRCH;
    *out = who->netns ? lr_nsobj_ref(who->netns) : NULL;
    return 0;
  }
  struct stat st;
  if (v < 0 || live_stat(c->e->pid, v, &st) != 0) return -EBADF;
  lr_nsobj_t *o = misc_by_fd(c->e, v);
  if (!o || o->type != LR_NS_NET) return -EINVAL;
  *out = o == g_init_ns[5] ? NULL : lr_nsobj_ref(o);
  return 0;
}
static void nl_env(const lr_tracee_t *e, const lr_nlsock_t *s, lr_rtnl_env_t *v) {
  memset(v, 0, sizeof *v);
  v->n = s->ns ? lr_netns_ifs(s->ns, v->ifs, (int)(sizeof v->ifs / sizeof *v->ifs)) : lr_nl_host_ifs(v->ifs, (int)(sizeof v->ifs / sizeof *v->ifs)); /* 最外面那一层：照宿主现问 */
  v->v6 = lr_nl_host_v6();
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  v->stamp = (uint32_t)(ts.tv_sec * 100 + ts.tv_nsec / 10000000);
  v->uid = lr_creds_show(&e->cred, LR_ID_UID, e->cred.uid.r);
  v->page = (uint32_t)sysconf(_SC_PAGESIZE);
}
static int32_t nl_tgid(const lr_tracee_t *e) { /* 自动挑号用的：自己的进程号（在它那一层 pid 命名空间里看） */
  const pid_t tg = tg_of(e);
  return e->pidns ? lr_pidns_h2v(e->pidns, tg) : tg;
}
/* 名字写给客体（照它给的容量截断、长度写全长 12）。cap < 0：现在去读它给的容量（入口用；出口时内核已经改写过那一格） */
static long nl_put_name_cap(lr_tracee_t *e, unsigned long ua, unsigned long lenp, const uint8_t nm[12], int32_t cap) {
  if (cap == INT32_MIN && lr_read_mem(e->pid, lenp, &cap, 4) != 0) return -EFAULT;
  if (cap < 0) return -EINVAL;
  if (cap && lr_write_mem(e->pid, ua, nm, cap < 12 ? (size_t)cap : 12) != 0) return -EFAULT;
  const uint32_t full = 12;
  return lr_write_mem(e->pid, lenp, &full, 4) == 0 ? 0 : -EFAULT;
}
static long nl_put_name(lr_tracee_t *e, unsigned long ua, unsigned long lenp, const uint8_t nm[12]) { return nl_put_name_cap(e, ua, lenp, nm, INT32_MIN); }
static long nl_sockopt_get(lr_tracee_t *e, lr_nlent_t *n, int level, int opt, unsigned long uv, unsigned long ulen) {
  int32_t glen;
  if (lr_read_mem(e->pid, ulen, &glen, 4) != 0) return -EFAULT;
  uint8_t out[16];
  memset(out, 0, sizeof out);
  int len = glen, w;
  if (level == 270 /* SOL_NETLINK */) {
    const long rc = lr_nl_getsockopt(&n->s, opt, out, &len);
    if (rc) return rc;
    w = len < glen ? len : glen;
  } else { /* SOL_SOCKET 的 SO_TYPE / SO_PROTOCOL / SO_DOMAIN：照 netlink 报（宿主上是一个 Unix socket） */
    if (glen < 0) return -EINVAL;
    const int32_t v = opt == 3 ? n->s.type : opt == 39 ? 16 : 0;
    memcpy(out, &v, 4);
    w = glen < 4 ? glen : 4;
    len = w;
  }
  if (w > 0 && lr_write_mem(e->pid, uv, out, (size_t)w) != 0) return -EFAULT;
  return lr_write_mem(e->pid, ulen, &len, 4) == 0 ? 0 : -EFAULT;
}

/* 入口。回 1 = 要出口；当场答了的 noop 进 *pending */
static int nl_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *pending) {
  (void)t;
  e->nl_op = 0;
  if (nr == __NR_socket) {
    /* 最外面那一层：宿主挡才换；SOCK_DIAG 一律换（ss 看见的跟 /proc/net 那份一样 —— 宿主那份是整台机器的） */
    if (lr_arg(r, 0) != 16 /* AF_NETLINK */ || !lr_nl_ok() || (!e->netns && !lr_nl_outer() && lr_arg(r, 2) != 4)) return 0;
    const int type = (int)lr_arg(r, 1), proto = (int)lr_arg(r, 2);
    const long rc = lr_nl_socket_check(type, proto);
    if (rc) {
      noop(e->pid, r, rc, pending);
      return 0;
    }
    const int32_t zero[2] = {-1, -1};
    const unsigned long a = lr_tracee_scratch_put(e, zero, sizeof zero);
    if (!a) return 0; /* 要不到 scratch：照旧交给宿主 */
    for (int i = 0; i < 3; i++) e->nl_a[i] = lr_arg(r, i);
    e->nl_addr = a, e->nl_type = type, e->nl_op = NL_SOCKET;
    retarget(e->pid, r, __NR_socketpair); /* aarch64：入口改号得走 NT_ARM_SYSTEM_CALL（第一版只改了 x8 —— QEMU 的 arm64 内核上执行的还是 socket） */
    lr_set_arg(r, 0, AF_UNIX);
    lr_set_arg(r, 1, SOCK_SEQPACKET | (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)));
    lr_set_arg(r, 2, 0);
    lr_set_arg(r, 3, a);
    return 1;
  }
  if (!lr_nl_any()) return 0;
  static unsigned tick;
  if ((++tick & 1023) == 0) { /* 隔一阵收一遍客体那一头都关了的（表空了，下面这些就连描述符都不看了） */
    lr_nl_sweep();
    if (!lr_nl_any()) return 0;
  }
  switch (nr) {
    case __NR_bind:
    case __NR_connect:
    case __NR_getsockname:
    case __NR_getpeername:
    case __NR_listen:
#ifdef __NR_accept
    case __NR_accept:
#endif
    case __NR_accept4:
    case __NR_shutdown:
    case __NR_sendto:
    case __NR_sendmsg:
    case __NR_sendmmsg:
    case __NR_write:
    case __NR_writev:
    case __NR_recvfrom:
    case __NR_recvmsg:
    case __NR_setsockopt:
    case __NR_getsockopt:
    case __NR_ioctl: break;
    default: return 0;
  }
  lr_nlent_t *n = lr_nl_by_ino(lr_net_ino(e->pid, (int)lr_arg(r, 0)));
  if (!n) return 0;
  e->nl_ino = n->ino;
  uint8_t sa[128];
  long rc = 0;
  switch (nr) {
    case __NR_bind:
    case __NR_connect: {
      const unsigned long len = lr_arg(r, 2);
      if ((long)len < 0 || len > sizeof sa) rc = -EINVAL;
      else if (len && lr_read_mem(e->pid, lr_arg(r, 1), sa, len) != 0) rc = -EFAULT;
      else rc = nr == __NR_bind ? lr_nl_bind(&n->s, sa, len, nl_tgid(e)) : lr_nl_connect(&n->s, &e->cred, sa, len, nl_tgid(e));
      break;
    }
    case __NR_getsockname:
    case __NR_getpeername: {
      uint8_t nm[12];
      lr_nl_name(&n->s, nr == __NR_getpeername, nm);
      rc = lr_arg(r, 2) ? nl_put_name(e, lr_arg(r, 1), lr_arg(r, 2), nm) : -EFAULT;
      break;
    }
    case __NR_listen:
#ifdef __NR_accept
    case __NR_accept:
#endif
    case __NR_accept4:
    case __NR_shutdown: rc = -EOPNOTSUPP; break;
    case __NR_setsockopt: {
      if (lr_arg(r, 1) != 270) return 0; /* SOL_SOCKET 那些：宿主那个 Unix socket 照办 */
      const unsigned long len = lr_arg(r, 4);
      uint8_t v[8];
      memset(v, 0, sizeof v);
      if (len && lr_read_mem(e->pid, lr_arg(r, 3), v, len < 8 ? len : 8) != 0) rc = -EFAULT;
      else rc = lr_nl_setsockopt(&n->s, &e->cred, (int)lr_arg(r, 2), v, len);
      break;
    }
    case __NR_getsockopt: {
      const int level = (int)lr_arg(r, 1), opt = (int)lr_arg(r, 2);
      if (!(level == 270 || (level == 1 && (opt == 3 || opt == 38 || opt == 39)))) return 0;
      rc = nl_sockopt_get(e, n, level, opt, lr_arg(r, 3), lr_arg(r, 4));
      break;
    }
    case __NR_ioctl: { /* 网卡的 SIOC*：照那个命名空间答（netlink 的 socket 上也行） */
      const unsigned long req = lr_arg(r, 1) & 0xffffffffu;
      if ((req & 0xffffff00u) != 0x8900 || !n->s.ns) return 0; /* 最外面那一层的：宿主那个 Unix socket 上照样问得到宿主的网卡 */
      lr_psock_t tmp;
      memset(&tmp, 0, sizeof tmp);
      tmp.ns = n->s.ns;
      rc = net_ifioctl(e, &tmp, req, lr_arg(r, 2));
      if (rc == 1) return 0;
      break;
    }
    case __NR_sendto:
    case __NR_sendmsg: {
      unsigned long ua = 0, alen = 0;
      if (nr == __NR_sendto) {
        ua = lr_arg(r, 4), alen = lr_arg(r, 5);
      } else {
        unsigned char mh[LR_MSGHDR_SIZE];
        uint32_t nl32 = 0;
        if (lr_read_mem(e->pid, lr_arg(r, 1), mh, sizeof mh) == 0) memcpy(&ua, mh, 8), memcpy(&nl32, mh + 8, 4), alen = nl32;
      }
      if (ua && alen > sizeof sa) {
        rc = -EINVAL;
        break;
      }
      if (ua && alen && lr_read_mem(e->pid, ua, sa, alen) != 0) {
        rc = -EFAULT;
        break;
      }
      rc = lr_nl_send_prep(&n->s, &e->cred, ua && alen ? sa : NULL, ua ? alen : 0, nl_tgid(e));
      if (rc < 0) break;
      e->nl_drop = rc == 1, e->nl_op = NL_SEND;
      return 1;
    }
    case __NR_sendmmsg:
    case __NR_write:
    case __NR_writev:
      rc = lr_nl_send_prep(&n->s, &e->cred, NULL, 0, nl_tgid(e));
      if (rc < 0) break;
      e->nl_drop = rc == 1, e->nl_op = NL_SEND;
      return 1;
    case __NR_recvfrom:
      if (!lr_arg(r, 4) || !lr_arg(r, 5)) return 0;
      if (lr_read_mem(e->pid, lr_arg(r, 5), &e->nl_cap, 4) != 0) return 0;
      e->nl_name = lr_arg(r, 4), e->nl_lenp = lr_arg(r, 5), e->nl_op = NL_RECV;
      return 1;
    case __NR_recvmsg: {
      unsigned long name = 0;
      if (!lr_arg(r, 1) || lr_read_mem(e->pid, lr_arg(r, 1), &name, sizeof name) != 0 || !name) return 0;
      if (lr_read_mem(e->pid, lr_arg(r, 1) + 8, &e->nl_cap, 4) != 0) return 0;
      e->nl_name = name, e->nl_lenp = lr_arg(r, 1) + 8, e->nl_op = NL_RECV;
      return 1;
    }
  }
  noop(e->pid, r, rc, pending);
  return 0;
}

/* 出口。回 1 = 后面补了一条（这一停到这儿，寄存器已经写了） */
static int nl_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  const int op = e->nl_op;
  e->nl_op = 0;
  const long rc = lr_ret(r);
  if (op == NL_SEND) {
    lr_nlent_t *n = lr_nl_by_ino(e->nl_ino);
    if (n && rc >= 0 && n->s.proto == 4) { /* SOCK_DIAG：跟 /proc/net 同一份（这个命名空间里我们跟着的那几个 socket） */
      size_t nr = 0;
      lr_pnent_t *rows = e->nl_drop ? NULL : procnet_rows(t, e, e, &nr);
      lr_sockdiag_env_t de = {rows, nr, (uint32_t)sysconf(_SC_PAGESIZE)};
      lr_nl_pump_diag(n, &de, e->nl_drop);
      free(rows);
    } else if (n && rc >= 0) {
      lr_rtnl_env_t v;
      nl_env(e, &n->s, &v);
      nl_nsctx_t nc = {t, e};
      v.ns_of = nl_ns_of, v.ns_ctx = &nc;
      lr_nl_pump(n, &e->cred, &v, e->nl_drop);
      lr_rtnl_deliver(); /* 改了东西的：事件在这一条返回之前排进订阅了的那几个的收件箱 */
    }
    return 0;
  }
  if (op != NL_SOCKET) return 0;
  /* socketpair 的出口：寄存器里的参数换回 socket 原来的那几格 */
  lr_regs_t o = *r;
  for (int i = 0; i < 3; i++)
    if (i != LR_ARG_CLOBBERED_BY_RET) lr_set_arg(&o, i, e->nl_a[i]);
  if (rc != 0) {
    lr_setregs(e->pid, &o);
    return 1;
  }
  int32_t sv[2];
  if (lr_read_mem(e->pid, e->nl_addr, sv, sizeof sv) != 0) {
    lr_setregs(e->pid, &o);
    return 1;
  }
  const int pfd = (int)syscall(434 /* pidfd_open */, tg_of(e), 0);
  const int tfd = pfd >= 0 ? (int)syscall(438 /* pidfd_getfd */, pfd, sv[1], 0) : -1;
  if (pfd >= 0) close(pfd);
  e->nl_newfd = -1;
  if (tfd < 0 && t->verbose) fprintf(stderr, "leanroot: pid %d netlink：拿不到 socketpair 的另一头（%s）—— 这个 socket 不答\n", e->pid, strerror(errno));
  if (tfd >= 0) {
    fcntl(tfd, F_SETFL, fcntl(tfd, F_GETFL) | O_NONBLOCK);
    lr_nl_sweep();
    const unsigned long ino = lr_net_ino(e->pid, sv[0]);
    lr_nlent_t *ne = ino ? lr_nl_add(ino, tfd, e->netns, e->nl_type, &e->cred) : NULL;
    if (ne) e->nl_newfd = sv[0], ne->s.proto = (int)e->nl_a[2]; /* NETLINK_ROUTE / NETLINK_SOCK_DIAG */
    else close(tfd);
    if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d netlink：客体那一头 %d（inode %lu）、tracer 那一头 %d、关掉 %d\n", e->pid, sv[0], ino, tfd, sv[1]);
  }
  /* 后面补一条 close(第二个)：结果是 socket 的返回值 —— 第一个 */
  lr_set_ret(&o, sv[0]);
  e->pre_regs = o;
  lr_set_arg(r, 0, (unsigned long)sv[1]);
  lr_set_syscall(r, __NR_close);
  lr_syscall_rewind(r);
  lr_setregs(e->pid, r);
  post_mask_on(t, e); /*：同上（7 → 8 一路挡着，最后还原） */
  e->prelude = 7;
  e->sys_stop_next = 1;
  return 1;
}
/* 收的出口：来源写成内核（宿主那个 Unix socket 没报名字） */
static void nl_recv_exit(lr_tracee_t *e, long rc) {
  e->nl_op = 0;
  if (rc < 0) return;
  uint8_t nm[12];
  lr_nl_from(nm);
  nl_put_name_cap(e, e->nl_name, e->nl_lenp, nm, e->nl_cap);
}
/* 8：seccomp 加速下替它装「这个号上的发和选项才停」（收不用停：回答在发的那一条返回之前就排好了） */
static int nlfd_has(pid_t tg, int fd) { return tgfd_has(&g_nlfd, tg, fd); } /* 表在 signalfd 那儿（tgfd_set_t） */
static void nlfd_note(pid_t tg, int fd) { tgfd_add(&g_nlfd, tg, fd); }
static int start_postlude_nlfilt(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, int fd) {
  lr_bpf_insn_t sf[] = {
      {0x20, 0, 0, 0},                              /* [0] LD nr */
      {0x15, 4, 0, (uint32_t)__NR_sendto},          /* [1] → [6] */
      {0x15, 3, 0, (uint32_t)__NR_write},           /* [2] → [6] */
      {0x15, 2, 0, (uint32_t)__NR_writev},          /* [3] → [6] */
      {0x15, 1, 0, (uint32_t)__NR_setsockopt},      /* [4] → [6] */
      {0x15, 0, 3, (uint32_t)__NR_getsockopt},      /* [5] → [6]，别的 → [9] */
      {0x20, 0, 0, 16},                             /* [6] LD args[0]（低 32 位） */
      {0x15, 0, 1, (uint32_t)fd},                   /* [7] */
      {0x06, 0, 0, LR_SECCOMP_RET_TRACE},           /* [8] */
      {0x06, 0, 0, LR_SECCOMP_RET_ALLOW},           /* [9] */
  };
  const unsigned long fa = lr_tracee_scratch_put(e, sf, sizeof sf);
  struct { uint16_t len, pad[3]; uint64_t filter; } prog = {(uint16_t)(sizeof sf / sizeof *sf), {0, 0, 0}, fa};
  const unsigned long pa = fa ? lr_tracee_scratch_put(e, &prog, sizeof prog) : 0;
  if (!pa) return 0;
  lr_set_arg(r, 0, 1 /* SECCOMP_SET_MODE_FILTER */);
  lr_set_arg(r, 1, 0);
  lr_set_arg(r, 2, pa);
  lr_set_syscall(r, __NR_seccomp);
  lr_syscall_rewind(r);
  lr_setregs(e->pid, r);
  post_mask_on(t, e);
  e->prelude = 8;
  if (t->verbose >= 2) fprintf(stderr, "leanroot: pid %d netlink %d：替它装「发它才停」的过滤器\n", e->pid, fd);
  return 1;
}

/* ── 客体自己的 seccomp（bpf.h）──────────────────────────────────────────
   宿主上它装的过滤器是真装着的（宿主内核照样跑它），tracer 留一份：
   · 纯 ptrace 下我们在入口那一停改这一条（换号、换参数）—— 内核的 seccomp 在 ptrace 入口那一停**之后**才看，看见的是改过的。所以入口先照客体的过滤器跑一遍：
     不是「放行」的，整条原样交给内核（宿主上那一份照样办 —— ERRNO / TRAP / KILL 都是内核真做的）。
   · SIGSYS：客体自己的 TRAP 跟安卓给 App 的那个分不出来（si_code 一样）—— 照客体的过滤器跑一遍这一条，它说 TRAP 的就是它的，原样投给它。
   · PR_GET_SECCOMP、/proc/<pid>/status 的 Seccomp 两行照客体自己的（宿主那份里有我们的过滤器）。
   · 严格模式：宿主上有我们的过滤器时内核不让进 —— 替它装一个一样意思的（prelude 5），碰了不许的我们 SIGKILL。 */
#if defined(__aarch64__)
#define LR_SEC_ARCH 0xc00000b7u
#elif defined(__riscv) && (__riscv_xlen == 64)
#define LR_SEC_ARCH 0xc00000f3u
#else
#define LR_SEC_ARCH 0xc000003eu
#endif
static uint32_t sec_eval_regs(const lr_tracee_t *e, const lr_regs_t *r, unsigned long nr) {
  uint64_t a[6];
  for (int i = 0; i < 6; i++) a[i] = lr_arg(r, i);
  uint8_t d[64];
  lr_seccomp_data(d, (int)nr, LR_SEC_ARCH, lr_ip(r), a);
  return lr_seccomp_eval(e->sec_chain, d);
}
/* 宿主上这条线程身上有没有 seccomp 过滤器（我们的、安卓给 App 的）：有的话内核不让进严格模式 */
static int host_filtered(pid_t pid) {
  char p[64], line[128];
  snprintf(p, sizeof p, "/proc/%d/status", (int)pid);
  FILE *f = fopen(p, "r");
  int v = 0;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "Seccomp:", 8)) v = atoi(line + 8);
  if (f) fclose(f);
  return v != 0;
}
int lr_syscalls_guest_trap(const lr_tracee_t *e, const lr_regs_t *r, unsigned long nr) {
  return e->sec_chain && (sec_eval_regs(e, r, nr) & LR_SECCOMP_RET_ACTION_FULL) == LR_SECCOMP_RET_TRAP;
}
/* 入口：回 -1 = 前面插了一条（这一停就到这儿）、1 = 要出口、0 = 不用 */
static int sec_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr, long *pending) {
  unsigned long op = 99, flags = 0, uargs = 0;
  if (nr == __NR_seccomp) op = lr_arg(r, 0), flags = lr_arg(r, 1), uargs = lr_arg(r, 2);
#ifdef __NR_prctl
  else if (nr == __NR_prctl && lr_arg(r, 0) == 21) { /* PR_GET_SECCOMP */
    noop(e->pid, r, e->sec_strict ? 1 : e->sec_chain ? 2 : 0, pending);
    return 0;
  } else if (nr == __NR_prctl && lr_arg(r, 0) == 22) op = lr_arg(r, 1) == 1 ? 0 : lr_arg(r, 1) == 2 ? 1 : 99, uargs = lr_arg(r, 2);
#endif
  if (op == 0) { /* 严格模式 */
    if (e->sec_chain) { noop(e->pid, r, -EINVAL, pending); return 0; } /* 已经有过滤器了（内核也不让） */
    if (t->seccomp_on || host_filtered(e->pid)) return start_prelude(t, e, r, 5) ? -1 : 0; /* 宿主上有过滤器（我们的、安卓给 App 的）：内核不让进 —— 替它装 */
    e->sec_pending_strict = 1; /* 纯 ptrace：宿主内核自己进得去，出口成了记一笔 */
    return 1;
  }
  if (op != 1 || !uargs) return 0;
  if (e->sec_strict) { noop(e->pid, r, -EINVAL, pending); return 0; }
  struct { uint16_t len, pad[3]; uint64_t filter; } prog;
  if (lr_read_mem(e->pid, uargs, &prog, sizeof prog) != 0 || !prog.len || prog.len > 4096) return 0; /* 让内核报 */
  void *raw = malloc((size_t)prog.len * 8);
  if (!raw || lr_read_mem(e->pid, prog.filter, raw, (size_t)prog.len * 8) != 0) { free(raw); return 0; }
  int err = 0;
  lr_bpf_put(e->sec_pending);
  e->sec_pending = lr_bpf_new(raw, prog.len, e->sec_chain, &err);
  free(raw);
  e->sec_pending_tsync = (flags & 1) != 0;
  return e->sec_pending ? 1 : 0;
}
static void sec_exit(lr_tracer_t *t, lr_tracee_t *e, long rc) {
  lr_bpf_prog_t *p = e->sec_pending;
  e->sec_pending = NULL;
  if (e->sec_pending_strict) {
    e->sec_pending_strict = 0;
    if (rc == 0) e->sec_strict = 1;
  }
  if (!p) return;
  if (rc != 0) { lr_bpf_put(p); return; }
  lr_bpf_put(e->sec_chain);
  e->sec_chain = p;
  if (e->sec_pending_tsync) /* TSYNC：这个进程别的线程都挂上同一条（宿主上内核已经办了） */
    for (lr_tracee_t *o = t->tracees.head; o; o = o->next)
      if (o != e && tg_of(o) == tg_of(e)) {
        lr_bpf_put(o->sec_chain);
        o->sec_chain = lr_bpf_get(p);
      }
}

/* ── 文件权限照身份拦（规矩在 creds.c 的 lr_perm 那几个，跟 其他宿主同一份）──────────────────
   宿主上文件全归 App 那一个 uid，宿主内核拦不住降了权的客体。这里在入口先查一遍（下面那一大段照旧翻路径、办事）：走路径要对每一层有 x
   （相对路径从起点那一层查起 —— 内核不查起点的上面）、最后那个东西照这一条要的：读写、建、删（粘滞位）、改名、执行、utimes、截断、chdir；
   access 一族照真 uid（内核 access_override_creds）。记下的属主照 那一套（没记过的归 root —— 跟 stat 报的一样）。
   什么都不缺的 root 不查（lr_perm_trivial）。宿主那边属主位不够（0000 的文件、只有 x 的程序）、客体却该能开的：临时开出属主那几位、出口改回去。 */
static const lr_creds_t *g_perm_as; /* access 一族换了身份查 */
static const lr_creds_t *perm_who(lr_tracer_t *t, const lr_tracee_t *e) {
  if (!t->cli->fake_root) return NULL;
  if (g_perm_as) return g_perm_as;
  return lr_perm_trivial(&e->cred) ? NULL : &e->cred;
}
static long perm_st(const lr_creds_t *c, const char *host, const struct stat *st, int mask) {
  lr_owner_t o;
  const int has = own_lookup(host, 0, st, &o);
  if (!S_ISLNK(st->st_mode)) {
    unsigned char abuf[4 + LR_ACL_MAX_ENTRIES * 8];
    ssize_t an = lgetxattr(host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, abuf, sizeof abuf);
    if (an > 0) {
      return lr_perm_acl(c, has ? &o : NULL, (uint32_t)st->st_mode, abuf, (size_t)an, mask);
    }
  }
  return lr_perm(c, has ? &o : NULL, (uint32_t)st->st_mode, mask);
}
static long perm_host(const lr_creds_t *c, const char *host, int mask) { /* 不在的交给后面报 */
  struct stat st;
  if (!c || !host || lstat(host, &st) != 0) return 0;
  return perm_st(c, host, &st, mask);
}
static void host_dirname(const char *h, char *d, size_t n) {
  snprintf(d, n, "%s", h);
  char *sl = strrchr(d, '/');
  if (!sl) snprintf(d, n, ".");
  else if (sl == d) sl[1] = 0;
  else *sl = 0;
}
/* 一个路径参数：读出来、接成绝对的、沿着规范化的那条走一遍查 x。*host：最后那个东西的宿主路径（nofollow 照给的）。回 0 / -errno（读不出来的回 0：交给后面） */
static long perm_path(lr_tracer_t *t, lr_tracee_t *e, const lr_creds_t *c, long dirfd, unsigned long upath, int nofollow, char **host) {
  *host = NULL;
  if (!upath) return 0;
  char *g = lr_read_str(e->pid, upath);
  if (!g || !g[0]) {
    free(g);
    return 0;
  }
  char *a = guest_abs_at(t, e, dirfd, g);
  char *base = g[0] == '/' ? NULL : guest_abs_at(t, e, dirfd, ".");
  free(g);
  if (!a) {
    free(base);
    return 0;
  }
  const lr_pathcfg_t *v = view_of(t, e);
  long rc = 0;
  if (c) {
    char *cp = lr_canon(v, t->io, a, 1), *cb = base ? lr_canon(v, t->io, base, 0) : NULL;
    size_t from = 1; /* 从多长的那一层查起（"/" 是 1） */
    if (cb && cp) {
      const size_t bl = strlen(cb);
      if (!strcmp(cb, "/") || (!strncmp(cp, cb, bl) && cp[bl] == '/')) from = bl;
    }
    if (cp) {
      size_t last = strlen(cp);
      while (last > 0 && cp[last - 1] != '/') last--; /* 最后一段从这里起；它上面那几层是 cp[0..i)（i 是 '/' 的位置）和根 */
      char d[PATH_MAX];
      for (size_t i = 0; i < last && !rc; i++) {
        if (cp[i] != '/') continue;
        const size_t dl = i ? i : 1;
        if (dl < from || dl >= sizeof d) continue;
        memcpy(d, cp, dl);
        d[dl] = 0;
        char *dh = lr_resolve(v, t->io, d, 0);
        struct stat st;
        if (dh && stat(dh, &st) == 0 && S_ISDIR(st.st_mode)) rc = perm_st(c, dh, &st, LR_MAY_EXEC);
        free(dh);
      }
    }
    free(cp);
    free(cb);
  }
  free(base);
  if (!rc) *host = lr_resolve(v, t->io, a, nofollow);
  free(a);
  return rc;
}
static long perm_create(const lr_creds_t *c, const char *host) { /* 在这个名字上建：上一层 w + x（已经有了的交给内核报 EEXIST） */
  struct stat st;
  if (!c || !host || lstat(host, &st) == 0) return 0;
  char d[PATH_MAX];
  host_dirname(host, d, sizeof d);
  return perm_host(c, d, LR_MAY_WRITE | LR_MAY_EXEC);
}
static long perm_delete(const lr_creds_t *c, const char *host) { /* 删 / 改走这个名字：上一层 w + x、粘滞位 */
  struct stat vs, ds;
  char d[PATH_MAX];
  if (!c || !host || lstat(host, &vs) != 0) return 0;
  host_dirname(host, d, sizeof d);
  if (stat(d, &ds) != 0) return 0;
  long rc = perm_st(c, d, &ds, LR_MAY_WRITE | LR_MAY_EXEC);
  if (rc) return rc;
  if (!(ds.st_mode & 01000)) return 0;
  lr_owner_t dow, vow;
  const int hd = own_lookup(d, 0, &ds, &dow), hv = own_lookup(host, 0, &vs, &vow);
  return lr_may_delete(c, hd ? &dow : NULL, (uint32_t)ds.st_mode | 00777u, hv ? &vow : NULL);
}
/* 客体该能开、宿主却不给（属主位不够，文件是 App 自己的）：临时开出属主那几位，出口改回去 */
static void perm_fix(lr_tracee_t *e, const char *host, int mask) {
  struct stat st;
  if (e->perm_fix || !host || lstat(host, &st) != 0 || S_ISLNK(st.st_mode) || st.st_uid != getuid()) return;
  const unsigned need = ((mask & LR_MAY_READ) ? 0400 : 0) | ((mask & LR_MAY_WRITE) ? 0200 : 0) | ((mask & LR_MAY_EXEC) ? 0100 : 0);
  if ((st.st_mode & need) == need) return;
  if (chmod(host, (st.st_mode & 07777) | need) != 0) return;
  e->perm_fix = strdup(host);
  e->perm_fix_mode = st.st_mode & 07777;
}
static int open_mask(long fl);
/* ── 有 CAP_FSETID 的写 setuid 的文件、写带文件能力的文件──────────────────────────────────────
   内核：写的那个对文件有 CAP_FSETID（root）就不去掉 setuid / setgid。宿主上写的都是 App（没有这个能力）—— 宿主一写就去掉了，write 又不停（热路径）。
   办法：有这个能力的带着写开一个带 setuid / setgid 的文件时记一笔（宿主路径、dev、ino、那几位）；之后谁来看它（stat 一族、open、execve、access、扩展属性、chmod 之前）
   先看一眼宿主上那几位还在不在，不在了就补回去（接着盯：同一个描述符还会再写）。没这个能力的带着写开它：这一笔销掉（它写了该去掉）。chmod 之前先补、再销掉（以客体的 chmod 为准）。
   文件能力（security.capability）反过来：内核谁写都去掉，可我们存在宿主的 LR_XATTR_MAPPED 底下，宿主不管 —— 带着写开的时候记下 mtime 和大小，
   之后有人来看的时候变了（写过、截过）就去掉。
   原来最多同时盯 32 个（满了把最早那个扔掉 —— 它再被写就去掉了），有人来看之前把每一个都 lstat 一遍（32 个文件就是每条 stat / open 多 32 次 lstat）。
   现在不限量：每一个挂一个 inotify（宿主一写就去掉 setuid 那一下是 IN_ATTRIB、写 / 截是 IN_MODIFY、删 / 挪走）——
   有人来看之前读一下 inotify：没事件就什么都不用做（一次 read 回 EAGAIN），有事件的那几个才去看。挂不上的（inotify 的名额满了）照原来每次看，
   这样的最多 32 个。chmod：只放掉被 chmod 的那一个（原来是一 chmod 全放掉 —— 别的还开着写的再写就去掉了） */
typedef struct {
  char *host;
  dev_t dev;
  ino_t ino;
  unsigned bits;          /* 要补回去的 setuid / setgid（0 = 不管） */
  int caps;               /* 写过就去掉文件能力 */
  struct timespec mt;     /* 带着写开那一刻的 mtime、大小 */
  off_t size;
  int wd;                 /* inotify 的号（-1：没挂上，每次看） */
  int dirty;              /* 有事件了：下次看它 */
  int fsetid;             /* 带着写开的那个有 CAP_FSETID（它写不去掉 setuid / setgid）：chmod 以后照新的那几位接着补 */
} suid_keep_t;
static suid_keep_t *g_keep;
static int g_capkeep, g_keep_ino = -1; /* g_nkeep 在 own_chmod_check 上面 */
enum { KEEP_POLLED_MAX = 32 };
static void suid_keep_drop(int i) {
  if (g_keep[i].wd >= 0 && g_keep_ino >= 0) inotify_rm_watch(g_keep_ino, g_keep[i].wd);
  free(g_keep[i].host);
  g_keep[i] = g_keep[--g_nkeep];
}
/* 看一个：回 1 = 扔掉了 */
static int suid_keep_check(int i) {
  suid_keep_t *k = &g_keep[i];
  struct stat st;
  const int alive = lstat(k->host, &st) == 0 && st.st_dev == k->dev && st.st_ino == k->ino && S_ISREG(st.st_mode);
  if (!alive) { suid_keep_drop(i); return 1; }
  if (k->caps && (st.st_mtim.tv_sec != k->mt.tv_sec || st.st_mtim.tv_nsec != k->mt.tv_nsec || st.st_size != k->size)) {
    lremovexattr(k->host, LR_XATTR_MAPPED "security.capability");
    k->caps = 0;
  }
  if (k->bits && (st.st_mode & k->bits) != k->bits) chmod(k->host, (st.st_mode & 07777) | k->bits);
  if (!k->bits && !k->caps && !k->fsetid) { suid_keep_drop(i); return 1; }
  return 0;
}
static void suid_keep_flush(void) {
  int all = 0, any = 0;
  if (g_keep_ino >= 0) {
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
      const ssize_t n = read(g_keep_ino, buf, sizeof buf);
      if (n <= 0) break; /* EAGAIN：没事 */
      for (ssize_t off = 0; off + (ssize_t)sizeof(struct inotify_event) <= n;) {
        const struct inotify_event *ev = (const void *)(buf + off);
        if (ev->mask & IN_Q_OVERFLOW) all = 1;
        else
          for (int i = 0; i < g_nkeep; i++)
            if (g_keep[i].wd == ev->wd) g_keep[i].dirty = 1, any = 1;
        off += (ssize_t)sizeof *ev + ev->len;
      }
    }
  }
  for (int i = 0; i < g_nkeep;) {
    suid_keep_t *k = &g_keep[i];
    if (k->wd >= 0 && !all && !(any && k->dirty)) { i++; continue; }
    k->dirty = 0;
    if (!suid_keep_check(i)) i++;
  }
}
/* chmod 一族（own_chmod_check 判过了、就要执行）：先补完；被 chmod 的那一个 setuid 那几位以客体的 chmod 为准 ——
   带着写开的那个有 CAP_FSETID 的照新的那几位接着补（去掉了就不补；chmod 回 04755 以后 root 接着写还在），没有的不补 */
static void suid_keep_chmod(dev_t dev, ino_t ino, uint32_t mode) {
  suid_keep_flush();
  for (int i = g_nkeep; i-- > 0;)
    if (g_keep[i].dev == dev && g_keep[i].ino == ino) {
      g_keep[i].bits = g_keep[i].fsetid ? mode & 06000 : 0; /* 有 CAP_FSETID 的那一笔去掉了也留着：再 chmod 回来接着补 */
      if (!g_keep[i].bits && !g_keep[i].caps && !g_keep[i].fsetid) suid_keep_drop(i);
    }
}
static void suid_keep_note(const lr_tracee_t *e, const char *h, long fl) {
  struct stat st;
  if ((fl & O_ACCMODE) == O_RDONLY && !(fl & O_TRUNC)) return;
  if (lstat(h, &st) != 0 || !S_ISREG(st.st_mode)) return;
  const int caps = lgetxattr(h, LR_XATTR_MAPPED "security.capability", NULL, 0) > 0;
  if (!(st.st_mode & 06000) && !caps) return;
  unsigned bits = 0;
  lr_owner_t o;
  const int has = own_lookup(h, 0, &st, &o);
  const uint32_t probe = S_IFREG | 06775; /* setgid 带组的执行位：内核两位都会去掉的那种 */
  const int fsetid = lr_write_kill_mode(&e->cred, has ? &o : NULL, probe) == probe;
  if ((st.st_mode & 06000) && lr_write_kill_mode(&e->cred, has ? &o : NULL, (uint32_t)st.st_mode) == (uint32_t)st.st_mode) bits = st.st_mode & 06000;
  for (int i = 0; i < g_nkeep; i++)
    if (g_keep[i].dev == st.st_dev && g_keep[i].ino == st.st_ino) suid_keep_drop(i--);
  if (!bits && !caps) return;
  if (g_nkeep == g_capkeep) {
    const int nc = g_capkeep ? g_capkeep * 2 : 16;
    suid_keep_t *n = realloc(g_keep, (size_t)nc * sizeof *n);
    if (!n) return;
    g_keep = n, g_capkeep = nc;
  }
  if (g_keep_ino < 0) g_keep_ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  const int wd = g_keep_ino >= 0 ? inotify_add_watch(g_keep_ino, h, IN_ATTRIB | IN_MODIFY | IN_DELETE_SELF | IN_MOVE_SELF | IN_DONT_FOLLOW) : -1;
  if (wd < 0) { /* 挂不上：每次看的，最多 KEEP_POLLED_MAX 个（满了扔最早的） */
    int polled = 0, oldest = -1;
    for (int i = 0; i < g_nkeep; i++)
      if (g_keep[i].wd < 0 && (polled++, oldest < 0)) oldest = i;
    if (polled >= KEEP_POLLED_MAX && oldest >= 0) suid_keep_drop(oldest);
  }
  suid_keep_t *k = &g_keep[g_nkeep];
  if (!(k->host = strdup(h))) {
    if (wd >= 0) inotify_rm_watch(g_keep_ino, wd);
    return;
  }
  k->dev = st.st_dev, k->ino = st.st_ino, k->bits = bits, k->caps = caps, k->mt = st.st_mtim, k->size = st.st_size;
  k->wd = wd, k->dirty = 0, k->fsetid = fsetid;
  g_nkeep++;
}

/* 翻好的那个路径参数（宿主路径已经写进 tracee）：属主位不够的临时开出来（root 开 0000 的文件）；带着写开 setuid 的记一笔（上面） */
static void perm_fix_arg(lr_tracer_t *t, lr_tracee_t *e, const lr_regs_t *r, int argi, long fl) {
  if (!t->cli->fake_root || (fl & O_PATH)) return;
  char *h = lr_read_str(e->pid, lr_arg(r, argi));
  struct stat st;
  if (h && lstat(h, &st) == 0 && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
    if (!e->perm_fix) perm_fix(e, h, open_mask(fl) & ~LR_MAY_EXEC);
    suid_keep_note(e, h, fl);
  }
  free(h);
}
static int open_mask(long fl) {
  const int acc = (int)(fl & O_ACCMODE);
  return (acc == O_RDONLY ? LR_MAY_READ : acc == O_WRONLY ? LR_MAY_WRITE : LR_MAY_READ | LR_MAY_WRITE) | ((fl & O_TRUNC) ? LR_MAY_WRITE : 0);
}
static long perm_open(lr_tracer_t *t, lr_tracee_t *e, const lr_creds_t *c, long dirfd, unsigned long upath, long fl) {
  if ((fl & O_PATH) || !c) return 0; /* 什么都不缺的 root：只看宿主那边属主位够不够（翻完路径之后，perm_fix_arg —— 不再多解一遍路径） */
  char *h = NULL;
  long rc = perm_path(t, e, c, dirfd, upath, (fl & O_NOFOLLOW) || ((fl & O_CREAT) && (fl & O_EXCL)), &h);
  struct stat st;
  const int have = !rc && h && lstat(h, &st) == 0;
  if (!rc && have && !((fl & O_CREAT) && (fl & O_EXCL)) && !S_ISLNK(st.st_mode)) {
    if (c) rc = perm_st(c, h, &st, open_mask(fl));
    if (!rc && !S_ISDIR(st.st_mode)) perm_fix(e, h, open_mask(fl) & ~LR_MAY_EXEC);
  } else if (!rc && !have && (fl & O_CREAT)) {
    rc = perm_create(c, h);
  }
  free(h);
  return rc;
}
static long perm_utimes(const lr_creds_t *c, const char *h, int expl) {
  struct stat st;
  if (!c || !h || lstat(h, &st) != 0) return 0;
  lr_owner_t o;
  const int has = own_lookup(h, 0, &st, &o);
  if (lr_may_utimes(c, has ? &o : NULL, (uint32_t)st.st_mode, 1) == 0) return 0;
  return expl ? -EPERM : perm_st(c, h, &st, LR_MAY_WRITE);
}
/* utimensat 的 times：两个都是「现在」/「不改」的不算「给了具体时刻」 */
static int times_explicit(lr_tracee_t *e, unsigned long ut) {
  long ts[4];
  if (!ut || lr_read_mem(e->pid, ut, ts, sizeof ts) != 0) return 0;
  for (int i = 0; i < 2; i++)
    if (ts[2 * i + 1] != ((1l << 30) - 1) && ts[2 * i + 1] != ((1l << 30) - 2)) return 1;
  return 0;
}
/* perm_enter 回这个：已经替它办完了，这一条回 0 */
#define PERM_DONE 1
/* kill 一类：收的那个是我们跟着的线程就照两边的假身份判（外面的交给宿主）。
   kill(0 / -组号 / -1)：照身份挑收件人（pidns.c 的 lr_sig_group）—— 宿主上全是 App 那一个 uid、tracer 跟最外面的 guest 同组、
   kill(-1) 连 App 都打，不能原样交给宿主 */
static long perm_kill(lr_tracer_t *t, lr_tracee_t *e, long pid, int sig, int thread /* 1 = 给线程的；2 = rt_sigqueueinfo */) {
  if (pid <= 0 && thread == 0) {
    const pid_t pg = pid == 0 ? getpgid(e->pid) : pid == -1 ? -1 : (pid_t)-pid;
    if (pg == 0 || pg < -1) return 0; /* 宿主那边回错 */
    const long g = lr_sig_group(t, e, pg, sig);
    return g == LR_SIG_PASS ? 0 : g == 0 ? PERM_DONE : g;
  }
  if (pid <= 0) return 0;
  lr_tracee_t *q = lr_tracee_find(&t->tracees, (pid_t)pid);
  if (!q || q == e) return 0;
  if (thread != 1 && sig == SIGCONT && getsid(q->pid) == getsid(e->pid)) return 0;
  return lr_kill_ok(&e->cred, &q->cred) ? 0 : -EPERM;
}
/* pidfd_send_signal：pidfd 指的那个进程（/proc/<它>/fdinfo/<fd> 的 Pid:）是我们跟着的就照身份判（同上；SIGCONT 同一个会话不看） */
static long perm_pidfd_kill(lr_tracer_t *t, lr_tracee_t *e, int fd, int sig) {
  char p[64], line[128];
  snprintf(p, sizeof p, "/proc/%d/fdinfo/%d", (int)e->pid, fd);
  FILE *f = fopen(p, "r");
  long pid = 0;
  while (f && fgets(line, sizeof line, f))
    if (!strncmp(line, "Pid:", 4)) { pid = strtol(line + 4, NULL, 10); break; }
  if (f) fclose(f);
  if (pid <= 0) return 0; /* 不是 pidfd、那个进程没了：宿主那边回错 */
  return perm_kill(t, e, pid, sig, 0);
}

/* 入口（下面那一大段之前）：回 -errno 就当场回它；回 PERM_DONE 就当场回 0 */
/* F_SETLEASE：要是文件的属主（fsuid 对得上记下的属主 —— 没记过的归 root）或者有 CAP_LEASE（最外面那一层的；内核 generic_setlease，F_UNLCK 也查）。
   宿主上文件都归 App 那一个 uid，宿主不拦：原来 1000 给 root 的文件设租约照设上 */
static long perm_lease(lr_tracer_t *t, lr_tracee_t *e, int fd) {
  (void)t;
  char fh[64];
  fd_host(e, fd, fh, sizeof fh);
  struct stat st;
  if (stat(fh, &st) != 0 || !S_ISREG(st.st_mode)) return 0; /* 不在的、不是普通文件的：交给宿主报 */
  lr_owner_t o;
  const uint32_t ou = own_lookup(fh, 1, &st, &o) ? o.uid : 0;
  if (ou == e->cred.uid.fs || lr_creds_ns_capable(&e->cred, NULL, 28 /* CAP_LEASE */)) return 0;
  return -EACCES;
}
static long perm_enter(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r, unsigned long nr) {
  if (!t->cli->fake_root) return 0;
  if (nr == __NR_fcntl && (int)lr_arg(r, 1) == 1024 /* F_SETLEASE */) return perm_lease(t, e, (int)lr_arg(r, 0));
  /* 发信号、装 seccomp 过滤器：什么身份都查（root 也可能在里面那一层没能力） */
  switch (nr) {
    case __NR_kill: return perm_kill(t, e, (long)(int)lr_arg(r, 0), (int)lr_arg(r, 1), 0);
    case 424 /* pidfd_send_signal */: return perm_pidfd_kill(t, e, (int)lr_arg(r, 0), (int)lr_arg(r, 1));
    case __NR_tkill: return perm_kill(t, e, (long)(int)lr_arg(r, 0), (int)lr_arg(r, 1), 1);
    case __NR_tgkill: return perm_kill(t, e, (long)(int)lr_arg(r, 1), (int)lr_arg(r, 2), 1);
    case __NR_rt_sigqueueinfo: return perm_kill(t, e, (long)(int)lr_arg(r, 0), (int)lr_arg(r, 1), 2);
    case __NR_rt_tgsigqueueinfo: return perm_kill(t, e, (long)(int)lr_arg(r, 1), (int)lr_arg(r, 2), 1);
    case __NR_seccomp: return lr_arg(r, 0) == 1 /* SET_MODE_FILTER */ ? lr_seccomp_may_filter(&e->cred) : 0;
#ifdef __NR_prctl
    case __NR_prctl: return lr_arg(r, 0) == 22 && lr_arg(r, 1) == 2 ? lr_seccomp_may_filter(&e->cred) : 0;
#endif
  }
  const lr_creds_t *c = perm_who(t, e);
  char *h = NULL, *h2 = NULL;
  long rc = 0;
  switch (nr) {
    case __NR_openat: return perm_open(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), (long)(int)lr_arg(r, 2));
#ifdef __NR_open
    case __NR_open: return perm_open(t, e, c, AT_FDCWD, lr_arg(r, 0), (long)(int)lr_arg(r, 1));
#endif
#ifdef __NR_creat
    case __NR_creat: return perm_open(t, e, c, AT_FDCWD, lr_arg(r, 0), O_CREAT | O_WRONLY | O_TRUNC);
#endif
    case __NR_openat2: {
      uint64_t fl = 0;
      if (lr_arg(r, 2) && lr_read_mem(e->pid, lr_arg(r, 2), &fl, sizeof fl) != 0) fl = 0;
      return perm_open(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), (long)fl);
    }
    case __NR_execve:
    case __NR_execveat: {
      const int at = nr == __NR_execveat;
      rc = perm_path(t, e, c, at ? (long)(int)lr_arg(r, 0) : AT_FDCWD, lr_arg(r, at), 0, &h);
      struct stat st;
      if (!rc && h && stat(h, &st) == 0 && S_ISREG(st.st_mode)) {
        if (c) rc = perm_st(c, h, &st, LR_MAY_EXEC);
        if (!rc && (st.st_mode & 0111)) perm_fix(e, h, LR_MAY_READ); /* loader 要读它 */
      }
      break;
    }
    default: break;
  }
  if (rc || !c) {
    free(h);
    return rc;
  }
  switch (nr) {
#ifdef __NR_access
    case __NR_access:
#endif
    case __NR_faccessat:
    case 439: /* faccessat2 */ {
      const int at = nr != (unsigned long)__NR_faccessat && nr != 439 ? 0 : 1;
      const int mode = (int)lr_arg(r, at + 1), fl = nr == 439 ? (int)lr_arg(r, 3) : 0;
      lr_creds_t ac;
      if (fl & AT_EACCESS) ac = e->cred;
      else lr_creds_for_access(&ac, &e->cred);
      g_perm_as = lr_perm_trivial(&ac) ? NULL : &ac;
      if (g_perm_as) {
        rc = perm_path(t, e, &ac, at ? (long)(int)lr_arg(r, 0) : AT_FDCWD, lr_arg(r, at), (fl & AT_SYMLINK_NOFOLLOW) != 0, &h);
        struct stat st;
        if (!rc && h && (mode & 7) && lstat(h, &st) == 0 && !S_ISLNK(st.st_mode)) rc = perm_st(&ac, h, &st, mode & 7);
      }
      g_perm_as = NULL;
      break;
    }
    case __NR_mkdirat:
    case __NR_mknodat:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), 1, &h);
      if (!rc) rc = perm_create(c, h);
      break;
#ifdef __NR_mkdir
    case __NR_mkdir:
#endif
#ifdef __NR_mknod
    case __NR_mknod:
#endif
#if defined(__NR_mkdir) || defined(__NR_mknod)
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 1, &h);
      if (!rc) rc = perm_create(c, h);
      break;
#endif
    case __NR_symlinkat:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 1), lr_arg(r, 2), 1, &h);
      if (!rc) rc = perm_create(c, h);
      break;
#ifdef __NR_symlink
    case __NR_symlink:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 1), 1, &h);
      if (!rc) rc = perm_create(c, h);
      break;
#endif
    case __NR_linkat:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), !(lr_arg(r, 4) & AT_SYMLINK_FOLLOW), &h);
      if (!rc) rc = perm_path(t, e, c, (long)(int)lr_arg(r, 2), lr_arg(r, 3), 1, &h2);
      if (!rc) rc = perm_create(c, h2);
      break;
#ifdef __NR_link
    case __NR_link:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 1, &h);
      if (!rc) rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 1), 1, &h2);
      if (!rc) rc = perm_create(c, h2);
      break;
#endif
    case __NR_unlinkat:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), 1, &h);
      if (!rc) rc = perm_delete(c, h);
      break;
#ifdef __NR_unlink
    case __NR_unlink:
#endif
#ifdef __NR_rmdir
    case __NR_rmdir:
#endif
#if defined(__NR_unlink) || defined(__NR_rmdir)
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 1, &h);
      if (!rc) rc = perm_delete(c, h);
      break;
#endif
#ifdef __NR_rename
    case __NR_rename:
#endif
    case __NR_renameat:
    case __NR_renameat2: {
#ifdef __NR_rename
      const int plain = nr == __NR_rename;
#else
      const int plain = 0;
#endif
      rc = perm_path(t, e, c, plain ? AT_FDCWD : (long)(int)lr_arg(r, 0), lr_arg(r, plain ? 0 : 1), 1, &h);
      if (!rc) rc = perm_path(t, e, c, plain ? AT_FDCWD : (long)(int)lr_arg(r, 2), lr_arg(r, plain ? 1 : 3), 1, &h2);
      struct stat os, ns;
      if (!rc && h && lstat(h, &os) == 0) {
        rc = perm_delete(c, h);
        if (!rc) rc = h2 && lstat(h2, &ns) == 0 ? perm_delete(c, h2) : perm_create(c, h2);
        char da[PATH_MAX], db[PATH_MAX];
        host_dirname(h, da, sizeof da);
        if (h2) host_dirname(h2, db, sizeof db);
        if (!rc && h2 && S_ISDIR(os.st_mode) && strcmp(da, db)) rc = perm_host(c, h, LR_MAY_WRITE); /* 目录换了上一层：改它的 .. 要对它有 w */
      }
      break;
    }
#ifdef __NR_chdir
    case __NR_chdir:
#endif
    case __NR_chroot: {
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 0, &h);
      struct stat st;
      if (!rc && h && stat(h, &st) == 0 && S_ISDIR(st.st_mode)) rc = perm_st(c, h, &st, LR_MAY_EXEC);
      break;
    }
    case __NR_fchdir: {
      char l[64], hb[PATH_MAX];
      snprintf(l, sizeof l, "/proc/%d/fd/%d", (int)e->pid, (int)lr_arg(r, 0));
      ssize_t n = readlink(l, hb, sizeof hb - 1);
      struct stat st;
      if (n > 0 && (hb[n] = 0, stat(hb, &st) == 0) && S_ISDIR(st.st_mode)) rc = perm_st(c, hb, &st, LR_MAY_EXEC);
      break;
    }
    case __NR_truncate: {
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 0, &h);
      struct stat st;
      if (!rc && h && stat(h, &st) == 0) rc = S_ISDIR(st.st_mode) ? -EISDIR : perm_st(c, h, &st, LR_MAY_WRITE);
      break;
    }
    case __NR_utimensat:
      if (!lr_arg(r, 1)) break; /* futimens：描述符本身（开的时候查过了） */
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), (lr_arg(r, 3) & AT_SYMLINK_NOFOLLOW) != 0, &h);
      if (!rc) rc = perm_utimes(c, h, times_explicit(e, lr_arg(r, 2)));
      break;
#ifdef __NR_utimes
    case __NR_utimes:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 0, &h);
      if (!rc) rc = perm_utimes(c, h, lr_arg(r, 1) != 0);
      break;
#endif
#ifdef __NR_utime
    case __NR_utime:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 0, &h);
      if (!rc) rc = perm_utimes(c, h, lr_arg(r, 1) != 0);
      break;
#endif
#ifdef __NR_futimesat
    case __NR_futimesat:
      if (!lr_arg(r, 1)) break;
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), 0, &h);
      if (!rc) rc = perm_utimes(c, h, lr_arg(r, 2) != 0);
      break;
#endif
    /* 别的带路径的：只查走路径（stat 一族、readlink、扩展属性、chmod / chown、statfs、inotify 的要读） */
    case __NR_newfstatat:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), (lr_arg(r, 3) & AT_SYMLINK_NOFOLLOW) != 0, &h);
      break;
    case __NR_statx:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), (lr_arg(r, 2) & AT_SYMLINK_NOFOLLOW) != 0, &h);
      break;
#ifdef __NR_stat
    case __NR_stat:
    case __NR_lstat:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), nr == __NR_lstat, &h);
      break;
#endif
    case __NR_readlinkat: rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), 1, &h); break;
#ifdef __NR_readlink
    case __NR_readlink: rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 1, &h); break;
#endif
    case __NR_getxattr:
    case __NR_setxattr:
    case __NR_listxattr:
    case __NR_removexattr:
    case __NR_statfs:
#ifdef __NR_chmod
    case __NR_chmod:
#endif
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 0, &h);
      break;
    case __NR_lgetxattr:
    case __NR_lsetxattr:
    case __NR_llistxattr:
    case __NR_lremovexattr:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 0), 1, &h);
      break;
    case __NR_fchmodat:
    case LR_NR_FCHMODAT2:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), 0, &h);
      break;
    case __NR_fchownat:
      rc = perm_path(t, e, c, (long)(int)lr_arg(r, 0), lr_arg(r, 1), (lr_arg(r, 4) & AT_SYMLINK_NOFOLLOW) != 0, &h);
      break;
    case __NR_inotify_add_watch:
      rc = perm_path(t, e, c, AT_FDCWD, lr_arg(r, 1), 0, &h);
      if (!rc) rc = perm_host(c, h, LR_MAY_READ);
      break;
  }
  free(h);
  free(h2);
  return rc;
}

static void capture_guest_auxv(lr_tracee_t *e, unsigned long sp) {
  free(e->guest_auxv);
  e->guest_auxv = NULL;
  e->guest_auxv_len = 0;
  if (!sp) return;
  uint64_t argc = 0;
  if (lr_read_mem(e->pid, sp, &argc, sizeof argc) != 0 || argc > 4096) return;
  unsigned long cur = sp + (unsigned long)(1 + argc + 1) * sizeof(uint64_t);
  if (cur <= sp) return;
  uint64_t chunk[64];
  int found_null = 0;
  size_t env_seen = 0;
  while (env_seen <= 8192 && !found_null) {
    size_t want = sizeof chunk;
    if (lr_read_mem(e->pid, cur, chunk, want) != 0) {
      want = sizeof(uint64_t);
      if (lr_read_mem(e->pid, cur, chunk, want) != 0) return;
    }
    size_t nw = want / sizeof(uint64_t);
    for (size_t i = 0; i < nw; i++) {
      env_seen++;
      if (chunk[i] == 0) {
        cur += (unsigned long)(i + 1) * sizeof(uint64_t);
        found_null = 1;
        break;
      }
      if (env_seen > 8192) return;
    }
    if (!found_null) cur += (unsigned long)nw * sizeof(uint64_t);
  }
  if (!found_null) return;
  uint64_t pairs[128 * 2];
  size_t npairs = 0;
  while (npairs < 128) {
    uint64_t kv[2] = { 0, 0 };
    if (lr_read_mem(e->pid, cur, kv, sizeof kv) != 0) break;
    pairs[npairs * 2] = kv[0];
    pairs[npairs * 2 + 1] = kv[1];
    npairs++;
    cur += sizeof kv;
    if (kv[0] == 0) break;
  }
  if (npairs > 0) {
    size_t bytes = npairs * 2 * sizeof(uint64_t);
    uint8_t *buf = malloc(bytes);
    if (buf) {
      memcpy(buf, pairs, bytes);
      e->guest_auxv = buf;
      e->guest_auxv_len = bytes;
    }
  }
}

int lr_syscall_enter(lr_tracer_t *t, lr_tracee_t *e) {
  own_set_current(t, e); /* own_proc、System V 记下的号 */
  lr_path_set_tracee(e->pid); /* 路径解析要知道是替谁解的（/proc/self/cwd、fd 后面还有段时，path.c） */
  lr_regs_t r;
  e->arg_saved = 0;
  e->chmod_chr_ok = 0;
  free(e->op_guest); /* 上一回入口记下、没走到出口的（不会有；保险） */
  e->op_guest = NULL;
  free(e->acl_chmod_host);
  e->acl_chmod_host = NULL;
  free(e->st_mnt_sess);
  e->st_mnt_sess = NULL;
  e->own_has_mode = 0;
  free(e->l2s_open_host);
  e->l2s_open_host = NULL;
  free(e->l2s_open_target);
  e->l2s_open_target = NULL;
  if (lr_getregs(e->pid, &r) != 0) return 0;
  const lr_regs_t r0 = r; /* 入口原样：收尾时比出哪几格参数寄存器被改了（save_args） */
  unsigned long nr = lr_syscall(&r);
  long pending = LR_NO_PENDING; /* 出口要改的返回值（noop 用）；记号见 tracee.h —— 不是 -1，-EPERM 就是 -1 */

  /* loader 阶段：loader 自己的 syscall 一律放行（它的路径就是宿主路径，自己
     用 _LEANROOT_ROOTFS/_LEANROOT_BINDS 翻 guest）。唯一例外是 LEANROOT_ENTER 的
     prctl —— loader 在跳进 guest 前用它告诉 tracer「该翻译了」，顺带上报
     它 mmap 的 scratch 区（见 loader.c）。 */
  if (e->in_loader) {
    int needs_exit = 0;
#ifdef __NR_prctl
    if (nr == __NR_prctl && lr_arg(&r, 0) == 0x6c726f74 /* LEANROOT_ENTER */) {
      e->in_loader = 0;
      unsigned long sa = lr_arg(&r, 1);
      unsigned long sl = lr_arg(&r, 2);
      e->guest_sp = lr_arg(&r, 3);
      e->guest_entry = lr_arg(&r, 4);
      capture_guest_auxv(e, e->guest_sp);
      /* 上报的不像一块 mmap 出来的区（0、-errno —— 原来只排除了 -1，-ENOMEM 会被当成地址收下；
         没对齐、太大）就当没有：这个进程要翻译的系统调用一律回 ENOMEM，不去找别的内存凑合
         （tracee.h 的 lr_scratch_t）。现在的 loader mmap 失败自己就退了，走到这里的只有老 loader。 */
      if (sa != 0 && sa < (unsigned long)-4095 && (sa & 4095) == 0 &&
          sl > LR_SCRATCH_PIN && sl <= (64ul << 20) && sa + sl > sa) {
        lr_tracee_scratch_attach(e, sa, sl);
      } else {
        lr_tracee_scratch_detach(e);
      }
      if (e->gp_enter_exec) {
        e->gp_enter_exec = 2;
        needs_exit = 1;
      }
    }
#endif
    return needs_exit;
  }

  int needs_exit = 0;
  if (e->prelude >= 6 && e->prelude <= 8) return 1; /* 后面补的那一条（signalfd 的 seccomp、netlink 的 close / seccomp ——）：不碰，等它的出口 */
  /* 客体自己的 seccomp：严格模式里停下来的都是不许的 —— SIGKILL；纯 ptrace 下客体的过滤器不放行的，整条原样交给内核 */
  if (e->sec_strict == 2 && nr != __NR_read && nr != __NR_write && nr != __NR_exit && nr != __NR_rt_sigreturn) {
    kill(tg_of(e), SIGKILL);
    return 0;
  }
  if (e->sec_chain) {
    const uint32_t act = sec_eval_regs(e, &r, nr) & LR_SECCOMP_RET_ACTION_FULL;
    if (act == LR_SECCOMP_RET_TRACE) { /* 客体的 TRACE：它没有跟踪的（客体看不见 leanroot）—— 内核这时候回 ENOSYS、不执行。宿主上却有人接（我们）：两种模式都停到这里 */
      noop(e->pid, &r, -ENOSYS, &pending);
      e->pending_ret = pending;
      lr_setregs(e->pid, &r);
      return 1;
    }
    if (!t->seccomp_on && act != LR_SECCOMP_RET_ALLOW && act != LR_SECCOMP_RET_LOG) return 0;
  }
  if (e->want_prelude) { /* 一层的 1 号：PR_SET_CHILD_SUBREAPER */
    const int k = e->want_prelude;
    e->want_prelude = 0;
    if (start_prelude(t, e, &r, k)) return 1;
  }
  /* signalfd：建的出口记下号；读它的出口翻 ssi_uid / ssi_pid */
  e->sfd_buf = 0;
  if (t->cli->fake_root) {
    if (nr == __NR_signalfd4
#ifdef __NR_signalfd
        || nr == __NR_signalfd
#endif
    )
      needs_exit = 1;
    else if ((nr == __NR_read || nr == __NR_readv) && lr_arg(&r, 1) && sfd_has(tg_of(e), (int)lr_arg(&r, 0)))
      e->sfd_buf = lr_arg(&r, 1), e->sfd_n = lr_arg(&r, 2), e->sfd_fd = (int)lr_arg(&r, 0), e->sfd_iov = nr == __NR_readv, needs_exit = 1;
  }
  /* rt_sigtimedwait：出口翻收到的那一个的发件人（假身份下、或者在别的那一层 pid 命名空间里） */
  e->stw_on = 0;
  if (nr == __NR_rt_sigtimedwait && (t->cli->fake_root || e->pidns)) e->stw_buf = lr_arg(&r, 1), e->stw_on = 1, needs_exit = 1;
  /* SO_PEERCRED 的 uid / gid：出口换成对方的假身份 —— 那一刻记下的（peercred.c；pc_enter） */
  e->peercred_buf = 0;
  e->pc_op = 0;
  if (t->cli->fake_root && pc_enter(e, &r, nr)) needs_exit = 1;
  /* waitid 的 si_uid：出口换成孩子的假身份 */
  e->wait_info = 0;
  if (nr == __NR_waitid && t->cli->fake_root && lr_arg(&r, 2)) e->wait_info = lr_arg(&r, 2), needs_exit = 1;
#ifdef __NR_ptrace
  if (nr == __NR_ptrace) {
    lr_gptrace_do_ptrace(t, e, &r, &pending);
    e->pending_ret = pending;
    (void)save_args(e, &r0, &r);
    lr_setregs(e->pid, &r);
    return 1;
  }
#endif
  int gp_retargeted = 0;
  if (
#ifdef __NR_wait4
      nr == __NR_wait4 ||
#endif
      nr == __NR_waitid) {
    int gpw_ne = 0;
    int gpw_rc = lr_gptrace_do_wait(t, e, &r, nr == __NR_waitid, &pending, &gpw_ne);
    if (gpw_rc == 2) {
      e->wait_info = 0;
      e->pending_ret = LR_NO_PENDING;
      return 1;
    }
    if (gpw_rc == 1) {
      e->wait_info = 0;
      e->pending_ret = pending;
      (void)save_args(e, &r0, &r);
      lr_setregs(e->pid, &r);
      return 1;
    }
    if (gpw_ne) {
      needs_exit = 1;
      if (!e->gp_wait_echild_zero) gp_retargeted = 1;
    }
  }
  /* pid 命名空间：进了别的那一层的线程 —— 号照那一层翻（入口换参数、出口换结果）；当场答了的不进下面那一大段 */
  int pid_ne = 0, pid_done = 0;
  if (gp_retargeted) {
    if (e->pidns && t->cli->fake_root) {
      e->pid_exit = 1;
      pid_ne = 1;
      if (nr == __NR_waitid) e->pid_buf = lr_arg(&r, 2);
    }
  } else if (e->pidns && t->cli->fake_root) {
    long pr = 0;
    if (lr_pidns_enter(t, e, &r, nr, &pr, &pid_ne)) {
      noop(e->pid, &r, pr, &pending);
      pid_done = 1;
    }
  }
  /* rtnetlink：别的网络命名空间里的 netlink socket —— 换成一对 Unix socket、发的出口当场答；当场答了的不进下面那一大段 */
  e->nl_op = 0;
  if (!pid_done && t->cli->fake_root && (e->netns || lr_nl_any() || (nr == __NR_socket && lr_arg(&r, 0) == 16))) {
    if (nl_enter(t, e, &r, nr, &pending)) needs_exit = 1;
    if (pending != LR_NO_PENDING || e->nl_op == NL_SOCKET) pid_done = 1; /* 换成了 socketpair 的那一条：后面的（网络命名空间的 socket 账）别再看它 */
  }
  /* 网络命名空间：归别的那个的 socket —— 地址照表换、网卡的 ioctl 当场答；当场答了的不进下面那一大段 */
  if (!pid_done && t->cli->fake_root && (e->netns || lr_net_any())) {
    const int nrc = net_enter(t, e, &r, nr, &pending);
    if (nrc < 0) return 1; /* 前面插了一条 */
    if (nrc > 0) needs_exit = 1;
    if (pending != LR_NO_PENDING) pid_done = 1;
  }
  /* 有 CAP_FSETID 的写过的 setuid 文件、写过的带文件能力的文件：有人来看之前先把宿主去掉的那几位补回去、该去的文件能力去掉；chmod 之前补完不再补 */
  if (g_nkeep) {
    switch (nr) {
      case __NR_fchmodat:
      case LR_NR_FCHMODAT2:
#ifdef __NR_chmod
      case __NR_chmod:
#endif
      case __NR_fchmod: break; /* chmod 之前在 own_chmod_check 里（只放掉被 chmod 的那一个） */
      case __NR_newfstatat:
      case __NR_fstat:
      case __NR_statx:
#ifdef __NR_stat
      case __NR_stat:
      case __NR_lstat:
#endif
      case __NR_openat:
      case __NR_openat2:
#ifdef __NR_open
      case __NR_open:
#endif
      case __NR_execve:
      case __NR_execveat:
      case __NR_faccessat:
      case 439:
#ifdef __NR_access
      case __NR_access:
#endif
      case __NR_getxattr:
      case __NR_lgetxattr:
      case __NR_fgetxattr:
      case __NR_listxattr:
      case __NR_llistxattr:
      case __NR_flistxattr:
      case __NR_setxattr:
      case __NR_lsetxattr:
      case __NR_fsetxattr:
      case __NR_removexattr:
      case __NR_lremovexattr:
      case __NR_fremovexattr:
        suid_keep_flush();
        break;
    }
  }
  /* 文件权限、发信号、装 seccomp 过滤器照假身份：不许的当场回 */
  if (!pid_done && t->cli->fake_root) {
    const long prc = perm_enter(t, e, &r, nr);
    if (prc) {
      noop(e->pid, &r, prc == PERM_DONE ? 0 : prc, &pending);
      pid_done = 1;
    } else if (e->perm_fix) {
      needs_exit = 1; /* 临时开出来的属主位：出口改回去 */
    }
    if (!pid_done) {
      const int src = sec_enter(t, e, &r, nr, &pending);
      if (src < 0) return 1;
      if (src > 0) needs_exit = 1;
      if (pending != LR_NO_PENDING) pid_done = 1;
    }
  }
    /* System V 共享内存（sysvshm.c）：纯 ptrace 下在这里接（seccomp 加速下它们是 TRAP、走 tracer.c 的 SIGSYS 那一停）。
     这一条换成 getpid，出口停交给 sysvshm.c —— 当场有结果的在那儿填，要替客体执行 openat / mmap 的从那儿开始 */
  if (lr_sysvshm_nr(nr)) {
    long rc = 0;
    if (lr_sysvshm_take(t, e, &r, 1, &rc)) {
      noop(e->pid, &r, 0, &pending);
      e->pending_ret = LR_NO_PENDING;
      lr_setregs(e->pid, &r);
      return 1;
    }
    noop(e->pid, &r, -ENOMEM, &pending); /* 记账的内存都没有：照 noop 的老路回 ENOMEM */
    e->pending_ret = pending;
    lr_setregs(e->pid, &r);
    return 1;
  }
  /* System V 信号量 / 消息队列（sysvipc.c）：同一个接法 —— 换成 getpid，出口停上填结果；要等的从那儿开始睡 */
  if (lr_sysvipc_nr(nr)) {
    long rc = 0;
    if (lr_sysvipc_take(t, e, &r, 1, &rc)) {
      noop(e->pid, &r, 0, &pending);
      e->pending_ret = LR_NO_PENDING;
      lr_setregs(e->pid, &r);
      return 1;
    }
    noop(e->pid, &r, rc, &pending);
    e->pending_ret = pending;
    lr_setregs(e->pid, &r);
    return 1;
  }
  /* 带着写开的 uid_map 那几个（用户命名空间）：往上面写的当场办（不进下面那一大段）；关掉、dup 的记账 */
  if (!pid_done && !(g_nidfd && idf_enter(t, e, &r, nr, &pending))) switch (nr) {
    case __NR_execve:
      do_execve(t, e, &r, 0, &pending);
      needs_exit = 1;
      break;
    case __NR_execveat:
      do_execve(t, e, &r, 1, &pending);
      needs_exit = 1;
      break;

    case __NR_openat: {
      long dirfd = (long)(int)lr_arg(&r, 0);
      long fl = (long)lr_arg(&r, 2);
      int irc = open_proc_ids(t, e, &r, dirfd, 1, fl, NULL); /* /proc/<pid>/uid_map、gid_map、setgroups、status（用户命名空间） */
      if (irc < 0) { noop(e->pid, &r, irc, &pending); break; }
      if (irc > 0) break;
      int crc = cow_open(t, e, &r, 0, 1, fl, 2);
      if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      fl = (long)lr_arg(&r, 2); /* cow_open 可能已经摘过 O_NOFOLLOW：读现在的 */
      if (!open_proc_kernel_release(t, e, &r, dirfd, 1, fl, NULL) &&
          !openat_procstat(t, e, &r, dirfd, 1, fl, NULL) &&
          !open_proc_mounts(t, e, &r, dirfd, 1, NULL) &&
          !open_proc_sysvipc(t, e, &r, dirfd, 1, NULL) &&
          !open_proc_maps(t, e, &r, dirfd, 1, fl, NULL) &&
          !open_proc_cmdline(t, e, &r, dirfd, 1, fl, NULL) &&
          !open_proc_auxv(t, e, &r, dirfd, 1, fl, NULL) &&
          !open_proc_exe_or_loader(t, e, &r, dirfd, 1, NULL, &needs_exit)) {
        int fo = open_follows(t, e, &r, 0, 1, &fl);
        int mrc = open_mount_check(t, e, &r, 0, 1, fl, fo);
        if (mrc < 0) { noop(e->pid, &r, mrc, &pending); break; }
        if (fl != (long)lr_arg(&r, 2)) lr_set_arg(&r, 2, (unsigned long)fl);
        if (op_stash(t, e, &r, 0, 1, fo, 1)) needs_exit = 1;
        if (alias_dir_open_stash(t, e, &r, 0, 1, fl, fo)) needs_exit = 1;
        xlate_path_ex(t, e, &r, 1, fo, 1);
        if (e->l2s_open_host) needs_exit = 1;
        perm_fix_arg(t, e, &r, 1, fl); /**/
        if (e->perm_fix) needs_exit = 1;
        if ((fl & O_CREAT) && own_stash_new_mode(t, e, &r, 1, (uint32_t)lr_arg(&r, 3), 1)) needs_exit = 1;
      }
      break;
    }

#ifdef __NR_prctl
    case __NR_prctl: {
      const long op = (long)lr_arg(&r, 0);
      if (op == 0x41555856) needs_exit = 1;
      /* PR_GET_DUMPABLE / PR_SET_DUMPABLE 虚设而不透传内核：OpenSSH internal-sftp / ssh-agent 会设 0，
         若透传给宿主，App 无 CAP_SYS_PTRACE 时 process_vm_readv 回 EPERM、/proc/<pid>/{cwd,fd} 回 EACCES，路径翻译随即失效。 */
      if (op == 3 /* PR_GET_DUMPABLE */) {
        noop(e->pid, &r, (long)e->dumpable, &pending);
        break;
      }
      if (op == 4 /* PR_SET_DUMPABLE */) {
        const unsigned long v = lr_arg(&r, 1);
        if (v != 0 && v != 1) {
          noop(e->pid, &r, -EINVAL, &pending);
        } else {
          const pid_t tg = tg_of(e);
          for (lr_tracee_t *q = t->tracees.head; q; q = q->next)
            if (q == e || (tg > 0 && tg_of(q) == tg)) q->dumpable = (uint8_t)v;
          noop(e->pid, &r, 0, &pending);
        }
        break;
      }
      if (t->cli->fake_root) {
        /* 管能力的那几个（keepcaps、限定集、securebits、ambient、no_new_privs）照这条线程的假身份答、不进内核：
           真的那一份是 App 的（什么能力都没有，no_new_privs 是我们装 seccomp 时开的） */
        int h = 0;
        long cr = lr_creds_prctl(&e->cred, op, lr_arg(&r, 1), lr_arg(&r, 2), lr_arg(&r, 3), lr_arg(&r, 4), &h);
        if (h) noop(e->pid, &r, cr, &pending);
      }
      break;
    }
#endif
    case __NR_openat2: {
      /* openat2(dirfd, path, struct open_how *how, size): how = { u64 flags; u64 mode; u64 resolve; }.
         Emulate RESOLVE_{NO_XDEV,NO_SYMLINKS,BENEATH,IN_ROOT} in guest space before checking
         /proc synthesis hooks so /proc redirections work identically under openat2(2). */
      unsigned long howp = lr_arg(&r, 2), hsz = lr_arg(&r, 3);
      unsigned char hb[256];
      if (!howp || hsz < 24 || hsz > sizeof hb || lr_read_mem(e->pid, howp, hb, hsz) != 0) {
        xlate_path(t, e, &r, 1, 1);
        break;
      }
      uint64_t oflags, resolve;
      memcpy(&oflags, hb, 8);
      memcpy(&resolve, hb + 16, 8);
      long dirfd = (long)(int)lr_arg(&r, 0);
      long fl = (long)oflags;
      int fo = open_follows(t, e, &r, 0, 1, &fl);
      uint64_t nresolve = resolve;
      int use_emu = (resolve & LR_RESOLVE_EMULATED) != 0;
      char *raw = NULL, *pre_c = NULL;
      int orc = 0;
      if (use_emu) {
        raw = lr_read_str(e->pid, lr_arg(&r, 1));
        if (raw && raw[0]) {
          orc = openat2_resolve_guest(t, e, (int)dirfd, raw, fo, resolve, &pre_c);
          if (orc < 0) {
            free(raw);
            noop(e->pid, &r, orc, &pending);
            break;
          }
        }
      }
      int can_proc = !use_emu || orc > 0;
      int proc_handled = 0;
      if (can_proc) {
        int irc = open_proc_ids(t, e, &r, dirfd, 1, fl, pre_c);
        if (irc < 0) {
          free(pre_c);
          free(raw);
          noop(e->pid, &r, irc, &pending);
          break;
        }
        if (irc > 0) proc_handled = 1;
      }
      if (!proc_handled && t->cli->link2symlink) {
        int crc = cow_open(t, e, &r, 0, 1, fl, -1);
        if (crc < 0) {
          free(pre_c);
          free(raw);
          noop(e->pid, &r, crc, &pending);
          break;
        }
      }
      if (can_proc && !proc_handled) {
        proc_handled =
            open_proc_kernel_release(t, e, &r, dirfd, 1, fl, pre_c) ||
            openat_procstat(t, e, &r, dirfd, 1, fl, pre_c) ||
            open_proc_mounts(t, e, &r, dirfd, 1, pre_c) ||
            open_proc_sysvipc(t, e, &r, dirfd, 1, pre_c) ||
            open_proc_maps(t, e, &r, dirfd, 1, fl, pre_c) ||
            open_proc_cmdline(t, e, &r, dirfd, 1, fl, pre_c) ||
            open_proc_auxv(t, e, &r, dirfd, 1, fl, pre_c) ||
            (!(fl & O_NOFOLLOW) && !(resolve & 0x02u /* RESOLVE_NO_MAGICLINKS */) &&
             open_proc_exe_or_loader(t, e, &r, dirfd, 1, pre_c, &needs_exit));
      }
      if (proc_handled) {
        lr_set_arg(&r, 0, (unsigned long)(long)AT_FDCWD);
        if (use_emu) nresolve &= ~(uint64_t)LR_RESOLVE_EMULATED;
      } else {
        int mrc = open_mount_check(t, e, &r, 0, 1, fl, fo);
        if (mrc < 0) {
          free(pre_c);
          free(raw);
          noop(e->pid, &r, mrc, &pending);
          break;
        }
        if (op_stash(t, e, &r, 0, 1, fo, 1)) needs_exit = 1;
        if (!(resolve & LR_RESOLVE_IN_ROOT) && alias_dir_open_stash(t, e, &r, 0, 1, fl, fo)) needs_exit = 1;
        if (use_emu) {
          if (orc > 0 && pre_c) {
            int dir_only = raw && ends_dir_only(raw);
            char *h = lr_guest_to_host(view_of(t, e), pre_c);
            if (h && dir_only) {
              size_t hl = strlen(h);
              if (hl > 0 && h[hl - 1] != '/') {
                char *hs = realloc(h, hl + 2);
                if (!hs) { free(h); h = NULL; }
                else { h = hs; h[hl] = '/'; h[hl + 1] = '\0'; }
              }
            }
            if (!h) {
              free(pre_c);
              free(raw);
              noop(e->pid, &r, -ENOMEM, &pending);
              break;
            }
            if (t->cli->link2symlink && fo) stash_l2s_if_link(t, e, h);
            if (t->verbose >= 3) fprintf(stderr, "[tracer]   openat2 resolve=%#llx %s -> %s\n", (unsigned long long)resolve, raw ? raw : "", h);
            unsigned long a = lr_tracee_scratch_put(e, h, strlen(h) + 1);
            free(h);
            if (a) {
              lr_set_arg(&r, 1, a);
              lr_set_arg(&r, 0, (unsigned long)(long)AT_FDCWD);
              nresolve &= ~(uint64_t)LR_RESOLVE_EMULATED;
            }
            if (e->l2s_open_host) needs_exit = 1;
            perm_fix_arg(t, e, &r, 1, fl);
            if (e->perm_fix) needs_exit = 1;
          }
          /* orc == 0: base directory is outside guest; pass through untouched. */
        } else {
          xlate_path_ex(t, e, &r, 1, fo, 1);
          if (e->l2s_open_host) needs_exit = 1;
          perm_fix_arg(t, e, &r, 1, fl); /**/
          if (e->perm_fix) needs_exit = 1;
        }
        if ((fl & O_CREAT) && (!use_emu || orc > 0)) {
          uint64_t omode = 0;
          memcpy(&omode, hb + 8, 8);
          if (own_stash_new_mode(t, e, &r, 1, (uint32_t)omode, 1)) needs_exit = 1;
        }
      }
      free(pre_c);
      free(raw);
      if ((uint64_t)fl != oflags || nresolve != resolve) {
        uint64_t nf = (uint64_t)fl;
        memcpy(hb, &nf, 8);
        memcpy(hb + 16, &nresolve, 8);
        unsigned long a = lr_tracee_scratch_put(e, hb, hsz);
        if (a) lr_set_arg(&r, 2, a);
      }
      break;
    }
#ifdef __NR_open
    case __NR_open: { /* x86_64 才有（aarch64 没有这个号，只有 openat） */
      long fl = (long)lr_arg(&r, 1);
      int irc = open_proc_ids(t, e, &r, AT_FDCWD, 0, fl, NULL);
      if (irc < 0) { noop(e->pid, &r, irc, &pending); break; }
      if (irc > 0) break;
      int crc = cow_open(t, e, &r, -1, 0, fl, 1);
      if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      fl = (long)lr_arg(&r, 1);
      if (!open_proc_kernel_release(t, e, &r, AT_FDCWD, 0, fl, NULL) &&
          !openat_procstat(t, e, &r, AT_FDCWD, 0, fl, NULL) &&
          !open_proc_mounts(t, e, &r, AT_FDCWD, 0, NULL) &&
          !open_proc_sysvipc(t, e, &r, AT_FDCWD, 0, NULL) &&
          !open_proc_maps(t, e, &r, AT_FDCWD, 0, fl, NULL) &&
          !open_proc_cmdline(t, e, &r, AT_FDCWD, 0, fl, NULL) &&
          !open_proc_auxv(t, e, &r, AT_FDCWD, 0, fl, NULL) &&
          !open_proc_exe_or_loader(t, e, &r, AT_FDCWD, 0, NULL, &needs_exit)) {
        int fo = open_follows(t, e, &r, -1, 0, &fl);
        int mrc = open_mount_check(t, e, &r, -1, 0, fl, fo);
        if (mrc < 0) { noop(e->pid, &r, mrc, &pending); break; }
        if (fl != (long)lr_arg(&r, 1)) lr_set_arg(&r, 1, (unsigned long)fl);
        if (op_stash(t, e, &r, -1, 0, fo, 1)) needs_exit = 1;
        if (alias_dir_open_stash(t, e, &r, -1, 0, fl, fo)) needs_exit = 1;
        xlate_path_ex(t, e, &r, 0, fo, 1);
        if (e->l2s_open_host) needs_exit = 1;
        perm_fix_arg(t, e, &r, 0, fl); /**/
        if (e->perm_fix) needs_exit = 1;
        if ((fl & O_CREAT) && own_stash_new_mode(t, e, &r, 0, (uint32_t)lr_arg(&r, 2), 1)) needs_exit = 1;
      }
      break;
    }
#endif
#ifdef __NR_creat
    case __NR_creat: /* x86_64 才有 */
      {
        int crc = cow_open(t, e, &r, -1, 0, O_WRONLY | O_CREAT | O_TRUNC, -1);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
        int mrc = open_mount_check(t, e, &r, -1, 0, O_WRONLY | O_CREAT | O_TRUNC, 1);
        if (mrc < 0) { noop(e->pid, &r, mrc, &pending); break; }
      }
      if (op_stash(t, e, &r, -1, 0, 1, 1)) needs_exit = 1;
      xlate_path_ex(t, e, &r, 0, 1, 1);
      if (e->l2s_open_host) needs_exit = 1;
      if (own_stash_new_mode(t, e, &r, 0, (uint32_t)lr_arg(&r, 1), 1)) needs_exit = 1;
      break;
#endif
#ifdef __NR_access
    case __NR_access: /* x86_64 才有（aarch64 是 faccessat） */
      if ((lr_arg(&r, 1) & W_OK)) { RO_CHECK(-1, 0, 1) }
      if (t->cli->link2symlink) cow_access(t, e, &r, -1, 0, 1);
      xlate_path(t, e, &r, 0, 1);
      break;
#endif

    case __NR_newfstatat: {
      /* stash 必须在 xlate 之前：xlate 之后参数已指向 scratch 里的宿主
         路径，再 resolve 一次会叠两层 rootfs 前缀，l2s/属主造假全部失配。 */
      stash_stat(t, e, &r, 0, 1, 2);
      /* flags 在 arg3：AT_SYMLINK_NOFOLLOW(0x100) */
      /* 不跟最后一段的（lstat）：exe 那个链接本身 —— 不换成程序（原来 lstat 也报成普通文件） */
      if (((int)lr_arg(&r, 3) & 0x100) || !xlate_proc_exe_path(t, e, &r, (long)(int)lr_arg(&r, 0), 1, NULL)) {
        int follow = !((int)lr_arg(&r, 3) & 0x100);
        xlate_path(t, e, &r, 1, follow);
      }
      stash_stat_host(t, e, &r, 1, (int)lr_arg(&r, 0), !((int)lr_arg(&r, 3) & 0x100));
      needs_exit = 1;
      break;
    }
#ifdef __NR_stat
    case __NR_stat: /* x86_64 才有；busybox 的 stat 在 x86_64 上调 lstat(2) */
      stash_stat(t, e, &r, -1, 0, 1);
      if (!xlate_proc_exe_path(t, e, &r, AT_FDCWD, 0, NULL)) xlate_path(t, e, &r, 0, 1);
      stash_stat_host(t, e, &r, 0, -1, 1);
      needs_exit = 1;
      break;
#endif
#ifdef __NR_lstat
    case __NR_lstat:
      stash_stat(t, e, &r, -1, 0, 1);
      xlate_path(t, e, &r, 0, 0); /* exe 那个链接本身 */
      stash_stat_host(t, e, &r, 0, -1, 0);
      needs_exit = 1;
      break;
#endif
    case __NR_fstat: /* 无路径：stash 只记 buf，出口 -0 改属主（-l 无事） */
      stash_stat(t, e, &r, -1, -1, 1);
      stash_stat_host(t, e, &r, -1, (int)lr_arg(&r, 0), 1);
      needs_exit = 1;
      break;
    case __NR_faccessat: /* 老的那个没有 flags（三个参数） */
      if ((lr_arg(&r, 2) & W_OK)) { RO_CHECK(0, 1, 1) }
      if (t->cli->link2symlink) cow_access(t, e, &r, 0, 1, 2);
      xlate_path(t, e, &r, 1, 1);
      break;
    case __NR_faccessat2: /* 第 3 格是 flags：带 AT_SYMLINK_NOFOLLOW 就不跟（原来一律跟：问一个悬空的链接在不在，答的是 ENOENT） */
      if ((lr_arg(&r, 2) & W_OK)) { RO_CHECK(0, 1, !((int)lr_arg(&r, 3) & 0x100)) }
      if (t->cli->link2symlink) cow_access(t, e, &r, 0, 1, 2);
      xlate_path(t, e, &r, 1, !((int)lr_arg(&r, 3) & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      break;

    case __NR_chdir:
      if (op_stash(t, e, &r, -1, 0, 1, 2)) needs_exit = 1; /* 当前目录落在哪一层（umount 的「忙」、相对路径的基准） */
      if (lr_pathcfg_has_host_alias(view_of(t, e)) || e->cwd_guest) {
        char *sp = session_of_arg(t, e, &r, -1, 0, 1);
        free(e->chdir_guest);
        e->chdir_guest = sp;
        e->chdir_clear = sp ? 0 : 1;
        needs_exit = 1;
      }
      xlate_path(t, e, &r, 0, 1);
      break;

    case __NR_fchdir:
      if (lr_pathcfg_has_host_alias(view_of(t, e)) || e->cwd_guest) {
        char *sp = alias_dir_session(t, e, (int)lr_arg(&r, 0));
        free(e->chdir_guest);
        e->chdir_guest = sp;
        e->chdir_clear = sp ? 0 : 1;
        needs_exit = 1;
      }
      break;

    case __NR_readlinkat:
      if (readlink_prepare(t, e, &r, 0, 1, 2, 3, &pending)) break;
      xlate_path(t, e, &r, 1, 0);
      needs_exit = 1;
      break;
#ifdef __NR_readlink
    case __NR_readlink: /* x86_64 才有；出口跟 readlinkat 一样反翻译 */
      if (readlink_prepare(t, e, &r, -1, 0, 1, 2, &pending)) break;
      xlate_path(t, e, &r, 0, 0);
      needs_exit = 1;
      break;
#endif

    case __NR_unlinkat:
      RO_CHECK(0, 1, 0)
      if (t->cli->link2symlink && !((int)lr_arg(&r, 2) & 0x200 /* AT_REMOVEDIR */)) {
        int handled = 0, lrc = 0;
        char *h = path_of(t, e, &r, 0, 1, 0);
        if (h) {
          lrc = lr_l2s_unlink(&t->l2s, h, &handled);
          free(h);
        }
        if (handled) { noop(e->pid, &r, lrc, &pending); break; }
      }
      xlate_path(t, e, &r, 1, 0);
      if (own_stash_gone(t, e, &r, 1)) needs_exit = 1;
      break;

    case __NR_linkat:
      RO_CHECK(2, 3, 0) /* 内核的次序：新名字那一头只读在前，跨挂载点在后（跟 rename 反着） */
      XDEV_CHECK(0, 1, 2, 3)
      if (t->cli->link2symlink && !((int)lr_arg(&r, 4) & 0x1000 /* AT_EMPTY_PATH */)) {
        int crc = cow_break_arg(t, e, &r, 0, 1); /* 写时复制的共享链接：先拆成普通文件，再按硬链接（l2s）的规矩链 */
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
        int handled = 0, lrc = 0;
        /* 旧路径带 AT_SYMLINK_FOLLOW 就照客体语义跟过去（原来不跟：不是我们的符号链接交给内核，内核再照**宿主**去跟它） */
        char *oh = path_of(t, e, &r, 0, 1, (lr_arg(&r, 4) & 0x400 /* AT_SYMLINK_FOLLOW */) != 0);
        char *nh = path_of(t, e, &r, 2, 3, 0);
        char *fdp = oh && (lr_arg(&r, 4) & 0x400 /* AT_SYMLINK_FOLLOW */) ? lr_procfd_for_tracee(oh, e->pid, lr_tgid_of(e->pid)) : NULL;
        if (fdp && nh) {
          /* 给一个开着的描述符起名字（O_TMPFILE 那种，apk-tools 3 写缓存 / 数据库就这么做） */
          lrc = lr_l2s_link_fd(&t->l2s, fdp, nh, &handled);
        } else if (oh && nh) {
          lrc = lr_l2s_make_link(&t->l2s, oh, nh, !!(lr_arg(&r, 4) & 0x400 /* AT_SYMLINK_FOLLOW */),
                                 &handled);
        }
        free(fdp);
        free(oh);
        free(nh);
        if (handled) { noop(e->pid, &r, lrc, &pending); break; }
      }
      /* linkat 的参数：0=olddirfd 1=oldpath 2=newdirfd 3=newpath 4=flags */
      xlate_path(t, e, &r, 1, (lr_arg(&r, 4) & 0x400 /* AT_SYMLINK_FOLLOW */) != 0);
      xlate_path(t, e, &r, 3, 0);
      break;

    case __NR_mkdirat:
    case __NR_mknodat:
      RO_CHECK(0, 1, 0)
      xlate_path(t, e, &r, 1, 0); /* 最后一段不跟：名字是个（悬空的）符号链接就该 EEXIST，见 open_follows 上面那段 */
      if (own_stash_new_mode(t, e, &r, 1, (uint32_t)lr_arg(&r, 2), 1)) needs_exit = 1;
      break;
    case __NR_fchmodat: {
      RO_CHECK(0, 1, 1)
      int crc = cow_break_arg(t, e, &r, 0, 1); /* 写时复制：权限也是各管各的 —— 共享链接先拆开 */
      if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
    }
      /* Under fake root, execute chmod normally and mask EPERM as success
         。原来 x86_64 的老 chmod 跟 chown 共用一格、被一起「不执行、回成功」了，selftest 的 B3 挂在这儿 */
      xlate_path(t, e, &r, 1, 1);
      if (t->cli->fake_root) {
        char *h = host_of_arg(e, &r, 1);
        long cc = own_chmod_check(t, e, &r, h, 1, 2); /* 属主才行 */
        free(h);
        if (cc) { noop(e->pid, &r, cc, &pending); break; }
        needs_exit = 1;
      }
      break;
    case __NR_fchmod: /* 不带路径；只为假 root 下的 EPERM 那一条拦它 */
      {
        /* 描述符背后是写时复制仓库里的一份内容（经共享链接只读打开的）：认不出是哪个名字开的，拆不了 —— 不让改（不改到别的副本） */
        char tgt[4096];
        if (cow_fd(t, e, (int)lr_arg(&r, 0), tgt, sizeof tgt)) { noop(e->pid, &r, -EPERM, &pending); break; }
      }
      {
        int ro = fd_ro(t, e, (int)lr_arg(&r, 0)); /* 描述符是从只读的那一层开的：EROFS */
        if (ro) { noop(e->pid, &r, ro, &pending); break; }
      }
      if (t->cli->fake_root) {
        char fh[64];
        fd_host(e, (int)lr_arg(&r, 0), fh, sizeof fh);
        long cc = own_chmod_check(t, e, &r, fh, 1, 1);
        if (cc) { noop(e->pid, &r, cc, &pending); break; }
        needs_exit = 1;
      }
      break;
#ifdef __NR_fchown
    case __NR_fchown:
      if (t->cli->fake_root) { noop(e->pid, &r, lr_syscall_chown(t, e, &r), &pending); break; }
      {
        int ro = fd_ro(t, e, (int)lr_arg(&r, 0));
        if (ro) noop(e->pid, &r, ro, &pending);
      }
      break;
#endif
    case __NR_fchownat:
      /* 假 root 下 chown 族必须「不执行、返回成功」（aarch64 的 lchown/
         fchown 都走 fchownat）。 */
      if (t->cli->fake_root) { noop(e->pid, &r, lr_syscall_chown(t, e, &r), &pending); break; }
      if ((int)lr_arg(&r, 4) & 0x1000 /* AT_EMPTY_PATH */) {
        char *pp = lr_arg(&r, 1) ? lr_read_str(e->pid, lr_arg(&r, 1)) : NULL;
        int empty = pp && !pp[0];
        free(pp);
        if (empty) {
          int ro = fd_ro(t, e, (int)lr_arg(&r, 0));
          if (ro) noop(e->pid, &r, ro, &pending);
          break;
        }
      }
      RO_CHECK(0, 1, !((int)lr_arg(&r, 4) & 0x100))
      {
        int crc = cow_break_arg(t, e, &r, 0, 1);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 1, !((int)lr_arg(&r, 4) & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      break;

#ifdef __NR_mkdir
    case __NR_mkdir: /* x86_64 才有（aarch64 是 mkdirat） */
#endif
#ifdef __NR_mknod
    case __NR_mknod: /* x86_64 才有 */
#endif
      RO_CHECK(-1, 0, 0)
      xlate_path(t, e, &r, 0, 0); /* 同 mkdirat：最后一段不跟 */
      if (own_stash_new_mode(t, e, &r, 0, (uint32_t)lr_arg(&r, 1), 1)) needs_exit = 1;
      break;

#ifdef __NR_rmdir
    case __NR_rmdir: /* x86_64 才有 */
      RO_CHECK(-1, 0, 0)
      xlate_path(t, e, &r, 0, 0);
      if (own_stash_gone(t, e, &r, 0)) needs_exit = 1;
      break;
#endif

#ifdef __NR_chmod
    case __NR_chmod: /* x86_64 才有（aarch64 是 fchmodat）；假 root 下照常执行、EPERM 装成功（见上面 fchmodat） */
      RO_CHECK(-1, 0, 1)
      {
        int crc = cow_break_arg(t, e, &r, -1, 0);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 0, 1);
      if (t->cli->fake_root) {
        char *h = host_of_arg(e, &r, 0);
        long cc = own_chmod_check(t, e, &r, h, 1, 1);
        free(h);
        if (cc) { noop(e->pid, &r, cc, &pending); break; }
        needs_exit = 1;
      }
      break;
#endif
#ifdef __NR_chown
    case __NR_chown: /* x86_64 才有（aarch64 是 fchownat）；假 root 下 no-op 照旧 */
#endif
#ifdef __NR_lchown
    case __NR_lchown:
#endif
      if (t->cli->fake_root) { noop(e->pid, &r, lr_syscall_chown(t, e, &r), &pending); break; }
      {
        int nofollow = 0;
#ifdef __NR_lchown
        nofollow = nr == __NR_lchown; /* lchown 改的是链接本身 */
#endif
        RO_CHECK(-1, 0, !nofollow)
        xlate_path(t, e, &r, 0, !nofollow);
      }
      break;

#ifdef __NR_utime
    case __NR_utime: /* x86_64 才有（aarch64 是 utimensat） */
#endif
#ifdef __NR_utimes
    case __NR_utimes:
#endif
      RO_CHECK(-1, 0, 1)
      {
        int crc = cow_break_arg(t, e, &r, -1, 0);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 0, 1);
      break;

    case __NR_renameat:
      XDEV_CHECK(0, 1, 2, 3) /* 内核的次序：先看是不是跨挂载点，再看只读 */
      RO_CHECK(0, 1, 0)
      RO_CHECK(2, 3, 0)
      stash_rename_over(t, e, &r, 2, 3);
      xlate_path(t, e, &r, 1, 0);
      xlate_path(t, e, &r, 3, 0);
      if (e->ren_ov) needs_exit = 1;
      if (own_stash_gone(t, e, &r, 3)) needs_exit = 1; /* 盖掉的那一个 */
      break;
    case __NR_renameat2:
      XDEV_CHECK(0, 1, 2, 3)
      RO_CHECK(0, 1, 0)
      RO_CHECK(2, 3, 0)
      stash_rename_over(t, e, &r, 2, 3);
      xlate_path(t, e, &r, 1, 0);
      xlate_path(t, e, &r, 3, 0);
      if (e->ren_ov) needs_exit = 1;
      if (own_stash_gone(t, e, &r, 3)) needs_exit = 1; /* 盖掉的那一个 */
      break;
#ifdef __NR_rename
    case __NR_rename: /* x86_64 才有；参数 0=old 1=new */
      XDEV_CHECK(-1, 0, -1, 1)
      RO_CHECK(-1, 0, 0)
      RO_CHECK(-1, 1, 0)
      stash_rename_over(t, e, &r, -1, 1);
      xlate_path(t, e, &r, 0, 0);
      xlate_path(t, e, &r, 1, 0);
      if (e->ren_ov) needs_exit = 1;
      if (own_stash_gone(t, e, &r, 1)) needs_exit = 1;
      break;
#endif
#ifdef __NR_link
    case __NR_link: /* x86_64 才有；参数 0=old 1=new。link 不跟随符号链接 */
      RO_CHECK(-1, 1, 0)
      XDEV_CHECK(-1, 0, -1, 1)
      if (t->cli->link2symlink) {
        int crc = cow_break_arg(t, e, &r, -1, 0);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
        int handled = 0, lrc = 0;
        char *oh = path_of(t, e, &r, -1, 0, 0);
        char *nh = path_of(t, e, &r, -1, 1, 0);
        if (oh && nh) lrc = lr_l2s_make_link(&t->l2s, oh, nh, 0, &handled);
        free(oh);
        free(nh);
        if (handled) { noop(e->pid, &r, lrc, &pending); break; }
      }
      xlate_path(t, e, &r, 0, 0);
      xlate_path(t, e, &r, 1, 0);
      break;
#endif
#ifdef __NR_unlink
    case __NR_unlink: /* x86_64 才有；l2s 记账照 unlinkat 的 AT_FDCWD 版 */
      RO_CHECK(-1, 0, 0)
      if (t->cli->link2symlink) {
        int handled = 0, lrc = 0;
        char *h = path_of(t, e, &r, -1, 0, 0);
        if (h) {
          lrc = lr_l2s_unlink(&t->l2s, h, &handled);
          free(h);
        }
        if (handled) { noop(e->pid, &r, lrc, &pending); break; }
      }
      xlate_path(t, e, &r, 0, 0);
      if (own_stash_gone(t, e, &r, 0)) needs_exit = 1;
      break;
#endif

    case __NR_statx: {
      /* statx(dirfd, path, flags, mask, buf)。stash 先于 xlate（理由见
         newfstatat）。AT_EMPTY_PATH 时 path 是空串，不走路径翻译
         （那是 fstat 的路子；stash 的 path_of 对空串返回 NULL）。 */
      stash_stat(t, e, &r, 0, 1, 4);
      int flags = (int)lr_arg(&r, 2);
      int follow = !(flags & 0x100 /* AT_SYMLINK_NOFOLLOW */);
      if ((t->cli->fake_root || lr_mnt_any_ro()) && (lr_arg(&r, 3) & (0x1000ul | 0x4000ul))) {
        char *raw = lr_arg(&r, 1) ? lr_read_str(e->pid, lr_arg(&r, 1)) : NULL;
        if (!raw || raw[0] == '\0') {
          if (flags & AT_EMPTY_PATH) e->st_mnt_sess = session_of_fd(t, e, (int)lr_arg(&r, 0));
        } else {
          char *ga = guest_abs_at(t, e, (int)lr_arg(&r, 0), raw);
          char *cg = ga ? lr_canon(view_of(t, e), t->io, ga, !follow) : NULL;
          if (cg) e->st_mnt_sess = lr_fsroot_to_session(fs_of(t, e), cg);
          free(cg);
          free(ga);
        }
        free(raw);
      }
      if (!(flags & AT_EMPTY_PATH) && (!follow || !xlate_proc_exe_path(t, e, &r, (long)(int)lr_arg(&r, 0), 1, NULL))) xlate_path(t, e, &r, 1, follow); /* 不跟的：链接本身 */
      stash_stat_host(t, e, &r, 1, (int)lr_arg(&r, 0), follow);
      needs_exit = 1;
      break;
    }

    case __NR_symlinkat:
      /* arg0 是链接内容（guest 语义的内容，不动）；arg2 是链接路径 */
      RO_CHECK(1, 2, 0)
      xlate_path(t, e, &r, 2, 0);
      if (own_stash_new(t, e, &r, 2)) needs_exit = 1;
      break;

    case __NR_truncate: {
      RO_CHECK(-1, 0, 1)
      int crc = cow_break_arg(t, e, &r, -1, 0);
      if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      xlate_path(t, e, &r, 0, 1);
      perm_fix_arg(t, e, &r, 0, O_WRONLY); /*：root 截 0000 的；截了去掉文件能力、root 截的 setuid 不去（跟带着写开一样记一笔） */
      if (e->perm_fix) needs_exit = 1;
      break;
    }

#ifdef __NR_symlink
    case __NR_symlink: /* x86_64 才有（aarch64 是 symlinkat）：参数 0 是链接内容（不动），参数 1 是链接路径 */
      RO_CHECK(-1, 1, 0)
      xlate_path(t, e, &r, 1, 0);
      if (own_stash_new(t, e, &r, 1)) needs_exit = 1;
      break;
#endif

    /* 原来没点名的几个带路径参数的：路径原样交给内核，在宿主上找一个只在 rootfs 里的文件 → ENOENT */
    case __NR_inotify_add_watch: /* node 的 fs.watch、文件监听；参数 2 带 IN_DONT_FOLLOW 就不跟最后一段 */
      xlate_path(t, e, &r, 1, !((unsigned long)lr_arg(&r, 2) & 0x02000000ul /* IN_DONT_FOLLOW */));
      break;
    case __NR_statfs:      /* df、shutil.disk_usage、fs.statfs */
      xlate_path(t, e, &r, 0, 1);
      /* 模拟的 tmpfs 里的：出口把文件系统的类型报成 tmpfs（数字照旧是背后那个盘的）。一个 tmpfs 都没挂着就不等出口 */
      stash_stat_host(t, e, &r, 0, -1, 1);
      e->statfs_buf = lr_arg(&r, 1);
      if (e->stat_host) needs_exit = 1;
      break;
    case __NR_fstatfs:
      stash_stat_host(t, e, &r, -1, (int)lr_arg(&r, 0), 1);
      e->statfs_buf = lr_arg(&r, 1);
      if (e->stat_host) needs_exit = 1;
      break;
    case __NR_getxattr:    /* 扩展属性：python 的 shutil.copy2 先 listxattr */
    case __NR_setxattr:
    case __NR_listxattr:
    case __NR_removexattr:
      if (nr == __NR_setxattr || nr == __NR_removexattr) {
        RO_CHECK(-1, 0, 1)
        int crc = cow_break_arg(t, e, &r, -1, 0);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 0, 1);
      if (t->cli->fake_root) xattr_enter(e, &r, nr, &pending);
      break;
    case __NR_lgetxattr:
    case __NR_lsetxattr:
    case __NR_llistxattr:
    case __NR_lremovexattr:
      if (nr == __NR_lsetxattr || nr == __NR_lremovexattr) {
        RO_CHECK(-1, 0, 0)
        int crc = cow_break_arg(t, e, &r, -1, 0);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 0, 0);
      if (t->cli->fake_root) xattr_enter(e, &r, nr, &pending);
      break;
    case __NR_fgetxattr: /* 过滤器只在 -0 下放它们停下来（seccomp.c）：security.*、trusted.*、我们自己的那几个名字归这边 */
    case __NR_fsetxattr:
    case __NR_flistxattr:
    case __NR_fremovexattr:
      if (t->cli->fake_root) {
        if (nr == __NR_fsetxattr || nr == __NR_fremovexattr) {
          int ro = fd_ro(t, e, (int)lr_arg(&r, 0));
          if (ro) { noop(e->pid, &r, ro, &pending); break; }
        }
        xattr_enter(e, &r, nr, &pending);
      }
      break;
    case LR_NR_FCHMODAT2: /* Linux 6.6 的 fchmodat 带 flags；参数 3 带 AT_SYMLINK_NOFOLLOW 就不跟 */
      RO_CHECK(0, 1, !((int)lr_arg(&r, 3) & 0x100))
      {
        int crc = cow_break_arg(t, e, &r, 0, 1);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 1, !((int)lr_arg(&r, 3) & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      if (t->cli->fake_root) {
        char *h = host_of_arg(e, &r, 1);
        long cc = own_chmod_check(t, e, &r, h, !((int)lr_arg(&r, 3) & 0x100), 2);
        free(h);
        if (cc) { noop(e->pid, &r, cc, &pending); break; }
        needs_exit = 1;
      }
      break;

    case __NR_utimensat: {
      if (t->cli->link2symlink) {
        /* 路径是 NULL = futimens(描述符)：背后是写时复制仓库里的一份内容就不让改（认不出是哪个名字）；带路径的先拆开 */
        char tgt[4096];
        if (!lr_arg(&r, 1)) {
          if (cow_fd(t, e, (int)lr_arg(&r, 0), tgt, sizeof tgt)) { noop(e->pid, &r, -EPERM, &pending); break; }
        } else {
          int crc = cow_break_arg(t, e, &r, 0, 1);
          if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
        }
      }
      int follow = !((int)lr_arg(&r, 3) & 0x100 /* AT_SYMLINK_NOFOLLOW */);
      if (lr_arg(&r, 1)) { RO_CHECK(0, 1, follow) }
      else {
        int ro = fd_ro(t, e, (int)lr_arg(&r, 0)); /* futimens：描述符是从只读的那一层开的 → EROFS */
        if (ro) { noop(e->pid, &r, ro, &pending); break; }
      }
      xlate_path(t, e, &r, 1, follow);
      break;
    }

    case __NR_getdents64:
#ifdef __NR_getdents
    case __NR_getdents: /* x86_64 的老格式 */
#endif
      e->gd_fd = (int)lr_arg(&r, 0);
      needs_exit = 1;
      break;

    case __NR_bind:
    case __NR_connect:
      xlate_sockaddr(t, e, &r, nr == __NR_bind, &pending);
      if (nr == __NR_bind && t->cli->fake_root && pending == LR_NO_PENDING) {
        /* bind 出来的 socket 文件归建的那个：翻好的地址里那条宿主路径 */
        struct sockaddr_un sa;
        unsigned long len = lr_arg(&r, 2);
        memset(&sa, 0, sizeof sa);
        if (len > offsetof(struct sockaddr_un, sun_path) && len <= sizeof sa && lr_read_mem(e->pid, lr_arg(&r, 1), &sa, len) == 0 &&
            sa.sun_family == AF_UNIX && sa.sun_path[0] == '/') {
          struct stat st;
          sa.sun_path[sizeof sa.sun_path - 1] = 0;
          free(e->own_new);
          e->own_new = lstat(sa.sun_path, &st) == 0 ? NULL : strdup(sa.sun_path);
          if (e->own_new) needs_exit = 1;
        }
      }
      break;
    case __NR_sendto:
      xlate_sendto(t, e, &r, &pending);
      break;
    case __NR_sendmsg:
      xlate_sendmsg(t, e, &r, &pending);
      break;
    case __NR_sendmmsg:
      if (xlate_sendmmsg(t, e, &r, &pending)) needs_exit = 1;
      break;
#ifdef __NR_accept
    case __NR_accept: /* 安卓给 App 的过滤器 TRAP 它、tracer 在 SIGSYS 那一停换成 accept4 重来（tracer.c）：那一次再进这里 */
#endif
    case __NR_accept4:
      if (lr_unixsock_stash_out(&k_unixsock_mem, e, lr_arg(&r, 1), lr_arg(&r, 2), &e->sa_buf, &e->sa_lenp, &e->sa_cap)) needs_exit = 1;
      break;
    case __NR_recvfrom:
      if (lr_unixsock_stash_out(&k_unixsock_mem, e, lr_arg(&r, 4), lr_arg(&r, 5), &e->sa_buf, &e->sa_lenp, &e->sa_cap)) needs_exit = 1;
      break;
    case __NR_recvmsg:
      if (stash_recvmsg(e, lr_arg(&r, 1), t->cli->fake_root)) needs_exit = 1;
      break;
    case __NR_recvmmsg:
      if (stash_recvmmsg(e, lr_arg(&r, 1), (unsigned int)lr_arg(&r, 2), t->cli->fake_root)) needs_exit = 1;
      break;

    /* 第二批没点名的（2026-11-19那张「两边都不翻」的表里的）。App 的用户调它们多半只拿到 EPERM / ENOSYS
       （要特权、或者安卓的过滤器里没有），可路径不翻的话报的是「宿主上没有这个文件」，而不是内核真正的答案 */
    case __NR_fanotify_mark: /* (fanotify_fd, flags, mask, dirfd, path)：flags 带 FAN_MARK_DONT_FOLLOW 就不跟；path 可以是 NULL */
      if (lr_arg(&r, 4)) xlate_path(t, e, &r, 4, !((unsigned)lr_arg(&r, 1) & 0x4 /* FAN_MARK_DONT_FOLLOW */));
      break;
    case __NR_quotactl: /* (cmd, special, id, addr)：special 是块设备的路径（有的命令给 NULL） */
      if (lr_arg(&r, 1)) xlate_path(t, e, &r, 1, 1);
      break;
    case __NR_swapon:
    case __NR_swapoff:
      xlate_path(t, e, &r, 0, 1);
      break;
    case __NR_acct: /* 给 NULL 是关掉记账 */
      if (lr_arg(&r, 0)) xlate_path(t, e, &r, 0, 1);
      break;
#ifdef __NR_futimesat
    case __NR_futimesat: /* x86_64 才有：(dirfd, path, times)；path 是 NULL 时改的是 dirfd 本身 */
      if (lr_arg(&r, 1)) {
        int crc = cow_break_arg(t, e, &r, 0, 1);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
        xlate_path(t, e, &r, 1, 1);
      } else if (t->cli->link2symlink) {
        char tgt[4096];
        if (cow_fd(t, e, (int)lr_arg(&r, 0), tgt, sizeof tgt)) noop(e->pid, &r, -EPERM, &pending);
      }
      break;
#endif
    case 463: /* setxattrat(dirfd, path, at_flags, name, args, size)，Linux 6.13，号各架构统一 */
    case 464: /* getxattrat */
    case 465: /* listxattrat */
    case 466: /* removexattrat */
    {
      int fl = (int)lr_arg(&r, 2);
      int empty = 0;
      if (fl & AT_EMPTY_PATH) {
        char *g = lr_read_str(e->pid, lr_arg(&r, 1));
        empty = g && !g[0];
        free(g);
      }
      if (!empty) {
        if (nr == 463 || nr == 466) {
          int crc = cow_break_arg(t, e, &r, 0, 1);
          if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
        }
        xlate_path(t, e, &r, 1, !(fl & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      }
      if (t->cli->fake_root) { /* security.*、trusted.*、我们自己的那几个名字、列表（见 xattr_emulate） */
        char fh[64], *host = NULL;
        if (empty) fd_host(e, (int)lr_arg(&r, 0), fh, sizeof fh), host = fh;
        else host = host_of_arg(e, &r, 1);
        const int follow = empty || !(fl & 0x100);
        int handled = 0;
        long xr = 0;
        if (nr == 465) {
          xr = xattr_emulate(e, 2, host, follow, 0, lr_arg(&r, 3), lr_arg(&r, 4), 0, &handled);
        } else if (nr == 466) {
          xr = xattr_emulate(e, 3, host, follow, lr_arg(&r, 3), 0, 0, 0, &handled);
        } else { /* struct xattr_args { u64 value; u32 size; u32 flags; } */
          unsigned char xa[16];
          if (lr_arg(&r, 5) >= 16 && lr_read_mem(e->pid, lr_arg(&r, 4), xa, 16) == 0) {
            uint64_t v;
            uint32_t sz, xf;
            memcpy(&v, xa, 8);
            memcpy(&sz, xa + 8, 4);
            memcpy(&xf, xa + 12, 4);
            xr = xattr_emulate(e, nr == 463 ? 1 : 0, host, follow, lr_arg(&r, 3), (unsigned long)v, sz, (int)xf, &handled);
          }
        }
        if (host != fh) free(host);
        if (handled) noop(e->pid, &r, xr, &pending);
      }
      break;
    }
    case 468: /* file_getattr(dirfd, path, attr, size, at_flags)，Linux 6.17 */
    case 469: /* file_setattr */
    {
      int fl = (int)lr_arg(&r, 4);
      if (nr == 469) {
        int crc = cow_break_arg(t, e, &r, 0, 1);
        if (crc < 0) { noop(e->pid, &r, crc, &pending); break; }
      }
      xlate_path(t, e, &r, 1, !(fl & 0x100 /* AT_SYMLINK_NOFOLLOW */)); /* 空路径（AT_EMPTY_PATH）xlate_path 自己不动 */
      break;
    }

    case __NR_name_to_handle_at: /* (dirfd, path, handle, mount_id, flags)：带 AT_SYMLINK_FOLLOW 才跟最后一段 */
      xlate_path(t, e, &r, 1, ((int)lr_arg(&r, 4) & 0x400 /* AT_SYMLINK_FOLLOW */) != 0);
      break;

    /* mount 那一族：假 root 下模拟（do_mount 那几个）；不是假 root 就翻路径、交给内核 */
    case __NR_mount:
      if (t->cli->fake_root) { noop(e->pid, &r, do_mount(t, e, &r), &pending); break; }
      if (lr_arg(&r, 3) & (LR_MS_BIND | LR_MS_MOVE)) xlate_path(t, e, &r, 0, 1); /* 别的类型的「源」不是路径 */
      xlate_path(t, e, &r, 1, 1);
      break;
    case __NR_umount2:
      if (t->cli->fake_root) { noop(e->pid, &r, do_umount(t, e, &r), &pending); break; }
      xlate_path(t, e, &r, 0, !((int)lr_arg(&r, 1) & LR_UMOUNT_NOFOLLOW));
      break;
    case __NR_chroot:
      if (t->cli->fake_root) { noop(e->pid, &r, do_chroot(t, e, &r), &pending); break; }
      xlate_path(t, e, &r, 0, 1);
      break;
    case __NR_pivot_root:
      if (t->cli->fake_root) { noop(e->pid, &r, do_pivot_root(t, e, &r), &pending); break; }
      xlate_path(t, e, &r, 0, 1);
      xlate_path(t, e, &r, 1, 1);
      break;
    /* New mount API (Linux 5.2+) and statmount(2)/listmount(2). */
    case 428: /* open_tree(dirfd, path, flags) */
      if (t->cli->fake_root && (lr_arg(&r, 2) & 1 /* OPEN_TREE_CLONE */)) {
        int orc = do_open_tree_common(t, e, &r, 0);
        if (orc <= 0) noop(e->pid, &r, orc, &pending);
        break;
      }
      xlate_path(t, e, &r, 1, !((int)lr_arg(&r, 2) & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      break;
    case 429: /* move_mount(from_dirfd, from_path, to_dirfd, to_path, flags) */
      if (t->cli->fake_root) { noop(e->pid, &r, do_move_mount(t, e, &r), &pending); break; }
      {
        unsigned fl = (unsigned)lr_arg(&r, 4);
        xlate_path(t, e, &r, 1, (fl & 0x1 /* MOVE_MOUNT_F_SYMLINKS */) != 0);
        xlate_path(t, e, &r, 3, (fl & 0x10 /* MOVE_MOUNT_T_SYMLINKS */) != 0);
      }
      break;
    case 430: /* fsopen(fsname, flags) */
      if (t->cli->fake_root) {
        int orc = do_fsopen(t, e, &r);
        if (orc <= 0) noop(e->pid, &r, orc, &pending);
        break;
      }
      break;
    case 431: /* fsconfig(fd, cmd, key, value, aux) */
      if (t->cli->fake_root) { noop(e->pid, &r, do_fsconfig(t, e, &r), &pending); break; }
      break;
    case 432: /* fsmount(fs_fd, flags, attr_flags) */
      if (t->cli->fake_root) {
        int orc = do_fsmount(t, e, &r);
        if (orc <= 0) noop(e->pid, &r, orc, &pending);
        break;
      }
      break;
    case 433: /* fspick(dirfd, path, flags) */
      if (t->cli->fake_root) {
        int orc = do_fspick(t, e, &r);
        if (orc <= 0) noop(e->pid, &r, orc, &pending);
        break;
      }
      xlate_path(t, e, &r, 1, !((unsigned)lr_arg(&r, 2) & 0x2 /* FSPICK_SYMLINK_NOFOLLOW */));
      break;
    case 442: /* mount_setattr(dirfd, path, flags, attr, size) */
      if (t->cli->fake_root) { noop(e->pid, &r, do_mount_setattr(t, e, &r), &pending); break; }
      xlate_path(t, e, &r, 1, !((int)lr_arg(&r, 2) & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      break;
    case 467: /* open_tree_attr(dirfd, path, flags, attr, size) */
      if (t->cli->fake_root && (lr_arg(&r, 2) & 1 /* OPEN_TREE_CLONE */)) {
        int orc = do_open_tree_common(t, e, &r, 1);
        if (orc <= 0) noop(e->pid, &r, orc, &pending);
        break;
      }
      if (t->cli->fake_root && lr_arg(&r, 3)) { noop(e->pid, &r, -EINVAL, &pending); break; }
      xlate_path(t, e, &r, 1, !((int)lr_arg(&r, 2) & 0x100 /* AT_SYMLINK_NOFOLLOW */));
      break;
    case 457: /* statmount(req, buf, bufsize, flags) */
      if (t->cli->fake_root || lr_mnt_any_ro()) { noop(e->pid, &r, do_statmount(t, e, &r), &pending); break; }
      break;
    case 458: /* listmount(req, mnt_ids, nr_mnt_ids, flags) */
      if (t->cli->fake_root || lr_mnt_any_ro()) { noop(e->pid, &r, do_listmount(t, e, &r), &pending); break; }
      break;
    case __NR_getsockname:
    case __NR_getpeername:
      /* 出口要把宿主路径换回 guest 的：buf、addrlen 的地址和调用方给的容量入口存（aarch64 出口 x0 是返回值） */
      if (lr_unixsock_stash_out(&k_unixsock_mem, e, lr_arg(&r, 1), lr_arg(&r, 2), &e->sa_buf, &e->sa_lenp, &e->sa_cap)) needs_exit = 1;
      break;

    case __NR_getcwd:
      /* aarch64 出口 x0 是返回值，buf 地址和容量必须入口存（gd_fd 同理）。 */
      e->getcwd_buf = lr_arg(&r, 0);
      e->getcwd_size = (size_t)lr_arg(&r, 1);
      needs_exit = 1;
      break;

    case __NR_uname: /* -k：出口把内核版本号那一格换掉；-0：主机名、域名照它所在的 UTS 命名空间写 */
      if (t->cli->kernel_release || t->cli->fake_root || (t->ipcd && !e->uts)) {
        e->uname_buf = lr_arg(&r, 0);
        needs_exit = 1;
      }
      break;
    case __NR_clock_gettime: /* time 命名空间：过滤器只放问那几个钟的、带着绝对时刻的停下来 */
    case __NR_clock_nanosleep:
    case __NR_sysinfo:
    case __NR_timer_create:
    case __NR_timer_settime:
    case __NR_timerfd_settime:
    case __NR_futex:
      if (t->cli->fake_root && timens_enter(t, e, &r, nr)) needs_exit = 1;
      break;
    case __NR_sethostname:
    case __NR_setdomainname:
      if (t->cli->fake_root) noop(e->pid, &r, do_sethostname(t, e, &r, nr == __NR_setdomainname), &pending); /* 不进内核 */
      break;
    case __NR_capget:
    case __NR_capset:
      if (t->cli->fake_root) noop(e->pid, &r, nr == __NR_capget ? do_capget(t, e, &r) : do_capset(e, &r), &pending); /* 不进内核 */
      break;
    case __NR_ioctl: /* nsfs 的那几个（过滤器只放这几个号的停下来）：我们的替身才管 */
      if (t->cli->fake_root && (lr_arg(&r, 1) & 0xffffff00u) == 0xb700) ns_ioctl(t, e, &r, &pending);
      break;

    case __NR_getuid:
    case __NR_geteuid:
    case __NR_getgid:
    case __NR_getegid:
    case __NR_getgroups:
      /* 假 root：报这条线程的假身份（入口就答 —— noop + 返回值） */
      if (t->cli->fake_root) {
        int h;
        noop(e->pid, &r, fakeid_get(e, &r, nr, &h), &pending);
        needs_exit = 1;
      }
      break;

    case __NR_clone:
      /* clone 带着 CLONE_NEWNS：内核不给 App 的用户办。有特权（假 root）而且没带别的命名空间时，把这一位摘掉让内核照常建孩子，
         孩子出来那一下（tracer.c 的 fork / clone 事件）给它抄一份挂载表。两个架构上 flags 都在第 0 格。 */
      e->clone_newns = 0;
      if (e->clone_cred) { lr_creds_free(e->clone_cred); free(e->clone_cred); e->clone_cred = NULL; }
      e->clone_nsflags = 0;
      lr_nsobj_unref(e->clone_newpid);
      e->clone_newpid = NULL;
      if (t->cli->fake_root && (lr_arg(&r, 0) & LR_CLONE_NEWPID) && need_pidfilt(t, e) && start_prelude(t, e, &r, 1)) return 1;
      if (t->cli->fake_root && (lr_arg(&r, 0) & LR_CLONE_NEWNET) && need_netfilt(t, e) && start_prelude(t, e, &r, 3)) return 1; /**/
      if (t->cli->fake_root) { /* pid 命名空间：unshare 过的建不了线程（EINVAL）；孩子要进的那一层 1 号已经退了 ENOMEM */
        const unsigned long fl = lr_arg(&r, 0);
        const int thr = (fl & 0x00010000ul /* CLONE_THREAD */) != 0;
        if (thr && ((fl & LR_CLONE_NEWPID) || e->pidns_c != e->pidns)) { noop(e->pid, &r, -EINVAL, &pending); break; }
        if (!thr && !(fl & LR_CLONE_NEWPID) && e->pidns_c && e->pidns_c->pdead) { noop(e->pid, &r, -ENOMEM, &pending); break; }
      }
      if (t->cli->fake_root && (lr_arg(&r, 0) & (LR_CLONE_NEWNS | LR_CLONE_NEWUSER | LR_CLONE_MISC_NS | LR_CLONE_NEWPID))) {
        /* CLONE_NEWUSER：孩子在新的一层里 —— 入口就把它的身份算好（chroot 过 EPERM、跟 CLONE_FS / CLONE_THREAD 一起
           EINVAL，照内核 copy_process 的顺序），孩子出来那一下给它（tracer.c）。CLONE_NEWNS 要孩子在它那一层有能力 */
        const unsigned long fl = lr_arg(&r, 0);
        if ((fl & (LR_CLONE_NEWNS | LR_CLONE_NEWUSER)) && (fl & (0x00000200ul /* CLONE_FS */ | 0x00010000ul /* CLONE_THREAD */))) {
          noop(e->pid, &r, -EINVAL, &pending);
          break;
        }
        if ((fl & 0x08000000ul /* CLONE_NEWIPC */) && (fl & 0x00040000ul /* CLONE_SYSVSEM */)) { noop(e->pid, &r, -EINVAL, &pending); break; }
        lr_creds_t *nc = NULL;
        if (fl & LR_CLONE_NEWUSER) {
          nc = calloc(1, sizeof *nc);
          long urc = !nc || lr_creds_copy(nc, &e->cred) != 0 ? -ENOMEM : lr_creds_unshare_user(nc, chrooted(t, e));
          if (urc) {
            if (nc) { lr_creds_free(nc); free(nc); }
            noop(e->pid, &r, urc, &pending);
            break;
          }
        }
        if ((fl & (LR_CLONE_NEWNS | LR_CLONE_MISC_NS | LR_CLONE_NEWPID)) && !lr_creds_capable(nc ? nc : &e->cred, LR_CAP_SYS_ADMIN)) {
          if (nc) { lr_creds_free(nc); free(nc); }
          noop(e->pid, &r, -EPERM, &pending);
          break;
        }
        if (fl & LR_CLONE_NEWPID) { /* 孩子是新的一层的 1 号（挂在自己在的那一层下面；孩子进的那个已经换过的 EINVAL） */
          long pe = 0;
          e->clone_newpid = lr_pidns_new(e->pidns, e->pidns_c, nc ? nc->ns : e->cred.ns, &pe);
          if (e->clone_newpid) lr_pidns_keep(e->clone_newpid);
          if (!e->clone_newpid) {
            if (nc) { lr_creds_free(nc); free(nc); }
            noop(e->pid, &r, pe, &pending);
            break;
          }
        }
        lr_set_arg(&r, 0, fl & ~(LR_CLONE_NEWNS | LR_CLONE_NEWUSER | LR_CLONE_MISC_NS | LR_CLONE_NEWPID));
        e->clone_newns = (fl & LR_CLONE_NEWNS) != 0;
        e->clone_cred = nc;
        e->clone_nsflags = fl & LR_CLONE_MISC_NS; /* UTS / IPC / cgroup：孩子出来那一下另建 */
      }
      break;
#ifdef __NR_fork
    case __NR_fork:
#endif
#ifdef __NR_vfork
    case __NR_vfork:
#endif
      e->clone_newns = 0;
      needs_exit = 0;
      if (t->cli->fake_root && e->pidns_c && e->pidns_c->pdead) noop(e->pid, &r, -ENOMEM, &pending); /**/
      break;

    case __NR_setns: {
      int urc = 0; /* 用户命名空间的替身 */
      if (t->cli->fake_root) {
        lr_tracee_t *ptgt = NULL;
        int sfd = (int)lr_arg(&r, 0), stype = (int)lr_arg(&r, 1);
        if (pidfd_target(t, e, sfd, &ptgt)) {
          if (ptgt && stype && !((unsigned)stype & ~LR_CLONE_ALL_NS)) {
            if ((stype & LR_CLONE_NEWPID) && ptgt->pidns && need_pidfilt(t, e) && start_prelude(t, e, &r, 1)) return 1;
            if ((stype & LR_CLONE_NEWNET) && ptgt->netns && need_netfilt(t, e) && start_prelude(t, e, &r, 3)) return 1;
          }
          setns_pidfd(t, e, &r, ptgt, stype, &pending);
          needs_exit = 1;
          break;
        }
      }
      if (t->cli->fake_root && need_pidfilt(t, e)) { /* 进别的 pid 命名空间（孩子进）之前先装那一层的过滤器 */
        lr_nsobj_t *po = misc_by_fd(e, (int)lr_arg(&r, 0));
        if (po && po->type == LR_NS_PID && start_prelude(t, e, &r, 1)) return 1;
      }
      if (t->cli->fake_root && need_netfilt(t, e)) { /* 进别的网络命名空间之前先装那一层的过滤器 */
        lr_nsobj_t *po = misc_by_fd(e, (int)lr_arg(&r, 0));
        if (po && po->type == LR_NS_NET && po != g_init_ns[5] && start_prelude(t, e, &r, 3)) return 1;
      }
      if (t->cli->fake_root && setns_user(t, e, (int)lr_arg(&r, 0), (int)lr_arg(&r, 1), &urc)) { noop(e->pid, &r, urc, &pending); break; }
      if (t->cli->fake_root && setns_misc(t, e, (int)lr_arg(&r, 0), (int)lr_arg(&r, 1), &urc)) { noop(e->pid, &r, urc, &pending); break; } /**/
      int src = do_setns(t, e, &r, &pending);
      if (src < 0) noop(e->pid, &r, src, &pending);
      if (src != 0) needs_exit = 1;
      break;
    }
    case __NR_unshare: {
      unsigned long rest = 0;
      if (t->cli->fake_root && (lr_arg(&r, 0) & LR_CLONE_NEWPID) && need_pidfilt(t, e) && start_prelude(t, e, &r, 1)) return 1; /**/
      if (t->cli->fake_root && (lr_arg(&r, 0) & LR_CLONE_NEWNET) && need_netfilt(t, e) && start_prelude(t, e, &r, 3)) return 1; /**/
      int urc = do_unshare_ns(t, e, lr_arg(&r, 0), &rest);
      if (urc < 0) noop(e->pid, &r, urc, &pending);
      else if (urc > 0 && rest == 0) noop(e->pid, &r, 0, &pending);
      else if (urc > 0) lr_set_arg(&r, 0, rest);
      break;
    }

    case __NR_clone3:
      /* clone3 → ENOSYS，让 glibc/musl 回退到 clone（触发 TRACECLONE）。 */
      noop(e->pid, &r, -ENOSYS, &pending);
      break;

    /* io_uring：回 ENOSYS —— 「这个内核没有」，用它的程序都带着退路（Docker 默认的 seccomp 也是这么挡的）。
       它是一条**绕开系统调用**的路：打开、改名、删除、连 Unix socket 全走共享的环形队列，ptrace 一条都看不见 ——
       路径不翻译（客体的绝对路径直接落在宿主上，rootfs 外面够得着）、写时复制的共享文件不拆开。
       seccomp 加速下过滤器直接回（seccomp.c，连停都不停）；这里是纯 ptrace 那条。安卓给 App 的过滤器多半本来就 TRAP 它（没核过），那一停照旧回 ENOSYS。 */
    case LR_NR_IO_URING_SETUP:
    case LR_NR_IO_URING_SETUP + 1: /* io_uring_enter */
    case LR_NR_IO_URING_SETUP + 2: /* io_uring_register */
      noop(e->pid, &r, -ENOSYS, &pending);
      break;

    /* 假 root：getres* / set*id 那族照这条线程的假身份答（不进内核），fchown 不执行、回成功 */
    default:
      if (t->cli->fake_root) {
        switch (nr) {
#ifdef __NR_getresuid
          case __NR_getresuid:
#endif
#ifdef __NR_getresgid
          case __NR_getresgid:
#endif
          {
            int h;
            noop(e->pid, &r, fakeid_get(e, &r, nr, &h), &pending);
            break;
          }
#ifdef __NR_setuid
          case __NR_setuid:
#endif
#ifdef __NR_setgid
          case __NR_setgid:
#endif
#ifdef __NR_setreuid
          case __NR_setreuid:
#endif
#ifdef __NR_setregid
          case __NR_setregid:
#endif
#ifdef __NR_setresuid
          case __NR_setresuid:
#endif
#ifdef __NR_setresgid
          case __NR_setresgid:
#endif
#ifdef __NR_setgroups
          case __NR_setgroups:
#endif
#ifdef __NR_setfsuid
          case __NR_setfsuid:
#endif
#ifdef __NR_setfsgid
          case __NR_setfsgid:
#endif
          {
            /* 纯 ptrace 下走这里（seccomp 加速下这几个是 TRAP、走 tracer.c 的 SIGSYS 那一停）：照内核规矩改假身份 */
            int h;
            noop(e->pid, &r, fakeid_set(e, &r, nr, &h), &pending);
            break;
          }
        }
      }
      break;
  }

  if (pending != LR_NO_PENDING) {
    e->pending_ret = pending;
    needs_exit = 1;
  }
  if (e->idf_open || e->idf_dup || e->idf_unlink) needs_exit = 1; /* 出口登记描述符号 / 删合成文件 */
  /* 这一轮要 scratch 没要到（没有区、在用的段占满了、区被 guest 自己拆了）：参数翻好了也写不进去，
     原样放行就是拿没翻译的 guest 路径去碰宿主 —— 让它回 ENOMEM（tracee.h 的 lr_scratch_t）。 */
  if (e->scratch_oom) {
    static int warned;
    if (!warned || t->verbose >= 1) {
      warned = 1;
      fprintf(stderr, "leanroot warning: no scratch memory in pid %d to rewrite syscall %lu; it fails with ENOMEM\n",
              e->pid, nr);
    }
    noop(e->pid, &r, -ENOMEM, &pending);
    e->pending_ret = pending;
    needs_exit = 1;
  }
  /* 路径参数翻译不出来：**不原样放行**。原来 xlate_path 返回 -1、调用方忽略，没翻译的客体路径就交给了内核；
     leanroot 不 chroot，绝对路径会落到 rootfs 外面。跟 scratch_oom 一样让这条系统调用回错。 */
  if (e->xlate_fail) {
    noop(e->pid, &r, e->xlate_fail, &pending);
    e->pending_ret = pending;
    needs_exit = 1;
  }
  if (pid_ne) needs_exit = 1;
  if (save_args(e, &r0, &r)) needs_exit = 1;
  lr_setregs(e->pid, &r);
  return needs_exit;
}

/* ── 出口 ───────────────────────────────────────────────────────────── */

static void handle_readlink_exit(lr_tracer_t *t, lr_tracee_t *e, lr_regs_t *r) {
  long rc = lr_ret(r);
  if (rc > 0 && e->rl_buf && e->rl_bufsiz > 0) {
    /* 读的是哪个进程的：/proc/<别的 pid>/exe、cwd 原来一律报成自己的 */
    lr_tracee_t *who = e->rl_pid == e->pid ? e : (e->rl_pid ? lr_tracee_find(&t->tracees, e->rl_pid) : NULL);
    if (e->rl_is_cwd && who) {
      char *hcwd = tracee_cwd(who->pid);
      if (hcwd) {
        char *pref = who->cwd_guest ? session_to_view(t, e, who->cwd_guest) : NULL;
        char *gcwd = lr_host_to_guest_pref(view_of(t, e), hcwd, pref, NULL);
        free(pref);
        if (gcwd) {
          size_t gl = strlen(gcwd);
          size_t copy_len = gl < e->rl_bufsiz ? gl : e->rl_bufsiz;
          lr_write_mem(e->pid, e->rl_buf, gcwd, copy_len);
          lr_set_ret(r, (long)copy_len);
          free(gcwd);
        }
        free(hcwd);
      }
    } else if (e->rl_is_exe && who && who->guest_exe) {
      /* 不是我们跟着的进程（宿主上的、已经没了的）：落到下面「普通符号链接」那一支，照内核给的反翻译 */
      char *gexe = lr_host_to_guest(view_of(t, e), who->guest_exe);
      const char *out = gexe ? gexe : who->guest_exe;
      size_t gl = strlen(out);
      size_t copy_len = gl < e->rl_bufsiz ? gl : e->rl_bufsiz;
      lr_write_mem(e->pid, e->rl_buf, out, copy_len);
      lr_set_ret(r, (long)copy_len);
      free(gexe);
    } else {
      /* 普通符号链接：安全读入 rc 字节（readlink 不保证以 null 结尾） */
      char *h = malloc((size_t)rc + 1);
      if (h) {
        if (lr_read_mem(e->pid, e->rl_buf, h, (size_t)rc) == 0) {
          h[rc] = '\0';
          char *g = NULL;
          if (t->cli->link2symlink && e->rl_fd >= 0) {
            int deleted = 0;
            size_t hl = strlen(h);
            char *h_clean = h;
            if (hl > 10 && strcmp(h + hl - 10, " (deleted)") == 0) {
              deleted = 1;
              h_clean = malloc(hl - 9);
              if (h_clean) {
                memcpy(h_clean, h, hl - 10);
                h_clean[hl - 10] = '\0';
              }
            }
            if (h_clean) {
              const lr_pathcfg_t *v = view_of(t, e);
              char norm[4096];
              if (in_l2s_norm(v, h_clean, norm, sizeof norm)) {
                pid_t tg = who ? tg_of(who) : e->rl_pid;
                if (tg <= 0) tg = tg_of(e);
                const char *fh = l2s_fd_lookup(v, tg, e->rl_fd, h_clean);
                if (fh) {
                  g = lr_host_to_guest(v, fh);
                  if (g && deleted) {
                    size_t gl = strlen(g);
                    char *gd = realloc(g, gl + 11);
                    if (gd) { memcpy(gd + gl, " (deleted)", 11); g = gd; }
                  }
                }
              }
              if (h_clean != h) free(h_clean);
            }
          }
          if (!g) {
            char *pref = NULL;
            if (e->rl_fd >= 0 && who) {
              char *sp = alias_dir_session(t, who, e->rl_fd);
              if (sp) {
                pref = session_to_view(t, e, sp);
                free(sp);
              }
            }
            g = lr_host_to_guest_pref(view_of(t, e), h, pref, NULL);
            free(pref);
          }
          if (g) {
            size_t gl = strlen(g);
            size_t copy_len = gl < e->rl_bufsiz ? gl : e->rl_bufsiz;
            lr_write_mem(e->pid, e->rl_buf, g, copy_len);
            lr_set_ret(r, (long)copy_len);
            free(g);
          }
        }
        free(h);
      }
    }
  }
  e->rl_is_exe = 0;
  e->rl_is_cwd = 0;
  e->rl_pid = 0;
  e->rl_fd = -1;
  e->rl_buf = 0;
  e->rl_bufsiz = 0;
}

void lr_syscall_exit(lr_tracer_t *t, lr_tracee_t *e) {
  own_set_current(t, e); /* own_proc、System V 记下的号 */
  lr_path_set_tracee(e->pid); /* 路径解析要知道是替谁解的（/proc/self/cwd、fd 后面还有段时，path.c） */
  lr_regs_t r;
  if (lr_getregs(e->pid, &r) != 0) { e->arg_saved = 0; return; }
  if (e->prelude) { finish_prelude(t, e, &r); return; } /* 替它做的那一条做完了：原来那一条重来 */
  if (e->perm_fix) { /* 临时开出来的属主位改回去 */
    chmod(e->perm_fix, e->perm_fix_mode);
    free(e->perm_fix);
    e->perm_fix = NULL;
  }
  if (e->idf_open || e->idf_dup || e->idf_unlink) idf_exit(t, e, lr_ret(&r), e->pending_ret == LR_NO_PENDING); /* 用户命名空间 */
  if (e->op_guest) { /* open 一族 / chdir 入口记下的：成功了进账（描述符的账） */
    if (e->pending_ret == LR_NO_PENDING) op_exit(t, e, lr_ret(&r));
    free(e->op_guest);
    e->op_guest = NULL;
  }
  if (e->chdir_guest || e->chdir_clear) {
    const long crc = e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1;
    if (crc == 0) set_cwd_of_group(t, e, e->chdir_guest);
    free(e->chdir_guest);
    e->chdir_guest = NULL;
    e->chdir_clear = 0;
  }
  if (e->dir_open_guest) {
    const long orc = e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1;
    if (orc >= 0) {
      struct stat st;
      if (live_stat(e->pid, (int)orc, &st) == 0 && S_ISDIR(st.st_mode))
        alias_fd_add(tg_of(e), (int)orc, &st, e->dir_open_guest);
    }
    free(e->dir_open_guest);
    e->dir_open_guest = NULL;
  }
  if (e->l2s_open_host) { /* -l：打开的是 l2s/cow 链接，成功后进 l2s_fd 表 */
    const long orc = e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1;
    if (orc >= 0 && e->l2s_open_target) l2s_fd_add(tg_of(e), (int)orc, e->l2s_open_host, e->l2s_open_target);
    free(e->l2s_open_host);
    e->l2s_open_host = NULL;
    free(e->l2s_open_target);
    e->l2s_open_target = NULL;
  }
  if (e->own_new || e->own_gone) { /* 文件的属主：新建成了的记成建的那个；删掉了的内存那一格作废 */
    const long orc = e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1;
    if (e->own_new && orc >= 0) own_created(e, e->own_new);
    free(e->own_new);
    e->own_new = NULL;
    if (e->own_gone && orc == 0) lr_owner_mem_forget(e->own_gone_dev, e->own_gone_ino);
    e->own_gone = 0;
  }
  if (e->tclock) timens_exit(e, e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1); /* time 命名空间 */
  if (e->net_op) net_exit(t, e, e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1); /* 网络命名空间 */
  if ((e->nl_op == NL_SOCKET || e->nl_op == NL_SEND) && e->pending_ret == LR_NO_PENDING && nl_exit(t, e, &r)) return; /* rtnetlink：后面补了一条 */
  if (e->sec_pending || e->sec_pending_strict) sec_exit(t, e, e->pending_ret == LR_NO_PENDING ? lr_ret(&r) : -1); /**/
  if (e->pending_ret != LR_NO_PENDING) {
    lr_set_ret(&r, e->pending_ret);
    e->pending_ret = LR_NO_PENDING;
    restore_args(e, &r, lr_syscall(&r));
    lr_setregs(e->pid, &r);
    return;
  }
  if (e->sfd_buf) sfd_read_exit(t, e, lr_ret(&r)); /**/
  if (e->stw_on) stw_exit(t, e, lr_ret(&r));       /**/
  {
    const unsigned long xnr = lr_syscall(&r);
    if (t->cli->fake_root && (xnr == __NR_signalfd4
#ifdef __NR_signalfd
                              || xnr == __NR_signalfd
#endif
                              ) && (long)lr_ret(&r) >= 0) {
      sfd_note(tg_of(e), (int)lr_ret(&r));
      if (t->seccomp_on && !e->trace_all && !e->pid_traceall && !fdfilt_has(e, (int)lr_ret(&r), 0) && start_postlude_sfd(t, e, &r, (int)lr_ret(&r))) return;
    }
  }
  if (e->peercred_buf) { /* SO_PEERCRED：在 pid 命名空间翻号之前办（要宿主上的号） */
    const unsigned long b = e->peercred_buf;
    e->peercred_buf = 0;
    struct { int32_t pid; uint32_t uid, gid; } uc;
    uint32_t ku, kg, len = 0;
    memset(&uc, 0, sizeof uc);
    /* 内核只抄了 len 那么多（给 8 个字节的只有 pid、uid）：照那么多改回去（原来一律写 12 个 —— 缓冲区只有 8 个的写出界） */
    if (lr_ret(&r) == 0 && lr_read_mem(e->pid, e->pc_lenp, &len, sizeof len) == 0 && len >= 8) {
      if (len > sizeof uc) len = sizeof uc;
      if (lr_read_mem(e->pid, b, &uc, len) == 0 && uc.pid > 0) {
        /* 那一刻记下的；没记着的照它现在的（原来的做法） */
        const lr_pcsnap_t *s = lr_pc_find(uc.pid, lr_net_ino(e->pid, e->pc_fd));
        if (s ? (ku = s->kuid, kg = s->kgid, 1) : lr_eids_of_hostpid(t, uc.pid, uc.uid, &ku, &kg)) {
          uc.uid = lr_creds_show(&e->cred, LR_ID_UID, ku);
          uc.gid = lr_creds_show(&e->cred, LR_ID_GID, kg);
          lr_write_mem(e->pid, b, &uc, len);
        }
      }
    }
  }
  if (e->pc_op) pc_exit(t, e, &r); /* listen / connect / socketpair 拍快照、SO_PEERGROUPS：也在 pid 命名空间翻号之前 */
  if (e->wait_info) { /* waitid 的 si_uid：在 pid 命名空间翻号之前办（要宿主上的号） */
    const unsigned long ip = e->wait_info;
    e->wait_info = 0;
    siginfo_t si;
    uint32_t ku;
    if (lr_ret(&r) == 0 && lr_read_mem(e->pid, ip, &si, sizeof si) == 0 && si.si_signo == SIGCHLD && si.si_pid > 0 &&
        lr_cred_of_hostpid(t, si.si_pid, si.si_uid, &ku)) {
      const uint32_t u = lr_creds_show(&e->cred, LR_ID_UID, ku);
      if (u != (uint32_t)si.si_uid) {
        si.si_uid = u;
        lr_write_mem(e->pid, ip, &si, sizeof si);
      }
    }
  }
  if (e->pid_exit) { /* pid 命名空间：结果照那一层翻 */
    lr_pidns_exit(t, e, &r);
    lr_setregs(e->pid, &r);
  }
  lr_gptrace_wait_exit(t, e, &r);
  unsigned long nr = lr_syscall(&r);
  long rc = lr_ret(&r);
  if (t->verbose >= 3) {
    /* DEBUG：openat / read 出口的关键现场 */
    if (nr == __NR_openat) {
      char *p = lr_read_str(e->pid, lr_arg(&r, 1));
      fprintf(stderr, "[tracer] openat EXIT pid=%d rc=%ld path=%s\n", e->pid, rc, p ? p : "(unreadable)");
      free(p);
    } else if (nr == __NR_read && rc > 0) {
      char buf[96];
      size_t w = (size_t)rc < 64 ? (size_t)rc : 64;
      if (lr_read_mem(e->pid, lr_arg(&r, 1), buf, w) == 0) {
        buf[w] = 0;
        for (size_t i = 0; i < w; i++) if (buf[i] == '\n') buf[i] = '|';
        fprintf(stderr, "[tracer] read EXIT pid=%d fd=%ld n=%ld head=[%.64s]\n", e->pid, lr_arg(&r, 0), rc, buf);
      }
    }
  }

  switch (nr) {
    case __NR_fchmodat:
    case __NR_fchmod:
    case LR_NR_FCHMODAT2:
#ifdef __NR_chmod
    case __NR_chmod:
#endif
      /* Under fake root, mask EPERM as success (file mode remains unchanged);
         Android SELinux 禁对 devpts 字符设备 chmod 回 EACCES（入口已核属主并确认 S_ISCHR）同样装成功 */
      if (t->cli->fake_root && (rc == -EPERM || (rc == -EACCES && e->chmod_chr_ok))) {
        lr_set_ret(&r, 0);
        lr_setregs(e->pid, &r);
      }
      if (e->acl_chmod_host) {
        if (rc == 0) {
          unsigned char abuf[4 + LR_ACL_MAX_ENTRIES * 8];
          ssize_t an = e->acl_chmod_follow
                           ? getxattr(e->acl_chmod_host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, abuf, sizeof abuf)
                           : lgetxattr(e->acl_chmod_host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, abuf, sizeof abuf);
          if (an > 0 && lr_acl_chmod(abuf, (size_t)an, e->acl_chmod_mode) == 0) {
            if (e->acl_chmod_follow)
              (void)setxattr(e->acl_chmod_host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, abuf, (size_t)an, 0);
            else
              (void)lsetxattr(e->acl_chmod_host, LR_XATTR_MAPPED LR_ACL_XATTR_ACCESS, abuf, (size_t)an, 0);
          }
        }
        free(e->acl_chmod_host);
        e->acl_chmod_host = NULL;
      }
      e->chmod_chr_ok = 0;
      break;
    case __NR_getsockname:
    case __NR_getpeername:
      sockname_exit(t, e, rc == 0);
      break;
#ifdef __NR_accept
    case __NR_accept:
#endif
    case __NR_accept4:
    case __NR_recvfrom:
      sockname_exit(t, e, rc >= 0);
      break;
    case __NR_recvmsg:
      sockname_exit(t, e, rc >= 0);
      scm_recv_exit(t, e, rc >= 0); /**/
      break;
    case __NR_recvmmsg:
      recvmmsg_exit(t, e, rc);
      break;
    case __NR_sendmmsg:
      sendmmsg_exit(e, rc);
      break;

    case __NR_statfs:
    case __NR_fstatfs:
      if (e->stat_host) {
        if (rc == 0 && e->statfs_buf && lr_tmpfs_of_host(e->stat_host)) {
          uint64_t magic = 0x01021994; /* TMPFS_MAGIC；struct statfs 的 f_type 在最前面，64 位上是 8 字节 */
          lr_write_mem(e->pid, e->statfs_buf, &magic, sizeof magic);
        }
        free(e->stat_host);
        e->stat_host = NULL;
      }
      e->statfs_buf = 0;
      break;

    case __NR_uname:
      /* struct new_utsname：六格各 65 字节，release 是第三格（偏移 130）。整格写满：后面不留原来那个号的尾巴 */
      if (rc == 0 && t->cli->kernel_release && e->uname_buf) {
        char rel[65];
        memset(rel, 0, sizeof rel);
        strncpy(rel, t->cli->kernel_release, sizeof rel - 1);
        lr_write_mem(e->pid, e->uname_buf + 130, rel, sizeof rel);
      }
      if (rc == 0 && e->uname_buf) {
        if (t->ipcd && !e->uts) {
          char nn[LR_IPCD_UTS_LEN + 1], dn[LR_IPCD_UTS_LEN + 1];
          if (lr_ipcd_uts_get(t->ipcd, nn, dn) == 0) {
            lr_write_mem(e->pid, e->uname_buf + 65, nn, sizeof nn);
            lr_write_mem(e->pid, e->uname_buf + 325, dn, sizeof dn);
          }
        } else if (t->cli->fake_root) { /* nodename 第二格（偏移 65）、domainname 第六格（偏移 325） */
          lr_nsobj_t *u = misc_of(t, e, LR_NS_UTS);
          if (u) {
            lr_write_mem(e->pid, e->uname_buf + 65, u->nodename, sizeof u->nodename);
            lr_write_mem(e->pid, e->uname_buf + 325, u->domainname, sizeof u->domainname);
          }
        }
      }
      e->uname_buf = 0;
      break;

    case __NR_getcwd:
      if (rc > 0 || (rc == -ERANGE && e->getcwd_buf && e->getcwd_size > 0)) {
        /* 把 buffer 里的宿主路径反翻译回 guest。buf 地址和容量用入口存的
           getcwd_buf / getcwd_size —— aarch64 出口 x0 是返回值。 */
        char *h = rc > 0 ? lr_read_str(e->pid, e->getcwd_buf) : tracee_cwd(e->pid);
        if (h) {
          const lr_pathcfg_t *v = view_of(t, e);
          int reach = 1;
          char *pref = cwd_pref_in_view(t, e);
          char *g = lr_host_to_guest_pref(v, h, pref, &reach);
          free(pref);
          if (!reach && fs_of(t, e)->root[1] != '\0') {
            /* chroot 之后 cwd 留在新根外面：真内核的 getcwd 报 ENOENT（不能把宿主路径报出去） */
            lr_set_ret(&r, -ENOENT);
          } else if (g) {
            size_t l = strlen(g) + 1;
            if (l <= e->getcwd_size) {
              lr_write_mem(e->pid, e->getcwd_buf, g, l);
              lr_set_ret(&r, (long)l);
            } else {
              lr_set_ret(&r, -ERANGE);
            }
            free(g);
          }
          free(h);
        }
      }
      e->getcwd_buf = 0;
      e->getcwd_size = 0;
      break;

    case __NR_readlinkat:
#ifdef __NR_readlink
    case __NR_readlink:
#endif
      handle_readlink_exit(t, e, &r);
      break;

#ifdef __NR_prctl
    case __NR_prctl: /* PR_SET_AUXV(0x41555856)：内核把 saved_auxv 写进用户 buffer（GET 语义），
                        出口把 buffer 里的 AT_EXECFN(31) 换成 guest_exe。
                        exec 的是 loader，原值 = loader 路径，uutils 的 rustix
                        拿它当 execfn，basename 对不上 argv0 就报
                        "unknown program 'leanroot-loader'"。 */
      if (rc >= 0 && lr_arg(&r, 0) == 0x41555856 && e->guest_exe) {
        unsigned long addr = lr_arg(&r, 1);
        unsigned long len = lr_arg(&r, 2);
        unsigned char buf[1024];
        size_t n = len < sizeof buf ? (size_t)len : sizeof buf;
        if (lr_read_mem(e->pid, addr, buf, n) == 0) {
          unsigned long *v = (unsigned long *)buf;
          size_t words = n / sizeof(unsigned long);
          for (size_t i = 0; i + 1 < words; i += 2) {
            if (v[i] == 31 && v[i + 1] != 0) { /* AT_EXECFN */
              /* 这个指针交给 guest 之后它什么时候读、读几次都不归我们管，不能放在轮流收回的段里
                 （原来放在滚着用的区里，迟早被别的路径盖掉）—— 放区头不进账的那块 */
              unsigned long exe_ptr = lr_tracee_scratch_pin(e, e->guest_exe);
              if (exe_ptr) {
                lr_write_mem(e->pid, addr + (i + 1) * sizeof(unsigned long), &exe_ptr, sizeof exe_ptr);
                if (t->verbose >= 3)
                  fprintf(stderr, "[tracer] prctl exit: AT_EXECFN patched -> [%s]\n", e->guest_exe);
              }
              break;
            }
            if (v[i] == 0) break;
          }
        }
      }
      break;
#endif

    /* -l：stat 族出口把 l2s 链接报回普通文件 + 记账数；-0：属主报 0 */
    case __NR_newfstatat:
      fake_stat_exit(t, e, &r, 2);
      break;
    case __NR_statx:
      fake_statx_exit(t, e, &r);
      break;
    case __NR_fstat:
      fake_stat_exit(t, e, &r, 1);
      break;
#ifdef __NR_stat
    case __NR_stat:
      fake_stat_exit(t, e, &r, 1);
      break;
#endif
#ifdef __NR_lstat
    case __NR_lstat:
      fake_stat_exit(t, e, &r, 1);
      break;
#endif

    /* -l：rename 成功覆盖了一个 l2s 链接 → 记账数 -1（归零收真文件）。
       入口 stash 过 target；失败或没 stash 就什么都不做。 */
    case __NR_renameat:
    case __NR_renameat2:
      if (rc == 0 && e->ren_ov) {
        lr_l2s_drop_target(&t->l2s, e->ren_ov);
        free(e->ren_ov);
        e->ren_ov = NULL;
      }
      break;

    /* -l：getdents 出口的 d_type 跟着 lstat 走（0004 的行为） */
    case __NR_getdents64:
      if (pid_dirent_exit(t, e, &r, 0)) return; /* 一个都没剩：这一条重来 */
      fake_dirent_exit(t, e, &r, 0);
      break;
#ifdef __NR_getdents
    case __NR_getdents:
      if (pid_dirent_exit(t, e, &r, 1)) return;
      fake_dirent_exit(t, e, &r, 1);
      break;
#endif

    /* 假 root：id 那族报这条线程的假身份 */
    default:
      if (t->cli->fake_root) {
        /* 入口没答到的（正常走不到：入口都 noop 了）：照样报假身份。原来 getres* 这里往第一个指针里写了 3 个 unsigned long（24 字节），
           而它是三个各 4 字节的 uid_t 指针 */
        int h;
        long v = fakeid_get(e, &r, nr, &h);
        if (h) lr_set_ret(&r, v);
      }
      break;
  }

  if (e->nl_op == NL_RECV) nl_recv_exit(e, lr_ret(&r)); /* rtnetlink 的来源：别的出口处理之后 */
  /* 最后才改回参数寄存器：上面那些出口处理读的 lr_arg 还是入口改过之后的（stat 的 buf 地址核对之类） */
  restore_args(e, &r, nr);
  lr_setregs(e->pid, &r);
}

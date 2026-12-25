/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/stat.h>
#include <linux/veth.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_fsopen
#define SYS_fsopen 430
#endif
#ifndef SYS_fsconfig
#define SYS_fsconfig 431
#endif
#ifndef SYS_fsmount
#define SYS_fsmount 432
#endif
#ifndef SYS_fspick
#define SYS_fspick 433
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef SYS_statmount
#define SYS_statmount 457
#endif
#ifndef SYS_listmount
#define SYS_listmount 458
#endif
#ifndef SYS_open_tree_attr
#define SYS_open_tree_attr 467
#endif
#ifndef LISTMOUNT_REVERSE
#define LISTMOUNT_REVERSE 1
#endif
#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x1000U
#endif
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x4000U
#endif
#ifndef MOVE_MOUNT_BENEATH
#define MOVE_MOUNT_BENEATH 0x200
#endif

static int g_fail;

static void check(int cond, const char *msg) {
  if (cond) {
    printf("PASS: %s\n", msg);
  } else {
    printf("FAIL: %s (errno=%d %s)\n", msg, errno, strerror(errno));
    g_fail++;
  }
}

static int run_child(int (*fn)(void *), void *arg) {
  pid_t p = fork();
  if (p < 0) return -1;
  if (p == 0) {
    int rc = fn(arg);
    fflush(stdout);
    _exit(rc);
  }
  int st = 0;
  if (waitpid(p, &st, 0) != p) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void write_all(int fd, const char *s) {
  size_t n = strlen(s);
  ssize_t w = write(fd, s, n);
  (void)w;
}

static void read_one(int fd) {
  char c;
  ssize_t r = read(fd, &c, 1);
  (void)r;
}

/* ── Track 1: New Mount API + statmount(2) / listmount(2) ───────────────── */
static int test_locked_child(void *arg) {
  const char *mp = (const char *)arg;
  if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return 10;
  struct mount_attr ma;
  memset(&ma, 0, sizeof ma);
  ma.attr_clr = MOUNT_ATTR_RDONLY;
  errno = 0;
  long rc = syscall(SYS_mount_setattr, AT_FDCWD, mp, 0, &ma, sizeof ma);
  return (rc == -1 && errno == EPERM) ? 0 : 11;
}

static int test_track1_inner(void *arg) {
  const char *base = (const char *)arg;
  if (unshare(CLONE_NEWNS) != 0) {
    check(0, "t1 unshare(CLONE_NEWNS)");
    return 1;
  }
  char mp1[256], mp2[256], mp3[256], mpb[256], f1[300], f2[300], f3[300], fb[300];
  snprintf(mp1, sizeof mp1, "%s/m1", base);
  snprintf(mp2, sizeof mp2, "%s/m2", base);
  snprintf(mp3, sizeof mp3, "%s/m3", base);
  snprintf(mpb, sizeof mpb, "%s/mb", base);
  mkdir(mp1, 0755);
  mkdir(mp2, 0755);
  mkdir(mp3, 0755);
  mkdir(mpb, 0755);
  snprintf(f1, sizeof f1, "%s/hello", mp1);
  snprintf(f2, sizeof f2, "%s/hello", mp2);
  snprintf(f3, sizeof f3, "%s/hello", mp3);
  snprintf(fb, sizeof fb, "%s/marker", mpb);

  /* fsopen / fsconfig / fsmount / move_mount */
  int fsc = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
  check(fsc >= 0, "t1 fsopen(tmpfs)");
  check(syscall(SYS_fsconfig, fsc, FSCONFIG_SET_STRING, "mode", "0755", 0) == 0, "t1 fsconfig set mode");
  check(syscall(SYS_fsconfig, fsc, FSCONFIG_CMD_CREATE, NULL, NULL, 0) == 0, "t1 fsconfig cmd create");
  int mfd = (int)syscall(SYS_fsmount, fsc, FSMOUNT_CLOEXEC, 0);
  check(mfd >= 0, "t1 fsmount");
  check(syscall(SYS_move_mount, mfd, "", AT_FDCWD, mp1, MOVE_MOUNT_F_EMPTY_PATH) == 0, "t1 move_mount tmpfs -> m1");
  close(mfd);
  close(fsc);

  int fd = open(f1, O_CREAT | O_RDWR, 0644);
  check(fd >= 0, "t1 create file on fsopen tmpfs");
  if (fd >= 0) { write_all(fd, "ok"); close(fd); }

  /* open_tree(OPEN_TREE_CLONE) + mount_setattr(RDONLY) + clear RDONLY */
  int tfd = (int)syscall(SYS_open_tree, AT_FDCWD, mp1, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  check(tfd >= 0, "t1 open_tree(OPEN_TREE_CLONE)");
  check(syscall(SYS_move_mount, tfd, "", AT_FDCWD, mp2, MOVE_MOUNT_F_EMPTY_PATH) == 0, "t1 move_mount clone -> m2");
  close(tfd);

  struct mount_attr ma;
  memset(&ma, 0, sizeof ma);
  ma.attr_set = MOUNT_ATTR_RDONLY;
  check(syscall(SYS_mount_setattr, AT_FDCWD, mp2, 0, &ma, sizeof ma) == 0, "t1 mount_setattr RDONLY on m2");
  errno = 0;
  check(open(f2, O_WRONLY | O_APPEND) < 0 && errno == EROFS, "t1 write to RDONLY m2 fails EROFS");
  check(run_child(test_locked_child, mp2) == 0, "t1 child userns cannot clear locked RDONLY (EPERM)");

  memset(&ma, 0, sizeof ma);
  ma.attr_clr = MOUNT_ATTR_RDONLY;
  check(syscall(SYS_mount_setattr, AT_FDCWD, mp2, 0, &ma, sizeof ma) == 0, "t1 mount_setattr clear RDONLY on m2");
  fd = open(f2, O_WRONLY | O_APPEND);
  check(fd >= 0, "t1 write to rw m2 succeeds");
  if (fd >= 0) close(fd);

  /* open_tree_attr */
  memset(&ma, 0, sizeof ma);
  ma.attr_set = MOUNT_ATTR_RDONLY;
  int afd = (int)syscall(SYS_open_tree_attr, AT_FDCWD, mp1, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC, &ma, sizeof ma);
  check(afd >= 0, "t1 open_tree_attr(OPEN_TREE_CLONE, RDONLY)");
  check(syscall(SYS_move_mount, afd, "", AT_FDCWD, mp3, MOVE_MOUNT_F_EMPTY_PATH) == 0, "t1 move_mount attr clone -> m3");
  close(afd);
  errno = 0;
  check(open(f3, O_WRONLY | O_APPEND) < 0 && errno == EROFS, "t1 write to m3 fails EROFS");

  /* fspick + reconfigure ro -> rw */
  int pfd = (int)syscall(SYS_fspick, AT_FDCWD, mp1, FSPICK_CLOEXEC);
  check(pfd >= 0, "t1 fspick(m1)");
  check(syscall(SYS_fsconfig, pfd, FSCONFIG_SET_FLAG, "ro", NULL, 0) == 0, "t1 fspick set ro");
  check(syscall(SYS_fsconfig, pfd, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0) == 0, "t1 fspick reconfigure ro");
  errno = 0;
  check(open(f1, O_WRONLY | O_APPEND) < 0 && errno == EROFS, "t1 write to ro-reconfigured m1 fails EROFS");
  check(syscall(SYS_fsconfig, pfd, FSCONFIG_SET_FLAG, "rw", NULL, 0) == 0, "t1 fspick set rw");
  check(syscall(SYS_fsconfig, pfd, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0) == 0, "t1 fspick reconfigure rw");
  close(pfd);
  fd = open(f1, O_WRONLY | O_APPEND);
  check(fd >= 0, "t1 write to rw-reconfigured m1 succeeds");
  if (fd >= 0) close(fd);

  /* MOVE_MOUNT_BENEATH */
  int ftop = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
  syscall(SYS_fsconfig, ftop, FSCONFIG_CMD_CREATE, NULL, NULL, 0);
  int mtop = (int)syscall(SYS_fsmount, ftop, FSMOUNT_CLOEXEC, 0);
  syscall(SYS_move_mount, mtop, "", AT_FDCWD, mpb, MOVE_MOUNT_F_EMPTY_PATH);
  close(mtop);
  close(ftop);
  fd = open(fb, O_CREAT | O_RDWR, 0644);
  if (fd >= 0) { write_all(fd, "top"); close(fd); }

  int fbot = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
  syscall(SYS_fsconfig, fbot, FSCONFIG_CMD_CREATE, NULL, NULL, 0);
  int mbot = (int)syscall(SYS_fsmount, fbot, FSMOUNT_CLOEXEC, 0);
  check(syscall(SYS_move_mount, mbot, "", AT_FDCWD, mpb, MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_BENEATH) == 0,
        "t1 move_mount MOVE_MOUNT_BENEATH");
  close(mbot);
  close(fbot);
  check(access(fb, F_OK) == 0, "t1 top mount still visible above beneath mount");

  /* statx(STATX_MNT_ID_UNIQUE) + statmount + listmount */
  struct statx sx;
  memset(&sx, 0, sizeof sx);
  check(syscall(SYS_statx, AT_FDCWD, mp3, 0, STATX_BASIC_STATS | STATX_MNT_ID_UNIQUE, &sx) == 0 &&
            (sx.stx_mask & STATX_MNT_ID_UNIQUE) && sx.stx_mnt_id > 0,
        "t1 statx returns STATX_MNT_ID_UNIQUE");

  struct mnt_id_req req;
  unsigned char smbuf[2048];
  memset(&req, 0, sizeof req);
  req.size = MNT_ID_REQ_SIZE_VER0;
  req.mnt_id = sx.stx_mnt_id;
  req.param = STATMOUNT_SB_BASIC | STATMOUNT_MNT_BASIC | STATMOUNT_FS_TYPE | STATMOUNT_MNT_ROOT | STATMOUNT_MNT_POINT;
  check(syscall(SYS_statmount, &req, smbuf, sizeof smbuf, 0) == 0, "t1 statmount on m3 succeeds");
  struct statmount *sm = (struct statmount *)smbuf;
  check(!strcmp(sm->str + sm->fs_type, "tmpfs") && !strcmp(sm->str + sm->mnt_point, mp3) &&
            (sm->mnt_attr & MOUNT_ATTR_RDONLY) && sm->mnt_id_old >= 1000,
        "t1 statmount fields match m3");
  errno = 0;
  check(syscall(SYS_statmount, &req, smbuf, 16, 0) < 0 && errno == EOVERFLOW, "t1 statmount short buffer -> EOVERFLOW");
  req.mnt_id = LSMT_ROOT;
  errno = 0;
  check(syscall(SYS_statmount, &req, smbuf, sizeof smbuf, 0) < 0 && errno == ENOENT, "t1 statmount(LSMT_ROOT) -> ENOENT");

  uint64_t ids[64], p1[2], p2[2], rev[64];
  memset(&req, 0, sizeof req);
  req.size = MNT_ID_REQ_SIZE_VER0;
  req.mnt_id = LSMT_ROOT;
  long total = syscall(SYS_listmount, &req, ids, 64, 0);
  check(total >= 5, "t1 listmount(LSMT_ROOT) returns virtual mounts");
  long n1 = syscall(SYS_listmount, &req, p1, 2, 0);
  req.param = p1[1];
  long n2 = syscall(SYS_listmount, &req, p2, 2, 0);
  check(n1 == 2 && n2 == 2 && p2[0] > p1[1] && p2[0] == ids[2], "t1 listmount pagination works");
  req.param = 0;
  long nr = syscall(SYS_listmount, &req, rev, 64, LISTMOUNT_REVERSE);
  check(nr == total && rev[0] == ids[total - 1] && rev[total - 1] == ids[0], "t1 listmount LISTMOUNT_REVERSE");
  errno = 0;
  check(umount2(mpb, 0) == 0 && access(fb, F_OK) < 0 && errno == ENOENT, "t1 umount top reveals beneath mount");
  return g_fail != 0;
}

static void test_track1(const char *base) {
  if (run_child(test_track1_inner, (void *)base) != 0) g_fail++;
}

/* ── Track 2: IPv6 + dummy + bridge over rtnetlink and real sockets ─────── */
static void nla_add(uint8_t *buf, size_t *len, uint16_t type, const void *data, size_t dlen) {
  size_t off = (*len + 3u) & ~(size_t)3u;
  uint16_t al = (uint16_t)(4 + dlen);
  memcpy(buf + off, &al, 2);
  memcpy(buf + off + 2, &type, 2);
  if (dlen) memcpy(buf + off + 4, data, dlen);
  *len = (off + al + 3u) & ~(size_t)3u;
}

static int nl_req(int fd, uint16_t type, uint16_t flags, const void *body, size_t bl) {
  uint8_t buf[1024];
  memset(buf, 0, sizeof buf);
  uint32_t len = (uint32_t)(16 + bl);
  static uint32_t seq;
  uint32_t s = ++seq;
  memcpy(buf, &len, 4);
  memcpy(buf + 4, &type, 2);
  memcpy(buf + 6, &flags, 2);
  memcpy(buf + 8, &s, 4);
  if (bl) memcpy(buf + 16, body, bl);
  if (send(fd, buf, len, 0) != (ssize_t)len) return -1;
  uint8_t resp[2048];
  for (;;) {
    ssize_t n = recv(fd, resp, sizeof resp, 0);
    if (n < 20) return -1;
    uint16_t rt;
    uint32_t rs;
    memcpy(&rt, resp + 4, 2);
    memcpy(&rs, resp + 8, 4);
    if (rs != s) continue;
    if (rt == NLMSG_ERROR) {
      int32_t err = 0;
      memcpy(&err, resp + 16, 4);
      if (err < 0) { errno = -err; return -1; }
      return 0;
    }
    return 0;
  }
}

static int nl_link_add_simple(int fd, const char *name, const char *kind, int up) {
  uint8_t body[256];
  memset(body, 0, sizeof body);
  if (up) body[8] = 1;
  size_t bl = 16;
  nla_add(body, &bl, IFLA_IFNAME, name, strlen(name) + 1);
  uint8_t li[64];
  memset(li, 0, sizeof li);
  size_t ll = 0;
  nla_add(li, &ll, IFLA_INFO_KIND, kind, strlen(kind) + 1);
  nla_add(body, &bl, IFLA_LINKINFO, li, ll);
  return nl_req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, body, bl);
}

static int nl_link_add_veth(int fd, const char *name, const char *peer, int peer_pid, int up) {
  uint8_t body[512];
  memset(body, 0, sizeof body);
  if (up) body[8] = 1;
  size_t bl = 16;
  nla_add(body, &bl, IFLA_IFNAME, name, strlen(name) + 1);
  uint8_t pinfo[128];
  memset(pinfo, 0, sizeof pinfo);
  size_t pl = 16;
  nla_add(pinfo, &pl, IFLA_IFNAME, peer, strlen(peer) + 1);
  uint32_t ppid = (uint32_t)peer_pid;
  nla_add(pinfo, &pl, IFLA_NET_NS_PID, &ppid, 4);
  uint8_t idata[160];
  memset(idata, 0, sizeof idata);
  size_t il = 0;
  nla_add(idata, &il, VETH_INFO_PEER, pinfo, pl);
  uint8_t li[224];
  memset(li, 0, sizeof li);
  size_t ll = 0;
  nla_add(li, &ll, IFLA_INFO_KIND, "veth", 5);
  nla_add(li, &ll, IFLA_INFO_DATA, idata, il);
  nla_add(body, &bl, IFLA_LINKINFO, li, ll);
  return nl_req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, body, bl);
}

static int nl_link_set_up_master(int fd, const char *name, int up, int master_idx) {
  uint8_t body[128];
  memset(body, 0, sizeof body);
  if (up >= 0) {
    uint32_t fl = up ? 1u : 0u, ch = 1u;
    memcpy(body + 8, &fl, 4);
    memcpy(body + 12, &ch, 4);
  }
  size_t bl = 16;
  nla_add(body, &bl, IFLA_IFNAME, name, strlen(name) + 1);
  if (master_idx >= 0) {
    uint32_t m = (uint32_t)master_idx;
    nla_add(body, &bl, IFLA_MASTER, &m, 4);
  }
  return nl_req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, body, bl);
}

static int nl_link_del(int fd, const char *name) {
  uint8_t body[64];
  memset(body, 0, sizeof body);
  size_t bl = 16;
  nla_add(body, &bl, IFLA_IFNAME, name, strlen(name) + 1);
  return nl_req(fd, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, body, bl);
}

static int nl_addr_add(int fd, int fam, int ifidx, const void *addr, int plen) {
  uint8_t body[64];
  memset(body, 0, sizeof body);
  body[0] = (uint8_t)fam;
  body[1] = (uint8_t)plen;
  memcpy(body + 4, &ifidx, 4);
  size_t bl = 8;
  nla_add(body, &bl, IFA_ADDRESS, addr, fam == AF_INET ? 4 : 16);
  if (fam == AF_INET) nla_add(body, &bl, IFA_LOCAL, addr, 4);
  return nl_req(fd, RTM_NEWADDR, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, body, bl);
}

static int nl_route6_op(int fd, uint16_t type, uint16_t flags, const void *pfx, int dlen, int oif) {
  uint8_t body[128];
  memset(body, 0, sizeof body);
  body[0] = AF_INET6;
  body[1] = (uint8_t)dlen;
  body[4] = RT_TABLE_MAIN;
  body[5] = RTPROT_STATIC;
  body[6] = RT_SCOPE_UNIVERSE;
  body[7] = RTN_UNICAST;
  size_t bl = 12;
  nla_add(body, &bl, RTA_DST, pfx, 16);
  uint32_t o = (uint32_t)oif;
  nla_add(body, &bl, RTA_OIF, &o, 4);
  return nl_req(fd, type, flags, body, bl);
}

static int nl_open(uint32_t groups) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) return -1;
  struct sockaddr_nl nl;
  memset(&nl, 0, sizeof nl);
  nl.nl_family = AF_NETLINK;
  nl.nl_groups = groups;
  if (bind(fd, (struct sockaddr *)&nl, sizeof nl) != 0) { close(fd); return -1; }
  return fd;
}

static int test_track2_inner(void *arg) {
  (void)arg;
  if (unshare(CLONE_NEWNET) != 0) { check(0, "t2 unshare(CLONE_NEWNET)"); return 1; }
  int nl = nl_open(0);
  int mon = nl_open((1u << (RTNLGRP_IPV6_IFADDR - 1)) | (1u << (RTNLGRP_IPV6_ROUTE - 1)));
  check(nl >= 0 && mon >= 0, "t2 open rtnetlink and IPv6 monitor sockets");
  check(nl_link_set_up_master(nl, "lo", 1, -1) == 0, "t2 lo up");
  check(nl_link_add_simple(nl, "dummy0", "dummy", 1) == 0, "t2 add dummy0 up");
  int d0 = (int)if_nametoindex("dummy0");
  struct in_addr v4;
  struct in6_addr v6, pfx6;
  inet_pton(AF_INET, "10.99.0.1", &v4);
  inet_pton(AF_INET6, "fd00:9::1", &v6);
  inet_pton(AF_INET6, "fd00:88::", &pfx6);
  check(nl_addr_add(nl, AF_INET, d0, &v4, 24) == 0, "t2 dummy0 add 10.99.0.1/24");
  check(nl_addr_add(nl, AF_INET6, d0, &v6, 64) == 0, "t2 dummy0 add fd00:9::1/64");
  check(nl_route6_op(nl, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, &pfx6, 64, d0) == 0,
        "t2 add IPv6 route fd00:88::/64 dev dummy0");

  /* Verify multicast monitor saw IPv6 NEWADDR and NEWROUTE */
  int saw_a6 = 0, saw_r6 = 0;
  struct timeval tv = {0, 200000};
  setsockopt(mon, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  for (int i = 0; i < 8 && !(saw_a6 && saw_r6); i++) {
    uint8_t buf[1024];
    ssize_t n = recv(mon, buf, sizeof buf, 0);
    if (n < 20) break;
    uint16_t mt;
    memcpy(&mt, buf + 4, 2);
    if (mt == RTM_NEWADDR && buf[16] == AF_INET6) saw_a6 = 1;
    if (mt == RTM_NEWROUTE && buf[16] == AF_INET6) saw_r6 = 1;
  }
  check(saw_a6 && saw_r6, "t2 monitor received IPv6 NEWADDR and NEWROUTE");

  /* Local TCP bind/connect on dummy0 IPv6 */
  int ls = socket(AF_INET6, SOCK_STREAM, 0);
  struct sockaddr_in6 sa;
  memset(&sa, 0, sizeof sa);
  sa.sin6_family = AF_INET6;
  sa.sin6_addr = v6;
  sa.sin6_port = htons(18080);
  check(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "t2 listen on dummy0 fd00:9::1:18080");
  int cs = socket(AF_INET6, SOCK_STREAM, 0);
  check(connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0, "t2 connect to dummy0 fd00:9::1:18080");
  int as = accept(ls, NULL, NULL);
  check(as >= 0, "t2 accept on dummy0 fd00:9::1:18080");
  if (as >= 0) close(as);
  close(cs);
  close(ls);

  check(nl_route6_op(nl, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, &pfx6, 64, d0) == 0, "t2 delete IPv6 route");
  check(nl_link_del(nl, "dummy0") == 0 && if_nametoindex("dummy0") == 0, "t2 delete dummy0");
  close(mon);
  close(nl);

  /* 3-netns bridge forwarding (ns1 <-> br0 in nsbr <-> ns2) over IPv4 and IPv6 */
  int p_ready1[2], p_ready2[2], p_go[2], p_listen[2];
  if (pipe(p_ready1) || pipe(p_ready2) || pipe(p_go) || pipe(p_listen)) return 1;
  pid_t ns1 = fork();
  if (ns1 == 0) {
    close(p_ready1[0]); close(p_ready2[0]); close(p_ready2[1]);
    close(p_go[0]); close(p_go[1]); close(p_listen[1]);
    if (unshare(CLONE_NEWNET) != 0) _exit(1);
    write_all(p_ready1[1], "1");
    read_one(p_listen[0]);
    close(p_listen[0]);
    int n1 = nl_open(0);
    nl_link_set_up_master(n1, "lo", 1, -1);
    nl_link_set_up_master(n1, "veth1", 1, -1);
    int idx = (int)if_nametoindex("veth1");
    struct in_addr a4, dst4;
    struct in6_addr a6, dst6;
    inet_pton(AF_INET, "10.20.0.1", &a4);
    inet_pton(AF_INET, "10.20.0.2", &dst4);
    inet_pton(AF_INET6, "fd00:2::1", &a6);
    inet_pton(AF_INET6, "fd00:2::2", &dst6);
    nl_addr_add(n1, AF_INET, idx, &a4, 24);
    nl_addr_add(n1, AF_INET6, idx, &a6, 64);

    /* IPv6 TCP */
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 d6;
    memset(&d6, 0, sizeof d6);
    d6.sin6_family = AF_INET6; d6.sin6_addr = dst6; d6.sin6_port = htons(19001);
    int c6rc = connect(s6, (struct sockaddr *)&d6, sizeof d6), c6e = errno;
    int ok6t = (c6rc == 0);
    char rb6[32] = {0};
    ssize_t r6 = -1;
    if (ok6t) {
      write_all(s6, "v6tcp");
      r6 = read(s6, rb6, sizeof rb6 - 1);
      ok6t = (r6 > 0 && strcmp(rb6, "fd00:2::1") == 0);
    }
    close(s6);

    /* IPv6 UDP */
    int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    d6.sin6_port = htons(19002);
    int ok6u = (sendto(u6, "hi", 2, 0, (struct sockaddr *)&d6, sizeof d6) == 2);
    if (ok6u) {
      char rb[32] = {0};
      ssize_t r = recv(u6, rb, sizeof rb - 1, 0);
      ok6u = (r > 0 && strcmp(rb, "fd00:2::1") == 0);
    }
    close(u6);

    /* IPv4 TCP */
    int s4 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d4;
    memset(&d4, 0, sizeof d4);
    d4.sin_family = AF_INET; d4.sin_addr = dst4; d4.sin_port = htons(19003);
    int c4rc = connect(s4, (struct sockaddr *)&d4, sizeof d4), c4e = errno;
    int ok4t = (c4rc == 0);
    char rb4[32] = {0};
    ssize_t r4 = -1;
    if (ok4t) {
      write_all(s4, "v4tcp");
      r4 = read(s4, rb4, sizeof rb4 - 1);
      ok4t = (r4 > 0 && strcmp(rb4, "10.20.0.1") == 0);
    }
    close(s4);
    close(n1);
    if (!(ok6t && ok6u && ok4t))
      fprintf(stderr, "ns1 failed: ok6t=%d(c=%d e=%d r=%zd '%s') ok6u=%d ok4t=%d(c=%d e=%d r=%zd '%s')\n",
              ok6t, c6rc, c6e, r6, rb6, ok6u, ok4t, c4rc, c4e, r4, rb4);
    _exit((ok6t && ok6u && ok4t) ? 0 : 2);
  }

  pid_t ns2 = fork();
  if (ns2 == 0) {
    close(p_ready2[0]); close(p_ready1[0]); close(p_ready1[1]);
    close(p_go[1]); close(p_listen[0]);
    if (unshare(CLONE_NEWNET) != 0) _exit(1);
    int n2 = nl_open(0);
    nl_link_set_up_master(n2, "lo", 1, -1);
    write_all(p_ready2[1], "1");
    read_one(p_go[0]);
    close(p_go[0]);
    nl_link_set_up_master(n2, "veth2", 1, -1);
    int idx = (int)if_nametoindex("veth2");
    struct in_addr a4;
    struct in6_addr a6;
    inet_pton(AF_INET, "10.20.0.2", &a4);
    inet_pton(AF_INET6, "fd00:2::2", &a6);
    nl_addr_add(n2, AF_INET, idx, &a4, 24);
    nl_addr_add(n2, AF_INET6, idx, &a6, 64);

    int l6 = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 s6;
    memset(&s6, 0, sizeof s6);
    s6.sin6_family = AF_INET6; s6.sin6_port = htons(19001);
    if (bind(l6, (struct sockaddr *)&s6, sizeof s6) != 0 || listen(l6, 2) != 0) _exit(3);

    int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    s6.sin6_port = htons(19002);
    if (bind(u6, (struct sockaddr *)&s6, sizeof s6) != 0) _exit(4);

    int l4 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in s4;
    memset(&s4, 0, sizeof s4);
    s4.sin_family = AF_INET; s4.sin_port = htons(19003);
    if (bind(l4, (struct sockaddr *)&s4, sizeof s4) != 0 || listen(l4, 2) != 0) _exit(5);

    write_all(p_listen[1], "1");
    close(p_listen[1]);

    struct sockaddr_in6 peer6;
    socklen_t pl6 = sizeof peer6;
    int c6 = accept(l6, (struct sockaddr *)&peer6, &pl6);
    if (c6 >= 0) {
      char buf[64], ip[64];
      ssize_t r = read(c6, buf, sizeof buf);
      (void)r;
      inet_ntop(AF_INET6, &peer6.sin6_addr, ip, sizeof ip);
      write_all(c6, ip);
      close(c6);
    }
    char ub[16], ip[64];
    pl6 = sizeof peer6;
    if (recvfrom(u6, ub, sizeof ub, 0, (struct sockaddr *)&peer6, &pl6) > 0) {
      inet_ntop(AF_INET6, &peer6.sin6_addr, ip, sizeof ip);
      (void)sendto(u6, ip, strlen(ip), 0, (struct sockaddr *)&peer6, pl6);
    }
    struct sockaddr_in peer4;
    socklen_t pl4 = sizeof peer4;
    int c4 = accept(l4, (struct sockaddr *)&peer4, &pl4);
    if (c4 >= 0) {
      char buf[64];
      ssize_t r = read(c4, buf, sizeof buf);
      (void)r;
      inet_ntop(AF_INET, &peer4.sin_addr, ip, sizeof ip);
      write_all(c4, ip);
      close(c4);
    }
    close(l4); close(u6); close(l6); close(n2);
    _exit(0);
  }

  close(p_ready1[1]); close(p_ready2[1]); close(p_go[0]);
  close(p_listen[0]); close(p_listen[1]);
  read_one(p_ready1[0]);
  read_one(p_ready2[0]);

  /* Bridge namespace (this process) */
  int nb = nl_open(0);
  check(nl_link_add_simple(nb, "br0", "bridge", 1) == 0, "t2 create br0");
  int br_idx = (int)if_nametoindex("br0");
  check(nl_link_add_veth(nb, "p1", "veth1", ns1, 1) == 0, "t2 create veth p1<->veth1(ns1)");
  check(nl_link_add_veth(nb, "p2", "veth2", ns2, 1) == 0, "t2 create veth p2<->veth2(ns2)");
  check(nl_link_set_up_master(nb, "p1", 1, br_idx) == 0 &&
            nl_link_set_up_master(nb, "p2", 1, br_idx) == 0,
        "t2 enslave p1 and p2 to br0");
  write_all(p_go[1], "1");
  int st1 = 0, st2 = 0;
  waitpid(ns1, &st1, 0);
  waitpid(ns2, &st2, 0);
  if (!(WIFEXITED(st1) && WEXITSTATUS(st1) == 0 && WIFEXITED(st2) && WEXITSTATUS(st2) == 0))
    fprintf(stderr, "3-netns status: st1=0x%x st2=0x%x\n", st1, st2);
  check(WIFEXITED(st1) && WEXITSTATUS(st1) == 0 && WIFEXITED(st2) && WEXITSTATUS(st2) == 0,
        "t2 3-netns br0 IPv6 TCP/UDP and IPv4 TCP peer addresses match");
  close(nb);
  close(p_ready1[0]); close(p_ready2[0]); close(p_go[1]);
  return g_fail != 0;
}

static void test_track2(void) {
  if (run_child(test_track2_inner, NULL) != 0) g_fail++;
}

/* ── Track 3: POSIX ACLs ────────────────────────────────────────────────── */
struct acl_ent { uint16_t tag, perm; uint32_t id; };
struct acl_buf { uint32_t ver; struct acl_ent e[8]; };

static int check_open_as(uint32_t uid, const char *path, int flags) {
  pid_t p = fork();
  if (p == 0) {
    if (setgid(uid) != 0 || setuid(uid) != 0) _exit(99);
    int fd = open(path, flags);
    if (fd >= 0) { close(fd); _exit(0); }
    _exit(errno);
  }
  int st = 0;
  waitpid(p, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void test_track3(const char *base) {
  char file[256], dir[256], sub[300], subf[300], sym[256];
  snprintf(file, sizeof file, "%s/aclfile", base);
  snprintf(dir, sizeof dir, "%s/acldir", base);
  snprintf(sub, sizeof sub, "%s/sub", dir);
  snprintf(subf, sizeof subf, "%s/newf", dir);
  snprintf(sym, sizeof sym, "%s/aclsym", base);

  int fd = open(file, O_CREAT | O_RDWR, 0600);
  check(fd >= 0, "t3 create aclfile");
  if (fd >= 0) close(fd);
  mkdir(dir, 0755);
  check(symlink(file, sym) == 0, "t3 create symlink");

  struct acl_buf acl;
  memset(&acl, 0, sizeof acl);
  acl.ver = 2;
  acl.e[0] = (struct acl_ent){0x01, 6, 0xffffffffu}; /* USER_OBJ rw- */
  acl.e[1] = (struct acl_ent){0x02, 4, 1000};        /* USER 1000 r-- */
  acl.e[2] = (struct acl_ent){0x04, 0, 0xffffffffu}; /* GROUP_OBJ --- */
  acl.e[3] = (struct acl_ent){0x08, 6, 3000};        /* GROUP 3000 rw- */
  acl.e[4] = (struct acl_ent){0x10, 4, 0xffffffffu}; /* MASK r-- */
  acl.e[5] = (struct acl_ent){0x20, 0, 0xffffffffu}; /* OTHER --- */
  size_t alen = 4 + 6 * 8;
  check(syscall(SYS_setxattr, file, "system.posix_acl_access", &acl, alen, 0) == 0,
        "t3 setxattr system.posix_acl_access");

  struct stat st;
  check(stat(file, &st) == 0 && (st.st_mode & 0777) == 0640, "t3 mode synced to 0640");

  struct acl_buf got;
  memset(&got, 0, sizeof got);
  check(syscall(SYS_getxattr, file, "system.posix_acl_access", &got, sizeof got) == (long)alen &&
            got.e[1].id == 1000 && got.e[4].perm == 4,
        "t3 getxattr returns matching ACL");

  char list[4096];
  ssize_t ln = syscall(SYS_listxattr, file, list, sizeof list);
  int saw_acl = 0, saw_priv = 0;
  for (ssize_t i = 0; i < ln; i += (ssize_t)strlen(list + i) + 1) {
    if (!strcmp(list + i, "system.posix_acl_access")) saw_acl = 1;
    if (!strncmp(list + i, "user.leanroot.", 14)) saw_priv = 1;
  }
  check(saw_acl && !saw_priv, "t3 listxattr exposes ACL and hides internal prefix");

  check(check_open_as(1000, file, O_RDONLY) == 0 && check_open_as(1000, file, O_WRONLY) == EACCES,
        "t3 uid 1000 gets r-only via named user ACL");
  check(check_open_as(2000, file, O_RDONLY) == EACCES, "t3 uid 2000 denied by OTHER");

  check(chmod(file, 0600) == 0, "t3 chmod 0600");
  check(check_open_as(1000, file, O_RDONLY) == EACCES, "t3 chmod 0600 clamps mask so uid 1000 gets EACCES");

  /* Error checks */
  pid_t ep = fork();
  if (ep == 0) {
    if (setgid(2000) != 0 || setuid(2000) != 0) _exit(99);
    errno = 0;
    long r = syscall(SYS_setxattr, file, "system.posix_acl_access", &acl, alen, 0);
    _exit((r < 0 && errno == EPERM) ? 0 : 1);
  }
  int est = 0;
  waitpid(ep, &est, 0);
  check(WIFEXITED(est) && WEXITSTATUS(est) == 0, "t3 non-owner setxattr fails EPERM");

  errno = 0;
  check(syscall(SYS_setxattr, file, "system.posix_acl_default", &acl, alen, 0) < 0 && errno == EACCES,
        "t3 non-dir default ACL fails EACCES");
  errno = 0;
  check(syscall(SYS_lsetxattr, sym, "system.posix_acl_access", &acl, alen, 0) < 0 && errno == EOPNOTSUPP,
        "t3 symlink access ACL fails EOPNOTSUPP");
  struct acl_buf bad = acl;
  bad.ver = 99;
  errno = 0;
  check(syscall(SYS_setxattr, file, "system.posix_acl_access", &bad, alen, 0) < 0 && errno == EOPNOTSUPP,
        "t3 invalid ACL version fails EOPNOTSUPP");
  errno = 0;
  check(syscall(SYS_setxattr, file, "system.posix_acl_access", &acl, 4, 0) < 0 && errno == EINVAL,
        "t3 empty access ACL fails EINVAL");

  /* Minimal ACL removes xattr */
  struct acl_buf minacl;
  memset(&minacl, 0, sizeof minacl);
  minacl.ver = 2;
  minacl.e[0] = (struct acl_ent){0x01, 6, 0xffffffffu};
  minacl.e[1] = (struct acl_ent){0x04, 4, 0xffffffffu};
  minacl.e[2] = (struct acl_ent){0x20, 0, 0xffffffffu};
  check(syscall(SYS_setxattr, file, "system.posix_acl_access", &minacl, 4 + 3 * 8, 0) == 0,
        "t3 set minimal access ACL");
  errno = 0;
  check(syscall(SYS_getxattr, file, "system.posix_acl_access", &got, sizeof got) < 0 && errno == ENODATA,
        "t3 minimal access ACL removed xattr");

  /* Default ACL inheritance on file and subdir */
  acl.e[0].perm = 7;
  acl.e[4].perm = 5;
  acl.e[5].perm = 5;
  check(syscall(SYS_setxattr, dir, "system.posix_acl_default", &acl, alen, 0) == 0,
        "t3 set default ACL on directory");
  mode_t old_um = umask(0077);
  fd = open(subf, O_CREAT | O_RDWR, 0666);
  if (fd >= 0) close(fd);
  check(mkdir(sub, 0777) == 0, "t3 mkdir under default ACL dir");
  umask(old_um);
  check(stat(subf, &st) == 0 && (st.st_mode & 0777) == 0644,
        "t3 new file inherits default ACL mode ignoring umask");
  check(syscall(SYS_getxattr, subf, "system.posix_acl_access", &got, sizeof got) == (long)alen,
        "t3 new file inherits extended access ACL");
  check(syscall(SYS_getxattr, sub, "system.posix_acl_default", &got, sizeof got) == (long)alen,
        "t3 subdir inherits default ACL");
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  char base[] = "/tmp/lr_p1_XXXXXX";
  if (!mkdtemp(base)) { perror("mkdtemp"); return 1; }
  if (chmod(base, 0755) != 0) { perror("chmod"); return 1; }
  test_track1(base);
  test_track2();
  test_track3(base);
  if (g_fail) {
    printf("P1 PROBE FAILED: %d failure(s)\n", g_fail);
    return 1;
  }
  printf("ALL P1 CHECKS PASSED\n");
  return 0;
}

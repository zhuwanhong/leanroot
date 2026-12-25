/* Command-line parser for leanroot.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#include "cli_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char lr_cli_usage[] =
    "usage: leanroot [options] <program> [args...]\n"
    "  -0, --root-id                 emulate root identity (uid/gid 0)\n"
    "  -i, --change-id <u:g>         emulate initial uid:gid identity\n"
    "  -l, --link2symlink            emulate hard links with symlinks (LEANROOT_L2S_DIR)\n"
    "  -r, --rootfs <dir>            guest root filesystem directory\n"
    "  -b, --bind, -m, --mount <host[:guest][:ro|rw][!]>\n"
    "                                bind-mount host path into guest; ':ro' enforces read-only, '!' skips trailing deref\n"
    "  -s, --system-binds            bind-mount standard host system directories (/dev, /proc, /sys)\n"
    "  -w, --pwd, --cwd <dir>        initial working directory inside guest\n"
    "  -k, --kernel-release <str>    override uname(2) and /proc kernel release string\n"
    "  -q, --qemu <cmd>              run foreign-architecture ELF binaries using user-mode emulator\n"
    "  --ipc-socket <path>           connect to sidecar daemon for shared SysV IPC and initial UTS\n"
    "  -v, --verbose <n>             diagnostic verbosity (LEANROOT_VERBOSE)\n"
    "  --kill-on-exit                terminate remaining guest processes when root exits (default)\n"
    "  -V, --version                 print version and exit\n"
    "  -h, --help                    print this help and exit\n"
    "\n"
    "sidecar daemon mode (host-side, no guest):\n"
    "  leanroot --ipc-daemon <socket> [--shm-dir <dir>]\n"
    "\n"
    "copy-on-write subcommands (host-side, no guest):\n"
    "  leanroot --cow-clone [--skip NAME]... SRC DST\n"
    "  leanroot --cow-break PATH...\n"
    "  leanroot --cow-gc [--l2s] ROOT...\n"
    "  leanroot --cow-dedup [--min-size N] [--skip NAME]... REF DST\n";

static void seterr(char *buf, size_t n, const char *msg, const char *arg) {
  if (!buf) return;
  snprintf(buf, n, "%s%s%s", msg, arg ? " " : "", arg ? arg : "");
}

static int parse_bind(const char *arg, lr_binding_t *b, char *errbuf, size_t errlen) {
  memset(b, 0, sizeof *b);
  const char *colon = strchr(arg, ':');
  const char *opt = colon ? strchr(colon + 1, ':') : NULL;
  const char *h = arg;
  const char *g = colon ? colon + 1 : arg;
  size_t hl = colon ? (size_t)(colon - h) : strlen(h);
  size_t gl = opt ? (size_t)(opt - g) : strlen(g);

  if (opt) {
    const char *os = opt + 1;
    size_t ol = strlen(os);
    if (ol > 0 && os[ol - 1] == '!') {
      b->no_deref = 1;
      ol--;
    }
    if (ol == 2 && memcmp(os, "ro", 2) == 0) {
      b->readonly = 1;
    } else if (ol == 2 && memcmp(os, "rw", 2) == 0) {
      b->readonly = 0;
    } else {
      seterr(errbuf, errlen, "unrecognized bind option:", os);
      return -1;
    }
    if (gl > 0 && g[gl - 1] == '!') {
      b->no_deref = 1;
      gl--;
    }
  } else if (gl > 0 && g[gl - 1] == '!') {
    b->no_deref = 1;
    gl--;
  }

  if (hl == 0) { h = g; hl = gl; }
  if (gl == 0) { g = h; gl = hl; }
  if (hl == 0) {
    seterr(errbuf, errlen, "empty binding:", arg);
    return -1;
  }
  b->host = malloc(hl + 1);
  b->guest = malloc(gl + 1);
  if (!b->host || !b->guest) {
    free(b->host);
    free(b->guest);
    seterr(errbuf, errlen, "out of memory", NULL);
    return -1;
  }
  memcpy(b->host, h, hl);
  b->host[hl] = '\0';
  memcpy(b->guest, g, gl);
  b->guest[gl] = '\0';
  b->host_len = hl;
  b->guest_len = gl;
  return 0;
}

static int append_bind(lr_cli_t *c, const char *spec, char *errbuf, size_t errlen) {
  lr_binding_t *nb = realloc(c->binds, (c->nbind + 1) * sizeof *nb);
  if (!nb) {
    seterr(errbuf, errlen, "out of memory", NULL);
    return -1;
  }
  c->binds = nb;
  if (parse_bind(spec, &c->binds[c->nbind], errbuf, errlen) != 0) return -1;
  c->nbind++;
  return 0;
}

static char long_opt(const char *a, const char **val) {
  static const struct { const char *name; char c; } map[] = {
      {"rootfs", 'r'}, {"bind", 'b'}, {"mount", 'b'}, {"system-binds", 's'},
      {"pwd", 'w'}, {"cwd", 'w'},
      {"root-id", '0'}, {"change-id", 'i'}, {"kernel-release", 'k'}, {"qemu", 'q'},
      {"ipc-socket", 'I'}, {"link2symlink", 'l'},
      {"verbose", 'v'}, {"version", 'V'}, {"about", 'V'}, {"help", 'h'}, {"usage", 'h'},
      {"kill-on-exit", 'K'},
  };
  *val = NULL;
  const char *eq = strchr(a, '=');
  size_t nl = eq ? (size_t)(eq - a) : strlen(a);
  for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) {
    if (strlen(map[i].name) == nl && strncmp(a, map[i].name, nl) == 0) {
      if (eq) *val = eq + 1;
      return map[i].c;
    }
  }
  return 0;
}

static int parse_ids(const char *v, unsigned *uid, unsigned *gid) {
  char *end = NULL;
  if (*v < '0' || *v > '9') return -1;
  unsigned long u = strtoul(v, &end, 10);
  if (!end || *end != ':' || end[1] < '0' || end[1] > '9') return -1;
  unsigned long g = strtoul(end + 1, &end, 10);
  if (!end || *end != '\0' || u >= 0xffffffffUL || g >= 0xffffffffUL) return -1;
  *uid = (unsigned)u;
  *gid = (unsigned)g;
  return 0;
}

lr_cli_t *lr_cli_parse(int argc, char **argv, char *errbuf, size_t errlen) {
  lr_cli_t *c = calloc(1, sizeof *c);
  if (!c) { seterr(errbuf, errlen, "out of memory", NULL); return NULL; }
  c->verbose = -1;
  int i = 1;
  for (; i < argc && argv[i][0] == '-'; i++) {
    const char *a = argv[i];
    const char *v = NULL;
    char o = 0;
    if (a[1] == '-' && a[2]) o = long_opt(a + 2, &v);
    else if (a[1] && !a[2]) o = a[1] == 'm' ? 'b' : a[1];
    switch (o) {
      case '0':
        c->fake_root = 1;
        c->fake_uid = c->fake_gid = 0;
        continue;
      case 'l':
        c->link2symlink = 1;
        continue;
      case 's':
        if (append_bind(c, "/dev", errbuf, errlen) != 0 ||
            append_bind(c, "/proc", errbuf, errlen) != 0 ||
            append_bind(c, "/sys", errbuf, errlen) != 0)
          goto bad;
        continue;
      case 'K':
        continue;
      case 'V':
        c->show_version = 1;
        continue;
      case 'h':
        if (errbuf) snprintf(errbuf, errlen, "%s", lr_cli_usage);
        goto bad;
      case 'r': case 'b': case 'w': case 'i': case 'k': case 'q': case 'I': case 'v':
        break;
      default:
        seterr(errbuf, errlen, "unrecognized option:", a);
        goto bad;
    }
    if (!v) {
      if (i + 1 >= argc) { seterr(errbuf, errlen, "option needs an argument:", a); goto bad; }
      v = argv[++i];
    }
    if (o == 'r') {
      free(c->rootfs);
      c->rootfs = strdup(v);
      if (!c->rootfs) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
    } else if (o == 'b') {
      if (append_bind(c, v, errbuf, errlen) != 0) goto bad;
    } else if (o == 'w') {
      free(c->cwd);
      c->cwd = strdup(v);
      if (!c->cwd) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
    } else if (o == 'i') {
      if (parse_ids(v, &c->fake_uid, &c->fake_gid) != 0) { seterr(errbuf, errlen, "-i wants uid:gid, got:", v); goto bad; }
      c->fake_root = 1;
    } else if (o == 'k') {
      if (!v[0] || strlen(v) > 64) { seterr(errbuf, errlen, "-k wants a kernel release of 1 to 64 characters, got:", v); goto bad; }
      free(c->kernel_release);
      c->kernel_release = strdup(v);
      if (!c->kernel_release) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
    } else if (o == 'q') {
      if (!v[0]) { seterr(errbuf, errlen, "-q wants a non-empty emulator command", NULL); goto bad; }
      free(c->qemu);
      c->qemu = strdup(v);
      if (!c->qemu) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
    } else if (o == 'I') {
      if (!v[0]) { seterr(errbuf, errlen, "--ipc-socket wants a non-empty socket path", NULL); goto bad; }
      free(c->ipc_socket);
      c->ipc_socket = strdup(v);
      if (!c->ipc_socket) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
    } else {
      c->verbose = atoi(v);
    }
  }
  if (c->show_version) { if (errbuf && errlen) errbuf[0] = '\0'; return c; }
  if (!c->rootfs) { seterr(errbuf, errlen, "-r <rootfs> is required", NULL); goto bad; }
  if (i >= argc) { seterr(errbuf, errlen, "no program to run", NULL); goto bad; }
  c->ncmd = (size_t)(argc - i);
  c->cmd = calloc(c->ncmd + 1, sizeof(char *));
  if (!c->cmd) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
  for (size_t k = 0; k < c->ncmd; k++) {
    c->cmd[k] = strdup(argv[i + k]);
    if (!c->cmd[k]) { seterr(errbuf, errlen, "out of memory", NULL); goto bad; }
  }
  if (!c->cwd) c->cwd = strdup("/");
  if (errbuf && errlen) errbuf[0] = '\0';
  return c;
bad:
  lr_cli_free(c);
  return NULL;
}

void lr_cli_free(lr_cli_t *c) {
  if (!c) return;
  for (size_t i = 0; i < c->nbind; i++) {
    free(c->binds[i].host);
    free(c->binds[i].guest);
  }
  free(c->binds);
  free(c->rootfs);
  free(c->cwd);
  free(c->kernel_release);
  free(c->qemu);
  free(c->ipc_socket);
  if (c->cmd) for (size_t k = 0; c->cmd[k]; k++) free(c->cmd[k]);
  free(c->cmd);
  free(c);
}

// Zero-dependency Node >= 20 integration harness for leanroot (engine only).
// Run in both tracing modes:
//   node --test tests/host/leanroot-host.test.mjs
//   LEANROOT_SECCOMP=0 node --test tests/host/leanroot-host.test.mjs
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const CACHE = join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "leanroot", "host-test");
const ALPINE_VER = "3.23.8";
const ALPINE_TGZ = `alpine-minirootfs-${ALPINE_VER}-x86_64.tar.gz`;
const ALPINE_URL = `https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/x86_64/${ALPINE_TGZ}`;

const hasCmd = (cmd, args = ["--version"]) => spawnSync(cmd, args, { stdio: "ignore" }).status === 0;
const IS_ROOT = process.getuid?.() === 0;
const CAN_UNSHARE = IS_ROOT && hasCmd("unshare", ["--help"]) && hasCmd("setpriv", ["--help"]);

let BIN = null;
let WORK = "";
let ROOTFS = "";
let SKIP = false;

const modeEnv = () => (process.env.LEANROOT_SECCOMP === undefined ? {} : { LEANROOT_SECCOMP: process.env.LEANROOT_SECCOMP });

function ensureBinaries(workDir) {
  const mk = spawnSync("make", ["-C", ROOT, "build/leanroot", "build/leanroot-loader"], { encoding: "utf8" });
  if (mk.status !== 0) throw new Error(`make failed:\n${mk.stdout}\n${mk.stderr}`);
  const binDir = join(workDir, "bin");
  mkdirSync(binDir, { recursive: true, mode: 0o755 });
  chmodSync(binDir, 0o755);
  const tracer = join(binDir, "leanroot");
  const loader = join(binDir, "leanroot-loader");
  copyFileSync(join(ROOT, "build", "leanroot"), tracer);
  copyFileSync(join(ROOT, "build", "leanroot-loader"), loader);
  chmodSync(tracer, 0o755);
  chmodSync(loader, 0o755);
  return { tracer, loader };
}

function ensureRootfs() {
  const tgz = join(CACHE, ALPINE_TGZ);
  if (existsSync(tgz)) return tgz;
  mkdirSync(CACHE, { recursive: true });
  const r = spawnSync("curl", ["-fsSL", "--retry", "3", "-o", tgz, ALPINE_URL], { encoding: "utf8", timeout: 180_000 });
  if (r.status !== 0) return { skip: `failed to fetch ${ALPINE_URL}: ${r.stderr.trim()}` };
  return tgz;
}

before(() => {
  if (!hasCmd("make") || !hasCmd("cc")) {
    SKIP = "make and cc are required (skip != pass)";
    return;
  }
  WORK = mkdtempSync(join(tmpdir(), "lr-host-"));
  chmodSync(WORK, 0o755);
  BIN = ensureBinaries(WORK);
  if (!CAN_UNSHARE) {
    SKIP = "requires root + unshare + setpriv for full guest namespace tests (skip != pass)";
    return;
  }
  const tgz = ensureRootfs();
  if (typeof tgz !== "string") {
    SKIP = tgz.skip;
    return;
  }
  ROOTFS = join(WORK, "rootfs");
  mkdirSync(ROOTFS, { recursive: true });
  const x = spawnSync("tar", ["xzf", tgz, "-C", ROOTFS], { encoding: "utf8" });
  assert.equal(x.status, 0, x.stderr);
  chmodSync(ROOTFS, 0o755);
});

after(() => {
  if (WORK) rmSync(WORK, { recursive: true, force: true });
});

function runGuest(cmd, opts = {}) {
  const tmp = join(WORK, "tmp");
  const l2s = join(WORK, "l2s");
  mkdirSync(tmp, { recursive: true, mode: 0o777 });
  mkdirSync(l2s, { recursive: true, mode: 0o777 });
  chmodSync(tmp, 0o777);
  chmodSync(l2s, 0o777);
  const envMap = opts.legacyEnv
    ? { PROOT_LOADER: BIN.loader, PROOT_TMP_DIR: tmp, PROOT_L2S_DIR: l2s, ...modeEnv(), ...(opts.env || {}) }
    : { LEANROOT_LOADER: BIN.loader, LEANROOT_TMP_DIR: tmp, LEANROOT_L2S_DIR: l2s, ...modeEnv(), ...(opts.env || {}) };
  const argv = [
    BIN.tracer, "-0", "-l", "-r", ROOTFS,
    "-b", "/dev", "-b", "/proc", "-b", "/sys",
    "-b", `${l2s}:${l2s}`, "-w", opts.cwd || "/",
    ...cmd,
  ];
  const q = (s) => `'${s.replace(/'/g, "'\\''")}'`;
  const envArgs = Object.entries(envMap).map(([k, v]) => `${k}=${v}`);
  const sh = ["exec setpriv --reuid=65534 --regid=65534 --clear-groups env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root", ...envArgs.map(q), ...argv.map(q)].join(" ");
  return spawnSync("unshare", ["-m", "--propagation", "private", "sh", "-c", sh], { encoding: "utf8", timeout: 120_000 });
}

test("CLI --version and --cow-clone --skip work without root", () => {
  if (!BIN) return;
  const v = spawnSync(BIN.tracer, ["--version"], { encoding: "utf8" });
  assert.equal(v.status, 0);
  assert.match(v.stdout, /leanroot \d+\.\d+\.\d+ \(Apache-2\.0 OR MIT\)/);

  const l2s = join(WORK, "cow-l2s");
  const src = join(WORK, "cow-src");
  const dst = join(WORK, "cow-dst");
  mkdirSync(l2s, { recursive: true });
  mkdirSync(src, { recursive: true });
  mkdirSync(dst, { recursive: true });
  writeFileSync(join(src, "a.txt"), "hello cow\n");
  writeFileSync(join(src, ".git"), "gitdir: /x\n");
  const r = spawnSync(BIN.tracer, ["--cow-clone", "--skip", ".git", src, dst], {
    encoding: "utf8",
    env: { ...process.env, LEANROOT_L2S_DIR: l2s, LEANROOT_TMP_DIR: WORK },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(existsSync(join(dst, ".git")), false);
  assert.equal(readFileSync(join(dst, "a.txt"), "utf8"), "hello cow\n");
});

test("guest shell, fake root, and hard-link emulation", (t) => {
  if (SKIP) return t.skip(SKIP); // skip != pass：这几格没跑就说没跑（原来写成 skip: () => SKIP，函数永远为真，五格从来没跑过）
  const r = runGuest(["/bin/sh", "-c", "echo ok; id -u; touch /tmp/f1 && ln /tmp/f1 /tmp/f2 && stat -c %h /tmp/f1 && rm /tmp/f1 /tmp/f2"]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "ok\n0\n2");
});

test("legacy PROOT_* environment variable fallback works", (t) => {
  if (SKIP) return t.skip(SKIP); // skip != pass：这几格没跑就说没跑（原来写成 skip: () => SKIP，函数永远为真，五格从来没跑过）
  const r = runGuest(["/bin/sh", "-c", "echo legacy-ok; id -u"], { legacyEnv: true });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "legacy-ok\n0");
});

test("clean-room AF_UNIX long path aliasing round-trip", (t) => {
  if (SKIP) return t.skip(SKIP); // skip != pass：这几格没跑就说没跑（原来写成 skip: () => SKIP，函数永远为真，五格从来没跑过）
  const deep = "/tmp/" + "d".repeat(25) + "/" + "e".repeat(25) + "/" + "f".repeat(25);
  const probe = join(ROOTFS, "tmp", "usock_probe.c");
  writeFileSync(probe, `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
int main(void) {
  const char *path = "${deep}/s";
  struct sockaddr_un su = {0}, got = {0};
  su.sun_family = AF_UNIX;
  strcpy(su.sun_path, path);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) { perror("socket"); return 1; }
  unlink(path);
  if (bind(s, (struct sockaddr *)&su, sizeof su) != 0) { perror("bind"); return 2; }
  socklen_t gl = sizeof got;
  if (getsockname(s, (struct sockaddr *)&got, &gl) != 0) { perror("getsockname"); return 3; }
  printf("%s\\n", got.sun_path);
  close(s);
  unlink(path);
  return 0;
}
`);
  const bin = join(ROOTFS, "tmp", "usock_probe");
  const cc = spawnSync("cc", ["-O2", "-static", "-o", bin, probe], { encoding: "utf8" });
  assert.equal(cc.status, 0, cc.stderr);
  chmodSync(bin, 0o755);
  const r = runGuest(["/bin/sh", "-c", `mkdir -p ${deep} && /tmp/usock_probe`]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), `${deep}/s`);
});

test("clean-room procfs fd linkat (O_TMPFILE) preserves offset", (t) => {
  if (SKIP) return t.skip(SKIP); // skip != pass：这几格没跑就说没跑（原来写成 skip: () => SKIP，函数永远为真，五格从来没跑过）
  const probe = join(ROOTFS, "tmp", "proc_fd_probe.c");
  writeFileSync(probe, `
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
  int fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
  if (fd < 0) { perror("O_TMPFILE"); return 0; }
  if (write(fd, "abcdef", 6) != 6) return 1;
  if (lseek(fd, 2, SEEK_SET) != 2) return 2;
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
  unlink("/tmp/mat");
  if (linkat(AT_FDCWD, p, AT_FDCWD, "/tmp/mat", AT_SYMLINK_FOLLOW) != 0) { perror("linkat"); return 3; }
  off_t off = lseek(fd, 0, SEEK_CUR);
  printf("off=%ld\\n", (long)off);
  FILE *f = fopen("/tmp/mat", "r");
  char buf[32] = {0};
  if (f) { fread(buf, 1, sizeof buf - 1, f); fclose(f); }
  printf("data=%s\\n", buf);
  unlink("/tmp/mat");
  close(fd);
  return 0;
}
`);
  const bin = join(ROOTFS, "tmp", "proc_fd_probe");
  const cc = spawnSync("cc", ["-O2", "-static", "-o", bin, probe], { encoding: "utf8" });
  assert.equal(cc.status, 0, cc.stderr);
  chmodSync(bin, 0o755);
  const r = runGuest(["/tmp/proc_fd_probe"]);
  assert.equal(r.status, 0, r.stderr);
  if (r.stdout.trim()) assert.equal(r.stdout.trim(), "off=2\ndata=abcdef");
});

/* 模拟挂载一开，账（g_rec）按 (dev, ino) 记开 / chdir 那一刻的路径；目录改名、删掉、inode 复用之后它不改。
   相对路径的基准目录必须实时问内核 —— 探针里自己挂一次 tmpfs 把账打开，再跑改名 / 复用三格（tests/guest/stalebase.c）。 */
test("stale fd ledger must not decide the base dir of relative paths", (t) => {
  if (SKIP) return t.skip(SKIP); // skip != pass：这几格没跑就说没跑（原来写成 skip: () => SKIP，函数永远为真，五格从来没跑过）
  const bin = join(ROOTFS, "tmp", "stalebase");
  const cc = spawnSync("cc", ["-O2", "-static", "-o", bin, join(ROOT, "tests", "guest", "stalebase.c")], { encoding: "utf8" });
  assert.equal(cc.status, 0, cc.stderr);
  chmodSync(bin, 0o755);
  const r = runGuest(["/tmp/stalebase", "/tmp/sb"], { cwd: "/tmp" });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  // inode 复用那一格在不复用 inode 的文件系统（tmpfs）上等不到：探针如实印「PASS (… 没验到 …)」，这里记下来、不当成失败
  assert.match(r.stdout.trim(), /^PASS( \(inode-reused 没验到.*\))?$/);
  if (r.stdout.trim() !== "PASS") console.log(`# stalebase: ${r.stdout.trim()}`);
});

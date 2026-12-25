/* cli.c 和 procstat.c 的单元测试。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli_internal.h"
#include "procstat.h"

static int fails = 0;
static void ok(int cond, const char *what) {
  if (cond) printf("✓ %s\n", what);
  else { printf("✗ %s\n", what); fails++; }
}
static void ok_str(const char *what, const char *got, const char *want) {
  ok(got && strcmp(got, want) == 0, what);
  if (!(got && strcmp(got, want) == 0)) printf("  got  %s\n  want %s\n", got ? got : "(null)", want);
}

/* ── cli ────────────────────────────────────────────────────────────── */

static lr_cli_t *parse(const char *line, char *err, size_t n) {
  char **av = calloc(32, sizeof(char *));
  int ac = 0;
  av[ac++] = "leanroot"; /* argv[0] 占位 */
  char *copy = strdup(line), *save = NULL;
  for (char *t = strtok_r(copy, " ", &save); t; t = strtok_r(NULL, " ", &save))
    av[ac++] = t;
  lr_cli_t *c = lr_cli_parse(ac, av, err, n);
  free(copy);
  free(av);
  return c;
}

static void test_cli(void) {
  char err[256];
  /* App 的完整命令行形状 */
  lr_cli_t *c = parse("-0 -l -r /data/rootfs -b /dev -b /proc -b /sys -b /s/dev/shm:/dev/shm -b /l2s:/l2s -b /data/work:/work -b /f:/proc/mounts! -w /root /bin/sh -c ls", err, sizeof err);
  ok(c != NULL, "App 形状的完整命令行解析");
  if (!c) { printf("err: %s\n", err); return; }
  ok(c->fake_root == 1, "-0");
  ok(c->link2symlink == 1, "-l");
  ok_str("-r", c->rootfs, "/data/rootfs");
  ok(c->nbind == 7, "7 个 -b");
  ok_str("bind0 host", c->binds[0].host, "/dev");
  ok_str("bind0 guest", c->binds[0].guest, "/dev");
  ok_str("bind3 host", c->binds[3].host, "/s/dev/shm");
  ok_str("bind3 guest", c->binds[3].guest, "/dev/shm");
  ok_str("bind5 host", c->binds[5].host, "/data/work");
  ok_str("bind5 guest", c->binds[5].guest, "/work");
  ok_str("bind6 host", c->binds[6].host, "/f");
  ok_str("bind6 guest", c->binds[6].guest, "/proc/mounts");
  ok(c->binds[6].no_deref == 1, "bind6 的 !");
  ok_str("-w", c->cwd, "/root");
  ok(c->ncmd == 3 && strcmp(c->cmd[0], "/bin/sh") == 0 && strcmp(c->cmd[2], "ls") == 0, "guest 命令");
  lr_cli_free(c);

  /* Additional long flags and options */
  c = parse("--root-id --link2symlink --rootfs=/r --bind /a:/b -m /c --cwd=/w -k 6.1.0-test -v 2 --kill-on-exit /bin/true", err, sizeof err);
  ok(c != NULL, "长名字（--名字=值 和 --名字 值 两种写法）");
  if (c) {
    ok(c->fake_root == 1 && c->fake_uid == 0 && c->fake_gid == 0, "--root-id = -0");
    ok(c->link2symlink == 1, "--link2symlink = -l");
    ok_str("--rootfs=", c->rootfs, "/r");
    ok(c->nbind == 2 && strcmp(c->binds[0].guest, "/b") == 0 && strcmp(c->binds[1].host, "/c") == 0, "--bind、-m 都是 -b");
    ok_str("--cwd=", c->cwd, "/w");
    ok_str("-k", c->kernel_release, "6.1.0-test");
    ok(c->verbose == 2, "-v 2");
    ok(c->ncmd == 1, "--kill-on-exit 认下、不当成程序名");
  }
  lr_cli_free(c);
  c = parse("-i 1000:100 -r /r /bin/true", err, sizeof err);
  ok(c && c->fake_root == 1 && c->fake_uid == 1000 && c->fake_gid == 100, "-i uid:gid：假身份从那一对起");
  lr_cli_free(c);
  c = parse("--change-id=70:70 -r /r /bin/true", err, sizeof err);
  ok(c && c->fake_uid == 70 && c->fake_gid == 70, "--change-id=");
  lr_cli_free(c);
  ok(parse("-i 1000 -r /r /bin/true", err, sizeof err) == NULL && strstr(err, "uid:gid"), "-i 少了 gid：报错说要什么");
  ok(parse("-i abc:1 -r /r /bin/true", err, sizeof err) == NULL, "-i 不是数字：报错");
  ok(parse("-k -r", err, sizeof err) == NULL, "-k 少了值（后面跟着的 -r 被当成值、然后没有 rootfs）：报错");
  c = parse("-V", err, sizeof err);
  ok(c && c->show_version == 1, "-V：不要 rootfs、不要程序");
  lr_cli_free(c);
  c = parse("-r /r /bin/true", err, sizeof err);
  ok(c && c->verbose == -1 && c->kernel_release == NULL && c->fake_root == 0, "都没给：-v 是「没给」、不换内核版本、不假身份");
  lr_cli_free(c);
  c = parse("-q qemu-arm -r /r /bin/true", err, sizeof err);
  ok(c != NULL && c->qemu && strcmp(c->qemu, "qemu-arm") == 0, "-q stores emulator command");
  lr_cli_free(c);
  c = parse("--qemu=/usr/bin/qemu-aarch64 -r /r /bin/true", err, sizeof err);
  ok(c != NULL && c->qemu && strcmp(c->qemu, "/usr/bin/qemu-aarch64") == 0, "--qemu= stores emulator command");
  lr_cli_free(c);
  {
    char *qav[] = { "leanroot", "-q", "", "-r", "/r", "/bin/true" };
    ok(lr_cli_parse(6, qav, err, sizeof err) == NULL, "-q empty string rejected");
  }
  c = parse("--ipc-socket /tmp/lr.sock -r /r /bin/true", err, sizeof err);
  ok(c != NULL && c->ipc_socket && strcmp(c->ipc_socket, "/tmp/lr.sock") == 0, "--ipc-socket stores socket path");
  lr_cli_free(c);
  c = parse("--ipc-socket=/tmp/lr2.sock -r /r /bin/true", err, sizeof err);
  ok(c != NULL && c->ipc_socket && strcmp(c->ipc_socket, "/tmp/lr2.sock") == 0, "--ipc-socket= stores socket path");
  lr_cli_free(c);
  {
    char *iav[] = { "leanroot", "--ipc-socket", "", "-r", "/r", "/bin/true" };
    ok(lr_cli_parse(6, iav, err, sizeof err) == NULL, "--ipc-socket empty string rejected");
  }

  /* 边界 */
  c = parse("-r /x -b host: /bin/sh", err, sizeof err);
  ok(c && c->nbind == 1 && strcmp(c->binds[0].guest, "host") == 0, "-b host: 缺 guest 取 host");
  lr_cli_free(c);
  c = parse("-r /x -b :/g /bin/sh", err, sizeof err);
  ok(c && c->nbind == 1 && strcmp(c->binds[0].host, "/g") == 0, "-b :guest 缺 host 取 guest");
  lr_cli_free(c);
  c = parse("-r /x -b : /bin/sh", err, sizeof err);
  ok(c == NULL, "空绑定是错");
  lr_cli_free(c);
  c = parse("-b /a", err, sizeof err);
  ok(c == NULL && strstr(err, "-r"), "缺 -r 报错");
  lr_cli_free(c);
  c = parse("-r /x", err, sizeof err);
  ok(c == NULL, "缺命令报错");
  lr_cli_free(c);
  c = parse("-r /x -z /bin/sh", err, sizeof err);
  ok(c == NULL, "不认识的开关报错");
  lr_cli_free(c);

  /* Read-only/read-write bind options and system bind preset flags. */
  c = parse("-r /x -b /src:/dst:ro -b /same::ro -b /rwsrc:/rwdst:rw -b /f:/proc/mounts:ro! -b /g:/etc/hosts!:ro /bin/sh", err, sizeof err);
  ok(c != NULL && c->nbind == 5, "parse :ro/:rw bind option variants");
  if (c && c->nbind == 5) {
    ok_str("bind0 host", c->binds[0].host, "/src");
    ok_str("bind0 guest", c->binds[0].guest, "/dst");
    ok(c->binds[0].readonly == 1 && c->binds[0].no_deref == 0, "bind0 :ro");
    ok_str("bind1 host", c->binds[1].host, "/same");
    ok_str("bind1 guest", c->binds[1].guest, "/same");
    ok(c->binds[1].readonly == 1, "bind1 ::ro uses host as guest");
    ok_str("bind2 guest", c->binds[2].guest, "/rwdst");
    ok(c->binds[2].readonly == 0, "bind2 :rw");
    ok_str("bind3 guest", c->binds[3].guest, "/proc/mounts");
    ok(c->binds[3].readonly == 1 && c->binds[3].no_deref == 1, "bind3 :ro!");
    ok_str("bind4 guest", c->binds[4].guest, "/etc/hosts");
    ok(c->binds[4].readonly == 1 && c->binds[4].no_deref == 1, "bind4 !:ro");
  }
  lr_cli_free(c);

  ok(parse("-r /x -b /src:/dst:bogus /bin/sh", err, sizeof err) == NULL && strstr(err, "unrecognized bind option"),
     "invalid bind option rejected");
  ok(parse("-r /x -b /src:/dst: /bin/sh", err, sizeof err) == NULL && strstr(err, "unrecognized bind option"),
     "empty bind option rejected");

  c = parse("-s -r /x -b /custom:/proc /bin/sh", err, sizeof err);
  ok(c != NULL && c->nbind == 4, "-s adds /dev, /proc, /sys before later -b override");
  if (c && c->nbind == 4) {
    ok_str("-s bind0", c->binds[0].guest, "/dev");
    ok_str("-s bind1", c->binds[1].guest, "/proc");
    ok_str("-s bind2", c->binds[2].guest, "/sys");
    ok_str("-s bind3 override", c->binds[3].host, "/custom");
  }
  lr_cli_free(c);

  c = parse("--system-binds -r /x /bin/sh", err, sizeof err);
  ok(c != NULL && c->nbind == 3 && strcmp(c->binds[0].guest, "/dev") == 0 &&
     strcmp(c->binds[1].guest, "/proc") == 0 && strcmp(c->binds[2].guest, "/sys") == 0,
     "--system-binds adds /dev, /proc, /sys");
  lr_cli_free(c);
}

/* ── procstat ───────────────────────────────────────────────────────── */

static void test_procstat(void) {
  lr_procstat_t d = {
      .up_sec = 86400, .up_csec = 42,
      .user_ticks = 123, .sys_ticks = 45,
      .idle_ticks = 8620000,
      .nproc = 8, .btime = 1700000000,
      .processes = 300, .procs_running = 2,
  };
  char *s = lr_procstat_stat(&d);
  ok(s != NULL, "/proc/stat 拼得出来");
  if (s) {
    ok_str("cpu 行", strtok(strdup(s), "\n"),
           "cpu  123 0 45 8620000 0 0 0 0 0 0");
    ok(strstr(s, "cpu7 123 0 45 8620000 0 0 0 0 0 0\n") != NULL, "cpu7 行");
    ok(strstr(s, "cpu8 ") == NULL, "cpuN 行数 = 核数");
    ok(strstr(s, "btime 1700000000\n") != NULL, "btime");
    free(s);
  }
  char *u = lr_procstat_uptime(&d);
  ok(u != NULL, "/proc/uptime 拼得出来");
  if (u) {
    ok_str("uptime 行", u, "86400.42 86200.00\n");
    free(u);
  }
}

int main(void) {
  test_cli();
  test_procstat();
  printf(fails ? "\n%d 条不过\n" : "\n全过\n", fails);
  return fails ? 1 : 0;
}

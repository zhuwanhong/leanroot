// Command-line parser for leanroot.
//
// Supported core flags:
//   -0  -l  -r <rootfs>  -b <host[:guest][!]>（可多个）  -w <cwd>  <cmd> [args...]
// Additional standard flags:
//   -i <uid:gid>  -k <内核版本>  -v <级别>  -V  --kill-on-exit（本来就是这样，认下不报错）
//   以及上面那几个的长名字（--rootfs --bind --mount -m --pwd --cwd --root-id --change-id --kernel-release --link2symlink --verbose --version）
// 环境变量（LEANROOT_LOADER / LEANROOT_TMP_DIR / LEANROOT_L2S_DIR）不在这里解 ——
// 那是 tracer 的事，这里只管 argv。
#ifndef LEANROOT_CLI_H
#define LEANROOT_CLI_H

#include <stddef.h>
#include "path.h"

typedef struct {
  int fake_root;          /* -0 / -i：guest 里的身份是假的（按线程记，creds.h）。-0 = 从 0:0 起；-i uid:gid = 从那一对起 */
  unsigned fake_uid, fake_gid; /* 假身份的起点（-0 是 0、0） */
  char *kernel_release;   /* -k：uname 报的内核版本号（NULL = 不动） */
  int verbose;            /* -v 给的级别（-1 = 没给，看 LEANROOT_VERBOSE） */
  int show_version;       /* -V：打一行版本就退 */
  int link2symlink;       /* -l */
  char *qemu;             /* -q / --qemu: user-mode emulator command for foreign ELF binaries */
  char *ipc_socket;       /* --ipc-socket: optional sidecar daemon socket for shared SysV IPC/UTS */
  char *rootfs;           /* -r */
  lr_binding_t *binds;    /* -b */
  size_t nbind;
  char *cwd;              /* -w */
  char **cmd;             /* 要跑的 guest 命令，argv 的剩余部分 */
  size_t ncmd;
} lr_cli_t;

/* 解析失败返回 NULL，错误写进 errbuf（至少 errlen 字节）。 */
lr_cli_t *lr_cli_parse(int argc, char **argv, char *errbuf, size_t errlen);
void lr_cli_free(lr_cli_t *c);

/* 用法文本（--help 时打）。 */
extern const char lr_cli_usage[];

#endif

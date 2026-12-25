# Architecture

`leanroot` is organized into four strict layers with zero external runtime dependencies.

## 1. Host-neutral Core (`include/leanroot/core/`, `src/core/`)

Pure C11 data structures and state machines implementing Linux semantics without calling `ptrace`:

- `creds.{h,c}`: real/effective/saved/filesystem UID/GID sets, supplementary groups, capability masks, securebits, permission checks, and `#!` interpreter parsing.
- `userns.{h,c}`: user/UTS/IPC/cgroup/mount namespace objects and UID/GID/PROJID mapping tables.
- `shmtab.{h,c}`, `semtab.{h,c}`, `msgtab.{h,c}`, `ipcperm.h`: System V shared memory, semaphore, and message queue tables.
- `bpf.{h,c}`: seccomp filter policy helpers.
- `rtnl.{h,c}`: `rtnetlink` and `SOCK_DIAG` message builders/parsers.

This layer compiles cleanly on both Linux and macOS (allowing reuse in host-side emulators or unit test runners).

## 2. Linux Engine (`include/leanroot/leanroot.h`, `src/engine/`)

- **Tracer & event loop** (`tracer.{h,c}`, `tracee.{h,c}`, `ptrace.{h,c}`, `arch.h`): `PTRACE_SEIZE` (with `PTRACE_TRACEME` fallback), `PTRACE_O_EXITKILL`, `PTRACE_O_TRACESECCOMP`, fair wait batching, group-stop `LISTEN`/`SIGCONT` handling, and `SIGSYS` translation for Android bionic seccomp blocks (e.g., rewinding `accept` to `accept4`, emulating `mount`/`umount2`/`chroot`/SysV IPC).
- **Syscall translator** (`syscalls.c`, `seccomp.{h,c}`, `path.{h,c}`, `mounts.{h,c}`, `pidns.{h,c}`, `netns.{h,c}`, `peercred.{h,c}`, `procstat.{h,c}`, `procfd.{h,c}`, `unixsock.{h,c}`):
  - Path resolution checks every component in guest space and fails closed (`-ENAMETOOLONG` / `-ENOMEM`) when translation or scratch allocation fails.
  - `procfd.{h,c}` parses `proc(5)` fd paths (`linkat(2)`, `fexecve(3)`, `execveat(2)`) and materializes `O_TMPFILE` descriptors via `pread` without changing tracee offsets.
  - `unixsock.{h,c}` translates `AF_UNIX` pathname addresses and creates atomic directory symlinks under `<tmp_dir>/us/<13-char>` (SipHash-2-4-128 + base32) when host paths exceed `sun_path` (108 bytes).
  - `l2s.{h,c}` emulates hard links via symlinks into `<l2s_dir>` with reference-counted metadata under `<tmp_dir>/.l2s-meta`, including `O_TMPFILE` materialization via `pread` without moving the tracee's file offset.
  - `cow.{h,c}` maintains a content-addressed read-only blob store under `<l2s_dir>/.cow` supporting clone (with caller-supplied `--skip NAME`), copy-on-write break, deduplication, and garbage collection.
- **Public API** (`include/leanroot/leanroot.h`, `src/engine/api.c`): opaque `lr_config_t` builder, synchronous `lr_run()`, and direct COW store helpers.

## 3. Static Loader (`src/loader/loader.c`)

A standalone `-static -nostdlib -fno-builtin` ELF executable mapped at `0x2000000000` with 16 KB segment alignment. It reads `AT_PAGESZ` dynamically from the host auxiliary vector so both 4 KB and 16 KB page kernels execute dynamically linked binaries and legacy 4 KB-aligned binaries cleanly.

Internal variables (`_LEANROOT_*`, `LEANROOT_*`, `PROOT_*`) are stripped before transferring control to the guest entrypoint (except `_LEANROOT_DEBUG`).

## 4. CLI & Android Packaging (`src/cli/`, `android/`)

- `src/cli/main.c` + `src/cli/cli.c`: thin CLI wrapper dispatching `--cow-*` subcommands directly on the host or parsing flags into `lr_tracer_run()`.
- `android/build-ndk.sh` + `android/aar/`: reproducible NDK r27b build producing `libleanroot.so` and `libleanroot-loader.so`, wrapped by `win.leancarve.leanroot.Leanroot`.

## Clean-Room Boundary

`leanroot` is not derived from PRoot. All syscall translation, `proc(5)` fd handling, and `AF_UNIX` sockaddr translation are written strictly from public Linux man pages and tested against native kernels in QEMU arm64 VMs.

# leanroot

`leanroot` is a zero-dependency C library, CLI, and Android package providing userspace `chroot`, bind mounts, emulated credentials/capabilities, Linux namespaces, System V IPC, `rtnetlink`, link-to-symlink emulation, and file-level copy-on-write cloning on unprivileged Linux and Android hosts via `ptrace` + `seccomp-bpf`.

Dual-licensed under **Apache-2.0 OR MIT**. Clean-room implementation written solely from public Linux manual pages and kernel interface specifications — not derived from PRoot.

[中文文档](README.zh-CN.md)

## Features

- **Host-neutral core library (`libleanrootcore`)**: builds on both Linux and macOS; implements credential sets, user/UTS/IPC/cgroup/time/PID/network namespace state, System V shm/sem/msg tables, BPF helper logic, and `rtnetlink` message formatting (including IPv6, dummy, and bridge interfaces).
- **Linux ptrace + seccomp engine (`libleanroot`)**: stable opaque C API (`include/leanroot/leanroot.h`) targeting `aarch64`, `x86_64`, and `riscv64`, with rootfs/bind path translation, static `nostdlib` ELF loader (`leanroot-loader`), dynamic host page size handling (4 KB and 16 KB kernels), clean-room `AF_UNIX` long-path aliasing, `link2symlink`, virtual nested guest `ptrace(2)` (supporting `strace` and `gdb` along with `/proc/<pid>/auxv` and `TracerPid` reporting), cross-architecture ELF dispatch via user-mode emulators, and a `--cow-*` copy-on-write store.
- **CLI (`leanroot`)**: `-0`, `-i u:g`, `-l`, `-r`, `-b`/`-m` (with `:ro`/`:rw` and trailing `!`), `-s`/`--system-binds`, `-w`, `-k`, `-q`/`--qemu`, `--ipc-socket`, `--ipc-daemon`, `-v`, `--kill-on-exit`, `-V`, `-h`, plus host-side `--cow-clone [--skip NAME]...`, `--cow-break`, `--cow-gc [--l2s]`, `--cow-dedup`.
- **Android reproducible build & AAR**: `android/build-ndk.sh` builds 16 KB page-aligned `libleanroot.so` and `libleanroot-loader.so` for `arm64-v8a` and `x86_64` with pinned NDK r27b hashes; `android/aar/` wraps them as `win.leancarve.leanroot:leanroot-android`.

## Quick Start

### Build & Unit Tests (Linux)

```sh
make all
make test
```

Or with CMake:

```sh
cmake -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

On macOS, CMake builds and tests `libleanrootcore` automatically.

### CLI Usage

```sh
LEANROOT_LOADER=./build/leanroot-loader \
LEANROOT_TMP_DIR=/tmp/lr-tmp \
LEANROOT_L2S_DIR=/tmp/lr-l2s \
./build/leanroot -0 -l -r ./rootfs -b /dev -b /proc -b /sys -b /tmp/lr-l2s:/tmp/lr-l2s -w / /bin/sh
```

To share System V IPC (`shm`/`sem`/`msg`) and initial UTS hostname/domainname across independent `leanroot` sessions, start `./build/leanroot --ipc-daemon /tmp/lr-ipc.sock` and pass `--ipc-socket /tmp/lr-ipc.sock` (or set `LEANROOT_IPC_SOCKET`). To execute foreign-architecture ELF binaries transparently, pass `-q "qemu-<arch> [args]"` (or set `LEANROOT_QEMU`).

Legacy `PROOT_*` environment variables (`PROOT_LOADER`, `PROOT_TMP_DIR`, `PROOT_L2S_DIR`, `PROOT_VERBOSE`, `PROOT_SECCOMP`, `PROOT_NETLINK`, `PROOT_QEMU`) are accepted as fallbacks when the corresponding `LEANROOT_*` variable is unset.

### Android NDK Build

```sh
bash android/build-ndk.sh --out-dir out
bash android/build-ndk.sh --verify out/manifest.json
```

See [docs/ANDROID.md](docs/ANDROID.md) for AAR integration details.

### QEMU arm64 Kernel Verification

```sh
bash tests/qemu/run.sh k16   # 16 KB page Debian arm64 kernel
bash tests/qemu/run.sh k4    # 4 KB page Debian arm64 kernel
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Extended Attribute Format](docs/XATTR-FORMAT.md)
- [Android Integration](docs/ANDROID.md)
- [Security Notes](docs/SECURITY.md)

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the pull request workflow, local test commands, clean-room boundary (not derived from PRoot), and **Apache-2.0 OR MIT** dual-licensing terms.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

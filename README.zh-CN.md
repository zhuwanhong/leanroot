# leanroot

`leanroot` 是一个零依赖的纯 C 核心库、CLI 工具与 Android 构建包，在无特权的 Linux 与 Android 宿主上通过 `ptrace` + `seccomp-bpf` 提供用户态 `chroot`、绑定挂载、身份与能力模拟、Linux 命名空间、System V IPC、`rtnetlink`、`link2symlink` 以及文件级写时复制（COW）仓库。

采用 **Apache-2.0 OR MIT** 双许可协议。代码基于公开的 Linux man 手册与内核接口规范从零编写，不衍生自 PRoot。

[English Documentation](README.md)

## 分层结构

- **`libleanrootcore`**（`include/leanroot/core/`、`src/core/`）：宿主中立核心规则层，可在 Linux 与 macOS 上编译与测试。
- **`libleanroot`**（`include/leanroot/leanroot.h`、`src/engine/`）：Linux `ptrace` + `seccomp-bpf` 引擎、路径与 `AF_UNIX` 翻译、`link2symlink`、COW 仓库与稳定 C API。
- **`leanroot` + `leanroot-loader`**（`src/cli/`、`src/loader/`）：命令行入口与纯静态无 libc 的 ELF 加载器（适配 4 KB 与 16 KB 页内核）。
- **Android 产物**（`android/build-ndk.sh`、`android/aar/`）：锁定 NDK r27b 哈希的可复现构建脚本（16 KB LOAD 对齐），输出 `libleanroot.so` / `libleanroot-loader.so`，并提供 `win.leancarve.leanroot:leanroot-android` AAR 工程。

## 快速开始

```sh
make all
make test
```

CMake 构建：

```sh
cmake -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

Android NDK 构建与逐字节复现校验：

```sh
bash android/build-ndk.sh --out-dir out
bash android/build-ndk.sh --verify out/manifest.json
```

QEMU 真 arm64 内核测试（16 KB / 4 KB 页，默认 seccomp 与纯 ptrace 双模式）：

```sh
bash tests/qemu/run.sh k16
bash tests/qemu/run.sh k4
```

## 环境变量

优先读取 `LEANROOT_*`，未设置时兼容回退 `PROOT_*`：`LEANROOT_LOADER`、`LEANROOT_TMP_DIR`、`LEANROOT_L2S_DIR`、`LEANROOT_VERBOSE`、`LEANROOT_SECCOMP`、`LEANROOT_NETLINK`。

## 参与贡献

欢迎提交 PR：请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)（英文），了解提 PR 流程、本地测试命令、clean-room 边界（不衍生自 PRoot）及 **Apache-2.0 OR MIT** 双许可要求。

## 许可证

可选以下任一协议使用：

- Apache License, Version 2.0（[LICENSE-APACHE](LICENSE-APACHE)）
- MIT License（[LICENSE-MIT](LICENSE-MIT)）

# Contributing to leanroot

Thank you for contributing to `leanroot`! Please read this guide before opening a pull request.

## Clean-Room Policy & Licensing

`leanroot` is dual-licensed under **Apache-2.0 OR MIT** ([LICENSE-APACHE](LICENSE-APACHE) / [LICENSE-MIT](LICENSE-MIT)).

- **Dual-license agreement**: By submitting a pull request, you agree that your contribution is licensed under both Apache-2.0 and MIT at the user's option. No CLA is required, and DCO `Signed-off-by` lines are optional.
- **Strict clean-room boundary**: `leanroot` is **not** derived from PRoot. Every contribution must be original work written solely from public Linux manual pages, kernel UAPI specifications, and empirical testing against real kernels. Do **not** copy, translate, or adapt code from PRoot or other GPL-licensed projects.
- **SPDX header**: Public headers under `include/leanroot/` must include:
  ```c
  SPDX-License-Identifier: Apache-2.0 OR MIT
  ```

## Pull Request Workflow

1. **Fork and branch**: Fork `zhuwanhong/leanroot` and create a topic branch off `main`.
2. **Keep changes focused**: Open an issue first to discuss large architectural changes or breaking changes to the public C API (`include/leanroot/leanroot.h`).
3. **Open a pull request**: Push your branch to your fork and open a PR targeting `main`, filling out [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
4. **CI approval for first-time contributors**: On a contributor's first PR, a maintainer must click **Approve and run** before GitHub Actions workflows execute.
5. **Checks and review**: All 8 CI checks must pass, review threads must be resolved, and maintainer (`@zhuwanhong`, listed in [`.github/CODEOWNERS`](.github/CODEOWNERS)) approval is required.
6. **Merge**: Pull requests are merged with **Squash** or **Rebase** to keep `main` history linear. Source branches are deleted automatically on merge.

## Architecture & Coding Conventions

- Pure C11 with zero external runtime dependencies.
- Code must compile cleanly with `-Wall -Wextra -Werror` under both `gcc` and `clang`.
- Use 2-space indentation to match existing files.
- Respect layer boundaries (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):
  - `src/core/` and `include/leanroot/core/`: host-neutral C11; must build and pass tests on both Linux and macOS (no `ptrace` or Linux-only syscalls).
  - `src/engine/` and `include/leanroot/leanroot.h`: Linux `ptrace` + `seccomp-bpf` engine; preserve fail-closed path translation (`-ENAMETOOLONG` / `-ENOMEM`) and public C API stability.
  - `src/loader/loader.c`: standalone `-static -nostdlib -fno-builtin` binary with 16 KB segment alignment and dynamic `AT_PAGESZ` handling.
  - `android/`: reproducible NDK r27b build maintaining byte-for-byte reproducibility (`--verify`) and 16 KB LOAD alignment.

## Building & Testing Locally

Run the checks relevant to your changes (CI runs all of these):

### Linux Unit Tests (gcc / clang & CMake)

```sh
make all && make test
make CC=clang all test
cmake -B build-cmake && cmake --build build-cmake && ctest --test-dir build-cmake --output-on-failure
```

### macOS Core Library

```sh
cmake -B build-mac -DLEANROOT_BUILD_CLI=OFF
cmake --build build-mac
ctest --test-dir build-mac --output-on-failure
```

### Host Integration Tests (Linux, Node >= 20)

```sh
LEANROOT_SECCOMP=1 node --test tests/host/leanroot-host.test.mjs
LEANROOT_SECCOMP=0 node --test tests/host/leanroot-host.test.mjs
```

### QEMU arm64 Kernel Verification

```sh
bash tests/qemu/run.sh k16   # 16 KB page kernel
bash tests/qemu/run.sh k4    # 4 KB page kernel
```

### Android NDK Reproducible Build

```sh
bash android/build-ndk.sh --out-dir out
bash android/build-ndk.sh --verify out/manifest.json
```

## Security Vulnerabilities

Do **not** report security issues in public issues or pull requests. Follow [docs/SECURITY.md](docs/SECURITY.md) to report privately via GitHub Security Advisories or directly to the maintainer.

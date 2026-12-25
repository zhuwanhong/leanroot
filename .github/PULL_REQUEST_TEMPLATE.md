## Summary

<!-- Describe what this PR changes and why. -->

Closes #

## Scope

- [ ] `src/core/` / `include/leanroot/core/` (host-neutral core)
- [ ] `src/engine/` / `include/leanroot/leanroot.h` (Linux engine & C API)
- [ ] `src/loader/` (static ELF loader)
- [ ] `src/cli/` (CLI wrapper)
- [ ] `android/` (NDK reproducible build / AAR)
- [ ] `tests/` / `docs/` / `.github/`

## Testing

- [ ] Linux unit tests (`make all && make test` and CMake/CTest)
- [ ] Host integration tests (`LEANROOT_SECCOMP=1` and `LEANROOT_SECCOMP=0`)
- [ ] QEMU arm64 verification (`k16` and `k4`)
- [ ] Android NDK reproducible build (`--verify`)
- [ ] Docs / CI only (no runtime code changes)

## Checklist

- [ ] **Clean-room origin**: This contribution is original work written solely from public specifications (e.g. Linux man pages / kernel UAPI) and empirical testing — not copied, translated, or derived from PRoot or GPL-licensed code.
- [ ] **Dual license**: I agree to license this contribution under **Apache-2.0 OR MIT**.
- [ ] Builds cleanly with `-Wall -Wextra -Werror` (and preserves macOS compatibility if touching `src/core/`).
- [ ] Relevant tests and documentation have been updated.

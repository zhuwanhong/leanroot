# Security Notes

## Not a Security Sandbox

`leanroot` uses `ptrace` to present a virtualized rootfs, mount table, and emulated identity to unprivileged guest processes. **It is not a security boundary against malicious guest code.** Guest processes run with the host user's real UID/GID and kernel privileges, and any bug or unintercepted interface could access host resources permitted to that UID.

## Fail-Closed Path Translation

- When an absolute guest path (including `AF_UNIX` `sun_path`) cannot be translated into host space, or when tracee scratch memory cannot be allocated, `leanroot` aborts the syscall with `-ENAMETOOLONG` or `-ENOMEM` instead of passing the untranslated path to the kernel.
- Relative paths and symlink resolution are walked component-by-component in guest space so `..` escapes cannot reach outside the rootfs or bind mounts.
- Host-side `user.leanroot.*` extended attributes are filtered out of guest `listxattr(2)` and protected from direct guest modification.

## Internal Environment Isolation

Both the tracer (on `execve`) and `loader.c` strip `LEANROOT_*`, `_LEANROOT_*`, and `PROOT_*` variables (preserving only `_LEANROOT_DEBUG`) before entering guest code.

## Process Lifetime

The tracer sets `PTRACE_O_EXITKILL` (when supported by the kernel) so guest processes — including detached background jobs — are terminated if the tracer dies unexpectedly.

## Reporting Issues

Please report security issues privately through GitHub Security Advisories or directly to the maintainer before public disclosure.

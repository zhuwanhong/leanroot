# Extended Attribute Format

When running on unprivileged filesystems where `chown(2)` and privileged namespaces (`security.*`, `trusted.*`) are unavailable, `leanroot` persists emulated metadata in `user.*` extended attributes on the host file.

All `user.leanroot.*` attributes are hidden from guest `listxattr(2)` calls and cannot be overwritten directly by guest `setxattr(2)`.

## Ownership: `user.leanroot.owner`

Exact length: **12 bytes**.

| Offset | Size | Description |
|-------:|-----:|-------------|
| `0` | 4 | ASCII magic bytes `"LRo1"` (`0x4c 0x52 0x6f 0x31`) |
| `4` | 4 | Unsigned 32-bit UID, little-endian |
| `8` | 4 | Unsigned 32-bit GID, little-endian |

Files without `user.leanroot.owner` default to `0:0` (`root:root`). Tools unpacking a rootfs archive (such as rootfs tar extractors) should write `user.leanroot.owner` for any entry whose UID or GID is non-zero, and remove any stale `user.leanroot.owner` when overwriting an existing path with a `0:0` entry.

## Mapped Privileged Attributes: `user.leanroot.x.<name>`

Guest attributes under `security.*` (such as `security.capability`) and `trusted.*` are stored on the host under `user.leanroot.x.<original-name>` and mapped back transparently on `getxattr(2)` / `setxattr(2)` / `listxattr(2)` / `removexattr(2)`.

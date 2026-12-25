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

Guest attributes under `security.*` (such as `security.capability`), `trusted.*`, `system.posix_acl_access`, and `system.posix_acl_default` are stored on the host under `user.leanroot.x.<original-name>` and mapped back transparently on `getxattr(2)` / `setxattr(2)` / `listxattr(2)` / `removexattr(2)`.

Raw host `security.*`, `trusted.*`, `system.posix_acl_access`, and `system.posix_acl_default` attributes are hidden from guest `listxattr(2)` so host metadata does not collide with guest metadata.

POSIX ACL entries store outer-namespace numeric UIDs/GIDs in the standard Linux `posix_acl_xattr_header` / `posix_acl_xattr_entry` format (version 2, little-endian), translated across user namespaces on read and write. Access ACLs participate in permission checks (`acl(5)`), mode synchronization (`chmod(2)`), and default ACL inheritance on file and directory creation.

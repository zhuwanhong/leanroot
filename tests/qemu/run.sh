#!/usr/bin/env bash
#
# Run leanroot against a real arm64 Linux kernel under QEMU (16 KB or 4 KB pages):
#   tests/qemu/run.sh k16   16 KB page kernel (Android 15+ devices)
#   tests/qemu/run.sh k4    4 KB page kernel
#
# Environment variables:
#   VM_TIMEOUT           QEMU timeout in seconds (default: 900)
#   LEANROOT_JNI_LOADER  Optional path to an NDK-built libleanroot-loader.so to smoke-test
#   LEANROOT_OLD_LOADER  Optional path to an older loader.c to compare behavior
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
FLAVOR="${1:-k16}"
case "$FLAVOR" in
  k16) KDEB=linux-image-6.12.107+deb13-arm64-16k_6.12.107-1_arm64.deb; KSHA=98e22a0bb544857e39c17270dffe398219f278f3ff4424600d12c8656d862397 ;;
  k4)  KDEB=linux-image-6.12.107+deb13-arm64_6.12.107-1_arm64.deb;     KSHA=20c92f3f97dd466e0400a6fcb792bde85af842fbb5e8b471370065e3de9d9fc9 ;;
  *) echo "usage: run.sh k16|k4" >&2; exit 2 ;;
esac
KURL="https://deb.debian.org/debian/pool/main/l/linux-signed-arm64/${KDEB}"
RTGZ=alpine-minirootfs-3.23.8-aarch64.tar.gz
RURL="https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/aarch64/${RTGZ}"
RSHA=3f1bd6811370264cc363bb991ff15ac67621b239ea6e25ff2eb22af3d0641473

for t in qemu-system-aarch64 aarch64-linux-gnu-gcc cpio curl ar tar sha256sum gzip xz; do
  command -v "${t}" >/dev/null 2>&1 || { echo "missing command: ${t} (install qemu-system-arm gcc-aarch64-linux-gnu libc6-dev-arm64-cross cpio xz-utils)" >&2; exit 3; }
done

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/leanroot/qemu-a64"
mkdir -p "$CACHE"
fetch() {
  if [ ! -f "$2" ] || [ "$(sha256sum "$2" | cut -d' ' -f1)" != "$3" ]; then
    curl -fsSL --retry 3 -o "$2.part" "$1"
    [ "$(sha256sum "$2.part" | cut -d' ' -f1)" = "$3" ] || { echo "sha256 mismatch for $(basename "$2")" >&2; rm -f "$2.part"; exit 4; }
    mv "$2.part" "$2"
  fi
}
fetch "$KURL" "$CACHE/$KDEB" "$KSHA"
fetch "$RURL" "$CACHE/$RTGZ" "$RSHA"

W="$(mktemp -d "${TMPDIR:-/tmp}/leanroot-qemu.XXXXXX")"
trap 'rm -rf "${W:?}"' EXIT

mkdir -p "$W/kern" "$W/root/mods"
(cd "$W/kern" && ar x "$CACHE/$KDEB" && tar xf data.tar.* ./boot && mv boot/vmlinuz-* vmlinuz)
(cd "$W/kern" && tar xf data.tar.* --wildcards './usr/lib/modules/*/kernel/net/ipv4/*_diag.ko.xz' './usr/lib/modules/*/kernel/net/unix/unix_diag.ko.xz' './usr/lib/modules/*/kernel/drivers/net/veth.ko.xz' './usr/lib/modules/*/kernel/drivers/net/dummy.ko.xz')
for m in inet_diag tcp_diag udp_diag unix_diag veth dummy; do
  f="$(find "$W/kern/usr/lib/modules" -name "$m.ko.xz" | head -1)"
  if [ -n "$f" ]; then xz -dc "$f" > "$W/root/mods/$m.ko"; fi
done

CC=aarch64-linux-gnu-gcc
mkdir -p "$W/root/lr/rootfs" "$W/root/lr/tmp" "$W/root/lr/l2s"
tar xzf "$CACHE/$RTGZ" -C "$W/root"
tar xzf "$CACHE/$RTGZ" -C "$W/root/lr/rootfs"
mkdir -p "$W/root/lr/rootfs/probe" "$W/root/lr/rootfs/dev/shm"

mapfile -t TRACER_SRCS < <(find "$ROOT/src/core" "$ROOT/src/engine" "$ROOT/src/cli" -type f -name '*.c' | LC_ALL=C sort)
$CC -O2 -static -Wall -Wextra -Werror -I"$ROOT/include" -I"$ROOT/src/engine" -o "$W/root/lr/leanroot" "${TRACER_SRCS[@]}"

LOADER_FLAGS="-static -nostdlib -fno-builtin -O2 -Wl,-Ttext-segment=0x2000000000 -Wl,-z,max-page-size=16384"
$CC $LOADER_FLAGS -Wall -Wextra -Werror -o "$W/root/lr/leanroot-loader" "$ROOT/src/loader/loader.c"

if [ -n "${LEANROOT_JNI_LOADER:-}" ] && [ -f "$LEANROOT_JNI_LOADER" ]; then
  cp "$LEANROOT_JNI_LOADER" "$W/root/lr/leanroot-loader-jni"
  chmod 755 "$W/root/lr/leanroot-loader-jni"
fi
if [ -n "${LEANROOT_OLD_LOADER:-}" ]; then
  $CC $LOADER_FLAGS -o "$W/root/lr/leanroot-loader-old" "$LEANROOT_OLD_LOADER"
fi

$CC -O2 -static -o "$W/root/lr/asuser" "$HERE/asuser.c"
G="$W/root/lr/rootfs/probe"
for f in "$ROOT"/tests/guest/*.c; do
  $CC -O2 -static -w -pthread -o "$G/$(basename "$f" .c)" "$f"
done
$CC -O2 -static -pthread -o "$G/hello" "$HERE/hello.c"
$CC -O2 -static -pthread -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096 -o "$G/hello4k" "$HERE/hello.c"

cp "$HERE/vm-tests.sh" "$W/root/lr/tests.sh"
cat > "$W/root/init" <<'INIT'
#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t tmpfs tmpfs /tmp
chmod 1777 /tmp /dev/shm
chmod 755 /lr
chmod 777 /lr/tmp /lr/l2s
chmod 1777 /lr/rootfs/dev/shm /lr/rootfs/tmp
chown -R 65534:65534 /lr/rootfs/probe
ifconfig lo up 2>/dev/null || ip link set lo up 2>/dev/null
for m in inet_diag tcp_diag udp_diag unix_diag veth; do [ -f /mods/$m.ko ] && insmod /mods/$m.ko 2>/dev/null; done
[ -f /mods/dummy.ko ] && insmod /mods/dummy.ko numdummies=0 2>/dev/null
echo "@@ kernel $(uname -r) $(uname -m)"
echo "@@ modules sock_diag: $(for m in inet_diag tcp_diag udp_diag unix_diag; do [ -d /sys/module/$m ] && printf '%s ' $m; done)"
echo "@@ modules veth: $([ -d /sys/module/veth ] && echo veth)"
echo "@@ modules dummy: $([ -d /sys/module/dummy ] && echo dummy)"
sh /lr/tests.sh 2>&1
echo "@@ DONE"
poweroff -f
INIT
chmod +x "$W/root/init"
(cd "$W/root" && find . | cpio -o -H newc -R 0:0 --quiet | gzip -1 > "$W/initramfs.gz")

timeout "${VM_TIMEOUT:-900}" qemu-system-aarch64 -M virt -cpu max -m 2048 -smp 2 -nographic -no-reboot \
  -kernel "$W/kern/vmlinuz" -initrd "$W/initramfs.gz" \
  -append "console=ttyAMA0 panic=-1 rdinit=/init quiet loglevel=3" 2>&1 | tr -d '\r' > "$W/console.log" || true

if ! grep -q "^@@ DONE" "$W/console.log"; then
  echo "QEMU VM did not finish (last 40 lines):" >&2
  tail -40 "$W/console.log" >&2
  exit 5
fi
grep "^@@" "$W/console.log"

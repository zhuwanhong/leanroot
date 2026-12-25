#!/usr/bin/env bash
#
# Reproducible Android NDK build for leanroot.
# Outputs per ABI under <out-dir>/<abi>/:
#   libleanroot.so         PIE tracer executable (packaged in nativeLibraryDir)
#   libleanroot-loader.so  static nostdlib ELF loader (mapped directly by tracer)
#
# Usage:
#   android/build-ndk.sh                                 build arm64-v8a & x86_64 into ./out
#   android/build-ndk.sh --abi arm64-v8a                 build a single ABI
#   android/build-ndk.sh --out-dir <dir>                 write outputs & manifest.json to <dir>
#   android/build-ndk.sh --install-dir <jniLibs>         copy built .so files into <jniLibs>/<abi>/
#   android/build-ndk.sh --manifest-out <path>           also write manifest JSON to <path>
#   android/build-ndk.sh --verify <manifest.json>        rebuild into temp dir and compare byte-for-byte
#   android/build-ndk.sh --host                          also build host cc binaries under <out-dir>/host/
#   android/build-ndk.sh --keep-work                     retain temporary work directory
#
# Supported pinned Linux build hosts (NDK r27b / 27.1.12297006):
#   - x86_64 Linux: official Google NDK r27b (clang-18 sha256 0e14b158...)
#     Search order: LEANROOT_NDK -> $ANDROID_HOME/ndk/27.1.12297006 -> cache download
#   - aarch64 Linux: android-sdk-linux-arm64 NDK r27b (clang-18 sha256 db4d30cb...)
#     Search order: LEANROOT_NDK -> $ANDROID_HOME/ndk/27.1.12297006 -> /opt/android-sdk -> $HOME/Android/Sdk
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/.." && pwd)"

BOLD=$'\033[1m'; RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; OFF=$'\033[0m'
say()  { printf '%s\n' "${BOLD}==> $*${OFF}"; }
ok()   { printf '%s\n' "  ${GREEN}ok${OFF} $*"; }
warn() { printf '%s\n' "  ${YELLOW}!${OFF} $*"; }
die()  { printf '\n%s\n  next: %s\n\n' "${RED}error: $1${OFF}" "$2" >&2; exit 1; }
fail_log() {
  printf '\n%s\n' "--- last 40 lines of ${2} ---" >&2
  tail -n 40 "$2" >&2 || true
  die "$1 (full log: ${2})" "$3"
}

# Pinned toolchain inputs
NDK_REVISION=27.1.12297006
NDK_RELEASE=r27b
NDK_ZIP_URL=https://dl.google.com/android/repository/android-ndk-r27b-linux.zip
NDK_ZIP_SIZE=663976775
NDK_ZIP_SHA1=6fc476b2e57d7c01ac0c95817746b927035b9749
NDK_ZIP_SHA256=33e16af1a6bbabe12cad54b2117085c07eab7e4fa67cdd831805f0e94fd826c1
NDK_CLANG_SHA256_X86_64=0e14b158c3e11fc5da5e585d01e8a586aa14b6e57f544f9db737745b18201a79
NDK_CLANG_SHA256_AARCH64=db4d30cbdcf163c0223e4f65ba21bdc8b699e7301c5ad13b5746c04169610dee
ANDROID_API=28
PAGE_LDFLAGS="-Wl,-z,max-page-size=16384"

# Sanitize build environment for reproducibility
unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS LDLIBS LIBS CC CXX CPP AR AS LD NM RANLIB \
      STRIP OBJCOPY OBJDUMP READELF MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKELEVEL \
      CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH COMPILER_PATH GCC_EXEC_PREFIX
export LC_ALL=C LANG=C TZ=UTC

WARN="-Wall -Wextra -Werror"
CFLAGS="-O2 -fPIE"

usage() { awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "${BASH_SOURCE[0]}"; }

ABI_ARG=all
OUT_DIR=""
INSTALL_DIR=""
MANIFEST_OUT=""
VERIFY_MANIFEST=""
HOST=0
KEEP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --abi)          [ $# -ge 2 ] || die "--abi requires a value" "pass arm64-v8a, x86_64, or all"; ABI_ARG=$2; shift 2 ;;
    --abi=*)        ABI_ARG=${1#*=}; shift ;;
    --out-dir)      [ $# -ge 2 ] || die "--out-dir requires a path" "pass --out-dir <dir>"; OUT_DIR=$2; shift 2 ;;
    --out-dir=*)    OUT_DIR=${1#*=}; shift ;;
    --install-dir)  [ $# -ge 2 ] || die "--install-dir requires a path" "pass --install-dir <jniLibs>"; INSTALL_DIR=$2; shift 2 ;;
    --install-dir=*) INSTALL_DIR=${1#*=}; shift ;;
    --manifest-out) [ $# -ge 2 ] || die "--manifest-out requires a path" "pass --manifest-out <path>"; MANIFEST_OUT=$2; shift 2 ;;
    --manifest-out=*) MANIFEST_OUT=${1#*=}; shift ;;
    --verify)       [ $# -ge 2 ] || die "--verify requires a manifest path" "pass --verify <manifest.json>"; VERIFY_MANIFEST=$2; shift 2 ;;
    --verify=*)     VERIFY_MANIFEST=${1#*=}; shift ;;
    --host)         HOST=1; shift ;;
    --keep-work)    KEEP=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              die "unknown argument: $1" "run with --help" ;;
  esac
done

if [ -n "$VERIFY_MANIFEST" ] && { [ -n "$INSTALL_DIR" ] || [ -n "$MANIFEST_OUT" ]; }; then
  die "--verify cannot be combined with --install-dir or --manifest-out" "run install first, then --verify separately"
fi

case "$ABI_ARG" in
  arm64-v8a) ABIS=(arm64-v8a) ;;
  x86_64)    ABIS=(x86_64) ;;
  all)       ABIS=(arm64-v8a x86_64) ;;
  *)         die "unsupported --abi: ${ABI_ARG}" "choose arm64-v8a, x86_64, or all" ;;
esac

[ "$(uname -s)" = Linux ] || die "host OS is $(uname -s), expected Linux" \
  "run the NDK build on x86_64 or aarch64 Linux (or WSL)"
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  x86_64)
    WANT_CLANG_SHA256="$NDK_CLANG_SHA256_X86_64"
    CLANG_LABEL="official Google NDK ${NDK_RELEASE} (linux-x86_64)"
    ;;
  aarch64)
    WANT_CLANG_SHA256="$NDK_CLANG_SHA256_AARCH64"
    CLANG_LABEL="android-sdk-linux-arm64 NDK ${NDK_RELEASE} (linux-aarch64)"
    ;;
  *)
    die "unsupported host arch: ${HOST_ARCH}" "use x86_64 or aarch64 Linux"
    ;;
esac

for t in sha256sum sha1sum stat unzip curl mktemp tail awk find sort xargs; do
  command -v "$t" >/dev/null 2>&1 || die "missing command: ${t}" "install coreutils unzip curl findutils"
done
ok "host: $( (. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}") || true) ${HOST_ARCH}"

CACHE="${XDG_CACHE_HOME:-${HOME}/.cache}/leanroot"
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

zip_ok() {
  local f=$1 size s1 s256
  size=$(stat -c %s "$f")
  [ "$size" = "$NDK_ZIP_SIZE" ] || { warn "size ${size}, expected ${NDK_ZIP_SIZE}"; return 1; }
  s1=$(sha1sum "$f" | cut -d' ' -f1)
  [ "$s1" = "$NDK_ZIP_SHA1" ] || { warn "sha1 ${s1}, expected ${NDK_ZIP_SHA1}"; return 1; }
  s256=$(sha256_of "$f")
  [ "$s256" = "$NDK_ZIP_SHA256" ] || { warn "sha256 ${s256}, expected ${NDK_ZIP_SHA256}"; return 1; }
}

download_ndk() {
  mkdir -p "$CACHE"
  local zip="${CACHE}/android-ndk-${NDK_RELEASE}-linux.zip"
  if [ ! -f "$zip" ] || ! zip_ok "$zip"; then
    rm -f "$zip" "${zip}.part"
    say "Downloading NDK ${NDK_RELEASE} ($((NDK_ZIP_SIZE / 1048576)) MB) -> ${CACHE}"
    curl -fL --retry 3 -o "${zip}.part" "$NDK_ZIP_URL" \
      || die "failed to download ${NDK_ZIP_URL}" "check network access or set LEANROOT_NDK"
    zip_ok "${zip}.part" || { rm -f "${zip}.part"; die "downloaded NDK zip checksum mismatch" "retry download"; }
    mv "${zip}.part" "$zip"
  fi
  local tmp
  tmp=$(mktemp -d "${CACHE}/.unpack.XXXXXX")
  say "Extracting NDK ${NDK_RELEASE}"
  unzip -q "$zip" -d "$tmp" || { rm -rf "$tmp"; die "failed to extract ${zip}" "check free disk space"; }
  [ -d "${tmp}/android-ndk-${NDK_RELEASE}" ] || { rm -rf "$tmp"; die "unexpected NDK archive layout" "verify archive URL"; }
  mv "${tmp}/android-ndk-${NDK_RELEASE}" "${CACHE}/android-ndk-${NDK_RELEASE}"
  rmdir "$tmp"
  rm -f "$zip"
}

if [ -n "${LEANROOT_NDK:-}" ]; then
  NDK="$LEANROOT_NDK"; NDK_FROM="LEANROOT_NDK"
elif [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk/${NDK_REVISION}" ]; then
  NDK="${ANDROID_HOME}/ndk/${NDK_REVISION}"; NDK_FROM="ANDROID_HOME"
elif [ "$HOST_ARCH" = aarch64 ] && [ -d "/opt/android-sdk/ndk/${NDK_REVISION}" ]; then
  NDK="/opt/android-sdk/ndk/${NDK_REVISION}"; NDK_FROM="/opt/android-sdk"
elif [ "$HOST_ARCH" = aarch64 ] && [ -d "${HOME}/Android/Sdk/ndk/${NDK_REVISION}" ]; then
  NDK="${HOME}/Android/Sdk/ndk/${NDK_REVISION}"; NDK_FROM="\$HOME/Android/Sdk"
elif [ "$HOST_ARCH" = x86_64 ]; then
  NDK="${CACHE}/android-ndk-${NDK_RELEASE}"; NDK_FROM="cache"
  [ -f "${NDK}/source.properties" ] || { download_ndk; NDK_FROM="downloaded"; }
else
  die "aarch64 NDK ${NDK_REVISION} not found" "install NDK ${NDK_REVISION} and set LEANROOT_NDK or ANDROID_HOME"
fi

[ -f "${NDK}/source.properties" ] || die "${NDK} (${NDK_FROM}) has no source.properties" "point LEANROOT_NDK at NDK root"
grep -qxF "Pkg.Revision = ${NDK_REVISION}" "${NDK}/source.properties" \
  || die "${NDK} is not revision ${NDK_REVISION}" "install NDK ${NDK_REVISION}"

if [ "$HOST_ARCH" = aarch64 ] && [ -d "${NDK}/toolchains/llvm/prebuilt/linux-aarch64/bin" ]; then
  TC="${NDK}/toolchains/llvm/prebuilt/linux-aarch64/bin"
else
  TC="${NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin"
fi
[ -f "${TC}/clang-18" ] || die "${TC}/clang-18 not found" "ensure NDK ${NDK_RELEASE} installation is complete"
got=$(sha256_of "${TC}/clang-18")
[ "$got" = "$WANT_CLANG_SHA256" ] \
  || die "clang-18 sha256 mismatch (got ${got}, expected ${WANT_CLANG_SHA256})" "use pinned ${CLANG_LABEL}"
"${TC}/clang" --version >/dev/null 2>&1 || die "${TC}/clang is not executable" "verify host architecture matches NDK"
ok "NDK ${NDK_RELEASE} (${NDK_FROM}): verified ${CLANG_LABEL}"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/leanroot-build.XXXXXX")
OUT_TMP=""
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "  kept work dir: ${WORK}" >&2
  elif [ "$KEEP" = 1 ]; then
    printf '%s\n' "  work dir (--keep-work): ${WORK}"
  else
    rm -rf "$WORK"
  fi
  [ -n "$OUT_TMP" ] && rm -rf "$OUT_TMP" || true
}
trap cleanup EXIT

if [ -n "$VERIFY_MANIFEST" ]; then
  OUT_TMP=$(mktemp -d "${TMPDIR:-/tmp}/leanroot-verify.XXXXXX")
  OUT="$OUT_TMP"
elif [ -n "$OUT_DIR" ]; then
  OUT="$OUT_DIR"
else
  OUT="${ROOT}/out"
fi
mkdir -p "$OUT"

# Deterministic source digest over all C/H files under include/ and src/
SOURCE_SHA=$(cd "$ROOT" && find include src -type f \( -name '*.c' -o -name '*.h' \) -print0 \
  | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)

# Git revision of the source being built (best-effort, shown in the app's device page).
# Dirty worktree gets a "-dirty" suffix; outside a git checkout (source tarball) → "unknown".
GIT_DESCRIBE="$(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo unknown)"

mapfile -t TRACER_SRCS < <(cd "$ROOT" && find src/core src/engine src/cli -type f -name '*.c' | LC_ALL=C sort)
LOADER_SRC="src/loader/loader.c"

build_abi() {
  local abi=$1 triple
  case "$abi" in
    arm64-v8a) triple=aarch64-linux-android ;;
    x86_64)    triple=x86_64-linux-android ;;
  esac
  local cc="${TC}/${triple}${ANDROID_API}-clang"
  local w="${WORK}/${abi}" out="${OUT}/${abi}"
  local t0=$SECONDS
  say "Building ${abi}"
  mkdir -p "$w" "$out"

  local cflags="--target=${triple}${ANDROID_API} $CFLAGS $WARN -Iinclude -Isrc/engine"
  local ldflags="-fPIE -pie $PAGE_LDFLAGS"
  ( cd "$ROOT" && "$cc" $cflags -o "${out}/libleanroot.so" "${TRACER_SRCS[@]}" $ldflags ) >"${w}/tracer.log" 2>&1 \
    || fail_log "tracer (${abi}) compile failed" "${w}/tracer.log" "fix compiler diagnostics (do not drop -Werror)"

  local loader_cflags="--target=${triple}${ANDROID_API} -O2 -static -nostdlib -fno-builtin $WARN"
  local loader_ldflags="-static -nostdlib -Wl,--image-base=0x2000000000 -Wl,-z,max-page-size=16384"
  ( cd "$ROOT" && "$cc" $loader_cflags -o "${out}/libleanroot-loader.so" "$LOADER_SRC" $loader_ldflags ) >"${w}/loader.log" 2>&1 \
    || fail_log "loader (${abi}) compile failed" "${w}/loader.log" "fix compiler diagnostics in ${LOADER_SRC}"

  "${TC}/llvm-strip" "${out}/libleanroot.so" "${out}/libleanroot-loader.so"
  ok "${abi}: libleanroot.so $(stat -c %s "${out}/libleanroot.so") B, libleanroot-loader.so $(stat -c %s "${out}/libleanroot-loader.so") B ($((SECONDS - t0))s)"
}

build_host() {
  local w="${WORK}/host" out="${OUT}/host" t0=$SECONDS
  say "Building host binaries"
  mkdir -p "$w" "$out"
  command -v cc >/dev/null 2>&1 || die "host cc not found" "install build-essential / gcc"
  ( cd "$ROOT" && cc -O2 $WARN -Iinclude -Isrc/engine -o "${out}/leanroot" "${TRACER_SRCS[@]}" ) >"${w}/tracer.log" 2>&1 \
    || fail_log "host tracer compile failed" "${w}/tracer.log" "check compiler log"
  ( cd "$ROOT" && cc -static -nostdlib -fno-builtin -O2 $WARN -Wl,-Ttext-segment=0x2000000000 -Wl,-z,max-page-size=16384 -o "${out}/leanroot-loader" "$LOADER_SRC" ) >"${w}/loader.log" 2>&1 \
    || fail_log "host loader compile failed" "${w}/loader.log" "check compiler log"
  ok "host: leanroot / leanroot-loader ($((SECONDS - t0))s)"
}

write_manifest() {
  local f=$1
  mkdir -p "$(dirname "$f")"
  {
    printf '{\n'
    printf '  "_comment": "Generated by leanroot android/build-ndk.sh; do not edit by hand.",\n'
    printf '  "source": {\n    "sha256": "%s",\n    "git": "%s"\n  },\n' "$SOURCE_SHA" "$GIT_DESCRIBE"
    printf '  "inputs": {\n'
    printf '    "HOST_ARCH": "%s",\n    "CLANG_SHA256": "%s",\n' "$HOST_ARCH" "$WANT_CLANG_SHA256"
    printf '    "NDK_REVISION": "%s",\n    "ANDROID_API": %s,\n' "$NDK_REVISION" "$ANDROID_API"
    printf '    "CFLAGS": "-O2 -fPIE -Wall -Wextra -Werror",\n'
    printf '    "LDFLAGS": "-fPIE -pie -Wl,-z,max-page-size=16384"\n  },\n'
    printf '  "outputs": {\n'
    local abi first=1
    for abi in "${ABIS[@]}"; do
      [ "$first" = 1 ] || printf ',\n'
      first=0
      printf '    "%s": {\n' "$abi"
      printf '      "libleanroot.so": { "sha256": "%s", "size": %s },\n' \
        "$(sha256_of "${OUT}/${abi}/libleanroot.so")" "$(stat -c %s "${OUT}/${abi}/libleanroot.so")"
      printf '      "libleanroot-loader.so": { "sha256": "%s", "size": %s }\n' \
        "$(sha256_of "${OUT}/${abi}/libleanroot-loader.so")" "$(stat -c %s "${OUT}/${abi}/libleanroot-loader.so")"
      printf '    }'
    done
    printf '\n  }\n}\n'
  } > "$f"
}

verify_manifest() {
  local m=$1
  [ -f "$m" ] || die "manifest not found: ${m}" "run build-ndk.sh first to generate a manifest"
  command -v node >/dev/null 2>&1 || die "node is required for --verify" "install Node.js >= 20"
  local m_arch m_clang want got abi so
  m_arch=$(node -e 'const m=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(m.inputs?.HOST_ARCH||"")' "$m")
  m_clang=$(node -e 'const m=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(m.inputs?.CLANG_SHA256||"")' "$m")
  for abi in "${ABIS[@]}"; do
    for so in libleanroot.so libleanroot-loader.so; do
      want=$(node -e 'const m=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(m.outputs[process.argv[2]][process.argv[3]].sha256)' "$m" "$abi" "$so") \
        || die "missing ${abi}/${so} in ${m}" "regenerate manifest with build-ndk.sh"
      got=$(sha256_of "${OUT}/${abi}/${so}")
      if [ "$want" != "$got" ]; then
        if { [ -n "$m_arch" ] && [ "$m_arch" != "$HOST_ARCH" ]; } || { [ -n "$m_clang" ] && [ "$m_clang" != "$WANT_CLANG_SHA256" ]; }; then
          die "${abi}/${so} mismatch (got ${got}, manifest ${want})" "manifest built on ${m_arch:-unknown} (clang ${m_clang:-unknown}), current host is ${HOST_ARCH}"
        fi
        die "${abi}/${so} mismatch (got ${got}, manifest ${want})" "check source.sha256 and host toolchain"
      fi
    done
  done
  want=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).source.sha256)' "$m")
  [ "$want" = "$SOURCE_SHA" ] || die "source.sha256 mismatch (got ${SOURCE_SHA}, manifest ${want})" "sources changed; rebuild and update manifest"
  ok "verified byte-for-byte (${HOST_ARCH}): ${m}"
}

install_outputs() {
  local dest=$1 abi so
  for abi in "${ABIS[@]}"; do
    mkdir -p "${dest}/${abi}"
    for so in libleanroot.so libleanroot-loader.so; do
      cp "${OUT}/${abi}/${so}" "${dest}/${abi}/${so}.tmp"
      chmod 644 "${dest}/${abi}/${so}.tmp"
      mv "${dest}/${abi}/${so}.tmp" "${dest}/${abi}/${so}"
    done
  done
  ok "installed ${ABIS[*]} into ${dest}"
}

for abi in "${ABIS[@]}"; do build_abi "$abi"; done
[ "$HOST" = 1 ] && build_host

if [ -n "$VERIFY_MANIFEST" ]; then
  say "Verifying against ${VERIFY_MANIFEST}"
  verify_manifest "$VERIFY_MANIFEST"
else
  say "Writing ${OUT}/manifest.json"
  write_manifest "${OUT}/manifest.json"
  if [ -n "$MANIFEST_OUT" ] && [ "$MANIFEST_OUT" != "${OUT}/manifest.json" ]; then
    write_manifest "$MANIFEST_OUT"
    ok "wrote manifest to ${MANIFEST_OUT}"
  fi
  if [ -n "$INSTALL_DIR" ]; then
    say "Installing into ${INSTALL_DIR}"
    install_outputs "$INSTALL_DIR"
  else
    ok "outputs ready in ${OUT}"
  fi
fi

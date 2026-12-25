# Android Integration

Android 10+ enforces W^X and only permits `execve(2)` on files located inside the app's `nativeLibraryDir`. For that reason `android/build-ndk.sh` emits the tracer and loader as:

- `libleanroot.so` (PIE executable, `ET_DYN` with `PT_INTERP`, 16 KB LOAD alignment)
- `libleanroot-loader.so` (static `nostdlib` `ET_EXEC`, 16 KB LOAD alignment)

## Reproducible Build

```sh
bash android/build-ndk.sh --out-dir out
bash android/build-ndk.sh --verify out/manifest.json
```

Useful flags:

- `--abi arm64-v8a|x86_64|all` (default: `all`)
- `--install-dir <path/to/jniLibs>`: copy `libleanroot.so` and `libleanroot-loader.so` into `<dest>/<abi>/`
- `--manifest-out <path>`: write the JSON manifest (including `source.sha256` and per-ABI output digests) to a path outside the build directory (useful when integrating via Git submodule)
- `--verify <manifest.json>`: rebuild cleanly into a temporary directory and verify byte-for-byte equality against `<manifest.json>`

Override the NDK path with `LEANROOT_NDK` or `ANDROID_HOME`. Only pinned NDK r27b (`27.1.12297006`) clang-18 binaries are accepted:

- Linux `x86_64`: `0e14b158c3e11fc5da5e585d01e8a586aa14b6e57f544f9db737745b18201a79`
- Linux `aarch64`: `db4d30cbdcf163c0223e4f65ba21bdc8b699e7301c5ad13b5746c04169610dee`

## AAR Module (`android/aar/`)

The Gradle module publishes `win.leancarve.leanroot:leanroot-android` (`minSdk = 24`, `useLegacyPackaging = true` / `android:extractNativeLibs="true"`).

```kotlin
val bins = Leanroot.binaries(context)
val cfg = Leanroot.Config(
    rootfs = "${context.filesDir}/rootfs",
    tmpDir = "${context.filesDir}/tmp",
    l2sDir = "${context.filesDir}/l2s",
    binds = listOf(
        Leanroot.Binding("/dev"),
        Leanroot.Binding("/proc"),
        Leanroot.Binding("/sys"),
        Leanroot.Binding("${context.filesDir}/l2s"),
    ),
)
val argv = Leanroot.buildArgv(bins, cfg, listOf("/bin/sh", "-c", "id"))
val env = Leanroot.environment(bins, cfg)
```

## 16 KB Page Devices (Android 15+)

Both `libleanroot.so` and `libleanroot-loader.so` are linked with `-Wl,-z,max-page-size=16384`, and `loader.c` reads `AT_PAGESZ` dynamically from the host auxiliary vector. Legacy 4 KB-aligned guest binaries are loaded into anonymous memory automatically.

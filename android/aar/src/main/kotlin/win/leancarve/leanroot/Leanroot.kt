package win.leancarve.leanroot

import android.content.Context
import java.io.File

/**
 * Helper utilities for locating and launching the bundled leanroot executables
 * extracted into [Context.getApplicationInfo].nativeLibraryDir on Android.
 */
object Leanroot {
    const val TRACER_NAME: String = "libleanroot.so"
    const val LOADER_NAME: String = "libleanroot-loader.so"

    data class Binaries(
        val tracer: File,
        val loader: File,
    )

    data class Binding(
        val host: String,
        val guest: String = host,
        val noDeref: Boolean = false,
        val readOnly: Boolean = false,
    )

    data class Config(
        val rootfs: String,
        val tmpDir: String,
        val l2sDir: String? = null,
        val cwd: String = "/",
        val fakeRoot: Boolean = true,
        val link2symlink: Boolean = true,
        val kernelRelease: String? = null,
        val binds: List<Binding> = emptyList(),
        val verbose: Int? = null,
        val seccomp: Boolean = true,
        val systemBinds: Boolean = false,
        val qemu: String? = null,
        val ipcSocket: String? = null,
    )

    /** Return the standard host system bind mounts (/dev, /proc, /sys). */
    @JvmStatic
    fun systemBindings(): List<Binding> = listOf(
        Binding("/dev"),
        Binding("/proc"),
        Binding("/sys"),
    )

    /** Return paths to the extracted tracer and loader binaries. */
    @JvmStatic
    fun binaries(context: Context): Binaries {
        val dir = File(context.applicationInfo.nativeLibraryDir)
        return Binaries(
            tracer = File(dir, TRACER_NAME),
            loader = File(dir, LOADER_NAME),
        )
    }

    /** Build the command-line argv list for launching [command] under leanroot. */
    @JvmStatic
    fun buildArgv(binaries: Binaries, config: Config, command: List<String>): List<String> {
        require(command.isNotEmpty()) { "command must not be empty" }
        val argv = mutableListOf(binaries.tracer.absolutePath)
        if (config.fakeRoot) argv.add("-0")
        if (config.link2symlink) argv.add("-l")
        if (config.systemBinds) argv.add("-s")
        argv.add("-r")
        argv.add(config.rootfs)
        for (b in config.binds) {
            val spec = buildString {
                append(b.host)
                if (b.guest != b.host) {
                    append(':')
                    append(b.guest)
                }
                if (b.readOnly) {
                    if (b.guest == b.host) append(':')
                    append(":ro")
                }
                if (b.noDeref) append('!')
            }
            argv.add("-b")
            argv.add(spec)
        }
        argv.add("-w")
        argv.add(config.cwd)
        if (config.kernelRelease != null) {
            argv.add("-k")
            argv.add(config.kernelRelease)
        }
        if (config.qemu != null) {
            argv.add("-q")
            argv.add(config.qemu)
        }
        if (config.ipcSocket != null) {
            argv.add("--ipc-socket")
            argv.add(config.ipcSocket)
        }
        if (config.verbose != null) {
            argv.add("-v")
            argv.add(config.verbose.toString())
        }
        argv.addAll(command)
        return argv
    }

    /** Build the environment variables consumed by leanroot. */
    @JvmStatic
    fun environment(
        binaries: Binaries,
        config: Config,
        extra: Map<String, String> = emptyMap(),
    ): Map<String, String> {
        val env = linkedMapOf<String, String>()
        env.putAll(extra)
        env["LEANROOT_LOADER"] = binaries.loader.absolutePath
        env["LEANROOT_TMP_DIR"] = config.tmpDir
        if (config.l2sDir != null) env["LEANROOT_L2S_DIR"] = config.l2sDir
        if (!config.seccomp) env["LEANROOT_SECCOMP"] = "0"
        return env
    }
}

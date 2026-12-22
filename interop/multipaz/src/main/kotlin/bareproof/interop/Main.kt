package bareproof.interop

import java.io.File
import kotlin.system.exitProcess
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking

private const val USAGE = "usage: produce <dir> | check <dir> [--at <instant>]"

/** Returns the exit code: 0 all passed, 1 a check failed, 2 wrong arguments. */
fun runCli(args: Array<String>, out: (String) -> Unit): Int {
    if (args.size == 2 && args[0] == "produce") {
        val dir = File(args[1])
        runBlocking { write(produce(), dir) }
        out("wrote ${Files.ALL.joinToString(", ")} to ${dir.path}")
        return 0
    }
    if (args.isNotEmpty() && args[0] == "check" && (args.size == 2 || (args.size == 4 && args[2] == "--at"))) {
        val at = if (args.size == 4) {
            runCatching { Instant.parse(args[3]) }.getOrNull() ?: run {
                out(USAGE)
                return 2
            }
        } else {
            null
        }
        val results = runBlocking { check(File(args[1]), at) }
        results.forEach { out(it.toJsonLine()) }
        return if (results.all { it.passed }) 0 else 1
    }
    out(USAGE)
    return 2
}

fun main(args: Array<String>) {
    exitProcess(runCli(args, ::println))
}

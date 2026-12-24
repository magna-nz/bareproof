package bareproof.interop

import java.io.File
import kotlin.system.exitProcess
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonPrimitive

private val USAGE = """
    usage: produce <dir>
           check <dir> [--at <instant>]
           collect <offer-link> <wallet-dir> [--tx-code N] [--connect HOST=PORT] [--ca FILE]
           present <request-link> <wallet-dir> [--single-use] [--connect HOST=PORT] [--ca FILE]
           refill <wallet-dir> [--connect HOST=PORT] [--ca FILE]
""".trimIndent()

/** `collect`, `present` and `refill`: one JSON line; 0 done, 1 failed, 2 wrong arguments. */
private fun runWallet(args: Array<String>, out: (String) -> Unit): Int {
    val positional = mutableListOf<String>()
    val connect = mutableMapOf<String, Int>()
    var ca: File? = null
    var txCode: String? = null
    var singleUse = false
    var index = 1
    while (index < args.size) {
        val argument = args[index++]
        if (!argument.startsWith("--")) {
            positional.add(argument)
            continue
        }
        if (argument == "--single-use" && args[0] == "present") {
            singleUse = true
            continue
        }
        val given = args.getOrNull(index++) ?: return usage(out)
        when {
            argument == "--ca" && ca == null -> ca = File(given)
            argument == "--tx-code" && args[0] == "collect" && txCode == null -> txCode = given
            argument == "--connect" -> {
                val host = given.substringBefore('=').lowercase()
                val port = given.substringAfter('=', "").toIntOrNull()
                if (host.isEmpty() || port == null || port !in 1..65535 || host in connect) return usage(out)
                connect[host] = port
            }
            else -> return usage(out)
        }
    }
    if (positional.size != if (args[0] == "refill") 1 else 2) return usage(out)
    val net = Net(connect, ca)
    val result = runBlocking {
        try {
            when (args[0]) {
                "collect" -> collect(positional[0], File(positional[1]), txCode, net)
                "present" -> present(positional[0], File(positional[1]), net, singleUse)
                else -> refill(File(positional[0]), net)
            }
        } catch (e: Exception) {
            failure(e)
        }
    }
    out(result.toString())
    return if (result["ok"] == JsonPrimitive(true)) 0 else 1
}

private fun usage(out: (String) -> Unit): Int {
    out(USAGE)
    return 2
}

/** Returns the exit code: 0 all passed, 1 a check failed, 2 wrong arguments. */
fun runCli(args: Array<String>, out: (String) -> Unit): Int {
    if (args.isNotEmpty() && args[0] in setOf("collect", "present", "refill")) return runWallet(args, out)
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
    // Multipaz logs to standard output, which is for the result lines only.
    val results = System.out
    System.setOut(System.err)
    exitProcess(runCli(args, results::println))
}

package bareproof.interop

import bareproof.interop.stub.Asked
import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.Fact
import bareproof.interop.stub.Stub
import java.io.File
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue

class Ran(val code: Int, val line: String) {
    val json: JsonObject by lazy { Json.parseToJsonElement(line).jsonObject }
    fun text(name: String): String = json[name]?.jsonPrimitive?.content ?: "(absent)"
    val causes: String get() = json["cause"]?.jsonArray?.joinToString(" | ") { it.jsonPrimitive.content } ?: ""
}

fun cli(vararg args: String): Ran {
    val lines = mutableListOf<String>()
    val code = runCli(arrayOf(*args)) { lines.add(it) }
    return Ran(code, lines.single())
}

/** A stub server and an empty wallet folder, removed together. */
class Session(behaviour: Behaviour = Behaviour()) : AutoCloseable {
    val stub = Stub(behaviour)
    val wallet: File = kotlin.io.path.createTempDirectory("wallet").toFile()

    fun collect(offer: String = stub.offer(), txCode: String? = stub.behaviour.txCode, options: List<String> = stub.options): Ran {
        val code = txCode?.let { listOf("--tx-code", it) }.orEmpty()
        return cli("collect", offer, wallet.path, *(code + options).toTypedArray())
    }

    fun present(link: String, options: List<String> = stub.options): Ran =
        cli("present", link, wallet.path, *options.toTypedArray())

    fun refill(): Ran = cli("refill", wallet.path, *stub.options.toTypedArray())

    fun collected(fact: Fact = stub.behaviour.facts.first()): Ran {
        val ran = collect(stub.offer(fact))
        assertEquals(0, ran.code, ran.line + stub.refusals)
        return ran
    }

    /** Presents and asserts that the stub accepted the proof of [facts]. */
    fun proves(asked: Pair<String, Asked>, vararg facts: Fact): Ran {
        val (link, request) = asked
        val ran = present(link)
        assertEquals(0, ran.code, ran.line + stub.refusals)
        assertEquals(facts.toList(), request.proved, ran.line + stub.refusals)
        return ran
    }

    override fun close() {
        stub.close()
        wallet.deleteRecursively()
    }
}

/** The usage count of every certified credential in the wallet. */
fun usage(wallet: File): List<Int> = runBlocking {
    withWallet(wallet, create = false) { held ->
        held.store.listDocuments().flatMap { it.getCertifiedCredentials() }.map { it.usageCount }
    }
}

fun assertContains(text: String, part: String) = assertTrue(text.contains(part)) { "expected '$part' in: $text" }

package bareproof.phone

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Process
import android.util.Base64
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.context.initializeApplication
import org.multipaz.securearea.AndroidKeystoreSecureArea

class TestApp : Application() {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val oneAtATime = Mutex() // Two presentations at once could use the same credential.
    val wallets = mutableMapOf<String, Wallet>()

    override fun onCreate() {
        super.onCreate()
        initializeApplication(this)
    }
}

/** Shows the background log. Ignores whatever starts it. */
open class MainActivity : Activity() {
    private lateinit var text: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        text = TextView(this).apply { setPadding(48, 96, 48, 48); setTextIsSelectable(true) }
        setContentView(ScrollView(this).apply { addView(text) })
        if (savedInstanceState == null) handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    override fun onResume() {
        super.onResume()
        show()
    }

    protected fun show(last: String = "") {
        text.text = "Bareproof test wallet. For testing only.\n\n$last\n\nBackground runs:\n" + Background.lines(this).asReversed().take(200).joinToString("\n")
    }

    protected open fun handle(intent: Intent) = Background.record(this, "opened")
}

/** Runs the commands that the computer sends over the cable. */
class CommandActivity : MainActivity() {
    override fun handle(intent: Intent) {
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return // Not a new command.
        val encoded = intent.getStringExtra("request") ?: return
        val app = application as TestApp
        app.scope.launch {
            val request = Json.parseToJsonElement(String(Base64.decode(encoded, Base64.DEFAULT))).jsonObject
            val id = request.getValue("id").jsonPrimitive.content.also { require(it.matches(Regex("[0-9a-f]+"))) }
            val started = System.nanoTime()
            val reply = app.oneAtATime.withLock {
                try { run(app, request, id) } catch (e: Throwable) { failure(e) }
            }
            val line = JsonObject(reply + ("ms" to JsonPrimitive((System.nanoTime() - started) / 1_000_000))).toString()
            reply(app, id, line)
            runOnUiThread { show("Last: ${request["command"]?.jsonPrimitive?.content}, ${if (line.startsWith("{\"ok\":true")) "done" else "refused or failed"}") }
        }
    }

    /** Written whole, so that the computer never reads half of it. */
    private fun reply(app: TestApp, id: String, line: String) {
        val done = File(app.filesDir, "reply-$id.new").apply { writeText(line) }
        check(done.renameTo(File(app.filesDir, "reply-$id.json"))) { "Could not save the reply" }
    }

    private suspend fun run(app: TestApp, request: JsonObject, id: String): JsonObject {
        fun text(name: String) = request[name]?.jsonPrimitive?.contentOrNull
        fun flag(name: String) = request[name]?.jsonPrimitive?.boolean == true
        val command = text("command")
        when (command) {
            "about" -> return about()
            "background-start" -> { Background.start(app); return buildJsonObject { put("ok", true) } }
            "forget" -> {
                app.wallets.clear()
                Wallet.deleteAll(app)
                return buildJsonObject { put("ok", true) }
            }
            "background-stop" -> { Background.stop(app); return buildJsonObject { put("ok", true) } }
        }
        val name = text("wallet")!!
        val wallet = app.wallets.getOrPut(name) { Wallet.open(app, name) }
        if (command == "state") return wallet.state()
        val connect = request.getValue("connect").jsonObject.mapValues { it.value.jsonPrimitive.int }
        return Engine(connect, text("ca")!!).use { engine ->
            when (command) {
                "collect" -> wallet.collect(text("link")!!, text("code"), engine)
                "present" -> wallet.present(text("link")!!, engine, if (flag("die")) ({ reply(app, id, JsonObject(failure(IllegalStateException("The app was killed, as asked")) + ("pid" to JsonPrimitive(Process.myPid()))).toString()) }) else null)
                "refill" -> wallet.refill(engine)
                else -> error("Unknown command")
            }
        }
    }

    private fun about() = buildJsonObject {
        val keys = AndroidKeystoreSecureArea.Capabilities()
        put("ok", true)
        put("maker", Build.MANUFACTURER)
        put("model", Build.MODEL)
        put("android", Build.VERSION.RELEASE)
        put("api", Build.VERSION.SDK_INT)
        put("patch", Build.VERSION.SECURITY_PATCH)
        put("storage", Wallet.durability(this@CommandActivity))
        put("hardwareMlDsa", keys.mlDsaSupported)
        put("strongBox", keys.strongBoxSupported)
        put("strongBoxMlDsa", keys.strongBoxMlDsaSupported)
    }
}

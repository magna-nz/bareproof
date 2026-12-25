package bareproof.phone

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.engine.okhttp.OkHttpConfig
import io.ktor.client.plugins.HttpTimeout
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.URI
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/**
 * A CONNECT proxy inside the app that sends the named hosts to local ports, which `adb reverse` carries to
 * the computer. TLS stays end to end: the client checks the certificate against the real host name.
 */
private class Tunnel(private val connect: Map<String, Int>) : AutoCloseable {
    private val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val address = InetSocketAddress(server.inetAddress, server.localPort)

    init {
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val client = try { server.accept() } catch (e: IOException) { break }
                thread(isDaemon = true) { runCatching { serve(client) } }
            }
        }
    }

    private fun serve(client: Socket) = client.use {
        val request = readHeader(client.getInputStream()) ?: return
        val target = request.substringBefore("\r\n").split(' ')
        if (target.size != 3 || target[0] != "CONNECT") return
        val port = connect[target[1].substringBeforeLast(':').lowercase()] ?: return
        Socket("127.0.0.1", port).use { upstream ->
            client.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
            val back = thread(isDaemon = true) { pipe(upstream, client) }
            pipe(client, upstream)
            back.join()
        }
    }

    private fun readHeader(input: InputStream): String? {
        val header = StringBuilder()
        while (!header.endsWith("\r\n\r\n")) {
            val next = input.read()
            if (next < 0 || header.length > 8192) return null
            header.append(next.toChar())
        }
        return header.toString()
    }

    private fun pipe(from: Socket, to: Socket) {
        try {
            from.getInputStream().copyTo(to.getOutputStream())
            to.shutdownOutput()
        } catch (e: IOException) {
            runCatching { from.close() }
            runCatching { to.close() }
        }
    }

    override fun close() = server.close()
}

/** Trusts only [ca], the test servers' certificate. Every check stays on. */
private fun trusting(ca: String): X509TrustManager {
    val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
    store.setCertificateEntry("test", CertificateFactory.getInstance("X.509").generateCertificate(ca.byteInputStream()))
    val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
    return factory.trustManagers.filterIsInstance<X509TrustManager>().single()
}

/** Reaches the test servers and nothing else. */
class Engine(connect: Map<String, Int>, ca: String) : HttpClientEngineFactory<OkHttpConfig>, AutoCloseable {
    private val hosts = connect.mapKeys { it.key.lowercase() }
    private val tunnel = Tunnel(hosts)
    private val trust = trusting(ca)
    private val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
    private val selector = object : ProxySelector() {
        // The tunnel refuses every host that is not a test server.
        override fun select(uri: URI): List<Proxy> = listOf(Proxy(Proxy.Type.HTTP, tunnel.address))
        override fun connectFailed(uri: URI, address: SocketAddress, e: IOException) = Unit
    }

    override fun create(block: OkHttpConfig.() -> Unit): HttpClientEngine = OkHttp.create {
        config {
            sslSocketFactory(ssl.socketFactory, trust)
            proxySelector(selector)
            followRedirects(false)
        }
        block()
    }

    fun client(): HttpClient = HttpClient(this) {
        followRedirects = false
        install(HttpTimeout) { requestTimeoutMillis = 60_000 }
    }

    override fun close() = tunnel.close()
}

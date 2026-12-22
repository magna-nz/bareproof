package bareproof.interop

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.java.Java
import io.ktor.client.engine.java.JavaHttpConfig
import io.ktor.client.plugins.HttpTimeout
import java.io.File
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

/** How to reach the servers: `--connect HOST=PORT` and `--ca FILE`. */
data class Net(val connect: Map<String, Int> = emptyMap(), val ca: File? = null)

/**
 * A CONNECT proxy on the loopback address that sends the named hosts to a local port.
 *
 * TLS stays end to end between Java's HTTP client and the server: the client still asks for the real
 * host name and checks the certificate against it. Only the TCP connection goes elsewhere.
 */
private class Tunnel(private val connect: Map<String, Int>) : AutoCloseable {
    private val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val address = InetSocketAddress(server.inetAddress, server.localPort)

    init {
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val client = try {
                    server.accept()
                } catch (e: IOException) {
                    break
                }
                thread(isDaemon = true) { serve(client) }
            }
        }
    }

    private fun serve(client: Socket) {
        client.use {
            val input = client.getInputStream()
            val request = readHeader(input) ?: return
            val target = request.substringBefore("\r\n").split(' ')
            if (target.size != 3 || target[0] != "CONNECT") return
            val port = connect[target[1].substringBeforeLast(':').lowercase()] ?: return
            val upstream = try {
                Socket("127.0.0.1", port)
            } catch (e: IOException) {
                client.getOutputStream().write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".toByteArray())
                return
            }
            upstream.use {
                client.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
                val back = thread(isDaemon = true) { pipe(upstream, client) }
                pipe(client, upstream)
                back.join()
            }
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
            // One side went away; closing both ends the other direction.
            runCatching { from.close() }
            runCatching { to.close() }
        }
    }

    override fun close() = server.close()
}

/** The default trust anchors plus the certificate in [ca]. Every certificate check stays on. */
private fun sslContextTrusting(ca: File): SSLContext {
    val certificates = ca.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificates(it) }
    require(certificates.size == 1) { "${ca.path} must hold exactly one PEM certificate" }
    val defaults = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    defaults.init(null as KeyStore?)
    val store = KeyStore.getInstance(KeyStore.getDefaultType())
    store.load(null, null)
    defaults.trustManagers.filterIsInstance<X509TrustManager>().flatMap { it.acceptedIssuers.toList() }
        .forEachIndexed { index, certificate -> store.setCertificateEntry("default-$index", certificate) }
    store.setCertificateEntry("extra", certificates.single())
    val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    trust.init(store)
    return SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
}

/** Ktor's Java engine, the one Multipaz uses on the JVM, routed as [net] says. */
class Engine(net: Net) : HttpClientEngineFactory<JavaHttpConfig>, AutoCloseable {
    private val tunnel = if (net.connect.isEmpty()) null else Tunnel(net.connect.mapKeys { it.key.lowercase() })
    private val ssl = net.ca?.let(::sslContextTrusting)
    private val selector = tunnel?.let { tunnel ->
        object : ProxySelector() {
            override fun select(uri: URI): List<Proxy> =
                if (uri.host?.lowercase() in net.connect.keys.map { it.lowercase() }) {
                    listOf(Proxy(Proxy.Type.HTTP, tunnel.address))
                } else {
                    listOf(Proxy.NO_PROXY)
                }

            override fun connectFailed(uri: URI, address: SocketAddress, e: IOException) = Unit
        }
    }

    override fun create(block: JavaHttpConfig.() -> Unit): HttpClientEngine = Java.create {
        config {
            ssl?.let { sslContext(it) }
            selector?.let { proxy(it) }
        }
        block()
    }

    fun client(): HttpClient = HttpClient(this) {
        followRedirects = false
        install(HttpTimeout) { requestTimeoutMillis = 60_000 }
    }

    override fun close() {
        tunnel?.close()
    }
}

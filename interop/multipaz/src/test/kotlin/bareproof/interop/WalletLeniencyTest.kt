package bareproof.interop

import bareproof.interop.stub.Behaviour
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/**
 * Requests that SPEC.md would not make, which Multipaz answers all the same. Each is a fact about
 * Multipaz 0.103.0; if one starts failing, the library has become stricter.
 */
class WalletLeniencyTest {
    private fun answered(behaviour: Behaviour, link: (String) -> String = { it }) = Session(behaviour).use { session ->
        session.collected()
        val (made, request) = session.stub.ask()
        val ran = session.present(link(made))
        assertEquals(0, ran.code, ran.line)
        assertEquals(1, request.proved?.size, "${session.stub.refusals}")
    }

    private fun without(name: String) = Behaviour(editRequest = { JsonObject(it - name) })

    @Test
    fun `no exp`() = answered(without("exp"))

    @Test
    fun `no aud`() = answered(without("aud"))

    @Test
    fun `no client_id in the link`() = answered(Behaviour()) { it.replace(Regex("client_id=[^&]*&"), "") }

    /** It answers with no claim at all, which proves nothing, and uses up a credential doing so. */
    @Test
    fun `an entry that names no claim`() {
        val behaviour = Behaviour(editRequest = { claims ->
            val query = claims.getValue("dcql_query").jsonObject
            val entries = query.getValue("credentials").jsonArray.map { JsonObject(it.jsonObject - "claims") }
            JsonObject(claims + ("dcql_query" to JsonObject(query + ("credentials" to JsonArray(entries)))))
        })
        Session(behaviour).use { session ->
            session.collected()
            val (link, request) = session.stub.ask()
            assertEquals(0, session.present(link).code)
            assertEquals(null, request.proved)
            assertEquals(listOf("profile: IssuerSigned has [issuerAuth]"), session.stub.refusals.toList())
            assertEquals(1, usage(session.wallet).sum())
        }
    }

    @Test
    fun `a lifetime far longer than two minutes`() =
        answered(Behaviour(editRequest = { JsonObject(it + ("exp" to JsonPrimitive(4_000_000_000L))) }))

    @Test
    fun `authorization_details left out of the token reply`() = Session(Behaviour(authorizationDetails = false)).use { session ->
        session.collected()
        assertEquals(setOf("credential_configuration_id", "proofs"), session.stub.credentialBodies.single().keys)
    }
}

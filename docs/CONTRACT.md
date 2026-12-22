# Contract for waves 2 to 5

Fixes what the Core, issuer, verifier, test wallet and Multipaz harness must agree on. Follow it exactly. If it is wrong or unclear, stop and report it.

**Sources:** [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html), [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964), RFC 9449 (DPoP), and Multipaz 0.103.0 source. ISO 18013-5 is not free, so its structures here come from the OpenID text and Multipaz source. Nothing has been run against Multipaz yet.

**Must** marks a security rule. Each one needs a test that fails when the rule is removed.

## 1. Fixed choices

| Item | Value |
|---|---|
| Signatures | ML-DSA-65 only, **empty context**. JOSE `ML-DSA-65`, COSE `-49`, X.509 OID `2.16.840.1.101.3.4.3.18` with no parameters |
| Hash | SHA-256 |
| Document type and namespace | `eu.europa.ec.av.1` for both |
| First claim | `age_over_18`, value `true` |
| Claims per credential | Exactly one, always boolean `true`. A false claim is never issued |
| Issuing flow | Pre-authorized code only |
| Presenting flow | Signed request by `request_uri`, answered by `direct_post` |
| Base64 | base64url without padding when writing. Reject padding and other characters when reading |
| Random values | 32 bytes, except where stated |

**Left out for now:** authorization code flow, refresh tokens, wallet attestation, response encryption, browser API requests, P-256, certificate chains, trusted lists. PLAN.md covers them in later milestones. Reject them; do not half-support them.

## 2. Weekly dates

Weeks start Monday 00:00:00 UTC. With times in Unix seconds:

```
weekStart(t) = floor((t - 345600) / 604800) * 604800 + 345600
signed = validFrom = weekStart(now)
validUntil = weekStart(now) + (1 + lifetimeWeeks) * 604800
```

- `lifetimeWeeks` is 1 to 12, default 2. It is published, and the same for everyone.
- The issuer certificate **must** be valid from `signed` to `validUntil`. Otherwise the issuer throws `InvalidOperationException` before signing. A new certificate therefore has to be dated from the start of its first week.
- A wallet **must** recompute these dates and reject any others. It accepts the result for now, 5 minutes ago or 5 minutes ahead, to allow for clock differences at the week boundary.
- A verifier **must** reject dates that are not week starts, that have `signed` different from `validFrom`, or that last more than 13 weeks.

## 3. Credential format (ISO mdoc)

`24(x)` is CBOR tag 24 around a byte string holding encoded `x`. Write shortest-form, definite-length CBOR with map keys in the order shown.

```
IssuerSigned = { "nameSpaces": { ns: [ 24(IssuerSignedItem) ] }, "issuerAuth": COSE_Sign1 }
IssuerSignedItem = { "digestID": 0, "random": 32 bytes, "elementIdentifier": tstr, "elementValue": true }

COSE_Sign1 = [ protected bstr, unprotected map, payload, signature bstr ]     ; no tag 18
issuerAuth: protected { 1: -49 }, unprotected { 33: certificate DER bstr }, payload = bytes of 24(MSO)

MSO = { "version": "1.0", "digestAlgorithm": "SHA-256", "docType": tstr,
        "valueDigests": { ns: { 0: SHA-256 of the whole 24(IssuerSignedItem) } },
        "deviceKeyInfo": { "deviceKey": { 1: 7, 3: -49, -1: 1952-byte public key } },
        "validityInfo": { "signed": 0(tstr), "validFrom": 0(tstr), "validUntil": 0(tstr) } }
```

Dates are tag 0 text such as `2026-12-21T00:00:00Z`, with no fractions.

Signed bytes: `["Signature1", protected bstr, h'', payload]`.

```
DeviceResponse = { "version": "1.0", "status": 0, "documents": [ Document ] }
Document = { "docType": tstr, "issuerSigned": IssuerSigned,
             "deviceSigned": { "nameSpaces": 24({}), "deviceAuth": { "deviceSignature": COSE_Sign1 } } }
deviceSignature: protected { 1: -49 }, unprotected {}, payload null
DeviceAuthentication = [ "DeviceAuthentication", SessionTranscript, docType, 24({}) ]
```

The device signature covers `24(DeviceAuthentication)` as its detached payload.

```
SessionTranscript = [ null, null, [ "OpenID4VPHandover", SHA-256(info) ] ]
info = [ client_id with its prefix, nonce, null, response_uri ]
```

The third `info` entry becomes the encryption key's thumbprint when encryption is added. Browser API form: `"OpenID4VPDCAPIHandover"` with `info = [ origin, nonce, null or thumbprint ]`. Core implements both. Published examples are in `tests/Bareproof.Core.Tests/vectors/openid4vp-handover.json`.

### Reading: two separate steps

**Parse** throws `MalformedMdocException` for:
- more than 64 KiB, nesting deeper than 16, or bytes left over
- indefinite lengths, integers not in shortest form, duplicate keys or invalid UTF-8
- wrong types or sizes, or missing fields

Unknown fields are kept and reported in `UnknownFields`, so credentials from other issuers can still be parsed. Signatures and digests are always checked over the **received** bytes, never over re-encoded ones.

**Profile check** throws `ProfileViolationException` with one reason. A wallet runs it on every credential received and a verifier on every credential shown. It **must** reject:

| Reason | When |
|---|---|
| `UnknownField` | Any field, COSE header or key parameter not shown above. This includes MSO `status`, `expectedUpdate`, `keyInfo` and `keyAuthorizations`. Each could carry a tracking tag |
| `NotOneClaim` | Not exactly one namespace, item and digest |
| `WrongFixedValue` | `digestID` is not 0, `random` is not 32 bytes, or the version, hash or algorithm differs |
| `ValueNotTrue` | `elementValue` is not `true` |
| `DatesNotWeekly` | The rules in section 2 fail |

## 4. Certificates and trust

- Each issuer or site key has one self-signed ML-DSA-65 X.509 v3 certificate, sent alone.
- **Issuer:** Key Usage is `digitalSignature` only, Basic Constraints CA is false.
- **Site:** the same, plus one Subject Alternative Name `dNSName` with the site's host.
- Trust is by **exact certificate bytes** from a list the app supplies. There is no chain building. A certificate that merely has the right name is not trusted.
- `IssuerDescription` is what an issuer publishes. The first certificate is current. Older ones stay listed until their last credential expires.
- A wallet **must** accept new credentials only under the current certificate. A verifier accepts any listed one.
- A self-signed site certificate proves nothing about who runs the site. The site's identity comes from the HTTPS `response_uri`, whose host **must** match the certificate.

## 5. JSON and JWT rules

- UTF-8 JSON. Reject duplicate names, trailing content, and nesting deeper than 16. Ignore unknown JSON fields, as the standards require.
- Compact JWS, exactly three parts. `alg` **must** be `ML-DSA-65` and `typ` **must** match exactly. Reject `crit`.
- Public JWK: `{"kty":"AKP","alg":"ML-DSA-65","pub":"..."}`. **Must** reject `priv`. Ignore and never store `kid`: Multipaz puts its own identifier there.
- Thumbprint: SHA-256 of `{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}` with no spaces, in that order.
- All JSON replies have `Content-Type: application/json` and `Cache-Control: no-store`.

## 6. Issuing

The issuer ID is an HTTPS URL with no trailing slash, query or fragment. All URLs below start with it, and use no path for now.

| Step | Request |
|---|---|
| Issuer metadata | `GET /.well-known/openid-credential-issuer` |
| Server metadata | `GET /.well-known/oauth-authorization-server` |
| Token | `POST /token` |
| Nonce | `POST /nonce` |
| Credentials | `POST /credential` |

**Offer link:** `openid-credential-offer://?credential_offer=<URL-encoded JSON>`

```json
{"credential_issuer":"https://id.example","credential_configuration_ids":["age_over_18"],
 "grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{
   "pre-authorized_code":"...","tx_code":{"length":8,"input_mode":"numeric"}}}}
```

**Issuer metadata**

```json
{"credential_issuer":"https://id.example",
 "credential_endpoint":"https://id.example/credential",
 "nonce_endpoint":"https://id.example/nonce",
 "batch_credential_issuance":{"batch_size":20},
 "credential_configurations_supported":{"age_over_18":{
   "format":"mso_mdoc","doctype":"eu.europa.ec.av.1",
   "cryptographic_binding_methods_supported":["cose_key"],
   "credential_signing_alg_values_supported":[-49],
   "proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ML-DSA-65"]}},
   "credential_metadata":{"display":[{"name":"Over 18"}],
     "claims":[{"path":["eu.europa.ec.av.1","age_over_18"]}]}}}}
```

**Server metadata**

```json
{"issuer":"https://id.example","token_endpoint":"https://id.example/token",
 "grant_types_supported":["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
 "token_endpoint_auth_methods_supported":["none"],
 "dpop_signing_alg_values_supported":["ML-DSA-65"],
 "pre-authorized_grant_anonymous_access_supported":true}
```

Do not shorten either one. Without `"none"`, Multipaz demands wallet attestation. Without the algorithm lists, it silently uses P-256.

### DPoP, on token and credential requests
Header `typ` `dpop+jwt`, `alg`, `jwk`. Claims `htm` `POST`, `htu`, `iat`, `jti`, and `ath` on credential requests.
The issuer **must** check: the signature; `htm`; `htu` equal to the endpoint URL; `iat` within 5 minutes; `jti` of 1 to 128 characters and not seen before for this key; `ath` equal to the base64url SHA-256 of the access token; and the same key thumbprint as the token request.

### Token
Form fields: `grant_type`, `pre-authorized_code`, `tx_code` and `authorization_details`. Ignore others, such as `client_id`, `resource` and `redirect_uri`, but reject repeated fields. Accept any `charset` on the content type. Multipaz may send the content type twice, so accept identical repeats.

- The code lasts 5 minutes and **must** work once.
- `tx_code` is on by default. It **must** stop working after 3 wrong attempts, including parallel ones.

```json
{"access_token":"...","token_type":"DPoP","expires_in":600,
 "authorization_details":[{"type":"openid_credential","credential_configuration_id":"age_over_18",
   "credential_identifiers":["age_over_18"]}]}
```

Include `authorization_details` only if the request did.

### Nonce
`{"c_nonce":"..."}`. Anyone may call this, so it **must not** use storage:

`base64url(16 random bytes || 8-byte big-endian expiry || HMAC-SHA-256(key, "bareproof-nonce" || issuer ID || random || expiry))`

It lasts 5 minutes. It **must** work for one successful request only, enforced by marking it used once every other check has passed.

### Credentials
Headers `Authorization: DPoP <token>` and `DPoP`. At most 1 MiB.

```json
{"credential_identifier":"age_over_18","proofs":{"jwt":["...","..."]}}
```

Use `credential_configuration_id` instead when the token reply had no `authorization_details`. Exactly one of them.

Each proof has header `typ` `openid4vci-proof+jwt`, `alg` and `jwk`, and claims `aud` (issuer ID), `iat` and `nonce`. Ignore `iss`: it is a wallet identifier.

The issuer **must** check: 1 to `batch_size` proofs; each signed by its own `jwk`; every key different; none equal to the DPoP key; `aud`; `iat` within 5 minutes; and the same valid nonce in all of them. Any failure refuses the whole batch.

The token **must** produce one batch only. It survives a refused request and is used up by a successful one. The issuer **must not** store or log device keys.

```json
{"credentials":[{"credential":"<base64url IssuerSigned>"}]}
```

One for each proof, **in the same order**. Multipaz matches them by position.

### Issuing errors
Body `{"error":"..."}`, status 400 unless shown. Never say more to the caller; give the detail to the app through `IssuerRefusal`.

| Error | When |
|---|---|
| `invalid_request` | Malformed or repeated fields, or `tx_code` missing or unexpected |
| `unsupported_grant_type` | Any other grant |
| `invalid_grant` | Code wrong, used or expired, or `tx_code` wrong |
| `invalid_dpop_proof` | Any DPoP failure (401 on the credential request) |
| `invalid_token` (401) | Token unknown, used, expired or under another key |
| `invalid_credential_request` | Malformed body, or both or neither identifier |
| `unknown_credential_configuration`, `unknown_credential_identifier` | Not the approved claim |
| `invalid_proof` | Any proof failure other than the nonce |
| `invalid_nonce` | Nonce forged, expired or used |
| `temporarily_unavailable` (503) | Store full |

## 7. Presenting

**Link:** `openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=<URL-encoded>`

**Request:** `GET` the `request_uri`. Reply 200, `Content-Type: application/oauth-authz-req+jwt`, body the signed JWT. Header `typ` `oauth-authz-req+jwt`, `alg`, `x5c` (one standard base64 DER, as JWS requires).

```json
{"client_id":"x509_san_dns:shop.example","response_type":"vp_token","response_mode":"direct_post",
 "response_uri":"https://shop.example/bareproof/response","aud":"https://self-issued.me/v2",
 "nonce":"...","state":"...","iat":1766300000,"exp":1766300120,
 "dcql_query":{"credentials":[{"id":"proof","format":"mso_mdoc",
   "meta":{"doctype_value":"eu.europa.ec.av.1"},
   "claims":[{"path":["eu.europa.ec.av.1","age_over_18"],"intent_to_retain":false}]}]},
 "client_metadata":{"vp_formats_supported":{"mso_mdoc":{
   "issuerauth_alg_values":[-49],"deviceauth_alg_values":[-49]}}}}
```

A request lasts 2 minutes by default. The JWT can be fetched again until it is answered or expires. `nonce`, `state` and the ID in the `request_uri` are separate random values.

**Answer:** `POST` a form to `response_uri` with `state` and `vp_token`, or `state` and `error`. At most 128 KiB.
`vp_token` is `{"proof":["<base64url DeviceResponse>"]}` with exactly one entry.

**Reply to the wallet:** 200 with `{"redirect_uri":"<return URL>#response_code=..."}` for a same-device request, or `{}` for a cross-device one. Use this for valid **and** invalid proofs, so the wallet cannot test what is accepted. Reply 400 `{"error":"invalid_request"}` only if the form is malformed or the state is unknown, used or expired. The body must never be empty and always needs its JSON content type.

### The verifier must check, in this order
1. `state` matches an unanswered request. It is used up here, whether or not the rest passes.
2. Parse and profile check.
3. The document type and claim are the ones this request asked for.
4. The certificate is on the trust list, and that issuer is allowed to make this claim.
5. Issuer signature, item digest, and `docType` equal in the document and MSO.
6. Now is from `validFrom` up to, but not including, `validUntil`, and `signed` falls within the certificate's validity.
7. The device signature over the transcript rebuilt from **our saved** request.

### Finishing in the browser

| | Same device | Other device (QR code) |
|---|---|---|
| Needs | Browser session **and** response code | Browser session only |
| Stops a relayed request | Yes | **No.** `RelayProtected` is false |

`CompleteAsync` **must** check the session, the required claim and, for same-device, the response code. A same-device result **must not** be readable without its code. A wrong code or session does not use up the result. A result can be read once and lasts 2 minutes.

The result never includes the device key, certificate, dates or any other identifier.

### The wallet must check before asking the user
The JWT signature against its `x5c` certificate; `client_id` in the link, JWT and certificate; `response_uri` is HTTPS with the same host as `client_id`; `request_uri` is HTTPS; `aud`; `exp`; and exactly one claim requested. It follows no redirects.

If the user says no, it posts `error=access_denied` with `state` and spends no credential.

It deletes the credential and its key **before** sending the answer, and never falls back to a used one. It returns `redirect_uri` only if that is HTTPS.

## 8. Public C# types

`ProtocolReply` keeps the libraries independent of any web framework. ASP.NET Core packages come in a later milestone.

<!-- api -->
```csharp
namespace Bareproof.Core
{
    /// <summary>An HTTP reply for the app to send as it is.</summary>
    public sealed record ProtocolReply(int Status, string ContentType, string Body);

    /// <summary>A yes/no fact in a document type.</summary>
    public sealed record MdocClaim(string DocType, string Namespace, string Element)
    {
        public static MdocClaim AgeOver18 { get; } = new("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18");
    }

    /// <summary>What an issuer publishes. Current certificate first.</summary>
    public sealed record IssuerDescription(string IssuerId, int LifetimeWeeks, IReadOnlyList<byte[]> Certificates);

    /// <summary>A key that signs with ML-DSA-65 and an empty context. May live in a key service.</summary>
    public interface ISigningKey
    {
        byte[] PublicKey { get; }
        Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default);
    }

    public sealed record CertifiedKey(ISigningKey Key, byte[] CertificateDer);

    public interface ITransactionStore
    {
        /// <summary>Saves a value. False if the key exists. At the owner's limit, drops that owner's oldest entry.</summary>
        /// <exception cref="StoreFullException">No room is left.</exception>
        Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, CancellationToken ct = default);
        Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default);
        /// <summary>Atomically removes and returns. Never returns one entry twice, or an expired one.</summary>
        Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default);
        /// <summary>Atomically marks something used. False if already marked. Marks are never dropped before they expire.</summary>
        /// <exception cref="StoreFullException">No room is left. Never drops a mark to make room.</exception>
        Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default);
    }

    public sealed class StoreFullException() : Exception("The store is full. Try again later.");

    public sealed class InMemoryTransactionStore : ITransactionStore
    {
        public InMemoryTransactionStore(TimeProvider? clock = null, int capacity = 100_000, int maxPerOwner = 5);
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, CancellationToken ct = default);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default);
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default);
    }
}

namespace Bareproof.Core.Crypto
{
    /// <summary>ML-DSA-65 with an empty context. The only new code that touches BouncyCastle signatures.</summary>
    public static class MlDsa
    {
        public static byte[] GenerateSeed();
        public static byte[] GetPublicKey(byte[] seed);
        public static byte[] Sign(byte[] seed, ReadOnlySpan<byte> message);
        /// <summary>False, never an exception, for a bad key, signature or size.</summary>
        public static bool Verify(byte[] publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature);
    }

    /// <summary>A key held in memory, for tests and development.</summary>
    public sealed class SoftwareSigningKey : ISigningKey
    {
        public SoftwareSigningKey(byte[] seed);
        public byte[] PublicKey { get; }
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default);
    }

    public static class Certificates
    {
        public static Task<byte[]> CreateIssuerAsync(ISigningKey key, string name, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct = default);
        public static Task<byte[]> CreateSiteAsync(ISigningKey key, string host, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct = default);
        /// <exception cref="FormatException">Not a certificate that section 4 allows.</exception>
        public static CertificateInfo Read(byte[] der);
    }

    public sealed record CertificateInfo(byte[] PublicKey, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string? Host);
}

namespace Bareproof.Core.Mdoc
{
    public sealed class MalformedMdocException(string message) : Exception(message);

    public enum ProfileViolation { UnknownField, NotOneClaim, WrongFixedValue, ValueNotTrue, DatesNotWeekly }

    public sealed class ProfileViolationException(ProfileViolation reason, string field) : Exception($"{reason}: {field}")
    {
        public ProfileViolation Reason { get; } = reason;
    }

    public sealed record ValidityPeriod(DateTimeOffset Signed, DateTimeOffset ValidFrom, DateTimeOffset ValidUntil)
    {
        /// <summary>The only dates an issuer may use now.</summary>
        public static ValidityPeriod For(DateTimeOffset now, int lifetimeWeeks);
        /// <summary>The wallet's check, with 5 minutes allowed at a week boundary.</summary>
        public bool IsExpectedAt(DateTimeOffset now, int lifetimeWeeks);
    }

    public sealed record MdocItem(string Namespace, long DigestId, byte[] Random, string Element, object? Value);

    public sealed class IssuerSigned
    {
        public string DocType { get; }
        public IReadOnlyList<MdocItem> Items { get; }
        public byte[] DevicePublicKey { get; }
        public ValidityPeriod Validity { get; }
        public byte[] CertificateDer { get; }
        public IReadOnlyList<string> UnknownFields { get; }
        public static IssuerSigned Parse(ReadOnlyMemory<byte> cbor);
        public static Task<byte[]> CreateAsync(CertifiedKey issuer, MdocClaim claim, byte[] devicePublicKey, ValidityPeriod validity, CancellationToken ct = default);
        /// <summary>Checks the issuer signature and every digest over the received bytes. Does not check trust or dates.</summary>
        public bool VerifyIssuer();
        /// <exception cref="ProfileViolationException"></exception>
        public MdocClaim RequireProfile();
    }

    public sealed class DeviceResponse
    {
        /// <summary>The docType outside the signed part. Compare it with <c>IssuerSigned.DocType</c>.</summary>
        public string DocType { get; }
        public IssuerSigned IssuerSigned { get; }
        public static DeviceResponse Parse(ReadOnlyMemory<byte> cbor);
        public static Task<byte[]> CreateAsync(ReadOnlyMemory<byte> issuerSigned, ISigningKey deviceKey, byte[] sessionTranscript, CancellationToken ct = default);
        public bool VerifyDevice(byte[] sessionTranscript);
        /// <summary>Also covers <see cref="IssuerSigned"/>.</summary>
        /// <exception cref="ProfileViolationException"></exception>
        public MdocClaim RequireProfile();
    }

    public static class SessionTranscript
    {
        public static byte[] ForRedirect(string clientId, string nonce, byte[]? jwkThumbprint, string responseUri);
        public static byte[] ForBrowserApi(string origin, string nonce, byte[]? jwkThumbprint);
    }
}

namespace Bareproof.Core.Jose
{
    /// <summary>Bad base64url, JSON, JWT or JWK.</summary>
    public sealed class MalformedJoseException(string message) : Exception(message);

    public static class Base64Url
    {
        public static string Encode(ReadOnlySpan<byte> data);
        public static byte[] Decode(string text);
    }

    public static class StrictJson
    {
        /// <summary>Applies section 5. The root must be an object.</summary>
        public static System.Text.Json.JsonElement ParseObject(ReadOnlySpan<byte> utf8, int maxBytes);
    }

    public static class Jwk
    {
        public static System.Text.Json.Nodes.JsonObject FromPublicKey(byte[] publicKey);
        public static byte[] ToPublicKey(System.Text.Json.JsonElement jwk);
        public static byte[] Thumbprint(byte[] publicKey);
    }

    /// <summary>A parsed JWT. Nothing in it is trusted until <see cref="Verify"/> returns true.</summary>
    public sealed class SignedJwt
    {
        public System.Text.Json.JsonElement Header { get; }
        public System.Text.Json.JsonElement Claims { get; }
        public static SignedJwt Parse(string compact, string requiredType, int maxChars);
        public bool Verify(byte[] publicKey);
        /// <summary>Adds typ and alg to the header.</summary>
        public static Task<string> CreateAsync(ISigningKey key, string type, System.Text.Json.Nodes.JsonObject extraHeader, System.Text.Json.Nodes.JsonObject claims, CancellationToken ct = default);
    }
}

namespace Bareproof.Issuer.OpenId
{
    using Bareproof.Core;

    public sealed record OpenIdIssuerOptions
    {
        public required string IssuerId { get; init; }
        /// <summary>Configuration ID to claim, such as "age_over_18".</summary>
        public required IReadOnlyDictionary<string, MdocClaim> Claims { get; init; }
        /// <summary>At least 32 bytes. Shared by all servers for this issuer.</summary>
        public required byte[] NonceKey { get; init; }
        public int LifetimeWeeks { get; init; } = 2;
        public int MaxBatchSize { get; init; } = 20;
    }

    /// <param name="TransactionCode">Show or send this separately from the link. Null if turned off.</param>
    public sealed record CredentialOffer(string Link, string? TransactionCode);

    /// <summary>Why a request was refused. For the app's logs, never for the caller.</summary>
    public sealed record IssuerRefusal(string Error, string Detail);

    public sealed class OpenIdIssuer
    {
        /// <param name="keys">Current first.</param>
        public OpenIdIssuer(OpenIdIssuerOptions options, IReadOnlyList<CertifiedKey> keys, ITransactionStore store, TimeProvider? clock = null, Action<IssuerRefusal>? onRefused = null);
        public IssuerDescription Description { get; }
        /// <summary>Call only after signing the user in and checking that the claim is true of them.</summary>
        public Task<CredentialOffer> CreateOfferAsync(string sessionId, string configurationId, bool requireTransactionCode = true, CancellationToken ct = default);
        public ProtocolReply GetIssuerMetadata();
        public ProtocolReply GetServerMetadata();
        public ProtocolReply CreateNonce();
        public Task<ProtocolReply> TokenAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> dpopHeaders, CancellationToken ct = default);
        public Task<ProtocolReply> CredentialAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> authorizationHeaders, IReadOnlyList<string> dpopHeaders, CancellationToken ct = default);
    }
}

namespace Bareproof.Verifier.OpenId
{
    using Bareproof.Core;

    public sealed record TrustedIssuer(IssuerDescription Issuer, IReadOnlySet<MdocClaim> AllowedClaims);

    public sealed record OpenIdVerifierOptions
    {
        /// <summary>The site's host. Must match the certificate and <see cref="ResponseUri"/>.</summary>
        public required string Host { get; init; }
        public required string ResponseUri { get; init; }
        /// <summary>The request ID is added as the last path segment.</summary>
        public required string RequestUriBase { get; init; }
        /// <summary>Where the browser returns after a same-device proof.</summary>
        public required string ReturnUri { get; init; }
        public TimeSpan RequestLifetime { get; init; } = TimeSpan.FromMinutes(2);
    }

    public enum ProofFlow { SameDevice, OtherDevice }

    public enum ProofFailure
    {
        None, NotAnswered, Declined, Malformed, ProfileViolation, WrongClaim, UntrustedIssuer,
        InvalidIssuerSignature, NotValidNow, InvalidDeviceSignature,
    }

    /// <param name="Failure">Log it, but show users one general message.</param>
    /// <param name="RelayProtected">False for a proof made on another device.</param>
    public sealed record ProofResult(ProofFailure Failure, MdocClaim? Claim, string? IssuerId, bool RelayProtected)
    {
        public bool IsValid => Failure == ProofFailure.None;
    }

    public sealed record ProofRequest(string Link);

    public sealed class OpenIdVerifier
    {
        public OpenIdVerifier(OpenIdVerifierOptions options, CertifiedKey siteKey, IReadOnlyList<TrustedIssuer> issuers, ITransactionStore store, TimeProvider? clock = null);
        public Task<ProofRequest> CreateRequestAsync(string sessionId, MdocClaim claim, ProofFlow flow, CancellationToken ct = default);
        public Task<ProtocolReply> GetRequestObjectAsync(string requestId, CancellationToken ct = default);
        public Task<ProtocolReply> ReceiveAnswerAsync(string? contentType, ReadOnlyMemory<byte> body, CancellationToken ct = default);
        /// <summary>NotAnswered also covers a wrong session or code, an expired request, and a result already read.</summary>
        /// <param name="responseCode">Required for a same-device proof. Null for one from another device.</param>
        public Task<ProofResult> CompleteAsync(string sessionId, MdocClaim requiredClaim, string? responseCode, CancellationToken ct = default);
    }
}

namespace Bareproof.Testing
{
    using Bareproof.Core;

    public sealed class WalletRefusedException(string message) : Exception(message);

    /// <summary>What a consent screen must show.</summary>
    public sealed record ConsentRequest(string Host, MdocClaim Claim, string IssuerId);

    /// <summary>A pretend wallet that follows every wallet rule. Keeps keys in memory. Not for real use.</summary>
    public sealed class TestWallet
    {
        /// <param name="http">Must not follow redirects.</param>
        public TestWallet(HttpMessageHandler http, IReadOnlyList<IssuerDescription> trustedIssuers, TimeProvider? clock = null);
        public int CredentialsLeft(MdocClaim claim);
        public Task<int> CollectAsync(string offerLink, string? transactionCode, int count = 10, CancellationToken ct = default);
        /// <summary>Returns the page to open next, if any.</summary>
        public Task<string?> PresentAsync(string requestLink, Func<ConsentRequest, bool> consent, CancellationToken ct = default);
    }
}
```

`CompleteAsync` takes no request ID: each browser session has one outstanding request, and creating a new one replaces it.

## 9. Known gaps

- **Refills.** Without refresh tokens, a user must return to the issuer for each new batch. Real wallets need a refill method, designed with the wallet library.
- **Any wallet can collect credentials** until wallet attestation is added in milestone 4.
- **Answers are protected by HTTPS only**, not by a second layer of encryption. The main interoperability profile requires one.
- **A malicious issuer can still tag a user** through the certificate it shows one wallet, the signature or the random value. The first is limited by checking its published certificate. The other two only matter if the issuer and site work together.
- **Trust lists are typed in by the app** until signed lists arrive in milestone 4.

## 10. Multipaz notes for the harness

- Use the published `org.multipaz:multipaz-jvm:0.103.0`. Read source at **tag 0.103.0**, not the main branch: it uses `ByteArray` where newer code uses `ByteString`.
- Add `bcprov-jdk18on` to the test classpath if ML-DSA is reported as unsupported.
- Set `OpenID4VCIClientPreferences.signingAlgorithms = listOf(Algorithm.ML_DSA_65)` and `DocumentProvisioningSettings(requestUserAuth = false)`. Multipaz then collects at most 5 credentials.
- Plain HTTP is refused. Give Multipaz an `HttpClient` that trusts our test certificate or passes `https` calls to a local port. It must not follow redirects.
- Issuer metadata is cached for 5 minutes per URL. Use a new host name for each test.
- Present with `uriSchemePresentment` and `promptModelSilentConsent`. The default leaves unknown sites untrusted but still answers.
- Multipaz checks the issuer signature against the certificate sent with it, but not whether that issuer is trusted. Our wallet rules are stricter.

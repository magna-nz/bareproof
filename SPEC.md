# Bareproof .NET design

How the .NET libraries implement the [Bareproof Protocol Specification](https://magna-nz.github.io/bareproof/specification.html). Anyone building their own issuer, wallet or verifier should read that instead. If the two disagree, that is a mistake: report it. Change both together.

Sections 1 to 12 are the protocol, with details of these libraries. Section 13 lists the C# types. [The science](https://magna-nz.github.io/bareproof/science.html) explains why it is built this way. [STATUS.md](STATUS.md) says what is built and tested so far.

While building: follow it exactly. If it is wrong or unclear, stop and report it.

**Sources:** [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html), [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964), RFC 9449 (DPoP), and Multipaz 0.103.0 source. ISO 18013-5 is not free, so its structures here come from the OpenID text and Multipaz source. [STATUS.md](STATUS.md) says what has been run against Multipaz.

**Must** marks a security rule. Each one needs a test that fails when the rule is removed.

## 1. Fixed choices

| Item | Value |
|---|---|
| Signatures | ML-DSA-65 only, **empty context**. JOSE `ML-DSA-65`, COSE `-49`, X.509 OID `2.16.840.1.101.3.4.3.18` with no parameters |
| Hash | SHA-256 |
| Age facts | Document type and namespace `eu.europa.ec.av.1`, element `age_over_NN`, value `true` |
| Other facts | Defined by the issuer (section 8) |
| Claims per credential | Exactly one, always boolean `true`. A false claim is never issued |
| Issuing flow | Pre-authorized code only |
| Presenting flow | Signed request by `request_uri`, answered by `direct_post` |
| Base64 | base64url without padding when writing. Reject padding and other characters when reading |
| Random values | 32 bytes, except where stated |

**P-256 signatures are never accepted.** P-256 is used in one place only: the extra encryption layer on answers (section 7), because no post-quantum option is standard yet. If P-256 is broken, answers still have HTTPS, and no proof can be forged.

**Left out:** authorization code flow and certificate chains. Reject them; do not half-support them.

## 2. Weekly dates

Weeks start Monday 00:00:00 UTC. With times in Unix seconds:

```
weekStart(t) = floor((t - 345600) / 604800) * 604800 + 345600
signed = validFrom = weekStart(now)
validUntil = weekStart(now) + (1 + lifetimeWeeks) * 604800
```

- `lifetimeWeeks` is 1 to 12, default 2. It is published, and the same for everyone.
- The issuer certificate **must** be valid from `signed` to `validUntil`. Otherwise the issuer signs nothing: it replies that it is unavailable, and `CheckReadyAsync` throws `SigningKeyException`. A verifier **must** refuse a credential that outlasts its certificate. A new certificate therefore has to be dated from the start of its first week.
- A wallet **must** recompute these dates and reject any others. It accepts the result for now, 5 minutes ago or 5 minutes ahead, to allow for clock differences at the week boundary.
- A verifier **must** accept only the dates that these formulas give at `signed` with the `lifetimeWeeks` in the issuer's description. Otherwise someone with an old key could sign for up to 13 weeks.
- If an issuer changes its lifetime, a site with the other value refuses the credentials that do not match. Sites need the new description first, and people must collect again. After collecting, a wallet **should** delete the older credentials from that issuer that its new description no longer allows, or it could use those first.

**Not built yet.** [Draft 2 of the specification](https://magna-nz.github.io/bareproof/specification.html#weekly-dates) gives each fact its own lifetime: 1 to 6 days with dates rounded to the day, or whole weeks as above. These parts will need to change:

- `ValidityPeriod`: take a lifetime in days, and add dates rounded to the day. The check that dates are weekly (`DatesNotWeekly`) must also allow them.
- `Fact`: an optional lifetime. `OpenIdIssuer` then uses it for the dates, for evaluating the rule and for choosing a certificate that lasts long enough.
- `AddBareproofIssuer`: a way to set the lifetime. The short setup always uses the default of 2 weeks.
- `IssuerDescription` and trust lists: write and read `fact_lifetimes`.
- `Bareproof.Testing`: check each credential against its own fact's lifetime.

## 3. Credential format (ISO mdoc)

`24(x)` is CBOR tag 24 around a byte string holding encoded `x`. Write shortest-form, definite-length CBOR with map keys in the order shown. When parsing, accept map keys in **any** order: Multipaz uses another one in the parts that no issuer signs. The profile check below is stricter for the signed parts.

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

`random` **must** be new for every credential. A wallet refuses a batch that repeats one, because sites could then link the user's visits by themselves.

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
info = [ client_id with its prefix, nonce, thumbprint or null, response_uri ]
```

The third entry is the 32-byte JWK thumbprint of the answer encryption key, or null if encryption is off. Browser API form: `"OpenID4VPDCAPIHandover"` with `info = [ origin, nonce, null or thumbprint ]`. Core implements both. Published examples are in `tests/Bareproof.Core.Tests/vectors/openid4vp-handover.json`.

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
| `WrongEncoding` | `24(IssuerSignedItem)` or `24(MSO)` is not byte for byte what a writer following this section makes, such as map keys in another order. So how the signed parts are written says nothing about their owner |

No signature covers the order of `nameSpaces` and `issuerAuth`, or anything beside them, so an issuer could use those to mark a user. When it answers a site, a wallet **must** write exactly these two fields, always in the same order, whatever the issuer sent. `DeviceResponse.CreateAsync` does this. Verifiers accept either order, because Multipaz writes `issuerAuth` first for everyone.

## 4. Certificates and trust

- Each issuer or site key has one self-signed ML-DSA-65 X.509 v3 certificate, sent alone.
- **Issuer:** Key Usage is `digitalSignature` only, Basic Constraints CA is false.
- **Site:** the same, plus one Subject Alternative Name `dNSName` with the site's host.
- Trust is by **exact certificate bytes** from a list the app supplies. There is no chain building. A certificate that merely has the right name is not trusted.
- `IssuerDescription` is what an issuer publishes. Old certificates stay listed until their last credential expires, unless the key was stolen.
- The **current** certificate is the listed one with the latest start date that is not after `weekStart(now)`. Two may not share a start date, even in the future. If the current certificate has ended, there is no fallback to an older one. Issuer and wallets apply the same rule, so everyone switches on the same Monday and an issuer cannot tag users by choosing between certificates.
- A wallet **must** accept a new credential only under the certificate that was current at its `signed` date. The 5-minute allowance of section 2 decides which weeks are allowed, but the certificate of one week cannot go with the dates of another. A verifier **must** accept a credential only under the certificate that was current at its `signed` date, by the same rule and with no allowance, because `signed` is exactly a week start. Credentials from before a change work until they expire, and a stolen old key cannot sign for later dates.
- The verifier compares with the description it has. An app's own `ITrustSource` **must** list each issuer once, with all its certificates, because the current one can only be worked out from all of them. If an issuer is listed twice, two of its certificates start together, one is not allowed, or the lifetime is not 1 to 12, that issuer's proofs are refused with `TrustUnavailable`. Other issuers are not affected. `StaticTrustSource` refuses a list that has an issuer twice, with `ArgumentException`.
- A planned replacement **must** start on a future Monday. If it is dated this Monday or earlier, verifiers refuse what the old key has already signed this week.
- A self-signed site certificate proves nothing about who runs the site. The site's identity comes from the HTTPS `response_uri`, whose host **must** match the certificate.

## 5. JSON and JWT rules

- UTF-8 JSON. Reject duplicate names, trailing content, and nesting deeper than 16. Ignore unknown JSON fields, as the standards require.
- Compact JWS, exactly three parts. `alg` **must** be `ML-DSA-65` and `typ` **must** match exactly. Reject `crit`.
- Public JWK: `{"kty":"AKP","alg":"ML-DSA-65","pub":"..."}`. **Must** reject `priv`. Ignore and never store `kid`: Multipaz puts its own identifier there.
- Thumbprint: SHA-256 of `{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}` with no spaces, in that order.
- All JSON replies have `Content-Type: application/json` and `Cache-Control: no-store`.

## 6. Issuing

The issuer ID is an HTTPS URL of at most 255 characters, with no trailing slash, query or fragment. All URLs below start with it, and use no path for now.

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
   "bareproof_rule":"{\"rule\":\"age_at_least\",\"attribute\":\"birth_date\",\"years\":18}",
   "credential_metadata":{"display":[{"name":"Over 18"}],
     "claims":[{"path":["eu.europa.ec.av.1","age_over_18"]}]}}}}
```

**Server metadata**

```json
{"issuer":"https://id.example","token_endpoint":"https://id.example/token",
 "grant_types_supported":["urn:ietf:params:oauth:grant-type:pre-authorized_code","refresh_token"],
 "token_endpoint_auth_methods_supported":["none"],
 "dpop_signing_alg_values_supported":["ML-DSA-65"],
 "pre-authorized_grant_anonymous_access_supported":true}
```

Do not shorten either one. Without `"none"`, Multipaz demands wallet attestation. Without the algorithm lists, it silently uses P-256.

### DPoP, on token and credential requests
Header `typ` `dpop+jwt`, `alg`, `jwk`. Claims `htm` `POST`, `htu`, `iat`, `jti`, and `ath` on credential requests.
The issuer **must** check: the signature; `htm`; `htu` equal to the endpoint URL; `iat` within 5 minutes; `jti` of 1 to 128 characters and not seen before for this key; `ath` equal to the base64url SHA-256 of the access token; and the same key thumbprint as the token request.

### Token
Form fields: `grant_type`, `pre-authorized_code`, `tx_code`, `refresh_token` and `authorization_details`. Ignore others, such as `client_id`, `resource` and `redirect_uri`, but reject repeated fields. Accept any `charset` on the content type. Multipaz may send the content type twice, so accept identical repeats.

- The code lasts 5 minutes and **must** work once.
- `tx_code` is on by default. It **must** stop working after 3 wrong attempts, including parallel ones. It is checked before the DPoP proof is marked as used, so sending the same wrong code again counts again.
- Each code, access token and refresh token allows 20 requests, then 429 `temporarily_unavailable`. Each counts for 5 to 15 minutes, as long as its mark is kept. A repeated DPoP proof is refused and **must not** count, or a captured request could lock its owner out. Every request leaves a mark in the store, so without a limit one holder could fill it.
- Marks for DPoP proofs and nonces **must** be kept 5 minutes longer than the thing itself works, because the store's clock may be ahead of the server's.

```json
{"access_token":"...","token_type":"DPoP","expires_in":600,
 "authorization_details":[{"type":"openid_credential","credential_configuration_id":"age_over_18",
   "credential_identifiers":["age_over_18"]}]}
```

Include `authorization_details` only if the request did.

### Refills
With refills on, the token reply also has `refresh_token`. The wallet later sends `grant_type=refresh_token` with it, and gets a new access token for one more batch.

- The refresh token **must** work only with the DPoP key it was issued to. It lasts 90 days by default and is not replaced on use, so a lost reply does not lock the user out.
- On **every** refill the issuer **must** ask the app for the user's current attributes and evaluate the rule again. If the user is gone or the rule is no longer true, reply `invalid_grant` and delete the token. This is how one person's access is ended: they get no more credentials, and the ones they hold expire.
- The app can also stop a user at once with `StopUserAsync`. It **must** also beat a request that is half done. A request therefore saves the tokens it will hand out **before** it uses up, or looks again at, the grant that allows them. Stopping deletes offers, then refresh tokens, then access tokens.
- The app should change its own user records before it stops a user, so that they cannot start again with a new offer.
- A user gets at most 10 batches of each fact in a UTC day by default. This limits how many credentials one person can collect, not how many people can use one, so it does not stop sharing (section 12). After that, reply 429 `temporarily_unavailable`. Refused and failed requests do not count, even if the wallet hangs up. If the store itself fails half way, one may be lost.
- A user has at most 10 open offers, 20 access tokens and 50 refresh tokens. The oldest goes first.
- Wallets refill at a random time while they still have credentials left, not straight after using one. Otherwise the timing tells the issuer when the user visits sites. A request or the use of a credential must not decide that time. If no valid, unused credential is left for a fact, a wallet may refill it straight away, but only if its owner agrees each time, after a warning. Refills at a random time do not need this.

### Nonce
`{"c_nonce":"..."}`. Anyone may call this, so it **must not** use storage:

`base64url(16 random bytes || 8-byte big-endian expiry || HMAC-SHA-256(key, "bareproof-nonce" || issuer ID || random || expiry))`

It lasts 5 minutes. It **must** work for one successful request only, enforced by marking it used once every other check has passed.

### Credentials
Headers `Authorization: DPoP <token>` and `DPoP`. At most 1 MiB. A host **must** check both headers before it reads the body, so that someone with no token cannot make it hold a large one.

```json
{"credential_identifier":"age_over_18","proofs":{"jwt":["...","..."]}}
```

Use `credential_configuration_id` instead when the token reply had no `authorization_details`. Exactly one of them.

Each proof has header `typ` `openid4vci-proof+jwt`, `alg` and `jwk`, and claims `aud` (issuer ID), `iat` and `nonce`. Ignore `iss`: it is a wallet identifier.

The issuer **must** check: 1 to `batch_size` proofs; each signed by its own `jwk`; every key different; none equal to the DPoP key; `aud`; `iat` within 5 minutes; and the same valid nonce in all of them. Any failure refuses the whole batch.

The issuer **must** ask for the user's attributes and evaluate the rule again just before signing.

`proofs` holds only `jwt`. A missing nonce is `invalid_proof`. A wrong one, or different ones in one batch, is `invalid_nonce`.

The token **must** produce one batch only. It survives a refused request and is used up by a successful one, as the last step before the reply. The issuer **must not** store or log device keys.

```json
{"credentials":[{"credential":"<base64url IssuerSigned>"}]}
```

One for each proof, **in the same order**. Multipaz matches them by position.

### Issuing errors
Body `{"error":"..."}`, status 400 unless shown. Never say more to the caller; give the detail to the app through `IssuerRefusal`. If something the issuer depends on throws, the detail names only the exception's type, because its message could hold a user's data. The one exception is `SigningKeyException`, whose message is given in full. A 401 also needs a `WWW-Authenticate: DPoP` header, which the web hosting package adds.

| Error | When |
|---|---|
| `invalid_request` | Malformed or repeated fields, or `tx_code` missing or unexpected |
| `unsupported_grant_type` | Any other grant |
| `invalid_grant` | Code or refresh token wrong, used or expired, `tx_code` wrong, or the fact is no longer true |
| `invalid_dpop_proof` | Any DPoP failure (401 on the credential request) |
| `invalid_token` (401) | Token unknown, used, expired or under another key |
| `invalid_credential_request` | Malformed body, or both or neither identifier |
| `unknown_credential_configuration`, `unknown_credential_identifier` | Not the approved claim |
| `invalid_proof` | Any proof failure other than the nonce |
| `invalid_nonce` | Nonce forged, expired or used |
| `credential_request_denied` | The fact is no longer true |
| `temporarily_unavailable` (503 or 429) | 503: store, keys or attributes unavailable. 429: too many batches today, or too many requests with one code or token |

## 7. Presenting

**Link:** `openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=<URL-encoded>`

**Request:** `GET` the `request_uri`. Reply 200, `Content-Type: application/oauth-authz-req+jwt`, body the signed JWT. Header `typ` `oauth-authz-req+jwt`, `alg`, `x5c` (one standard base64 DER, as JWS requires).

```json
{"client_id":"x509_san_dns:shop.example","response_type":"vp_token","response_mode":"direct_post.jwt",
 "response_uri":"https://shop.example/bareproof/response","aud":"https://self-issued.me/v2",
 "nonce":"...","state":"...","iat":1766300000,"exp":1766300120,
 "dcql_query":{"credentials":[{"id":"proof","format":"mso_mdoc",
   "meta":{"doctype_value":"eu.europa.ec.av.1"},
   "claims":[{"path":["eu.europa.ec.av.1","age_over_18"],"intent_to_retain":false}]}]},
 "client_metadata":{
   "jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"...","y":"...","use":"enc","alg":"ECDH-ES","kid":"1"}]},
   "encrypted_response_enc_values_supported":["A256GCM"],
   "vp_formats_supported":{"mso_mdoc":{
     "issuerauth_alg_values":[-49],"deviceauth_alg_values":[-49]}}}}
```

A request lasts 2 minutes by default. The JWT can be fetched again until it is answered or expires. `nonce`, `state` and the ID in the `request_uri` are separate random values.

### Encrypted answers
On by default. The wallet posts one form field, `response`: a compact JWE with `alg` `ECDH-ES`, `enc` `A256GCM` and the request's `kid`. Its content is JSON with `vp_token` and `state`.

- The site makes a **new key for every request** and keeps the private half only in the transaction store.
- To find the request before decrypting, `response_uri` ends with a random answer ID, separate from the request ID.
- The verifier **must** accept only this `alg`, `enc` and `kid`, reject `zip`, and check that the ephemeral key is a valid P-256 point.
- `state` inside must still match. The key's thumbprint is part of the signed transcript.
- The wallet requires the key to have `alg` and `kid`. `use` may be missing, but otherwise must be `enc`.
- An unencrypted `vp_token` is refused when encryption is on. An unencrypted `error` with `state` is allowed, as the standard says.
- An app may turn encryption off. `response_mode` is then `direct_post`, without `jwks` or the `enc` list.

**Answer when encryption is off:** `POST` a form to `response_uri` with `state` and `vp_token`, or `state` and `error`. At most 128 KiB, or 256 KiB when several facts are asked for or the answer is encrypted.
`vp_token` is `{"proof":["<base64url DeviceResponse>"]}`, with one entry for each fact asked for (section 9).

**Reply to the wallet:** 200 with `{"redirect_uri":"<return URL>#response_code=..."}` for a same-device request, or `{}` for a cross-device one. Use this for valid **and** invalid proofs, so the reply does not show what is accepted. The time it takes is not hidden: a proof refused early, such as for an issuer that is not trusted, is answered sooner. Reply 400 `{"error":"invalid_request"}` only if the form is malformed, cannot be decrypted, or has an unknown, used or expired state. A 400 **must not** use up the request. An unknown request ID gets 404, and an outage 503 `temporarily_unavailable`. The body must never be empty and always needs its JSON content type.

### The verifier must check, in this order
1. `state` matches an unanswered request. It is used up here, whether or not the rest passes. A `vp_token` of the wrong shape counts as a failed proof from here on.
2. Parse and profile check.
3. The document type and claim are the ones this request asked for.
4. The certificate is on the trust list, and that issuer is allowed to make this claim.
5. Issuer signature, item digest, and `docType` equal in the document and MSO.
6. Now is from `validFrom` up to, but not including, `validUntil`, and the certificate's validity covers `signed` to `validUntil`.
7. The certificate is the one that was current at `signed` (section 4). Otherwise `UntrustedIssuer`.
8. The dates are exactly those the issuer's published lifetime gives for `signed` (section 2). Otherwise `NotValidNow`.
9. The device signature over the transcript rebuilt from **our saved** request.

### Finishing in the browser

| | Same device | Other device (QR code) |
|---|---|---|
| Needs | Browser session **and** response code | Browser session only |
| Stops a relayed request | Yes | **No.** `RelayProtected` is false |

`CompleteAsync` **must** check the session, that the policy is the one this page requires and, for same-device, the response code. A same-device result **must not** be readable without its code. A wrong code or session does not use up the result. A result can be read once and lasts 2 minutes. An answer to a replaced request **must not** be readable, even if it was half done when the new request was made.

The result never includes the device key, certificate, dates or any other identifier.

### The wallet must check before asking the user
The JWT signature against its `x5c` certificate; `client_id` in the link, JWT and certificate; `response_uri` is HTTPS with the same host as `client_id`; `request_uri` is HTTPS; `aud`; `exp`, against the time **after** the request was fetched; exactly one claim in each entry; and no entry or fact twice in one group, which would use up extra credentials. It refuses a request with `transaction_data`. It follows no redirects.

After the user agrees, and before it uses up a credential, it checks again that the request has not expired, and that each chosen credential is valid now: at or after `ValidFrom` and before `ValidUntil`. If not, it stops, sends nothing and uses up nothing.

If the user says no, it posts `error=access_denied` with `state` and spends no credential.

It deletes the credential and its key **before** sending the answer, and never falls back to a used one. A wallet that saves credentials to disk **must** also save the deletion first, and keep credentials and keys out of backups, so that a crash or a restored backup cannot bring a used one back. Marking one as used is not enough: Multipaz 0.103.0 only counts the use, and keeps the credential and its key. `interop/multipaz` has an example that deletes them just before the answer is sent. The test wallet keeps everything in memory. It reads at most 88 KiB of a credential reply for each credential, rounded up to whole MiB and at least 2 MiB, so any batch fits. It reads at most 1 MiB of any other reply. It returns `redirect_uri` only if that is HTTPS.

## 8. Rules: defining your own facts

An issuer turns what it knows about a user into yes/no facts by writing rules. Attributes stay with the issuer. Only the answer is put in a credential, and only when it is yes.

```csharp
var over21     = Fact.AgeAtLeast(21);
var localAdult = Fact.Define("local_adult", version: 1, docType: "example.city.facts.1", name: "Adult resident",
    Rule.All(Rule.AgeAtLeast("birth_date", 18), Rule.OneOf("city", "Wellington", "Auckland")));
```

### Building blocks

| Rule | True when |
|---|---|
| `AgeAtLeast(attribute, years)`, `AgeUnder(attribute, years)` | The date of birth gives that age |
| `IsTrue`, `Equal`, `OneOf` | Exact match. Text is compared exactly, including capitals |
| `AtLeast`, `AtMost` | A whole number is in range. Limits are at most 2^53 - 1 either side of zero, so browsers read them exactly |
| `OnOrAfter`, `OnOrBefore` | A stored date compared with a fixed date |
| `StillValid(attribute)` | A stored end date is after the credential expires |
| `All`, `Any`, `Not` | Combinations, up to 8 levels and 64 rules |

### How rules are evaluated
A credential is used later than it is issued, so a rule **must** hold from the moment of issue until the credential expires, not just now. Each part gives one of three answers: true, false or unknown.

- A missing attribute, or one of the wrong type, is **unknown**. So is a rule that changes during the credential's life.
- `Not(unknown)` is unknown. `All` is false if any part is false, otherwise unknown if any is unknown. `Any` is true if any part is true, otherwise unknown if any is unknown.
- **Only true issues a credential.** Missing data can never turn into a yes, even inside `Not`.
- An answer that depends on where on Earth the user is counts as unknown, for ages and `StillValid`. Otherwise `Not` could turn a doubt into a yes.
- Text with no visible character (empty, or only white space, control or invisible characters), text over 256 characters and invalid Unicode are unknown.
- A date that common software stores when none was given is unknown in every rule: 0001-01-01, 1601-01-01, 1753-01-01, 1899-12-30, 1899-12-31, 1900-01-01 and 1904-01-01.
- A date of birth in the future, or more than 125 years ago, is unknown.
- An app **must** leave out any other value it does not have. An unset number (0) or yes/no (false), the date 1970-01-01, and text such as `N/A` all look like real values.
- Ages allow for time zones and leap days, always against the user: `AgeAtLeast` uses the last place on Earth to reach the date (UTC-12) and 1 March for a 29 February birthday in other years. `AgeUnder` uses the first (UTC+14) and 28 February.

### Names and changes
- Age facts use the EU names, `age_over_01` to `age_over_99`. Any other fact needs the issuer's own document type.
- The element name is `<id>_v<version>`, such as `local_adult_v1`. **Changing a rule needs a new version**, so an old credential can never pass under a new meaning.
- Issuer metadata publishes each fact's rule in `bareproof_rule`, so sites can read what a yes means. It is one text value holding the canonical JSON, not nested JSON, so deep rules fit any reader. Sites list the exact facts they trust from each issuer.
- Document types under `eu.europa.ec.av` are reserved for EU age facts.
- The SHA-256 of that text is the rule's fingerprint. A site can pin it. The issuer refuses to start if two facts share a name.

### Rules as JSON

| Rule | JSON |
|---|---|
| `AgeAtLeast`, `AgeUnder` | `{"rule":"age_at_least","attribute":"birth_date","years":18}`, `age_under` |
| `IsTrue` | `{"rule":"is_true","attribute":"member"}` |
| `Equal` | `{"rule":"equal","attribute":"city","value":"Wellington"}` |
| `OneOf` | `{"rule":"one_of","attribute":"city","values":["Auckland","Wellington"]}` |
| `AtLeast`, `AtMost` | `{"rule":"at_least","attribute":"points","minimum":100}`, `at_most` with `maximum` |
| `OnOrAfter`, `OnOrBefore` | `{"rule":"on_or_after","attribute":"joined","date":"2020-01-31"}`, `on_or_before` |
| `StillValid` | `{"rule":"still_valid","attribute":"licence_ends"}` |
| `All`, `Any` | `{"rule":"all","rules":[...]}`, `any` |
| `Not` | `{"rule":"not","of":{...}}` |

Canonical form: fields in this order, no spaces, `values` sorted by UTF-16 code unit, and text escaped as JavaScript's `JSON.stringify` does. Reading refuses unknown, missing or repeated fields.

More examples are [in the docs](https://magna-nz.github.io/bareproof/rules.html#rule-examples). A test runs each one, and the docs check fails if the two differ.

**What a site cannot do:** invent a rule the issuer never offered. If it needs "over 37", the issuer must offer that fact. Letting sites test hidden attributes directly needs zero-knowledge proofs.

## 9. Asking for several facts

A site can require a combination: `ProofPolicy.AllOf(over18, member)`, or `ProofPolicy.AnyOf(...)` of up to 4 such groups. At most 8 facts in total.

- Each fact is its own entry in `dcql_query.credentials`, with ID `proof` if there is only one, otherwise `f0`, `f1` and so on. With more than one group, `credential_sets` is `[{"options":[["f0","f1"],["f2"]]}]`.
- The answer **must** contain exactly the entries of one group. Every entry passes every check in section 7, and no two may use the same device key.
- The result says which facts were proved. `AnyOf` therefore tells the site which option the user had. If that matters, define one issuer rule instead.
- **Several facts do not prove one person.** Two people sharing a wallet could combine theirs. When it matters, use one issuer rule, such as `Rule.All`.

## 10. Keys, secrets and shared storage

- **Signing keys** come from an `IKeyRing`, read again regularly, so keys rotate without a restart. Publish a new certificate, starting on a later Monday, at least a day ahead. The switch is then automatic. Keep old ones published until their credentials expire.
- **Best:** a key service that signs without releasing the key, such as AWS KMS through `Bareproof.Aws`. **Next best:** a seed kept in a secret store, such as Azure Key Vault, which has no ML-DSA signing we could find. The seed is then in the server's memory.
- **AWS KMS** (`KmsKeyRing`): the key **must** be `ML_DSA_65` for `SIGN_VERIFY`.
  - KMS is sent the 64-byte digest that FIPS 204 calls mu (`EXTERNAL_MU`), for an empty context: SHAKE256(SHAKE256(public key, 64) ‖ `00 00` ‖ message, 64). So AWS never sees what a credential says, and its 4096-byte limit on messages does not matter.
  - Every signature is checked before it is used.
  - Aliases are refused, because an alias can be moved to a key that the certificate is not for.
  - The server needs only `kms:GetPublicKey` and `kms:Sign` on that key. Each credential is one `Sign` call, and a batch makes them all at once, so check that your KMS request limit allows it.
  - A wrong or blank key ID in the list stops all signing until it is corrected, so that the mistake shows when it is made.
  - A key that is disabled or due to be deleted counts as retired when a server starts, so an old one does not stop the current one. If it is the **current** key, nothing is signed, and no other key is used instead. A key disabled before its first Monday is noticed only then. Servers ask about once a minute whether a disabled key is back, or every 30 seconds while the question itself fails. If nobody asked for 2 minutes, requests wait up to 2 seconds for the answer, and otherwise use the keys they have.
  - Before AWS finally deletes a key, take its ID off the list and keep its certificate. An ID that AWS no longer knows counts as wrong.
  - Disabling a key takes a short time to reach all of AWS, so it may still sign briefly.
  - KMS **must** answer for the key it was asked about. A load fails after 30 seconds. After a failure, KMS is left alone for 3 seconds, unless the lists change.
- **Failures:** a key that cannot be used throws `SigningKeyException`. Its message goes to the app's logs, with the KMS key and AWS error code. It is never sent to a wallet or shown on a health page. A key of your own can throw it too, with no secrets or user data in the message. On a website, starting a proof throws it to the app, so the app **must not** show its message to visitors.
- Secrets are refreshed every 5 minutes in the background. A cached one keeps working for up to 24 hours if the secret store is down or the value is damaged. If the store says that the secret no longer exists (`IsMissing`), it is dropped at that refresh. So a configuration that is briefly empty while it reloads stops work until the next try, about 3 seconds later. A seed of the wrong size stops signing until it is removed.
- Calls to a secret store, key or trust list can hang for ever, even after the service works again. After ten such calls, the next failure is followed by a try every 15 minutes instead of every few seconds. So stuck calls do not pile up, and it recovers with no restart.
- Any store that .NET configuration can load, such as Azure Key Vault or AWS Secrets Manager, works through `TextSecretSource`.
- **Nonce keys** also rotate: the first signs, all verify.
- **Shared storage** (`ITransactionStore`) must be atomic across servers. `Bareproof.Redis` supports Redis 6.2 or later and Valkey, on one server or a cluster.
  - A store of your own **must** keep every live entry removable by `RemoveOwnerAsync`, whatever is added after it, including an entry that has already expired. Such an entry is accepted, is never returned, and counts towards the owner's limit only in the call that adds it. `tests/Bareproof.Core.Tests/StoreContract.cs` checks this.
  - Redis **must** have the `noeviction` policy, or used marks could vanish under memory pressure. The store checks this on first use and every 5 minutes, and refuses to work otherwise. It needs permission to run scripts and `INFO`, but no admin rights. When Redis is full, new entries fail but existing ones can still be used up.
  - A failover to a replica that is a moment behind could forget the last few changes. Used codes could then work again, and a user just stopped could collect refills until the refill token expires, 90 days by default. Restoring a backup does the same for everything since it was made. Turn on persistence, and prefer a service that waits for its replica. For an issuer, starting with empty storage is safer than restoring a backup. For a verifier that keeps its trust list history there, it is not: keep or restore that history, even an old copy. The keys are `{prefix}:t:*`.
  - All keys share one hash tag, so a cluster keeps them on one node.
  - Stored values include user IDs and the private keys of answers still on their way. Use TLS and a password.
- Codes and tokens are stored only as SHA-256 hashes. Session IDs too.
- **Never logged:** codes, tokens, attributes, device keys, credentials, hashes of any of these, session IDs or full messages.

## 11. Signed trust lists

A trust list says which issuers may state which facts, and optionally which wallet makers are approved. Whoever runs the scheme signs it. Sites and wallets fetch it.

A JWT with `typ` `bareproof-trust-list+jwt`, signed by a pinned ML-DSA-65 key:

```json
{"iss":"https://trust.example","sequence":42,"iat":1766300000,"exp":1766904800,
 "issuers":[{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["<base64 DER>"],
   "facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18"}]}],
 "wallet_attesters":[{"name":"Example Wallet","jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"..."}}]}
```

- A reader **must** check the signature, `iss`, `exp`, that `iat` is at most 5 minutes ahead, and that `sequence` (from 0) never goes down. Two different lists may not share a sequence. By itself, `TrustListSource` remembers the highest sequence only until the app restarts. Set its `History` to keep it for longer, as the specification requires. `RedisTransactionStore` can do that.
- It **must** refuse the whole list if any entry is bad: an issuer ID that is not a plain HTTPS address (no path, final slash or final dot), no certificate, no fact, anything repeated, two issuers sharing a key (even in different certificates), or any name under `eu.europa.ec.av` that is not a known EU age fact.
- Sharing a key matters because no signature covers the certificate in a credential. A holder could swap one issuer's certificate for the other's.
- An `ITrustListHistory` of your own **must** compare and save in one atomic step, never lower a sequence, and never drop an entry. `tests/Bareproof.Core.Tests/TrustListHistoryContract.cs` checks this.
  - A list is given to it only after every other check. If it fails, a new list is not accepted.
  - Each list issuer and signing key has its own history, whatever the address. After a sequence that is far too high, a new signing key starts again.
- If a new list cannot be fetched, the old one is used until its `exp`, and then **nothing is trusted**.
- Removing an issuer takes effect at the next refresh, one hour by default.
- Everyone gets the same list, so an issuer cannot show one user a special certificate without it being public.

## 12. Known limits

What the design cannot fix yet, and what lowers the risk:

| Limit | What helps |
|---|---|
| **Issuer and site working together can identify a user**, by matching keys, signatures or random values | Only zero-knowledge proofs fix this. The issuer library never stores the values that would allow it |
| **A person can lend their phone or answer for someone else** | Ask the wallet to check a fingerprint or face |
| **A dishonest wallet can share a credential.** An honest wallet uses each one once and deletes it, but nothing forces a dishonest one to. If it can copy the device key, other people can prove the fact until the credential expires: up to 21 days by default, and up to 13 weeks with the longest lifetime. The site cannot notice, because it must not keep device keys or a fingerprint of them, and the issuer never learns where a credential is used. Sharing does not allow a false credential, a changed fact, or a fact that no issuer signed | Short lifetimes, and wallets that keep keys in hardware and check a fingerprint or face. A check that issuers give credentials only to approved wallets is planned, not built. For a high-risk use, the site needs another check of the person as well |
| **A proof from another device can be relayed** | Use the same-device flow for anything important. The site is told which it got |
| **Anyone who sees a QR code can cancel that proof.** The request holds `state` and the answer address, because the wallet needs them, and they are enough to send an `error`. The site then gets `Declined`, as if the user had said no. If the user was still deciding, their wallet can also lose one credential for each fact in its answer. Cancelling proves nothing and does not show the result | Let the user start again, and do not treat `Declined` as their own choice. Refusing unencrypted errors would not help, because the encryption key is in the request too |
| **The wallet sees which sites ask**, so an issuer that makes the wallet could learn this too | The wallet must not report it to the issuer. Nothing in the protocol prevents it |
| **An issued credential cannot be recalled** before it expires | Refills stop at once. Remove the issuer from the trust list in an emergency |
| **A stolen issuer key** works until its replacement starts. After that it can still sign with an earlier date, and the last such credential expires one lifetime after the start | Remove the certificate of every key that may have leaked, including a planned replacement. Sites **and wallets** must get the new description: a wallet with the old one refuses credentials signed by a key it does not list. People must collect again |
| **IP addresses, cookies and accounts** still identify users | Outside this library |
| **A restarted server forgets the highest trust list sequence**, unless `TrustListSource.History` is set. It could then accept an older list that has not expired. The same can happen if the history's storage is lost, or restored from a backup | Set `History`, and keep list lifetimes short, such as a week |
| **Any wallet can collect credentials**, including one that breaks the wallet rules | Not solved yet. Trust lists can already name approved wallet makers, but the issuer does not check them |

## 13. Public C# types

`ProtocolReply` keeps the libraries independent of any web framework. The ASP.NET Core packages below host them.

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

    /// <summary>What an issuer publishes. Certificates may be in any order.</summary>
    public sealed record IssuerDescription(string IssuerId, int LifetimeWeeks, IReadOnlyList<byte[]> Certificates)
    {
        /// <summary>The certificate section 4 calls current. Null if none has started.</summary>
        /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
        public byte[]? CurrentCertificate(DateTimeOffset now);

        /// <summary>One line of text to give to sites. Not secret, but a site must get it in a way that nobody can change.</summary>
        /// <exception cref="FormatException">Something in it is not allowed.</exception>
        public string ToText();

        /// <exception cref="FormatException">It is damaged, or something in it is not allowed.</exception>
        public static IssuerDescription Parse(string text);
    }

    public sealed record TrustedIssuer(IssuerDescription Issuer, IReadOnlySet<MdocClaim> AllowedClaims);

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
        Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default);
        /// <summary>Removes everything saved for an owner. Marks are kept.</summary>
        Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default);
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
        public InMemoryTransactionStore(TimeProvider? clock = null, int capacity = 100_000);
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default);
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default);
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

    public enum ProfileViolation { UnknownField, NotOneClaim, WrongFixedValue, ValueNotTrue, DatesNotWeekly, WrongEncoding }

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

namespace Bareproof.Core.Jose
{
    /// <summary>Encrypted answers: ECDH-ES on P-256 with A256GCM, and nothing else.</summary>
    public static class AnswerEncryption
    {
        /// <summary>A new key pair. The private key is PKCS#8.</summary>
        public static AnswerKey CreateKey();
        public static byte[] Thumbprint(System.Text.Json.JsonElement publicJwk);
        public static string Encrypt(System.Text.Json.JsonElement publicJwk, ReadOnlySpan<byte> plaintext);
        /// <exception cref="MalformedJoseException">Anything is wrong. The reason never depends on the plaintext.</exception>
        public static byte[] Decrypt(byte[] privateKeyPkcs8, string expectedKeyId, string compactJwe, int maxChars);
    }

    public sealed record AnswerKey(System.Text.Json.Nodes.JsonObject PublicJwk, byte[] PrivateKeyPkcs8);
}

namespace Bareproof.Core.Keys
{
    public sealed class SecretUnavailableException(string message, Exception? inner = null) : Exception(message, inner)
    {
        /// <summary>The store answered, and has no such secret. A cached copy is dropped.</summary>
        public bool IsMissing { get; init; }
    }

    /// <summary>A signing key, or the service that holds it, cannot be used now. The message goes to the app's logs, never to a wallet or a health page.</summary>
    public sealed class SigningKeyException(string message, Exception? inner = null) : Exception(message, inner);

    /// <summary>Reads named secrets from a secret store. Never log what it returns.</summary>
    public interface ISecretSource
    {
        /// <summary>Every usable version, newest first. Never empty.</summary>
        /// <exception cref="SecretUnavailableException"></exception>
        ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default);
    }

    /// <summary>Secrets given in code, for tests and development.</summary>
    public sealed class StaticSecretSource : ISecretSource
    {
        public StaticSecretSource(IReadOnlyDictionary<string, IReadOnlyList<byte[]>> secrets);
        public ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default);
    }

    /// <summary>Reads secrets already loaded as text, such as from .NET configuration. Base64, newest first, separated by spaces, commas or new lines.</summary>
    public sealed class TextSecretSource : ISecretSource
    {
        public TextSecretSource(Func<string, string?> read);
        public ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default);
    }

    /// <summary>Refreshes in the background and keeps working through a short outage of the secret store.</summary>
    public sealed class CachedSecretSource : ISecretSource
    {
        public CachedSecretSource(ISecretSource inner, TimeSpan? refreshAfter = null, TimeSpan? maxAge = null, TimeProvider? clock = null);
        public ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default);
    }

    /// <param name="Keys">Keys that can sign, with their certificates.</param>
    /// <param name="RetiredCertificates">Still trusted, but their keys no longer sign.</param>
    public sealed record KeySet(IReadOnlyList<CertifiedKey> Keys, IReadOnlyList<byte[]> RetiredCertificates)
    {
        /// <summary>The key whose certificate section 4 calls current.</summary>
        /// <exception cref="InvalidOperationException">There is none, or its key cannot sign.</exception>
        public CertifiedKey Current(DateTimeOffset now);
    }

    public interface IKeyRing
    {
        ValueTask<KeySet> GetAsync(CancellationToken ct = default);
    }

    public sealed class StaticKeyRing : IKeyRing
    {
        public StaticKeyRing(params CertifiedKey[] keys);
        public ValueTask<KeySet> GetAsync(CancellationToken ct = default);
    }

    /// <summary>Matches 32-byte seeds in a secret store to public certificates. Certificates with no seed count as retired.</summary>
    public sealed class SecretKeyRing : IKeyRing
    {
        public SecretKeyRing(ISecretSource secrets, string secretName, Func<IReadOnlyList<byte[]>> certificates);
        public ValueTask<KeySet> GetAsync(CancellationToken ct = default);
    }

    /// <summary>A new seed and its one-year certificate, both in base64. ToString contains the secret key.</summary>
    public sealed class NewKey
    {
        public string Key { get; }
        public string Certificate { get; }
        public DateTimeOffset StartsOn { get; }
        public static Task<NewKey> ForIssuerAsync(string name, bool isReplacement = false, TimeProvider? clock = null);
        public static Task<NewKey> ForSiteAsync(string host, bool isReplacement = false, TimeProvider? clock = null);
        public override string ToString();
    }
}

namespace Bareproof.Core.Trust
{
    using Bareproof.Core;

    public sealed class TrustUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

    public sealed record WalletAttester(string Name, byte[] PublicKey);

    public sealed record TrustSnapshot(IReadOnlyList<TrustedIssuer> Issuers, IReadOnlyList<WalletAttester> WalletAttesters);

    public interface ITrustSource
    {
        /// <exception cref="TrustUnavailableException">There is no list that is still valid.</exception>
        ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default);
    }

    public sealed class StaticTrustSource : ITrustSource
    {
        public StaticTrustSource(TrustSnapshot snapshot);
        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default);
    }

    public static class TrustList
    {
        public static Task<string> CreateAsync(ISigningKey signer, string listIssuer, long sequence, TrustSnapshot content, DateTimeOffset issuedAt, DateTimeOffset expiresAt, CancellationToken ct = default);
        /// <exception cref="MalformedTrustListException">Section 11 does not allow it.</exception>
        public static TrustListContent Read(string jwt, byte[] signerPublicKey, string listIssuer, DateTimeOffset now);
    }

    public sealed class MalformedTrustListException(string message) : Exception(message);

    public sealed record TrustListContent(long Sequence, DateTimeOffset ExpiresAt, TrustSnapshot Snapshot);

    /// <summary>Fetches a signed list over HTTPS and applies section 11.</summary>
    public sealed class TrustListSource : ITrustSource
    {
        public TrustListSource(HttpClient http, Uri url, string listIssuer, byte[] signerPublicKey, TimeSpan? refreshAfter = null, TimeProvider? clock = null);
        /// <summary>Keeps the highest sequence through a restart. Without it, a server that restarts could accept an older list.</summary>
        public ITrustListHistory? History { get; init; }
        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default);
    }

    /// <summary>A trust list that a reader accepted. The hash is SHA-256.</summary>
    public sealed record SeenTrustList(long Sequence, byte[] ClaimsHash);

    /// <summary>Must outlast every server, and must never drop an entry.</summary>
    public interface ITrustListHistory
    {
        /// <summary>In one atomic step, saves it if nothing is saved or its sequence is higher, and returns what is saved afterwards.</summary>
        Task<SeenTrustList> KeepNewestAsync(string listId, SeenTrustList seen, CancellationToken ct = default);
    }
}

namespace Bareproof.Core.Rules
{
    using Bareproof.Core;

    public enum Truth { False, Unknown, True }

    /// <summary>What the issuer knows about one user. Never leaves the issuer.</summary>
    public sealed class UserAttributes
    {
        /// <summary>Returns a copy with the attribute added. Use the returned value. A name may be set once.</summary>
        public UserAttributes Set(string name, string value);
        public UserAttributes Set(string name, long value);
        public UserAttributes Set(string name, bool value);
        public UserAttributes Set(string name, DateOnly value);
        /// <summary>Attribute names only, so values are not logged by accident.</summary>
        public override string ToString();
    }

    /// <summary>A yes/no question about a user. Section 8. Cannot be changed once made.</summary>
    public abstract class Rule
    {
        private protected Rule() { }
        public static Rule AgeAtLeast(string attribute, int years);
        public static Rule AgeUnder(string attribute, int years);
        public static Rule IsTrue(string attribute);
        public static Rule Equal(string attribute, string value);
        public static Rule OneOf(string attribute, params string[] values);
        public static Rule AtLeast(string attribute, long minimum);
        public static Rule AtMost(string attribute, long maximum);
        public static Rule OnOrAfter(string attribute, DateOnly date);
        public static Rule OnOrBefore(string attribute, DateOnly date);
        public static Rule StillValid(string attribute);
        public static Rule All(params Rule[] rules);
        public static Rule Any(params Rule[] rules);
        public static Rule Not(Rule rule);

        /// <summary>True only if the rule holds at every moment from <paramref name="from"/> until <paramref name="until"/>.</summary>
        public Truth Evaluate(UserAttributes attributes, DateTimeOffset from, DateTimeOffset until);
        public System.Text.Json.Nodes.JsonObject ToJson();
        /// <summary>The text that Fingerprint hashes. Publish exactly this.</summary>
        public string CanonicalJson();
        /// <exception cref="FormatException">Unknown rule, wrong type, or over the limits.</exception>
        public static Rule FromJson(System.Text.Json.JsonElement json);
        /// <summary>SHA-256 of the canonical JSON.</summary>
        public byte[] Fingerprint();
    }

    /// <summary>A named rule that can be put in a credential.</summary>
    public sealed class Fact
    {
        /// <summary>The element name, also used as the configuration ID.</summary>
        public string Id { get; }
        public string Name { get; }
        public MdocClaim Claim { get; }
        public Rule Rule { get; }
        /// <summary>The EU age fact. Reads the attribute "birth_date".</summary>
        public static Fact AgeAtLeast(int years);
        /// <summary>Your own fact. The element is <c>id_vVersion</c>. The document type is also the namespace.</summary>
        public static Fact Define(string id, int version, string docType, string name, Rule rule);
    }
}

namespace Bareproof.Issuer.OpenId
{
    using Bareproof.Core;
    using Bareproof.Core.Keys;
    using Bareproof.Core.Rules;

    /// <summary>Your user records. Asked again before every batch.</summary>
    public interface IAttributeSource
    {
        /// <summary>Null if the user no longer exists or may not have credentials.</summary>
        Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default);
    }

    public sealed record OpenIdIssuerOptions
    {
        public required string IssuerId { get; init; }
        public required IReadOnlyList<Fact> Facts { get; init; }
        /// <summary>Secret holding the nonce keys, at least 32 bytes each. Shared by all servers for this issuer.</summary>
        public string NonceSecretName { get; init; } = "bareproof-nonce-keys";
        public bool AllowRefills { get; init; } = true;
        public TimeSpan RefillLifetime { get; init; } = TimeSpan.FromDays(90);
        /// <summary>For each user and fact.</summary>
        public int MaxBatchesPerDay { get; init; } = 10;
        public int LifetimeWeeks { get; init; } = 2;
        public int MaxBatchSize { get; init; } = 20;
    }

    /// <param name="TransactionCode">Show or send this separately from the link. Null if turned off.</param>
    public sealed record CredentialOffer(string Link, string? TransactionCode)
    {
        /// <summary>Shows neither value, so they are not logged by accident.</summary>
        public override string ToString();
    }

    /// <summary>Why a request was refused. For the app's logs, never for the caller.</summary>
    public sealed record IssuerRefusal(string Error, string Detail)
    {
        /// <summary>The issuer, or something it depends on, failed. Otherwise the request was at fault.</summary>
        public bool IsFault { get; init; }
    }

    public sealed class OpenIdIssuer
    {
        public OpenIdIssuer(OpenIdIssuerOptions options, IKeyRing keys, ISecretSource secrets, IAttributeSource attributes, ITransactionStore store, TimeProvider? clock = null, Action<IssuerRefusal>? onRefused = null);
        /// <summary>For health checks. Throws if credentials could not be issued now.</summary>
        public Task CheckReadyAsync(CancellationToken ct = default);
        public Task<IssuerDescription> GetDescriptionAsync(CancellationToken ct = default);
        /// <summary>Call only for the signed-in user. Null if the fact is not true of them, or not known.</summary>
        public Task<CredentialOffer?> CreateOfferAsync(string userId, string factId, bool requireTransactionCode = true, CancellationToken ct = default);
        /// <summary>Stops all refills and unfinished offers for a user. Credentials they hold still work until they expire.</summary>
        public Task StopUserAsync(string userId, CancellationToken ct = default);
        public ProtocolReply GetIssuerMetadata();
        public ProtocolReply GetServerMetadata();
        public Task<ProtocolReply> CreateNonceAsync(CancellationToken ct = default);
        public Task<ProtocolReply> TokenAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> dpopHeaders, CancellationToken ct = default);
        public Task<ProtocolReply> CredentialAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> authorizationHeaders, IReadOnlyList<string> dpopHeaders, CancellationToken ct = default);
    }
}

namespace Bareproof.Verifier.OpenId
{
    using Bareproof.Core;
    using Bareproof.Core.Keys;
    using Bareproof.Core.Trust;

    public sealed record OpenIdVerifierOptions
    {
        /// <summary>The site's host. Must match the certificate and <see cref="ResponseUriBase"/>.</summary>
        public required string Host { get; init; }
        /// <summary>The answer ID is added as the last path segment.</summary>
        public required string ResponseUriBase { get; init; }
        /// <summary>The request ID is added as the last path segment.</summary>
        public required string RequestUriBase { get; init; }
        /// <summary>Where the browser returns after a same-device proof.</summary>
        public required string ReturnUri { get; init; }
        public TimeSpan RequestLifetime { get; init; } = TimeSpan.FromMinutes(2);
        public bool EncryptAnswers { get; init; } = true;
    }

    /// <summary>What a page needs. Section 9. Two policies are equal if they ask for the same groups.</summary>
    public sealed class ProofPolicy : IEquatable<ProofPolicy>
    {
        public IReadOnlyList<IReadOnlyList<MdocClaim>> Groups { get; }
        public static ProofPolicy Require(MdocClaim claim);
        public static ProofPolicy AllOf(params MdocClaim[] claims);
        public static ProofPolicy AnyOf(params ProofPolicy[] options);
        public bool Equals(ProofPolicy? other);
        public override bool Equals(object? obj);
        public override int GetHashCode();
    }

    public sealed record ProvedFact(MdocClaim Claim, string IssuerId);

    public enum ProofFlow { SameDevice, OtherDevice }

    /// <summary>Why a proof was refused. <c>ReusedDeviceKey</c> means that two facts in one answer had the same key. A credential used in an earlier answer is not detected.
    /// <c>Declined</c> does not show that the user said no, because anyone who sees the QR code can send it.</summary>
    public enum ProofFailure
    {
        None, NotAnswered, Declined, Malformed, ProfileViolation, WrongClaim, ReusedDeviceKey, TrustUnavailable, UntrustedIssuer,
        InvalidIssuerSignature, NotValidNow, InvalidDeviceSignature,
    }

    /// <param name="Failure">Log it, but show users one general message.</param>
    /// <param name="RelayProtected">False for a proof made on another device.</param>
    public sealed record ProofResult(ProofFailure Failure, IReadOnlyList<ProvedFact> Facts, bool RelayProtected)
    {
        public bool IsValid => Failure == ProofFailure.None;
    }

    public sealed record ProofRequest(string Link);

    public sealed class OpenIdVerifier
    {
        public OpenIdVerifier(OpenIdVerifierOptions options, IKeyRing siteKeys, ITrustSource trust, ITransactionStore store, TimeProvider? clock = null);
        /// <exception cref="SigningKeyException">The site's signing key cannot be used now. The message is for logs, not for visitors.</exception>
        public Task<ProofRequest> CreateRequestAsync(string sessionId, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default);
        /// <summary>For health checks. Throws if a proof could not be asked for and checked now.</summary>
        public Task CheckReadyAsync(CancellationToken ct = default);
        public Task<ProtocolReply> GetRequestObjectAsync(string requestId, CancellationToken ct = default);
        public Task<ProtocolReply> ReceiveAnswerAsync(string answerId, string? contentType, ReadOnlyMemory<byte> body, CancellationToken ct = default);
        /// <summary>NotAnswered also covers a wrong session or code, an expired request, and a result already read.</summary>
        /// <param name="responseCode">Required for a same-device proof. Null for one from another device.</param>
        public Task<ProofResult> CompleteAsync(string sessionId, ProofPolicy required, string? responseCode, CancellationToken ct = default);
    }
}

namespace Bareproof.Testing
{
    using Bareproof.Core;
    using Bareproof.Core.Trust;

    public sealed class WalletRefusedException(string message) : Exception(message);

    /// <summary>What a consent screen must show.</summary>
    public sealed record ConsentRequest(string Host, IReadOnlyList<ConsentFact> Facts);

    public sealed record ConsentFact(MdocClaim Claim, string IssuerId);

    /// <summary>A pretend wallet that follows every wallet rule, except that the caller decides when it refills. Keeps keys in memory. Not for real use.</summary>
    public sealed class TestWallet
    {
        /// <param name="http">Must not follow redirects.</param>
        public TestWallet(HttpMessageHandler http, ITrustSource trust, TimeProvider? clock = null);
        public int CredentialsLeft(MdocClaim claim);
        public Task<int> CollectAsync(string offerLink, string? transactionCode, int count = 10, CancellationToken ct = default);
        /// <summary>Gets another batch without a new offer.</summary>
        public Task<int> RefillAsync(MdocClaim claim, int count = 10, CancellationToken ct = default);
        /// <summary>Uses the first group it can satisfy. Returns the page to open next, if any.</summary>
        public Task<string?> PresentAsync(string requestLink, Func<ConsentRequest, bool> consent, CancellationToken ct = default);
    }
}
```

`CompleteAsync` takes no request ID: each browser session has one outstanding request, and creating a new one replaces it.

### ASP.NET Core packages

<!-- api -->
```csharp
namespace Bareproof.Issuer.AspNetCore
{
    using Bareproof.Core.Keys;
    using Bareproof.Core.Rules;
    using Bareproof.Issuer.OpenId;
    using Microsoft.AspNetCore.Builder;
    using Microsoft.AspNetCore.Routing;
    using Microsoft.Extensions.DependencyInjection;

    public static class IssuerHosting
    {
        public static IServiceCollection AddBareproofIssuer<TAttributes>(this IServiceCollection services, OpenIdIssuerOptions options, Func<IServiceProvider, IKeyRing> keys) where TAttributes : class, IAttributeSource;
        public static IServiceCollection AddBareproofIssuer<TAttributes>(this IServiceCollection services, string address, Action<IssuerSetup> configure) where TAttributes : class, IAttributeSource;
        public static IEndpointConventionBuilder MapBareproofIssuer(this IEndpointRouteBuilder endpoints);
        public static IHealthChecksBuilder AddBareproofIssuer(this IHealthChecksBuilder builder, string name = "bareproof-issuer");
    }

    /// <summary>An issuer whose keys come from .NET configuration.</summary>
    public sealed class IssuerSetup
    {
        public IList<Fact> Facts { get; }
        public Func<IServiceProvider, IKeyRing>? Keys { get; set; }
        public void UseDevelopmentDefaults();
    }
}

namespace Bareproof.Verifier.AspNetCore
{
    using Bareproof.Core;
    using Bareproof.Core.Keys;
    using Bareproof.Verifier.OpenId;
    using Microsoft.AspNetCore.Builder;
    using Microsoft.AspNetCore.Http;
    using Microsoft.AspNetCore.Routing;
    using Microsoft.Extensions.DependencyInjection;

    public static class VerifierHosting
    {
        public static IServiceCollection AddBareproofVerifier(this IServiceCollection services, OpenIdVerifierOptions options, Func<IServiceProvider, IKeyRing> keys);
        public static IServiceCollection AddBareproofVerifier(this IServiceCollection services, string address, Action<SiteSetup> configure);
        public static IEndpointConventionBuilder MapBareproofVerifier(this IEndpointRouteBuilder endpoints);
        public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, Func<HttpContext, ProofResult, IResult> finish);
        public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, Func<HttpContext, ProofResult, Task<IResult>> finish);
        public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, IResult> finish);
        public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, Task<IResult>> finish);
        public static IHealthChecksBuilder AddBareproofVerifier(this IHealthChecksBuilder builder, string name = "bareproof-verifier");
    }

    /// <summary>A site whose keys come from .NET configuration.</summary>
    public sealed class SiteSetup
    {
        public Func<IServiceProvider, IKeyRing>? Keys { get; set; }
        public void Trust(string name, params MdocClaim[] facts);
        public void UseDevelopmentDefaults();
    }

    /// <summary>Asks for proofs from your pages, tied to the browser by a cookie.</summary>
    public sealed class BrowserProofs
    {
        public const string CookieName = "__Host-bareproof";
        public BrowserProofs(OpenIdVerifier verifier, Microsoft.Extensions.Logging.ILogger<BrowserProofs> logger);
        public Task<ProofRequest> StartAsync(HttpContext context, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default);
        public Task<ProofResult> FinishAsync(HttpContext context, ProofPolicy policy, string? responseCode, CancellationToken ct = default);
    }
}
```

### AWS package

<!-- api -->
```csharp
namespace Bareproof.Aws
{
    using Amazon.KeyManagementService;
    using Bareproof.Core;
    using Bareproof.Core.Keys;

    /// <summary>An ML-DSA-65 key in AWS KMS. The private key never leaves KMS, and KMS gets only a digest of what it signs.</summary>
    public sealed class KmsSigningKey : ISigningKey
    {
        /// <param name="keyId">A key ID or key ARN. Not an alias.</param>
        /// <exception cref="SigningKeyException">KMS refused, or the key is not usable here.</exception>
        public static Task<KmsSigningKey> LoadAsync(IAmazonKeyManagementService kms, string keyId, CancellationToken ct = default);
        public string KeyArn { get; }
        public byte[] PublicKey { get; }
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default);
    }

    /// <summary>Matches keys in AWS KMS to public certificates. Certificates with no key in the list, or a disabled one, count as retired.</summary>
    public sealed class KmsKeyRing : IKeyRing
    {
        /// <summary>Both lists are asked for on every call, so keys can be added without a restart.</summary>
        public KmsKeyRing(IAmazonKeyManagementService kms, Func<IReadOnlyList<string>> keyIds, Func<IReadOnlyList<byte[]>> certificates, TimeProvider? clock = null);
        public ValueTask<KeySet> GetAsync(CancellationToken ct = default);
    }
}
```

### Redis package

<!-- api -->
```csharp
namespace Bareproof.Redis
{
    using Bareproof.Core;

    public sealed record RedisStoreOptions
    {
        public string KeyPrefix { get; init; } = "bareproof";
        /// <summary>Only if your Redis cannot report its policy and you have checked it yourself.</summary>
        public bool SkipEvictionCheck { get; init; }
    }

    public sealed class RedisTransactionStore : ITransactionStore, Bareproof.Core.Trust.ITrustListHistory
    {
        public RedisTransactionStore(StackExchange.Redis.IConnectionMultiplexer redis, RedisStoreOptions? options = null);
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default);
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default);
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default);
        public Task<Bareproof.Core.Trust.SeenTrustList> KeepNewestAsync(string listId, Bareproof.Core.Trust.SeenTrustList seen, CancellationToken ct = default);
    }
}
```

### Hosting rules
- Every reply has `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. A 401 also has `WWW-Authenticate: DPoP algs="ML-DSA-65"`.
- A body over the library's limit gets 413, without being read to the end. The limit is 16 KiB for `/token`, 1 MiB for `/credential` and 256 KiB for an answer.
- A body that is not complete after 30 seconds gets 408. It is held in memory until then, and a rate limit counts only new requests, not open ones.
- The `DPoP` header holds an ML-DSA-65 key and signature. For the issuer `https://id.example` it is 8,129 bytes on `/token` and 8,205 on `/credential`, and 4 bytes more for every 3 characters added to the address. A proxy in front of an issuer **must** accept that. nginx's default does not: it needs `large_client_header_buffers 4 16k` in its `http` block. The library itself accepts up to 16 KiB, and Kestrel's default limit is 32 KiB for all headers together. A test compares these sizes, and `interop/nginx` runs nginx with and without the setting.
- nginx also writes large requests and replies to temporary files by default, including credentials and answers. A proxy **should** keep them in memory. In nginx, that needs `client_body_buffer_size 1m` and `proxy_max_temp_file_size 0`, and costs up to 1 MiB for each open request.
- The wallet endpoints allow anonymous callers even if the app requires sign-in everywhere else.
- A wrong option or a missing service stops the app from starting. Outside development, in-memory storage logs a warning, and so does a `TrustListSource` with no `History`, if it is the registered `ITrustSource`.
- The cookie holds 32 random bytes. It is `Secure`, `HttpOnly` and `SameSite=Lax`, and its `__Host-` prefix stops subdomains from setting it. The library **must** match cookie names exactly. ASP.NET Core ignores case, and a browser may protect only the exact prefix.
- Health replies name only the exception's type. The log also has a `SigningKeyException`'s message. Failures of the issuer's own are logged as warnings, and bad requests as information.
- A health check signs the fixed text `Bareproof health check. This is not a credential.` with the current key, at most once a minute, or every 3 seconds while it fails. Each issuer and each verifier on a server does this for itself. So a key that can be read but not used is noticed within about a minute. A verifier that asks for encrypted answers also encrypts and decrypts a fixed text with a new key at each check, because a server that cannot decrypt would refuse every wallet with the same 400 as a bad answer. An issuer is ready only if its certificate outlasts a credential issued now. They do not notice a store that is full, so watch its memory too.
- The app **must** add a rate limit to its own page that starts a proof, as well as to the wallet endpoints. Anyone can open that page, and each start stores three entries for the request's lifetime plus 2 minutes: 4 minutes by default. The limit **must** count an IPv6 /64 network as one visitor, because one connection has at least that many addresses. A home often has 256 of those networks and a company 65,536, so each /48 **must** have a limit of its own too, larger than for one visitor. Check the smaller limit first, so that one visitor cannot use up the shared one. A limit on everyone together is not a substitute: one attacker could use it up and shut everyone else out.
- An issuer and a verifier run by the same organisation **should** have separate stores, so that filling one cannot stop the other. Entries expire by the store's clock, so keep it in step with the servers' clocks.
- From the moment it uses up a wallet's answer, the verifier finishes even if the wallet disconnects.

### Setup from settings
`AddBareproofIssuer` and `AddBareproofVerifier` with an address read .NET configuration. `Key`, `Certificate` and `NonceKey` may hold several values, separated by spaces, commas or new lines.

| Setting | Holds |
|---|---|
| `Bareproof:Issuer:Key`, `Bareproof:Site:Key` | 32-byte ML-DSA-65 seed in base64. Secret |
| `Bareproof:Issuer:Certificate`, `Bareproof:Site:Certificate` | DER certificate in base64 |
| `Bareproof:Issuer:NonceKey` | At least 32 random bytes in base64. Secret |
| `Bareproof:Site:Issuers:{name}` | An issuer's text |

- The app does not start if a setting is missing or unusable, a certificate has no matching key today, or a certificate is for another host. Nor if the current certificate ends before a request (site) or a credential (issuer) signed now would. If one app is both, either certificate stops both. The error names the setting and never contains its value.
- A key ring passed as `Keys` is not checked at the start, because its service may be briefly unreachable. The health check does that. A null one stops the app.
- An app can add one site and one issuer. A second call throws, whichever overload it uses.
- As in a trust list, two trusted issuers may not share an `issuer_id` or a key. An issuer whose certificates have all ended is logged as a warning at the start.
- An issuer's text is the base64 of a JSON object with `issuer_id`, `lifetime_weeks` and `certificates`, under the same rules as an entry in a trust list (section 11). It has no `facts`: the site names those itself.
- If an issuer's text later becomes missing or damaged, no proof is accepted until it is fixed.
- `UseDevelopmentDefaults` uses throwaway keys and in-memory storage for whatever is not set, and trusts an issuer in the same app in place of a missing text. Outside Development, the app does not start with it, and neither its storage nor its trust can be used. A key without its certificate, or the reverse, is still an error.
- `NewKey` starts a first certificate on this week's Monday. A replacement starts on the first Monday at least 2 days away.
- The wallet addresses are `/bareproof/request` and `/bareproof/response`, and the return address is `/bareproof/return`.

`MapBareproofCheck` runs a same-device proof:

1. A POST to `{path}` starts it, and redirects to the wallet link. A second cookie, `__Host-bareproof-check`, holds the address of this check's finish step.
2. The wallet returns the visitor to `/bareproof/return`. That page's script moves the code from the fragment into a form, removes it from the address bar, and posts it to `{path}/finish`. A Content-Security-Policy allows only that script, by its hash. The page is never framed or cached.
3. `{path}/finish` checks the code against this browser's proof and this check's policy, then calls the app.

Both steps refuse a request unless the browser marks it `Sec-Fetch-Site: same-origin` or `none`, or does not send that header. So another subdomain cannot start one. A `{path}` with an optional part is refused when it is mapped, because `{path}/finish` could then start another check. A finish with no code is not answered, even if the browser has a proof from another device. The return page posts only to a path on the same site. What the app adds to the returned builder, such as a rate limit, applies to both steps but not to the return page, which reads no storage.

## 14. Multipaz notes for the harness

- Use the published `org.multipaz:multipaz-jvm:0.103.0`. Read source at **tag 0.103.0**, not the main branch: it uses `ByteArray` where newer code uses `ByteString`.
- Add `bcprov-jdk18on` to the test classpath if ML-DSA is reported as unsupported.
- Set `OpenID4VCIClientPreferences.signingAlgorithms = listOf(Algorithm.ML_DSA_65)` and `DocumentProvisioningSettings(requestUserAuth = false)`. Multipaz then collects at most 5 credentials.
- Plain HTTP is refused. Give Multipaz an `HttpClient` that trusts our test certificate or passes `https` calls to a local port. It must not follow redirects.
- Issuer metadata is cached for 5 minutes per URL. Use a new host name for each test.
- Present with `uriSchemePresentment` and `promptModelSilentConsent`. The default leaves unknown sites untrusted but still answers.
- Its silent-consent mode answers sites it doesn't know, and it accepts requests with no `exp` or `aud`. Our own wallet is stricter.
- With `batch_size` above 5 it still collects 5. **When they are used up it presents a used one again**, so an app built on it must delete each one, as `SingleUse.kt` in `interop/multipaz` does, and refill in time. Its refill looks for used credentials to replace, so it needs the `TopUpHandler` there once they are deleted. Such reuse lets sites link visits, but it is not a forgery.
- It keeps a refresh token but refills only when the app asks. It handles `credential_sets` and our own document types.
- On Android, use `org.multipaz:multipaz-android`. Keep device keys in `AndroidKeystoreSecureArea` if its `Capabilities().mlDsaSupported` is true, which needs Android 17 and KeyMint 5 or later. Otherwise use `SoftwareSecureArea`, with its storage encrypted by a key in the Android Keystore. On an iPhone, use `SecureEnclaveSecureArea`. It needs iOS 26 or later, and before that Multipaz 0.103.0 cannot make ML-DSA keys at all.
- After an `invalid_grant` on a code with `tx_code` it asks for the code again.
- Multipaz checks the issuer signature against the certificate sent with it, but not whether that issuer is trusted. Our wallet rules are stricter.

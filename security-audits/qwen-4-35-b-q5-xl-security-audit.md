# Bareproof — independent red-team security audit

**Target:** `main` @ `a3959c8` ("Settle three open questions in Internet-Draft version 01", package version 0.4.2)
**Date:** 2026-12-26
**Reviewer:** independent adversarial review (no reuse of the prior SECURITY-REVIEW.md; where conclusions overlap, the code forced them)
**Classification:** public. Checked and corrected on 2026-12-26: see the next section

---

## Corrections after the review

The findings were checked against the code afterwards, with new tests, timings and a new fuzz harness. All six describe something real, and nothing found makes a proof forgeable or lets one be replayed. These statements were wrong or incomplete, and are corrected in the text below:

| Where | The review said | What is true |
|---|---|---|
| F-01, 1, 5.4 | The victim only has to start again | The attacker needs one short `error` message, which may be unencrypted even when answers are encrypted. The site gets `Declined`, as if the user had said no. If the user was still deciding, and then agrees, their wallet also loses one credential for each fact in its answer |
| F-03 | `/token` and `/credential` are the expensive endpoints for a stranger to call | About 0.1 ms each on an Apple silicon laptop, for a header of 8 KB. Starting a proof, on the site's own public page, took about 0.9 ms. The suggested check of the header's presence and size already exists |
| F-05 | Pin the SDK in `global.json` | The workflows also install the newest `10.0.x`, so they would have to change too |
| 1, 5.5, 7.2 | About 340,000 fuzz inputs against every public parser, and nesting tested to a depth of 200,000 | The table adds up to 300,000, against seven parser surfaces. Others, such as the reader of rules, were not among them. An input 200,000 deep is refused for its size, over 64 KiB, before its depth is looked at. Depths of 17 to 60,000 are refused for their depth |
| 5.2 | Refresh tokens are used up when used | They work until they expire, are stopped, or the fact is no longer true, as SPEC.md says. Each is tied to the wallet's DPoP key |
| 5.5 | Every certificate has one host name; `CborReader` reports a duplicate key with `InvalidOperationException` | Only a site's certificate has one. The exception is `CborContentException`. Both are refused cleanly |
| 5.7 | A request with no `Sec-Fetch-Site` header gets 403 | It is let through, as SPEC.md says, because old browsers do not send the header. Other sites and subdomains get 403 |
| 8.3 | Knowing some of the secret values never enables the next step | The request ID gives access to the request, which holds `state`, the nonce and the answer address. That is what F-01 uses. Reading a result still needs the session |
| D-06 | The wallet's issuer learns which verifiers it talks to | Only if the issuer also makes the wallet, and the wallet breaks the rules by reporting it. Otherwise the issuer hears nothing when a proof is made |
| 1, 7.1 | The 58 skipped tests need a Redis cluster or AWS; 14 hypotheses were refuted | All 58 are the Redis tests, and pass with a Redis to run on. 13 were refuted, and one is the known limit D-03 |

The fuzz harness of the review was not kept. The new one gave about 7.2 million changed inputs to six of the parsers, and 1.9 million damaged keys and signatures to `MlDsa.Verify`, with no unexpected exception and nothing accepted that should not be. It is not in the repository either.

Not checked again: the other hypotheses in section 6, including those on KMS and the supply chain.

**What changed because of it:** F-01 is now a documented limit with a test. For F-02, a verifier logs a warning when it starts outside Development if its registered `ITrustSource` is a trust list that has no `History`.

---

## 1. Executive summary

**Verdict: no exploitable vulnerability found. The "low-risk pilots" posture is supported.**

This audit attacked Bareproof as an adversary: every externally reachable surface was mapped, exploit hypotheses were formed, and each was tested against the actual code — including two empirical probes (a crypto-contract probe and a 300,000-input fuzz harness against seven parser surfaces). Nothing broke.

The strongest attacks that *do* work are design limits that are disclosed, tested as known limits, and flagged to deployers (holder binding, QR relay, issuer/trust-operator compromise). One genuinely new observation is **F-01 (Low)**: the OAuth `state` value is readable by anyone who can fetch the request object, which lets a third party who has observed a QR code consume the one-shot answer and kill an in-flight proof. Impact is a single-request denial of service: the victim restarts, and can lose one credential for each fact in the answer if they were still deciding.

The system's security is dominated by **deployment trust** — issuer integrity, trust-operator hygiene, Redis hardening, rate limits — not implementation defects. Section 10 lists the deployment checklist that follows from this.

| Result | Count |
|---|---|
| Exploitable vulnerabilities (High) | 0 |
| New findings (Low / informational) | 6 |
| Confirmed disclosed design limits | 6 |
| Attack hypotheses tested and refuted | 13 |
| Fuzz inputs across 7 parser surfaces | 300,000 (0 violations) |
| Test suite | 1,984 tests, 0 failed |

---

## 2. Scope and method

**Read end-to-end (all non-test source):**

- `Bareproof.Core`: `Mdoc/` (DeviceResponse, IssuerSigned, MobileSecurityObject, CoseSign1, StrictCbor, CborFields, SessionTranscript, ValidityPeriod), `Jose/` (SignedJwt, Jwk, AnswerEncryption, StrictJson, Base64Url), `Crypto/` (MlDsa, Certificates, CertificateSchedule), `Trust/` (TrustList, TrustListSource, ITrustListHistory, ITrustSource/StaticTrustSource, LocalIssuer), `Rules/` (full engine), `Keys/` (SecretKeyRing, CachedSecretSource, TextSecretSource, StaticSecretSource, TrialSigner, NewKey, SoftwareSigningKey), `Stores/`, `Common/` (HttpText, StoreKey, RefreshingCache, SharedTypes, JsonFields)
- `Bareproof.Issuer`: OpenIdIssuer (full), Grants, Dpop, KeyProofs, NonceMaker, CredentialRequest, IssuerMetadata, RefusedException
- `Bareproof.Verifier`: OpenIdVerifier (full), AnswerChecker, SavedRequest, RequestObject, ProofPolicy, VerifierTypes
- `Bareproof.Redis`: RedisTransactionStore (all Lua scripts)
- `Bareproof.Aws`: KmsSigningKey
- `Bareproof.Issuer.AspNetCore` / `Bareproof.Verifier.AspNetCore`: hosting, BrowserProofs, ProofCheck, Settings, SettingsTrust, ReadyCheck, HttpReplies, setups
- `samples/Website/Program.cs`; docs (`README`, `SECURITY.md`, `STATUS.md`, `docs/security.html`, `docs/production.html`); supply chain (`Directory.Build.props`, `global.json`, all `.csproj`, `.github/workflows/*`, `.github/scripts/*`)

**Ran:**

1. Full test suite (`dotnet test`, Release): **1,984 tests — 1,926 passed, 0 failed, 58 skipped** (the Redis tests, which need a Redis).
2. **Crypto-contract probe** (custom harness against the real assembly): 400 random and structurally corrupted 1,952-byte ML-DSA public keys through `MlDsa.Verify` — 0 throws, confirming the "false, never an exception" contract that unwrapped callers (`Dpop.Check`, `KeyProofs.Check`) rely on.
3. **Fuzz harness** (custom, section 7.2): mutation + garbage fuzzing of `DeviceResponse.Parse`, `IssuerSigned.Parse`, `SignedJwt.Parse`, `AnswerEncryption.Decrypt`, `TrustList.Read`, `Certificates.Read`, `MlDsa.Verify`; targeted deep-nesting (stack-overflow) probe of CBOR; duplicate-CBOR-key probe.

**Excluded:** offensive testing against live deployments, cryptanalysis of ML-DSA-65/BouncyCastle, coverage-guided fuzzing, Redis failover/restore exercises, independent certification, the Multipaz interop harness (not shipped), and the prior internal review's findings as a source.

---

## 3. System overview and trust boundaries

Three roles: **issuer** (OpenID4VCI, gives one-time credentials to a wallet), **verifier** (OpenID4VP, asks a yes/no question), **wallet** (holds one-time credentials, proves a fact). Two ML-DSA-65 signatures per proof: the issuer's over the credential, the wallet's over the session transcript. Trust flows through signed trust lists (or operator-configured issuer texts). Shared state (codes, tokens, nonces, replay marks, answers, results) lives in a transaction store (Redis or in-memory).

Trust boundaries attacked:

| Boundary | What crosses it |
|---|---|
| Anonymous internet → issuer `/token`, `/credential`, `/nonce` | untrusted forms, DPoP proofs, key proofs |
| Anonymous internet → verifier request/answer/return endpoints | request-object fetches, answers (plain or JWE), return pages |
| Server → trust list URL | signed JWT lists over HTTPS |
| Server → Redis | hashes, grants, marks, answers, results, trust-list history |
| Wallet → credential/proof bytes | attacker-controlled CBOR/JOSE |
| Deployer → configuration | keys, certificates, issuer texts, dev defaults |

---

## 4. Attack surface map

| # | Surface | Attacker model | Goals tested |
|---|---|---|---|
| A | Issuer endpoints | anonymous / malicious wallet | forge or replay grants; steal credentials; brute-force tx codes; DoS |
| B | Verifier endpoints | anonymous / malicious wallet / onlooker | forge proofs; hijack or consume a victim's in-flight proof; link sessions; open redirect |
| C | Trust list fetch | network attacker / list server | reinstate removed issuer; resurrect old list; downgrade |
| D | Transaction store | store reader/writer | resurrect used codes; poison grants; read secrets |
| E | All parsers | any sender | canonicalization, TOCTOU, duplicate keys, depth, encoding tricks |
| F | Concurrency | parallel requests | double-spend codes/nonces/answers/slots; stop-user races |
| G | Hosting & sample | deployer mistakes | dev defaults in prod; cookie injection; header handling; body limits |
| H | Supply chain | repo/CI/dependency attacker | tampered build or package |

---

## 5. Red-team attacks attempted and results

### 5.1 Forge a credential or proof — FAILED

Every verification path was traced end to end: issuer signature → MSO (canonical re-encode comparison, `RequireEncoding`) → per-item SHA-256 digest chain → device signature over the session transcript. Trust binding requires (a) the certificate to be the *current-week* certificate of a trusted issuer listed for the exact claimed fact, (b) validity dates to byte-match the weekly schedule the issuer published, and (c) `ValidUntil ≤ certificate.NotAfter` (tightened in `9c9158f`; the previous split check is gone). A stolen old key cannot over-sign: its credentials must match the schedule of the week they were signed, and the current-certificate rule stops them once a replacement starts. Unknown CBOR/JOSE fields anywhere in the structure are refused (`ProfileViolation.UnknownField`), so there is no marking channel via field order or extra data. Claim values must be boolean `true`. **No bypass found.**

### 5.2 Replay anything — FAILED

Every one-shot value is taken atomically, or has a mark whose lifetime outlives its validity plus a clock allowance. Refresh tokens are the exception, and are meant to be used again:

| Secret | Mechanism | Mark lifetime |
|---|---|---|
| DPoP `jti` | `SET NX` on hashed key | iat + 5 min age + 5 min allowance, rounded up |
| Issuance nonce | marked used **before** signing | expiry + 5 min |
| Offer codes and access tokens | atomic Lua `DEL` (Take) | — |
| Refresh tokens | not one-shot: work until they expire, are stopped, or the fact is no longer true, and only with the wallet's DPoP key | — |
| Transaction code attempts | atomic slot take, 3 per code | offer lifetime |
| Answers | atomic `Take` before checking | — |
| Results | one-time read via `Take` | 2 min |
| Trust list sequence | monotonic floor, in-memory + optional Redis history | forever |

A 24-way concurrent same-answer race is an existing test and passes (exactly one accepted). `Dpop.IsRecent` allows 5 minutes of future clock skew on top of the 5-minute age window, but the replay mark covers the full window.

### 5.3 Answer someone else's QR with my own credential (session substitution) — CONFIRMED AS DISCLOSED LIMIT

The strongest hypothesis. In the cross-device (QR) flow, whoever holds the request link can answer the victim's session: the attacker's wallet fetches the (public) request object, proves the attacker's *own* fact, and the victim's browser then receives a valid result — the site believes the person in front of it proved the fact, but it was the attacker's credential.

Status: **disclosed, tested, and flagged.** `tests/Bareproof.Attacks.Tests` contains `Known_limit_a_QR_code_can_be_shown_to_someone_else_and_the_site_is_told`, and the result carries `RelayProtected=false` so a site can refuse cross-device proofs. The same-device flow (`MapBareproofCheck`) defeats the attack: the `response_code` fragment reaches only the answering device, the result key needs request ID **and** code **and** the victim's `__Host-` session cookie, and `Sending_your_link_to_someone_else_does_not_let_you_in` verifies neither session benefits. This is intrinsic to bearer request URIs; the mitigation is site policy (require `RelayProtected`) plus wallet-side identity assurance, both documented.

### 5.4 Consume or DoS a victim's in-flight proof — NEW, LOW (F-01)

The OAuth `state` value is a claim inside the request-object JWT, which is served publicly to anyone holding the `requestId` (that is how wallets fetch it — often over cellular while the victim scans). A third party who observes the QR can read `state` and `response_uri` from the request object, then POST `error=x&state=…`, which passes `ReadAnswer` and atomically consumes the one-shot answer key — killing the victim's proof before their wallet answers. The error may be unencrypted even when answers are encrypted. Refusing that would not help, because the encryption key is in the request object too.

- **Impact:** one-request denial of service. The site sees `Declined`, as if the user had refused, and the victim restarts. If the attacker acts while the user is deciding, and the user then agrees, the wallet has already deleted its credentials when its answer is refused, so the victim loses one for each fact, each time. Nothing is forged or linked, and the result cannot be read.
- **Preconditions:** physical proximity to the QR (or possession of the link), plus speed. The same attacker already faces the documented QR-relay limit.
- **Why not already covered:** the docs describe QR *relay* and link *sharing*; the *consumption* angle (state is not secret from request-object readers) is not called out anywhere I could find.
- **Recommendation:** one sentence of documentation. No code risk worth taking; making `state` unguessable without the request object would break the wallet fetch model.

### 5.5 Break the parsers — FAILED (see 7.2 for empirical results)

- **CBOR:** strict conformance, shortest-form integers, no indefinite lengths, depth ≤ 16, 64 KiB cap, duplicate keys refused (verified empirically: `CborReader` strict throws `CborContentException` on `{1:1, 1:2}`), and input is **copied before parse** (TOCTOU-proof). `CborFields` separates the text key `"1"` from integer `1`; large-integer COSE labels get an injective hex form, so key collisions are not constructible.
- **JSON:** duplicate properties refused, depth ≤ 16, every string eagerly validated (lone-surrogate escapes cannot slip past), size caps everywhere.
- **Base64url:** re-encoded and compared — padding, spaces, and stray low bits have no second form.
- **JWT:** `alg` pinned to ML-DSA-65, `typ` required per endpoint, `crit` refused, ≤ 3 parts, size caps.
- **Forms:** ≤ 64 fields, no repeated fields, strict UTF-8, bad escapes refused, size and time caps (30 s body timer, Content-Length pre-check, chunked bodies bounded by buffer growth).
- **X.509:** exact DER re-encode required, self-signature verified, ML-DSA-65 pinned on both algorithms, digitalSignature-only key usage (exact bytes), non-CA, and for a site's certificate exactly one non-wildcard DNS SAN.
- **Deep nesting:** CBOR nested arrays from depth 17 to 60,000 refused cleanly by the depth limit, and deeper ones by the 64 KiB size limit — no stack overflow (the walker is iterative and depth-capped).

### 5.6 Race conditions — FAILED

- Offer double-spend: two parallel token requests both pass lookup, but `UseOfferAsync` is an atomic take; the loser cleans up tokens it saved (save-before-consume ordering makes `StopUserAsync` races lose-lose for the attacker, in both directions).
- Credential issuance: batch slots are atomic takes; nonce marked before signing; access-token consumption is atomic; the loser returns its batch.
- Answer consumption: atomic `Take` before any checking; cancellation is deliberately ignored after the body is read so a hung-up wallet still burns the answer.
- Session replacement: `ReplaceSessionAsync` retries up to 10 times; converges; worst case is a 500 under extreme concurrency (rate limits are the documented host responsibility).
- Trust list: `RefreshingCache` guarantees a single in-flight refresh; history writes are monotonic; in-memory floor updated only after history confirms.

### 5.7 Cookie, session, and redirect attacks — FAILED

`__Host-` prefix (browser-enforced: Secure, no Domain, Path=/), exact 43-char length check, exact-prefix cookie parse with space-only trim (defeats `__host-` subdomain injection), `Sec-Fetch-Site` gate on state-changing check endpoints (`cross-site` and `same-site` → 403; a missing header, as from old browsers, is let through), return-page path validated (second char not `/` or `\`, no control chars, per-segment escaping, CSP `form-action` with hash-pinned script). The response-code fragment never reaches servers except via the pinned inline script.

### 5.8 Trust-list downgrade — FAILED

Signed with a key pinned at construction; HTTPS enforced (scheme, no userinfo/fragment); redirects refused twice (handler config requirement + final-URL comparison); size counted while streaming (4 MB cap, header lies don't help); sequence monotonic per (issuer, signing key); same-sequence-different-content refused; corrupted history fails closed (list not accepted, old list kept until expiry); key rotation deliberately resets the floor — safe because readers pin one key and old-key lists are rejected at signature verification.

### 5.9 Store poisoning — OUT OF SCOPE BY DESIGN, DOCUMENTED

A store writer can plant grants, resurrect marks, and read user IDs and in-flight answer private keys. That is a full compromise of the trust boundary; the docs require TLS + password + ACL + `noeviction` + persistence, and the store enforces `noeviction` itself (fail-closed, re-checked every 5 minutes, `DemandMaster` everywhere, OOM → `StoreFullException`). Secrets are stored only as domain-separated SHA-256 hashes (length-prefixed parts, `StoreKey.Hash`), and the transaction-code hash includes the offer code so store readers cannot brute-force 8-digit codes.

### 5.10 Crypto probes — FAILED (both)

1. **Invalid-curve / small-subgroup ECDH:** every attacker-supplied point is validated with `P256.ValidatePoint`; alg/enc pinned; `zip`/`crit` refused; fresh ephemeral P-256 per message; single plaintext-independent decryption error (no oracle); AAD binds the header; content key zeroed after use.
2. **`MlDsa.Verify` never-throws contract:** 400 random/corrupted right-sized keys → 0 exceptions. The unwrapped `Verify` calls in `Dpop.Check` and `KeyProofs.Check` are therefore safe (an attacker cannot turn a malformed key into a 500).

### 5.11 Key lifecycle — NO NEW ISSUE, OPERATIONAL RISK CONFIRMED

Rotation is weekly-Monday scheduled with planned-replacement notice; certificates are pinned by algorithm and usage; `RequireAsPublished` stops stolen keys at replacement start. `CachedSecretSource` serves stale secrets up to 24 h during store outages (documented; tune `maxAge` to the emergency-retirement objective). `KmsSigningKey` verifies every returned signature locally against the pinned public key, rejects aliases, and checks key identity/purpose — a compromised or lying KMS cannot produce an accepted bad signature. `TrialSigner` bounds health-check signing to once a minute.

### 5.12 Supply chain — STRONG, ONE NOTE

GitHub Actions pinned by commit SHA with `persist-credentials: false`; minimal `permissions` per job; release packs in an isolated job and publishes via **NuGet Trusted Publishing** (OIDC, environment-scoped, no stored secret); `check-packages.sh` verifies package contents and runs a fresh consumer project against the built packages only; `TreatWarningsAsErrors`; AOT-compatible core; tiny dependency surface (BouncyCastle 2.7.0, System.Formats.Cbor, StackExchange.Redis, AWSSDK). **Note (F-05):** `global.json` uses `rollForward: latestFeature`, and the workflows install the newest `10.0.x`, so builds can drift to a newer feature band; pin both exactly if reproducible builds matter.

---

## 6. Findings register

### New findings

| ID | Severity | Finding | Recommendation |
|---|---|---|---|
| F-01 | Low | `state` is readable by anyone who can fetch the request object, so a QR onlooker can consume the one-shot answer and kill an in-flight proof (single-request DoS). The victim can also lose one credential for each fact in the answer. See 5.4. | Document alongside the QR-relay limit; no code change warranted. Done. |
| F-02 | Low | `TrustListSource.History` defaults to `null` — restart-rollback protection is fail-open unless explicitly wired. No regression vs. 0.4.1, and docs now cover it, but the safe default is the unsafe one. | Consider requiring a shared history in multi-instance setups, or warning at startup when `History` is null. The warning is done. |
| F-03 | Low | Unauthenticated CPU spend: `/token` and `/credential` run an ML-DSA-65 verify before any store lookup (`RefuseWithoutTokenAsync` even does it pre-body). Documented as "add a rate limit", but it matters if forgotten. It is about 0.1 ms for each request with an 8 KB header, so it is not amplification. Starting a proof on the site's own page costs more, about 0.9 ms, because it signs. | Keep the rate-limit requirement prominent, above all for the page that starts a proof. Header presence and size are already checked before the signature. |
| F-04 | Info | `RefillLifetime` allows up to 366 days for a DPoP-bound refresh token; revocation (`StopUserAsync`) is only as durable as the store (failover/restore can resurrect). | Set `RefillLifetime` to the shortest operationally viable value; treat store durability as a revocation mechanism. |
| F-05 | Info | `global.json` `rollForward: latestFeature` and `dotnet-version: 10.0.x` in the workflows permit build drift. | Pin the SDK exactly in both for release builds if reproducibility is required. |
| F-06 | Info | `InMemoryTransactionStore` in non-development only logs a warning at startup. | Acceptable; the warning is clear. Consider a hard failure behind an option. |

### Confirmed disclosed design limits (re-derived independently, not new)

| ID | Limit | Existing mitigation |
|---|---|---|
| D-01 | No holder binding: a proof proves a fact about *a* wallet, not the person at the browser. Lending/sharing works. | Wallet-side biometrics/hardware; same-device flow; site policy. |
| D-02 | A dishonest holder can reuse one credential across sites until expiry (up to 21 days default, 13 weeks max). Verifiers are deliberately unable to detect it (unlinkability forbids keeping device keys). | Short lifetimes; approved-wallet checks are planned, not built. |
| D-03 | QR cross-device proofs can be answered by anyone holding the link; the site is told (`RelayProtected=false`). | Use same-device flow for important decisions; refuse non-relay-protected results. |
| D-04 | Compromise of any trusted issuer ⇒ arbitrary "yes" facts. No anomaly detection exists at verifiers. | Trust-list lifetime bounds exposure; operator hygiene. |
| D-05 | Compromise of the trust operator / list signing key ⇒ reinstate any issuer. | Short list lifetimes; key rotation resets history by design. |
| D-06 | An issuer and a verifier cooperating can link proofs to a person. An issuer that also makes the wallet could learn which verifiers ask, if the wallet reports it against the rules. | Out of scope by design; documented. |

### Hypotheses tested: 13 refuted, and one known limit (audit completeness)

1. Credential/proof forgery via verification bypass — refuted (5.1).
2. Replay of DPoP proofs, nonces, codes, answers — refuted (5.2).
3. Session substitution via QR — disclosed limit, flagged at runtime (5.3).
4. Parser canonicalization/TOCTOU/duplicate-key/depth attacks — refuted, empirically (5.5, 7.2).
5. Double-spend races on every one-shot primitive — refuted (5.6).
6. Cookie injection / subdomain takeover / open redirect on return page — refuted (5.7).
7. Trust-list downgrade, resurrection, redirect, size attacks — refuted (5.8).
8. Invalid-curve ECDH and decryption oracles — refuted (5.10).
9. `MlDsa.Verify` exception DoS — refuted empirically (5.10).
10. Store-reader brute force of transaction codes — refuted (hash includes offer code).
11. KMS compromise producing an accepted bad signature — refuted (local verify).
12. Dev defaults leaking to production — refuted (environment-gated at resolve time).
13. Marking channel via CBOR field order or unknown fields — refuted (canonical re-encode + unknown-field refusal).
14. Certificate substitution between issuers — refuted (`ShareKey` check; one current certificate per week).

---

## 7. Empirical verification

### 7.1 Test suite

`dotnet test` (Release, net10.0): **1,984 total — 1,926 passed, 0 failed, 58 skipped** (the skips are the Redis tests, which need a Redis). The suite includes a dedicated attack suite (`Bareproof.Attacks.Tests`) and deliberate mutation testing ("break 67 protections, confirm 64 caught") per STATUS.md.

### 7.2 Fuzz harness

Custom harness (console app referencing `Bareproof.Core` directly) generating valid samples through the public APIs (real ML-DSA-65 keys, real certificates, real credentials, device responses, JWEs, trust lists), then applying: single/multi-bit flips, byte overwrites, truncations, insertions, fully random inputs, and base64-garbage strings.

| Surface | Inputs | Expected exception set | Violations | Slowest |
|---|---|---|---|---|
| `DeviceResponse.Parse` | 60,000 | `MalformedMdocException` | 0 | <2 ms |
| `IssuerSigned.Parse` | 60,000 | `MalformedMdocException` | 0 | <2 ms |
| `SignedJwt.Parse` | 60,000 | `MalformedJoseException` | 0 | <2 ms |
| `AnswerEncryption.Decrypt` | 60,000 | `MalformedJoseException` | 0 | <2 ms |
| `TrustList.Read` | 20,000 | `MalformedTrustListException` | 0 | 2 ms |
| `Certificates.Read` | 20,000 | `FormatException` | 0 | <2 ms |
| `MlDsa.Verify` | 20,000 | none (bool) | 0 | <2 ms |
| Deep-nesting CBOR probe | depths 100 / 1k / 20k / 200k (the last refused for its size) | clean refusal | 0 (no stack overflow) | — |
| Duplicate-key CBOR probe | `{1:1, 1:2}` strict | refused | — | — |

**Result: 0 violations, 0 hangs.** Note the harness is mutation-based against public surfaces, not coverage-guided, and cannot reach `internal` parsers directly (those are exercised through the public wrappers and the repo's own 1,900+ tests).

---

## 8. Detailed analysis notes

### 8.1 Why the parser discipline matters more than it looks

Every credential/proof/JWT/list is re-encoded canonically and compared byte-for-byte (`RequireEncoding`, `RequireEncoding(_payload, ...)`, DER re-encode, base64 re-encode). This kills two attack classes at once: malleability (two encodings of "the same" credential would let an issuer mark a user, or an attacker swap bytes post-verification) and parser differentials (what the verifier checks is exactly what was signed). The copy-before-parse in `StrictCbor.Parse` additionally defeats TOCTOU where a caller mutates a buffer after checking.

### 8.2 One-shot semantics are atomic, not check-then-act

Every consume is a single Redis Lua script or `SET NX` / atomic dictionary op under lock. The save-before-consume ordering in `Grants` (tokens saved before the offer is used; `StopUserAsync` removes in the opposite order) means a stop request and an in-flight request cannot interleave into "credentials issued to a stopped user". The one place cancellation is deliberately ignored (after the answer body is read) exists so a hung-up wallet still burns the one-shot answer.

### 8.3 Capability separation

Session cookie, request ID, answer ID, `state`, nonce, response code, and the internal ID that the result is kept under are seven independent 256-bit random values. Those used to look something up have different key namespaces (`StoreKey.Hash` with length-prefixed, domain-separated parts). They are not all secret from each other: whoever has the request ID can fetch the request, which holds the answer ID, `state` and nonce. That is enough to end the request (F-01), but not to prove a fact without a credential for it (5.3 covers someone who has one). The result additionally requires the victim's cookie.

### 8.4 Fail-closed inventory

Unexpected exception in answer checking → "not a proof". Trust-history write failure → new list not accepted. Redis eviction policy unknown or wrong → store refuses to operate. Corrupted history value → list refused with operator guidance. Missing/invalid configuration → app does not start. Damaged stored grant → 503, never a guess. Health checks report only exception *types* (public pages often).

### 8.5 Rules engine

Age rules handle leap-day birthdays, UTC+14/−12 day boundaries, post-9999 years (400-year cycle arithmetic), future and >125-year-old births, and return `Unknown` (never issue) wherever Earth disagrees. Rule trees are capped (8 levels, 64 rules) with overflow-safe counting, attribute names validated, and attributes immutable-once-set. Attributes come from the issuer's own database, so this is defense-in-depth rather than an external boundary — but the `Unknown ⇒ no credential` default is the right one.

---

## 9. Limitations of this review

- No penetration testing against a live deployment; findings about deployment posture are inferential from docs and code.
- Fuzzing was mutation-based over public surfaces over a few minutes; not coverage-guided, not long-running, and `internal` parsers were reached only through public wrappers.
- No cryptanalysis of ML-DSA-65, BouncyCastle 2.7.0, or the P-256/ECDH usage; the JWE path was reviewed for misuse, not for algorithmic weakness.
- Redis cluster failover, replica promotion, and backup restore were not exercised (CI's cluster job is single-node; the docs acknowledge this).
- The Multipaz interop harness and real-device behaviour were not audited.
- No formal verification or proof of the protocol claims; "no bypass found" is not "no bypass exists".

---

## 10. Deployment recommendations

1. **Same-device flow for anything that matters**; refuse results with `RelayProtected=false` where the decision is sensitive (D-01/D-03).
2. **Rate-limit** `/token`, `/credential`, `/nonce`, the verifier request/answer endpoints, and every proof-start page (F-03; each start costs storage for ~4 minutes).
3. **Redis:** `noeviction`, persistence on, TLS + password, least-privilege ACL (scripts + INFO only), separate stores for issuer and verifier, keep trust-list history keys (`{prefix}:t:*`) even when restarting issuer data empty (F-02).
4. **Set `RefillLifetime` as short as operations allow**; treat `StopUserAsync` durability as store durability (F-04).
5. **Trust lists:** keep list lifetimes short (hours if fast removal matters); monitor accepted sequence, time since refresh, time to expiry per instance; wire `History` to Redis on every instance (F-02).
6. **Keys:** rehearsal of rotation and emergency retirement (docs' stolen-key procedure); tune `CachedSecretSource.maxAge` to the maximum tolerable continued signing use; prefer KMS so keys never reach the server.
7. **Logs/observability:** exclude protocol bodies, identifiers, headers, and sensitive paths; review proxy temp files (`proxy_max_temp_file_size 0`, `client_body_buffer_size 1m` for nginx); keep issuer and verifier analytics separate.
8. **Clocks:** keep NTP tight on all servers and the store; weekly rollovers and mark lifetimes assume bounded skew.
9. **Pin the SDK**, in `global.json` and the workflows, for release builds if reproducibility is required (F-05).

---

## 11. Conclusion

Bareproof is implementation-hard well beyond what its "preview" status suggests. The parser discipline, atomic one-shot semantics, capability separation, fail-closed defaults, and mutation-testing culture removed every attack line I could construct, including ones that broke under empirical fuzzing and targeted probes. The residual risk is where the design says it is: holder binding, issuer and trust-operator compromise, and deployment operations. A pilot program should choose use cases where none of D-01…D-06 changes the outcome, follow section 10, and revisit when approved-wallet checks and per-fact lifetimes (Draft 2) land.

**No changes to `main` are required from this audit.** F-01 is worth a documentation sentence; F-02/F-03 are worth a startup warning and a docs emphasis respectively. The first two are done.
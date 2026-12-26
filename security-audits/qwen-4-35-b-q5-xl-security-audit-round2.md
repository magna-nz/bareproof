# Bareproof — independent red-team security audit, round 2 (supplement)

**Target:** `main` @ `a3959c8` (v0.4.2) — same commit as round 1
**Date:** 2026-12-26
**Relationship to round 1:** companion to `qwen-4-35-b-q5-xl-security-audit.md`. This pass deliberately went where round 1 deferred: the shipped `Bareproof.Testing` package, samples and interop code, the setup/dev-defaults classes, rule JSON parsing, the rest of `RefreshingCache`, CI/docs workflow injection surface, release tagging, and protocol-level linkability. Findings are numbered R2-xx to keep them distinct.

---

## 1. Summary

**No new exploitable vulnerability.** The second pass produced six Low/informational observations (R2-01…R2-06), re-confirmed two round-1 items as accurately documented, and cleared a batch of surfaces that round 1 had not fully read. The protocol-level steelman (section 4) found no additional linkability or marking channel beyond the disclosed limits.

| Result | Count |
|---|---|
| Exploitable vulnerabilities (High) | 0 |
| New observations (Low / informational) | 6 |
| Round-1 items re-confirmed as documented | 2 |
| Surfaces cleared this pass | 9 |

---

## 2. New observations

### R2-01 · Refresh tokens are never rotated (Low)

The `refresh_token` grant in `OpenIdIssuer.CreateTokenAsync` looks the token up (`FindRefreshTokenAsync`) and re-checks it (`stillAllowed`), but never consumes or replaces it; only the access token is new. A refresh token stolen **together with its bound DPoP private key** therefore stays usable for the entire `RefillLifetime` — up to **366 days** by default configuration.

Existing mitigations are real: the token is bound to one DPoP key (`grant.KeyId != dpop.KeyId` → refuse), every use carries a replay-marked DPoP proof, the user's fact is re-evaluated on every refresh (`FindValidityAsync` → the token is deleted the moment the fact stops being true), and `StopUserAsync` removes it. The residual risk is key compromise within a long window.

**Advice:** set `RefillLifetime` to the shortest value operations allows (hours/days rather than a year); consider rotation in Draft 2. This is a policy knob, not a code defect.

### R2-02 · The verifier's `ValidFrom` check has no clock allowance (Low)

`AnswerChecker.Check` refuses with `now < validity.ValidFrom` **strictly**, while every other time boundary in the system carries a 5-minute `ClockAllowance` (trust list `iat`, nonces, DPoP `iat`, and the wallet's own `IsExpectedAt`). Consequence: a verifier whose clock runs a few minutes *behind* refuses otherwise-valid credentials for the first minutes after a Monday rollover, then self-heals. Credentials cannot exist before their week starts (the issuer only signs for the current week), so clock skew is the only trigger.

**Advice:** either apply the same allowance to `ValidFrom` (not `ValidUntil` — that must stay strict), or keep the existing NTP requirement prominent (production docs already say "keep it in step with your servers' clocks"). Availability nit, not a security hole.

### R2-03 · Certificate re-verification cost per proof (Informational)

Each fact check re-parses and re-verifies ML-DSA self-signatures: `VerifyIssuer` reads the credential's certificate, `Check` reads it again, and `RequireAsPublished → CurrentCertificate → CertificateSchedule.ReadAll` parses and verifies **every** certificate in the issuer's published description. This is only reachable for credentials properly signed by a trusted issuer — an attacker cannot cheaply trigger it (the certificate must byte-match a trust-list certificate, which requires the issuer's private key) — so it is **not an external DoS**. It is, however, a per-proof CPU cost that scales with the number of listed certificates, on the hot path of every proof.

**Advice:** cache parsed certificates keyed by DER bytes (the trust list itself is cached; the issuer-description certificates are not). Pure hardening.

### R2-04 · `wallet_attesters` is parsed and stored but unused (Informational)

`TrustList.ReadClaims` validates and stores `wallet_attesters` (wallet-maker keys) into `TrustSnapshot`, and no code path reads it. This is a dormant surface: if wallet-attestation checks are added later (the "approved wallets" roadmap item), already-published lists will carry the data, and readers will be expected to have trusted it from day one.

**Advice:** either implement the check before the field becomes load-bearing, or drop it from the format while it is still unused. Flagged for the spec, not the code.

### R2-05 · `Bareproof.Testing` ships on NuGet (Informational)

`TestWallet`, `IssuerSession`, `SiteRequest` and `WalletHttp` are published as a package and keep signing keys in memory. They are clearly labelled "Not for real use", and the code quality is high (fresh key per offer for unlinkability, credentials removed *before* sending so a failed send cannot leave them reusable, stale-credential pruning via `CouldHaveIssued`, per-issuer serialization, and the new clock-rollback guard from `a3959c8`). The risk is misuse in a production code path, which the docs and naming already discourage.

**Advice:** optional — a startup warning or `[Obsolete]`-style marker if it is ever wired into a non-test host.

### R2-06 · Redis single hash tag pins all data to one cluster node (Informational)

All store keys share one hash tag (`{prefix}`), so a Redis Cluster places everything on a single node. This is deliberate (atomicity across entries/owners/marks) and noted in the code remarks, but it means the store cannot shard and one node's capacity/availability is the whole system's. Availability planning item, not security.

---

## 3. Surfaces cleared this pass

1. **CI/docs workflow injection:** no `${{ github.event.* }}`-style interpolation inside any `run:` block across all four workflows; actions SHA-pinned; `persist-credentials: false` everywhere; `docs.yml` uses scoped `pages: write` + `id-token: write` with the official `deploy-pages` action and an environment gate.
2. **Release tagging:** `check-release.sh` fails unless the tag equals `<Version>` in `Directory.Build.props` *and* is an ancestor of `origin/main`; publishing is NuGet Trusted Publishing (OIDC, environment-scoped, no stored secret); `check-packages.sh` verifies package contents and smoke-tests a fresh consumer against the built packages only.
3. **Rule JSON reader:** depth checked on the way down (max 8 levels), repeated fields refused, every field must be consumed exactly once; attribute names validated; rule trees overflow-safe.
4. **`RefreshingCache` (full):** clock-rollback safe (`now < since` → refresh due), stuck-load throttling (after 10 hung loads, retries slow to 15 min), faulted tasks observed (no unobserved-exception crashes), single in-flight refresh guaranteed.
5. **Samples (Issuer, Over18, Website):** development defaults gated by `IsDevelopment()` at resolve time; production paths require Redis and real keys; the pretend sign-in is explicitly commented "never outside development"; rate limiting present on visitor endpoints.
6. **Interop harness:** not shipped; contains no secrets (repo-wide scan for private keys, AWS/GitHub/OpenAI-style tokens: clean).
7. **`SiteSetup`/`IssuerSetup`:** trust names cannot contain `:` (no settings-path injection); duplicate issuer names refused; the trusted-facts set is per-issuer and enforced at proof time.
8. **`TestWallet` concurrency and expiry logic:** serialized per issuer; credentials forgotten before transmission; expired/stale credentials pruned before new ones are added (worked out first so an error cannot leave the list half-changed); the new `ValidFrom <= now` guard (commit `a3959c8`) correctly refuses credentials after a clock rollback.
9. **Committed-secret scan:** no private keys, cloud tokens, or high-entropy credentials anywhere in the repository (test fixtures contain only generated/obvious values).

## 4. Protocol-level steelman (linkability and marking)

Attacking the protocol as a global observer rather than a single-party attacker:

- **Weekly alignment fingerprinting:** every issuer uses the same Monday-UTC schedule, so validity dates reveal an issuer's `LifetimeWeeks` and signing week. That information is already public in the trust list (`lifetime_weeks` is a listed field), so no new linkage is created.
- **Batch marking:** credentials in one batch share a signing week but each carries an independent 32-byte `random` and canonical single-namespace/single-item encoding, so there is no encoding degree of freedom for an issuer to mark a user within a batch. The `EncodeForSite` byte-preservation comment is about not leaking *wallet* re-encoding, not about issuer freedom — the profile constraints remove the channel.
- **Cloud-KMS metadata:** with `Bareproof.Aws`, AWS sees the signing digest (mu) plus request timestamps and volumes per key — an issuance-pattern side channel. Inherent to any cloud signing service and documented as the trade-off for keys never leaving KMS.
- **Trust-list refresh timing:** per-instance `RefreshingCache` with no cross-instance synchronization; refresh moments are effectively staggered by each instance's start time, so no global "list changed at T" beacon.
- **Answer encryption:** the JWE binds the verifier's per-request public key via `kid`; the private half never leaves the store; plaintext answers are only accepted when `EncryptAnswers=false` (default `true`). No downgrade path exists in code — disabling is a deliberate operator choice.

No additional linkability or marking channel was found beyond disclosed limits D-01…D-06 in round 1.

## 5. Round-1 items re-confirmed

- **F-01 (state readable from the public request object → one-shot answer consumption):** re-confirmed; still worth the one-sentence docs addition.
- **F-03 (unauthenticated ML-DSA verify before store lookup on issuer endpoints):** re-confirmed; the samples' rate-limit wiring shows the intended deployment pattern, which strengthens the case for keeping the requirement prominent.

## 6. Updated deployment advice (additions to round 1 §10)

10. **Set `RefillLifetime` short** (R2-01); treat a year as a ceiling, not a default.
11. **Cache or bound certificate re-verification** if issuers publish long certificate histories (R2-03).
12. **Decide the `wallet_attesters` question before Draft 2 ships** (R2-04).
13. **Plan Redis capacity on a single node** (R2-06) and keep the store's `noeviction` + persistence posture from round 1 §10.3.

## 7. Conclusion

Round 2 found nothing exploitable. The codebase holds up under a second, differently-angled attack: the areas round 1 had deferred (test package, samples, CI, rule parsing, protocol-level observation) are as disciplined as the core. The six new observations are all policy/hardening items, and the most actionable one — shortening `RefillLifetime` — is a configuration decision the docs already enable.

**Status: no changes to `main` required.** R2-01/R2-02/R2-03 are candidates for the next release cycle; R2-04 is a spec decision.
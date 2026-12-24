# Multipaz harness

Runs the published `org.multipaz:multipaz-jvm:0.103.0` on desktop Java against the .NET code. It
answers two questions: do the two agree about the bytes (`produce`, `check`), and can Multipaz's own
wallet code collect credentials from our issuer and present them to our verifier over HTTPS
(`collect`, `present`)?

## Commands

Java and Gradle are not installed globally. From the repository's main folder (the one holding
`.tools/`), set `MAIN` to it and load the tools, then work in this folder:

```bash
. "$MAIN/.tools/java-env.sh"
```

```bash
gradle --no-daemon test
```

```bash
gradle --no-daemon -q run --args="produce build/out"
```

```bash
gradle --no-daemon -q run --args="check build/out"
```

`check` takes `--at 2026-12-22T12:00:00Z` to verify at a given time. Relative paths are relative to
this folder. Under `gradle run`, a failed check also makes Gradle report a failed build.

## Files

Both directions use the same names.

| File | Holds |
|---|---|
| `issuer-signed.cbor` | `IssuerSigned` (SPEC.md section 3) |
| `device-response.cbor` | `DeviceResponse` presenting that credential |
| `issuer-cert.der` | The trusted issuer certificate, DER |
| `device-public.bin` | The raw 1952-byte ML-DSA-65 device public key |
| `session-transcript.cbor` | `SessionTranscript` for the request in `case.json` |
| `case.json` | What was agreed outside the signed bytes |

`case.json` has these string fields: `docType`, `namespace`, `element`, `signed`, `validFrom`,
`validUntil`, `client_id` (with its prefix), `nonce`, `response_uri`, and optionally `verifyAt`.
Dates look like `2026-12-21T00:00:00Z`. `check` verifies at `--at`, else at `verifyAt`, else now.

`samples/` is the committed output of `produce`. Its keys are throwaway: they are derived from
fixed text in `Produce.kt`, so anyone can sign with them. Never trust that certificate.

`produce` is byte for byte repeatable, because Multipaz signs ML-DSA without randomness. Other
signers may not be.

## What `check` does

It prints one JSON line per check: `name`, `result` (`pass` or `fail`), `source`, `message`,
`warnings` and `at`. Exit code 0 means all passed, 1 that one failed, 2 wrong arguments. If
`case.json` cannot be read, the only line is `case-file`.

`source` says who decided. `multipaz` checks are Multipaz's own code:

| Check | Call |
|---|---|
| `certificate-self-signature` | `X509Cert.verify` with its own key |
| `issuer-signed-wallet-validation` | `KeyBoundMdocCredential.validate` |
| `session-transcript` | `AuthorizationRequest.computeSessionTranscript`, compared byte for byte |
| `device-response-verification` | `VerificationUtil.verifyMdocDeviceResponse`, with a `DeviceRequest` for the claim |

`harness` checks are this program's own, for what Multipaz does not look at:

| Check | Requires |
|---|---|
| `certificate-algorithm` | An ML-DSA-65 key and signature |
| `issuer-signed-cose`, `device-response-cose` | COSE `-49`, 3309-byte signatures, `null` device payload |
| `issuer-signed-certificate`, `device-response-certificate` | Exactly the bytes of `issuer-cert.der` |
| `issuer-signed-case` | docType, dates, device key, one `true` claim, and valid before `validUntil` |
| `device-response-credential` | Version `1.0`, and the same credential as `issuer-signed.cbor` |

Wallet validation needs the device key, and only its public half is shared, so the harness gives
Multipaz a key store that knows just that (`PublicKeySecureArea.kt`).

## What a pass does not prove

- **Not that the bytes follow the contract.** Multipaz accepts extra COSE headers, unknown fields,
  duplicate map keys, a protected header that is not shortest form, and any map key order.
  `LeniencyTest.kt` pins each. A .NET parser must reject these with its own tests.
- **Not that signatures are checked over received bytes.** Multipaz re-encodes the protected header
  and `DeviceNameSpaces` before verifying.
- **Not the profile.** Weekly dates, 32-byte `random`, `digestID` 0, the certificate's key usage
  being *only* `digitalSignature`, and `Basic Constraints` are not all enforced here.
- **Not trust.** Multipaz checks signatures against the certificate sent with them. Trust is this
  harness comparing bytes.
- **Not the protocols.** `check` covers no OpenID4VCI, OpenID4VP, HTTP, DPoP or signed requests. The run against our own
  servers below does.
- **Not phones.** Desktop Java and BouncyCastle 1.83, not Android or iOS key stores.
- **Not real Multipaz issuance.** `produce` builds the MSO and `IssuerSigned` from Multipaz's
  classes, as Multipaz's own tests do. The presentation does come from Multipaz's wallet code.

## BouncyCastle

`multipaz-jvm` does not declare BouncyCastle. It finds ML-DSA by reflection. A dependency of a
dependency brings in 1.78.1, so this project pins `bcprov-jdk18on` 1.83, the version Multipaz's
own build names.

## Wallet over HTTPS

```bash
gradle --no-daemon -q run --args="collect <offer-link> build/wallet --tx-code 12345678 --connect id.example=8443 --ca build/tls.pem"
```

```bash
gradle --no-daemon -q run --args="present <request-link> build/wallet --connect shop.example=8443 --ca build/tls.pem"
```

```bash
gradle --no-daemon -q run --args="refill build/wallet --connect id.example=8443 --ca build/tls.pem"
```

Add `--single-use` to `present` to delete each credential before its answer is sent. See below.

Quote a link inside `--args` with single quotes, because it contains `&`.

- `--connect HOST=PORT` sends connections for `HOST` to `127.0.0.1:PORT`, and may be repeated. It works
  through a small tunnel inside the program, so the TLS certificate is still checked against `HOST`.
- `--ca FILE` trusts one more PEM certificate for TLS, beside the usual ones. No option turns checks off.
- Redirects are not followed.
- Each command prints one JSON line. Exit code 0 means done, 1 failed (`ok` is `false`, with `error`
  and `cause`), 2 wrong arguments. Multipaz's own log goes to standard error.

`collect` reports `credentialCount`, `unusedCount`, `docType`, `claims`, `deviceKeyAlgorithms` and
`refreshToken`. `present` reports `documentsPresented` and `redirect_uri` (`null` if none). `refill`
reports `fetched` and each document.

The wallet folder holds **private keys in the clear**. It is for throwaway test wallets only.

The issuing and presenting are Multipaz's: `ProvisioningModel` and `uriSchemePresentment` with
`promptModelSilentConsent`, with `signingAlgorithms = [ML_DSA_65]` and `requestUserAuth = false`. The
harness adds these, which a wallet app using Multipaz would have to add too:

- It refuses to make any key that is not ML-DSA-65 (see difference 1).
- It stops after one refused `tx_code`; Multipaz would ask again.
- `kotlinx-coroutines-swing`, because `ProvisioningModel` needs `Dispatchers.Main`.
- The wallet file, and a lock so that two runs cannot use the same credential.

## Using each credential once

A wallet must delete a credential and its key before it sends the answer. Multipaz 0.103.0 only counts the
use. [SingleUse.kt](src/main/kotlin/bareproof/interop/SingleUse.kt) shows how an app can delete it, without
changing Multipaz:

- `BeforePost` wraps the HTTP engine that the app gives to Multipaz. Multipaz has counted the use by the time
  it posts the answer, so `deleteUsed` can delete every used credential just before. If that fails, nothing is sent.
- `deleteUsed` also runs before each request, in case the app was stopped between the count and the deletion.
- `TopUpHandler` makes refills work afterwards. Multipaz looks for used credentials to replace, and finds none
  once they are deleted.

An app must also run one presentation at a time, as the lock in `Wallet.kt` does. Otherwise one could delete
a credential that another is still using. `present` without `--single-use` leaves Multipaz as it is, so that the
tests can show what it does by itself. `SingleUseTest` covers all of this.

## Against our own servers

From the repository root, after `gradle --no-daemon installDist` in this folder:

```bash
dotnet run --project interop/dotnet -- wallet interop/multipaz/build/install/multipaz-harness/bin/multipaz-harness
```

This starts the .NET issuer and three sites over HTTPS, and has the published Multipaz collect, refill and present. Every
refusal must give the expected reason. It runs on Linux and macOS.

## Where Multipaz 0.103.0 and SPEC.md differ

Line numbers are in the 0.103.0 source under `multipaz/src/commonMain/kotlin/org/multipaz/`. The
named test shows each one against the stub server, unless it says "source only".

| # | What Multipaz does | SPEC.md | Source | Test |
|---|---|---|---|---|
| 1 | With no algorithm list in the metadata it makes P-256 keys, whatever the preferences say. With a list that lacks ML-DSA it fails | §1, §6 | `provisioning/openid4vci/JsonParsing.kt:53` | `CollectRefusalTest` |
| 2 | Presents a used credential again once all are used. It only counts uses, and picks the least used | §7: delete before sending, never reuse | `openid/OpenID4VP.kt:620`, `document/Document.kt:518` | `RefillTest` |
| 3 | Never refills by itself. It keeps a refresh token if the reply has one, and uses it when the app calls `openID4VCIRefreshCredentials`, only if a credential is used or within 5 days of expiry. The app chooses the time | §6 "Refills" | `provisioning/openid4vci/OpenID4VCIProvisioningClient.kt:834`, `provisioning/DocumentProvisioningSettings.kt:30` | `RefillTest` |
| 4 | Collects at most 5 credentials, whatever `batch_size` says above that | §14 | `provisioning/DocumentProvisioningSettings.kt:32` | `RefillTest` |
| 5 | Takes only the first `credential_configuration_ids` entry of an offer | §6 (one per offer, so no harm) | `provisioning/openid4vci/CredentialOffer.kt:129` | source only |
| 6 | Accepts a request without `exp` or `aud`, or with a far-off `exp`, and a link without `client_id` | §7 "The wallet must check" | `openid/OpenID4VP.kt:1301` | `WalletLeniencyTest` |
| 7 | Answers an entry that names no claim with no claim at all, and uses up a credential | §7: exactly one claim per entry | `openid/dcql/DcqlQuery.kt:502` | `WalletLeniencyTest` |
| 8 | On collecting, checks the issuer signature against the certificate inside the credential. No trust list, "current certificate", weekly dates or one-claim profile | §2, §3, §4 | `mdoc/credential/MdocCredential.kt:228` | source only |
| 9 | Answers a site whose certificate it does not know (silent consent; no trust list) | §14 | `presentment/uriSchemePresentment.kt` | every `present` test |
| 10 | Treats any `invalid_grant` with a `tx_code` as a mistyped code and asks again, without end if the app keeps answering | §6 (3 wrong attempts) | `provisioning/openid4vci/OpenID4VCIProvisioningClient.kt:808` | `CollectRefusalTest` |

### What does agree

- `credential_sets`: it answers exactly one group, the first it can satisfy, and declines with
  `access_denied` if none is complete (`FactsTest`). `PresentmentData.select` takes the first choice.
- Several facts: each is its own mdoc document in the wallet, and each gets its own entry in
  `vp_token` with its own device key.
- Custom document types such as `example.city.facts.1` are plain strings to it. Two facts of the same
  type stay apart, because it matches the claim too.
- A refill's token request has no `authorization_details`, so the credential request that follows uses
  `credential_configuration_id`, as §6 asks.
- Proofs carry `iss` and a `kid` in `jwk`, both of which §6 says to ignore. The token form also has
  `client_id`, `resource` and `redirect_uri`. With ktor's Java engine the content type arrived once.
- A server that offers no `"none"` client authentication makes it ask for wallet attestation, which
  this harness does not have (`AuthorizationConfiguration.kt:89`, source only).

## Stub server

`src/test/kotlin/bareproof/interop/stub/` is an issuer and verifier written from SPEC.md for the
tests. It checks signatures (BouncyCastle directly), `htu`, `ath`, `jti`, nonce, the transcript and
the decrypted answer itself; only CBOR coding is borrowed from Multipaz. It is **not** the .NET
server and is looser: for example it does not reject duplicate JSON names, limit attributes by user
or check weekly dates on presentation. TLS certificates in tests are ordinary P-256 ones made by
`keytool`; that is only the transport. Test classes run side by side.

# Multipaz harness

Runs the published `org.multipaz:multipaz-jvm:0.103.0` on desktop Java and exchanges ML-DSA-65 mdoc
files with the .NET code. It answers one question: do the two agree about the bytes?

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
| `issuer-signed.cbor` | `IssuerSigned` (contract section 3) |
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
- **Not the protocols.** No OpenID4VCI, OpenID4VP messages, HTTP, DPoP or signed requests. Wave 4.
- **Not phones.** Desktop Java and BouncyCastle 1.83, not Android or iOS key stores.
- **Not real Multipaz issuance.** `produce` builds the MSO and `IssuerSigned` from Multipaz's
  classes, as Multipaz's own tests do. The presentation does come from Multipaz's wallet code.

## BouncyCastle

`multipaz-jvm` does not declare BouncyCastle. It finds ML-DSA by reflection. A dependency of a
dependency brings in 1.78.1, so this project pins `bcprov-jdk18on` 1.83, the version Multipaz's
own build names.

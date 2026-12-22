# Real build plan

Goal: any approved issuer can give a user a credential, the user keeps it in a wallet app on iPhone or Android, and any site can check one fact from it without learning anything else.

This replaces the earlier plan, which used our own message format and our own client. Researched 22 December 2026. Source code we read but did not run is marked "read only".

## Decided

- Users hold credentials in a **wallet app** that works across iPhone and Android, not in an app per issuer or per site.
- **We build libraries and a specification, not an app.** Anyone can build a wallet, or add wallet features to an app they already have.
- We use **existing standards** and write a short profile of them, not a new protocol.
- **Who may issue what** is set by guidelines written during the server milestone.

- **One repo, several packages.** The name is **Bareproof**. Check trademarks before publishing.
- **Test apps are optional and come later.** Until then, automated tests play the wallet.

## Repo and packages

One repo holds the .NET libraries, specification, conformance tests and, later, the JS library. All packages share one version number.

| Package | Published to | For |
|---|---|---|
| `Bareproof.Issuer` | NuGet | Organisations giving out credentials |
| `Bareproof.Verifier` | NuGet | Websites checking proofs |
| `Bareproof.Core` | NuGet | Installed automatically with the others |
| `Bareproof.Testing` | NuGet | Developers who need a pretend wallet. Not for real wallets |
| Website library | npm | Websites |
| Wallet library | Maven and Swift Package Manager | Wallet makers |

The wallet library starts in this repo. It may need its own at release, because Swift Package Manager expects its package file at the top level.

## How it fits together

| Part | Built from | Our work |
|---|---|---|
| Issuer | .NET library, [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) | Build |
| Verifier | .NET library, [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) | Build |
| Website button | Small JS library, [Digital Credentials API](https://www.w3.org/TR/digital-credentials/) with link and QR fallback | Build |
| Wallet library | A thin layer on [Multipaz](https://github.com/openwallet-foundation/multipaz) (Apache 2.0) for iPhone and Android, enforcing our rules | Build |
| Wallet apps | Our wallet library, or the wallet specification alone | **Others build** |
| Credential format | ISO mdoc first. SD-JWT VC later if needed | Adopt |
| Signatures | ML-DSA-65, as defined in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) | Adopt |
| The rules joining these | **Our profile**, with a section each for wallets, issuers and verifiers | Write |

## What limits "universal"

**1. Nobody can use this until a wallet app supports it.** We need at least one partner to ship one before the pilot. Multipaz's own app describes itself as demonstration code, and I could not confirm that Apple or Google Wallet accept credentials from any issuer. Any test app we build later is for our own testing and is never published.

**2. iPhones restrict what a wallet can offer to websites.** Through the browser, a wallet can only offer [document types on Apple's list](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.identity-document-services.document-provider.mobile-document-types). For mdoc these are EU age proof, EU personal ID, photo ID, Japan's MyNumber card and driving licences.
- **Age checks fit.** Use the existing EU type, `eu.europa.ec.av.1`, instead of inventing one. Confirm we may use it outside the EU scheme.
- **Custom claims, such as "library member", do not.** On iPhone they must use the link and QR route.

**3. Most wallets only promise P-256 signatures.** The [main interoperability profile](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) and the EU age profile both require P-256 and not ML-DSA. Our libraries use ML-DSA by default. A site may opt in to P-256 for low-risk checks, never silently.

## What the profile must say

The standards leave these open. Each comes from an attack we tested on the prototype.

| Rule | Why |
|---|---|
| One device key per credential, issued in batches | Sites cannot match visits |
| Use each credential once, and never fall back to reuse | Other wallets may otherwise reuse them |
| Dates rounded to a published weekly value, same for everyone | Issuers cannot tag a user through an unusual date |
| No serial numbers, user IDs or per-user status entries | Each is a tracking tag |
| Only the current published issuer key for new credentials | Issuers cannot tag a user through key choice |
| The site states the claim it needs, and rejects any other | "Over 13" cannot pass as "over 18" |
| Answer bound to the site, session and request | No replay or relay |
| ML-DSA by default, P-256 only by explicit choice | No silent downgrade |

A **conformance test suite** checks these for issuers, verifiers and wallets. It is what makes "any issuer, any site" safe.

### How we know a wallet follows the rules

A site cannot see whether a wallet reuses credentials or skips consent, so a specification alone is not enough. The issuer checks before handing anything over:

1. A wallet maker runs the conformance tests and applies to be listed.
2. The wallet proves which app it is when it asks for a credential, using the wallet attestation that OpenID4VCI supports.
3. The issuer gives credentials only to listed wallets. A bad wallet is removed from the list.

This is not perfect: a hacked phone may still cheat. Who runs the list is part of the governance guidelines.

## Milestones

Each ends with an independent review, and with a check that removing any protection fails a test.

### 1. .NET issuer and verifier on open standards
- Move both libraries from the prototype's formats to OpenID4VCI, OpenID4VP and ISO mdoc with ML-DSA-65.
- Turn the prototype's client into the test wallet (`Bareproof.Testing`).
- Get one basic "over 18" credential working from end to end first, then do milestone 2 before finishing the rest.

**Done when:** the full flow passes using only the standard formats, and every prototype attack test still passes.

### 2. Check against Multipaz
- An automated test uses unmodified Multipaz code as the wallet: it collects a credential from our issuer and presents it to our verifier.
- Start with software keys on Android, then iOS. Needs a Java kit and Multipaz's build dependencies.

**Done when:** the flow works on both, or we know exactly what blocks it.
**Main risk:** Multipaz has ML-DSA mdoc tests, hardware key support and batch issuing (read only), but nobody has shown them working with our .NET code.

### 3. Write the profile
- The rules above, with exact message examples and test vectors.
- A standalone **wallet specification**, so someone can build a wallet without our code.
- First version of the conformance tests, ported from the prototype's attack tests.

**Done when:** our issuer and verifier pass, and a deliberately bad issuer, verifier and wallet each fail. Someone who did not write the specification can follow it without asking us questions.

### 4. Server side and guidelines
- ASP.NET Core packages for issuer and verifier, with rate limiting.
- Redis store for multiple servers. Issuer keys in AWS KMS or Google Cloud KMS.
- Signed list of trusted issuers, and the claims each may make.
- Signed list of approved wallets.
- **Governance guidelines:** who can join, what checks they must do before issuing, how they are removed, and who signs the list.

**Done when:** an issuer can be added and removed without changing any site's code, and replays fail across several servers.

### 5. Wallet library
- One library for iPhone and Android, built on Multipaz, that handles storage, single use, refills and answering requests.
- Hardware keys on iOS 26 or later, and on Android 17 with KeyMint 5 or later. Other phones use weaker software keys, and issuers can refuse them.
- The app supplies its own screens. The library gives it exactly what the consent screen must show: which site, which fact, who vouched for it.
- Integration guide, including the document-type permission each app maker must get from Apple.
- Automated tests on the emulator and simulator.
- Optional, but needed before the audit: a small unpublished test app, to check consent, opening the wallet from a website, and hardware keys on real phones.

**Done when:** the library passes conformance on the emulator and simulator. Before the audit, it must also pass on a real iPhone, an Android phone with hardware ML-DSA, and one without.

### 6. Websites
- JS library that uses the browser's wallet picker where possible, and otherwise a link or QR code.
- On the same phone, the answer returns to the browser session that asked, which blocks relaying. From computer to phone over a plain QR code it cannot be fully prevented, so that route is for low-risk checks only.

**Done when:** it works in Chrome, Safari and Firefox.

### 7. External audit
Covers the profile, .NET libraries, wallet library and use of BouncyCastle.

**Done when:** every high and medium finding is fixed and rechecked.

### 8. Pilot
One low-risk age check, with an issuer and a published wallet app that are not ours. That tests whether it is really universal.

**Order:** start 1, do 2 as soon as one credential works, then finish 1. Then 3. After that 4 and 5 can run in parallel. 6 needs 4. 7 and 8 come last.

## What happens to the prototype

| Keep | Replace |
|---|---|
| Security rules and attack tests | Message formats (`Wire.cs`, `Messages.cs`) |
| Single-use request store | Enrollment and presentation messages |
| Issuer trust rules and key rotation | `Bareproof.Client` as a product. It becomes `Bareproof.Testing`, and phones use the wallet library |
| ML-DSA wrapper, with the context field left empty as RFC 9964 expects | The old `zkid/v1` signing labels |

## Left out of the first release
- **Zero-knowledge proofs.** Choosing mdoc keeps this open: Longfellow already works with mdoc and is bundled with Multipaz. It needs a production-ready ML-DSA version.
- **Government IDs.** The formats now match, so this is easier later.
- **Revoking one credential.** Short expiry covers it for now.

## Biggest risks
1. **Issuer and site working together can still identify a user**, until zero-knowledge ships.
2. **We depend on Multipaz**, which is changing quickly. Pin versions and contribute fixes back.
3. **We depend on others to publish a wallet.** Find the first partner during milestone 3, not at the end.
4. **Standard encrypted responses use P-256 key exchange.** Move to a post-quantum option when wallets support one.

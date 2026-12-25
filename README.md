<div align="center">
  <img src="docs/mark.svg" alt="Bareproof mark" width="104" />
  <h1>Bareproof</h1>
  <p><strong>.NET libraries that let a person prove one fact, such as being over 18, without sharing their name, date of birth or other details.</strong></p>
  <p>
    <a href="https://github.com/magna-nz/bareproof/actions/workflows/ci.yml"><img src="https://github.com/magna-nz/bareproof/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://www.nuget.org/packages/Bareproof.Issuer.AspNetCore"><img src="https://img.shields.io/nuget/v/Bareproof.Issuer.AspNetCore?label=nuget" alt="NuGet" /></a>
    <a href="https://github.com/magna-nz/bareproof/actions/workflows/docs.yml"><img src="https://github.com/magna-nz/bareproof/actions/workflows/docs.yml/badge.svg?branch=main" alt="Docs" /></a>
    <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/.NET-10-512BD4" alt=".NET 10" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License" /></a>
  </p>
  <p>
    <a href="https://magna-nz.github.io/bareproof/standards.html"><img src="https://img.shields.io/badge/standards-ISO%20mdoc%20%C2%B7%20OpenID4VCI%20%C2%B7%20OpenID4VP-1F7A6D" alt="Standards: ISO mdoc, OpenID4VCI and OpenID4VP" /></a>
    <a href="https://magna-nz.github.io/bareproof/science.html#signatures"><img src="https://img.shields.io/badge/signatures-ML--DSA--65-3E5470" alt="Signatures: ML-DSA-65" /></a>
  </p>
  <p><a href="https://magna-nz.github.io/bareproof/">Documentation</a> · <a href="https://magna-nz.github.io/bareproof/specification.html">Specification</a> · <a href="https://datatracker.ietf.org/doc/draft-bareproof-protocol/">IETF Draft</a></p>
</div>

<br />

A verifier, such as a website or a mobile app, can confirm a fact about a person, such as being over 18, without receiving their name, date of birth or other personal details.

> **Ready for low-risk pilots.** See the [status](https://magna-nz.github.io/bareproof/status.html) and [limits](https://magna-nz.github.io/bareproof/security.html#limits).

## How it works

<div align="center">
  <a href="https://magna-nz.github.io/bareproof/how-it-works.mp4"><img src="docs/how-it-works.gif" alt="Animation of 12 steps. A bank checks its rule and sends an offer to a phone. The wallet makes keys and sends only the public ones. The bank signs a credential for each. Later a wine shop asks if the person is over 18. The owner agrees, one credential is sent and deleted, and the shop learns only that the answer is yes and which bank signed it." width="820" /></a>
  <p><a href="https://magna-nz.github.io/bareproof/how-it-works.html">What happens in each step, and the algorithms used</a></p>
</div>

1. An **issuer** that already knows the person, such as a bank, gives one-time credentials to the client, called the **wallet**, over OpenID4VCI.
2. A **verifier**, such as a website or a mobile app, asks a yes/no question over OpenID4VP.
3. The **wallet** asks its owner, then sends a signed "yes" straight to the verifier.

**The wallet doesn't have to be a separate wallet app.** An issuer can build it into an app its customers already have, such as a bank's app. It can also be a third-party wallet app that supports ISO mdoc credentials with ML-DSA-65 signatures. Either kind can use an open-source library such as [Multipaz](https://github.com/openwallet-foundation/multipaz). See [the wallet guide](https://magna-nz.github.io/bareproof/add-to-apps.html#wallet).

**On phones,** it has been tested on one Android phone, with a [test app](interop/multipaz-android/README.md) built on Multipaz. iPhones have not been tested yet. A wallet should keep its keys in the phone's secure hardware, but many Android phones can't do that with ML-DSA yet. Bareproof still works on them, with keys in software. With Multipaz, an iPhone needs iOS 26 or later. See [where the keys are kept](https://magna-nz.github.io/bareproof/wallets.html#keys).

## Specification

Issuers, wallets and verifiers must all follow the [Bareproof Protocol Specification](https://magna-nz.github.io/bareproof/specification.html), so that they work together and keep people private. It can be implemented in any language. These .NET libraries are one implementation.

The [one-page summary](https://magna-nz.github.io/bareproof/specification-summary.html) covers the main rules. The specification is also posted as an [IETF Internet-Draft](https://datatracker.ietf.org/doc/draft-bareproof-protocol/). It is a draft, not a recognised standard, and the IETF has not endorsed it. Each role has its own requirements: [issuers](https://magna-nz.github.io/bareproof/specification.html#issuer-requirements), [wallets](https://magna-nz.github.io/bareproof/specification.html#wallet-requirements) and [verifiers](https://magna-nz.github.io/bareproof/specification.html#verifier-requirements).

## How it is secure

Each proof has two digital signatures. The issuer's signature shows that the fact came from an issuer the verifier trusts. The wallet's signature ties the proof to one request from one verifier, so a copied proof is useless anywhere else.

Both use ML-DSA-65, a NIST standard designed to resist quantum computers. Its security rests on lattice problems, which have no known efficient solution on an ordinary or a quantum computer.

Each credential has its own key, and the wallet uses it once, so verifiers can't link two visits by comparing proofs. A verifier can't detect a dishonest wallet that reuses or shares one: see the [limits](https://magna-nz.github.io/bareproof/security.html#limits). This is not a zero-knowledge proof: an issuer and a verifier that work together could still identify someone. [Read the science](https://magna-nz.github.io/bareproof/science.html)

## Built on open standards

| Part | Standard |
|---|---|
| Credential format | [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html) (mdoc), also used for mobile driving licences |
| Collecting credentials | [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) |
| Presenting proofs | [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) |
| Signatures | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA-65), designed to resist quantum computers |

[Every standard, and what is supported](https://magna-nz.github.io/bareproof/standards.html)

## Install

The packages are on [NuGet](https://www.nuget.org/packages?q=bareproof).

```bash
dotnet add package Bareproof.Issuer.AspNetCore
```

For an app that gives credentials to its users.

```bash
dotnet add package Bareproof.Verifier.AspNetCore
```

For an app that asks for a fact and checks the answer.

## Issuer

An issuer must meet the [issuer requirements](https://magna-nz.github.io/bareproof/specification.html#issuer-requirements). The library handles the messages, dates and signatures. See [what issuers publish](https://magna-nz.github.io/bareproof/publish.html).

Set it up:

```csharp
builder.Services.AddBareproofIssuer<UserRecords>("https://id.example", issuer =>
{
    issuer.Facts.Add(Fact.AgeAtLeast(18));
    if (builder.Environment.IsDevelopment())
    {
        issuer.UseDevelopmentDefaults();
    }
});

var app = builder.Build();
app.MapBareproofIssuer().RequireRateLimiting("wallets");
```

`UserRecords` is your class that looks up a user, and `wallets` is your rate limit policy. `MapBareproofIssuer` adds the addresses that the client calls to collect its credentials.

Then offer the credentials to a signed-in user:

```csharp
app.MapPost("/offer", async (ClaimsPrincipal user, OpenIdIssuer issuer) =>
{
    var userId = user.FindFirstValue(ClaimTypes.NameIdentifier)!;
    var offer = await issuer.CreateOfferAsync(userId, "age_over_18");
    if (offer is null)
    {
        return Results.NotFound();
    }
    return Results.Ok(new { offer.Link, offer.TransactionCode });
}).RequireAuthorization();
```

The link holds a one-time code, not the credentials. The client opens it, swaps the code for a token, and sends a new public key for each credential. The library checks the rule again, signs the credentials, and returns them in the reply over HTTPS. [Full steps](https://magna-nz.github.io/bareproof/add-to-apps.html#issuer-app)

## Verifier

A verifier must meet the [verifier requirements](https://magna-nz.github.io/bareproof/specification.html#verifier-requirements). The library makes the checks.

Set it up, and add a check:

```csharp
builder.Services.AddBareproofVerifier("https://shop.example", verifier =>
{
    verifier.Trust("ExampleBank", MdocClaim.AgeOver18);
    if (builder.Environment.IsDevelopment())
    {
        verifier.UseDevelopmentDefaults();
    }
});

var app = builder.Build();
app.MapBareproofVerifier().RequireRateLimiting("visitors");

app.MapBareproofCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
{
    if (!result.IsValid)
    {
        return Results.Redirect("/sorry");
    }
    return Results.Redirect("/wine");
}).RequireRateLimiting("visitors");
```

`ExampleBank` is the issuer's public text, in your settings. The client sends its answer to an address that `MapBareproofVerifier` adds. The library checks the signatures, and then your code runs with the result.

Add a button to your page:

```html
<form method="post" action="/age-check"><button>Prove I'm over 18</button></form>
```

It opens the wallet on the same device, and brings the visitor back afterwards. This is for a website. For a mobile app, see [the verifier guide](https://magna-nz.github.io/bareproof/verifier.html). [Full steps](https://magna-nz.github.io/bareproof/add-to-apps.html#verifier-app)

## Add a rule

A rule must follow the [naming and versioning requirements](https://magna-nz.github.io/bareproof/specification.html#facts).

```csharp
var loyalCustomer = Fact.Define("loyal_customer", version: 1, docType: "example.bank.facts.1", name: "Loyal customer",
    Rule.All(
        Rule.OnOrBefore("joined", new DateOnly(2024, 12, 31)),
        Rule.IsTrue("is_active")));

issuer.Facts.Add(loyalCustomer);
```

The issuer checks this rule against its own records. The verifier learns only that the answer is yes, not when the person joined. [Create your first rule](https://magna-nz.github.io/bareproof/first-rule.html)

## More

[Contributing](CONTRIBUTING.md) · [Specification](https://magna-nz.github.io/bareproof/specification.html) · [.NET design](SPEC.md) · [Status](STATUS.md) · [Report a security problem](SECURITY.md) · [MIT licence](LICENSE)

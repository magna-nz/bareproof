# Bareproof

[![ci](https://github.com/magna-nz/bareproof/actions/workflows/ci.yml/badge.svg)](https://github.com/magna-nz/bareproof/actions/workflows/ci.yml)

**[Read the documentation](https://magna-nz.github.io/bareproof/)**

.NET libraries for age and attribute verification with minimal data disclosure, built on ISO and OpenID standards. A website can confirm a fact about a person, such as being over 18, without receiving their name, date of birth or other personal details.

> **Not ready for real identities.** No outside security expert has reviewed the libraries, and they have not been used on real phones. See the [status](https://magna-nz.github.io/bareproof/status.html) and [limits](https://magna-nz.github.io/bareproof/security.html#limits).

## How it works

![The issuer gives the wallet a batch of credentials. The website asks, and the wallet answers yes. The issuer is never told where a proof is used.](docs/overview-diagram.svg)

1. An **issuer** that already knows the person, such as a bank, gives one-time credentials to the client. This is either the issuer's own app, or a third-party wallet app that supports ISO mdoc credentials with ML-DSA-65 signatures. Both collect them over OpenID4VCI.
2. A **website** asks a yes/no question over OpenID4VP.
3. The client, called the **wallet**, asks its owner, then sends a signed "yes" straight to the website.

## Built on open standards

| Part | Standard |
|---|---|
| Credential format | [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html) (mdoc), also used for mobile driving licences |
| Collecting credentials | [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) |
| Presenting proofs | [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) |
| Signatures | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA-65), designed to resist quantum computers |

[Every standard, and what is supported](https://magna-nz.github.io/bareproof/standards.html)

## Install

The packages are not on NuGet yet. Until the first release, [build them yourself](https://magna-nz.github.io/bareproof/install.html#from-source).

For an issuer:

```bash
dotnet add package Bareproof.Issuer.AspNetCore --prerelease
```

For a website:

```bash
dotnet add package Bareproof.Verifier.AspNetCore --prerelease
```

## Add it to an issuer

```csharp
builder.Services.AddBareproofIssuer<UserRecords>("https://id.example", issuer =>
{
    issuer.Facts.Add(Fact.AgeAtLeast(18));
    if (builder.Environment.IsDevelopment()) issuer.UseDevelopmentDefaults();
});

var app = builder.Build();
app.MapBareproofIssuer().RequireRateLimiting("wallets");
```

`UserRecords` is your class that looks up a user, and `wallets` is your rate limit policy. [Full steps](https://magna-nz.github.io/bareproof/add-to-apps.html#issuer-app)

## Add it to a website

```csharp
builder.Services.AddBareproofVerifier("https://shop.example", site =>
{
    site.Trust("ExampleBank", MdocClaim.AgeOver18);
    if (builder.Environment.IsDevelopment()) site.UseDevelopmentDefaults();
});

var app = builder.Build();
app.MapBareproofVerifier().RequireRateLimiting("visitors");

app.MapBareproofCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
    Results.Redirect(result.IsValid ? "/wine" : "/sorry")).RequireRateLimiting("visitors");
```

```html
<form method="post" action="/age-check"><button>Prove I'm over 18</button></form>
```

`ExampleBank` is the issuer's public text, in your settings. [Full steps](https://magna-nz.github.io/bareproof/add-to-apps.html#website-app)

## Add a rule

```csharp
var loyalCustomer = Fact.Define("loyal_customer", version: 1, docType: "example.bank.facts.1", name: "Loyal customer",
    Rule.All(
        Rule.OnOrBefore("joined", new DateOnly(2024, 12, 31)),
        Rule.IsTrue("is_active")));

issuer.Facts.Add(loyalCustomer);
```

[Create your first rule](https://magna-nz.github.io/bareproof/first-rule.html)

## More

[Contributing](CONTRIBUTING.md) · [Specification](SPEC.md) · [Status](STATUS.md) · [Report a security problem](SECURITY.md) · [MIT licence](LICENSE)

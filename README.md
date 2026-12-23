# Bareproof

[![ci](https://github.com/magna-nz/bareproof/actions/workflows/ci.yml/badge.svg)](https://github.com/magna-nz/bareproof/actions/workflows/ci.yml)
[![docs](https://github.com/magna-nz/bareproof/actions/workflows/docs.yml/badge.svg)](https://magna-nz.github.io/bareproof/)

.NET libraries for age and attribute verification with minimal data disclosure. A website can confirm a fact about a person, such as being over 18, without receiving their name, date of birth or other personal details.

> **Not ready for real identities.** The libraries are built and tested, but no outside security expert has reviewed them, and they have not been used on real phones. [STATUS.md](STATUS.md) lists what works today.

## How it works

1. An **issuer** that already knows the person, such as a bank, gives their phone wallet a batch of one-time credentials.
2. A **website** asks a yes/no question.
3. The **wallet** asks its owner, then sends a signed "yes".

The website learns only that answer. The issuer isn't told where it was used. Each credential is used once, so two visits can't be linked.

It uses open standards (ISO mdoc, OpenID4VCI and OpenID4VP) with ML-DSA-65 signatures, which are designed to resist quantum computers. Bareproof is not an app: it works with wallets that support the same standards. It doesn't use zero-knowledge proofs, so an issuer and a website working together could still identify someone: see [the comparison](https://magna-nz.github.io/bareproof/science.html#zero-knowledge). See [all the limits](https://magna-nz.github.io/bareproof/#limits).

## Check a fact on your website

```csharp
builder.Services.AddSingleton<ITransactionStore>(store); // See "Storage" below.
builder.Services.AddBareproofVerifier("https://shop.example", site =>
    site.Trust("ExampleBank", MdocClaim.AgeOver18));

var app = builder.Build();
app.MapBareproofVerifier().RequireRateLimiting("visitors");

app.MapBareproofCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
{
    if (!result.IsValid) return Results.Redirect("/sorry");
    // Remember it in your own session, then:
    return Results.Redirect("/wine");
}).RequireRateLimiting("visitors");
```

And one button on your page:

```html
<form method="post" action="/age-check"><button>Prove I'm over 18</button></form>
```

That is the whole check, for a visitor whose wallet is on the same device. The rate limits are your own ASP.NET Core policies. If your page has a Content-Security-Policy with `form-action`, allow `'self' openid4vp:`.

## Issue facts about your users

```csharp
builder.Services.AddSingleton<ITransactionStore>(store);
builder.Services.AddBareproofIssuer<UserRecords>("https://id.example", issuer =>
    issuer.Facts.Add(Fact.AgeAtLeast(18)));

var app = builder.Build();
app.MapBareproofIssuer().RequireRateLimiting("wallets");
```

`UserRecords` is your class that looks up a user:

```csharp
public sealed class UserRecords(MyDatabase database) : IAttributeSource
{
    public async Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
    {
        var user = await database.FindUserAsync(userId, ct);
        return user is null ? null : new UserAttributes().Set("birth_date", user.BirthDate);
    }
}
```

[The docs](https://magna-nz.github.io/bareproof/#issuer) show how to offer someone their credentials.

## Write your own rules

A rule can state any yes/no fact that you can calculate from your own records:

```csharp
var canDrive = Fact.Define("can_drive", version: 1, docType: "example.city.facts.1", name: "Allowed to drive",
    Rule.All(
        Rule.OneOf("licence_class", "car", "truck"),
        Rule.StillValid("licence_ends"),
        Rule.Not(Rule.IsTrue("is_suspended"))));
```

Missing data is never a yes. [More examples](https://magna-nz.github.io/bareproof/#rule-examples) cover age ranges, discounts, loyalty points, rules in a file, and facts you calculate yourself.

## Settings

Keys come from .NET configuration, so they can live in any cloud's secret store, in Kubernetes, in environment variables or in a file. If one is missing or wrong, the app doesn't start, and the error names it.

| Setting | Secret? | What it is |
|---|---|---|
| `Bareproof:Site:Key` | **Yes** | The website's signing key |
| `Bareproof:Site:Certificate` | No | Made with the key |
| `Bareproof:Site:Issuers:ExampleBank` | No, but nobody else may change it | Text the issuer gives you, from `(await issuer.GetDescriptionAsync()).ToText()` |
| `Bareproof:Issuer:Key` | **Yes** | The issuer's signing key |
| `Bareproof:Issuer:Certificate` | No | Made with the key |
| `Bareproof:Issuer:NonceKey` | **Yes** | 32 random bytes in base64, such as from `openssl rand -base64 32` |

Make a key and its certificate once, on a trusted computer:

```csharp
Console.WriteLine(await NewKey.ForSiteAsync("shop.example"));
Console.WriteLine(await NewKey.ForIssuerAsync("Example Bank"));
```

Certificates last a year. An issuer should replace its own at least 3 weeks before it ends, or the app stops starting. If one app is both issuer and website, that includes the website.

**While developing,** you can skip the settings and the storage. This refuses to run anywhere else:

```csharp
if (builder.Environment.IsDevelopment()) site.UseDevelopmentDefaults();
```

**Storage:** `new RedisTransactionStore(redis)` if you have more than one server, or `new InMemoryTransactionStore()` for only one.

## Packages

| Package | For | State |
|---|---|---|
| `Bareproof.Core` | Shared formats, signatures, custom rules, keys and trust lists | Built and tested |
| `Bareproof.Issuer` | Organisations that know their users | Built and tested |
| `Bareproof.Issuer.AspNetCore` | Running an issuer in ASP.NET Core | Built and tested |
| `Bareproof.Verifier` | Websites that need a yes or no | Built and tested |
| `Bareproof.Verifier.AspNetCore` | Checking proofs in ASP.NET Core | Built and tested |
| `Bareproof.Aws` | Signing keys that never leave AWS KMS | Built, reviewed by an AI reviewer, and tested against a stand-in, not a real AWS account |
| `Bareproof.Redis` | Shared storage for more than one server, in Redis or Valkey | Built and tested |
| `Bareproof.Testing` | A pretend wallet for your tests | Built and tested |

None are on NuGet yet. Always use the same version of all of them.

## Try it

The sample runs an issuer, a shop and a pretend wallet on your computer, over HTTPS:

```bash
dotnet run --project samples/Over18
```

To start your own, copy one of these:

| Sample | What it is |
|---|---|
| [samples/Issuer](samples/Issuer/Program.cs) | A bank that gives its customers proof that they are over 18 |
| [samples/Website](samples/Website/Program.cs) | A shop with a page only adults may see |
| [samples/Website.Tests](samples/Website.Tests/WineShopTests.cs) | Tests of both, with a pretend wallet |

They run as two separate apps. Start the bank, then give its public text to the shop in a second terminal:

```bash
dotnet run --project samples/Issuer
```

```bash
Bareproof__Site__Issuers__ExampleBank=$(curl -sk https://localhost:7001/for-websites) dotnet run --project samples/Website
```

The bank makes a new key each time it starts, so start the shop again too. Phone wallets can't reach `localhost`, so use the tests to see a whole check. `-k` skips the certificate check: use it only with `localhost`.

## Build and test

Needs the .NET 10 SDK.

```bash
dotnet test --solution Bareproof.slnx
```

The Redis tests are skipped unless `BAREPROOF_REDIS` holds the address of an empty Redis, such as `localhost:6379`.

The issuer and site libraries are also tested with [Multipaz](https://github.com/openwallet-foundation/multipaz), an open-source wallet library, over HTTPS. That needs Java 21 and Gradle 8.14: see [interop/multipaz](interop/multipaz/README.md).

## Contributing

Every change to `main` goes through a pull request. It needs approval from the [code owner](.github/CODEOWNERS), and the `passed` check, which means that these jobs passed:

- all .NET tests on Linux and Windows
- the Redis tests on Redis 6.2, 7.4 and 8.2, Valkey 8.1 and a Redis cluster
- the Multipaz wallet tests
- the docs, the types and examples in SPEC.md, and a new project that uses only the packages

The tests also run on macOS. That isn't required, because GitHub can take hours to find a free machine.

## Releasing

1. Merge a pull request that sets `<Version>` in [Directory.Build.props](Directory.Build.props).
2. Tag that commit on `main` with the same version, and push the tag:

```bash
git tag v0.1.0-preview.1 origin/main
```

```bash
git push origin v0.1.0-preview.1
```

GitHub then runs all the tests again, publishes every package to NuGet, and creates a GitHub release. It stops if the tag isn't on `main` or doesn't match the version. A version on NuGet can be hidden, but never replaced.

## Read more

- [Documentation](https://magna-nz.github.io/bareproof/)
- [The science](https://magna-nz.github.io/bareproof/science.html): how it works underneath, and what it depends on
- [SPEC.md](SPEC.md): exact messages, checks and public types
- [STATUS.md](STATUS.md): what is built and tested
- [PLAN.md](PLAN.md): where it is going
- [SECURITY.md](SECURITY.md): how to report a security problem privately

## Licence

[MIT](LICENSE)

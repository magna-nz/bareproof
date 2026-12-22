# Bareproof

[![ci](https://github.com/magna-nz/bareproof/actions/workflows/ci.yml/badge.svg)](https://github.com/magna-nz/bareproof/actions/workflows/ci.yml)
[![docs](https://github.com/magna-nz/bareproof/actions/workflows/docs.yml/badge.svg)](https://magna-nz.github.io/bareproof/)

.NET libraries that let someone prove one fact, such as being over 18, without telling a website anything else about them.

> **Not ready for real identities.** The libraries are built and tested, but no outside security expert has reviewed them, and they have not been used on real phones. [STATUS.md](STATUS.md) lists what works today.

## How it works

1. An **issuer** that already knows the person, such as a bank, gives their phone wallet a batch of one-time credentials.
2. A **website** asks a yes/no question.
3. The **wallet** asks its owner, then sends a signed "yes".

The website learns only that answer. The issuer isn't told where it was used. Each credential is used once, so two visits can't be linked.

It uses open standards (ISO mdoc, OpenID4VCI and OpenID4VP) with ML-DSA-65 signatures, which are designed to resist quantum computers. Bareproof is not an app: it works with wallets that support the same standards. It doesn't use zero-knowledge proofs, so an issuer and a website working together could still identify someone. See [all the limits](https://magna-nz.github.io/bareproof/#limits).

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

## Build and test

Needs the .NET 10 SDK.

```bash
dotnet test --solution Bareproof.slnx
```

The Redis tests are skipped unless `BAREPROOF_REDIS` holds the address of an empty Redis, such as `localhost:6379`.

The issuer and site libraries are also tested with [Multipaz](https://github.com/openwallet-foundation/multipaz), an open-source wallet library, over HTTPS. That needs Java 21 and Gradle 8.14: see [interop/multipaz](interop/multipaz/README.md).

## Read more

- [Documentation](https://magna-nz.github.io/bareproof/)
- [SPEC.md](SPEC.md): exact messages, checks and public types
- [STATUS.md](STATUS.md): what is built and tested
- [PLAN.md](PLAN.md): where it is going
- [SECURITY.md](SECURITY.md): how to report a security problem privately

## Licence

[MIT](LICENSE)

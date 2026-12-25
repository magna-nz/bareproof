# Bareproof

.NET libraries for age and attribute verification with minimal data disclosure, built on ISO and OpenID standards.

A verifier, such as a website or a mobile app, can confirm a fact about a person, such as being over 18, without receiving their name, date of birth or other personal details.

[Documentation](https://magna-nz.github.io/bareproof/) · [Specification](https://magna-nz.github.io/bareproof/specification.html) · [Source](https://github.com/magna-nz/bareproof)

**Ready for low-risk pilots.** No outside security expert has reviewed the libraries, and they have been tried on only one real phone, with a test app. Read the [status](https://magna-nz.github.io/bareproof/status.html) and [limits](https://magna-nz.github.io/bareproof/security.html#limits) first.

## Packages

| Package | Use it for |
|---|---|
| `Bareproof.Issuer.AspNetCore` | An ASP.NET Core app that gives credentials to its users |
| `Bareproof.Verifier.AspNetCore` | An ASP.NET Core app that asks for a fact and checks the answer |
| `Bareproof.Redis` | Shared storage, when an app runs on more than one server |
| `Bareproof.Aws` | Signing keys that never leave AWS KMS. Optional |
| `Bareproof.Testing` | Testing an issuer or a verifier with a pretend wallet |
| `Bareproof.Issuer`, `Bareproof.Verifier`, `Bareproof.Core` | Installed by the packages above. Use the first two directly to host them without ASP.NET Core |

They need .NET 10. Use the same version of every Bareproof package.

## Get started

- [Installing Bareproof](https://magna-nz.github.io/bareproof/install.html)
- [Adding an issuer or a verifier to an app](https://magna-nz.github.io/bareproof/add-to-apps.html)
- [Creating your first rule](https://magna-nz.github.io/bareproof/first-rule.html)

## Security

Report a problem privately through the [security policy](https://github.com/magna-nz/bareproof/security/policy). Released under the MIT licence.

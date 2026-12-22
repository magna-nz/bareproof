# Status

What is built and tested. [SPEC.md](SPEC.md) says how it works, [PLAN.md](PLAN.md) says where it is going.

**Not ready for real identities yet.** The production parts below are still being built, and nobody outside the project has reviewed the security.

| Piece | State | Evidence |
|---|---|---|
| Specification | Written | C# types compile, JSON examples parse |
| Multipaz test harness | Done | 45 tests pass, running the published Multipaz 0.103.0 on desktop Java |
| Core: credentials, signatures, certificates, JSON | Done | 445 tests, checked against OpenSSL, RFC 9964 and Multipaz |
| Same bytes in .NET and Multipaz | Done | Each side reads and verifies the other's credentials and proofs (files, not yet over HTTP) |
| Rules | In progress | |
| Answer encryption, trust lists, secret sources | In progress | |
| Issuer (OpenID4VCI) | Not started | |
| Verifier (OpenID4VP) | Not started | |
| Test wallet | Not started | |
| Web hosting (ASP.NET Core) | Not started | |
| Redis storage, Azure Key Vault, AWS keys | Not started | |
| Approved-wallet check | Not started | |
| Attack tests | Not started | |
| Independent review | Not started | |
| Docs site and automated tests on GitHub | Done | Published on every change. Tests run on Linux, Windows and macOS |
| Android and iPhone runs | Not started | |

The older prototype still works and passes its 78 tests. It uses its own message format and will be removed once the standard version replaces it.

## Log
- **2026-12-22:** Waves 1 and 2 started. Multipaz makes and accepts our ML-DSA-65 credentials on desktop Java. Overnight work began on rules and production features.
- **2026-12-22:** Core merged. The published Multipaz accepts a credential and proof made by our .NET code, and refuses a copy with one bit changed.

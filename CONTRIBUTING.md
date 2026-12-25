# Contributing

Every change to `main` goes through a pull request. It needs approval from the [code owner](.github/CODEOWNERS), and the `passed` check, which means that these jobs passed:

- all .NET tests on Linux and Windows
- the Redis tests on Redis 6.2, 7.4 and 8.2, Valkey 8.1 and a Redis cluster
- the Multipaz wallet tests
- the docs, the types and examples in SPEC.md, and a new project that uses only the packages

The tests also run on macOS. That isn't required, because GitHub can take hours to find a free machine.

## Build and test

Needs the .NET 10 SDK.

```bash
dotnet test --solution Bareproof.slnx
```

The Redis tests are skipped unless `BAREPROOF_REDIS` holds the address of an empty Redis, such as `localhost:6379`.

The issuer and site libraries are also tested with [Multipaz](https://github.com/openwallet-foundation/multipaz), an open-source wallet library, over HTTPS. That needs Java 21 and Gradle 8.14: see [interop/multipaz](interop/multipaz/README.md). The same checks can run on an Android phone: see [interop/multipaz-android](interop/multipaz-android/README.md). A test behind a real nginx needs Docker: see [interop/nginx](interop/nginx/README.md).

## The Internet-Draft

[ietf/draft-bareproof-protocol-01.xml](ietf/draft-bareproof-protocol-01.xml) holds the text of the [specification](docs/specification.html) in the IETF's format. Change both together. Version 00 is [posted](https://datatracker.ietf.org/doc/draft-bareproof-protocol/), so its files must not change. Version 01 is being written and has not been posted. [QUESTIONS.md](QUESTIONS.md) tracks what must be settled first. Set its `date` to the day it is posted. After that, for the next version, copy the XML file to the next number, change its `docName`, `seriesInfo` and `date`, and edit that. A draft expires after 185 days without a new version. Make the text copy with [xml2rfc](https://pypi.org/project/xml2rfc/):

```bash
xml2rfc --text ietf/draft-bareproof-protocol-01.xml
```

## Releasing

Before the first release, the NuGet account's owner adds a [Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing) policy on nuget.org. No API key is stored in GitHub.

| Field | Value |
|---|---|
| Package owner | `magnanz` |
| Repository owner | `magna-nz` |
| Repository | `bareproof` |
| Workflow file | `release.yml` |
| Environment | `nuget` |
| Scopes, if asked | New packages and new versions, matching `Bareproof.*` |

For each release:

1. Merge a pull request that sets `<Version>` in [Directory.Build.props](Directory.Build.props).
2. Tag that commit on `main` with the same version, and push the tag:

```bash
git tag v0.4.3 origin/main
```

```bash
git push origin v0.4.3
```

GitHub then runs all the tests again, publishes every package to NuGet, and creates a GitHub release. It stops if the tag isn't on `main` or doesn't match the version. A version on NuGet can be hidden, but never replaced. If publishing fails part way, run the failed jobs again: packages that are already there are skipped.

Every package shows [src/nuget/README.md](src/nuget/README.md) on nuget.org, so keep it in step with the main README.

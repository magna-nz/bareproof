# Waves of work

Covers milestones 1 and 2 of [PLAN.md](PLAN.md): the .NET libraries on open standards, checked against Multipaz.
Each wave needs the owner's approval before it starts. Parallel pieces run in their own session, on their own branch.

## Wave 1: Agree the contract
Nothing can safely run in parallel until the message formats are fixed.

| Piece | Runs as | Model | Owns |
|---|---|---|---|
| What Multipaz expects when collecting a credential | Read-only researcher | sonnet-5.6 | Nothing |
| What Multipaz expects when presenting one | Read-only researcher | sonnet-5.6 | Nothing |
| Read the official standards, write the contract, create empty projects | Main session | opus-5.6 | `SPEC.md`, `Bareproof.slnx`, new project files |

The contract fixes exact messages, algorithms, public method signatures, error names and file ownership.
**Done when:** the contract answers every question the wave 2 and 3 briefs raise, and the empty projects build.

## Wave 2: Foundations (2 sessions)

| Piece | Runs as | Model | Owns |
|---|---|---|---|
| Core: ISO mdoc, ML-DSA with an empty context, certificates, strict JSON and JWTs, transaction store | Session | opus-5.6 | New folders `Crypto/`, `Mdoc/`, `Jose/` and `Stores/` in `src/Bareproof.Core/`, and `tests/Bareproof.Core.Tests/` |
| Multipaz test harness on desktop Java, no emulator | Session | sonnet-5.6 | `interop/multipaz/` |

**Done when:** Core reads an ML-DSA mdoc made by Multipaz, and Multipaz reads one made by Core.

## Wave 3: Issuer, verifier and test wallet (3 sessions)

| Piece | Runs as | Model | Owns |
|---|---|---|---|
| Issuer, OpenID4VCI with batches | Session | opus-5.6 | `src/Bareproof.Issuer/OpenId/`, `tests/Bareproof.Issuer.Tests/` |
| Verifier, OpenID4VP | Session | opus-5.6 | `src/Bareproof.Verifier/OpenId/`, `tests/Bareproof.Verifier.Tests/` |
| Test wallet, both protocols | Session | sonnet-5.6 | `src/Bareproof.Testing/`, `tests/Bareproof.Testing.Tests/` |

They build against the contract and merged Core, not against each other. The prototype stays untouched and passing.
**Done when:** each passes its own tests.

## Wave 4: Join up (main session only)
- Merge the branches. Get "over 18" working from issuer to test wallet to verifier.
- Swap the test wallet for Multipaz, on desktop Java. This is milestone 2's main check.
- Fix the contract where the two disagree. Not parallel: a mismatch can be in any of the pieces.

**Done when:** both wallets complete the flow, or we know exactly what blocks Multipaz.

## Wave 5: Harden (2 sessions)

| Piece | Runs as | Model | Owns |
|---|---|---|---|
| Port every prototype attack test, and add new attacks on the standard formats | Session | opus-5.6 | `tests/Bareproof.Attacks/` |
| NuGet packaging, README, sample, automated build file | Session | sonnet-5.6 | `samples/`, `README.md`, package settings, `.github/` |

The attack session reports library bugs. The main session fixes them.
**Done when:** every prototype attack has a passing equivalent, and a fresh project can use the packages.

## Wave 6: Independent review

| Piece | Runs as | Model |
|---|---|---|
| Review formats and cryptography | Verifier agent | opus-5.6 |
| Review protocols, replay and tracking | Verifier agent | opus-5.6 |
| Remove each protection in turn and confirm a test fails | Main session | opus-5.6 |

Then the main session removes the old prototype formats. Milestone 2's Android and iOS runs follow, on the emulator and simulator.

## Tests every session must write
- **Normal use:** every public method, and every limit at, just below and just above its boundary.
- **Rejection:** one test for every reason something can be refused, checking the exact reason.
- **Damaged input:** every truncation, a changed bit in every field, extra bytes, duplicates, wrong types, and random data.
- **Outside evidence:** examples from the standards, OpenSSL or Multipaz. Our code agreeing with itself is not enough.
- **Security rules:** one test for each rule in PLAN.md that the piece enforces, with a normal case beside it to show the test works.
- **Many at once:** parallel requests, wherever something may be used only once.
- **Proof the tests work:** break each protection on purpose, confirm a test fails, restore it, and list the results.

No skipped tests. A session reports exact pass and fail counts, and anything it could not test.

## Rules for every session
- Read PLAN.md, WAVES.md and SPEC.md first.
- Edit only the files you own. If the contract is wrong, stop and report it instead of changing it.
- **Docs:** `README.md`, the site in `docs/`, `SPEC.md` and `STATUS.md` must match the code after every merge. Report anything your change makes out of date. The main session updates them in the same push.
- Commit to your own branch. Never push, merge or change another branch.
- Never write your own cryptographic primitives. Use BouncyCastle through the contract's `MlDsa` class. Do not edit the prototype's `MlDsa65`.
- Ask before downloading anything that is not listed below.

## Downloads (only the first is approved)

| What | Source | Size | Needed for |
|---|---|---|---|
| System.Formats.Cbor 10.0.16 | nuget.org | About 0.3 MB (size of 10.0.0) | Wave 1 |
| Java kit, Temurin 21.0.13.1+2 | Adoptium's GitHub releases | 200 MB | Wave 2 |
| Gradle 8.14.9 | services.gradle.org | 137 MB | Wave 2 |
| multipaz-jvm 0.103.0 | Maven Central | 6.7 MB, plus its dependencies (size not measured) | Wave 2 |
| Single Multipaz source files at tag 0.103.0, to read only | GitHub | Under 5 MB in total | Wave 2 |

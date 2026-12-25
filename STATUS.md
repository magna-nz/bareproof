# Status

What is built and tested. [SPEC.md](SPEC.md) says how it works, [PLAN.md](PLAN.md) says where it is going.

**Ready for low-risk pilots.** The libraries are built, but no outside security expert has reviewed them, and they have not been used on real phones.

| Piece | State | Evidence |
|---|---|---|
| [Protocol specification](https://magna-nz.github.io/bareproof/specification.html) | Draft 1 | Written from SPEC.md and the code. No outside security expert has reviewed it, and nobody outside has implemented it |
| [Internet-Draft](https://datatracker.ietf.org/doc/draft-bareproof-protocol/) of the specification | Version 00 posted on 2026-12-24. It has no formal standing in the IETF. It expires on 2027-06-27 unless it is updated | [Feedback was requested](https://github.com/openwallet-foundation/multipaz/discussions/2394) on 2026-12-24. Same text in the IETF's format. The IETF's own tool, xml2rfc 3.35.0, gives no errors or warnings. The posted file is identical to [ours](ietf/draft-bareproof-protocol-00.xml) |
| Draft 2 of the specification: a lifetime for each fact | Text drafted, not posted to the IETF. Not built | In the [specification](https://magna-nz.github.io/bareproof/specification.html#weekly-dates) and [ietf/draft-bareproof-protocol-01.xml](ietf/draft-bareproof-protocol-01.xml). [SPEC.md](SPEC.md) lists the code that must change, and [QUESTIONS.md](QUESTIONS.md) the questions to settle first |
| .NET design (SPEC.md) | Written | C# types compile, JSON examples parse |
| Multipaz test harness | Done | 118 tests pass, running the published Multipaz 0.103.0 on desktop Java. Collects and proves over HTTPS against stand-in servers. Includes an example that deletes each credential before its answer is sent. 5 parts of it broken on purpose: all caught |
| Core: credentials, signatures, certificates, JSON | Done | 1,032 tests with the next three rows and secrets, checked against OpenSSL, RFC 9964 and Multipaz |
| Same bytes in .NET and Multipaz | Done | Each side reads and verifies the other's credentials and proofs (files, not yet over HTTP) |
| Custom rules | Done | 246 tests, 20,000 random rules compared with a separate simple model |
| Answer encryption, trust lists, secret sources | Done | 263 new tests. Encryption checked against Node and RFC 7518 |
| Issuer (OpenID4VCI) | Done | 277 tests. 67 protections broken on purpose: 64 caught, and the other 3 are covered by a second check or give an attacker nothing |
| Verifier (OpenID4VP) | Done | 189 tests. 55 protections broken on purpose: 54 caught, and the other is covered by a second check |
| Test wallet | Done | 172 tests against the real issuer and verifier libraries, in memory. 57 checks broken on purpose: all caught but 3, which are repeated by another check or cannot be reached |
| Issuer, wallet and site together | Done in .NET | Over 18, several facts, refills, stops and 20 requests at once. See the next row for a real wallet |
| Published Multipaz wallet with our own servers | Done | 17 checks over HTTPS on desktop Java: collecting, proving on the same and another device, refills, custom facts, several facts, and refusals |
| Web hosting (ASP.NET Core) | Done | 106 tests on a real HTTPS server. 19 protections broken on purpose: all caught but one, which a second check covers |
| Short setup: keys from settings, a one-button check, development defaults | Done | Part of the 106 tests above. The return page also worked in a real browser, with a pretend wallet. An AI reviewer found no way to forge a proof, but found 3 medium and 11 low problems, and 19 of its 51 deliberate breaks were not caught. All 14 are fixed, and the breaks that mattered now have tests. A second AI reviewer checked those fixes. It found no way to forge or relay a proof, 1 medium problem that a fix had caused, and 3 low ones. Those are fixed too, but not reviewed separately |
| Behind nginx | Done | 14 checks with nginx 1.30.9, over HTTP/1.1 and HTTP/2. Its default settings refuse a request for credentials. With the setting in the [docs](https://magna-nz.github.io/bareproof/production.html#reverse-proxies), collecting works, up to the largest batch. A site needs no setting. Two optional settings keep credentials and answers out of nginx's temporary files. No other proxy has been tested, nor HTTP/3 |
| Redis and Valkey storage | Done | 44 tests, each run on Redis 6.2, 7.4 and 8.2, Valkey 8.1 and a Redis cluster. Includes two issuers and two sites sharing one Redis |
| Secrets from .NET configuration (Azure Key Vault, AWS Secrets Manager and others) | Done | 14 tests. Not run against a real cloud account |
| Signing in AWS KMS, so the key never reaches the server | Done | 59 tests, using the real AWS client with a stand-in for AWS. The digest it sends is checked against OpenSSL. Four separate AI reviews found no way for a bad signature to get out. The first found 8 problems, the second 1 medium and 7 low ones, the third 5 low ones, and the fourth 1 low one. All are fixed with tests, and all 12 breaks made on purpose in the latest fixes are caught. Not run against a real AWS account |
| Approved-wallet check | Not started | |
| Attack tests | Done | 21 attacks on the issuer, wallet and sites together. Three of them record known limits: a relayed QR code, an issuer and site comparing notes, and a dishonest wallet using one credential again |
| NuGet packages | Published, first version 0.1.1 | A new project using only the packages runs the sample. Each has a page and an icon for nuget.org. Pushing a version tag runs all the tests again, then publishes them |
| Independent review | Done by AI reviewers: two on all the code, a third on the fixes, then a fourth, a fifth and a sixth on the whole project | No way found to forge a proof, or to have one answer accepted twice under normal conditions. They found 14 problems: 5 medium, 9 low. 13 are fixed with tests. The last one, limiting how fast strangers can start proofs, is up to each site and is in the docs. The third reviewer found that one fix let a captured request lock its owner out for about 10 minutes. That is fixed and tested too. The fourth also found no way to forge a proof. It led to the stricter checks and limits in the 2026-12-24 log entries, with tests. The fifth found no way either, and led to more of them. A sixth, on version 0.3.0, found no way either. It found 3 medium and 4 low problems. All are fixed or documented in version 0.4.0, and a separate AI reviewer checked the change to what a verifier accepts |
| Review by outside security experts | Not started | Needed before anything beyond low-risk pilots |
| Samples to copy: an issuer, a website, and tests of both | Done | 19 tests, with a pretend wallet over HTTPS. Not run in production mode with a real Redis |
| Docs site and automated tests on GitHub | Done | A guide, rule examples and a page on the science. The rule examples, and those from the samples, are compared with code that the tests run. The science page has not been checked by an outside expert. Published on every change. All tests run on Linux and Windows for every pull request, with Redis, Valkey, a Redis cluster, Multipaz and nginx, and on macOS when GitHub has a machine free. A run fails if tests go missing or the Redis tests are skipped |
| Android and iPhone runs | Not started | |

## Test totals

Each case counts once, including each row of a test that runs on several inputs.

| Kind | Tests | Where |
|---|---|---|
| Unit | 1,557 | Core 1,032, issuer 277, verifier 189, AWS signing 59 (with a stand-in for AWS) |
| Integration | 362 | Issuer, wallet and site together 172, web hosting 106, Redis 44, attacks 21, samples 19 |
| **Total in .NET** | **1,919** | |
| Multipaz wallet, in Java | 118 | Plus 17 checks of that wallet against our own servers |

## Log
- **2026-12-22:** Waves 1 and 2 started. Multipaz makes and accepts our ML-DSA-65 credentials on desktop Java. Overnight work began on rules and production features.
- **2026-12-22:** Core merged. The published Multipaz accepts a credential and proof made by our .NET code, and refuses a copy with one bit changed.
- **2026-12-22:** Repo made public, docs site published. Custom rules, key sources, trust lists and answer encryption merged. 995 .NET tests pass.
- **2026-12-23:** Issuer library finished: offers, tokens, refills, batches, daily limits and stopping a user.
- **2026-12-23:** Verifier library finished: policies, signed requests, encrypted answers and one-time results.
- **2026-12-23:** Test wallet finished. The whole flow works in .NET, from issuer to wallet to site.
- **2026-12-23:** The published Multipaz wallet collected credentials from our issuer and proved facts to our site. It worked without changing either library.
- **2026-12-23:** Web hosting, Redis storage and whole-system attack tests finished. The first prototype was removed, because everything it did now exists on the standard formats.
- **2026-12-23:** Two separate AI reviewers checked all the code. The main fixes: the Redis store no longer needs admin rights, one link or token can no longer fill the storage, and a deleted secret stops being used within minutes.
- **2026-12-23:** AWS KMS signing added. The repo is now under the MIT licence, and security problems can be reported privately on GitHub.
- **2026-12-23:** AWS KMS signing reviewed and 8 problems fixed. An old disabled key no longer stops the current one, health checks make a trial signature, and logs name the key and the reason when signing fails.
- **2026-12-23:** Those fixes reviewed in turn, and 8 more problems fixed. The main one: while AWS KMS was failing, each request made the error in the logs longer.
- **2026-12-23:** A third review found 5 small problems, now fixed. A slow AWS KMS holds up requests for at most 2 seconds when the keys are already loaded.
- **2026-12-23:** A shorter setup for issuers and websites. Keys come from settings on any cloud, one call adds a whole check, and `NewKey` makes a key and certificate. The older methods still work.
- **2026-12-23:** The shorter setup reviewed and 14 problems fixed. The main one: a proof relayed through a QR code could finish a same-device check.
- **2026-12-23:** Those 14 fixes reviewed, and 4 more problems fixed. The main one: a key or secret store that left ten calls hanging was not tried again until a restart.
- **2026-12-23:** Separate sample apps for an issuer and a website, with tests to copy. The docs gained rule examples, user records, settings, and a page on how it works underneath.
- **2026-12-23:** Every change to `main` now needs a pull request, the code owner's approval and passing tests. A version tag publishes to NuGet.
- **2026-12-23:** The docs are now separate pages, with a Getting Started section. The samples also show a custom rule, from the issuer to the website.
- **2026-12-23:** The docs and README now lead with the open standards used, what is supported from each, and that no certification has been done. They also explain how an issuer can build the wallet into its own app, and the privacy limit that brings.
- **2026-12-23:** The docs and README now say *verifier* instead of *website*, because it can also be the server behind a mobile app. Each example has a short explanation under it.
- **2026-12-24:** A fourth AI review covered the whole project. Rules now treat an unset date or white-space text as unknown, so neither can give a yes. An unset number or yes/no value can't be told from a real one, so issuers must leave those out.
- **2026-12-24:** Signed parts of a credential must now use the exact encoding in the specification, or wallets and verifiers refuse them. An issuer that writes its fields in another order must change.
- **2026-12-24:** The sample rate limits now count an IPv6 network as one visitor. Anyone who copied the older example should update it. Printing an offer no longer shows its link or code. The docs now advise separate stores for an issuer and a verifier.
- **2026-12-24:** The packages now carry their own page, icon and fuller descriptions for nuget.org. CONTRIBUTING.md lists the one-time setup there.
- **2026-12-24:** Version 0.1.1 is on NuGet. It is the first published version.
- **2026-12-24:** The specification now explains why it uses ML-DSA without a second algorithm. An Internet-Draft of it is ready to review, and has not been submitted.
- **2026-12-24:** Asked the Multipaz community to review the specification. The Internet-Draft is being submitted to the IETF without waiting for a reply. The second edition of ISO/IEC 18013-5 may need a change to the credential format, which would go into a later version.
- **2026-12-24:** Version 00 of the Internet-Draft is [posted on the IETF site](https://datatracker.ietf.org/doc/draft-bareproof-protocol/).
- **2026-12-24:** The docs have a new page on [what issuers publish](https://magna-nz.github.io/bareproof/publish.html).
- **2026-12-24:** A fifth AI review found no way to forge a proof or steal a key. It led to the next three entries.
- **2026-12-24:** Dates that software stores when none was entered, such as 1900-01-01, are now unknown in every rule. So is a birth date more than 125 years ago, and text with no visible character. An issuer that uses 1970-01-01 for "not entered" must leave it out itself, because it is also a real birthday.
- **2026-12-24:** A request that is not complete after 30 seconds is now refused, and the issuer checks the token before it reads a request for credentials. Apps that call the libraries without our web packages should set a time limit too.
- **2026-12-24:** The sample rate limits now also cover all the IPv6 networks of one customer together. Anyone who copied the older example should update it. Wallets built on the .NET library now write a credential's outer fields in one order, so an issuer cannot use it to mark a user. Other wallets should do the same.
- **2026-12-24:** Drafted version 2 of the specification. Each fact can have its own lifetime, as short as one day, for facts such as "current student" that can stop being true without warning. It is open for comment, has not been posted to the IETF, and is not in the libraries yet.
- **2026-12-24:** The README, docs and animation now say plainly that the wallet doesn't have to be a separate wallet app. An issuer can build it into its own app, for example with Multipaz.
- **2026-12-24:** Added a docs page, How it works, with the 12 steps from the animation and the signatures, hashes and encryption used in each. The README links to it.
- **2026-12-24:** The specification's definitions, and version 01 of the Internet-Draft, now say that a credential holds only the public key of its device key. This is a clearer wording, not a change to the format.
- **2026-12-25:** An external review of the project found no way to forge a proof, and one fault in the code, in the test wallet. It was not a formal security audit. If a request or credential expired while the user was deciding, the wallet used up a credential on an answer the verifier then refused. It now checks the time after fetching a request, and again after the user agrees. A verifier's health check now also tests answer encryption.
- **2026-12-25:** The same review led to clearer privacy wording in the docs, which now say what a proof does show: the fact, the issuer and the dates. Draft 2 of the specification now covers expiry while the user decides, permanent deletion of used credentials, and fingerprints of proofs. The wallet guide now warns that Multipaz 0.103.0 keeps used credentials, and presents one again when it runs out.
- **2026-12-25:** Added a tested example of a Multipaz wallet that uses each credential once. It deletes the credential and its key just before the answer is sent, and refills afterwards. Tested on desktop Java, not on a phone. Three older Multipaz tests had never run, because JUnit skips a test that returns a value. They now run and pass, and a new test fails if that happens again.
- **2026-12-25:** Version set to 0.3.0. It has the test wallet's expiry fix and the wider health check for verifiers. Nothing in the public API changes, so apps on 0.2.0 only need to update the packages.
- **2026-12-25:** Fixed a fault in the Redis store. Saving an entry that had already expired by Redis's clock, which needs a server clock far from Redis's, deleted the list of that owner's entries. The entries stayed, but `StopUserAsync` could no longer remove them. Apps that use Redis need the new package once it is released. The shared store tests now include expired entries.
- **2026-12-25:** The test wallet can now collect the largest batch an issuer may allow, 100 credentials. It refused a batch of 80 or more, because it read at most 1 MiB of any reply. It now reads up to 2 MiB of a credential reply, and still 1 MiB of any other. A batch of 100 with the longest names a `Fact` and a certificate allow is about 1.58 MB.
- **2026-12-25:** A verifier now accepts a credential only under the certificate that was the issuer's current one when it was signed, and only with the exact dates that the issuer's published lifetime gives. Before, a stolen old key kept working until its certificate ended or was removed, and any lifetime from 1 to 12 weeks was accepted. Credentials from before a key change still work until they expire. If an issuer changes its lifetime, sites need its new text first and people must collect again. Draft 2 of the specification has the same rules.
- **2026-12-25:** A second check of those rules found that an app which lists one issuer in two entries could still accept its old key. `StaticTrustSource` now refuses such a list, and a verifier refuses that issuer's proofs. Trust lists and the short setup already refused it. The docs on changing keys now cover a leaked replacement, a replacement that has already started, and wallets, which also need the issuer's new text.
- **2026-12-25:** 1904-01-01, day zero of the date system Excel for Mac used, now counts as unknown in every rule, like the other dates that software stores when none was entered. Before, a birth date of 1904-01-01 passed "over 18". Version 0.3.0 still accepts it.
- **2026-12-25:** Tested behind a real nginx for the first time. Its default settings refuse the `DPoP` header on a request for credentials, which is 8,205 bytes against a limit of 8,192, so no wallet that sends it uncompressed could collect. One setting fixes it, and the docs now give it. A test for every change checks both the default and the setting. By default nginx also writes large requests and replies to temporary files, including credentials and answers. The docs give two optional settings that stop this, also tested. Nothing in the libraries changes.
- **2026-12-25:** The docs and the specification now state a known limit: a dishonest wallet can use a credential more than once, or share it with its key until it expires, and a verifier can't notice. SPEC.md no longer says that the daily limit on batches prevents reselling. A new attack test records the limit. Only wording and tests changed.
- **2026-12-25:** Version set to 0.4.0. Verifiers should update: a verifier now refuses credentials signed with a replaced key, or with a lifetime the issuer doesn't publish. Before updating, check that you have each issuer's current text, because credentials that don't match it are refused. `StaticTrustSource` now refuses a list that has one issuer twice. The Redis store, the test wallet and the rules on dates have fixes too. An issuer behind nginx needs [one setting](https://magna-nz.github.io/bareproof/production.html#reverse-proxies). No type or method in the public API changes.

# Open questions

Questions to settle before version 01 of the [Internet-Draft](ietf/draft-bareproof-protocol-01.xml) is posted. The plan is to post it by late January 2027. The IETF takes no uploads from 22 February to 6 March 2027.

When a question is answered, fill in its **Answer** with the date and the reason, change its status here, and update the specification to match.

| # | Question | Status |
|---|---|---|
| [1](#1-is-one-day-short-enough) | Is one day short enough? | Answered 2026-12-26 |
| [2](#2-will-wallets-refill-every-day) | Will wallets refill every day? | Answered 2026-12-26 |
| [3](#3-is-the-privacy-cost-of-daily-dates-acceptable) | Is the privacy cost of daily dates acceptable? | Answered 2026-12-26 |
| [4](#4-does-the-new-iso-edition-change-the-credential-format) | Does the new ISO edition change the credential format? | Waiting for Multipaz |
| [5](#5-how-random-should-refill-times-be) | How random should refill times be? | Open |

## 1. Is one day short enough?

The shortest lifetime in draft 2 is one day, so a credential can outlast its fact by up to 2 days. Some facts may need less, such as a licence that has just been suspended.

**Options**
- Keep one day as the shortest, and tell issuers not to offer facts where 2 days would do harm.
- Allow lifetimes in hours. Wallets would refill more often, and the dates would show more closely when a credential was collected.
- Add a published list of withdrawn credentials. It acts sooner, but puts a number in every credential, and verifiers have to keep fetching the list.

**Leaning towards:** keep one day.

**Answer:** 2026-12-26: keep one day. Phones may let a wallet collect only about once a day in the background, or not at all, so lifetimes in hours would often leave it with nothing valid. Issuers are told not to offer facts where being up to 2 days out of date could do harm. A list of withdrawn credentials stays possible in a later version.

## 2. Will wallets refill every day?

With a one-day lifetime, a wallet that has been offline for about two days has nothing valid to show. Phone systems also limit how often an app can run in the background. This is being tested on one Android phone, from 2026-12-26.

**To find out**
- How reliably Android and iPhone wallets can refill in the background.
- What the owner sees when every credential has expired, and whether refilling at that moment is acceptable. It would tell the issuer roughly when the fact is being used.
- What counts as a random time. The specification gives no spread or shortest wait.

**Options when nothing valid and unused is left**
- Never collect at that moment. The owner has to wait for the next refill at a random time.
- Collect only when the owner chooses to, after a warning that the issuer could tell roughly when they are using the fact. It would not learn where.
- Collect automatically. This is the easiest for the owner, but every such refill shows the issuer when the fact was used.

Whichever is chosen, the wallet never presents a used credential again. The rule about random times covers refills, so allowing one that the owner starts would need an exception. Opening a new offer from the issuer is already allowed.

**Leaning towards:** collect only when the owner chooses to, and test on real phones before recommending lifetimes under a week.

**Answer:** 2026-12-26: not reliably, so the wallet asks its owner. Android can limit an app that is rarely used to [about one short session a day](https://developer.android.com/topic/performance/power/power-details), and Apple [does not guarantee](https://developer.apple.com/documentation/backgroundtasks/bgtaskrequest/earliestbegindate) when background work runs. When nothing valid and unused is left, a wallet may collect straight away only if its owner chooses to, after a warning. The specification advises issuers to test lifetimes under 7 days with real wallets first. Testing on real phones is still to do. How long the random wait should be is now [question 5](#5-how-random-should-refill-times-be).

## 3. Is the privacy cost of daily dates acceptable?

A person is hidden among everyone with the same fact, issuer and dates. Daily dates make that group smaller than weekly ones, which matters most for small issuers.

**Options**
- Leave the choice to issuers, with the warning in section 13.
- Set a smallest group size, below which an issuer should use weekly dates.

**Leaning towards:** leave it to issuers, and consider suggesting a group size.

**Answer:** 2026-12-26: leave it to issuers, with a worked example. They should estimate the fewest people who will collect the fact on one day, and use 7 days or more if that is small. There is no fixed number, because we have no evidence for one and nobody outside the issuer could check it.

## 4. Does the new ISO edition change the credential format?

The second edition of ISO/IEC 18013-5 may require an `x5t` header in the issuer's signature. Our format refuses headers that it does not list, so this would change the specification and the libraries. We [asked the Multipaz community](https://github.com/openwallet-foundation/multipaz/discussions/2394) on 2026-12-24.

**Leaning towards:** wait for their reply. If the header is required, add it in version 01.

**Answer:** none yet.

## 5. How random should refill times be?

A wallet refills at a random time, and a request or the use of a credential must not decide when. The specification gives no spread, so two wallets can follow it and differ a lot.

**Options**
- Leave it to wallets.
- Give a smallest spread, such as a time picked evenly across a day.
- Require a regular schedule for every lifetime, and not only advise it for short ones.

**Leaning towards:** advise a regular schedule, with each time picked evenly across a day, after testing on real phones.

**Answer:** none yet.

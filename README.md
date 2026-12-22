# Bareproof prototype (.NET 10)

Lets a user prove one fact ("over 18") to a site without sharing anything else.

> **Prototype. Do not use with real identities.** It has had no external security review.
> Despite the name, version 1 does not use zero-knowledge proofs. It uses one-time credentials signed with ML-DSA-65.

## Packages

| Package | Runs on | Does |
|---|---|---|
| `Bareproof.Issuer` | Your server | Signs batches of one-time credentials |
| `Bareproof.Client` | User's device | Stores credentials encrypted, answers requests |
| `Bareproof.Verifier` | The site asking | Creates requests, checks answers |
| `Bareproof.Core` | Internal | Message formats and the ML-DSA wrapper |

## Run it

```bash
dotnet run -c Release --project samples/Over18
```

```bash
dotnet test --solution Bareproof.slnx
```

## What your app must do

- **Check the fact first.** `CredentialIssuer.BeginAsync` trusts you that the claim is true of the signed-in user.
- **Pass the real origin.** `PresentAsync` needs `actualAudience` from the browser or OS, never from the request. This is what stops a fake site relaying a real site's request.
- **Say which claim the page needs.** Pass it to `VerifyAsync`, so a proof for a weaker claim cannot be used instead.
- **Use real session IDs** on the issuer and verifier. Each must be the same for both steps.
- **Deliver issuer public keys over a trusted channel.** The key set does not authenticate itself.
- **Rate-limit visitors.** The store caps requests per session, but not how many sessions one attacker opens. Return "try again later" on `ChallengeStoreFullException`.
- **Keep the issuer's key set fresh on devices.** Clients accept new credentials only from the first key, with the published lifetime. Publish a new key set before signing with a new key.
- **Refill early, not right after use**, or the timing hints to the issuer where the user has been.
- **Supply platform storage.** Implement `IVaultKeyProvider` (Keychain / Keystore) and, where hardware supports ML-DSA, `IDeviceKeyStore`.

## Known limits

- **Issuer and site together can identify a user** by matching device keys or signatures. Only a zero-knowledge version fixes this.
- **An issuer could give one user a unique signing key** to tag them. Clients should compare the key set with a public copy; this is not built.
- **Expiry reveals the day a user enrolled.** If few people enroll that day, their visits could be linked. Coarser expiry dates would help.
- **It proves control of a device, not who is holding it.** A user can also answer on someone else's behalf.
- **No individual revocation.** A credential works until it expires (14 days by default, rounded up to a whole day). Removing an issuer key revokes everything it signed.
- **Restoring an old vault file** can bring back used credentials. Reusing one makes the user linkable, though it is not a forgery. Exclude the vault from backups.
- **Software keys are exposed in app memory.** `EncryptedFileVault` decrypts every stored key on each use. It wipes its own copies, but BouncyCastle and the .NET runtime can leave others behind, even for deleted keys. Hardware keys avoid this.
- **Interrupted work can leave keys behind.** If the app dies while answering, the key is destroyed at the first cleanup after the credential expires. If it dies during enrollment, unused keys stay in the vault.
- **Power loss on Windows** could bring back a just-used credential, because Windows offers no folder flush. The flush used elsewhere has not been tested with real power loss, or on iOS or Android.
- **`InMemorySingleUseStore` is for one server.** Several servers need a shared store with an atomic take, or replays become possible.
- **IP addresses, cookies and accounts** can still identify users.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Jose;

namespace Bareproof.Issuer.OpenId;

/// <param name="CodeHash">For an offer that needs a transaction code.</param>
/// <param name="KeyId">For a token: the only DPoP key it works with.</param>
internal sealed record Grant(string UserId, string FactId, string? CodeHash = null, string? KeyId = null);

/// <summary>
/// Everything the issuer keeps. Codes and tokens are stored only as hashes.
/// <para>
/// Stopping a user must also beat a request that is half done. So a request always saves what it hands out <b>before</b> it uses up,
/// or looks again at, the grant that allows it. <see cref="StopUserAsync"/> removes in the opposite order. Either the request finds its grant
/// gone, or what it saved is removed.
/// </para>
/// </summary>
internal sealed class Grants(string issuerId, ITransactionStore store, TimeProvider clock)
{
    public static readonly TimeSpan OfferLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(10);
    public const int MaxCodeAttempts = 3;
    /// <summary>Per code or token. Each counts for 5 to 15 minutes, depending on the time in its proof. Each leaves a mark behind, so without a limit one holder could fill the store.</summary>
    public const int MaxRequestsPerGrant = 20;

    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    // The oldest is dropped at the limit. High enough for someone with several devices and facts.
    private const int MaxOffers = 10;
    private const int MaxTokens = 20;
    private const int MaxRefreshTokens = 50;

    private const string Offers = "offer";
    private const string Tokens = "token";
    private const string RefreshTokens = "refresh";

    public Task<bool> AddOfferAsync(string code, Grant grant, CancellationToken ct) => AddAsync(Offers, code, grant, OfferLifetime, MaxOffers, ct);
    public Task<Grant?> FindOfferAsync(string code, CancellationToken ct) => FindAsync(Offers, code, ct);
    public Task<bool> UseOfferAsync(string code, CancellationToken ct) => UseAsync(Offers, code, ct);

    public Task<bool> AddTokenAsync(string token, Grant grant, CancellationToken ct) => AddAsync(Tokens, token, grant, TokenLifetime, MaxTokens, ct);
    public Task<Grant?> FindTokenAsync(string token, CancellationToken ct) => FindAsync(Tokens, token, ct);
    public Task<bool> UseTokenAsync(string token, CancellationToken ct) => UseAsync(Tokens, token, ct);

    public Task<bool> AddRefreshTokenAsync(string token, Grant grant, TimeSpan lifetime, CancellationToken ct) =>
        AddAsync(RefreshTokens, token, grant, lifetime, MaxRefreshTokens, ct);
    public Task<Grant?> FindRefreshTokenAsync(string token, CancellationToken ct) => FindAsync(RefreshTokens, token, ct);
    public Task<bool> DeleteRefreshTokenAsync(string token, CancellationToken ct) => UseAsync(RefreshTokens, token, ct);

    /// <summary>Throws if the store cannot be reached.</summary>
    public Task CheckReadyAsync(CancellationToken ct) => store.GetAsync(Hash("ready"), ct);

    /// <summary>The order matters. See the class summary.</summary>
    public async Task StopUserAsync(string userId, CancellationToken ct)
    {
        await store.RemoveOwnerAsync(Owner(Offers, userId), ct).ConfigureAwait(false);
        await store.RemoveOwnerAsync(Owner(RefreshTokens, userId), ct).ConfigureAwait(false);
        await store.RemoveOwnerAsync(Owner(Tokens, userId), ct).ConfigureAwait(false);
    }

    /// <summary>Takes one of the three attempts at a transaction code. Null if none is left. Give it back if the code was right.</summary>
    public async Task<byte[]?> TakeAttemptAsync(string code, CancellationToken ct) =>
        await TakeSlotAsync(Hash("attempts", code), MaxCodeAttempts, clock.GetUtcNow() + OfferLifetime, ct).ConfigureAwait(false);

    /// <summary>Takes one of today's batches for this user and fact. Null if none is left. Give it back if no batch was issued.</summary>
    public async Task<byte[]?> TakeBatchAsync(string userId, string factId, int maxPerDay, CancellationToken ct)
    {
        var today = clock.GetUtcNow().UtcDateTime.Date;
        var day = today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        // An hour longer, for a server whose clock is a little behind.
        var expiresAt = new DateTimeOffset(today.AddDays(1), TimeSpan.Zero).AddHours(1);
        return await TakeSlotAsync(Hash("batches", userId, factId, day), maxPerDay, expiresAt, ct).ConfigureAwait(false);
    }

    /// <summary>Cannot be cancelled, for the same reason as taking one.</summary>
    public Task GiveBackAsync(byte[] slot) => store.TakeAsync(slot, CancellationToken.None);

    /// <summary>Counts a request made with a code or token, for as long as its mark is kept. Null if there were too many. Give it back if no mark was added.</summary>
    public Task<byte[]?> TakeRequestAsync(string secret, CheckedDpop proof, CancellationToken ct) =>
        TakeSlotAsync(Hash("requests", secret), MaxRequestsPerGrant, MarkEnd(proof.ExpiresAt), ct);

    /// <summary>False if this DPoP proof was used before.</summary>
    public Task<bool> MarkUsedAsync(CheckedDpop proof, CancellationToken ct) =>
        store.TryMarkUsedAsync(Hash("dpop", proof.KeyId, proof.Id), MarkEnd(proof.ExpiresAt), ct);

    /// <summary>False if this nonce was used before.</summary>
    public Task<bool> MarkUsedAsync(CheckedNonce nonce, CancellationToken ct) =>
        store.TryMarkUsedAsync(Hash("nonce", Convert.ToHexString(nonce.Id)), MarkEnd(nonce.ExpiresAt), ct);

    /// <summary>Longer than the thing itself works, because the store's clock may be ahead of ours.</summary>
    private static DateTimeOffset MarkEnd(DateTimeOffset expiresAt) => expiresAt + ClockAllowance;

    /// <summary>Includes the offer's own code, which is not stored. The few possible values cannot be tried out by someone who reads the store.</summary>
    public string HashTransactionCode(string code, string transactionCode) => Convert.ToHexString(Hash("tx_code", code, transactionCode));

    /// <summary>A caller who hangs up here could leave a slot taken with nobody to give it back, so the store is not told.</summary>
    private async Task<byte[]?> TakeSlotAsync(byte[] group, int count, DateTimeOffset expiresAt, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        for (var i = 0; i < count; i++)
        {
            var slot = Hash("slot", Convert.ToHexString(group), i.ToString(CultureInfo.InvariantCulture));
            if (await store.TryAddAsync(group, slot, [1], expiresAt, count, CancellationToken.None).ConfigureAwait(false)) return slot;
        }
        return null;
    }

    private Task<bool> AddAsync(string kind, string secret, Grant grant, TimeSpan lifetime, int limit, CancellationToken ct) =>
        store.TryAddAsync(Owner(kind, grant.UserId), Hash(kind, secret), Write(grant), clock.GetUtcNow() + lifetime, limit, ct);

    private async Task<Grant?> FindAsync(string kind, string secret, CancellationToken ct) =>
        await store.GetAsync(Hash(kind, secret), ct).ConfigureAwait(false) is { } value ? Read(value) : null;

    private async Task<bool> UseAsync(string kind, string secret, CancellationToken ct) =>
        await store.TakeAsync(Hash(kind, secret), ct).ConfigureAwait(false) is not null;

    private byte[] Owner(string kind, string userId) => Hash("owner", kind, userId);

    private byte[] Hash(params string[] parts) => StoreKey.Hash(["bareproof-issuer", issuerId, .. parts]);

    private static byte[] Write(Grant grant)
    {
        var json = new JsonObject { ["user"] = grant.UserId, ["fact"] = grant.FactId };
        if (grant.CodeHash is not null) json["code"] = grant.CodeHash;
        if (grant.KeyId is not null) json["key"] = grant.KeyId;
        return Encoding.UTF8.GetBytes(json.ToJsonString());
    }

    private static Grant Read(byte[] value)
    {
        var json = StrictJson.ParseObject(value, value.Length);
        return new Grant(Required(json, "user"), Required(json, "fact"), StrictJson.Text(json, "code"), StrictJson.Text(json, "key"));
    }

    private static string Required(JsonElement json, string name) =>
        StrictJson.Text(json, name) ?? throw new InvalidOperationException("A stored entry is damaged.");
}

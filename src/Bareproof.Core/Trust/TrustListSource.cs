using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Bareproof.Core.Trust;

/// <summary>Fetches a signed list over HTTPS and applies section 11.</summary>
/// <remarks>
/// <para>The <see cref="HttpClient"/> must not follow redirects: set <c>AllowAutoRedirect = false</c> on its handler.
/// As a second check, an answer from any other address is refused.</para>
/// <para>Keep one instance for the life of the app. By itself it remembers the highest sequence only while it exists, so set <see cref="History"/>.</para>
/// </remarks>
public sealed class TrustListSource : ITrustSource
{
    private static readonly TimeSpan DefaultRefreshAfter = TimeSpan.FromHours(1);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly HttpClient _http;
    private readonly Uri _url;
    private readonly string _listIssuer;
    private readonly byte[] _signerPublicKey;
    private readonly TimeProvider _clock;
    private readonly string _listId;
    private readonly RefreshingCache<TrustListContent> _cache;

    // Kept even after the list expires. Only the cache's single refresh touches them.
    private long _highestSequence = -1;
    private byte[] _highestClaims = [];

    /// <summary>
    /// Keeps the highest sequence through a restart, for example in <c>RedisTransactionStore</c>. Without it, a server that restarts could accept an older
    /// list that has not expired. If it fails, a new list is not accepted, and the one in use stays until it expires.
    /// </summary>
    public ITrustListHistory? History { get; init; }

    /// <param name="refreshAfter">One hour if not given.</param>
    public TrustListSource(HttpClient http, Uri url, string listIssuer, byte[] signerPublicKey, TimeSpan? refreshAfter = null, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(url);
        ArgumentException.ThrowIfNullOrEmpty(listIssuer);
        Crypto.MlDsa.RequirePublicKey(signerPublicKey);
        if (!url.IsAbsoluteUri || url.Scheme != Uri.UriSchemeHttps || url.UserInfo.Length > 0 || url.Fragment.Length > 0)
            throw new ArgumentException("The list's address must be HTTPS, without a user name or fragment.", nameof(url));
        var refresh = refreshAfter ?? DefaultRefreshAfter;
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(refresh, TimeSpan.Zero, nameof(refreshAfter));

        (_http, _url, _listIssuer, _signerPublicKey, _clock) = (http, url, listIssuer, [.. signerPublicKey], clock ?? TimeProvider.System);
        // Not the address, which may change. A new key starts a new history, because the old one's sequence may have been far too high.
        _listId = Convert.ToHexString(StoreKey.Hash("bareproof-trust-list", listIssuer, Convert.ToHexString(signerPublicKey)));
        // Callers wait for a refresh that is due, so that a removed issuer is not trusted even once more.
        _cache = new RefreshingCache<TrustListContent>(FetchAsync, (list, _, now) => now < list.ExpiresAt,
            new RefreshTimes(refresh, WaitAfter: refresh, Timeout), _clock);
    }

    public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
    {
        var (list, failure) = await _cache.GetAsync(ct).ConfigureAwait(false);
        return list?.Snapshot ?? throw new TrustUnavailableException("There is no valid trust list, so nothing is trusted.", failure);
    }

    private async Task<TrustListContent> FetchAsync(CancellationToken ct)
    {
        var jwt = await DownloadAsync(ct).ConfigureAwait(false);
        var list = TrustList.Read(jwt, _signerPublicKey, _listIssuer, _clock.GetUtcNow());

        // The signature is left out: signing the same content again gives another one.
        var claims = SHA256.HashData(Encoding.ASCII.GetBytes(jwt.Split('.')[1]));
        RequireNewest(list.Sequence, claims, _highestSequence, _highestClaims);
        if (History is not null)
        {
            var newest = await History.KeepNewestAsync(_listId, new SeenTrustList(list.Sequence, claims), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (newest?.ClaimsHash is null || newest.Sequence < list.Sequence) throw new InvalidOperationException("The trust list history did not keep the list.");
            // Not remembered here. A wrong answer would then stay wrong until a restart.
            RequireNewest(list.Sequence, claims, newest.Sequence, newest.ClaimsHash);
        }
        ct.ThrowIfCancellationRequested();
        (_highestSequence, _highestClaims) = (list.Sequence, claims);
        return list;
    }

    private static void RequireNewest(long sequence, byte[] claims, long highestSequence, byte[] highestClaims)
    {
        if (sequence < highestSequence) throw new MalformedTrustListException("Trust list refused: it is older than one already seen.");
        if (sequence == highestSequence && !claims.AsSpan().SequenceEqual(highestClaims))
            throw new MalformedTrustListException("Trust list refused: another list had the same sequence.");
    }

    private async Task<string> DownloadAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, _url);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (response.RequestMessage?.RequestUri?.AbsoluteUri != _url.AbsoluteUri) throw new HttpRequestException("The trust list came from another address.");
        if (response.StatusCode != HttpStatusCode.OK) throw new HttpRequestException($"The trust list's server answered {(int)response.StatusCode}.");
        if (response.Content.Headers.ContentLength > TrustList.MaxSize) throw TooLarge();

        // Counted while reading, because the length header may be missing or false.
        using var body = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var saved = new MemoryStream();
        var buffer = new byte[81_920];
        for (int read; (read = await body.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0;)
        {
            if (saved.Length + read > TrustList.MaxSize) throw TooLarge();
            saved.Write(buffer, 0, read);
        }
        return Encoding.Latin1.GetString(saved.GetBuffer(), 0, (int)saved.Length); // A JWT is ASCII. Anything else is refused when read.
    }

    private static HttpRequestException TooLarge() => new("The trust list is larger than 4 MB.");
}

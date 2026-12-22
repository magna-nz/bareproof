using Amazon.KeyManagementService.Model;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Tests.Support;

namespace Bareproof.Aws.Tests;

public class KmsKeyRingTests
{
    private static readonly DateTimeOffset Monday = TestKeys.NotBefore;
    private static readonly byte[] Old = Certificate(11, Monday.AddDays(-70)), Present = Certificate(12, Monday), Future = Certificate(13, Monday.AddDays(7));

    private readonly FakeKms _kms = new();
    private readonly KmsKeyRing _ring;
    private IReadOnlyList<string> _ids = ["old", "present"];
    private IReadOnlyList<byte[]> _certificates = [Old, Present];

    public KmsKeyRingTests()
    {
        _kms.Add("old", TestKeys.Seed(11));
        _kms.Add("present", TestKeys.Seed(12));
        _kms.Add("future", TestKeys.Seed(13));
        _ring = new KmsKeyRing(_kms.Client, () => _ids, () => _certificates);
    }

    private static byte[] Certificate(byte seed, DateTimeOffset start) =>
        Certificates.CreateIssuerAsync(new SoftwareSigningKey(TestKeys.Seed(seed)), "Test", start, start.AddYears(1)).Result;

    private static async Task AssertSignsFor(byte[] certificate, CertifiedKey key)
    {
        Assert.Equal(certificate, key.CertificateDer);
        var signature = await key.Key.SignAsync([1, 2]);
        Assert.True(MlDsa.Verify(Certificates.Read(certificate).PublicKey, [1, 2], signature));
    }

    [Fact]
    public async Task Adds_a_key_without_a_restart_and_switches_on_monday()
    {
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(TestKeys.Now));

        (_ids, _certificates) = (["old", "present", "future"], [Old, Present, Future]);
        var keys = await _ring.GetAsync();
        await AssertSignsFor(Old, keys.Current(Monday.AddSeconds(-1)));
        await AssertSignsFor(Present, keys.Current(Monday.AddDays(7).AddSeconds(-1)));
        await AssertSignsFor(Future, keys.Current(Monday.AddDays(7)));
        Assert.Equal(3, _kms.Count("GetPublicKey")); // Known keys are not read again.
    }

    [Fact]
    public async Task A_new_certificate_for_the_same_key_needs_no_call_to_KMS()
    {
        await _ring.GetAsync();
        var renewed = Certificate(12, Monday.AddDays(7));
        _certificates = [Old, Present, renewed];
        await AssertSignsFor(renewed, (await _ring.GetAsync()).Current(Monday.AddDays(7)));
        Assert.Equal(2, _kms.Count("GetPublicKey"));
    }

    [Fact]
    public async Task A_certificate_without_a_key_is_retired_and_never_replaced_by_another()
    {
        _ids = ["old"];
        var keys = await _ring.GetAsync();
        Assert.Equal([Present], keys.RetiredCertificates);
        Assert.Contains("missing", Assert.Throws<InvalidOperationException>(() => keys.Current(TestKeys.Now)).Message);
    }

    [Fact]
    public async Task Asks_KMS_once_however_many_callers_there_are()
    {
        var gate = new TaskCompletionSource();
        _kms.Gate = gate.Task;
        var callers = Enumerable.Range(0, 32).Select(_ => Task.Run(async () => await _ring.GetAsync())).ToArray();
        await Task.Delay(50);
        gate.SetResult();
        var sets = await Task.WhenAll(callers);
        Assert.All(sets, s => Assert.Same(sets[0], s));
        for (var i = 0; i < 10; i++) Assert.Same(sets[0], await _ring.GetAsync());
        Assert.Equal(2, _kms.Count("GetPublicKey"));
    }

    [Fact]
    public async Task A_failure_is_not_remembered()
    {
        _kms.Fail = (_, id) => id == "present" ? "ThrottlingException" : null;
        await Assert.ThrowsAnyAsync<Exception>(async () => await _ring.GetAsync());
        _kms.Fail = null;
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(TestKeys.Now));
        Assert.Equal(3, _kms.Count("GetPublicKey")); // The one that worked is kept.
    }

    /// <summary>Loud at once, so that a mistake shows when it is made and not on the Monday that the key is needed.</summary>
    [Fact]
    public async Task A_wrong_key_id_or_certificate_stops_it_until_corrected()
    {
        await _ring.GetAsync();
        _ids = ["old", "present", "typo"];
        await Assert.ThrowsAsync<NotFoundException>(async () => await _ring.GetAsync());
        _ids = ["old", "present", "alias/next"];
        await Assert.ThrowsAsync<ArgumentException>(async () => await _ring.GetAsync());
        _ids = ["old", "present"];
        _certificates = [Old, Present, [1, 2, 3]];
        await Assert.ThrowsAsync<FormatException>(async () => await _ring.GetAsync());
        _certificates = [Old, Present];
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(TestKeys.Now));
    }

    [Fact]
    public async Task One_callers_cancellation_does_not_stop_the_others()
    {
        var gate = new TaskCompletionSource();
        _kms.Gate = gate.Task;
        using var cancel = new CancellationTokenSource();
        var first = _ring.GetAsync(cancel.Token).AsTask();
        var second = _ring.GetAsync().AsTask();
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        gate.SetResult();
        Assert.Equal(2, (await second).Keys.Count);
    }

    [Fact]
    public async Task Changing_the_callers_arrays_does_not_change_the_keys()
    {
        byte[] certificate = [.. Present];
        string[] ids = ["present"];
        (_ids, _certificates) = (ids, [certificate]);
        var keys = await _ring.GetAsync();
        ids[0] = "typo";
        Array.Clear(certificate);
        await AssertSignsFor(Present, keys.Current(TestKeys.Now));
    }

    [Fact]
    public async Task The_same_key_listed_twice_or_by_id_and_ARN_counts_once()
    {
        _ids = ["present", "present", FakeKms.Arn("present")];
        _certificates = [Present];
        var gate = new TaskCompletionSource();
        _kms.Gate = gate.Task; // So that all the requests are made before any is answered.
        var keys = _ring.GetAsync().AsTask();
        await Task.Delay(50);
        gate.SetResult();
        Assert.Single((await keys).Keys);
        Assert.Equal(2, _kms.Count("GetPublicKey"));
    }
}

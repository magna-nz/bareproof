using System.Runtime.CompilerServices;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Rules;
using Bareproof.Core.Tests.Support;
using Bareproof.Issuer.OpenId;

namespace Bareproof.Aws.Tests;

public class KmsKeyRingTests
{
    private static readonly DateTimeOffset Monday = TestKeys.NotBefore;
    private static readonly byte[] Old = Certificate(11, Monday.AddDays(-70)), Present = Certificate(12, Monday), Future = Certificate(13, Monday.AddDays(7));

    private readonly FakeKms _kms = new();
    private readonly TestClock _clock = new(TestKeys.Now);
    private readonly KmsKeyRing _ring;
    private IReadOnlyList<string> _ids = ["old", "present"];
    private IReadOnlyList<byte[]> _certificates = [Old, Present];

    public KmsKeyRingTests()
    {
        _kms.Add("old", TestKeys.Seed(11));
        _kms.Add("present", TestKeys.Seed(12));
        _kms.Add("future", TestKeys.Seed(13));
        _ring = new KmsKeyRing(_kms.Client, () => _ids, () => _certificates, _clock);
    }

    private static byte[] Certificate(byte seed, DateTimeOffset start) =>
        Certificates.CreateIssuerAsync(new SoftwareSigningKey(TestKeys.Seed(seed)), "Test", start, start.AddYears(1)).Result;

    private static async Task AssertSignsFor(byte[] certificate, CertifiedKey key, bool signs = true)
    {
        Assert.Equal(certificate, key.CertificateDer);
        if (!signs) return;
        var signature = await key.Key.SignAsync([1, 2]);
        Assert.True(MlDsa.Verify(Certificates.Read(certificate).PublicKey, [1, 2], signature));
    }

    private void Wait(double seconds) => _clock.Now += TimeSpan.FromSeconds(seconds);

    private async Task RefusesAsync(params string[] words)
    {
        var message = (await Assert.ThrowsAsync<SigningKeyException>(async () => await _ring.GetAsync())).Message;
        Assert.All(words, w => Assert.Contains(w, message));
    }

    private sealed class NoUsers : IAttributeSource
    {
        public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) => Task.FromResult<UserAttributes?>(null);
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

    /// <summary>All the callers in a round are let go together, just before the ring looks for a load to share.</summary>
    [Fact]
    public async Task Asks_KMS_once_however_many_callers_there_are()
    {
        const int Callers = 8, Rounds = 100;
        for (var round = 0; round < Rounds; round++)
        {
            var before = _kms.Count("GetPublicKey");
            using var barrier = new Barrier(Callers);
            var isFirst = true;
            var ring = new KmsKeyRing(_kms.Client, () => ["present"], () =>
            {
                if (isFirst) barrier.SignalAndWait();
                return [Present];
            });
            var callers = Enumerable.Range(0, Callers).Select(_ => Task.Factory.StartNew(() => ring.GetAsync().AsTask(), TaskCreationOptions.LongRunning).Unwrap()).ToArray();
            var sets = await Task.WhenAll(callers);
            isFirst = false;
            Assert.All(sets, s => Assert.Same(sets[0], s));
            Assert.Same(sets[0], await ring.GetAsync());
            Assert.Equal(1, _kms.Count("GetPublicKey") - before);
        }
    }

    [Fact]
    public async Task After_a_failure_KMS_is_left_alone_for_3_seconds()
    {
        _kms.Fail = (_, id) => id == "present" ? "ThrottlingException" : null;
        for (var i = 0; i < 50; i++) await RefusesAsync("present", "ThrottlingException");
        Assert.Equal(2, _kms.Count("GetPublicKey"));
        _kms.Fail = null;
        Wait(2.9);
        await RefusesAsync("ThrottlingException");
        Wait(0.1);
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(_clock.Now));
        Assert.Equal(3, _kms.Count("GetPublicKey")); // The one that worked is kept.
    }

    [Fact]
    public async Task A_corrected_list_is_tried_at_once()
    {
        _ids = ["old", "typo"];
        await RefusesAsync("typo", "NotFoundException");
        _ids = ["old", "present"];
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(_clock.Now));
    }

    [Theory]
    [InlineData("DisabledException")]
    [InlineData("KMSInvalidStateException")] // Due to be deleted.
    public async Task A_disabled_old_key_does_not_stop_the_current_one(string error)
    {
        _kms.Fail = (_, id) => id == "old" ? error : null;
        var keys = await _ring.GetAsync(); // As after a restart.
        await AssertSignsFor(Present, keys.Current(_clock.Now));
        Assert.Equal([Old], keys.RetiredCertificates);
    }

    [Fact]
    public async Task A_disabled_current_key_is_never_replaced_and_can_come_back()
    {
        _kms.Fail = (_, id) => id == "present" ? "DisabledException" : null;
        Assert.Contains("disabled", Assert.Throws<InvalidOperationException>(() => _ring.GetAsync().AsTask().Result.Current(TestKeys.Now)).Message);
        _kms.Fail = null;
        Wait(59.9);
        Assert.Single((await _ring.GetAsync()).Keys);
        await Task.Delay(100); // Time for a call in the background, which would be too early.
        Assert.Equal(2, _kms.Count("GetPublicKey"));
        Wait(0.1);
        for (var i = 0; i < 200 && (await _ring.GetAsync()).Keys.Count < 2; i++) await Task.Delay(50);
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(_clock.Now));
        Assert.Equal(3, _kms.Count("GetPublicKey")); // Only the missing one is asked for again.
    }

    [Fact]
    public async Task After_a_quiet_spell_the_first_caller_gets_a_key_that_is_back()
    {
        _kms.Fail = (_, id) => id == "present" ? "DisabledException" : null;
        await _ring.GetAsync();
        _kms.Fail = null;
        Wait(120);
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(_clock.Now));
    }

    [Fact]
    public async Task Nobody_waits_for_a_disabled_key_on_a_busy_server()
    {
        _kms.Fail = (_, id) => id == "old" ? "DisabledException" : null;
        await _ring.GetAsync();
        _kms.Gate = new TaskCompletionSource().Task;
        Wait(119.9);
        Assert.True(_ring.GetAsync().IsCompletedSuccessfully);
    }

    /// <summary>One object for everyone would collect the stack traces of all its callers, and so fill the logs.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_remembered_failure_is_new_for_each_caller_and_does_not_grow(bool isCertificate)
    {
        if (isCertificate) _certificates = [[1, 2, 3]];
        else _kms.Fail = (_, _) => "ThrottlingException";
        var errors = new List<Exception>();
        for (var i = 0; i < 50; i++)
        {
            var error = await Record.ExceptionAsync(async () => await _ring.GetAsync());
            Assert.IsType(isCertificate ? typeof(FormatException) : typeof(SigningKeyException), error);
            errors.Add(error!);
        }
        Assert.Equal(50, errors.Distinct().Count());
        Assert.InRange(errors[^1].ToString().Length, 1, errors[0].ToString().Length + 1000);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(null)]
    public async Task A_blank_key_id_stops_it_and_says_so(string? id)
    {
        _ids = ["present", id!];
        await RefusesAsync("blank");
    }

    /// <summary>Tried again with more time if the computer was too busy to handle the answer about the old key before the clock moved.</summary>
    [Fact]
    public async Task A_timeout_names_only_the_keys_that_KMS_did_not_answer_for()
    {
        _kms.Fail = (_, id) => id == "old" ? "DisabledException" : null;
        (_kms.Gate, _kms.GatedKey) = (new TaskCompletionSource().Task, "present");
        var message = "";
        for (var pause = 100; pause <= 6400 && !message.Contains("of present within 30"); pause *= 2)
        {
            message = await TimeOutAsync(new KmsKeyRing(_kms.Client, () => _ids, () => _certificates, _clock), calls: 2, pause);
        }
        Assert.Equal("AWS KMS did not give the public key of present within 30 seconds.", message);
    }

    [Fact]
    public async Task Each_try_names_the_keys_it_was_waiting_for_itself()
    {
        _kms.Gate = new TaskCompletionSource().Task;
        _ids = ["old"];
        Assert.Contains("of old within", await TimeOutAsync(_ring, calls: 1));
        (_kms.GatedKey, _ids) = ("present", ["old", "present"]);
        Assert.Contains("present within", await TimeOutAsync(_ring, calls: 2));
        (_kms.GatedKey, _kms.Fail) = (null, (_, id) => id == "old" ? "DisabledException" : null);
        Wait(3);
        Assert.Contains("present within", await TimeOutAsync(_ring, calls: 1)); // The old one is known by now.
        _ids = ["future", "present"];
        Assert.Contains("of future, present within", await TimeOutAsync(_ring, calls: 2));
    }

    [Fact]
    public async Task A_second_try_forgets_what_the_first_one_was_told()
    {
        _kms.Fail = (_, id) => id == "old" ? "DisabledException" : null;
        (_kms.Gate, _kms.GatedKey) = (new TaskCompletionSource().Task, "present");
        await TimeOutAsync(_ring, calls: 2, pause: 300);
        _kms.GatedKey = null; // Now neither is answered.
        Wait(3);
        Assert.Contains("of old, present within", await TimeOutAsync(_ring, calls: 2));
    }

    [Fact]
    public async Task A_timeout_names_the_callers_own_keys_even_if_the_list_has_changed()
    {
        (_kms.Gate, _kms.GatedKey, _ids) = (new TaskCompletionSource().Task, "present", ["present"]);
        var first = _ring.GetAsync().AsTask();
        await Eventually(() => _kms.Count("GetPublicKey") == 1);
        _ids = ["old"];
        await _ring.GetAsync();
        Wait(30);
        Assert.Contains("of present within", (await Assert.ThrowsAsync<SigningKeyException>(() => first.WaitAsync(TimeSpan.FromSeconds(20)))).Message);
    }

    /// <summary>The keys they already have still work.</summary>
    [Fact]
    public async Task After_a_quiet_spell_nobody_waits_more_than_2_seconds_for_a_disabled_key()
    {
        _kms.Fail = (_, id) => id == "old" ? "DisabledException" : null;
        await _ring.GetAsync();
        _kms.Gate = new TaskCompletionSource().Task;
        Wait(120);
        var first = _ring.GetAsync().AsTask();
        await Eventually(() => _kms.Count("GetPublicKey") == 3);
        Wait(1.9);
        var second = _ring.GetAsync().AsTask();
        await Task.Delay(50);
        Assert.False(first.IsCompleted || second.IsCompleted);
        Wait(0.1);
        foreach (var caller in new[] { first, second }) await AssertSignsFor(Present, (await caller.WaitAsync(TimeSpan.FromSeconds(20))).Current(_clock.Now), signs: false);
        Assert.True(_ring.GetAsync().IsCompletedSuccessfully); // The same try is still running, so there is no point in waiting again.
        Wait(5);
        Assert.True(_ring.GetAsync().IsCompletedSuccessfully);
    }

    [Fact]
    public async Task An_unexpected_failure_is_a_signing_key_failure()
    {
        var kms = System.Reflection.DispatchProxy.Create<Amazon.KeyManagementService.IAmazonKeyManagementService, NoReply>();
        var error = await Assert.ThrowsAsync<SigningKeyException>(async () => await new KmsKeyRing(kms, () => _ids, () => _certificates).GetAsync());
        Assert.Contains("NullReferenceException", error.Message);
    }

    public class NoReply : System.Reflection.DispatchProxy
    {
        protected override object? Invoke(System.Reflection.MethodInfo? method, object?[]? args) => Task.FromResult<Amazon.KeyManagementService.Model.GetPublicKeyResponse>(null!);
    }

    private static async Task Eventually(Func<bool> condition)
    {
        for (var i = 0; i < 800 && !condition(); i++) await Task.Delay(25);
        Assert.True(condition());
    }

    /// <summary>Lets one load run until it takes too long, and gives its message.</summary>
    private async Task<string> TimeOutAsync(KmsKeyRing ring, int calls, int pause = 0)
    {
        var before = _kms.Count("GetPublicKey");
        var keys = ring.GetAsync().AsTask();
        await Eventually(() => _kms.Count("GetPublicKey") >= before + calls);
        await Task.Delay(pause);
        Wait(30);
        return (await Assert.ThrowsAsync<SigningKeyException>(() => keys.WaitAsync(TimeSpan.FromSeconds(20)))).Message;
    }

    /// <summary>Only a disabled key may be left out. Anything else could be a mistake, or pass in a moment.</summary>
    [Theory]
    [InlineData("AccessDeniedException")]
    [InlineData("KeyUnavailableException")]
    [InlineData("NotFoundException")]
    public async Task Other_errors_with_an_old_key_stop_everything(string error)
    {
        _kms.Fail = (_, id) => id == "old" ? error : null;
        await RefusesAsync("old", error);
    }

    [Fact]
    public async Task An_outage_does_not_matter_once_the_keys_are_loaded()
    {
        var keys = await _ring.GetAsync();
        _kms.Fail = (action, _) => action == "GetPublicKey" ? "KMSInternalException" : null;
        for (var i = 0; i < 5; i++)
        {
            Wait(3600);
            Assert.Equal(keys.Keys.Count, (await _ring.GetAsync()).Keys.Count);
        }
        Assert.Equal(2, _kms.Count("GetPublicKey"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_load_that_takes_30_seconds_fails_names_the_key_and_is_tried_again(bool ignoresCancellation)
    {
        _ids = ["old"];
        await _ring.GetAsync();
        _ids = ["old", "present"];
        (_kms.Gate, _kms.IgnoresCancellation) = (new TaskCompletionSource().Task, ignoresCancellation);
        var keys = _ring.GetAsync().AsTask();
        for (var i = 0; i < 400 && _kms.Count("GetPublicKey") < 2; i++) await Task.Delay(25);
        Wait(29.9);
        await Task.Delay(50);
        Assert.False(keys.IsCompleted);
        Wait(0.1);
        var error = await Assert.ThrowsAsync<SigningKeyException>(() => keys.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal("AWS KMS did not give the public key of present within 30 seconds.", error.Message);

        _kms.Gate = Task.CompletedTask;
        Wait(3);
        await AssertSignsFor(Present, (await _ring.GetAsync()).Current(_clock.Now));
    }

    [Theory]
    [InlineData("DisabledException")]
    [InlineData("AccessDeniedException")]
    public async Task The_health_check_notices_a_key_that_can_be_read_but_not_used(string error)
    {
        var issuer = new OpenIdIssuer(new() { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)], NonceSecretName = "n" }, _ring,
            new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["n"] = [TestKeys.Seed(9)] }), new NoUsers(), new InMemoryTransactionStore(_clock), _clock);
        await issuer.CheckReadyAsync();
        _kms.Fail = (action, _) => action == "Sign" ? error : null;
        Wait(60);
        Assert.Equal($"AWS KMS Sign failed for the key '{FakeKms.Arn("present")}' with {error}.", (await Assert.ThrowsAsync<SigningKeyException>(() => issuer.CheckReadyAsync())).Message);
        Assert.Equal(2, _kms.Count("Sign"));
        _kms.Fail = null;
        Wait(3);
        await issuer.CheckReadyAsync();
    }

    /// <summary>Apps that listen for forgotten errors would otherwise report this one.</summary>
    [Fact]
    public async Task A_failure_after_every_caller_has_left_is_not_forgotten()
    {
        var forgotten = 0;
        EventHandler<UnobservedTaskExceptionEventArgs> listener = (_, e) => { if (e.Exception.ToString().Contains("abandoned")) Interlocked.Increment(ref forgotten); };
        TaskScheduler.UnobservedTaskException += listener;
        try
        {
            await AbandonAsync();
            await Task.Delay(300);
            for (var i = 0; i < 5; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                await Task.Delay(20);
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= listener;
        }
        Assert.Equal(0, forgotten);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task AbandonAsync()
    {
        var (kms, gate) = (new FakeKms(), new TaskCompletionSource());
        kms.Gate = gate.Task;
        using var cancel = new CancellationTokenSource();
        var keys = new KmsKeyRing(kms.Client, () => ["abandoned"], () => [Present]).GetAsync(cancel.Token).AsTask();
        for (var i = 0; i < 400 && kms.Count("GetPublicKey") == 0; i++) await Task.Delay(25);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => keys);
        gate.SetResult();
    }

    /// <summary>Loud at once, so that a mistake shows when it is made and not on the Monday that the key is needed.</summary>
    [Fact]
    public async Task A_wrong_key_id_or_certificate_stops_it_until_corrected()
    {
        await _ring.GetAsync();
        _ids = ["old", "present", "typo"];
        await RefusesAsync("typo", "NotFoundException");
        _ids = ["old", "present", "alias/next"];
        await RefusesAsync("alias/next");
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

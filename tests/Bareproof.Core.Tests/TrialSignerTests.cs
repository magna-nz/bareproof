using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;

namespace Bareproof.Core.Tests;

public class TrialSignerTests
{
    private readonly TestClock _clock = new(TestKeys.Now);
    private readonly TrialSigner _trial;
    private readonly Key _key = new(TestKeys.Issuer);

    public TrialSignerTests() => _trial = new TrialSigner(_clock);

    private Task CheckAsync(CancellationToken ct = default) => _trial.CheckAsync(_key, ct);
    private void Wait(double seconds) => _clock.Now += TimeSpan.FromSeconds(seconds);

    [Fact]
    public async Task Asks_the_key_once_a_minute_however_often_it_is_called()
    {
        var gate = new TaskCompletionSource();
        _key.Gate = gate.Task;
        var callers = Enumerable.Range(0, 20).Select(_ => CheckAsync()).ToArray();
        gate.SetResult();
        await Task.WhenAll(callers);
        Wait(59.9);
        await CheckAsync();
        Assert.Equal(1, _key.Calls);
        Wait(0.1);
        await CheckAsync();
        Assert.Equal(2, _key.Calls);
    }

    [Fact]
    public async Task Notices_a_failure_within_a_minute_and_the_recovery_within_3_seconds()
    {
        await CheckAsync();
        _key.Failure = new IOException("x");
        Wait(60);
        var error = await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync());
        Assert.Equal("The current key failed with IOException.", error.Message);
        Assert.Same(_key.Failure, error.InnerException);
        Wait(2.9);
        await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync());
        Assert.Equal(2, _key.Calls);
        _key.Failure = null;
        Wait(0.1);
        await CheckAsync();
    }

    [Fact]
    public async Task Another_key_is_tried_at_once()
    {
        await CheckAsync();
        await Assert.ThrowsAsync<SigningKeyException>(() => _trial.CheckAsync(new Key(TestKeys.Site) { Failure = new IOException() }, default));
        await CheckAsync();
    }

    /// <summary>A key ring of the app's own may do this.</summary>
    [Fact]
    public async Task New_objects_for_the_same_key_share_the_limit_and_the_newest_is_used()
    {
        var keys = Enumerable.Range(0, 50).Select(_ => new Key(TestKeys.Issuer)).ToArray();
        foreach (var key in keys) await _trial.CheckAsync(key, default);
        Assert.Equal(1, keys.Sum(k => k.Calls));
        Wait(60);
        await CheckAsync();
        Assert.Equal((1, 1), (keys.Sum(k => k.Calls), _key.Calls));
    }

    /// <summary>One object for everyone would collect the stack traces of all its callers, and so fill the logs.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_remembered_failure_is_new_for_each_caller_and_does_not_grow(bool isKnown)
    {
        _key.Failure = isKnown ? new SigningKeyException("x", new IOException()) : new IOException();
        var errors = new List<Exception>();
        for (var i = 0; i < 50; i++) errors.Add(await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync()));
        Assert.Equal(1, _key.Calls);
        Assert.Equal(50, errors.Distinct().Count());
        Assert.InRange(errors[^1].ToString().Length, 1, errors[0].ToString().Length + 1000);
    }

    [Fact]
    public async Task A_key_that_changes_the_message_does_not_change_the_next_one()
    {
        _key.ClearsMessage = true;
        await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync());
        Wait(3);
        await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync());
        Assert.Equal(2, _key.Calls);
        Assert.StartsWith("Bareproof health check.", System.Text.Encoding.ASCII.GetString(_key.LastMessage!));
    }

    [Fact]
    public async Task A_timeout_of_the_keys_own_is_not_called_30_seconds()
    {
        _key.Failure = new TimeoutException();
        Assert.Equal("The current key failed with TimeoutException.", (await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync())).Message);
    }

    /// <summary>It is still tried again a few times, in case only one call was stuck.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)] // Holds a thread only after its first await.
    public async Task A_key_that_always_blocks_takes_only_ten_threads_and_works_again_once_it_stops(bool blocksLater)
    {
        using var release = new ManualResetEventSlim();
        (_key.Blocks, _key.BlocksLater) = (release, blocksLater);
        try
        {
            for (var i = 1; i <= 13; i++)
            {
                var check = CheckAsync();
                if (i <= 10) await Eventually.Is(() => ValueTask.FromResult(_key.Calls == i));
                await Task.Delay(20);
                Wait(30);
                await Assert.ThrowsAsync<SigningKeyException>(() => check.WaitAsync(TimeSpan.FromSeconds(20)));
                Wait(3);
            }
            Assert.Equal(10, _key.Calls);
        }
        finally
        {
            release.Set();
        }
        await Eventually.Is(async () => { Wait(3); return await Record.ExceptionAsync(() => CheckAsync()) is null; });
    }

    [Fact]
    public async Task A_key_that_blocks_its_thread_fails_after_30_seconds()
    {
        using var release = new ManualResetEventSlim();
        _key.Blocks = release;
        var check = CheckAsync();
        await _key.Called.WaitAsync(TimeSpan.FromSeconds(20));
        await Task.Delay(50);
        Wait(30);
        try
        {
            Assert.Contains("30 seconds", (await Assert.ThrowsAsync<SigningKeyException>(() => check.WaitAsync(TimeSpan.FromSeconds(20)))).Message);
        }
        finally
        {
            release.Set();
        }
    }

    [Fact]
    public async Task A_wrong_signature_is_a_failure()
    {
        _key.Change = signature => TestKeys.Flip(signature, 100);
        await Assert.ThrowsAsync<SigningKeyException>(() => CheckAsync());
    }

    /// <summary>Even if the key ignores cancellation.</summary>
    [Fact]
    public async Task A_key_that_never_answers_fails_after_30_seconds()
    {
        _key.Gate = new TaskCompletionSource().Task;
        var check = CheckAsync();
        await _key.Called.WaitAsync(TimeSpan.FromSeconds(20));
        Wait(29.9);
        await Task.Delay(50);
        Assert.False(check.IsCompleted);
        Wait(0.1);
        Assert.Contains("30 seconds", (await Assert.ThrowsAsync<SigningKeyException>(() => check.WaitAsync(TimeSpan.FromSeconds(20)))).Message);
        Assert.True(_key.LastToken.IsCancellationRequested); // It was told to stop.
        _key.Gate = Task.CompletedTask;
        Wait(3);
        await CheckAsync();
    }

    /// <summary>Apps that listen for forgotten errors would otherwise report this one.</summary>
    [Fact]
    public async Task A_failure_after_the_timeout_is_not_forgotten()
    {
        var forgotten = 0;
        EventHandler<UnobservedTaskExceptionEventArgs> listener = (_, e) => { if (e.Exception.ToString().Contains("abandoned")) Interlocked.Increment(ref forgotten); };
        TaskScheduler.UnobservedTaskException += listener;
        try
        {
            await AbandonAsync();
            for (var i = 0; i < 5; i++)
            {
                await Task.Delay(50);
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= listener;
        }
        Assert.Equal(0, forgotten);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static async Task AbandonAsync()
    {
        var (clock, gate) = (new TestClock(TestKeys.Now), new TaskCompletionSource());
        var key = new Key(TestKeys.Issuer) { Gate = gate.Task, Failure = new IOException("abandoned") };
        var check = new TrialSigner(clock).CheckAsync(key, default);
        await key.Called.WaitAsync(TimeSpan.FromSeconds(20));
        clock.Now += TimeSpan.FromSeconds(30);
        await Assert.ThrowsAsync<SigningKeyException>(() => check);
        gate.SetResult();
    }

    [Fact]
    public async Task One_callers_cancellation_does_not_stop_the_others()
    {
        var gate = new TaskCompletionSource();
        (_key.Gate, _key.IsCancellable) = (gate.Task, true);
        using var cancel = new CancellationTokenSource();
        var (first, second) = (CheckAsync(cancel.Token), CheckAsync());
        await _key.Called.WaitAsync(TimeSpan.FromSeconds(20));
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        gate.SetResult();
        await second;
    }

    /// <summary>A credential's signed part starts with a CBOR array, and a token's with "eyJ".</summary>
    [Fact]
    public async Task What_is_signed_cannot_pass_for_a_credential_or_a_token()
    {
        await CheckAsync();
        Assert.StartsWith("Bareproof health check.", System.Text.Encoding.ASCII.GetString(_key.LastMessage!));
    }

    private sealed class Key(ISigningKey inner) : ISigningKey
    {
        private readonly TaskCompletionSource _called = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;
        public int Calls => _calls;
        public Task Called => _called.Task;
        public Exception? Failure { get; set; }
        public Func<byte[], byte[]>? Change { get; set; }
        public Task Gate { get; set; } = Task.CompletedTask;
        public bool IsCancellable { get; set; }
        public bool ClearsMessage { get; set; }
        public ManualResetEventSlim? Blocks { get; set; }
        public bool BlocksLater { get; set; }
        public byte[]? LastMessage { get; private set; }
        public CancellationToken LastToken { get; private set; }
        public byte[] PublicKey => inner.PublicKey;

        public async Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            (LastMessage, LastToken) = ([.. message], ct);
            if (ClearsMessage) Array.Clear(message);
            _called.TrySetResult();
            if (BlocksLater) await Task.Yield();
            Blocks?.Wait(CancellationToken.None);
            await Gate.WaitAsync(IsCancellable ? ct : CancellationToken.None);
            if (Failure is not null) throw Failure;
            var signature = await inner.SignAsync(message, ct);
            return Change?.Invoke(signature) ?? signature;
        }
    }
}

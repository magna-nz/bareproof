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
        Assert.Same(_key.Failure, await Assert.ThrowsAsync<IOException>(() => CheckAsync()));
        Wait(2.9);
        await Assert.ThrowsAsync<IOException>(() => CheckAsync());
        Assert.Equal(2, _key.Calls);
        _key.Failure = null;
        Wait(0.1);
        await CheckAsync();
    }

    [Fact]
    public async Task Another_key_is_tried_at_once()
    {
        await CheckAsync();
        var broken = new Key(TestKeys.Issuer) { Failure = new IOException() }; // Even with the same public key.
        await Assert.ThrowsAsync<IOException>(() => _trial.CheckAsync(broken, default));
        await CheckAsync();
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
        _key.Gate = gate.Task;
        using var cancel = new CancellationTokenSource();
        var (first, second) = (CheckAsync(cancel.Token), CheckAsync());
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
        public byte[]? LastMessage { get; private set; }
        public byte[] PublicKey => inner.PublicKey;

        public async Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            LastMessage = message;
            _called.TrySetResult();
            await Gate;
            if (Failure is not null) throw Failure;
            var signature = await inner.SignAsync(message, ct);
            return Change?.Invoke(signature) ?? signature;
        }
    }
}

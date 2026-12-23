using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Amazon.KeyManagementService;
using Amazon.Runtime;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Bareproof.Aws.Tests;

/// <summary>Stands in for AWS behind the real AWS client, following the rules in AWS's API reference. Nothing leaves the process.</summary>
internal sealed class FakeKms : HttpMessageHandler
{
    private const string PublicKeyHeader = "308207b2300b0609608648016503040312038207a100";

    private readonly ConcurrentDictionary<string, byte[]> _seeds = new();

    public FakeKms() => Client = new AmazonKeyManagementServiceClient(new BasicAWSCredentials("test", "test"),
        new AmazonKeyManagementServiceConfig { ServiceURL = "http://kms.test", AuthenticationRegion = "us-east-1", MaxErrorRetry = 0, HttpClientFactory = new Factory(this) });

    public AmazonKeyManagementServiceClient Client { get; }
    public ConcurrentQueue<(string Action, JsonObject Body)> Calls { get; } = [];
    /// <summary>Changes a good reply. Gets the action.</summary>
    public Action<string, JsonObject>? Change { get; set; }
    /// <summary>The name of the AWS error to answer with, if any. Gets the action and the key.</summary>
    public Func<string, string, string?>? Fail { get; set; }
    public Task Gate { get; set; } = Task.CompletedTask;
    /// <summary>The only key that <see cref="Gate"/> holds up. All, if null.</summary>
    public string? GatedKey { get; set; }
    public bool IgnoresCancellation { get; set; }

    public static string Arn(string id) => $"arn:aws:kms:us-east-1:111122223333:key/{id}";

    public string Add(string id, byte[] seed)
    {
        _seeds[Arn(id)] = seed;
        return Arn(id);
    }

    public int Count(string action) => Calls.Count(c => c.Action == action);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var action = request.Headers.GetValues("X-Amz-Target").Single()["TrentService.".Length..];
        var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct))!.AsObject();
        Calls.Enqueue((action, body));
        var id = (string)body["KeyId"]!;
        if (GatedKey is null || GatedKey == id) await Gate.WaitAsync(IgnoresCancellation ? CancellationToken.None : ct);

        var arn = id.StartsWith("arn:", StringComparison.Ordinal) ? id : Arn(id);
        if (Fail?.Invoke(action, id) is { } error) return Reply(400, new JsonObject { ["__type"] = error, ["message"] = "Refused." });
        if (!_seeds.TryGetValue(arn, out var seed)) return Reply(400, new JsonObject { ["__type"] = "NotFoundException", ["message"] = "No such key." });

        var key = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
        var reply = new JsonObject { ["KeyId"] = arn };
        if (action == "GetPublicKey")
        {
            reply["PublicKey"] = Convert.ToBase64String([.. Convert.FromHexString(PublicKeyHeader), .. key.GetPublicKeyEncoded()]);
            reply["KeySpec"] = "ML_DSA_65";
            reply["KeyUsage"] = "SIGN_VERIFY";
            reply["SigningAlgorithms"] = new JsonArray("ML_DSA_SHAKE_256");
        }
        else
        {
            var message = Convert.FromBase64String((string)body["Message"]!);
            if (action != "Sign" || (string)body["SigningAlgorithm"]! != "ML_DSA_SHAKE_256" || (string)body["MessageType"]! != "EXTERNAL_MU" || message.Length != 64)
                return Reply(400, new JsonObject { ["__type"] = "ValidationException", ["message"] = "Wrong request." });
            reply["Signature"] = Convert.ToBase64String(SignDigest(key, message));
            reply["SigningAlgorithm"] = "ML_DSA_SHAKE_256";
        }
        Change?.Invoke(action, reply);
        return Reply(200, reply);
    }

    /// <summary>BouncyCastle has no public way to sign a digest, so this gives its signer a hash that already holds the answer.</summary>
    private static byte[] SignDigest(MLDsaPrivateKeyParameters key, byte[] digest)
    {
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(true, key);
        typeof(MLDsaSigner).GetField("m_msgRepDigest", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(signer, new KnownDigest(digest));
        return signer.GenerateSignature();
    }

    private static HttpResponseMessage Reply(int status, JsonObject body) =>
        new((HttpStatusCode)status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/x-amz-json-1.1") };

    /// <summary>Gives the digest the first time. The signer then uses the same object for its other hashes.</summary>
    private sealed class KnownDigest(byte[] digest) : ShakeDigest(256)
    {
        private bool _isGiven;

        public override int OutputFinal(byte[] output, int offset, int length) => OutputFinal(output.AsSpan(offset, length));

        public override int OutputFinal(Span<byte> output)
        {
            var written = base.OutputFinal(output); // Also resets it.
            if (!_isGiven) digest.CopyTo(output);
            _isGiven = true;
            return written;
        }
    }

    private sealed class Factory(FakeKms kms) : HttpClientFactory
    {
        public override HttpClient CreateHttpClient(IClientConfig config) => new(kms, disposeHandler: false);
    }
}

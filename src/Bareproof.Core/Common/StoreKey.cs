using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Bareproof.Core;

/// <summary>Turns secrets and names into keys for <see cref="ITransactionStore"/>, so that the store never holds the secrets.</summary>
internal static class StoreKey
{
    /// <summary>SHA-256. Each part has its length in front, so that no two lists of parts give the same bytes.</summary>
    public static byte[] Hash(params ReadOnlySpan<string> parts)
    {
        var length = new byte[sizeof(int)];
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var part in parts)
        {
            var bytes = Encoding.UTF8.GetBytes(part);
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return hash.GetHashAndReset();
    }
}

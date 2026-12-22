using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Bareproof.Core;

/// <summary>Received bytes were not a valid message.</summary>
public sealed class MalformedMessageException(string message) : Exception(message);

/// <summary>Writes the wire format: big-endian integers and length-prefixed fields.</summary>
/// <remarks>Outgrown buffers are always wiped. Dispose when writing secrets, to wipe the last one too.</remarks>
public sealed class WireWriter : IDisposable
{
    private byte[] _buffer = new byte[256];
    private int _length;

    /// <summary>What has been written, without making another copy.</summary>
    public ReadOnlySpan<byte> Written => _buffer.AsSpan(0, _length);

    public WireWriter Byte(byte value) { Reserve(1)[0] = value; return this; }

    public WireWriter Int32(int value) { BinaryPrimitives.WriteInt32BigEndian(Reserve(4), value); return this; }

    public WireWriter Int64(long value) { BinaryPrimitives.WriteInt64BigEndian(Reserve(8), value); return this; }

    public WireWriter Bytes(ReadOnlySpan<byte> value) { Int32(value.Length); value.CopyTo(Reserve(value.Length)); return this; }

    public WireWriter Text(string value) => Bytes(Encoding.ASCII.GetBytes(value));

    public byte[] ToArray() => Written.ToArray();

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_buffer);
        _length = 0;
    }

    private Span<byte> Reserve(int count)
    {
        var needed = checked(_length + count);
        if (needed > _buffer.Length)
        {
            var bigger = new byte[Math.Max(needed, (int)Math.Min(_buffer.Length * 2L, Array.MaxLength))];
            Written.CopyTo(bigger);
            CryptographicOperations.ZeroMemory(_buffer);
            _buffer = bigger;
        }
        var span = _buffer.AsSpan(_length, count);
        _length = needed;
        return span;
    }
}

/// <summary>Strict reader. Anything unexpected, including trailing bytes, is rejected.</summary>
public ref struct WireReader(ReadOnlySpan<byte> data)
{
    private ReadOnlySpan<byte> _rest = data;

    public byte Byte() => Take(1)[0];
    public int Int32() => BinaryPrimitives.ReadInt32BigEndian(Take(4));
    public long Int64() => BinaryPrimitives.ReadInt64BigEndian(Take(8));

    public byte[] Bytes(int maxLength)
    {
        var length = Int32();
        if (length < 0 || length > maxLength) throw new MalformedMessageException("Field length out of range.");
        return Take(length).ToArray();
    }

    public byte[] FixedBytes(int length)
    {
        var value = Bytes(length);
        return value.Length == length ? value : throw new MalformedMessageException("Field has the wrong length.");
    }

    public string Text(int maxLength)
    {
        var raw = Bytes(maxLength);
        foreach (var b in raw)
            if (b is < 0x21 or > 0x7e) throw new MalformedMessageException("Text must be printable ASCII without spaces.");
        return Encoding.ASCII.GetString(raw);
    }

    public int Count(int min, int max)
    {
        var count = Int32();
        return count >= min && count <= max ? count : throw new MalformedMessageException("List size out of range.");
    }

    public void Expect(MessageType type)
    {
        if (Byte() != Protocol.Version) throw new MalformedMessageException("Unsupported protocol version.");
        if (Byte() != (byte)type) throw new MalformedMessageException("Unexpected message type.");
    }

    public void End()
    {
        if (!_rest.IsEmpty) throw new MalformedMessageException("Unexpected trailing bytes.");
    }

    private ReadOnlySpan<byte> Take(int count)
    {
        if (count > _rest.Length) throw new MalformedMessageException("Message is truncated.");
        var taken = _rest[..count];
        _rest = _rest[count..];
        return taken;
    }
}

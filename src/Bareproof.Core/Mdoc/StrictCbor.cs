using System.Formats.Cbor;

namespace Bareproof.Core.Mdoc;

/// <summary>Reads and writes the strict CBOR of contract section 3.</summary>
internal static class StrictCbor
{
    public const int MaxSize = 64 * 1024;
    public const int MaxDepth = 16;
    private const CborTag EncodedCbor = (CborTag)24;

    /// <summary>
    /// Runs a parser and reports any bad input as <see cref="MalformedMdocException"/>. The input is copied first, so
    /// that later changes to the caller's buffer cannot separate what was checked from what was read.
    /// </summary>
    public static T Parse<T>(ReadOnlyMemory<byte> cbor, Func<ReadOnlyMemory<byte>, T> parser)
    {
        if (cbor.Length > MaxSize) throw new MalformedMdocException("Larger than 64 KiB.");
        try
        {
            return parser(cbor.ToArray());
        }
        catch (Exception e) when (e is CborContentException or InvalidOperationException or OverflowException)
        {
            // The first is bad CBOR, the second a wrong type, the third a number that is too large.
            throw new MalformedMdocException(e.Message);
        }
    }

    /// <summary>Checks all of the data, then returns a reader at its start.</summary>
    public static CborReader Open(ReadOnlyMemory<byte> data)
    {
        // Strict mode rejects duplicate keys, invalid UTF-8 and bad simple values.
        var reader = new CborReader(data, CborConformanceMode.Strict);
        while (reader.PeekState() != CborReaderState.Finished) CheckNext(reader);
        if (reader.BytesRemaining != 0) throw new MalformedMdocException("Bytes left over.");
        return new CborReader(data, CborConformanceMode.Strict);
    }

    /// <summary>Reads <c>24(x)</c> and returns x, which is not checked until it is opened.</summary>
    public static ReadOnlyMemory<byte> ReadEmbedded(CborReader reader)
    {
        if (reader.ReadTag() != EncodedCbor) throw new MalformedMdocException("Expected tag 24.");
        return reader.ReadByteString();
    }

    public static CborWriter Writer() => new(CborConformanceMode.Strict);

    /// <summary>Encodes <c>24(x)</c>.</summary>
    public static byte[] Embed(ReadOnlySpan<byte> content)
    {
        var writer = Writer();
        writer.WriteTag(EncodedCbor);
        writer.WriteByteString(content);
        return writer.Encode();
    }

    /// <summary>Moves past one value or container edge, checking what strict mode does not.</summary>
    private static void CheckNext(CborReader reader)
    {
        var before = reader.BytesRemaining;
        int Used() => before - reader.BytesRemaining;

        switch (reader.PeekState())
        {
            case CborReaderState.UnsignedInteger: RequireShortest(reader.ReadUInt64(), Used()); break;
            case CborReaderState.NegativeInteger: RequireShortest(reader.ReadCborNegativeIntegerRepresentation(), Used()); break;
            case CborReaderState.Tag: RequireShortest((ulong)reader.ReadTag(), Used()); break;
            case CborReaderState.ByteString:
                var bytes = reader.ReadByteString().Length;
                RequireShortest((ulong)bytes, Used() - bytes);
                break;
            case CborReaderState.TextString:
                var text = reader.ReadDefiniteLengthTextStringBytes().Length;
                RequireShortest((ulong)text, Used() - text);
                break;
            case CborReaderState.StartArray: CheckStart(reader, reader.ReadStartArray(), Used()); break;
            case CborReaderState.StartMap: CheckStart(reader, reader.ReadStartMap(), Used()); break;
            case CborReaderState.EndArray: reader.ReadEndArray(); break;
            case CborReaderState.EndMap: reader.ReadEndMap(); break;
            case CborReaderState.StartIndefiniteLengthByteString or CborReaderState.StartIndefiniteLengthTextString:
                throw new MalformedMdocException("Indefinite length.");
            default: reader.SkipValue(); break; // Simple values and floating point.
        }
    }

    private static void CheckStart(CborReader reader, int? count, int headLength)
    {
        if (count is null) throw new MalformedMdocException("Indefinite length.");
        RequireShortest((ulong)count, headLength);
        if (reader.CurrentDepth > MaxDepth) throw new MalformedMdocException("Nested too deeply.");
    }

    private static void RequireShortest(ulong value, int headLength)
    {
        var shortest = value switch { < 24 => 1, <= byte.MaxValue => 2, <= ushort.MaxValue => 3, <= uint.MaxValue => 5, _ => 9 };
        if (headLength != shortest) throw new MalformedMdocException("Integer not in its shortest form.");
    }
}

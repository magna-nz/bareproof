using System.Formats.Cbor;
using System.Globalization;

namespace Bareproof.Core.Mdoc;

/// <summary>A CBOR map read as named fields. Fields nobody asks for are reported as unknown.</summary>
internal sealed class CborFields
{
    // Text and other keys are kept apart, so that the text "1" cannot pass as the number 1.
    private readonly Dictionary<(bool IsText, string Name), ReadOnlyMemory<byte>> _fields = [];
    private readonly string _path;

    /// <param name="path">Where the map is, for messages.</param>
    public CborFields(CborReader reader, string path)
    {
        _path = path;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
            _fields.Add(ReadKey(reader), reader.ReadEncodedValue());
        reader.ReadEndMap();
    }

    public CborFields(ReadOnlyMemory<byte> map, string path) : this(StrictCbor.Open(map), path) { }

    public CborReader Take(string name) => new(TakeEncoded(name), CborConformanceMode.Strict);

    public CborReader Take(int label) => new(TakeEncoded((false, label.ToString(CultureInfo.InvariantCulture))), CborConformanceMode.Strict);

    public CborFields TakeMap(string name) => new(Take(name), $"{_path}.{name}");

    /// <summary>The field exactly as received.</summary>
    public ReadOnlyMemory<byte> TakeEncoded(string name) => TakeEncoded((true, name));

    /// <summary>Call after taking every known field.</summary>
    public void ReportRest(List<string> unknown) => unknown.AddRange(_fields.Keys.Select(key => $"{_path}.{key.Name}"));

    private ReadOnlyMemory<byte> TakeEncoded((bool, string Name) key) =>
        _fields.Remove(key, out var value) ? value : throw new MalformedMdocException($"Missing {_path}.{key.Name}.");

    private static (bool, string) ReadKey(CborReader reader)
    {
        if (reader.PeekState() == CborReaderState.TextString) return (true, reader.ReadTextString());
        var encoded = reader.ReadEncodedValue();
        var key = new CborReader(encoded, CborConformanceMode.Strict);
        var isSmallInteger = encoded.Length <= 5 && (key.PeekState() is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger);
        return (false, isSmallInteger ? key.ReadInt64().ToString(CultureInfo.InvariantCulture) : "0x" + Convert.ToHexString(encoded.Span));
    }
}

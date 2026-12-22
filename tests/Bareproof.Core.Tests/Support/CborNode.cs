namespace Bareproof.Core.Tests.Support;

/// <summary>
/// A decoded CBOR value that can be changed and encoded again. Looks inside byte strings that hold CBOR, so a test can
/// damage every field at every level.
/// </summary>
internal sealed class CborNode
{
    private byte[] _raw = []; // Used when there are no children.
    private int _major;
    private int _tag;

    public string Path { get; private set; } = "";
    /// <summary>Array items, map values, or the one value inside a tag or byte string.</summary>
    public List<CborNode> Children { get; } = [];
    /// <summary>Map keys, in the order of <see cref="Children"/>.</summary>
    public List<byte[]> Keys { get; } = [];
    public bool IsMap => _major == 5;
    public int Major => _major;

    public static CborNode Decode(byte[] data)
    {
        var position = 0;
        var node = Read(data, ref position, "");
        Assert.Equal(data.Length, position);
        return node;
    }

    /// <summary>Replaces the value.</summary>
    public void Become(byte[] raw) => (_raw, _major) = (raw, -1);

    /// <summary>This value and everything inside it.</summary>
    public IEnumerable<CborNode> All() => [this, .. Children.SelectMany(c => c.All())];

    public byte[] Encode() => _major switch
    {
        2 when Children.Count == 1 => Cbor.Bytes(Children[0].Encode()),
        4 => Cbor.List([.. Children.Select(c => c.Encode())]),
        5 => Cbor.Map([.. Keys.Zip(Children, (k, v) => (k, v.Encode()))]),
        6 => Cbor.Tag(_tag, Children[0].Encode()),
        _ => _raw,
    };

    private static CborNode Read(byte[] data, ref int position, string path)
    {
        var start = position;
        var (major, value) = ReadHead(data, ref position);
        var node = new CborNode { _major = major, Path = path };
        switch (major)
        {
            case 2:
                position += value;
                if (HoldsCbor(data[(position - value)..position])) node.Children.Add(Read(data[(position - value)..position], path));
                break;
            case 3: position += value; break;
            case 4:
                for (var i = 0; i < value; i++) node.Children.Add(Read(data, ref position, $"{path}[{i}]"));
                break;
            case 5:
                for (var i = 0; i < value; i++)
                {
                    var keyStart = position;
                    var (keyMajor, keyValue) = ReadHead(data, ref position);
                    var name = keyMajor == 0 ? $"{keyValue}" : keyMajor == 1 ? $"{-1 - keyValue}" : System.Text.Encoding.ASCII.GetString(data, position, keyValue);
                    if (keyMajor > 1) position += keyValue;
                    node.Keys.Add(data[keyStart..position]);
                    node.Children.Add(Read(data, ref position, $"{path}/{name}"));
                }
                break;
            case 6:
                node._tag = value;
                node.Children.Add(Read(data, ref position, path));
                break;
        }
        node._raw = data[start..position];
        return node;
    }

    private static CborNode Read(byte[] data, string path)
    {
        var position = 0;
        return Read(data, ref position, path);
    }

    private static bool HoldsCbor(byte[] content) => content is [0xa0 or 0xa1 or 0xa2 or 0xa4 or 0xa6, ..] or [0xd8, 0x18, ..];

    private static (int Major, int Value) ReadHead(byte[] data, ref int position)
    {
        var first = data[position++];
        var (major, value) = (first >> 5, first & 31);
        var extra = value switch { 24 => 1, 25 => 2, 26 => 4, _ => 0 };
        if (extra > 0) value = 0;
        for (var i = 0; i < extra; i++) value = value << 8 | data[position++];
        return (major, value);
    }
}

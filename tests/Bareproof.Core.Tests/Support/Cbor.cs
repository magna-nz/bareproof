using System.Text;

namespace Bareproof.Core.Tests.Support;

/// <summary>A tiny CBOR encoder of our own, so tests do not depend on the library that the product code uses.</summary>
internal static class Cbor
{
    public static byte[] Hex(string hex) => Convert.FromHexString(hex.Replace(" ", ""));
    public static byte[] Ascii(string text) => Encoding.ASCII.GetBytes(text);
    public static byte[] Concat(params byte[][] parts) => [.. parts.SelectMany(p => p)];

    public static byte[] Int(long value) => value >= 0 ? Head(0, value) : Head(1, -1 - value);
    public static byte[] Bytes(byte[] value) => [.. Head(2, value.Length), .. value];
    public static byte[] Text(string value) => [.. Head(3, Encoding.UTF8.GetByteCount(value)), .. Encoding.UTF8.GetBytes(value)];
    public static byte[] List(params byte[][] items) => [.. Head(4, items.Length), .. Concat(items)];
    public static byte[] Map(params (byte[] Key, byte[] Value)[] fields) => [.. Head(5, fields.Length), .. fields.SelectMany(f => f.Key.Concat(f.Value))];
    public static byte[] Tag(int tag, byte[] content) => [.. Head(6, tag), .. content];
    public static byte[] Embedded(byte[] content) => Tag(24, Bytes(content));
    public static byte[] Date(string text) => Tag(0, Text(text));
    public static readonly byte[] False = [0xf4];
    public static readonly byte[] True = [0xf5];
    public static readonly byte[] Null = [0xf6];

    private static byte[] Head(int major, long value) => value switch
    {
        < 24 => [(byte)(major << 5 | (int)value)],
        < 0x100 => [(byte)(major << 5 | 24), (byte)value],
        < 0x10000 => [(byte)(major << 5 | 25), (byte)(value >> 8), (byte)value],
        _ => [(byte)(major << 5 | 26), (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value],
    };
}

/// <summary>An editable CBOR map.</summary>
internal sealed class Fields
{
    private readonly List<(byte[] Key, byte[] Value)> _fields = [];

    public Fields Set(string key, byte[] value) => Set(Cbor.Text(key), value);
    public Fields Set(int key, byte[] value) => Set(Cbor.Int(key), value);

    public Fields Set(byte[] key, byte[] value)
    {
        var index = _fields.FindIndex(f => f.Key.AsSpan().SequenceEqual(key));
        if (index < 0) _fields.Add((key, value));
        else _fields[index] = (key, value);
        return this;
    }

    public Fields Merge(Fields others)
    {
        foreach (var (key, value) in others._fields) Set(key, value);
        return this;
    }

    /// <summary>The same fields, written in the opposite order.</summary>
    public void Reverse() => _fields.Reverse();

    /// <summary>Adds the field even if it is already there.</summary>
    public void AddAgain(string key, byte[] value) => _fields.Add((Cbor.Text(key), value));

    public void Remove(string key) => Remove(Cbor.Text(key));
    public void Remove(int key) => Remove(Cbor.Int(key));
    private void Remove(byte[] key) => Assert.Equal(1, _fields.RemoveAll(f => f.Key.AsSpan().SequenceEqual(key)));

    public byte[] Encode() => Cbor.Map([.. _fields]);
}

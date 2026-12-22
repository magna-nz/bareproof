using System.Security.Cryptography;

namespace Bareproof.Core.Mdoc;

/// <summary>Ties a proof to one site, session and request (OpenID4VP 1.0, appendix B.2.6).</summary>
public static class SessionTranscript
{
    public static byte[] ForRedirect(string clientId, string nonce, byte[]? jwkThumbprint, string responseUri) =>
        Build("OpenID4VPHandover", [clientId, nonce], jwkThumbprint, responseUri);

    public static byte[] ForBrowserApi(string origin, string nonce, byte[]? jwkThumbprint) =>
        Build("OpenID4VPDCAPIHandover", [origin, nonce], jwkThumbprint, null);

    private static byte[] Build(string handover, string[] texts, byte[]? jwkThumbprint, string? responseUri)
    {
        if (jwkThumbprint is not null && jwkThumbprint.Length != SHA256.HashSizeInBytes)
            throw new ArgumentException("A thumbprint must be 32 bytes.", nameof(jwkThumbprint));

        var info = StrictCbor.Writer();
        info.WriteStartArray(responseUri is null ? 3 : 4);
        foreach (var text in texts) info.WriteTextString(text);
        if (jwkThumbprint is null) info.WriteNull();
        else info.WriteByteString(jwkThumbprint);
        if (responseUri is not null) info.WriteTextString(responseUri);
        info.WriteEndArray();

        var transcript = StrictCbor.Writer();
        transcript.WriteStartArray(3);
        transcript.WriteNull();
        transcript.WriteNull();
        transcript.WriteStartArray(2);
        transcript.WriteTextString(handover);
        transcript.WriteByteString(SHA256.HashData(info.Encode()));
        transcript.WriteEndArray();
        transcript.WriteEndArray();
        return transcript.Encode();
    }
}

namespace Sdkey.Crypto;

/// <summary>
/// Base64 helpers (standard and URL-safe).
/// </summary>
public static class Encoding
{
    public static string BytesToBase64(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data);

    public static byte[] Base64ToBytes(string b64)
    {
        var normalized = b64.Replace('-', '+').Replace('_', '/');
        var pad = normalized.Length % 4 == 0 ? 0 : 4 - (normalized.Length % 4);
        if (pad != 0)
        {
            normalized += new string('=', pad);
        }

        try
        {
            return Convert.FromBase64String(normalized);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("invalid base64", nameof(b64), ex);
        }
    }
}

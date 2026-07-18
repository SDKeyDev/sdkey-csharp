namespace Sdkey;

/// <summary>
/// Active sealed-session state after a successful init handshake.
/// </summary>
public sealed class SessionState
{
    public SessionState(
        string sessionId,
        byte[] aesKey,
        string serverNonceB64,
        string hkdfSaltB64)
    {
        SessionId = sessionId;
        AesKey = aesKey;
        ServerNonceB64 = serverNonceB64;
        HkdfSaltB64 = hkdfSaltB64;
    }

    public string SessionId { get; }
    public byte[] AesKey { get; }
    public string ServerNonceB64 { get; }
    public string HkdfSaltB64 { get; }
}

namespace Sdkey;

/// <summary>
/// Protocol and transport errors for the SDKey client.
/// </summary>
public sealed class SdkeyError : Exception
{
    public SdkeyError(
        SdkeyErrorCode code,
        string message,
        Exception? innerException = null,
        string? serverCode = null)
        : base(message, innerException)
    {
        Code = code.ToWireString();
        ErrorCode = code;
        ServerCode = serverCode;
    }

    public SdkeyError(
        string code,
        string message,
        Exception? innerException = null,
        string? serverCode = null)
        : base(message, innerException)
    {
        Code = code;
        ErrorCode = SdkeyErrorCodeExtensions.FromWireString(code);
        ServerCode = serverCode;
    }

    /// <summary>SDK wire protocol error code (e.g. <c>HELLO_SIGNATURE_INVALID</c>).</summary>
    public string Code { get; }

    /// <summary>Typed protocol error code.</summary>
    public SdkeyErrorCode ErrorCode { get; }

    /// <summary>Server <c>code</c> from plaintext init/auth failure bodies, when present.</summary>
    public string? ServerCode { get; }
}

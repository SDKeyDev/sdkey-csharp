namespace Sdkey;

/// <summary>
/// Protocol and transport error codes for <see cref="SdkeyError"/>.
/// </summary>
public enum SdkeyErrorCode
{
    InitFailed,
    HelloSignatureInvalid,
    ValidateResponseInvalid,
    ResponseSignatureInvalid,
    SessionMismatch,
    ClockSkew,
    AuthFailed,
    Network,
    HwidUnavailable,
    Unknown,
}

/// <summary>
/// Wire-string helpers for <see cref="SdkeyErrorCode"/>.
/// </summary>
public static class SdkeyErrorCodeExtensions
{
    public static string ToWireString(this SdkeyErrorCode code) => code switch
    {
        SdkeyErrorCode.InitFailed => "INIT_FAILED",
        SdkeyErrorCode.HelloSignatureInvalid => "HELLO_SIGNATURE_INVALID",
        SdkeyErrorCode.ValidateResponseInvalid => "VALIDATE_RESPONSE_INVALID",
        SdkeyErrorCode.ResponseSignatureInvalid => "RESPONSE_SIGNATURE_INVALID",
        SdkeyErrorCode.SessionMismatch => "SESSION_MISMATCH",
        SdkeyErrorCode.ClockSkew => "CLOCK_SKEW",
        SdkeyErrorCode.AuthFailed => "AUTH_FAILED",
        SdkeyErrorCode.Network => "NETWORK",
        SdkeyErrorCode.HwidUnavailable => "HWID_UNAVAILABLE",
        _ => "UNKNOWN",
    };

    public static SdkeyErrorCode FromWireString(string code) => code switch
    {
        "INIT_FAILED" => SdkeyErrorCode.InitFailed,
        "HELLO_SIGNATURE_INVALID" => SdkeyErrorCode.HelloSignatureInvalid,
        "VALIDATE_RESPONSE_INVALID" => SdkeyErrorCode.ValidateResponseInvalid,
        "RESPONSE_SIGNATURE_INVALID" => SdkeyErrorCode.ResponseSignatureInvalid,
        "SESSION_MISMATCH" => SdkeyErrorCode.SessionMismatch,
        "CLOCK_SKEW" => SdkeyErrorCode.ClockSkew,
        "AUTH_FAILED" => SdkeyErrorCode.AuthFailed,
        "NETWORK" => SdkeyErrorCode.Network,
        "HWID_UNAVAILABLE" => SdkeyErrorCode.HwidUnavailable,
        _ => SdkeyErrorCode.Unknown,
    };
}

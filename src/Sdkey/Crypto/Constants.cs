namespace Sdkey.Crypto;

/// <summary>
/// Wire-protocol constants (protocol v1).
/// </summary>
public static class Constants
{
    public const int ProtocolVersion = 1;

    public const int ClockSkewSeconds = 60;

    public const int ClientNonceBytes = 32;
    public const int ServerNonceBytes = 32;
    public const int ValidateNonceBytes = 16;

    public const int AesGcmIvBytes = 12;
    public const int AesGcmTagBits = 128;
    public const int AesGcmTagBytes = 16;
    public const int SessionAesKeyBytes = 32;

    public const string SessionHkdfInfoPrefix = "sdkey-session-v1";

    public static readonly IReadOnlyList<string> ValidateFailureCodes =
    [
        "SESSION_EXPIRED",
        "CLOCK_SKEW",
        "REPLAY",
        "LICENSE_NOT_FOUND",
        "APP_MISMATCH",
        "BANNED",
        "EXPIRED",
        "HWID_MISMATCH",
        "DECRYPT_FAIL",
        "APP_DISABLED",
        "APP_OUTDATED",
        "HWID_BANNED",
        "IP_BANNED",
    ];
}

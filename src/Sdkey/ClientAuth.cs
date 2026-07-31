namespace Sdkey;

/// <summary>Parameters for <see cref="SdkeyClient.RegisterAsync"/>.</summary>
public sealed class RegisterParams
{
    public required string Username { get; init; }
    public required string Password { get; init; }
    public string? Email { get; init; }
    public string? LicenseKey { get; init; }
    public string? Hwid { get; init; }
}

/// <summary>Parameters for <see cref="SdkeyClient.LoginAsync"/>.</summary>
public sealed class LoginParams
{
    public required string Username { get; init; }
    public required string Password { get; init; }
    public string? Hwid { get; init; }
}

/// <summary>
/// Parameters for <see cref="SdkeyClient.UpgradeAsync"/>.
/// Username + license key only (no password).
/// </summary>
public sealed class UpgradeParams
{
    public required string Username { get; init; }
    public required string LicenseKey { get; init; }
    public string? Hwid { get; init; }
}

/// <summary>User object returned by register / login / upgrade.</summary>
public sealed class ClientAuthUser
{
    public required string Id { get; init; }
    public required string Username { get; init; }
    public string? Email { get; init; }
    public required string ApplicationId { get; init; }
}

/// <summary>License object returned by register / login / upgrade when linked.</summary>
public sealed class ClientAuthLicense
{
    public required string Id { get; init; }
    public required string Status { get; init; }
    public string? ExpiresAt { get; init; }
    public required int SubscriptionTier { get; init; }
}

/// <summary>Session metadata returned by register / login / upgrade.</summary>
public sealed class ClientAuthSession
{
    public required string Ip { get; init; }
    public string? Hwid { get; init; }
}

/// <summary>
/// Success shape for register / login / upgrade (from sealed response plaintext).
/// Failures throw <see cref="SdkeyError"/> with server <c>message</c> / <c>code</c>.
/// </summary>
public sealed class ClientAuthResult
{
    public required string SessionToken { get; init; }
    public required string ExpiresAt { get; init; }
    public required ClientAuthUser User { get; init; }
    public ClientAuthLicense? License { get; init; }
    public required ClientAuthSession Session { get; init; }
}

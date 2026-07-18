namespace Sdkey;

/// <summary>
/// Result of a sealed license validate call.
/// </summary>
public sealed class ValidateResult
{
    public ValidateResult(
        bool success,
        string code,
        string message,
        string? status,
        string? expiresAt,
        int? subscriptionTier,
        long timestamp)
    {
        Success = success;
        Code = code;
        Message = message;
        Status = status;
        ExpiresAt = expiresAt;
        SubscriptionTier = subscriptionTier;
        Timestamp = timestamp;
    }

    public bool Success { get; }
    public string Code { get; }

    /// <summary>User-facing text from the sealed body (<c>message</c>, not <c>error</c>).</summary>
    public string Message { get; }

    public string? Status { get; }
    public string? ExpiresAt { get; }

    /// <summary>Present on success (≥ 0); <c>null</c> on sealed failure.</summary>
    public int? SubscriptionTier { get; }

    public long Timestamp { get; }
}

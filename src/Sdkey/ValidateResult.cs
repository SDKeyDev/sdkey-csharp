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
        long timestamp)
    {
        Success = success;
        Code = code;
        Message = message;
        Status = status;
        ExpiresAt = expiresAt;
        Timestamp = timestamp;
    }

    public bool Success { get; }
    public string Code { get; }
    public string Message { get; }
    public string? Status { get; }
    public string? ExpiresAt { get; }
    public long Timestamp { get; }
}

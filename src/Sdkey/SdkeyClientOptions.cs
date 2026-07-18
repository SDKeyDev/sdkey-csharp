using System.Text.Json;

namespace Sdkey;

/// <summary>
/// Optional HTTP POST override: <c>(url, jsonBody) =&gt; (statusCode, responseJson)</c>.
/// </summary>
public delegate Task<(int StatusCode, JsonElement Body)> SdkeyHttpPost(
    string url,
    object body,
    CancellationToken cancellationToken);

/// <summary>
/// Configuration for <see cref="SdkeyClient"/>.
/// </summary>
public sealed class SdkeyClientOptions
{
    public required string ApiBaseUrl { get; init; }
    public required string AppId { get; init; }
    public required string AppPublicKeyB64 { get; init; }

    /// <summary>
    /// Optional transport override for tests or custom HTTP stacks.
    /// </summary>
    public SdkeyHttpPost? HttpPost { get; init; }

    /// <summary>
    /// Optional <see cref="HttpClient"/> used when <see cref="HttpPost"/> is not set.
    /// </summary>
    public HttpClient? HttpClient { get; init; }
}

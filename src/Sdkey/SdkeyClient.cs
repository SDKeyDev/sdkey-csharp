using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using NSec.Cryptography;
using Sdkey.Crypto;

namespace Sdkey;

/// <summary>
/// SDKey license client.
/// Flow: <see cref="InitAsync"/> (session handshake) → sealed RPCs
/// (<see cref="ValidateAsync"/>, <see cref="RegisterAsync"/>, <see cref="LoginAsync"/>, <see cref="UpgradeAsync"/>).
/// Sealed methods call <see cref="InitAsync"/> automatically when no session exists.
/// </summary>
public sealed class SdkeyClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string _apiBaseUrl;
    private readonly string _appId;
    private readonly string _appVersion;
    private readonly string _appPublicKeyB64;
    private readonly SdkeyHttpPost _httpPost;
    private readonly HttpClient? _ownedHttpClient;
    private readonly bool _ownsHttpClient;

    private PublicKey? _publicKey;
    private SessionState? _session;

    public SdkeyClient(SdkeyClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.AppVersion);

        _apiBaseUrl = options.ApiBaseUrl.TrimEnd('/');
        _appId = options.AppId;
        _appVersion = options.AppVersion;
        _appPublicKeyB64 = options.AppPublicKeyB64;

        if (options.HttpPost is not null)
        {
            _httpPost = options.HttpPost;
            _ownedHttpClient = null;
            _ownsHttpClient = false;
        }
        else
        {
            _ownedHttpClient = options.HttpClient ?? new HttpClient();
            _ownsHttpClient = options.HttpClient is null;
            _httpPost = DefaultHttpPostAsync;
        }
    }

    /// <summary>Active session, if any.</summary>
    public SessionState? GetSession() => _session;

    /// <summary>Drop the current session (next sealed call will re-init).</summary>
    public void ClearSession() => _session = null;

    public async Task<SessionState> InitAsync(CancellationToken cancellationToken = default)
    {
        _publicKey = Seal.ImportPublicKey(_appPublicKeyB64);
        var clientNonce = RandomNumberGenerator.GetBytes(Constants.ClientNonceBytes);

        int status;
        JsonElement body;
        try
        {
            (status, body) = await _httpPost(
                $"{_apiBaseUrl}/api/v1/session/init",
                new Dictionary<string, object?>
                {
                    ["appId"] = _appId,
                    ["clientNonceB64"] = Encoding.BytesToBase64(clientNonce),
                    ["clientVersion"] = _appVersion,
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not SdkeyError)
        {
            throw new SdkeyError(SdkeyErrorCode.Network, "session init request failed", ex);
        }

        var success = body.ValueKind == JsonValueKind.Object
            && body.TryGetProperty("success", out var successProp)
            && successProp.ValueKind == JsonValueKind.True;

        if (status < 200 || status >= 300 || !success)
        {
            var error = GetOptionalString(body, "error") ?? "session init failed";
            var serverCode = GetOptionalString(body, "code");
            throw new SdkeyError(SdkeyErrorCode.InitFailed, error, serverCode: serverCode);
        }

        var sessionId = body.GetProperty("sessionId").GetString()
            ?? throw new SdkeyError(SdkeyErrorCode.InitFailed, "missing sessionId");
        var serverNonceB64 = body.GetProperty("serverNonceB64").GetString()
            ?? throw new SdkeyError(SdkeyErrorCode.InitFailed, "missing serverNonceB64");
        var hkdfSaltB64 = body.GetProperty("hkdfSaltB64").GetString()
            ?? throw new SdkeyError(SdkeyErrorCode.InitFailed, "missing hkdfSaltB64");
        var timestamp = body.GetProperty("timestamp").GetInt64();
        var signatureB64 = body.GetProperty("signatureB64").GetString()
            ?? throw new SdkeyError(SdkeyErrorCode.InitFailed, "missing signatureB64");

        var hello = new Dictionary<string, object?>
        {
            ["appId"] = _appId,
            ["hkdfSaltB64"] = hkdfSaltB64,
            ["serverNonceB64"] = serverNonceB64,
            ["sessionId"] = sessionId,
            ["timestamp"] = timestamp,
            ["v"] = Constants.ProtocolVersion,
        };

        if (!Seal.VerifySignature(_publicKey, hello, signatureB64))
        {
            throw new SdkeyError(
                SdkeyErrorCode.HelloSignatureInvalid,
                "hello signature verification failed");
        }

        var aesKey = Seal.DeriveSessionAesKey(
            clientNonce,
            Encoding.Base64ToBytes(serverNonceB64),
            hkdfSaltB64,
            _appId);

        _session = new SessionState(sessionId, aesKey, serverNonceB64, hkdfSaltB64);
        return _session;
    }

    /// <summary>
    /// Sealed license validate. <paramref name="hwid"/> is optional; when omitted the JSON
    /// key is not sent (web clients).
    /// </summary>
    public async Task<ValidateResult> ValidateAsync(
        string licenseKey,
        string? hwid = null,
        CancellationToken cancellationToken = default)
    {
        var inner = new Dictionary<string, object?>
        {
            ["licenseKey"] = licenseKey,
            ["nonce"] = Encoding.BytesToBase64(
                RandomNumberGenerator.GetBytes(Constants.ValidateNonceBytes)),
            ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["v"] = Constants.ProtocolVersion,
        };
        if (!string.IsNullOrEmpty(hwid))
        {
            inner["hwid"] = hwid;
        }

        var plaintext = await SealedRpcAsync("licenses/validate", inner, cancellationToken)
            .ConfigureAwait(false);

        var code = GetOptionalString(plaintext, "code") ?? "";
        if (code == "SESSION_EXPIRED")
        {
            ClearSession();
        }

        var message = GetOptionalString(plaintext, "message") ?? "";
        var success = plaintext.TryGetProperty("success", out var successProp)
            && successProp.ValueKind == JsonValueKind.True;
        var status = GetOptionalString(plaintext, "status");
        var expiresAt = GetOptionalString(plaintext, "expiresAt");
        var subscriptionTier = GetOptionalInt32(plaintext, "subscriptionTier");
        var ts = plaintext.GetProperty("timestamp").GetInt64();

        return new ValidateResult(success, code, message, status, expiresAt, subscriptionTier, ts);
    }

    /// <summary>Register a user via sealed <c>POST /api/v1/client/register</c>.</summary>
    public Task<ClientAuthResult> RegisterAsync(
        RegisterParams parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentException.ThrowIfNullOrWhiteSpace(parameters.Username);
        ArgumentException.ThrowIfNullOrWhiteSpace(parameters.Password);

        var fields = new Dictionary<string, object?>
        {
            ["username"] = parameters.Username,
            ["password"] = parameters.Password,
        };
        if (!string.IsNullOrEmpty(parameters.Email))
        {
            fields["email"] = parameters.Email;
        }

        if (!string.IsNullOrEmpty(parameters.LicenseKey))
        {
            fields["licenseKey"] = parameters.LicenseKey;
        }

        if (!string.IsNullOrEmpty(parameters.Hwid))
        {
            fields["hwid"] = parameters.Hwid;
        }

        return ClientAuthAsync("register", fields, cancellationToken);
    }

    /// <summary>Log in via sealed <c>POST /api/v1/client/login</c>.</summary>
    public Task<ClientAuthResult> LoginAsync(
        LoginParams parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentException.ThrowIfNullOrWhiteSpace(parameters.Username);
        ArgumentException.ThrowIfNullOrWhiteSpace(parameters.Password);

        var fields = new Dictionary<string, object?>
        {
            ["username"] = parameters.Username,
            ["password"] = parameters.Password,
        };
        if (!string.IsNullOrEmpty(parameters.Hwid))
        {
            fields["hwid"] = parameters.Hwid;
        }

        return ClientAuthAsync("login", fields, cancellationToken);
    }

    /// <summary>
    /// Upgrade the user's linked license via sealed <c>POST /api/v1/client/upgrade</c>.
    /// Sends username + license key only (no password).
    /// </summary>
    public Task<ClientAuthResult> UpgradeAsync(
        UpgradeParams parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentException.ThrowIfNullOrWhiteSpace(parameters.Username);
        ArgumentException.ThrowIfNullOrWhiteSpace(parameters.LicenseKey);

        var fields = new Dictionary<string, object?>
        {
            ["username"] = parameters.Username,
            ["licenseKey"] = parameters.LicenseKey,
        };
        if (!string.IsNullOrEmpty(parameters.Hwid))
        {
            fields["hwid"] = parameters.Hwid;
        }

        return ClientAuthAsync("upgrade", fields, cancellationToken);
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _ownedHttpClient?.Dispose();
        }
    }

    /// <summary>
    /// Seal <paramref name="inner"/>, POST to <c>/api/v1/{path}</c>, then open → verify →
    /// sessionId + skew. Caller honors <c>success</c> after crypto checks complete.
    /// </summary>
    private async Task<JsonElement> SealedRpcAsync(
        string path,
        Dictionary<string, object?> inner,
        CancellationToken cancellationToken)
    {
        if (_session is null || _publicKey is null)
        {
            await InitAsync(cancellationToken).ConfigureAwait(false);
        }

        var session = _session!;
        var publicKey = _publicKey!;

        var innerJson = JsonSerializer.Serialize(inner, JsonOptions);
        var sealedEnvelope = Seal.SealAesGcm(
            session.AesKey,
            System.Text.Encoding.UTF8.GetBytes(innerJson));

        JsonElement envelope;
        try
        {
            (_, envelope) = await _httpPost(
                $"{_apiBaseUrl}/api/v1/{path}",
                new Dictionary<string, object?>
                {
                    ["sessionId"] = session.SessionId,
                    ["ivB64"] = sealedEnvelope.IvB64,
                    ["ciphertextB64"] = sealedEnvelope.CiphertextB64,
                    ["tagB64"] = sealedEnvelope.TagB64,
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not SdkeyError)
        {
            throw new SdkeyError(SdkeyErrorCode.Network, $"{path} request failed", ex);
        }

        var ivB64 = GetOptionalString(envelope, "ivB64");
        var ciphertextB64 = GetOptionalString(envelope, "ciphertextB64");
        var tagB64 = GetOptionalString(envelope, "tagB64");
        var signatureB64 = GetOptionalString(envelope, "signatureB64");

        if (ivB64 is null || ciphertextB64 is null || tagB64 is null || signatureB64 is null)
        {
            if (GetOptionalString(envelope, "code") == "SESSION_EXPIRED")
            {
                ClearSession();
            }

            var error = GetOptionalString(envelope, "error") ?? $"invalid {path} response";
            throw new SdkeyError(
                path.StartsWith("client/", StringComparison.Ordinal)
                    ? SdkeyErrorCode.AuthFailed
                    : SdkeyErrorCode.ValidateResponseInvalid,
                error,
                serverCode: GetOptionalString(envelope, "code"));
        }

        byte[] plainBytes;
        try
        {
            plainBytes = Seal.OpenAesGcm(session.AesKey, new SealedEnvelope
            {
                IvB64 = ivB64,
                CiphertextB64 = ciphertextB64,
                TagB64 = tagB64,
            });
        }
        catch (Exception ex)
        {
            throw new SdkeyError(
                path.StartsWith("client/", StringComparison.Ordinal)
                    ? SdkeyErrorCode.AuthFailed
                    : SdkeyErrorCode.ValidateResponseInvalid,
                $"failed to decrypt {path} response",
                ex);
        }

        using var plaintextDoc = JsonDocument.Parse(plainBytes);
        var plaintext = plaintextDoc.RootElement.Clone();

        if (!Seal.VerifySignature(publicKey, plaintext, signatureB64))
        {
            throw new SdkeyError(
                SdkeyErrorCode.ResponseSignatureInvalid,
                "response signature verification failed");
        }

        var responseSessionId = GetOptionalString(plaintext, "sessionId");
        if (responseSessionId != session.SessionId)
        {
            throw new SdkeyError(SdkeyErrorCode.SessionMismatch, "sessionId mismatch");
        }

        if (!plaintext.TryGetProperty("timestamp", out var tsProp) || !tsProp.TryGetInt64(out var ts))
        {
            throw new SdkeyError(
                path.StartsWith("client/", StringComparison.Ordinal)
                    ? SdkeyErrorCode.AuthFailed
                    : SdkeyErrorCode.ValidateResponseInvalid,
                "missing timestamp");
        }

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(now - ts) > Constants.ClockSkewSeconds)
        {
            throw new SdkeyError(SdkeyErrorCode.ClockSkew, "response clock skew");
        }

        return plaintext;
    }

    private async Task<ClientAuthResult> ClientAuthAsync(
        string path,
        Dictionary<string, object?> fields,
        CancellationToken cancellationToken)
    {
        var inner = new Dictionary<string, object?>(fields)
        {
            ["nonce"] = Encoding.BytesToBase64(
                RandomNumberGenerator.GetBytes(Constants.ValidateNonceBytes)),
            ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["v"] = Constants.ProtocolVersion,
        };

        var plaintext = await SealedRpcAsync($"client/{path}", inner, cancellationToken)
            .ConfigureAwait(false);

        var success = plaintext.TryGetProperty("success", out var successProp)
            && successProp.ValueKind == JsonValueKind.True;

        if (!success)
        {
            var message = GetOptionalString(plaintext, "message")
                ?? GetOptionalString(plaintext, "error")
                ?? $"client {path} failed";
            var serverCode = GetOptionalString(plaintext, "code");
            throw new SdkeyError(SdkeyErrorCode.AuthFailed, message, serverCode: serverCode);
        }

        var sessionToken = GetOptionalString(plaintext, "sessionToken")
            ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing sessionToken");
        var expiresAt = GetOptionalString(plaintext, "expiresAt")
            ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing expiresAt");

        if (!plaintext.TryGetProperty("user", out var userEl) || userEl.ValueKind != JsonValueKind.Object)
        {
            throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing user");
        }

        var user = new ClientAuthUser
        {
            Id = GetOptionalString(userEl, "id")
                ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing user.id"),
            Username = GetOptionalString(userEl, "username")
                ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing user.username"),
            Email = GetOptionalString(userEl, "email"),
            ApplicationId = GetOptionalString(userEl, "applicationId")
                ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing user.applicationId"),
        };

        ClientAuthLicense? license = null;
        if (plaintext.TryGetProperty("license", out var licenseEl)
            && licenseEl.ValueKind == JsonValueKind.Object)
        {
            license = new ClientAuthLicense
            {
                Id = GetOptionalString(licenseEl, "id")
                    ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing license.id"),
                Status = GetOptionalString(licenseEl, "status")
                    ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing license.status"),
                ExpiresAt = GetOptionalString(licenseEl, "expiresAt"),
                SubscriptionTier = GetOptionalInt32(licenseEl, "subscriptionTier") ?? 0,
            };
        }

        if (!plaintext.TryGetProperty("session", out var sessionEl)
            || sessionEl.ValueKind != JsonValueKind.Object)
        {
            throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing session");
        }

        var session = new ClientAuthSession
        {
            Ip = GetOptionalString(sessionEl, "ip")
                ?? throw new SdkeyError(SdkeyErrorCode.AuthFailed, "missing session.ip"),
            Hwid = GetOptionalString(sessionEl, "hwid"),
        };

        return new ClientAuthResult
        {
            SessionToken = sessionToken,
            ExpiresAt = expiresAt,
            User = user,
            License = license,
            Session = session,
        };
    }

    private async Task<(int StatusCode, JsonElement Body)> DefaultHttpPostAsync(
        string url,
        object body,
        CancellationToken cancellationToken)
    {
        var client = _ownedHttpClient
            ?? throw new InvalidOperationException("HttpClient is not configured");

        using var content = new StringContent(
            JsonSerializer.Serialize(body, JsonOptions),
            System.Text.Encoding.UTF8,
            "application/json");

        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var raw = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrEmpty(raw))
        {
            return ((int)response.StatusCode, default);
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            return ((int)response.StatusCode, doc.RootElement.Clone());
        }
        catch (JsonException)
        {
            return ((int)response.StatusCode, default);
        }
    }

    private static string? GetOptionalString(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object
            || !element.TryGetProperty(name, out var prop)
            || prop.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }

        return prop.ValueKind == JsonValueKind.String ? prop.GetString() : prop.ToString();
    }

    private static int? GetOptionalInt32(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object
            || !element.TryGetProperty(name, out var prop)
            || prop.ValueKind != JsonValueKind.Number
            || !prop.TryGetInt32(out var value))
        {
            return null;
        }

        return value;
    }
}

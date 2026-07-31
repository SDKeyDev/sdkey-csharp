using System.Security.Cryptography;
using System.Text.Json;
using NSec.Cryptography;
using Sdkey.Crypto;

namespace Sdkey.Tests;

public class ClientTests
{
    private static (Key PrivateKey, string PublicKeyB64) GenerateEd25519Pair()
    {
        var privateKey = Key.Create(
            SignatureAlgorithm.Ed25519,
            new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        var publicKeyB64 = Encoding.BytesToBase64(
            privateKey.PublicKey.Export(KeyBlobFormat.RawPublicKey));
        return (privateKey, publicKeyB64);
    }

    private static string SignPayload(Key privateKey, object payload)
    {
        var signature = SignatureAlgorithm.Ed25519.Sign(
            privateKey,
            CanonicalJson.CanonicalJsonBytes(payload));
        return Encoding.BytesToBase64(signature);
    }

    [Fact]
    public async Task InitsSessionAndValidatesSealedLicenseResponse()
    {
        var (privateKey, publicKeyB64) = GenerateEd25519Pair();
        const string appId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string appVersion = "1.0.0";
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        byte[]? capturedClientNonce = null;
        string? capturedInitBody = null;
        string? capturedValidateInner = null;
        var callCount = 0;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken _)
        {
            callCount++;
            using var bodyDoc = JsonDocument.Parse(JsonSerializer.Serialize(body));
            var bodyEl = bodyDoc.RootElement.Clone();

            if (url.EndsWith("/api/v1/session/init", StringComparison.Ordinal))
            {
                capturedInitBody = JsonSerializer.Serialize(body);
                Assert.Equal(appVersion, bodyEl.GetProperty("clientVersion").GetString());
                capturedClientNonce = Encoding.Base64ToBytes(
                    bodyEl.GetProperty("clientNonceB64").GetString()!);

                var hello = new Dictionary<string, object?>
                {
                    ["appId"] = appId,
                    ["hkdfSaltB64"] = Encoding.BytesToBase64(hkdfSalt),
                    ["serverNonceB64"] = Encoding.BytesToBase64(serverNonce),
                    ["sessionId"] = sessionId,
                    ["timestamp"] = timestamp,
                    ["v"] = Constants.ProtocolVersion,
                };

                var response = new Dictionary<string, object?>
                {
                    ["success"] = true,
                    ["appId"] = appId,
                    ["hkdfSaltB64"] = Encoding.BytesToBase64(hkdfSalt),
                    ["serverNonceB64"] = Encoding.BytesToBase64(serverNonce),
                    ["sessionId"] = sessionId,
                    ["timestamp"] = timestamp,
                    ["v"] = Constants.ProtocolVersion,
                    ["signatureB64"] = SignPayload(privateKey, hello),
                };

                return Task.FromResult((200, ToJsonElement(response)));
            }

            if (url.EndsWith("/api/v1/licenses/validate", StringComparison.Ordinal))
            {
                Assert.NotNull(capturedClientNonce);
                var aesKey = Seal.DeriveSessionAesKey(
                    capturedClientNonce,
                    serverNonce,
                    Encoding.BytesToBase64(hkdfSalt),
                    appId);

                var opened = Seal.OpenAesGcm(aesKey, new SealedEnvelope
                {
                    IvB64 = bodyEl.GetProperty("ivB64").GetString()!,
                    CiphertextB64 = bodyEl.GetProperty("ciphertextB64").GetString()!,
                    TagB64 = bodyEl.GetProperty("tagB64").GetString()!,
                });
                capturedValidateInner = System.Text.Encoding.UTF8.GetString(opened);

                var plaintext = new Dictionary<string, object?>
                {
                    ["success"] = true,
                    ["code"] = "OK",
                    ["message"] = "validated",
                    ["status"] = "active",
                    ["expiresAt"] = null,
                    ["subscriptionTier"] = 2,
                    ["sessionId"] = sessionId,
                    ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    ["v"] = Constants.ProtocolVersion,
                };

                var sealedEnvelope = Seal.SealAesGcm(
                    aesKey,
                    System.Text.Encoding.UTF8.GetBytes(
                        JsonSerializer.Serialize(plaintext)));

                var response = new Dictionary<string, object?>
                {
                    ["sessionId"] = sessionId,
                    ["ivB64"] = sealedEnvelope.IvB64,
                    ["ciphertextB64"] = sealedEnvelope.CiphertextB64,
                    ["tagB64"] = sealedEnvelope.TagB64,
                    ["signatureB64"] = SignPayload(privateKey, plaintext),
                };

                return Task.FromResult((200, ToJsonElement(response)));
            }

            return Task.FromResult((404, ToJsonElement(new Dictionary<string, object?> { ["error"] = "not found" })));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = appId,
            AppVersion = appVersion,
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var result = await client.ValidateAsync("SDKY-TEST-TEST-TEST-TEST", "hwid-1");
        Assert.True(result.Success);
        Assert.Equal("OK", result.Code);
        Assert.Equal("validated", result.Message);
        Assert.Equal(2, result.SubscriptionTier);
        Assert.NotNull(client.GetSession());
        Assert.Equal(sessionId, client.GetSession()!.SessionId);
        Assert.Equal(2, callCount);
        Assert.Contains("clientVersion", capturedInitBody);
        Assert.Contains("\"hwid\":\"hwid-1\"", capturedValidateInner);

        privateKey.Dispose();
    }

    [Fact]
    public async Task OmitsHwidFromValidatePayloadWhenAbsent()
    {
        var (privateKey, publicKeyB64) = GenerateEd25519Pair();
        const string appId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[]? capturedClientNonce = null;
        string? capturedValidateInner = null;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken _)
        {
            using var bodyDoc = JsonDocument.Parse(JsonSerializer.Serialize(body));
            var bodyEl = bodyDoc.RootElement.Clone();

            if (url.EndsWith("/api/v1/session/init", StringComparison.Ordinal))
            {
                capturedClientNonce = Encoding.Base64ToBytes(
                    bodyEl.GetProperty("clientNonceB64").GetString()!);

                var hello = new Dictionary<string, object?>
                {
                    ["appId"] = appId,
                    ["hkdfSaltB64"] = Encoding.BytesToBase64(hkdfSalt),
                    ["serverNonceB64"] = Encoding.BytesToBase64(serverNonce),
                    ["sessionId"] = sessionId,
                    ["timestamp"] = timestamp,
                    ["v"] = Constants.ProtocolVersion,
                };

                var response = new Dictionary<string, object?>
                {
                    ["success"] = true,
                    ["hkdfSaltB64"] = hello["hkdfSaltB64"],
                    ["serverNonceB64"] = hello["serverNonceB64"],
                    ["sessionId"] = sessionId,
                    ["timestamp"] = timestamp,
                    ["signatureB64"] = SignPayload(privateKey, hello),
                    ["v"] = Constants.ProtocolVersion,
                };
                return Task.FromResult((200, ToJsonElement(response)));
            }

            Assert.NotNull(capturedClientNonce);
            var aesKey = Seal.DeriveSessionAesKey(
                capturedClientNonce,
                serverNonce,
                Encoding.BytesToBase64(hkdfSalt),
                appId);

            var opened = Seal.OpenAesGcm(aesKey, new SealedEnvelope
            {
                IvB64 = bodyEl.GetProperty("ivB64").GetString()!,
                CiphertextB64 = bodyEl.GetProperty("ciphertextB64").GetString()!,
                TagB64 = bodyEl.GetProperty("tagB64").GetString()!,
            });
            capturedValidateInner = System.Text.Encoding.UTF8.GetString(opened);

            var plaintext = new Dictionary<string, object?>
            {
                ["success"] = true,
                ["code"] = "OK",
                ["message"] = "validated",
                ["status"] = "active",
                ["expiresAt"] = null,
                ["subscriptionTier"] = 0,
                ["sessionId"] = sessionId,
                ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["v"] = Constants.ProtocolVersion,
            };

            var sealedEnvelope = Seal.SealAesGcm(
                aesKey,
                System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(plaintext)));

            return Task.FromResult((200, ToJsonElement(new Dictionary<string, object?>
            {
                ["sessionId"] = sessionId,
                ["ivB64"] = sealedEnvelope.IvB64,
                ["ciphertextB64"] = sealedEnvelope.CiphertextB64,
                ["tagB64"] = sealedEnvelope.TagB64,
                ["signatureB64"] = SignPayload(privateKey, plaintext),
            })));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = appId,
            AppVersion = "1.0.0",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var result = await client.ValidateAsync("SDKY-TEST");
        Assert.True(result.Success);
        Assert.Equal(0, result.SubscriptionTier);
        Assert.DoesNotContain("hwid", capturedValidateInner!);

        privateKey.Dispose();
    }

    [Fact]
    public async Task SurfacesServerErrorAndCodeOnInitFailure()
    {
        Task<(int, JsonElement)> HttpPost(string _, object __, CancellationToken ___)
        {
            return Task.FromResult((403, ToJsonElement(new Dictionary<string, object?>
            {
                ["success"] = false,
                ["error"] = "Client version outdated",
                ["code"] = "APP_OUTDATED",
            })));
        }

        var (_, publicKeyB64) = GenerateEd25519Pair();
        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            AppVersion = "0.0.1",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var err = await Assert.ThrowsAsync<SdkeyError>(() => client.InitAsync());
        Assert.Equal("INIT_FAILED", err.Code);
        Assert.Equal("Client version outdated", err.Message);
        Assert.Equal("APP_OUTDATED", err.ServerCode);
    }

    [Fact]
    public async Task ThrowsSdkeyErrorWhenHelloSignatureIsWrong()
    {
        var (_, publicKeyB64) = GenerateEd25519Pair();
        var (otherPrivate, _) = GenerateEd25519Pair();

        Task<(int, JsonElement)> HttpPost(string _, object __, CancellationToken ___)
        {
            var hello = new Dictionary<string, object?>
            {
                ["appId"] = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                ["hkdfSaltB64"] = Encoding.BytesToBase64(new byte[16]),
                ["serverNonceB64"] = Encoding.BytesToBase64(new byte[32]),
                ["sessionId"] = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["v"] = Constants.ProtocolVersion,
            };

            var response = new Dictionary<string, object?>
            {
                ["success"] = true,
                ["appId"] = hello["appId"],
                ["hkdfSaltB64"] = hello["hkdfSaltB64"],
                ["serverNonceB64"] = hello["serverNonceB64"],
                ["sessionId"] = hello["sessionId"],
                ["timestamp"] = hello["timestamp"],
                ["v"] = hello["v"],
                ["signatureB64"] = SignPayload(otherPrivate, hello),
            };

            return Task.FromResult((200, ToJsonElement(response)));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            AppVersion = "1.0.0",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var err = await Assert.ThrowsAsync<SdkeyError>(() => client.InitAsync());
        Assert.Equal("HELLO_SIGNATURE_INVALID", err.Code);

        otherPrivate.Dispose();
    }

    [Fact]
    public async Task ClearsSessionWhenValidateResponseIsSessionExpired()
    {
        var (privateKey, publicKeyB64) = GenerateEd25519Pair();
        const string appId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var call = 0;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken _)
        {
            call++;
            if (url.EndsWith("/api/v1/session/init", StringComparison.Ordinal))
            {
                var hello = new Dictionary<string, object?>
                {
                    ["appId"] = appId,
                    ["hkdfSaltB64"] = Encoding.BytesToBase64(hkdfSalt),
                    ["serverNonceB64"] = Encoding.BytesToBase64(serverNonce),
                    ["sessionId"] = sessionId,
                    ["timestamp"] = timestamp,
                    ["v"] = Constants.ProtocolVersion,
                };

                var response = new Dictionary<string, object?>
                {
                    ["success"] = true,
                    ["hkdfSaltB64"] = hello["hkdfSaltB64"],
                    ["serverNonceB64"] = hello["serverNonceB64"],
                    ["sessionId"] = sessionId,
                    ["timestamp"] = timestamp,
                    ["signatureB64"] = SignPayload(privateKey, hello),
                    ["v"] = Constants.ProtocolVersion,
                };
                return Task.FromResult((200, ToJsonElement(response)));
            }

            return Task.FromResult((200, ToJsonElement(new Dictionary<string, object?>
            {
                ["code"] = "SESSION_EXPIRED",
                ["error"] = "session expired",
            })));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = appId,
            AppVersion = "1.0.0",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        await client.InitAsync();
        Assert.NotNull(client.GetSession());

        var err = await Assert.ThrowsAsync<SdkeyError>(
            () => client.ValidateAsync("SDKY-TEST", "hwid-1"));
        Assert.Equal("VALIDATE_RESPONSE_INVALID", err.Code);
        Assert.Null(client.GetSession());

        privateKey.Dispose();
    }

    [Fact]
    public async Task RegisterLoginAndUpgradeSendSealedEnvelopesWithoutAppIdOrClientVersion()
    {
        var (privateKey, publicKeyB64) = GenerateEd25519Pair();
        const string appId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[]? capturedClientNonce = null;
        string? registerInner = null;
        string? loginInner = null;
        string? upgradeInner = null;
        string? registerOuter = null;
        string? loginOuter = null;
        string? upgradeOuter = null;
        var initCount = 0;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken cancellationToken)
        {
            _ = cancellationToken;
            using var bodyDoc = JsonDocument.Parse(JsonSerializer.Serialize(body));
            var bodyEl = bodyDoc.RootElement.Clone();

            if (url.EndsWith("/api/v1/session/init", StringComparison.Ordinal))
            {
                initCount++;
                capturedClientNonce = Encoding.Base64ToBytes(
                    bodyEl.GetProperty("clientNonceB64").GetString()!);
                return Task.FromResult((200, ToJsonElement(InitSuccessResponse(
                    privateKey, appId, sessionId, serverNonce, hkdfSalt, timestamp))));
            }

            Assert.NotNull(capturedClientNonce);
            Assert.Equal(sessionId, bodyEl.GetProperty("sessionId").GetString());
            Assert.True(bodyEl.TryGetProperty("ivB64", out _));
            Assert.True(bodyEl.TryGetProperty("ciphertextB64", out _));
            Assert.True(bodyEl.TryGetProperty("tagB64", out _));
            Assert.False(bodyEl.TryGetProperty("appId", out _));
            Assert.False(bodyEl.TryGetProperty("clientVersion", out _));
            Assert.False(bodyEl.TryGetProperty("username", out _));

            var aesKey = Seal.DeriveSessionAesKey(
                capturedClientNonce,
                serverNonce,
                Encoding.BytesToBase64(hkdfSalt),
                appId);
            var opened = Seal.OpenAesGcm(aesKey, new SealedEnvelope
            {
                IvB64 = bodyEl.GetProperty("ivB64").GetString()!,
                CiphertextB64 = bodyEl.GetProperty("ciphertextB64").GetString()!,
                TagB64 = bodyEl.GetProperty("tagB64").GetString()!,
            });
            var innerJson = System.Text.Encoding.UTF8.GetString(opened);
            using var innerDoc = JsonDocument.Parse(innerJson);
            var inner = innerDoc.RootElement;

            Assert.False(inner.TryGetProperty("appId", out _));
            Assert.False(inner.TryGetProperty("clientVersion", out _));
            Assert.Equal(Constants.ProtocolVersion, inner.GetProperty("v").GetInt32());
            Assert.True(inner.TryGetProperty("nonce", out _));
            Assert.True(inner.TryGetProperty("timestamp", out _));
            Assert.False(inner.TryGetProperty("hwid", out _));

            var outerJson = JsonSerializer.Serialize(body);
            int tier;
            if (url.EndsWith("/api/v1/client/register", StringComparison.Ordinal))
            {
                registerOuter = outerJson;
                registerInner = innerJson;
                Assert.Equal("player1", inner.GetProperty("username").GetString());
                Assert.Equal("password1", inner.GetProperty("password").GetString());
                Assert.Equal("SDKY-OLD", inner.GetProperty("licenseKey").GetString());
                tier = 1;
            }
            else if (url.EndsWith("/api/v1/client/login", StringComparison.Ordinal))
            {
                loginOuter = outerJson;
                loginInner = innerJson;
                Assert.Equal("player1", inner.GetProperty("username").GetString());
                Assert.Equal("password1", inner.GetProperty("password").GetString());
                tier = 1;
            }
            else if (url.EndsWith("/api/v1/client/upgrade", StringComparison.Ordinal))
            {
                upgradeOuter = outerJson;
                upgradeInner = innerJson;
                Assert.Equal("player1", inner.GetProperty("username").GetString());
                Assert.Equal("SDKY-NEW", inner.GetProperty("licenseKey").GetString());
                Assert.False(inner.TryGetProperty("password", out _));
                tier = 2;
            }
            else
            {
                return Task.FromResult((404, ToJsonElement(new Dictionary<string, object?> { ["error"] = "not found" })));
            }

            return Task.FromResult((200, ToJsonElement(SealedAuthResponse(
                privateKey, aesKey, sessionId, AuthSuccessPlaintext(sessionId, tier)))));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = appId,
            AppVersion = "1.2.3",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var registered = await client.RegisterAsync(new RegisterParams
        {
            Username = "player1",
            Password = "password1",
            LicenseKey = "SDKY-OLD",
        });
        Assert.Equal("tok", registered.SessionToken);
        Assert.Equal(1, registered.License!.SubscriptionTier);
        Assert.NotNull(registerOuter);
        Assert.NotNull(registerInner);

        var loggedIn = await client.LoginAsync(new LoginParams
        {
            Username = "player1",
            Password = "password1",
        });
        Assert.Equal("player1", loggedIn.User.Username);
        Assert.NotNull(loginOuter);
        Assert.NotNull(loginInner);

        var upgraded = await client.UpgradeAsync(new UpgradeParams
        {
            Username = "player1",
            LicenseKey = "SDKY-NEW",
        });
        Assert.Equal(2, upgraded.License!.SubscriptionTier);
        Assert.DoesNotContain("password", upgradeInner!);
        Assert.Equal(1, initCount);

        privateKey.Dispose();
    }

    [Fact]
    public async Task ClientAuthReusesExistingSessionWithoutSecondInit()
    {
        var (privateKey, publicKeyB64) = GenerateEd25519Pair();
        const string appId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[]? capturedClientNonce = null;
        var initCount = 0;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken _)
        {
            using var bodyDoc = JsonDocument.Parse(JsonSerializer.Serialize(body));
            var bodyEl = bodyDoc.RootElement.Clone();

            if (url.EndsWith("/api/v1/session/init", StringComparison.Ordinal))
            {
                initCount++;
                capturedClientNonce = Encoding.Base64ToBytes(
                    bodyEl.GetProperty("clientNonceB64").GetString()!);
                return Task.FromResult((200, ToJsonElement(InitSuccessResponse(
                    privateKey, appId, sessionId, serverNonce, hkdfSalt, timestamp))));
            }

            Assert.EndsWith("/api/v1/client/login", url, StringComparison.Ordinal);
            Assert.NotNull(capturedClientNonce);
            var aesKey = Seal.DeriveSessionAesKey(
                capturedClientNonce,
                serverNonce,
                Encoding.BytesToBase64(hkdfSalt),
                appId);

            return Task.FromResult((200, ToJsonElement(SealedAuthResponse(
                privateKey, aesKey, sessionId, AuthSuccessPlaintext(sessionId)))));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = appId,
            AppVersion = "1.0.0",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        await client.InitAsync();
        Assert.Equal(1, initCount);

        var loggedIn = await client.LoginAsync(new LoginParams
        {
            Username = "player1",
            Password = "password1",
        });
        Assert.Equal("tok", loggedIn.SessionToken);
        Assert.Equal(1, initCount);
        Assert.Equal(sessionId, client.GetSession()!.SessionId);

        privateKey.Dispose();
    }

    [Fact]
    public async Task SurfacesServerMessageAndCodeOnSealedAuthFailure()
    {
        var (privateKey, publicKeyB64) = GenerateEd25519Pair();
        const string appId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[]? capturedClientNonce = null;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken _)
        {
            using var bodyDoc = JsonDocument.Parse(JsonSerializer.Serialize(body));
            var bodyEl = bodyDoc.RootElement.Clone();

            if (url.EndsWith("/api/v1/session/init", StringComparison.Ordinal))
            {
                capturedClientNonce = Encoding.Base64ToBytes(
                    bodyEl.GetProperty("clientNonceB64").GetString()!);
                return Task.FromResult((200, ToJsonElement(InitSuccessResponse(
                    privateKey, appId, sessionId, serverNonce, hkdfSalt, timestamp))));
            }

            Assert.NotNull(capturedClientNonce);
            var aesKey = Seal.DeriveSessionAesKey(
                capturedClientNonce,
                serverNonce,
                Encoding.BytesToBase64(hkdfSalt),
                appId);

            var plaintext = new Dictionary<string, object?>
            {
                ["success"] = false,
                ["code"] = "TIER_NOT_HIGHER",
                ["message"] = "License tier must be higher than the current tier",
                ["sessionId"] = sessionId,
                ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["v"] = Constants.ProtocolVersion,
            };

            return Task.FromResult((200, ToJsonElement(SealedAuthResponse(
                privateKey, aesKey, sessionId, plaintext))));
        }

        var client = new SdkeyClient(new SdkeyClientOptions
        {
            ApiBaseUrl = "https://api.example.test",
            AppId = appId,
            AppVersion = "1.0.0",
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var err = await Assert.ThrowsAsync<SdkeyError>(() => client.UpgradeAsync(new UpgradeParams
        {
            Username = "player1",
            LicenseKey = "SDKY-LOW",
        }));
        Assert.Equal("AUTH_FAILED", err.Code);
        Assert.Equal("License tier must be higher than the current tier", err.Message);
        Assert.Equal("TIER_NOT_HIGHER", err.ServerCode);

        privateKey.Dispose();
    }

    private static Dictionary<string, object?> InitSuccessResponse(
        Key privateKey,
        string appId,
        string sessionId,
        byte[] serverNonce,
        byte[] hkdfSalt,
        long timestamp)
    {
        var hello = new Dictionary<string, object?>
        {
            ["appId"] = appId,
            ["hkdfSaltB64"] = Encoding.BytesToBase64(hkdfSalt),
            ["serverNonceB64"] = Encoding.BytesToBase64(serverNonce),
            ["sessionId"] = sessionId,
            ["timestamp"] = timestamp,
            ["v"] = Constants.ProtocolVersion,
        };

        return new Dictionary<string, object?>
        {
            ["success"] = true,
            ["hkdfSaltB64"] = hello["hkdfSaltB64"],
            ["serverNonceB64"] = hello["serverNonceB64"],
            ["sessionId"] = sessionId,
            ["timestamp"] = timestamp,
            ["signatureB64"] = SignPayload(privateKey, hello),
            ["v"] = Constants.ProtocolVersion,
        };
    }

    private static Dictionary<string, object?> AuthSuccessPlaintext(string sessionId, int tier = 1) => new()
    {
        ["success"] = true,
        ["code"] = "OK",
        ["message"] = "ok",
        ["sessionId"] = sessionId,
        ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        ["v"] = Constants.ProtocolVersion,
        ["sessionToken"] = "tok",
        ["expiresAt"] = "2026-01-01T00:00:00.000Z",
        ["user"] = new Dictionary<string, object?>
        {
            ["id"] = "user-1",
            ["username"] = "player1",
            ["email"] = null,
            ["applicationId"] = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        },
        ["license"] = new Dictionary<string, object?>
        {
            ["id"] = "lic-1",
            ["status"] = "active",
            ["expiresAt"] = null,
            ["subscriptionTier"] = tier,
        },
        ["session"] = new Dictionary<string, object?>
        {
            ["ip"] = "203.0.113.1",
            ["hwid"] = null,
        },
    };

    private static Dictionary<string, object?> SealedAuthResponse(
        Key privateKey,
        byte[] aesKey,
        string sessionId,
        Dictionary<string, object?> plaintext)
    {
        var sealedEnvelope = Seal.SealAesGcm(
            aesKey,
            System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(plaintext)));

        return new Dictionary<string, object?>
        {
            ["sessionId"] = sessionId,
            ["ivB64"] = sealedEnvelope.IvB64,
            ["ciphertextB64"] = sealedEnvelope.CiphertextB64,
            ["tagB64"] = sealedEnvelope.TagB64,
            ["signatureB64"] = SignPayload(privateKey, plaintext),
        };
    }

    private static JsonElement ToJsonElement(object value)
    {
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(value));
        return doc.RootElement.Clone();
    }
}

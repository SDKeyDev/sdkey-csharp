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
        const string sessionId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var hkdfSalt = RandomNumberGenerator.GetBytes(16);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        byte[]? capturedClientNonce = null;
        var callCount = 0;

        Task<(int, JsonElement)> HttpPost(string url, object body, CancellationToken _)
        {
            callCount++;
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

                var plaintext = new Dictionary<string, object?>
                {
                    ["success"] = true,
                    ["code"] = "OK",
                    ["message"] = "valid",
                    ["status"] = "active",
                    ["expiresAt"] = null,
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
            AppPublicKeyB64 = publicKeyB64,
            HttpPost = HttpPost,
        });

        var result = await client.ValidateAsync("SDKY-TEST-TEST-TEST-TEST", "hwid-1");
        Assert.True(result.Success);
        Assert.Equal("OK", result.Code);
        Assert.NotNull(client.GetSession());
        Assert.Equal(sessionId, client.GetSession()!.SessionId);
        Assert.Equal(2, callCount);

        privateKey.Dispose();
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

    private static JsonElement ToJsonElement(object value)
    {
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(value));
        return doc.RootElement.Clone();
    }
}

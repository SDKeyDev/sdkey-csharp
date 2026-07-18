using System.Security.Cryptography;
using Sdkey.Crypto;

namespace Sdkey.Tests;

public class SealTests
{
    [Fact]
    public void AesGcmRoundTripsPlaintext()
    {
        var aesKey = RandomNumberGenerator.GetBytes(32);
        var plaintext = """{"ok":true}"""u8.ToArray();
        var sealedEnvelope = Seal.SealAesGcm(aesKey, plaintext);
        var opened = Seal.OpenAesGcm(aesKey, sealedEnvelope);
        Assert.Equal(plaintext, opened);
    }

    [Fact]
    public void DeriveSessionAesKeyIsDeterministic()
    {
        var clientNonce = RandomNumberGenerator.GetBytes(32);
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var saltB64 = Encoding.BytesToBase64(RandomNumberGenerator.GetBytes(16));
        const string appId = "11111111-2222-3333-4444-555555555555";

        var a = Seal.DeriveSessionAesKey(clientNonce, serverNonce, saltB64, appId);
        var b = Seal.DeriveSessionAesKey(clientNonce, serverNonce, saltB64, appId);

        Assert.Equal(Encoding.BytesToBase64(a), Encoding.BytesToBase64(b));
        Assert.Equal(32, a.Length);
    }

    [Fact]
    public void DeriveSessionAesKeyChangesWhenAppIdChanges()
    {
        var clientNonce = Enumerable.Repeat((byte)1, 32).ToArray();
        var serverNonce = Enumerable.Repeat((byte)2, 32).ToArray();
        var saltB64 = Encoding.BytesToBase64(Enumerable.Repeat((byte)3, 16).ToArray());

        var a = Seal.DeriveSessionAesKey(
            clientNonce,
            serverNonce,
            saltB64,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        var b = Seal.DeriveSessionAesKey(
            clientNonce,
            serverNonce,
            saltB64,
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

        Assert.NotEqual(Encoding.BytesToBase64(a), Encoding.BytesToBase64(b));
    }
}

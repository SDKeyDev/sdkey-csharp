using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;

namespace Sdkey.Crypto;

/// <summary>
/// Sealed AES-GCM envelope fields used on the wire.
/// </summary>
public sealed class SealedEnvelope
{
    public required string IvB64 { get; init; }
    public required string CiphertextB64 { get; init; }
    public required string TagB64 { get; init; }
}

/// <summary>
/// Ed25519, HKDF session keys, and AES-GCM seal helpers.
/// </summary>
public static class Seal
{
    /// <summary>
    /// Import a raw 32-byte Ed25519 public key from base64.
    /// </summary>
    public static PublicKey ImportPublicKey(string publicKeyB64)
    {
        var raw = Encoding.Base64ToBytes(publicKeyB64);
        if (raw.Length != 32)
        {
            throw new ArgumentException("Ed25519 public key must be 32 bytes", nameof(publicKeyB64));
        }

        return PublicKey.Import(SignatureAlgorithm.Ed25519, raw, KeyBlobFormat.RawPublicKey);
    }

    /// <summary>
    /// Verify an Ed25519 signature over canonical JSON of <paramref name="payload"/>.
    /// </summary>
    public static bool VerifySignature(PublicKey publicKey, object payload, string signatureB64)
    {
        try
        {
            var signature = Encoding.Base64ToBytes(signatureB64);
            if (signature.Length != 64)
            {
                return false;
            }

            var message = CanonicalJson.CanonicalJsonBytes(payload);
            return SignatureAlgorithm.Ed25519.Verify(publicKey, message, signature);
        }
        catch
        {
            return false;
        }
    }

    public static byte[] DeriveSessionAesKey(
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        string saltB64,
        string appId)
    {
        var ikm = new byte[clientNonce.Length + serverNonce.Length];
        clientNonce.CopyTo(ikm);
        serverNonce.CopyTo(ikm.AsSpan(clientNonce.Length));

        var salt = Encoding.Base64ToBytes(saltB64);
        var info = System.Text.Encoding.UTF8.GetBytes(Constants.SessionHkdfInfoPrefix + appId);

        return HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            ikm,
            Constants.SessionAesKeyBytes,
            salt,
            info);
    }

    public static SealedEnvelope SealAesGcm(ReadOnlySpan<byte> aesKey, ReadOnlySpan<byte> plaintext)
    {
        var iv = RandomNumberGenerator.GetBytes(Constants.AesGcmIvBytes);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[Constants.AesGcmTagBytes];

        using var aes = new AesGcm(aesKey, Constants.AesGcmTagBytes);
        aes.Encrypt(iv, plaintext, ciphertext, tag);

        return new SealedEnvelope
        {
            IvB64 = Encoding.BytesToBase64(iv),
            CiphertextB64 = Encoding.BytesToBase64(ciphertext),
            TagB64 = Encoding.BytesToBase64(tag),
        };
    }

    public static byte[] OpenAesGcm(ReadOnlySpan<byte> aesKey, SealedEnvelope envelope)
    {
        var iv = Encoding.Base64ToBytes(envelope.IvB64);
        var ciphertext = Encoding.Base64ToBytes(envelope.CiphertextB64);
        var tag = Encoding.Base64ToBytes(envelope.TagB64);
        var plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(aesKey, Constants.AesGcmTagBytes);
        aes.Decrypt(iv, ciphertext, tag, plaintext);
        return plaintext;
    }
}

# Sdkey

Official C# client for [SDKey](https://docs.sdkey.dev) license authentication.

Implements the sealed session protocol: Ed25519-verified handshake, HKDF session keys, and AES-256-GCM validate envelopes. See [PROTOCOL.md](./PROTOCOL.md).

## Install

```bash
dotnet add package Sdkey
```

Requires .NET 8.0+.

## Quick start

Embed these values from the SDKey dashboard when you ship your app:

```csharp
using Sdkey;

var client = new SdkeyClient(new SdkeyClientOptions
{
    ApiBaseUrl = "https://api.sdkey.dev",
    AppId = "YOUR_APP_ID",
    AppPublicKeyB64 = "YOUR_APP_PUBLIC_KEY_BASE64",
});

try
{
    var result = await client.ValidateAsync("SDKY-XXXX-XXXX-XXXX-XXXX", "machine-hwid");
    if (result.Success)
    {
        Console.WriteLine($"licensed {result.Status} {result.ExpiresAt}");
    }
    else
    {
        Console.Error.WriteLine($"denied {result.Code} {result.Message}");
    }
}
catch (SdkeyError err)
{
    Console.Error.WriteLine($"{err.Code} {err.Message}");
    throw;
}
```

`ValidateAsync` calls `InitAsync` automatically when no session exists. Sessions last ~15 minutes server-side; on `SESSION_EXPIRED` the client clears local state so the next call re-handshakes.

## API

### `new SdkeyClient(SdkeyClientOptions)`

| Option | Type | Description |
|---|---|---|
| `ApiBaseUrl` | `string` | API origin (no trailing slash) |
| `AppId` | `string` | Application UUID |
| `AppPublicKeyB64` | `string` | Raw Ed25519 public key (32 bytes), base64 |
| `HttpPost` | delegate | Optional HTTP POST override (tests / custom transport) |

### Methods

- `InitAsync()` — challenge handshake; verifies the signed hello; derives the AES session key
- `ValidateAsync(licenseKey, hwid)` — sealed validate; **always** decrypts then verifies the Ed25519 signature before trusting `success`
- `GetSession()` / `ClearSession()` — inspect or drop the local session

### Errors

Protocol / transport failures throw `SdkeyError` with a `Code`:

`INIT_FAILED` · `HELLO_SIGNATURE_INVALID` · `VALIDATE_RESPONSE_INVALID` · `RESPONSE_SIGNATURE_INVALID` · `SESSION_MISMATCH` · `CLOCK_SKEW` · `NETWORK`

License denials (banned, HWID mismatch, etc.) return a normal `ValidateResult` with `Success = false` — they are not thrown.

## Security notes

- Never ship app **private** keys in a client.
- Do not skip signature verification — that is the anti-spoof binding.
- This package is open source; the SDKey server remains a separate product.

## Development

```bash
dotnet test
dotnet run --project examples/basic
```

## License

MIT

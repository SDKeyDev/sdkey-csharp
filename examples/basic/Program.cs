/**
 * Minimal usage example. Replace placeholders with values from the SDKey dashboard.
 *
 *   dotnet run --project examples/basic
 */
using Sdkey;

var client = new SdkeyClient(new SdkeyClientOptions
{
    ApiBaseUrl = Environment.GetEnvironmentVariable("SDKEY_API_BASE_URL") ?? "https://api.sdkey.dev",
    AppId = Environment.GetEnvironmentVariable("SDKEY_APP_ID") ?? "00000000-0000-0000-0000-000000000000",
    AppVersion = Environment.GetEnvironmentVariable("SDKEY_APP_VERSION") ?? "1.0.0",
    AppPublicKeyB64 = Environment.GetEnvironmentVariable("SDKEY_APP_PUBLIC_KEY_B64") ?? "",
});

var licenseKey = Environment.GetEnvironmentVariable("SDKEY_LICENSE_KEY") ?? "SDKY-XXXX-XXXX-XXXX-XXXX";
// Desktop: HardwareId.GetHardwareId(). Web / omit: leave null (or set SDKEY_HWID).
string? hwid = Environment.GetEnvironmentVariable("SDKEY_HWID");
if (hwid is null && Environment.GetEnvironmentVariable("SDKEY_OMIT_HWID") != "1")
{
    try
    {
        hwid = HardwareId.GetHardwareId();
    }
    catch (SdkeyError)
    {
        // Unsupported platform / missing ID — validate without hwid.
    }
}

try
{
    var result = await client.ValidateAsync(licenseKey, hwid);
    Console.WriteLine(
        $"success={result.Success} code={result.Code} message={result.Message} " +
        $"status={result.Status} tier={result.SubscriptionTier} expiresAt={result.ExpiresAt}");
}
catch (SdkeyError err)
{
    Console.Error.WriteLine($"[{err.Code}] {err.Message} serverCode={err.ServerCode}");
    Environment.ExitCode = 1;
}

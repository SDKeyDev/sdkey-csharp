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
    AppPublicKeyB64 = Environment.GetEnvironmentVariable("SDKEY_APP_PUBLIC_KEY_B64") ?? "",
});

var licenseKey = Environment.GetEnvironmentVariable("SDKEY_LICENSE_KEY") ?? "SDKY-XXXX-XXXX-XXXX-XXXX";
var hwid = Environment.GetEnvironmentVariable("SDKEY_HWID") ?? "example-machine-1";

try
{
    var result = await client.ValidateAsync(licenseKey, hwid);
    Console.WriteLine(
        $"success={result.Success} code={result.Code} message={result.Message} status={result.Status} expiresAt={result.ExpiresAt}");
}
catch (SdkeyError err)
{
    Console.Error.WriteLine($"[{err.Code}] {err.Message}");
    Environment.ExitCode = 1;
}

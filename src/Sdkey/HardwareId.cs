using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Sdkey;

/// <summary>
/// Stable hardware ID helper for desktop clients.
/// </summary>
public static class HardwareId
{
    private static readonly string[] LinuxMachineIdPaths =
    [
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
    ];

    private static readonly Regex MacPlatformUuidRegex = new(
        "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"",
        RegexOptions.Compiled);

    /// <summary>
    /// Returns a SHA-256 hex digest of a stable OS machine identifier.
    /// </summary>
    /// <remarks>
    /// Reads a platform-specific machine ID, trims whitespace, hashes the UTF-8
    /// bytes with SHA-256, and returns lowercase hex (64 characters).
    /// <para>
    /// Opt-in only — pass the result to
    /// <see cref="SdkeyClient.ValidateAsync"/> / register / login / upgrade when
    /// binding a license to a machine. Omit for web clients.
    /// </para>
    /// </remarks>
    /// <exception cref="SdkeyError">
    /// Thrown when the platform is unsupported or the machine ID is missing/empty
    /// (<c>HWID_UNAVAILABLE</c>).
    /// </exception>
    public static string GetHardwareId() => HashRawMachineId(ReadRawMachineId());

    /// <summary>
    /// Hash a raw machine identifier the same way as <see cref="GetHardwareId"/>.
    /// Exposed for unit tests.
    /// </summary>
    internal static string HashRawMachineId(string rawMachineId)
    {
        var trimmed = rawMachineId.Trim();
        if (trimmed.Length == 0)
        {
            throw new SdkeyError(
                SdkeyErrorCode.HwidUnavailable,
                "Machine identifier is empty");
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(trimmed));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    internal static string ReadRawMachineId()
    {
        if (OperatingSystem.IsWindows())
        {
            return ReadWindowsMachineGuid();
        }

        if (OperatingSystem.IsLinux())
        {
            return ReadLinuxMachineId();
        }

        if (OperatingSystem.IsMacOS())
        {
            return ReadMacPlatformUuid();
        }

        throw new SdkeyError(
            SdkeyErrorCode.HwidUnavailable,
            $"Unsupported platform for hardware ID: {RuntimeInformation.OSDescription}");
    }

    [SupportedOSPlatform("windows")]
    private static string ReadWindowsMachineGuid()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            if (key is null)
            {
                throw new SdkeyError(
                    SdkeyErrorCode.HwidUnavailable,
                    "Failed to read Windows MachineGuid from the registry");
            }

            var value = key.GetValue("MachineGuid");
            if (value is not string guid)
            {
                throw new SdkeyError(
                    SdkeyErrorCode.HwidUnavailable,
                    "Windows MachineGuid is not a string");
            }

            return guid;
        }
        catch (SdkeyError)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SystemException)
        {
            throw new SdkeyError(
                SdkeyErrorCode.HwidUnavailable,
                "Failed to read Windows MachineGuid from the registry",
                ex);
        }
    }

    private static string ReadLinuxMachineId()
    {
        var errors = new List<string>();
        foreach (var path in LinuxMachineIdPaths)
        {
            try
            {
                return File.ReadAllText(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                errors.Add($"{path}: {ex.Message}");
            }
        }

        var detail = errors.Count > 0 ? string.Join("; ", errors) : "no paths available";
        throw new SdkeyError(
            SdkeyErrorCode.HwidUnavailable,
            $"Failed to read Linux machine-id ({detail})");
    }

    private static string ReadMacPlatformUuid()
    {
        string stdout;
        string stderr;
        int exitCode;
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "ioreg",
                    ArgumentList = { "-rd1", "-c", "IOPlatformExpertDevice" },
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                },
            };

            if (!process.Start())
            {
                throw new SdkeyError(
                    SdkeyErrorCode.HwidUnavailable,
                    "Failed to run ioreg for IOPlatformUUID");
            }

            stdout = process.StandardOutput.ReadToEnd();
            stderr = process.StandardError.ReadToEnd();
            if (!process.WaitForExit(10_000))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // ignore
                }

                throw new SdkeyError(
                    SdkeyErrorCode.HwidUnavailable,
                    "ioreg timed out while reading IOPlatformUUID");
            }

            exitCode = process.ExitCode;
        }
        catch (SdkeyError)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new SdkeyError(
                SdkeyErrorCode.HwidUnavailable,
                "Failed to run ioreg for IOPlatformUUID",
                ex);
        }

        if (exitCode != 0)
        {
            var detail = stderr.Trim();
            throw new SdkeyError(
                SdkeyErrorCode.HwidUnavailable,
                string.IsNullOrEmpty(detail)
                    ? "ioreg failed while reading IOPlatformUUID"
                    : $"ioreg failed while reading IOPlatformUUID: {detail}");
        }

        var match = MacPlatformUuidRegex.Match(stdout);
        if (!match.Success)
        {
            throw new SdkeyError(
                SdkeyErrorCode.HwidUnavailable,
                "IOPlatformUUID not found in ioreg output");
        }

        return match.Groups[1].Value;
    }
}

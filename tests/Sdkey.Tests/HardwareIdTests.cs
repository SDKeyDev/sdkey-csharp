using System.Security.Cryptography;
using System.Text;

namespace Sdkey.Tests;

public class HardwareIdTests
{
    [Fact]
    public void HashRawMachineId_ReturnsLowercaseSha256Hex()
    {
        const string raw = "test-machine-id";
        var expectedBytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        var expected = Convert.ToHexString(expectedBytes).ToLowerInvariant();

        var actual = HardwareId.HashRawMachineId(raw);

        Assert.Equal(expected, actual);
        Assert.Equal(64, actual.Length);
        Assert.Matches("^[0-9a-f]{64}$", actual);
    }

    [Fact]
    public void HashRawMachineId_TrimsWhitespaceBeforeHashing()
    {
        const string raw = "abc-123";
        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)))
            .ToLowerInvariant();

        var withWhitespace = HardwareId.HashRawMachineId("  abc-123  \n");
        var trimmed = HardwareId.HashRawMachineId(raw);

        Assert.Equal(expected, trimmed);
        Assert.Equal(trimmed, withWhitespace);
    }

    [Fact]
    public void HashRawMachineId_KnownFixture()
    {
        // SHA-256("test-machine-id") lowercase hex
        Assert.Equal(
            "9fa52d819a388ed6c394855fe82c664d771f939b2fa1fee83ff3030e9ca2a284",
            HardwareId.HashRawMachineId("test-machine-id"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\n")]
    public void HashRawMachineId_RejectsEmptyAfterTrim(string raw)
    {
        var ex = Assert.Throws<SdkeyError>(() => HardwareId.HashRawMachineId(raw));
        Assert.Equal("HWID_UNAVAILABLE", ex.Code);
        Assert.Equal(SdkeyErrorCode.HwidUnavailable, ex.ErrorCode);
        Assert.Contains("empty", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void GetHardwareId_ReturnsStableSixtyFourCharHexOnSupportedOs()
    {
        if (!OperatingSystem.IsWindows()
            && !OperatingSystem.IsLinux()
            && !OperatingSystem.IsMacOS())
        {
            return;
        }

        var first = HardwareId.GetHardwareId();
        var second = HardwareId.GetHardwareId();

        Assert.Equal(first, second);
        Assert.Matches("^[0-9a-f]{64}$", first);
    }
}

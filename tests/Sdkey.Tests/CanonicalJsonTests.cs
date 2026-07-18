using Sdkey.Crypto;

namespace Sdkey.Tests;

public class CanonicalJsonTests
{
    [Fact]
    public void SortsObjectKeysLexicographically()
    {
        Assert.Equal(
            """{"a":2,"b":1}""",
            CanonicalJson.Canonicalize(new Dictionary<string, object?> { ["b"] = 1, ["a"] = 2 }));
    }

    [Fact]
    public void EncodesNullFields()
    {
        Assert.Equal(
            """{"a":1,"b":null}""",
            CanonicalJson.Canonicalize(new Dictionary<string, object?> { ["a"] = 1, ["b"] = null }));
    }

    [Fact]
    public void EncodesNestedStructuresWithoutWhitespace()
    {
        Assert.Equal(
            """{"m":{"k":0},"z":[true,null,"x"]}""",
            CanonicalJson.Canonicalize(new Dictionary<string, object?>
            {
                ["z"] = new object?[] { true, null, "x" },
                ["m"] = new Dictionary<string, object?> { ["k"] = 0 },
            }));
    }

    [Fact]
    public void ReturnsUtf8Bytes()
    {
        var bytes = CanonicalJson.CanonicalJsonBytes(new Dictionary<string, object?> { ["a"] = 1 });
        Assert.Equal("""{"a":1}""", System.Text.Encoding.UTF8.GetString(bytes));
    }
}

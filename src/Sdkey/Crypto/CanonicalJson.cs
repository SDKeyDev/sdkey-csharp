using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Sdkey.Crypto;

/// <summary>
/// Deterministic JSON encoding for Ed25519 signing.
/// Object keys sorted lexicographically, no insignificant whitespace.
/// </summary>
public static class CanonicalJson
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string Canonicalize(object? value)
    {
        return value switch
        {
            null => "null",
            bool b => b ? "true" : "false",
            string s => JsonSerializer.Serialize(s, JsonOptions),
            sbyte or byte or short or ushort or int or uint or long or ulong =>
                Convert.ToInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
            float or double or decimal => SerializeNumber(value),
            JsonElement element => CanonicalizeElement(element),
            IDictionary<string, object?> dict => CanonicalizeObject(dict),
            IDictionary<string, JsonElement> dict => CanonicalizeObject(
                dict.ToDictionary(kv => kv.Key, kv => (object?)kv.Value)),
            System.Collections.IEnumerable enumerable when value is not string =>
                CanonicalizeArray(enumerable),
            _ => throw new ArgumentException($"canonicalJson: unsupported type {value.GetType().FullName}"),
        };
    }

    public static byte[] CanonicalJsonBytes(object? value) =>
        System.Text.Encoding.UTF8.GetBytes(Canonicalize(value));

    private static string SerializeNumber(object value)
    {
        return value switch
        {
            float f when float.IsFinite(f) => JsonSerializer.Serialize(f, JsonOptions),
            double d when double.IsFinite(d) => JsonSerializer.Serialize(d, JsonOptions),
            decimal m => JsonSerializer.Serialize(m, JsonOptions),
            _ => throw new ArgumentException("canonicalJson: non-finite numbers are not allowed"),
        };
    }

    private static string CanonicalizeElement(JsonElement element) =>
        element.ValueKind switch
        {
            JsonValueKind.Null => "null",
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.String => JsonSerializer.Serialize(element.GetString(), JsonOptions),
            JsonValueKind.Number => element.GetRawText(),
            JsonValueKind.Array => CanonicalizeArray(element.EnumerateArray().Cast<object>()),
            JsonValueKind.Object => CanonicalizeObject(
                element.EnumerateObject().ToDictionary(p => p.Name, p => (object?)p.Value)),
            _ => throw new ArgumentException($"canonicalJson: unsupported JsonValueKind {element.ValueKind}"),
        };

    private static string CanonicalizeObject(IDictionary<string, object?> dict)
    {
        var keys = dict.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
        var sb = new StringBuilder();
        sb.Append('{');
        for (var i = 0; i < keys.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }

            var key = keys[i];
            sb.Append(JsonSerializer.Serialize(key, JsonOptions));
            sb.Append(':');
            sb.Append(Canonicalize(dict[key]));
        }

        sb.Append('}');
        return sb.ToString();
    }

    private static string CanonicalizeArray(System.Collections.IEnumerable enumerable)
    {
        var sb = new StringBuilder();
        sb.Append('[');
        var first = true;
        foreach (var item in enumerable)
        {
            if (!first)
            {
                sb.Append(',');
            }

            first = false;
            sb.Append(Canonicalize(item is JsonElement je ? je : item));
        }

        sb.Append(']');
        return sb.ToString();
    }
}

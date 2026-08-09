using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Devices;

public sealed class VendorLookup
{
    private readonly Dictionary<string, string> _vendors;

    public VendorLookup(string? csvPath = null)
    {
        _vendors = Load(csvPath);
    }

    public string? Find(string? macAddress)
    {
        var normalized = MacAddress.Normalize(macAddress);
        if (normalized is null)
        {
            return null;
        }

        var prefix = normalized.Replace(":", string.Empty, StringComparison.Ordinal)[..6];
        return _vendors.TryGetValue(prefix, out var vendor) ? vendor : null;
    }

    private static Dictionary<string, string> Load(string? csvPath)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(csvPath) || !File.Exists(csvPath))
        {
            return result;
        }

        foreach (var rawLine in File.ReadLines(csvPath))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var comma = line.IndexOf(',');
            if (comma <= 0 || comma == line.Length - 1)
            {
                continue;
            }

            var prefix = new string(line[..comma].Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
            var vendor = line[(comma + 1)..].Trim().Trim('"');
            if (prefix.Length >= 6 && vendor.Length > 0)
            {
                result[prefix[..6]] = vendor;
            }
        }

        return result;
    }
}

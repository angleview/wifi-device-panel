namespace WifiDevicePanel.Core.Models;

public static class NetworkDisplayName
{
    public static string Resolve(
        string? customName,
        string? ssid,
        string? gatewayMacAddress,
        string? bssid,
        string? gateway)
    {
        if (!string.IsNullOrWhiteSpace(customName))
        {
            return customName.Trim();
        }

        if (!IsUnavailableSsid(ssid))
        {
            return ssid!.Trim();
        }

        var identityMac = MacAddress.Normalize(gatewayMacAddress) ?? MacAddress.Normalize(bssid);
        if (identityMac is not null)
        {
            return $"Wi-Fi · {string.Join(':', identityMac.Split(':').TakeLast(3))}";
        }

        return string.IsNullOrWhiteSpace(gateway)
            ? "未知 Wi-Fi"
            : $"Wi-Fi · 网关 {gateway}";
    }

    public static bool IsUnavailableSsid(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Contains("不可用", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("未知", StringComparison.OrdinalIgnoreCase);
}

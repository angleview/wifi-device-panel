namespace WifiDevicePanel.Core.Models;

public sealed class NetworkHistoryRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string? InterfaceId { get; set; }
    public string Ssid { get; set; } = "未知网络";
    public string Cidr { get; set; } = "未知";
    public string Gateway { get; set; } = "未知";
    public string? Bssid { get; set; }
    public string? GatewayMacAddress { get; set; }
    public string? CustomName { get; set; }
    public RouterProfile? RouterProfile { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public List<DeviceRecord> Devices { get; set; } = [];

    public string EffectiveName => NetworkDisplayName.Resolve(CustomName, Ssid, GatewayMacAddress, Bssid, Gateway);

    public string DisplayName => $"{EffectiveName} · {Cidr} · {Gateway}";
}

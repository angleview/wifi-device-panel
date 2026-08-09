namespace WifiDevicePanel.Core.Models;

public enum DeviceStatus
{
    Online,
    Offline,
    Unknown
}

public enum ConnectionKind
{
    Unknown,
    Wireless,
    Wired
}

public enum ObservationSource
{
    LocalHost,
    NeighborCache,
    ActiveProbe,
    ReverseDns,
    Mdns,
    Ssdp,
    NetBios,
    ServiceProbe,
    Router
}

public enum PresenceEvidence
{
    IdentityOnly,
    Weak,
    ConfirmedOnline,
    ConfirmedOffline
}

public sealed record DeviceObservation(
    string? IpAddress,
    string? MacAddress,
    string? HostName,
    string? Vendor,
    ConnectionKind ConnectionKind,
    ObservationSource Source,
    IReadOnlyCollection<string> Services,
    DateTimeOffset ObservedAt,
    PresenceEvidence Presence);

public sealed class DeviceRecord
{
    public string Key { get; set; } = string.Empty;
    public string? Nickname { get; set; }
    public string? HostName { get; set; }
    public string? Vendor { get; set; }
    public string? IpAddress { get; set; }
    public string? MacAddress { get; set; }
    public ConnectionKind ConnectionKind { get; set; }
    public DeviceStatus Status { get; set; }
    public List<ObservationSource> Sources { get; set; } = [];
    public List<string> Services { get; set; } = [];
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public DateTimeOffset? LastConfirmedAt { get; set; }
    public ObservationSource? LastConfirmedSource { get; set; }
    public int ConsecutiveMissedScans { get; set; }

    public string DiscoveredName => FirstNonEmpty(HostName, Vendor, IpAddress, MacAddress) ?? "未知设备";
    public string DisplayName => FirstNonEmpty(Nickname, HostName, Vendor, IpAddress, MacAddress) ?? "未知设备";

    public DeviceRecord Copy() => new()
    {
        Key = Key,
        Nickname = Nickname,
        HostName = HostName,
        Vendor = Vendor,
        IpAddress = IpAddress,
        MacAddress = MacAddress,
        ConnectionKind = ConnectionKind,
        Status = Status,
        Sources = [.. Sources],
        Services = [.. Services],
        FirstSeenAt = FirstSeenAt,
        LastSeenAt = LastSeenAt,
        LastConfirmedAt = LastConfirmedAt,
        LastConfirmedSource = LastConfirmedSource,
        ConsecutiveMissedScans = ConsecutiveMissedScans
    };

    private static string? FirstNonEmpty(params string?[] values) =>
        values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
}

public static class MacAddress
{
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var hex = new string(value.Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
        if (hex.Length != 12 || hex == "000000000000" || hex == "FFFFFFFFFFFF")
        {
            return null;
        }

        return string.Join(":", Enumerable.Range(0, 6).Select(index => hex.Substring(index * 2, 2)));
    }

    public static bool IsUnicast(string? value)
    {
        var normalized = Normalize(value);
        return normalized is not null && (Convert.ToByte(normalized[..2], 16) & 1) == 0;
    }
}

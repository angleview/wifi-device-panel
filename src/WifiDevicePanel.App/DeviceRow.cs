using WifiDevicePanel.Core.Devices;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.App;

internal sealed class DeviceRow
{
    public const string TabSeparatedHeaders = "状态\t设备名称\t昵称\t推测类型\tIP 地址\tMAC 地址\t厂商\t连接\t来源\t最后发现";

    public DeviceRow(DeviceRecord record, DeviceClassification? classification = null)
    {
        Record = record;
        Classification = classification ?? new DeviceClassifier().Classify(record);
    }

    public DeviceRecord Record { get; }
    public DeviceClassification Classification { get; }
    public string StatusText => StatusName(Record.Status);
    public string DeviceName => Record.DiscoveredName;
    public string Nickname => Record.Nickname ?? "—";
    public string TypeText => TypeName(Classification.Type);
    public string IpAddress => Record.IpAddress ?? "—";
    public string MacAddress => Record.MacAddress ?? "—";
    public string Vendor => Record.Vendor ?? "未知";
    public string ConnectionText => ConnectionName(Record.ConnectionKind);
    public string SourcesText => string.Join("、", Record.Sources.Select(SourceName));
    public string LastSeenText => Record.LastSeenAt.Date == DateTimeOffset.Now.Date
        ? Record.LastSeenAt.ToString("HH:mm:ss")
        : Record.LastSeenAt.ToString("MM-dd HH:mm");

    public string ColumnValue(int displayIndex) => displayIndex switch
    {
        0 => StatusText,
        1 => DeviceName,
        2 => Nickname,
        3 => TypeText,
        4 => IpAddress,
        5 => MacAddress,
        6 => Vendor,
        7 => ConnectionText,
        8 => SourcesText,
        9 => LastSeenText,
        _ => string.Empty
    };

    public string ToTabSeparatedText() => string.Join('\t', Enumerable.Range(0, 10).Select(ColumnValue));

    public static string StatusName(DeviceStatus status) => status switch
    {
        DeviceStatus.Online => "● 在线",
        DeviceStatus.Offline => "○ 离线",
        _ => "? 未知"
    };

    public static string ConnectionName(ConnectionKind kind) => kind switch
    {
        ConnectionKind.Wireless => "无线",
        ConnectionKind.Wired => "有线",
        _ => "未知"
    };

    public static string TypeName(DeviceType type) => type switch
    {
        DeviceType.ThisComputer => "本机",
        DeviceType.Router => "路由器",
        DeviceType.Computer => "电脑",
        DeviceType.PhoneOrTablet => "手机/平板",
        DeviceType.Printer => "打印机",
        DeviceType.Camera => "摄像机",
        DeviceType.TvOrMedia => "电视/媒体",
        DeviceType.Speaker => "音箱",
        DeviceType.NetworkEquipment => "网络设备",
        DeviceType.SmartHome => "智能家居",
        _ => "未知"
    };

    public static string ConfidenceName(ClassificationConfidence confidence) => confidence switch
    {
        ClassificationConfidence.High => "高可信",
        ClassificationConfidence.Medium => "中等可信",
        _ => "低可信"
    };

    public static string SourceName(ObservationSource source) => source switch
    {
        ObservationSource.Router => "路由器",
        ObservationSource.LocalHost => "本机",
        ObservationSource.NeighborCache => "邻居缓存",
        ObservationSource.ActiveProbe => "主动探测",
        ObservationSource.ReverseDns => "名称解析",
        ObservationSource.Mdns => "mDNS",
        ObservationSource.Ssdp => "SSDP",
        ObservationSource.NetBios => "NetBIOS",
        ObservationSource.ServiceProbe => "服务探测",
        _ => source.ToString()
    };
}

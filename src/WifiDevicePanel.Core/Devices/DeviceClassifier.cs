using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Devices;

public enum DeviceType
{
    Unknown,
    ThisComputer,
    Router,
    Computer,
    PhoneOrTablet,
    Printer,
    Camera,
    TvOrMedia,
    Speaker,
    NetworkEquipment,
    SmartHome
}

public enum ClassificationConfidence
{
    Low,
    Medium,
    High
}

public sealed record DeviceClassification(
    DeviceType Type,
    ClassificationConfidence Confidence,
    IReadOnlyList<string> Evidence);

public sealed class DeviceClassifier
{
    public DeviceClassification Classify(DeviceRecord device, string? gatewayAddress = null)
    {
        var evidence = new List<string>();
        if (device.Sources.Contains(ObservationSource.LocalHost))
        {
            return Result(DeviceType.ThisComputer, ClassificationConfidence.High, "本机网络接口");
        }

        if (!string.IsNullOrWhiteSpace(gatewayAddress) &&
            string.Equals(device.IpAddress, gatewayAddress, StringComparison.OrdinalIgnoreCase))
        {
            return Result(DeviceType.Router, ClassificationConfidence.High, "地址与当前网络网关一致");
        }

        var text = string.Join(' ', new[] { device.HostName, device.Vendor }
            .Concat(device.Services)
            .Where(value => !string.IsNullOrWhiteSpace(value)));
        if (HasService(device, "9100") || ContainsAny(text, "printer", "打印", "laserjet", "epson", "brother"))
        {
            evidence.Add(HasService(device, "9100") ? "开放打印服务 9100" : "名称或厂商含打印机特征");
            return new DeviceClassification(DeviceType.Printer, ClassificationConfidence.High, evidence);
        }

        if (HasService(device, "RTSP", "554") || ContainsAny(text, "camera", "ipc", "摄像", "hikvision", "dahua"))
        {
            evidence.Add(HasService(device, "RTSP", "554") ? "发现 RTSP 服务" : "名称或厂商含摄像机特征");
            return new DeviceClassification(DeviceType.Camera, ClassificationConfidence.Medium, evidence);
        }

        if (HasService(device, "Google Cast", "8008") || ContainsAny(text, "chromecast", "androidtv", "smart-tv", "电视"))
        {
            evidence.Add(HasService(device, "Google Cast", "8008") ? "发现 Google Cast 服务" : "名称含电视或媒体设备特征");
            return new DeviceClassification(DeviceType.TvOrMedia, ClassificationConfidence.Medium, evidence);
        }

        if (ContainsAny(text, "homepod", "speaker", "音箱", "sonos"))
        {
            return Result(DeviceType.Speaker, ClassificationConfidence.Medium, "名称或厂商含音箱特征");
        }

        if (ContainsAny(text, "iphone", "ipad", "android", "phone", "手机", "tablet"))
        {
            return Result(DeviceType.PhoneOrTablet, ClassificationConfidence.Medium, "名称含手机或平板特征");
        }

        if (HasService(device, "SMB", "445", "SSH", "22") ||
            ContainsAny(text, "desktop", "laptop", "windows", "macbook", "computer", "pc-"))
        {
            return Result(DeviceType.Computer, ClassificationConfidence.Medium,
                HasService(device, "SMB", "445", "SSH", "22") ? "发现计算机常见服务" : "名称含计算机特征");
        }

        if (ContainsAny(text, "router", "gateway", "switch", "access point", "mesh", "路由", "网关"))
        {
            return Result(DeviceType.NetworkEquipment, ClassificationConfidence.Medium, "名称或厂商含网络设备特征");
        }

        if (ContainsAny(text, "iot", "smart", "tuya", "智能", "sensor", "bulb", "plug"))
        {
            return Result(DeviceType.SmartHome, ClassificationConfidence.Low, "名称或厂商含智能家居特征");
        }

        return new DeviceClassification(DeviceType.Unknown, ClassificationConfidence.Low,
            ["现有名称、厂商和服务证据不足"]);
    }

    private static bool HasService(DeviceRecord device, params string[] markers) =>
        device.Services.Any(service => markers.Any(marker =>
            service.Contains(marker, StringComparison.OrdinalIgnoreCase)));

    private static bool ContainsAny(string value, params string[] markers) =>
        markers.Any(marker => value.Contains(marker, StringComparison.OrdinalIgnoreCase));

    private static DeviceClassification Result(
        DeviceType type,
        ClassificationConfidence confidence,
        string evidence) => new(type, confidence, [evidence]);
}

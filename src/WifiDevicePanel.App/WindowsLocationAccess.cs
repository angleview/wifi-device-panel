using System.Diagnostics;
using Windows.Devices.Geolocation;

namespace WifiDevicePanel.App;

internal enum LocationAccessOutcome
{
    Allowed,
    Denied,
    Unavailable,
    Failed
}

internal sealed record LocationAccessResult(LocationAccessOutcome Outcome, string Message);

internal static class WindowsLocationAccess
{
    public static async Task<LocationAccessResult> RequestAsync()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10))
        {
            return new LocationAccessResult(LocationAccessOutcome.Unavailable, "当前 Windows 版本不支持此权限请求。");
        }

        try
        {
            var status = await Geolocator.RequestAccessAsync();
            return status switch
            {
                GeolocationAccessStatus.Allowed =>
                    new LocationAccessResult(LocationAccessOutcome.Allowed, "Windows 已允许读取 Wi-Fi 名称。"),
                GeolocationAccessStatus.Denied =>
                    new LocationAccessResult(LocationAccessOutcome.Denied, "Windows 未授予位置权限。"),
                _ => new LocationAccessResult(LocationAccessOutcome.Unavailable, "Windows 暂时无法确定位置权限状态。")
            };
        }
        catch (UnauthorizedAccessException)
        {
            return new LocationAccessResult(LocationAccessOutcome.Denied, "Windows 已阻止位置权限。请在系统设置中允许桌面应用访问位置。");
        }
        catch (Exception exception)
        {
            return new LocationAccessResult(LocationAccessOutcome.Failed, $"请求位置权限失败：{exception.Message}");
        }
    }

    public static bool OpenPrivacySettings()
    {
        try
        {
            Process.Start(new ProcessStartInfo("ms-settings:privacy-location")
            {
                UseShellExecute = true
            });
            return true;
        }
        catch
        {
            return false;
        }
    }
}

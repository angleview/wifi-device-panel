using System.Net;
using System.Net.Sockets;

namespace WifiDevicePanel.Core.Routers;

public static class PrivateGatewayGuard
{
    public static bool TryValidate(string? value, out Uri? address, out string message)
        => TryValidate(value, null, out address, out message);

    public static bool TryValidate(
        string? value,
        IPAddress? expectedGateway,
        out Uri? address,
        out string message)
    {
        address = null;
        message = string.Empty;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var candidate) ||
            candidate.Scheme is not ("http" or "https"))
        {
            message = "管理地址必须是 http:// 或 https:// 开头的完整地址。";
            return false;
        }

        if (!string.IsNullOrEmpty(candidate.UserInfo) ||
            !string.IsNullOrEmpty(candidate.Query) ||
            !string.IsNullOrEmpty(candidate.Fragment))
        {
            message = "管理地址不能包含账号、查询参数或片段。";
            return false;
        }

        if (!IPAddress.TryParse(candidate.Host, out var ipAddress) || !IsPrivateOrLocal(ipAddress))
        {
            message = "为防止凭据外发，管理地址必须使用私有或链路本地 IP。";
            return false;
        }

        if (expectedGateway is not null && !ipAddress.Equals(expectedGateway))
        {
            message = "管理地址必须指向当前 Wi-Fi 的网关地址。";
            return false;
        }

        var builder = new UriBuilder(candidate) { Path = "/", Query = string.Empty, Fragment = string.Empty };
        address = builder.Uri;
        return true;
    }

    public static bool IsPrivateOrLocal(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            return bytes[0] == 10 ||
                   bytes[0] == 127 ||
                   bytes[0] == 192 && bytes[1] == 168 ||
                   bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
                   bytes[0] == 169 && bytes[1] == 254;
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6 &&
               (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || (address.GetAddressBytes()[0] & 0xFE) == 0xFC);
    }
}

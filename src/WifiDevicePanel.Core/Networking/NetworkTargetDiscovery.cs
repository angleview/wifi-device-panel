using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Networking;

public sealed class NetworkTargetDiscovery
{
    private static readonly string[] VirtualMarkers =
    [
        "virtual", "vmware", "hyper-v", "tailscale", "mihomo", "wintun", "tunnel",
        "loopback", "vethernet", "tap", "npcap", "bluetooth"
    ];

    private readonly INeighborService _neighborService;

    public NetworkTargetDiscovery(INeighborService? neighborService = null)
    {
        _neighborService = neighborService ?? new WindowsNeighborService();
    }

    public IReadOnlyList<NetworkTarget> Discover()
    {
        var connectedNetworks = NativeWifi.GetConnectedNetworks();
        var targets = new List<NetworkTarget>();

        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 ||
                adapter.OperationalStatus != OperationalStatus.Up ||
                IsLikelyVirtual(adapter.Name, adapter.Description))
            {
                continue;
            }

            try
            {
                var properties = adapter.GetIPProperties();
                var ipv4 = properties.UnicastAddresses.FirstOrDefault(item =>
                    item.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(item.Address));
                var gateway = properties.GatewayAddresses.FirstOrDefault(item =>
                    item.Address.AddressFamily == AddressFamily.InterNetwork && !item.Address.Equals(IPAddress.Any));
                var ipv4Properties = properties.GetIPv4Properties();
                if (ipv4 is null || gateway is null || ipv4Properties is null)
                {
                    continue;
                }

                var id = adapter.Id.Trim('{', '}');
                var connection = connectedNetworks.GetValueOrDefault(id);
                var ssid = !string.IsNullOrWhiteSpace(connection?.Ssid)
                    ? connection.Ssid
                    : $"{adapter.Name}（SSID 不可用）";
                var gatewayMacAddress = _neighborService.TryResolve(
                    gateway.Address,
                    ipv4.Address,
                    out var resolvedGatewayMacAddress)
                    ? MacAddress.Normalize(resolvedGatewayMacAddress)
                    : null;

                targets.Add(new NetworkTarget(
                    adapter.Id,
                    ipv4Properties.Index,
                    adapter.Name,
                    ssid,
                    connection?.Bssid,
                    ipv4.Address,
                    ipv4.PrefixLength,
                    gateway.Address,
                    MacAddress.Normalize(adapter.GetPhysicalAddress().ToString()) ?? string.Empty,
                    gatewayMacAddress));
            }
            catch (NetworkInformationException)
            {
                // A network adapter can disappear while Windows is enumerating it.
            }
        }

        return targets.OrderBy(target => target.InterfaceName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool IsLikelyVirtual(string name, string description)
    {
        var text = $"{name} {description}";
        return VirtualMarkers.Any(marker => text.Contains(marker, StringComparison.OrdinalIgnoreCase));
    }
}

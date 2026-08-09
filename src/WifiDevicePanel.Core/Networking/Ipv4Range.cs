using System.Buffers.Binary;
using System.Net;

namespace WifiDevicePanel.Core.Networking;

public sealed record Ipv4Range
{
    public const int DefaultMaximumHosts = 254;
    public const int AbsoluteMaximumHosts = 1024;

    public Ipv4Range(IPAddress networkAddress, int prefixLength, int maximumHosts = AbsoluteMaximumHosts)
    {
        if (networkAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ArgumentException("仅支持 IPv4 地址。", nameof(networkAddress));
        }

        if (prefixLength is < 0 or > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength));
        }

        if (maximumHosts is < 1 or > AbsoluteMaximumHosts)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumHosts));
        }

        PrefixLength = prefixLength;
        MaximumHosts = maximumHosts;
        NetworkValue = ToUInt32(networkAddress) & Mask(prefixLength);
        NetworkAddress = FromUInt32(NetworkValue);
    }

    public IPAddress NetworkAddress { get; }
    public int PrefixLength { get; }
    public int MaximumHosts { get; }
    internal uint NetworkValue { get; }

    public string Cidr => $"{NetworkAddress}/{PrefixLength}";

    public static Ipv4Range CreateSafeDefault(IPAddress localAddress, int actualPrefixLength)
    {
        var safePrefix = Math.Max(actualPrefixLength, 24);
        return new Ipv4Range(localAddress, safePrefix, DefaultMaximumHosts);
    }

    public static Ipv4Range CreateManual(IPAddress address, int prefixLength)
    {
        var theoretical = HostCount(prefixLength);
        if (theoretical > AbsoluteMaximumHosts)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "手动扫描最多允许 1024 个地址。请使用 /22 或更小的范围。");
        }

        return new Ipv4Range(address, prefixLength, AbsoluteMaximumHosts);
    }

    public static Ipv4Range RestoreOrDefault(
        string? savedCidr,
        IPAddress localAddress,
        int actualPrefixLength)
    {
        var fallback = CreateSafeDefault(localAddress, actualPrefixLength);
        if (string.IsNullOrWhiteSpace(savedCidr))
        {
            return fallback;
        }

        var parts = savedCidr.Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length != 2 ||
            !IPAddress.TryParse(parts[0], out var address) ||
            !int.TryParse(parts[1], out var prefixLength))
        {
            return fallback;
        }

        try
        {
            var restored = CreateManual(address, prefixLength);
            return restored.Contains(localAddress) ? restored : fallback;
        }
        catch (ArgumentException)
        {
            return fallback;
        }
    }

    public bool Contains(IPAddress address) =>
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
        (ToUInt32(address) & Mask(PrefixLength)) == NetworkValue;

    public IReadOnlyList<IPAddress> GetHostAddresses()
    {
        var total = HostCount(PrefixLength);
        var skipNetworkAndBroadcast = PrefixLength <= 30 && total >= 2;
        var first = skipNetworkAndBroadcast ? 1UL : 0UL;
        var available = skipNetworkAndBroadcast ? total - 2 : total;
        var take = (int)Math.Min((ulong)MaximumHosts, available);
        var result = new List<IPAddress>(take);

        for (ulong offset = first; result.Count < take; offset++)
        {
            result.Add(FromUInt32(NetworkValue + (uint)offset));
        }

        return result;
    }

    internal static uint ToUInt32(IPAddress address) => BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());

    internal static IPAddress FromUInt32(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }

    private static uint Mask(int prefixLength) => prefixLength switch
    {
        0 => 0,
        32 => uint.MaxValue,
        _ => uint.MaxValue << (32 - prefixLength)
    };

    private static ulong HostCount(int prefixLength) => 1UL << (32 - prefixLength);
}

using System.Net;
using System.Runtime.InteropServices;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Networking;

public enum NeighborReachability
{
    Unknown = -1,
    Unreachable = 0,
    Incomplete = 1,
    Probe = 2,
    Delay = 3,
    Stale = 4,
    Reachable = 5,
    Permanent = 6
}

public sealed record NeighborEntry(
    int InterfaceIndex,
    IPAddress IpAddress,
    string MacAddress,
    int Type,
    NeighborReachability Reachability = NeighborReachability.Unknown)
{
    public bool IsReachable => Reachability is NeighborReachability.Reachable or NeighborReachability.Permanent;
}

public sealed record NeighborTableReadResult(
    IReadOnlyList<NeighborEntry> Entries,
    bool Succeeded,
    string? Error = null);

public interface INeighborService
{
    NeighborTableReadResult ReadTable();
    string? GetMacAddress(IPAddress address, int interfaceIndex);
    bool TryResolve(IPAddress destination, IPAddress source, out string? macAddress);
}

public sealed class WindowsNeighborService : INeighborService
{
    public NeighborTableReadResult ReadTable() => NativeArp.ReadTable();
    public string? GetMacAddress(IPAddress address, int interfaceIndex) =>
        NativeArp.GetMacAddress(address, interfaceIndex);
    public bool TryResolve(IPAddress destination, IPAddress source, out string? macAddress) =>
        NativeArp.TryResolve(destination, source, out macAddress);
}

public static class NativeArp
{
    private const int ErrorInsufficientBuffer = 122;
    // Windows SDK netioapi.h: SOCKADDR_INET, InterfaceIndex, InterfaceLuid,
    // 32-byte physical address, length, state, flags and reachability time.
    private const int MibIpNetRow2Size = 88;
    private const int MibIpNetTable2FirstRowOffset = 8;

    public static NeighborTableReadResult ReadTable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new([], false, "Windows 邻居表仅在 Windows 上可用。");
        }

        var modern = ReadTable2();
        if (modern.Succeeded)
        {
            return modern;
        }

        var legacy = ReadLegacyTable();
        return legacy.Succeeded
            ? legacy
            : new([], false, $"读取 Windows 邻居表失败（现代 API：{modern.Error}；兼容 API：{legacy.Error}）。");
    }

    private static NeighborTableReadResult ReadTable2()
    {
        var result = GetIpNetTable2(2, out var table);
        if (result != 0 || table == IntPtr.Zero)
        {
            return new([], false, $"错误码 {result}");
        }

        try
        {
            var count = Marshal.ReadInt32(table);
            var rows = new List<NeighborEntry>(count);
            for (var index = 0; index < count; index++)
            {
                var pointer = IntPtr.Add(
                    table,
                    MibIpNetTable2FirstRowOffset + index * MibIpNetRow2Size);
                var family = (ushort)Marshal.ReadInt16(pointer, 0);
                var physicalAddressLength = Marshal.ReadInt32(pointer, 72);
                if (family != 2 || physicalAddressLength is <= 0 or > 32)
                {
                    continue;
                }

                var ipBytes = new byte[4];
                Marshal.Copy(IntPtr.Add(pointer, 4), ipBytes, 0, ipBytes.Length);
                var physicalAddress = new byte[physicalAddressLength];
                Marshal.Copy(IntPtr.Add(pointer, 40), physicalAddress, 0, physicalAddress.Length);
                var mac = MacAddress.Normalize(Convert.ToHexString(physicalAddress));
                if (mac is null || !MacAddress.IsUnicast(mac))
                {
                    continue;
                }

                var stateValue = Marshal.ReadInt32(pointer, 76);
                var reachability = Enum.IsDefined(typeof(NeighborReachability), stateValue)
                    ? (NeighborReachability)stateValue
                    : NeighborReachability.Unknown;
                rows.Add(new NeighborEntry(
                    Marshal.ReadInt32(pointer, 28),
                    new IPAddress(ipBytes),
                    mac,
                    0,
                    reachability));
            }

            return new(rows, true);
        }
        finally
        {
            FreeMibTable(table);
        }
    }

    private static NeighborTableReadResult ReadLegacyTable()
    {

        var size = 0;
        var first = GetIpNetTable(IntPtr.Zero, ref size, false);
        if (first != ErrorInsufficientBuffer || size <= 0)
        {
            return new([], false, $"错误码 {first}");
        }

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var result = GetIpNetTable(buffer, ref size, false);
            if (result != 0)
            {
                return new([], false, $"错误码 {result}");
            }

            var count = Marshal.ReadInt32(buffer);
            var rowSize = Marshal.SizeOf<MibIpNetRow>();
            var rows = new List<NeighborEntry>(count);
            var current = IntPtr.Add(buffer, sizeof(int));

            for (var index = 0; index < count; index++)
            {
                var row = Marshal.PtrToStructure<MibIpNetRow>(current);
                current = IntPtr.Add(current, rowSize);
                if (row.PhysicalAddressLength is <= 0 or > 8)
                {
                    continue;
                }

                var mac = MacAddress.Normalize(Convert.ToHexString(row.PhysicalAddress.AsSpan(0, row.PhysicalAddressLength)));
                if (mac is null || !MacAddress.IsUnicast(mac))
                {
                    continue;
                }

                rows.Add(new NeighborEntry(row.InterfaceIndex, new IPAddress(row.Address), mac, row.Type));
            }

            return new(rows, true);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static string? GetMacAddress(IPAddress address, int interfaceIndex) =>
        ReadTable().Entries.FirstOrDefault(entry => entry.InterfaceIndex == interfaceIndex && entry.IpAddress.Equals(address))?.MacAddress;

    public static bool TryResolve(IPAddress destination, IPAddress source, out string? macAddress)
    {
        macAddress = null;
        if (!OperatingSystem.IsWindows() ||
            destination.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            source.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        var physicalAddress = new byte[32];
        uint physicalAddressLength = (uint)physicalAddress.Length;
        var result = SendARP(
            BitConverter.ToUInt32(destination.GetAddressBytes(), 0),
            BitConverter.ToUInt32(source.GetAddressBytes(), 0),
            physicalAddress,
            ref physicalAddressLength);
        if (result != 0 || physicalAddressLength is 0 or > 32)
        {
            return false;
        }

        macAddress = MacAddress.Normalize(Convert.ToHexString(
            physicalAddress.AsSpan(0, (int)physicalAddressLength)));
        return MacAddress.IsUnicast(macAddress);
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    [DllImport("iphlpapi.dll")]
    private static extern int GetIpNetTable2(ushort addressFamily, out IntPtr table);

    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(IntPtr memory);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(
        uint destinationIp,
        uint sourceIp,
        [Out] byte[] physicalAddress,
        ref uint physicalAddressLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpNetRow
    {
        public int InterfaceIndex;
        public int PhysicalAddressLength;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] PhysicalAddress;

        public uint Address;
        public int Type;
    }
}

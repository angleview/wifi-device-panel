using System.Runtime.InteropServices;
using System.Text;

namespace WifiDevicePanel.Core.Networking;

internal static class NativeWifi
{
    private const uint ClientVersion = 2;
    private const int CurrentConnectionOpcode = 7;

    public sealed record ConnectionInfo(string Ssid, string? Bssid);

    public static IReadOnlyDictionary<string, ConnectionInfo> GetConnectedNetworks()
    {
        var result = new Dictionary<string, ConnectionInfo>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows() || WlanOpenHandle(ClientVersion, IntPtr.Zero, out _, out var handle) != 0)
        {
            return result;
        }

        try
        {
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out var listPointer) != 0)
            {
                return result;
            }

            try
            {
                var count = Marshal.ReadInt32(listPointer);
                var offset = 8;
                var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
                for (var index = 0; index < count; index++)
                {
                    var itemPointer = IntPtr.Add(listPointer, offset + index * itemSize);
                    var item = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPointer);
                    if (item.State != WlanInterfaceState.Connected)
                    {
                        continue;
                    }

                    var dataSize = 0;
                    var opcode = WlanOpcodeValueType.QueryOnly;
                    if (WlanQueryInterface(handle, ref item.InterfaceGuid, CurrentConnectionOpcode, IntPtr.Zero,
                            ref dataSize, out var dataPointer, ref opcode) != 0)
                    {
                        continue;
                    }

                    try
                    {
                        var connection = Marshal.PtrToStructure<WlanConnectionAttributes>(dataPointer);
                        var ssidBytes = connection.AssociationAttributes.Dot11Ssid.Ssid;
                        var length = (int)Math.Min(connection.AssociationAttributes.Dot11Ssid.SsidLength, (uint)ssidBytes.Length);
                        var bssid = WifiDevicePanel.Core.Models.MacAddress.Normalize(
                            Convert.ToHexString(connection.AssociationAttributes.Bssid));
                        result[item.InterfaceGuid.ToString("D")] = new ConnectionInfo(
                            Encoding.UTF8.GetString(ssidBytes, 0, length),
                            bssid);
                    }
                    finally
                    {
                        WlanFreeMemory(dataPointer);
                    }
                }
            }
            finally
            {
                WlanFreeMemory(listPointer);
            }
        }
        catch (SEHException)
        {
            return result;
        }
        finally
        {
            WlanCloseHandle(handle, IntPtr.Zero);
        }

        return result;
    }

    [DllImport("wlanapi.dll")]
    private static extern int WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);

    [DllImport("wlanapi.dll")]
    private static extern int WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);

    [DllImport("wlanapi.dll")]
    private static extern int WlanEnumInterfaces(IntPtr clientHandle, IntPtr reserved, out IntPtr interfaceList);

    [DllImport("wlanapi.dll")]
    private static extern int WlanQueryInterface(IntPtr clientHandle, ref Guid interfaceGuid, int opcode, IntPtr reserved,
        ref int dataSize, out IntPtr data, ref WlanOpcodeValueType opcodeValueType);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr memory);

    private enum WlanInterfaceState
    {
        NotReady,
        Connected,
        AdHocNetworkFormed,
        Disconnecting,
        Disconnected,
        Associating,
        Discovering,
        Authenticating
    }

    private enum WlanOpcodeValueType
    {
        QueryOnly = 0
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanInterfaceInfo
    {
        public Guid InterfaceGuid;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;

        public WlanInterfaceState State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Dot11Ssid
    {
        public uint SsidLength;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] Ssid;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanAssociationAttributes
    {
        public Dot11Ssid Dot11Ssid;
        public int BssType;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] Bssid;

        public int PhyType;
        public uint PhyIndex;
        public uint SignalQuality;
        public uint RxRate;
        public uint TxRate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanSecurityAttributes
    {
        [MarshalAs(UnmanagedType.Bool)] public bool SecurityEnabled;
        [MarshalAs(UnmanagedType.Bool)] public bool OneXEnabled;
        public int AuthAlgorithm;
        public int CipherAlgorithm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanConnectionAttributes
    {
        public WlanInterfaceState State;
        public int ConnectionMode;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string ProfileName;

        public WlanAssociationAttributes AssociationAttributes;
        public WlanSecurityAttributes SecurityAttributes;
    }
}

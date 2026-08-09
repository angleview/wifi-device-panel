namespace WifiDevicePanel.Core.Models;

public sealed record DeviceReference(
    string NetworkId,
    string DeviceKey,
    string? MacAddress,
    string? IpAddress)
{
    public static DeviceReference Create(string networkId, DeviceRecord record) => new(
        networkId,
        record.Key,
        global::WifiDevicePanel.Core.Models.MacAddress.Normalize(record.MacAddress),
        record.IpAddress);

    public bool Matches(string networkId, DeviceRecord record)
    {
        if (!string.Equals(NetworkId, networkId, StringComparison.Ordinal))
        {
            return false;
        }

        if (string.Equals(DeviceKey, record.Key, StringComparison.Ordinal))
        {
            return true;
        }

        var candidateMac = global::WifiDevicePanel.Core.Models.MacAddress.Normalize(record.MacAddress);
        if (MacAddress is not null)
        {
            return candidateMac is not null &&
                   string.Equals(MacAddress, candidateMac, StringComparison.OrdinalIgnoreCase);
        }

        return !string.IsNullOrWhiteSpace(IpAddress) &&
               string.Equals(IpAddress, record.IpAddress, StringComparison.OrdinalIgnoreCase);
    }

    public DeviceRecord? Resolve(string networkId, IEnumerable<DeviceRecord> records) =>
        records.FirstOrDefault(record => Matches(networkId, record));

    public DeviceReference Refresh(string networkId, DeviceRecord record) => Create(networkId, record);
}

using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Networking;

namespace WifiDevicePanel.Core.Devices;

public sealed class NetworkHistoryCatalog
{
    public NetworkHistoryRecord? FindExisting(
        IReadOnlyCollection<NetworkHistoryRecord> history,
        NetworkTarget target,
        IReadOnlyCollection<DeviceObservation> observations,
        string? preferredRecordId = null)
    {
        var cidr = new Ipv4Range(target.LocalAddress, target.PrefixLength).Cidr;
        var gateway = target.Gateway.ToString();
        var gatewayMacAddress = GatewayMacAddress(target, observations);
        var bssid = MacAddress.Normalize(target.Bssid);

        var preferred = history.FirstOrDefault(item =>
            string.Equals(item.Id, preferredRecordId, StringComparison.Ordinal) &&
            !HasIdentityConflict(item, target.Ssid, bssid, gatewayMacAddress));
        if (preferred is not null)
        {
            return preferred;
        }

        if (gatewayMacAddress is not null)
        {
            var gatewayMatch = history
                .Where(item =>
                    string.Equals(MacAddress.Normalize(item.GatewayMacAddress), gatewayMacAddress,
                        StringComparison.OrdinalIgnoreCase) &&
                    !HasIdentityConflict(item, target.Ssid, bssid, gatewayMacAddress))
                .OrderByDescending(item => item.LastSeenAt)
                .FirstOrDefault();
            if (gatewayMatch is not null)
            {
                return gatewayMatch;
            }
        }

        if (bssid is not null)
        {
            var bssidMatch = history
                .Where(item =>
                    string.Equals(MacAddress.Normalize(item.Bssid), bssid, StringComparison.OrdinalIgnoreCase) &&
                    !HasIdentityConflict(item, target.Ssid, bssid, gatewayMacAddress))
                .OrderByDescending(item => item.LastSeenAt)
                .FirstOrDefault();
            if (bssidMatch is not null)
            {
                return bssidMatch;
            }
        }

        return history
            .Where(item =>
                string.Equals(item.Cidr, cidr, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(item.Gateway, gateway, StringComparison.OrdinalIgnoreCase) &&
                SsidMatchesExactly(item.Ssid, target.Ssid) &&
                !HasIdentityConflict(item, target.Ssid, bssid, gatewayMacAddress))
            .OrderByDescending(item => item.LastSeenAt)
            .FirstOrDefault();
    }

    public bool HasStableIdentity(
        NetworkTarget target,
        IReadOnlyCollection<DeviceObservation> observations) =>
        GatewayMacAddress(target, observations) is not null ||
        MacAddress.Normalize(target.Bssid) is not null ||
        !IsUnavailableSsid(target.Ssid);

    public NetworkHistoryRecord Observe(
        IList<NetworkHistoryRecord> history,
        NetworkTarget target,
        IReadOnlyCollection<DeviceObservation> observations,
        DateTimeOffset observedAt,
        string? preferredRecordId = null)
    {
        var cidr = new Ipv4Range(target.LocalAddress, target.PrefixLength).Cidr;
        var gateway = target.Gateway.ToString();
        var gatewayMacAddress = GatewayMacAddress(target, observations);
        var record = FindExisting(history.ToList(), target, observations, preferredRecordId);

        if (record is null)
        {
            record = new NetworkHistoryRecord
            {
                InterfaceId = target.InterfaceId,
                Ssid = target.Ssid,
                Cidr = cidr,
                Gateway = gateway,
                Bssid = MacAddress.Normalize(target.Bssid),
                GatewayMacAddress = gatewayMacAddress,
                FirstSeenAt = observedAt,
                LastSeenAt = observedAt
            };
            history.Add(record);
        }
        else
        {
            record.InterfaceId = target.InterfaceId;
            if (!IsUnavailableSsid(target.Ssid) || IsUnavailableSsid(record.Ssid))
            {
                record.Ssid = target.Ssid;
            }

            record.Cidr = cidr;
            record.Gateway = gateway;
            record.Bssid ??= MacAddress.Normalize(target.Bssid);
            record.GatewayMacAddress ??= gatewayMacAddress;
            record.FirstSeenAt = record.FirstSeenAt == default || record.FirstSeenAt > observedAt
                ? observedAt
                : record.FirstSeenAt;
            record.LastSeenAt = record.LastSeenAt > observedAt ? record.LastSeenAt : observedAt;
        }

        MergeDuplicateRecords(history, record);
        return record;
    }

    public static void MarkDevicesUnknown(NetworkHistoryRecord? record)
    {
        if (record is null)
        {
            return;
        }

        foreach (var device in record.Devices)
        {
            device.Status = DeviceStatus.Unknown;
        }
    }

    private static string? GatewayMacAddress(
        NetworkTarget target,
        IEnumerable<DeviceObservation> observations) =>
        observations
            .Where(item =>
                string.Equals(item.IpAddress, target.Gateway.ToString(), StringComparison.OrdinalIgnoreCase) &&
                item.Presence is PresenceEvidence.ConfirmedOnline or PresenceEvidence.IdentityOnly)
            .Select(item => MacAddress.Normalize(item.MacAddress))
            .FirstOrDefault(item => item is not null) ??
        MacAddress.Normalize(target.GatewayMacAddress);

    private static void MergeDuplicateRecords(IList<NetworkHistoryRecord> history, NetworkHistoryRecord canonical)
    {
        var gatewayMacAddress = MacAddress.Normalize(canonical.GatewayMacAddress);
        if (gatewayMacAddress is null)
        {
            return;
        }

        var duplicates = history
            .Where(item => !ReferenceEquals(item, canonical) &&
                           string.Equals(MacAddress.Normalize(item.GatewayMacAddress), gatewayMacAddress,
                               StringComparison.OrdinalIgnoreCase) &&
                           SsidsCanBeDeduplicated(item.Ssid, canonical.Ssid) &&
                           RouterProfilesAreCompatible(item.RouterProfile, canonical.RouterProfile))
            .ToList();
        foreach (var duplicate in duplicates)
        {
            MergeRecord(canonical, duplicate);
            history.Remove(duplicate);
        }
    }

    private static void MergeRecord(NetworkHistoryRecord canonical, NetworkHistoryRecord duplicate)
    {
        if (IsUnavailableSsid(canonical.Ssid) && !IsUnavailableSsid(duplicate.Ssid))
        {
            canonical.Ssid = duplicate.Ssid;
        }

        canonical.InterfaceId ??= duplicate.InterfaceId;
        canonical.Bssid ??= duplicate.Bssid;
        canonical.GatewayMacAddress ??= duplicate.GatewayMacAddress;
        canonical.CustomName ??= duplicate.CustomName;
        canonical.RouterProfile ??= duplicate.RouterProfile;
        canonical.FirstSeenAt = Earliest(canonical.FirstSeenAt, duplicate.FirstSeenAt);
        canonical.LastSeenAt = Latest(canonical.LastSeenAt, duplicate.LastSeenAt);

        foreach (var duplicateDevice in duplicate.Devices)
        {
            var duplicateMac = MacAddress.Normalize(duplicateDevice.MacAddress);
            var existing = canonical.Devices.FirstOrDefault(item =>
                duplicateMac is not null &&
                string.Equals(MacAddress.Normalize(item.MacAddress), duplicateMac, StringComparison.OrdinalIgnoreCase));
            existing ??= canonical.Devices.FirstOrDefault(item =>
                duplicateMac is null &&
                MacAddress.Normalize(item.MacAddress) is null &&
                !string.IsNullOrWhiteSpace(duplicateDevice.Key) &&
                string.Equals(item.Key, duplicateDevice.Key, StringComparison.Ordinal));
            if (existing is null)
            {
                canonical.Devices.Add(duplicateDevice.Copy());
                continue;
            }

            MergeDevice(existing, duplicateDevice);
        }
    }

    private static void MergeDevice(DeviceRecord canonical, DeviceRecord duplicate)
    {
        var duplicateIsNewer = duplicate.LastSeenAt > canonical.LastSeenAt;
        canonical.Nickname = FirstNonEmpty(canonical.Nickname, duplicate.Nickname);
        canonical.HostName = PreferredValue(canonical.HostName, duplicate.HostName, duplicateIsNewer);
        canonical.Vendor = PreferredValue(canonical.Vendor, duplicate.Vendor, duplicateIsNewer);
        canonical.IpAddress = PreferredValue(canonical.IpAddress, duplicate.IpAddress, duplicateIsNewer);
        canonical.MacAddress = PreferredValue(canonical.MacAddress, duplicate.MacAddress, duplicateIsNewer);
        if (canonical.ConnectionKind == ConnectionKind.Unknown ||
            (duplicateIsNewer && duplicate.ConnectionKind != ConnectionKind.Unknown))
        {
            canonical.ConnectionKind = duplicate.ConnectionKind;
        }

        if (duplicateIsNewer)
        {
            canonical.Status = duplicate.Status;
            canonical.ConsecutiveMissedScans = duplicate.ConsecutiveMissedScans;
        }

        canonical.Sources = canonical.Sources.Concat(duplicate.Sources).Distinct().ToList();
        canonical.Services = canonical.Services.Concat(duplicate.Services)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(item => item, StringComparer.OrdinalIgnoreCase)
            .ToList();
        canonical.FirstSeenAt = Earliest(canonical.FirstSeenAt, duplicate.FirstSeenAt);
        canonical.LastSeenAt = Latest(canonical.LastSeenAt, duplicate.LastSeenAt);
        if (duplicate.LastConfirmedAt > canonical.LastConfirmedAt)
        {
            canonical.LastConfirmedAt = duplicate.LastConfirmedAt;
            canonical.LastConfirmedSource = duplicate.LastConfirmedSource;
        }
    }

    private static bool RouterProfilesAreCompatible(RouterProfile? first, RouterProfile? second) =>
        first is null ||
        second is null ||
        string.Equals(first.ProfileId, second.ProfileId, StringComparison.Ordinal);

    private static bool SsidsAreCompatible(string first, string second) =>
        IsUnavailableSsid(first) ||
        IsUnavailableSsid(second) ||
        string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    private static bool SsidsCanBeDeduplicated(string first, string second) =>
        IsUnavailableSsid(first) && IsUnavailableSsid(second) ||
        SsidMatchesExactly(first, second);

    private static bool SsidMatchesExactly(string existing, string candidate) =>
        !IsUnavailableSsid(existing) &&
        !IsUnavailableSsid(candidate) &&
        string.Equals(existing, candidate, StringComparison.OrdinalIgnoreCase);

    private static bool HasIdentityConflict(
        NetworkHistoryRecord record,
        string ssid,
        string? bssid,
        string? gatewayMacAddress)
    {
        if (!SsidsAreCompatible(record.Ssid, ssid))
        {
            return true;
        }

        var normalizedGateway = MacAddress.Normalize(gatewayMacAddress);
        var existingGateway = MacAddress.Normalize(record.GatewayMacAddress);
        if (normalizedGateway is not null && existingGateway is not null)
        {
            return !string.Equals(normalizedGateway, existingGateway, StringComparison.OrdinalIgnoreCase);
        }

        var normalizedBssid = MacAddress.Normalize(bssid);
        var existingBssid = MacAddress.Normalize(record.Bssid);
        return normalizedBssid is not null &&
               existingBssid is not null &&
               !string.Equals(normalizedBssid, existingBssid, StringComparison.OrdinalIgnoreCase);
    }

    private static string? FirstNonEmpty(params string?[] values) =>
        values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    private static string? PreferredValue(string? current, string? candidate, bool candidateIsNewer) =>
        candidateIsNewer && !string.IsNullOrWhiteSpace(candidate)
            ? candidate
            : FirstNonEmpty(current, candidate);

    private static DateTimeOffset Earliest(DateTimeOffset first, DateTimeOffset second)
    {
        if (first == default)
        {
            return second;
        }

        return second == default || first <= second ? first : second;
    }

    private static DateTimeOffset Latest(DateTimeOffset first, DateTimeOffset second) =>
        first >= second ? first : second;

    private static bool IsUnavailableSsid(string? value) => NetworkDisplayName.IsUnavailableSsid(value);
}

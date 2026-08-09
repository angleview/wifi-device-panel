using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Devices;

public sealed class DeviceMerger
{
    private readonly VendorLookup _vendorLookup;

    public DeviceMerger(VendorLookup vendorLookup)
    {
        _vendorLookup = vendorLookup;
    }

    public IReadOnlyList<DeviceRecord> Merge(
        IReadOnlyCollection<DeviceRecord> history,
        IReadOnlyCollection<DeviceObservation> observations,
        ScanCoverage coverage,
        DateTimeOffset scanTime,
        bool servicesEvaluated = false)
    {
        var records = history.Select(item => item.Copy()).ToList();
        var currentIpToMac = observations
            .Select(item => new
            {
                item.IpAddress,
                Mac = MacAddress.Normalize(item.MacAddress)
            })
            .Where(item => !string.IsNullOrWhiteSpace(item.IpAddress) && item.Mac is not null)
            .GroupBy(item => item.IpAddress!, StringComparer.OrdinalIgnoreCase)
            .Select(group => new
            {
                Ip = group.Key,
                Macs = group.Select(item => item.Mac!).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            })
            .Where(item => item.Macs.Count == 1)
            .ToDictionary(item => item.Ip, item => item.Macs[0], StringComparer.OrdinalIgnoreCase);
        foreach (var record in records)
        {
            record.HostName = NormalizeHostName(record.HostName);
            record.Status = DeviceStatus.Unknown;
            if (coverage.Covers(record.LastConfirmedSource))
            {
                record.ConsecutiveMissedScans++;
                if (record.ConsecutiveMissedScans >= 2)
                {
                    record.Status = DeviceStatus.Offline;
                }
            }

            if (servicesEvaluated)
            {
                record.Services.Clear();
            }
        }

        var confirmedSources = new Dictionary<DeviceRecord, ObservationSource>();

        foreach (var observation in observations.OrderBy(item => SourcePriority(item.Source)))
        {
            var normalizedMac = MacAddress.Normalize(observation.MacAddress);
            if (normalizedMac is null &&
                !string.IsNullOrWhiteSpace(observation.IpAddress) &&
                currentIpToMac.TryGetValue(observation.IpAddress, out var sameScanMac))
            {
                normalizedMac = sameScanMac;
            }

            var record = FindRecord(records, normalizedMac, observation.IpAddress);
            if (record is null)
            {
                record = new DeviceRecord
                {
                    Key = normalizedMac is not null
                        ? $"mac:{normalizedMac}"
                        : $"ip:{observation.IpAddress ?? Guid.NewGuid().ToString("N")}",
                    FirstSeenAt = observation.ObservedAt,
                    LastSeenAt = observation.ObservedAt,
                    Status = DeviceStatus.Unknown
                };
                records.Add(record);
            }

            if (normalizedMac is not null && record.MacAddress is null)
            {
                record.MacAddress = normalizedMac;
                record.Key = $"mac:{normalizedMac}";
            }

            record.IpAddress = Prefer(observation.IpAddress, record.IpAddress);
            record.HostName = Prefer(NormalizeHostName(observation.HostName), record.HostName);
            record.Vendor = Prefer(observation.Vendor, record.Vendor) ?? _vendorLookup.Find(record.MacAddress);
            if (observation.ConnectionKind != ConnectionKind.Unknown)
            {
                record.ConnectionKind = observation.ConnectionKind;
            }

            record.FirstSeenAt = record.FirstSeenAt == default
                ? observation.ObservedAt
                : DateTimeOffset.Compare(record.FirstSeenAt, observation.ObservedAt) <= 0
                    ? record.FirstSeenAt
                    : observation.ObservedAt;
            record.LastSeenAt = DateTimeOffset.Compare(record.LastSeenAt, observation.ObservedAt) >= 0
                ? record.LastSeenAt
                : observation.ObservedAt;
            switch (observation.Presence)
            {
                case PresenceEvidence.ConfirmedOnline:
                    record.Status = DeviceStatus.Online;
                    record.ConsecutiveMissedScans = 0;
                    record.LastConfirmedAt = record.LastConfirmedAt is null || record.LastConfirmedAt < observation.ObservedAt
                        ? observation.ObservedAt
                        : record.LastConfirmedAt;
                    if (!confirmedSources.TryGetValue(record, out var currentSource) ||
                        SourcePriority(observation.Source) < SourcePriority(currentSource))
                    {
                        confirmedSources[record] = observation.Source;
                        record.LastConfirmedSource = observation.Source;
                    }

                    break;
                case PresenceEvidence.ConfirmedOffline:
                    if (record.Status != DeviceStatus.Online)
                    {
                        record.Status = DeviceStatus.Offline;
                        record.ConsecutiveMissedScans = Math.Max(2, record.ConsecutiveMissedScans);
                    }

                    break;
                case PresenceEvidence.Weak:
                    // Cached or proxy-generated evidence may enrich identity, but it must not
                    // erase missed confirmations or revive an established offline record.
                    break;
                case PresenceEvidence.IdentityOnly:
                    break;
            }

            if (!record.Sources.Contains(observation.Source))
            {
                record.Sources.Add(observation.Source);
            }

            foreach (var service in observation.Services.Where(item => !string.IsNullOrWhiteSpace(item)))
            {
                if (!record.Services.Contains(service, StringComparer.OrdinalIgnoreCase))
                {
                    record.Services.Add(service);
                }
            }
        }

        CoalesceDuplicateMacs(records);
        return records
            .OrderBy(item => item.Status switch
            {
                DeviceStatus.Online => 0,
                DeviceStatus.Unknown => 1,
                _ => 2
            })
            .ThenByDescending(item => item.LastSeenAt)
            .ThenBy(item => item.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    private static DeviceRecord? FindRecord(List<DeviceRecord> records, string? macAddress, string? ipAddress)
    {
        if (macAddress is not null)
        {
            var byMac = records.FirstOrDefault(item =>
                string.Equals(MacAddress.Normalize(item.MacAddress), macAddress, StringComparison.OrdinalIgnoreCase));
            if (byMac is not null)
            {
                return byMac;
            }
        }

        if (string.IsNullOrWhiteSpace(ipAddress))
        {
            return null;
        }

        return records.FirstOrDefault(item =>
            string.Equals(item.IpAddress, ipAddress, StringComparison.OrdinalIgnoreCase) &&
            (macAddress is not null
                ? item.MacAddress is null ||
                  string.Equals(MacAddress.Normalize(item.MacAddress), macAddress, StringComparison.OrdinalIgnoreCase)
                : MacAddress.Normalize(item.MacAddress) is null));
    }

    private static void CoalesceDuplicateMacs(List<DeviceRecord> records)
    {
        foreach (var group in records
                     .Where(item => MacAddress.Normalize(item.MacAddress) is not null)
                     .GroupBy(item => MacAddress.Normalize(item.MacAddress)!, StringComparer.OrdinalIgnoreCase)
                     .Where(group => group.Count() > 1)
                     .ToList())
        {
            var primary = group.OrderByDescending(item => item.LastSeenAt).First();
            foreach (var duplicate in group.Where(item => !ReferenceEquals(item, primary)).ToList())
            {
                primary.Nickname ??= duplicate.Nickname;
                primary.HostName ??= duplicate.HostName;
                primary.Vendor ??= duplicate.Vendor;
                primary.FirstSeenAt = primary.FirstSeenAt <= duplicate.FirstSeenAt ? primary.FirstSeenAt : duplicate.FirstSeenAt;
                if (duplicate.LastConfirmedAt > primary.LastConfirmedAt)
                {
                    primary.LastConfirmedAt = duplicate.LastConfirmedAt;
                    primary.LastConfirmedSource = duplicate.LastConfirmedSource;
                }

                primary.ConsecutiveMissedScans = Math.Min(
                    primary.ConsecutiveMissedScans,
                    duplicate.ConsecutiveMissedScans);
                primary.Sources = primary.Sources.Union(duplicate.Sources).ToList();
                primary.Services = primary.Services.Union(duplicate.Services, StringComparer.OrdinalIgnoreCase).ToList();
                records.Remove(duplicate);
            }
        }
    }

    private static string? Prefer(string? candidate, string? existing) =>
        string.IsNullOrWhiteSpace(candidate) ? existing : candidate.Trim();

    private static string? NormalizeHostName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var name = value.Trim();
        return name.StartsWith('_') ||
               name.Contains("._tcp", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("._udp", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("UPnP/", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("Portable SDK for UPnP", StringComparison.OrdinalIgnoreCase)
            ? null
            : name;
    }

    private static int SourcePriority(ObservationSource source) => source switch
    {
        ObservationSource.Router => 0,
        ObservationSource.LocalHost => 1,
        ObservationSource.ActiveProbe => 2,
        ObservationSource.NetBios => 3,
        ObservationSource.Ssdp => 4,
        ObservationSource.Mdns => 5,
        ObservationSource.ServiceProbe => 6,
        ObservationSource.NeighborCache => 7,
        ObservationSource.ReverseDns => 8,
        _ => 9
    };
}

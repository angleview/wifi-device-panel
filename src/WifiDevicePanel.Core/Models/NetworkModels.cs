using System.Net;
using WifiDevicePanel.Core.Networking;

namespace WifiDevicePanel.Core.Models;

public enum ScanMode
{
    Quick,
    Standard,
    Deep
}

public sealed record NetworkTarget(
    string InterfaceId,
    int InterfaceIndex,
    string InterfaceName,
    string Ssid,
    string? Bssid,
    IPAddress LocalAddress,
    int PrefixLength,
    IPAddress Gateway,
    string LocalMacAddress,
    string? GatewayMacAddress = null)
{
    public string AutomaticName => NetworkDisplayName.Resolve(null, Ssid, GatewayMacAddress, Bssid, Gateway.ToString());

    public string DisplayName => $"{AutomaticName} · {LocalAddress}/{PrefixLength}";

    public Ipv4Range DefaultRange => Ipv4Range.CreateSafeDefault(LocalAddress, PrefixLength);
}

public sealed record ScanRequest(NetworkTarget Target, ScanMode Mode, Ipv4Range Range);

public enum ScanSourceStatus
{
    NotRun,
    Succeeded,
    Failed
}

public sealed record SourceExecutionResult(
    ObservationSource Source,
    ScanSourceStatus Status,
    string? Message = null);

public sealed record ScanCoverage(IReadOnlySet<ObservationSource> EvaluatedSources)
{
    public bool Covers(ObservationSource? source) =>
        source is not null && EvaluatedSources.Contains(source.Value);

    public static ScanCoverage From(IEnumerable<SourceExecutionResult> executions) =>
        new(executions
            .Where(item => item.Status == ScanSourceStatus.Succeeded)
            .Select(item => item.Source)
            .ToHashSet());
}

public sealed record ScanError(string Source, string Message);

public sealed record ScanResult(
    IReadOnlyList<DeviceObservation> Observations,
    IReadOnlyList<ScanError> Errors,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    IReadOnlyList<SourceExecutionResult> SourceExecutions,
    string RouterStatus)
{
    public TimeSpan Duration => CompletedAt - StartedAt;
    public bool LocalScanSucceeded => SourceExecutions.Any(item =>
        item.Source != ObservationSource.Router && item.Status == ScanSourceStatus.Succeeded);
    public bool RouterSucceeded => SourceExecutions.Any(item =>
        item.Source == ObservationSource.Router && item.Status == ScanSourceStatus.Succeeded);
}

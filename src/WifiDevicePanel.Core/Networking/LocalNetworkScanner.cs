using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Networking;

public sealed record LocalScanOutcome(
    IReadOnlyList<DeviceObservation> Observations,
    IReadOnlyList<ScanError> Errors,
    IReadOnlyList<SourceExecutionResult> SourceExecutions);

public interface ILocalNetworkScanner
{
    Task<LocalScanOutcome> ScanAsync(ScanRequest request, CancellationToken cancellationToken);
}

public sealed class LocalNetworkScanner : ILocalNetworkScanner
{
    private readonly ServiceDiscovery _serviceDiscovery;
    private readonly INeighborService _neighborService;

    public LocalNetworkScanner(
        ServiceDiscovery? serviceDiscovery = null,
        INeighborService? neighborService = null)
    {
        _serviceDiscovery = serviceDiscovery ?? new ServiceDiscovery();
        _neighborService = neighborService ?? new WindowsNeighborService();
    }

    public async Task<LocalScanOutcome> ScanAsync(ScanRequest request, CancellationToken cancellationToken)
    {
        var observations = new ConcurrentBag<DeviceObservation>();
        var errors = new ConcurrentBag<ScanError>();
        var executions = new ConcurrentDictionary<ObservationSource, SourceExecutionResult>();
        var observedAt = DateTimeOffset.Now;

        observations.Add(new DeviceObservation(
            request.Target.LocalAddress.ToString(),
            request.Target.LocalMacAddress,
            Environment.MachineName,
            null,
            ConnectionKind.Wireless,
            ObservationSource.LocalHost,
            [],
            observedAt,
            PresenceEvidence.ConfirmedOnline));
        Mark(executions, ObservationSource.LocalHost, ScanSourceStatus.Succeeded);

        AddNeighborObservations(request, observations, errors, executions, observedAt);

        if (request.Mode is ScanMode.Standard or ScanMode.Deep)
        {
            try
            {
                var pingResponders = await ProbeRangeAsync(request, cancellationToken).ConfigureAwait(false);
                Mark(executions, ObservationSource.ActiveProbe, ScanSourceStatus.Succeeded);
                AddNeighborObservations(request, observations, errors, executions, DateTimeOffset.Now);
                await AddConfirmedActiveProbeObservationsAsync(
                    request, pingResponders, observations, DateTimeOffset.Now, cancellationToken).ConfigureAwait(false);

                var addresses = observations
                    .Select(item => item.IpAddress)
                    .Where(item => IPAddress.TryParse(item, out _))
                    .Select(item => IPAddress.Parse(item!))
                    .Distinct()
                    .ToList();
                var linkLayerAddresses = observations
                    .Where(item => item.Presence == PresenceEvidence.ConfirmedOnline &&
                                   MacAddress.Normalize(item.MacAddress) is not null)
                    .Select(item => item.IpAddress)
                    .Where(item => IPAddress.TryParse(item, out _))
                    .Select(item => IPAddress.Parse(item!))
                    .ToHashSet();
                await ResolveHostNamesAsync(addresses, observations, cancellationToken).ConfigureAwait(false);
                Mark(executions, ObservationSource.ReverseDns, ScanSourceStatus.Succeeded);

                if (request.Mode == ScanMode.Deep)
                {
                    var discovery = await _serviceDiscovery
                        .DiscoverAsync(request.Target, request.Range, addresses, linkLayerAddresses, cancellationToken)
                        .ConfigureAwait(false);
                    foreach (var observation in discovery.Observations)
                    {
                        observations.Add(observation);
                    }

                    foreach (var error in discovery.Errors)
                    {
                        errors.Add(error);
                    }

                    foreach (var execution in discovery.SourceExecutions)
                    {
                        Mark(executions, execution.Source, execution.Status, execution.Message);
                    }

                    // Broadcast replies can wake sleeping devices and refresh Windows NUD state.
                    AddNeighborObservations(request, observations, errors, executions, DateTimeOffset.Now);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception) when (exception is NetworkInformationException or SocketException)
            {
                errors.Add(new ScanError("本机扫描", exception.Message));
                foreach (var source in PlannedSources(request.Mode))
                {
                    executions.TryAdd(source, new SourceExecutionResult(source, ScanSourceStatus.Failed, exception.Message));
                }
            }
        }

        return new LocalScanOutcome(observations.ToList(), errors.ToList(), executions.Values.ToList());
    }

    private void AddNeighborObservations(
        ScanRequest request,
        ConcurrentBag<DeviceObservation> observations,
        ConcurrentBag<ScanError> errors,
        ConcurrentDictionary<ObservationSource, SourceExecutionResult> executions,
        DateTimeOffset observedAt)
    {
        var result = _neighborService.ReadTable();
        if (!result.Succeeded)
        {
            var message = result.Error ?? "读取 Windows 邻居表失败。";
            errors.Add(new ScanError("Windows 邻居表", message));
            Mark(executions, ObservationSource.NeighborCache, ScanSourceStatus.Failed, message);
            return;
        }

        Mark(executions, ObservationSource.NeighborCache, ScanSourceStatus.Succeeded);
        foreach (var neighbor in result.Entries)
        {
            if (neighbor.InterfaceIndex != request.Target.InterfaceIndex || !request.Range.Contains(neighbor.IpAddress))
            {
                continue;
            }

            observations.Add(new DeviceObservation(
                neighbor.IpAddress.ToString(),
                neighbor.MacAddress,
                null,
                null,
                ConnectionKind.Unknown,
                ObservationSource.NeighborCache,
                [],
                observedAt,
                neighbor.IsReachable ? PresenceEvidence.ConfirmedOnline : PresenceEvidence.Weak));
        }
    }

    private async Task AddConfirmedActiveProbeObservationsAsync(
        ScanRequest request,
        IReadOnlySet<IPAddress> pingResponders,
        ConcurrentBag<DeviceObservation> observations,
        DateTimeOffset observedAt,
        CancellationToken cancellationToken)
    {
        var table = _neighborService.ReadTable();
        if (!table.Succeeded)
        {
            return;
        }

        var candidates = table.Entries
            .Where(neighbor => neighbor.InterfaceIndex == request.Target.InterfaceIndex &&
                               request.Range.Contains(neighbor.IpAddress) &&
                               pingResponders.Contains(neighbor.IpAddress))
            .ToList();
        var options = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = 32
        };
        await Parallel.ForEachAsync(candidates, options, (neighbor, token) =>
        {
            token.ThrowIfCancellationRequested();
            if (!_neighborService.TryResolve(
                    neighbor.IpAddress,
                    request.Target.LocalAddress,
                    out var resolvedMacAddress) ||
                !string.Equals(
                    MacAddress.Normalize(neighbor.MacAddress),
                    resolvedMacAddress,
                    StringComparison.OrdinalIgnoreCase))
            {
                return ValueTask.CompletedTask;
            }

            observations.Add(new DeviceObservation(
                neighbor.IpAddress.ToString(),
                resolvedMacAddress,
                null,
                null,
                ConnectionKind.Unknown,
                ObservationSource.ActiveProbe,
                [],
                observedAt,
                PresenceEvidence.ConfirmedOnline));
            return ValueTask.CompletedTask;
        }).ConfigureAwait(false);
    }

    private static IEnumerable<ObservationSource> PlannedSources(ScanMode mode)
    {
        yield return ObservationSource.ActiveProbe;
        yield return ObservationSource.ReverseDns;
        if (mode != ScanMode.Deep)
        {
            yield break;
        }

        yield return ObservationSource.Mdns;
        yield return ObservationSource.Ssdp;
        yield return ObservationSource.NetBios;
        yield return ObservationSource.ServiceProbe;
    }

    private static void Mark(
        ConcurrentDictionary<ObservationSource, SourceExecutionResult> executions,
        ObservationSource source,
        ScanSourceStatus status,
        string? message = null)
    {
        executions.AddOrUpdate(
            source,
            _ => new SourceExecutionResult(source, status, message),
            (_, current) => current.Status == ScanSourceStatus.Succeeded
                ? current
                : new SourceExecutionResult(source, status, message));
    }

    private static async Task<IReadOnlySet<IPAddress>> ProbeRangeAsync(
        ScanRequest request,
        CancellationToken cancellationToken)
    {
        var responders = new ConcurrentDictionary<IPAddress, byte>();
        var options = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = 64
        };

        await Parallel.ForEachAsync(request.Range.GetHostAddresses(), options, async (address, token) =>
        {
            try
            {
                using var ping = new Ping();
                var reply = await ping.SendPingAsync(address, 650).WaitAsync(token).ConfigureAwait(false);
                if (reply.Status == IPStatus.Success)
                {
                    responders.TryAdd(address, 0);
                }
            }
            catch (Exception exception) when (exception is PingException or TimeoutException)
            {
                // A failed ICMP reply is expected. Windows still performs ARP resolution first.
            }
        }).ConfigureAwait(false);
        return responders.Keys.ToHashSet();
    }

    private static async Task ResolveHostNamesAsync(
        IReadOnlyCollection<IPAddress> addresses,
        ConcurrentBag<DeviceObservation> observations,
        CancellationToken cancellationToken)
    {
        var options = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = 24
        };

        await Parallel.ForEachAsync(addresses, options, async (address, token) =>
        {
            try
            {
                var entry = await Dns.GetHostEntryAsync(address)
                    .WaitAsync(TimeSpan.FromMilliseconds(900), token)
                    .ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != address.ToString())
                {
                    observations.Add(new DeviceObservation(
                        address.ToString(), null, entry.HostName, null, ConnectionKind.Unknown,
                        ObservationSource.ReverseDns, [], DateTimeOffset.Now, PresenceEvidence.IdentityOnly));
                }
            }
            catch (Exception exception) when (exception is SocketException or TimeoutException)
            {
                // Reverse DNS is optional evidence.
            }
        }).ConfigureAwait(false);
    }
}

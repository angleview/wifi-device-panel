using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Networking;

public sealed record ServiceDiscoveryOutcome(
    IReadOnlyList<DeviceObservation> Observations,
    IReadOnlyList<ScanError> Errors,
    IReadOnlyList<SourceExecutionResult> SourceExecutions);

public sealed partial class ServiceDiscovery
{
    private static readonly IReadOnlyDictionary<int, string> ServicePorts = new Dictionary<int, string>
    {
        [22] = "SSH",
        [53] = "DNS",
        [80] = "HTTP",
        [443] = "HTTPS",
        [445] = "SMB",
        [554] = "RTSP",
        [8008] = "Google Cast",
        [9100] = "打印服务"
    };

    public async Task<ServiceDiscoveryOutcome> DiscoverAsync(
        NetworkTarget target,
        Ipv4Range scanRange,
        IReadOnlyCollection<IPAddress> knownAddresses,
        IReadOnlySet<IPAddress> linkLayerAddresses,
        CancellationToken cancellationToken)
    {
        var observations = new ConcurrentBag<DeviceObservation>();
        var errors = new ConcurrentBag<ScanError>();
        var executions = new ConcurrentBag<SourceExecutionResult>();

        var broadcastTasks = new[]
        {
            DiscoverSsdpAsync(target, scanRange, observations, errors, executions, cancellationToken),
            DiscoverMdnsAsync(target, scanRange, observations, errors, executions, cancellationToken)
        };

        var perHostOptions = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = 32
        };
        var hostTask = Parallel.ForEachAsync(knownAddresses, perHostOptions, async (address, token) =>
        {
            var hasLinkLayerIdentity = linkLayerAddresses.Contains(address);
            var netBiosTask = DiscoverNetBiosNameAsync(address, observations, token);
            var portTask = ProbePortsAsync(
                address, target.LocalAddress, hasLinkLayerIdentity, observations, token);
            await Task.WhenAll(netBiosTask, portTask).ConfigureAwait(false);
        });

        await Task.WhenAll([.. broadcastTasks, hostTask]).ConfigureAwait(false);
        executions.Add(new SourceExecutionResult(ObservationSource.NetBios, ScanSourceStatus.Succeeded));
        executions.Add(new SourceExecutionResult(ObservationSource.ServiceProbe, ScanSourceStatus.Succeeded));
        return new ServiceDiscoveryOutcome(observations.ToList(), errors.ToList(), executions.ToList());
    }

    private static async Task DiscoverSsdpAsync(
        NetworkTarget target,
        Ipv4Range scanRange,
        ConcurrentBag<DeviceObservation> observations,
        ConcurrentBag<ScanError> errors,
        ConcurrentBag<SourceExecutionResult> executions,
        CancellationToken cancellationToken)
    {
        const string request = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        using var client = CreateBoundUdpClient(target.LocalAddress);
        try
        {
            await client.SendAsync(Encoding.ASCII.GetBytes(request),
                new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900), cancellationToken).ConfigureAwait(false);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(1600));
            while (!timeout.IsCancellationRequested)
            {
                UdpReceiveResult response;
                try
                {
                    response = await client.ReceiveAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                var text = Encoding.UTF8.GetString(response.Buffer);
                if (!scanRange.Contains(response.RemoteEndPoint.Address))
                {
                    continue;
                }

                var service = HeaderValue(text, "ST") ?? "SSDP";
                observations.Add(new DeviceObservation(
                    response.RemoteEndPoint.Address.ToString(), null, null, null, ConnectionKind.Unknown,
                    ObservationSource.Ssdp, [$"SSDP · {service}"], DateTimeOffset.Now,
                    PresenceEvidence.ConfirmedOnline));
            }

            executions.Add(new SourceExecutionResult(ObservationSource.Ssdp, ScanSourceStatus.Succeeded));
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            errors.Add(new ScanError("SSDP", exception.Message));
            executions.Add(new SourceExecutionResult(ObservationSource.Ssdp, ScanSourceStatus.Failed, exception.Message));
        }
    }

    private static async Task DiscoverMdnsAsync(
        NetworkTarget target,
        Ipv4Range scanRange,
        ConcurrentBag<DeviceObservation> observations,
        ConcurrentBag<ScanError> errors,
        ConcurrentBag<SourceExecutionResult> executions,
        CancellationToken cancellationToken)
    {
        using var client = CreateBoundUdpClient(target.LocalAddress);
        try
        {
            var query = BuildMdnsServiceQuery();
            await client.SendAsync(query, new IPEndPoint(IPAddress.Parse("224.0.0.251"), 5353), cancellationToken)
                .ConfigureAwait(false);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(1600));
            while (!timeout.IsCancellationRequested)
            {
                UdpReceiveResult response;
                try
                {
                    response = await client.ReceiveAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                var labels = ExtractDnsLabels(response.Buffer);
                var hostName = labels.FirstOrDefault(label =>
                    label.EndsWith(".local", StringComparison.OrdinalIgnoreCase) &&
                    !label.StartsWith('_') &&
                    !label.Contains("._tcp", StringComparison.OrdinalIgnoreCase) &&
                    !label.Contains("._udp", StringComparison.OrdinalIgnoreCase));
                var services = labels
                    .Where(label => label.StartsWith('_') &&
                                    (label.Contains("._tcp", StringComparison.OrdinalIgnoreCase) ||
                                     label.Contains("._udp", StringComparison.OrdinalIgnoreCase)))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(8)
                    .Select(label => $"mDNS · {label}")
                    .ToList();
                if (services.Count == 0)
                {
                    services.Add("mDNS");
                }

                if (!scanRange.Contains(response.RemoteEndPoint.Address))
                {
                    continue;
                }

                observations.Add(new DeviceObservation(
                    response.RemoteEndPoint.Address.ToString(), null, hostName, null, ConnectionKind.Unknown,
                    ObservationSource.Mdns, services, DateTimeOffset.Now,
                    PresenceEvidence.ConfirmedOnline));
            }

            executions.Add(new SourceExecutionResult(ObservationSource.Mdns, ScanSourceStatus.Succeeded));
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            errors.Add(new ScanError("mDNS", exception.Message));
            executions.Add(new SourceExecutionResult(ObservationSource.Mdns, ScanSourceStatus.Failed, exception.Message));
        }
    }

    private static async Task DiscoverNetBiosNameAsync(
        IPAddress address,
        ConcurrentBag<DeviceObservation> observations,
        CancellationToken cancellationToken)
    {
        using var client = new UdpClient(AddressFamily.InterNetwork);
        try
        {
            await client.SendAsync(BuildNetBiosStatusQuery(), new IPEndPoint(address, 137), cancellationToken)
                .ConfigureAwait(false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(500);
            var result = await client.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            var name = ParseNetBiosName(result.Buffer);
            if (!string.IsNullOrWhiteSpace(name))
            {
                observations.Add(new DeviceObservation(
                    address.ToString(), null, name, null, ConnectionKind.Unknown,
                    ObservationSource.NetBios, ["NetBIOS"], DateTimeOffset.Now,
                    PresenceEvidence.ConfirmedOnline));
            }
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException)
        {
            if (exception is OperationCanceledException && cancellationToken.IsCancellationRequested)
            {
                throw;
            }
        }
    }

    private static async Task ProbePortsAsync(
        IPAddress address,
        IPAddress localAddress,
        bool hasLinkLayerIdentity,
        ConcurrentBag<DeviceObservation> observations,
        CancellationToken cancellationToken)
    {
        foreach (var (port, service) in ServicePorts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var client = new TcpClient(AddressFamily.InterNetwork);
            try
            {
                client.Client.Bind(new IPEndPoint(localAddress, 0));
                await client.ConnectAsync(address, port, cancellationToken)
                    .AsTask()
                    .WaitAsync(TimeSpan.FromMilliseconds(350), cancellationToken)
                    .ConfigureAwait(false);
                observations.Add(new DeviceObservation(
                    address.ToString(), null, null, null, ConnectionKind.Unknown,
                    ObservationSource.ServiceProbe, [$"{service} · {port}"], DateTimeOffset.Now,
                    hasLinkLayerIdentity ? PresenceEvidence.ConfirmedOnline : PresenceEvidence.Weak));
            }
            catch (Exception exception) when (exception is SocketException or TimeoutException)
            {
                // Closed and filtered ports are normal.
            }
        }
    }

    private static UdpClient CreateBoundUdpClient(IPAddress localAddress)
    {
        var client = new UdpClient(AddressFamily.InterNetwork);
        client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        client.Client.Bind(new IPEndPoint(localAddress, 0));
        return client;
    }

    private static string? HeaderValue(string response, string name)
    {
        var match = Regex.Match(response, $"(?im)^{Regex.Escape(name)}\\s*:\\s*(.+)$");
        return match.Success ? match.Groups[1].Value.Trim() : null;
    }

    private static byte[] BuildMdnsServiceQuery()
    {
        var labels = new[] { "_services", "_dns-sd", "_udp", "local" };
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write(new byte[4]);
        writer.Write(new byte[] { 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            writer.Write((byte)bytes.Length);
            writer.Write(bytes);
        }

        writer.Write((byte)0);
        writer.Write(new byte[] { 0, 12, 128, 1 });
        return stream.ToArray();
    }

    private static IReadOnlyList<string> ExtractDnsLabels(byte[] buffer)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 12; index < buffer.Length; index++)
        {
            if (TryReadDnsName(buffer, index, out var name) && name.Count(character => character == '.') >= 1)
            {
                result.Add(name);
            }
        }

        return result.ToList();
    }

    private static bool TryReadDnsName(byte[] buffer, int start, out string name)
    {
        name = string.Empty;
        var labels = new List<string>();
        var visited = new HashSet<int>();
        var cursor = start;
        for (var steps = 0; steps < 128 && cursor < buffer.Length; steps++)
        {
            if (!visited.Add(cursor))
            {
                return false;
            }

            var length = buffer[cursor++];
            if (length == 0)
            {
                if (labels.Count == 0)
                {
                    return false;
                }

                name = string.Join('.', labels);
                return name.Length <= 253;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (cursor >= buffer.Length)
                {
                    return false;
                }

                var pointer = ((length & 0x3F) << 8) | buffer[cursor];
                if (pointer >= buffer.Length)
                {
                    return false;
                }

                cursor = pointer;
                continue;
            }

            if (length > 63 || cursor + length > buffer.Length)
            {
                return false;
            }

            var label = Encoding.UTF8.GetString(buffer, cursor, length);
            if (label.Any(character => char.IsControl(character) || character == '\uFFFD'))
            {
                return false;
            }

            labels.Add(label);
            cursor += length;
        }

        return false;
    }

    private static byte[] BuildNetBiosStatusQuery()
    {
        var query = new byte[50];
        Random.Shared.NextBytes(query.AsSpan(0, 2));
        query[5] = 1;
        query[12] = 32;
        query[13] = (byte)'C';
        query[14] = (byte)'K';
        for (var index = 15; index < 45; index += 2)
        {
            query[index] = (byte)'C';
            query[index + 1] = (byte)'A';
        }

        query[46] = 0;
        query[47] = 0x21;
        query[48] = 0;
        query[49] = 1;
        return query;
    }

    private static string? ParseNetBiosName(byte[] response)
    {
        if (response.Length < 63)
        {
            return null;
        }

        var nameCount = response[62];
        var offset = 63;
        for (var index = 0; index < nameCount && offset + 18 <= response.Length; index++, offset += 18)
        {
            var suffix = response[offset + 15];
            var flags = (response[offset + 16] << 8) | response[offset + 17];
            var group = (flags & 0x8000) != 0;
            if (!group && suffix is 0x00 or 0x20)
            {
                return Encoding.ASCII.GetString(response, offset, 15).TrimEnd(' ', '\0');
            }
        }

        return null;
    }
}

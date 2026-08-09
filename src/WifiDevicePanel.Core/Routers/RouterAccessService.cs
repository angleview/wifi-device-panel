using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Networking;

namespace WifiDevicePanel.Core.Routers;

public sealed class RouterAccessService
{
    private readonly RouterAdapterRegistry _registry;
    private readonly INeighborService _neighborService;

    public RouterAccessService(
        RouterAdapterRegistry? registry = null,
        INeighborService? neighborService = null)
    {
        _registry = registry ?? new RouterAdapterRegistry();
        _neighborService = neighborService ?? new WindowsNeighborService();
    }

    public async Task<RouterAccessResult> ReadAsync(
        NetworkTarget target,
        RouterProfile profile,
        RouterCredentials credentials,
        bool authorizeBinding,
        CancellationToken cancellationToken)
    {
        if (!PrivateGatewayGuard.TryValidate(
                profile.BaseAddress,
                target.Gateway,
                out var baseAddress,
                out var validationMessage) || baseAddress is null)
        {
            return Failed(validationMessage);
        }

        RouterAdapterMatch match;
        try
        {
            match = await _registry.ResolveAsync(baseAddress, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            return Failed($"路由器探测失败：{SafeMessage(exception)}");
        }

        if (match.Adapter is null)
        {
            return Failed("暂不支持此路由器固件，已继续使用本机扫描。", match.Probe);
        }

        var currentGatewayMac = MacAddress.Normalize(
            _neighborService.GetMacAddress(target.Gateway, target.InterfaceIndex));
        if (currentGatewayMac is null &&
            _neighborService.TryResolve(target.Gateway, target.LocalAddress, out var resolvedGatewayMac))
        {
            currentGatewayMac = MacAddress.Normalize(resolvedGatewayMac);
        }

        var currentBssid = MacAddress.Normalize(target.Bssid);
        var fingerprintMismatch = !string.IsNullOrWhiteSpace(profile.BoundFingerprint) &&
                                  !string.Equals(profile.BoundFingerprint, match.Probe.Fingerprint, StringComparison.Ordinal);
        var gatewayMismatch = !string.IsNullOrWhiteSpace(profile.BoundGatewayMac) &&
                              (currentGatewayMac is null ||
                               !string.Equals(MacAddress.Normalize(profile.BoundGatewayMac), currentGatewayMac, StringComparison.OrdinalIgnoreCase));
        var bssidMismatch = !string.IsNullOrWhiteSpace(profile.BoundBssid) &&
                            (currentBssid is null ||
                             !string.Equals(MacAddress.Normalize(profile.BoundBssid), currentBssid, StringComparison.OrdinalIgnoreCase));
        var adapterMismatch = !string.IsNullOrWhiteSpace(profile.AdapterId) &&
                              !string.Equals(profile.AdapterId, match.Adapter.Id, StringComparison.Ordinal);

        if (fingerprintMismatch || gatewayMismatch || bssidMismatch || adapterMismatch)
        {
            return new RouterAccessResult([], "路由器身份与已保存配置不一致，已阻止自动登录。", false, true,
                CloneAndBind(profile, match, currentGatewayMac, currentBssid));
        }

        var isBound = currentGatewayMac is not null &&
                      !string.IsNullOrWhiteSpace(profile.BoundGatewayMac) &&
                      string.Equals(MacAddress.Normalize(profile.BoundGatewayMac), currentGatewayMac, StringComparison.OrdinalIgnoreCase) &&
                      !string.IsNullOrWhiteSpace(profile.BoundFingerprint) &&
                      !string.IsNullOrWhiteSpace(profile.AdapterId);
        if (!isBound && !authorizeBinding)
        {
            var pending = CloneAndBind(profile, match, currentGatewayMac, currentBssid);
            var reason = currentGatewayMac is null
                ? "当前无法确认网关 MAC，本次只能在明确确认后登录，且不会自动复用凭据。"
                : $"发现 {match.Probe.Model}，需要确认后才能登录。";
            return new RouterAccessResult([], reason, false, true, pending);
        }

        var updatedProfile = CloneAndBind(profile, match, currentGatewayMac, currentBssid);
        IRouterSession? session = null;
        try
        {
            var login = await match.Adapter.LoginAsync(baseAddress, credentials, match.Probe.Fingerprint, cancellationToken)
                .ConfigureAwait(false);
            if (!login.Success || login.Session is null)
            {
                return new RouterAccessResult([], login.Message, false, false, updatedProfile);
            }

            session = login.Session;
            var read = await match.Adapter.ReadClientsAsync(session, cancellationToken).ConfigureAwait(false);
            if (read.SessionExpired)
            {
                var refreshed = await match.Adapter.RefreshSessionAsync(session, credentials, cancellationToken)
                    .ConfigureAwait(false);
                await session.DisposeAsync().ConfigureAwait(false);
                session = refreshed.Session;
                if (!refreshed.Success || session is null)
                {
                    return new RouterAccessResult([], refreshed.Message, false, false, updatedProfile);
                }

                read = await match.Adapter.ReadClientsAsync(session, cancellationToken).ConfigureAwait(false);
            }

            if (!read.Success)
            {
                return new RouterAccessResult([], read.Message, false, false, updatedProfile);
            }

            var observedAt = DateTimeOffset.Now;
            var observations = read.Clients.Select(client => new DeviceObservation(
                client.IpAddress,
                client.MacAddress,
                client.HostName,
                null,
                client.ConnectionKind,
                ObservationSource.Router,
                client.Services,
                observedAt,
                client.Presence)).ToList();
            return new RouterAccessResult(observations, read.Message, true, false, updatedProfile);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is HttpRequestException or InvalidDataException or TaskCanceledException)
        {
            return new RouterAccessResult([], $"路由器读取失败：{SafeMessage(exception)}", false, false, updatedProfile);
        }
        finally
        {
            if (session is not null)
            {
                try
                {
                    await match.Adapter.LogoutAsync(session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Logout is best effort and must not hide a successful device read.
                }

                await session.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private static RouterProfile CloneAndBind(
        RouterProfile profile,
        RouterAdapterMatch match,
        string? gatewayMac,
        string? bssid) => new()
        {
            ProfileId = profile.ProfileId,
            BaseAddress = profile.BaseAddress,
            Username = profile.Username,
            RememberCredentials = profile.RememberCredentials,
            BoundGatewayMac = gatewayMac ?? profile.BoundGatewayMac,
            BoundBssid = bssid ?? profile.BoundBssid,
            BoundFingerprint = match.Probe.Fingerprint,
            AdapterId = match.Adapter?.Id,
            Model = match.Probe.Model
        };

    private static RouterAccessResult Failed(string message, RouterProbeResult? probe = null) =>
        new([], message, false, false, probe is null ? null : new RouterProfile
        {
            BoundFingerprint = probe.Fingerprint,
            AdapterId = probe.AdapterId,
            Model = probe.Model
        });

    private static string SafeMessage(Exception exception) => exception switch
    {
        TaskCanceledException => "请求超时",
        _ => exception.Message.Length <= 160 ? exception.Message : exception.Message[..160]
    };
}

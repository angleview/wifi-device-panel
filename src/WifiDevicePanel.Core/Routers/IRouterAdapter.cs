using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Routers;

public interface IRouterAdapter
{
    string Id { get; }
    string DisplayName { get; }

    Task<RouterProbeResult> ProbeAsync(Uri baseAddress, CancellationToken cancellationToken);

    Task<RouterLoginResult> LoginAsync(
        Uri baseAddress,
        RouterCredentials credentials,
        string fingerprint,
        CancellationToken cancellationToken);

    Task<RouterReadResult> ReadClientsAsync(IRouterSession session, CancellationToken cancellationToken);

    Task<RouterLoginResult> RefreshSessionAsync(
        IRouterSession expiredSession,
        RouterCredentials credentials,
        CancellationToken cancellationToken);

    Task LogoutAsync(IRouterSession session, CancellationToken cancellationToken);
}

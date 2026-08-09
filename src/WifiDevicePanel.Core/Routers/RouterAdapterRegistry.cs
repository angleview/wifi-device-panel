using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Routers;

public sealed record RouterAdapterMatch(IRouterAdapter? Adapter, RouterProbeResult Probe);

public sealed class RouterAdapterRegistry
{
    private readonly IReadOnlyList<IRouterAdapter> _adapters;

    public RouterAdapterRegistry(IEnumerable<IRouterAdapter>? adapters = null)
    {
        _adapters = (adapters ?? [new HuaweiHn8546X6Adapter()]).ToList();
    }

    public async Task<RouterAdapterMatch> ResolveAsync(Uri baseAddress, CancellationToken cancellationToken)
    {
        RouterProbeResult? lastProbe = null;
        foreach (var adapter in _adapters)
        {
            var probe = await adapter.ProbeAsync(baseAddress, cancellationToken).ConfigureAwait(false);
            if (probe.IsSupported)
            {
                return new RouterAdapterMatch(adapter, probe);
            }

            lastProbe = probe;
        }

        return new RouterAdapterMatch(null, lastProbe ?? new RouterProbeResult(
            false, string.Empty, "未知路由器", string.Empty, "没有可用的路由器适配器。"));
    }
}

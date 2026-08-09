using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Routers;

namespace WifiDevicePanel.Core.Networking;

public sealed class ScanCoordinator
{
    private readonly ILocalNetworkScanner _localScanner;
    private readonly RouterAccessService _routerAccess;

    public ScanCoordinator(ILocalNetworkScanner? localScanner = null, RouterAccessService? routerAccess = null)
    {
        _localScanner = localScanner ?? new LocalNetworkScanner();
        _routerAccess = routerAccess ?? new RouterAccessService();
    }

    public async Task<ScanResult> ScanAsync(
        ScanRequest request,
        RouterProfile? routerProfile,
        RouterCredentials? routerCredentials,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.Now;
        var localTask = RunLocalAsync(request, cancellationToken);
        var routerTask = RunRouterAsync(request.Target, routerProfile, routerCredentials, cancellationToken);
        await Task.WhenAll(localTask, routerTask).ConfigureAwait(false);

        var local = await localTask.ConfigureAwait(false);
        var router = await routerTask.ConfigureAwait(false);
        var executions = local.SourceExecutions.ToList();
        executions.Add(new SourceExecutionResult(
            ObservationSource.Router,
            router.Succeeded ? ScanSourceStatus.Succeeded : ScanSourceStatus.Failed,
            router.Succeeded ? null : router.Status));
        return new ScanResult(
            [.. local.Observations, .. router.Observations],
            local.Errors,
            startedAt,
            DateTimeOffset.Now,
            executions,
            router.Status);
    }

    private async Task<LocalScanOutcome> RunLocalAsync(ScanRequest request, CancellationToken cancellationToken)
    {
        try
        {
            return await _localScanner.ScanAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception)
        {
            return new LocalScanOutcome(
                [],
                [new ScanError("本机扫描", exception.Message)],
                Enum.GetValues<ObservationSource>()
                    .Where(source => source != ObservationSource.Router)
                    .Select(source => new SourceExecutionResult(source, ScanSourceStatus.Failed, exception.Message))
                    .ToList());
        }
    }

    private async Task<RouterAccessResult> RunRouterAsync(
        NetworkTarget target,
        RouterProfile? profile,
        RouterCredentials? credentials,
        CancellationToken cancellationToken)
    {
        if (profile is null || string.IsNullOrWhiteSpace(profile.BaseAddress))
        {
            return new RouterAccessResult([], "路由器读取未配置。", false, false, null);
        }

        if (credentials is null || string.IsNullOrWhiteSpace(credentials.Username) || string.IsNullOrEmpty(credentials.Password))
        {
            return new RouterAccessResult([], "路由器读取需要账号和密码。", false, false, profile);
        }

        try
        {
            return await _routerAccess.ReadAsync(target, profile, credentials, false, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception)
        {
            return new RouterAccessResult([], $"路由器读取失败：{exception.Message}", false, false, profile);
        }
    }
}

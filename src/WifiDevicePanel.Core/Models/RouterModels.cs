namespace WifiDevicePanel.Core.Models;

public sealed class RouterProfile
{
    public string ProfileId { get; set; } = Guid.NewGuid().ToString("N");
    public string BaseAddress { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public bool RememberCredentials { get; set; }
    public string? BoundGatewayMac { get; set; }
    public string? BoundBssid { get; set; }
    public string? BoundFingerprint { get; set; }
    public string? AdapterId { get; set; }
    public string? Model { get; set; }
}

public sealed record RouterCredentials(string Username, string Password);

public sealed record RouterProbeResult(
    bool IsSupported,
    string AdapterId,
    string Model,
    string Fingerprint,
    string Message);

public sealed record RouterLoginResult(bool Success, IRouterSession? Session, string Message);

public sealed record RouterClient(
    string? IpAddress,
    string? MacAddress,
    string? HostName,
    ConnectionKind ConnectionKind,
    PresenceEvidence Presence,
    IReadOnlyCollection<string> Services);

public sealed record RouterReadResult(
    bool Success,
    bool SessionExpired,
    IReadOnlyList<RouterClient> Clients,
    string Message);

public sealed record RouterAccessResult(
    IReadOnlyList<DeviceObservation> Observations,
    string Status,
    bool Succeeded,
    bool RequiresAuthorization,
    RouterProfile? UpdatedProfile);

public interface IRouterSession : IAsyncDisposable
{
    Uri BaseAddress { get; }
    string Fingerprint { get; }
}

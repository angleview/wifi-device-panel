namespace WifiDevicePanel.Core.Persistence;

public sealed class AppPaths
{
    public AppPaths(string? baseDirectory = null)
    {
        BaseDirectory = baseDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WifiDevicePanel");
    }

    public string BaseDirectory { get; }
    public string HistoryFile => Path.Combine(BaseDirectory, "device-history.json");
    public string NetworkHistoryFile => Path.Combine(BaseDirectory, "network-history.json");
    public string SettingsFile => Path.Combine(BaseDirectory, "settings.json");
    public string CredentialsDirectory => Path.Combine(BaseDirectory, "credentials");
}

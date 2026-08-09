using System.Text.Json;
using System.Text.Json.Serialization;
using System.Collections.Concurrent;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Persistence;

public sealed class UserSettings
{
    public string? SelectedInterfaceId { get; set; }
    public ScanMode ScanMode { get; set; } = ScanMode.Standard;
    public int AutoRefreshSeconds { get; set; }
    public bool ShowRecentDevices { get; set; }
    public string? CustomRangeCidr { get; set; }
    public RouterProfile? RouterProfile { get; set; }
}

public sealed class DeviceHistoryStore
{
    private readonly AppPaths _paths;

    public DeviceHistoryStore(AppPaths paths)
    {
        _paths = paths;
    }

    public async Task<IReadOnlyList<DeviceRecord>> LoadAsync(CancellationToken cancellationToken = default)
    {
        var result = await AtomicJsonFile.ReadAsync<List<DeviceRecord>>(_paths.HistoryFile, cancellationToken)
            .ConfigureAwait(false);
        foreach (var record in result ?? [])
        {
            // Online/offline is a scan-session result. A new process must verify it again.
            record.Status = DeviceStatus.Unknown;
        }

        return result ?? [];
    }

    public Task SaveAsync(IReadOnlyCollection<DeviceRecord> records, CancellationToken cancellationToken = default) =>
        AtomicJsonFile.WriteAsync(_paths.HistoryFile, records, cancellationToken);

    public Task ClearAsync(CancellationToken cancellationToken = default) =>
        AtomicJsonFile.WriteAsync(_paths.HistoryFile, Array.Empty<DeviceRecord>(), cancellationToken);
}

public sealed class NetworkHistoryStore
{
    private readonly AppPaths _paths;

    public NetworkHistoryStore(AppPaths paths)
    {
        _paths = paths;
    }

    public async Task<IReadOnlyList<NetworkHistoryRecord>> LoadAsync(CancellationToken cancellationToken = default)
    {
        if (File.Exists(_paths.NetworkHistoryFile))
        {
            var stored = await AtomicJsonFile.ReadAsync<List<NetworkHistoryRecord>>(
                _paths.NetworkHistoryFile, cancellationToken).ConfigureAwait(false) ?? [];
            MarkDevicesUnknown(stored);
            return stored;
        }

        var legacyDevices = await new DeviceHistoryStore(_paths).LoadAsync(cancellationToken).ConfigureAwait(false);
        if (legacyDevices.Count == 0)
        {
            return [];
        }

        var firstSeenAt = legacyDevices.Min(item => item.FirstSeenAt);
        var lastSeenAt = legacyDevices.Max(item => item.LastSeenAt);
        return
        [
            new NetworkHistoryRecord
            {
                Id = "legacy-unclassified",
                Ssid = "旧版未分类记录",
                Cidr = "未知",
                Gateway = "未知",
                FirstSeenAt = firstSeenAt,
                LastSeenAt = lastSeenAt,
                Devices = legacyDevices.ToList()
            }
        ];
    }

    public Task SaveAsync(
        IReadOnlyCollection<NetworkHistoryRecord> records,
        CancellationToken cancellationToken = default) =>
        AtomicJsonFile.WriteAsync(_paths.NetworkHistoryFile, records, cancellationToken);

    public Task ClearAsync(CancellationToken cancellationToken = default) =>
        AtomicJsonFile.WriteAsync(_paths.NetworkHistoryFile, Array.Empty<NetworkHistoryRecord>(), cancellationToken);

    private static void MarkDevicesUnknown(IEnumerable<NetworkHistoryRecord> records)
    {
        foreach (var device in records.SelectMany(item => item.Devices))
        {
            device.Status = DeviceStatus.Unknown;
        }
    }
}

public sealed class SettingsStore
{
    private readonly AppPaths _paths;

    public SettingsStore(AppPaths paths)
    {
        _paths = paths;
    }

    public async Task<UserSettings> LoadAsync(CancellationToken cancellationToken = default) =>
        await AtomicJsonFile.ReadAsync<UserSettings>(_paths.SettingsFile, cancellationToken).ConfigureAwait(false) ?? new UserSettings();

    public Task SaveAsync(UserSettings settings, CancellationToken cancellationToken = default) =>
        AtomicJsonFile.WriteAsync(_paths.SettingsFile, settings, cancellationToken);
}

internal static class AtomicJsonFile
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Locks =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static async Task<T?> ReadAsync<T>(string path, CancellationToken cancellationToken)
    {
        var gate = Locks.GetOrAdd(Path.GetFullPath(path), _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(path))
            {
                return default;
            }

            try
            {
                return await DeserializeAsync<T>(path, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is JsonException or IOException or UnauthorizedAccessException)
            {
                PreserveCorruptFile(path);
                var backup = path + ".bak";
                if (File.Exists(backup))
                {
                    try
                    {
                        var recovered = await DeserializeAsync<T>(backup, cancellationToken).ConfigureAwait(false);
                        StorageDiagnostics.Report($"{Path.GetFileName(path)} 已损坏，已从备份恢复；损坏副本已保留。");
                        return recovered;
                    }
                    catch (Exception backupException) when (backupException is JsonException or IOException or UnauthorizedAccessException)
                    {
                        StorageDiagnostics.Report($"{Path.GetFileName(path)} 及其备份均无法读取，历史文件未被自动覆盖。");
                    }
                }
                else
                {
                    StorageDiagnostics.Report($"{Path.GetFileName(path)} 无法读取，损坏副本已保留且不会静默覆盖。");
                }

                return default;
            }
        }
        finally
        {
            gate.Release();
        }
    }

    public static async Task WriteAsync<T>(string path, T value, CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(path);
        var gate = Locks.GetOrAdd(fullPath, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        var directory = Path.GetDirectoryName(fullPath) ?? throw new InvalidOperationException("存储路径缺少目录。");
        Directory.CreateDirectory(directory);
        var temporary = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (var stream = new FileStream(
                             temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 16_384,
                             FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(stream, value, Options, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(true);
            }

            ReplaceWithBackup(temporary, fullPath);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }

            gate.Release();
        }
    }

    private static async Task<T?> DeserializeAsync<T>(string path, CancellationToken cancellationToken)
    {
        await using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return await JsonSerializer.DeserializeAsync<T>(stream, Options, cancellationToken).ConfigureAwait(false);
    }

    private static void PreserveCorruptFile(string path)
    {
        try
        {
            var suffix = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmssfff");
            File.Copy(path, $"{path}.corrupt-{suffix}", false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            StorageDiagnostics.Report($"{Path.GetFileName(path)} 已损坏，但无法创建损坏副本。");
        }
    }

    internal static void ReplaceWithBackup(string temporary, string path)
    {
        if (!File.Exists(path))
        {
            File.Move(temporary, path);
            return;
        }

        var backup = path + ".bak";
        try
        {
            File.Replace(temporary, path, backup, true);
        }
        catch (PlatformNotSupportedException)
        {
            File.Copy(path, backup, true);
            File.Move(temporary, path, true);
        }
        catch (IOException)
        {
            File.Copy(path, backup, true);
            File.Move(temporary, path, true);
        }
    }
}

public static class StorageDiagnostics
{
    private static readonly ConcurrentQueue<string> Messages = new();

    internal static void Report(string message) => Messages.Enqueue(message);

    public static IReadOnlyList<string> Drain()
    {
        var result = new List<string>();
        while (Messages.TryDequeue(out var message))
        {
            result.Add(message);
        }

        return result;
    }
}

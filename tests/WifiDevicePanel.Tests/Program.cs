using System.Net;
using System.Net.Sockets;
using System.Text;
using WifiDevicePanel.Core.Devices;
using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Networking;
using WifiDevicePanel.Core.Persistence;
using WifiDevicePanel.Core.Routers;
using WifiDevicePanel.Core.Security;
using Xunit;

namespace WifiDevicePanel.Tests;

public sealed class RegressionTests
{
    [Fact] public Task SafeRanges() => TestSafeRanges();
    [Fact] public Task VirtualAdapterFiltering() => TestVirtualAdapterFiltering();
    [Fact] public Task MacNormalization() => TestMacNormalization();
    [Fact] public Task DeviceMerge() => TestDeviceMerge();
    [Fact] public Task DeviceReferenceSurvivesRefresh() => TestDeviceReference();
    [Fact] public Task PresenceEvidenceIsGraded() => TestPresenceEvidence();
    [Fact] public Task SourceFailureDoesNotForceOffline() => TestSourceFailureStatus();
    [Fact] public Task FailedProtocolIsNotCoverage() => TestPartialSourceFailureCoverage();
    [Fact] public Task DeepScanReplacesServiceSnapshot() => TestServiceSnapshot();
    [Fact] public Task DeviceNameAndNicknameStaySeparate() => TestDeviceNames();
    [Fact] public Task NativeNeighborTableCanBeRead() => TestNativeNeighborTable();
    [Fact] public Task JsonHistoryPersists() => TestHistoryPersistence();
    [Fact] public Task NetworkHistoryIsIsolated() => TestNetworkHistoryIdentity();
    [Fact] public Task LegacyHistoryMigrates() => TestNetworkHistoryMigration();
    [Fact] public Task DpapiCredentialsRoundTrip() => TestCredentialProtection();
    [Fact] public Task PrivateGatewayIsRestricted() => TestPrivateGatewayGuard();
    [Fact] public Task RouterFirstUseRequiresBinding() => TestRouterFirstUseBinding();
    [Fact] public Task RouterFingerprintChangeIsBlocked() => TestRouterFingerprintMismatch();
    [Fact] public Task HuaweiHttpFlowIsRedacted() => TestHuaweiHttpFlow();
    [Fact] public Task ScanCoordinatorCancels() => TestScanCoordinatorCancellation();
    [Fact] public Task WeakEvidenceDoesNotReviveOfflineDevice() => TestWeakEvidenceDoesNotReviveOffline();
    [Fact] public Task IpReuseDoesNotStealMacIdentity() => TestIpReuseIsolation();
    [Fact] public Task NeighborFailureIsNotCoverage() => TestNeighborFailureCoverage();
    [Fact] public Task UnknownNetworkIdentityDoesNotWildcardMerge() => TestUnknownNetworkIdentity();
    [Fact] public Task UnknownSsidReconnectsByGatewayMac() => TestUnknownSsidGatewayMatch();
    [Fact] public Task SameWifiRoamingBssidIsMerged() => TestBssidRoaming();
    [Fact] public Task SameSsidWithDifferentGatewayMacIsSeparated() => TestSameSsidDifferentGateway();
    [Fact] public Task DuplicateNetworkRecordsAreConsolidated() => TestDuplicateNetworkConsolidation();
    [Fact] public Task UnidentifiedLookupDoesNotCreateHistory() => TestUnidentifiedLookupDoesNotCreate();
    [Fact] public Task NetworkDisplayNamesAreStableAndCustomizable() => TestNetworkDisplayNames();
    [Fact] public Task CustomNetworkNamePersists() => TestCustomNetworkNamePersistence();
    [Fact] public Task RouterBlankPresenceStaysUnknown() => TestRouterBlankPresence();
    [Fact] public Task RouterSchemaChangeFailsSafely() => TestRouterSchemaChange();
    [Fact] public Task JsonWritesAreSerializedAndRecoverable() => TestJsonRecoveryAndConcurrency();
    [Fact] public Task DeviceClassificationIncludesEvidence() => TestDeviceClassification();
    [Fact] public Task RouterAutoLoginNeedsCurrentGatewayMac() => TestRouterAutoLoginNeedsGatewayMac();
    [Fact] public Task RouterValidEmptyListIsSuccess() => TestRouterValidEmptyList();
    [Fact] public Task RouterLoginFailureDegradesSafely() => TestRouterLoginFailure();
    [Fact] public Task RouterExpiredSessionRefreshesOnce() => TestRouterSessionRefresh();

    private static Task TestSafeRanges()
    {
        var safe = Ipv4Range.CreateSafeDefault(IPAddress.Parse("10.10.20.30"), 16);
        Assert.Equal("10.10.20.0/24", safe.Cidr);
        Assert.Equal(254, safe.GetHostAddresses().Count);

        var manual = Ipv4Range.CreateManual(IPAddress.Parse("10.10.20.30"), 22);
        Assert.Equal(1022, manual.GetHostAddresses().Count);
        Assert.True(manual.Contains(IPAddress.Parse("10.10.20.30")));
        Assert.Equal("192.168.1.0/24", Ipv4Range.RestoreOrDefault(
            "10.99.88.0/24", IPAddress.Parse("192.168.1.4"), 24).Cidr);
        Assert.Equal("192.168.0.0/22", Ipv4Range.RestoreOrDefault(
            "192.168.0.0/22", IPAddress.Parse("192.168.1.4"), 24).Cidr);
        Assert.Throws<ArgumentOutOfRangeException>(() => Ipv4Range.CreateManual(IPAddress.Parse("10.10.20.30"), 21));
        return Task.CompletedTask;
    }

    private static Task TestVirtualAdapterFiltering()
    {
        Assert.True(NetworkTargetDiscovery.IsLikelyVirtual("Mihomo", "Wintun Userspace Tunnel"));
        Assert.True(NetworkTargetDiscovery.IsLikelyVirtual("VMware Network Adapter", "VMnet8"));
        Assert.False(NetworkTargetDiscovery.IsLikelyVirtual("WLAN", "Intel(R) Wi-Fi 7 BE200"));
        return Task.CompletedTask;
    }

    private static Task TestMacNormalization()
    {
        Assert.Equal("AA:BB:CC:DD:EE:01", MacAddress.Normalize("aa-bb-cc-dd-ee-01"));
        Assert.Null(MacAddress.Normalize("ff:ff:ff:ff:ff:ff"));
        Assert.True(MacAddress.IsUnicast("02:00:00:00:00:01"));
        Assert.False(MacAddress.IsUnicast("01:00:5e:00:00:fb"));
        return Task.CompletedTask;
    }

    private static Task TestDeviceMerge()
    {
        var vendorFile = CreateTemporaryFile("AABBCC,Example Devices\n");
        try
        {
            var merger = new DeviceMerger(new VendorLookup(vendorFile));
            var now = DateTimeOffset.Now;
            var history = new List<DeviceRecord>
            {
                new()
                {
                    Key = "ip:192.168.1.20",
                    IpAddress = "192.168.1.20",
                    Nickname = "客厅电视",
                    FirstSeenAt = now.AddDays(-1),
                    LastSeenAt = now.AddDays(-1),
                    Sources = [ObservationSource.NeighborCache]
                }
            };
            var observations = new List<DeviceObservation>
            {
                new("192.168.1.20", "AA-BB-CC-00-00-01", "living-room", null, ConnectionKind.Unknown,
                    ObservationSource.NeighborCache, [], now, PresenceEvidence.Weak),
                new("192.168.1.20", "AA:BB:CC:00:00:01", null, null, ConnectionKind.Wireless,
                    ObservationSource.Router, ["路由器 · 5G"], now, PresenceEvidence.ConfirmedOnline)
            };

            var result = merger.Merge(history, observations,
                Coverage(ObservationSource.NeighborCache, ObservationSource.Router), now);
            Assert.Single(result);
            Assert.Equal("客厅电视", result[0].Nickname);
            Assert.Equal("AA:BB:CC:00:00:01", result[0].MacAddress);
            Assert.Equal("Example Devices", result[0].Vendor);
            Assert.Equal(DeviceStatus.Online, result[0].Status);
            Assert.Contains(ObservationSource.Router, result[0].Sources);
        }
        finally
        {
            SafeDeleteDirectory(Path.GetDirectoryName(vendorFile)!);
        }

        return Task.CompletedTask;
    }

    private static Task TestDeviceReference()
    {
        var networkId = "network:home";
        var original = new DeviceRecord
        {
            Key = "ip:192.168.1.20",
            IpAddress = "192.168.1.20",
            Nickname = "客厅电视"
        };
        var reference = DeviceReference.Create(networkId, original);

        var promotedToMac = new DeviceRecord
        {
            Key = "mac:AA:BB:CC:DD:EE:20",
            IpAddress = "192.168.1.20",
            MacAddress = "aa-bb-cc-dd-ee-20",
            Nickname = "客厅电视"
        };
        Assert.True(reference.Matches(networkId, promotedToMac));
        Assert.False(reference.Matches("network:guest", promotedToMac));

        var refreshed = reference.Refresh(networkId, promotedToMac);
        var sameMacNewIp = new DeviceRecord
        {
            Key = "mac:AA:BB:CC:DD:EE:20",
            IpAddress = "192.168.1.88",
            MacAddress = "AA:BB:CC:DD:EE:20"
        };
        var reusedIpDifferentMac = new DeviceRecord
        {
            Key = "mac:02:00:00:00:00:21",
            IpAddress = "192.168.1.20",
            MacAddress = "02:00:00:00:00:21"
        };

        Assert.True(ReferenceEquals(
            sameMacNewIp,
            refreshed.Resolve(networkId, [sameMacNewIp, reusedIpDifferentMac])));
        Assert.False(refreshed.Matches(networkId, reusedIpDifferentMac));
        Assert.Equal("客厅电视", promotedToMac.Nickname);
        return Task.CompletedTask;
    }

    private static Task TestPresenceEvidence()
    {
        var now = DateTimeOffset.Now;
        var merger = new DeviceMerger(new VendorLookup());
        var weak = merger.Merge([], [new DeviceObservation(
            "192.168.1.40", "AA:BB:CC:DD:EE:40", null, null, ConnectionKind.Unknown,
            ObservationSource.NeighborCache, [], now, PresenceEvidence.Weak)],
            Coverage(ObservationSource.NeighborCache), now);
        Assert.Equal(DeviceStatus.Unknown, weak[0].Status);
        Assert.Null(weak[0].LastConfirmedAt);

        var named = merger.Merge(weak, [new DeviceObservation(
            "192.168.1.40", null, "printer.local", null, ConnectionKind.Unknown,
            ObservationSource.ReverseDns, [], now.AddSeconds(1), PresenceEvidence.IdentityOnly)],
            Coverage(ObservationSource.ActiveProbe, ObservationSource.ReverseDns), now.AddSeconds(1));
        Assert.Equal(DeviceStatus.Unknown, named[0].Status);

        var confirmed = merger.Merge(named, [new DeviceObservation(
            "192.168.1.40", "AA:BB:CC:DD:EE:40", null, null, ConnectionKind.Unknown,
            ObservationSource.ActiveProbe, [], now.AddSeconds(2), PresenceEvidence.ConfirmedOnline)],
            Coverage(ObservationSource.ActiveProbe), now.AddSeconds(2));
        Assert.Equal(DeviceStatus.Online, confirmed[0].Status);
        Assert.Equal(ObservationSource.ActiveProbe, confirmed[0].LastConfirmedSource);
        Assert.Equal(0, confirmed[0].ConsecutiveMissedScans);

        var explicitOffline = merger.Merge(confirmed, [new DeviceObservation(
            "192.168.1.40", "AA:BB:CC:DD:EE:40", null, null, ConnectionKind.Unknown,
            ObservationSource.Router, [], now.AddSeconds(3), PresenceEvidence.ConfirmedOffline)],
            Coverage(ObservationSource.Router), now.AddSeconds(3));
        Assert.Equal(DeviceStatus.Offline, explicitOffline.Single(item =>
            MacAddress.Normalize(item.MacAddress) == "AA:BB:CC:DD:EE:40").Status);
        return Task.CompletedTask;
    }

    private static Task TestSourceFailureStatus()
    {
        var now = DateTimeOffset.Now;
        var history = new List<DeviceRecord>
        {
            new()
            {
                Key = "mac:AA:BB:CC:DD:EE:02",
                MacAddress = "AA:BB:CC:DD:EE:02",
                FirstSeenAt = now.AddDays(-1),
                LastSeenAt = now.AddHours(-1),
                LastConfirmedAt = now.AddHours(-1),
                LastConfirmedSource = ObservationSource.Router,
                Status = DeviceStatus.Online,
                Sources = [ObservationSource.Router]
            }
        };
        var merger = new DeviceMerger(new VendorLookup());
        var unknown = merger.Merge(history, [], Coverage(ObservationSource.LocalHost), now);
        Assert.Equal(DeviceStatus.Unknown, unknown[0].Status);
        Assert.Equal(0, unknown[0].ConsecutiveMissedScans);
        var firstMiss = merger.Merge(unknown, [], Coverage(ObservationSource.Router), now.AddMinutes(1));
        Assert.Equal(DeviceStatus.Unknown, firstMiss[0].Status);
        Assert.Equal(1, firstMiss[0].ConsecutiveMissedScans);
        var offline = merger.Merge(firstMiss, [], Coverage(ObservationSource.Router), now.AddMinutes(2));
        Assert.Equal(DeviceStatus.Offline, offline[0].Status);
        Assert.Equal(2, offline[0].ConsecutiveMissedScans);
        return Task.CompletedTask;
    }

    private static Task TestDeviceNames()
    {
        var record = new DeviceRecord
        {
            Key = "mac:AA:BB:CC:DD:EE:70",
            Nickname = "客厅音箱",
            HostName = "speaker.local",
            Vendor = "Example Audio"
        };
        Assert.Equal("speaker.local", record.DiscoveredName);
        Assert.Equal("客厅音箱", record.DisplayName);
        record.HostName = null;
        Assert.Equal("Example Audio", record.DiscoveredName);

        var now = DateTimeOffset.Now;
        var merger = new DeviceMerger(new VendorLookup());
        var cleaned = merger.Merge([new DeviceRecord
        {
            Key = "ip:192.168.1.6",
            IpAddress = "192.168.1.6",
            HostName = "_services._dns-sd._udp.local",
            FirstSeenAt = now,
            LastSeenAt = now
        }], [], Coverage(ObservationSource.NeighborCache), now);
        Assert.Equal("192.168.1.6", cleaned[0].DiscoveredName);
        return Task.CompletedTask;
    }

    private static Task TestPartialSourceFailureCoverage()
    {
        var coverage = ScanCoverage.From([
            new SourceExecutionResult(ObservationSource.LocalHost, ScanSourceStatus.Succeeded),
            new SourceExecutionResult(ObservationSource.ActiveProbe, ScanSourceStatus.Succeeded),
            new SourceExecutionResult(ObservationSource.Ssdp, ScanSourceStatus.Succeeded),
            new SourceExecutionResult(ObservationSource.ServiceProbe, ScanSourceStatus.Succeeded),
            new SourceExecutionResult(ObservationSource.Mdns, ScanSourceStatus.Failed, "test failure")
        ]);
        Assert.True(coverage.Covers(ObservationSource.LocalHost));
        Assert.True(coverage.Covers(ObservationSource.ActiveProbe));
        Assert.True(coverage.Covers(ObservationSource.Ssdp));
        Assert.True(coverage.Covers(ObservationSource.ServiceProbe));
        Assert.False(coverage.Covers(ObservationSource.Mdns));

        var globalFailure = ScanCoverage.From([
            new SourceExecutionResult(ObservationSource.NeighborCache, ScanSourceStatus.Succeeded),
            new SourceExecutionResult(ObservationSource.ActiveProbe, ScanSourceStatus.Failed, "test failure"),
            new SourceExecutionResult(ObservationSource.ServiceProbe, ScanSourceStatus.Failed, "test failure")
        ]);
        Assert.True(globalFailure.Covers(ObservationSource.NeighborCache));
        Assert.False(globalFailure.Covers(ObservationSource.ActiveProbe));
        Assert.False(globalFailure.Covers(ObservationSource.ServiceProbe));
        return Task.CompletedTask;
    }

    private static Task TestServiceSnapshot()
    {
        var now = DateTimeOffset.Now;
        var history = new List<DeviceRecord>
        {
            new()
            {
                Key = "mac:AA:BB:CC:DD:EE:71",
                MacAddress = "AA:BB:CC:DD:EE:71",
                FirstSeenAt = now.AddHours(-1),
                LastSeenAt = now.AddHours(-1),
                Services = ["HTTP · 80"],
                Sources = [ObservationSource.ServiceProbe]
            }
        };
        var merger = new DeviceMerger(new VendorLookup());
        var standard = merger.Merge(history, [], Coverage(ObservationSource.ActiveProbe), now);
        Assert.Contains("HTTP · 80", standard[0].Services);
        var deep = merger.Merge(standard, [], Coverage(ObservationSource.ServiceProbe), now.AddMinutes(1), true);
        Assert.Empty(deep[0].Services);
        return Task.CompletedTask;
    }

    private static Task TestNativeNeighborTable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Task.CompletedTask;
        }

        var neighbors = NativeArp.ReadTable();
        Assert.True(neighbors.Succeeded, neighbors.Error);
        Assert.All(neighbors.Entries, item => Assert.Equal(AddressFamily.InterNetwork, item.IpAddress.AddressFamily));
        Assert.All(neighbors.Entries, item => Assert.True(MacAddress.IsUnicast(item.MacAddress)));
        Assert.All(neighbors.Entries, item => Assert.True(Enum.IsDefined(item.Reachability)));
        return Task.CompletedTask;
    }

    private static async Task TestHistoryPersistence()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var store = new DeviceHistoryStore(new AppPaths(directory));
            var record = new DeviceRecord
            {
                Key = "mac:AA:BB:CC:DD:EE:03",
                MacAddress = "AA:BB:CC:DD:EE:03",
                Nickname = "测试设备",
                FirstSeenAt = DateTimeOffset.Now,
                LastSeenAt = DateTimeOffset.Now,
                LastConfirmedAt = DateTimeOffset.Now.AddMinutes(-1),
                LastConfirmedSource = ObservationSource.ActiveProbe,
                ConsecutiveMissedScans = 1,
                Status = DeviceStatus.Online,
                Sources = [ObservationSource.ActiveProbe]
            };
            await store.SaveAsync([record]);
            var loaded = await store.LoadAsync();
            Assert.Single(loaded);
            Assert.Equal("测试设备", loaded[0].Nickname);
            Assert.Equal(DeviceStatus.Unknown, loaded[0].Status);
            Assert.Equal(ObservationSource.ActiveProbe, loaded[0].LastConfirmedSource);
            Assert.Equal(1, loaded[0].ConsecutiveMissedScans);
            await store.ClearAsync();
            Assert.Empty(await store.LoadAsync());
        }
        finally
        {
            SafeDeleteDirectory(directory);
        }
    }

    private static Task TestNetworkHistoryIdentity()
    {
        var catalog = new NetworkHistoryCatalog();
        var history = new List<NetworkHistoryRecord>();
        var target = TestTarget();
        var now = DateTimeOffset.Now;
        var first = catalog.Observe(history, target,
            [new DeviceObservation("192.168.1.1", "AA:BB:CC:00:00:01", null, null,
                ConnectionKind.Wired, ObservationSource.NeighborCache, [], now, PresenceEvidence.ConfirmedOnline)], now);
        first.Devices.Add(new DeviceRecord { Key = "ip:192.168.1.50", IpAddress = "192.168.1.50" });

        var second = catalog.Observe(history, target with
        {
            Ssid = "OtherWifi",
            Bssid = "AA:BB:CC:00:00:02"
        },
            [new DeviceObservation("192.168.1.1", "AA:BB:CC:00:00:02", null, null,
                ConnectionKind.Wired, ObservationSource.NeighborCache, [], now.AddMinutes(1), PresenceEvidence.ConfirmedOnline)], now.AddMinutes(1));
        second.Devices.Add(new DeviceRecord { Key = "ip:192.168.1.50", IpAddress = "192.168.1.50" });

        Assert.Equal(2, history.Count);
        Assert.False(ReferenceEquals(first, second));
        Assert.Equal("AA:BB:CC:00:00:01", first.GatewayMacAddress);
        Assert.Equal("AA:BB:CC:00:00:02", second.GatewayMacAddress);
        Assert.Single(first.Devices);
        Assert.Single(second.Devices);
        return Task.CompletedTask;
    }

    private static async Task TestNetworkHistoryMigration()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var paths = new AppPaths(directory);
            await new DeviceHistoryStore(paths).SaveAsync(
            [
                new DeviceRecord
                {
                    Key = "mac:AA:BB:CC:DD:EE:09",
                    MacAddress = "AA:BB:CC:DD:EE:09",
                    Status = DeviceStatus.Online,
                    FirstSeenAt = DateTimeOffset.Now.AddDays(-2),
                    LastSeenAt = DateTimeOffset.Now.AddDays(-1)
                }
            ]);

            var store = new NetworkHistoryStore(paths);
            var migrated = await store.LoadAsync();
            Assert.Single(migrated);
            Assert.Equal("legacy-unclassified", migrated[0].Id);
            Assert.Single(migrated[0].Devices);
            Assert.Equal(DeviceStatus.Unknown, migrated[0].Devices[0].Status);

            migrated[0].Devices[0].Status = DeviceStatus.Online;
            await store.SaveAsync(migrated);
            var reloaded = await store.LoadAsync();
            Assert.Equal(DeviceStatus.Unknown, reloaded[0].Devices[0].Status);
            await store.ClearAsync();
            Assert.Empty(await store.LoadAsync());
        }
        finally
        {
            SafeDeleteDirectory(directory);
        }
    }

    private static async Task TestCredentialProtection()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var directory = CreateTemporaryDirectory();
        try
        {
            var store = new ProtectedCredentialStore(new AppPaths(directory));
            var credentials = new RouterCredentials("user", "not-written-as-plain-text");
            await store.SaveAsync("profile01", credentials);
            var path = Path.Combine(directory, "credentials", "profile01.bin");
            Assert.False(Convert.ToHexString(await File.ReadAllBytesAsync(path))
                .Contains(Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(credentials.Password)), StringComparison.Ordinal));
            var loaded = await store.LoadAsync("profile01");
            Assert.Equal(credentials, loaded);
            await store.DeleteAsync("profile01");
            Assert.False(File.Exists(path));
        }
        finally
        {
            SafeDeleteDirectory(directory);
        }
    }

    private static Task TestPrivateGatewayGuard()
    {
        Assert.True(PrivateGatewayGuard.TryValidate("http://192.168.1.1", out var address, out _));
        Assert.Equal("192.168.1.1", address!.Host);
        Assert.False(PrivateGatewayGuard.TryValidate("https://8.8.8.8", out _, out _));
        Assert.False(PrivateGatewayGuard.TryValidate("https://example.com", out _, out _));
        Assert.False(PrivateGatewayGuard.TryValidate("http://user:pass@192.168.1.1", out _, out _));
        Assert.False(PrivateGatewayGuard.TryValidate("http://192.168.1.2",
            IPAddress.Parse("192.168.1.1"), out _, out _));
        Assert.True(PrivateGatewayGuard.TryValidate("http://192.168.1.1",
            IPAddress.Parse("192.168.1.1"), out _, out _));
        return Task.CompletedTask;
    }

    private static async Task TestRouterFirstUseBinding()
    {
        var adapter = new FakeRouterAdapter("fingerprint-new");
        var service = new RouterAccessService(
            new RouterAdapterRegistry([adapter]), new FakeNeighborService());
        var target = TestTarget();
        var profile = new RouterProfile { BaseAddress = "http://192.168.1.1", Username = "user" };
        var credentials = new RouterCredentials("user", "secret");

        var pending = await service.ReadAsync(target, profile, credentials, false, CancellationToken.None);
        Assert.True(pending.RequiresAuthorization);
        Assert.Equal(0, adapter.LoginCount);
        Assert.NotNull(pending.UpdatedProfile);

        var allowed = await service.ReadAsync(target, pending.UpdatedProfile!, credentials, true, CancellationToken.None);
        Assert.True(allowed.Succeeded);
        Assert.Equal(1, adapter.LoginCount);
        Assert.Single(allowed.Observations);
        Assert.Equal(ObservationSource.Router, allowed.Observations[0].Source);
    }

    private static async Task TestRouterFingerprintMismatch()
    {
        var adapter = new FakeRouterAdapter("fingerprint-new");
        var service = new RouterAccessService(
            new RouterAdapterRegistry([adapter]), new FakeNeighborService());
        var profile = new RouterProfile
        {
            BaseAddress = "http://192.168.1.1",
            Username = "user",
            AdapterId = adapter.Id,
            BoundFingerprint = "fingerprint-old"
        };
        var result = await service.ReadAsync(TestTarget(), profile, new RouterCredentials("user", "secret"), false, CancellationToken.None);
        Assert.True(result.RequiresAuthorization);
        Assert.Equal(0, adapter.LoginCount);
        Assert.Equal("fingerprint-new", result.UpdatedProfile?.BoundFingerprint);
    }

    private static async Task TestHuaweiHttpFlow()
    {
        await using var server = await FakeHuaweiServer.StartAsync();
        var adapter = new HuaweiHn8546X6Adapter();
        var probe = await adapter.ProbeAsync(server.BaseAddress, CancellationToken.None);
        Assert.True(probe.IsSupported);
        Assert.Equal("HN8546X6-30", probe.Model);

        const string password = "private-test-secret";
        var login = await adapter.LoginAsync(server.BaseAddress, new RouterCredentials("user", password), probe.Fingerprint,
            CancellationToken.None);
        Assert.True(login.Success);
        Assert.False(login.Message.Contains(password, StringComparison.Ordinal));
        Assert.Contains($"PassWord={Convert.ToBase64String(Encoding.ASCII.GetBytes(password))}",
            WebUtility.UrlDecode(server.LastLoginBody));
        Assert.Contains("Cookie=body:Language:chinese:id=-1", server.LastCookieHeader);
        Assert.NotNull(login.Session);
        var read = await adapter.ReadClientsAsync(login.Session!, CancellationToken.None);
        Assert.True(read.Success);
        Assert.Single(read.Clients);
        Assert.Equal("AA:BB:CC:DD:EE:55", MacAddress.Normalize(read.Clients[0].MacAddress));
        Assert.Equal(ConnectionKind.Wireless, read.Clients[0].ConnectionKind);
        await adapter.LogoutAsync(login.Session!, CancellationToken.None);
        await login.Session!.DisposeAsync();
    }

    private static async Task TestScanCoordinatorCancellation()
    {
        var scanner = new CancellableScanner();
        var coordinator = new ScanCoordinator(scanner, new RouterAccessService(new RouterAdapterRegistry([])));
        using var cancellation = new CancellationTokenSource(80);
        var request = new ScanRequest(TestTarget(), ScanMode.Deep, TestTarget().DefaultRange);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            coordinator.ScanAsync(request, null, null, cancellation.Token));
        Assert.Equal(ScanMode.Deep, scanner.SeenMode);
    }

    private static Task TestWeakEvidenceDoesNotReviveOffline()
    {
        var now = DateTimeOffset.Now;
        var history = new[]
        {
            new DeviceRecord
            {
                Key = "mac:AA:BB:CC:DD:EE:80",
                MacAddress = "AA:BB:CC:DD:EE:80",
                IpAddress = "192.168.1.80",
                Status = DeviceStatus.Offline,
                FirstSeenAt = now.AddDays(-1),
                LastSeenAt = now.AddHours(-1),
                LastConfirmedSource = ObservationSource.NeighborCache,
                ConsecutiveMissedScans = 2
            }
        };
        var result = new DeviceMerger(new VendorLookup()).Merge(history,
        [
            new DeviceObservation("192.168.1.80", "AA:BB:CC:DD:EE:80", null, null,
                ConnectionKind.Unknown, ObservationSource.NeighborCache, [], now, PresenceEvidence.Weak)
        ], Coverage(ObservationSource.NeighborCache), now);

        Assert.Equal(DeviceStatus.Offline, Assert.Single(result).Status);
        Assert.True(result[0].ConsecutiveMissedScans >= 2);
        return Task.CompletedTask;
    }

    private static Task TestIpReuseIsolation()
    {
        var now = DateTimeOffset.Now;
        var oldDevice = new DeviceRecord
        {
            Key = "mac:AA:BB:CC:DD:EE:81",
            MacAddress = "AA:BB:CC:DD:EE:81",
            IpAddress = "192.168.1.81",
            Nickname = "旧设备",
            FirstSeenAt = now.AddDays(-2),
            LastSeenAt = now.AddDays(-1)
        };
        var result = new DeviceMerger(new VendorLookup()).Merge([oldDevice],
        [
            new DeviceObservation("192.168.1.81", null, "new-device.local", null,
                ConnectionKind.Unknown, ObservationSource.Mdns, ["mDNS"], now,
                PresenceEvidence.ConfirmedOnline)
        ], Coverage(ObservationSource.Mdns), now);

        Assert.Equal(2, result.Count);
        var newDevice = result.Single(item => item.HostName == "new-device.local");
        Assert.Null(newDevice.MacAddress);
        Assert.Null(newDevice.Nickname);
        Assert.Equal("旧设备", result.Single(item => item.MacAddress is not null).Nickname);
        return Task.CompletedTask;
    }

    private static async Task TestNeighborFailureCoverage()
    {
        var scanner = new LocalNetworkScanner(neighborService: new FailingNeighborService());
        var target = TestTarget();
        var outcome = await scanner.ScanAsync(
            new ScanRequest(target, ScanMode.Quick, target.DefaultRange), CancellationToken.None);
        var coverage = ScanCoverage.From(outcome.SourceExecutions);
        Assert.True(coverage.Covers(ObservationSource.LocalHost));
        Assert.False(coverage.Covers(ObservationSource.NeighborCache));
        Assert.Contains(outcome.Errors, error => error.Source == "Windows 邻居表");
    }

    private static Task TestUnknownNetworkIdentity()
    {
        var catalog = new NetworkHistoryCatalog();
        var history = new List<NetworkHistoryRecord>();
        var target = TestTarget() with { Ssid = "WLAN（SSID 不可用）", Bssid = null };
        catalog.Observe(history, target, [], DateTimeOffset.Now);
        catalog.Observe(history, target, [], DateTimeOffset.Now.AddMinutes(1));
        Assert.Equal(2, history.Count);
        return Task.CompletedTask;
    }

    private static Task TestUnknownSsidGatewayMatch()
    {
        var catalog = new NetworkHistoryCatalog();
        var history = new List<NetworkHistoryRecord>();
        var target = TestTarget() with { Ssid = "WLAN（SSID 不可用）", Bssid = null };
        var now = DateTimeOffset.Now;
        var observations = GatewayObservation("AA:BB:CC:00:00:11", now);
        var first = catalog.Observe(history, target, observations, now);

        var match = catalog.FindExisting(history, target, observations, preferredRecordId: null);
        var second = catalog.Observe(history, target, observations, now.AddMinutes(1));

        Assert.Same(first, match);
        Assert.Same(first, second);
        Assert.Single(history);
        return Task.CompletedTask;
    }

    private static Task TestBssidRoaming()
    {
        var catalog = new NetworkHistoryCatalog();
        var history = new List<NetworkHistoryRecord>();
        var now = DateTimeOffset.Now;
        var observations = GatewayObservation("AA:BB:CC:00:00:11", now);
        var first = catalog.Observe(history, TestTarget() with { Bssid = "AA:BB:CC:00:10:01" }, observations, now);
        var second = catalog.Observe(
            history,
            TestTarget() with { Bssid = "AA:BB:CC:00:10:02" },
            observations,
            now.AddMinutes(1));

        Assert.Same(first, second);
        Assert.Single(history);
        return Task.CompletedTask;
    }

    private static Task TestSameSsidDifferentGateway()
    {
        var catalog = new NetworkHistoryCatalog();
        var history = new List<NetworkHistoryRecord>();
        var now = DateTimeOffset.Now;
        catalog.Observe(history, TestTarget(), GatewayObservation("AA:BB:CC:00:00:11", now), now);
        catalog.Observe(
            history,
            TestTarget() with { Bssid = "AA:BB:CC:00:10:02" },
            GatewayObservation("AA:BB:CC:00:00:22", now.AddMinutes(1)),
            now.AddMinutes(1));

        Assert.Equal(2, history.Count);
        return Task.CompletedTask;
    }

    private static Task TestDuplicateNetworkConsolidation()
    {
        var catalog = new NetworkHistoryCatalog();
        var now = DateTimeOffset.Now;
        var older = new NetworkHistoryRecord
        {
            Ssid = "WLAN（SSID 不可用）",
            CustomName = "家里 Wi-Fi",
            Cidr = "192.168.1.0/24",
            Gateway = "192.168.1.1",
            GatewayMacAddress = "AA:BB:CC:00:00:11",
            FirstSeenAt = now.AddDays(-2),
            LastSeenAt = now.AddDays(-1),
            Devices =
            [
                new DeviceRecord
                {
                    Key = "mac:AA:BB:CC:DD:EE:01",
                    MacAddress = "AA:BB:CC:DD:EE:01",
                    Nickname = "客厅电视",
                    FirstSeenAt = now.AddDays(-2),
                    LastSeenAt = now.AddDays(-1)
                }
            ]
        };
        var newer = new NetworkHistoryRecord
        {
            Ssid = "WLAN（SSID 不可用）",
            Cidr = "192.168.1.0/24",
            Gateway = "192.168.1.1",
            GatewayMacAddress = "AA:BB:CC:00:00:11",
            FirstSeenAt = now.AddHours(-2),
            LastSeenAt = now.AddHours(-1)
        };
        var history = new List<NetworkHistoryRecord> { older, newer };

        var canonical = catalog.Observe(
            history,
            TestTarget() with { Ssid = "WLAN（SSID 不可用）", Bssid = null },
            GatewayObservation("AA:BB:CC:00:00:11", now),
            now);

        Assert.Single(history);
        Assert.Same(newer, canonical);
        Assert.Equal(now.AddDays(-2), canonical.FirstSeenAt);
        Assert.Equal("家里 Wi-Fi", canonical.CustomName);
        Assert.Equal("客厅电视", Assert.Single(canonical.Devices).Nickname);
        return Task.CompletedTask;
    }

    private static Task TestUnidentifiedLookupDoesNotCreate()
    {
        var catalog = new NetworkHistoryCatalog();
        var history = new List<NetworkHistoryRecord>();
        var target = TestTarget() with { Ssid = "WLAN（SSID 不可用）", Bssid = null };

        Assert.Null(catalog.FindExisting(history, target, [], preferredRecordId: null));
        Assert.False(catalog.HasStableIdentity(target, []));
        Assert.Empty(history);
        return Task.CompletedTask;
    }

    private static IReadOnlyList<DeviceObservation> GatewayObservation(string macAddress, DateTimeOffset observedAt) =>
    [
        new DeviceObservation(
            "192.168.1.1",
            macAddress,
            null,
            null,
            ConnectionKind.Wired,
            ObservationSource.ActiveProbe,
            [],
            observedAt,
            PresenceEvidence.ConfirmedOnline)
    ];

    private static Task TestNetworkDisplayNames()
    {
        Assert.Equal("HomeWifi", NetworkDisplayName.Resolve(
            null, "HomeWifi", "02:11:22:33:44:36", null, "192.168.1.1"));
        Assert.Equal("Wi-Fi · 33:44:36", NetworkDisplayName.Resolve(
            null, "WLAN（SSID 不可用）", "02:11:22:33:44:36", null, "192.168.1.1"));
        Assert.Equal("公司网络", NetworkDisplayName.Resolve(
            " 公司网络 ", "WLAN（SSID 不可用）", "02:11:22:33:44:36", null, "192.168.1.1"));
        Assert.Equal("Wi-Fi · 33:44:36", (TestTarget() with
        {
            Ssid = "WLAN（SSID 不可用）",
            Bssid = null,
            GatewayMacAddress = "02:11:22:33:44:36"
        }).AutomaticName);
        return Task.CompletedTask;
    }

    private static async Task TestCustomNetworkNamePersistence()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var store = new NetworkHistoryStore(new AppPaths(directory));
            await store.SaveAsync(
            [
                new NetworkHistoryRecord
                {
                    Ssid = "WLAN（SSID 不可用）",
                    CustomName = "家里 Wi-Fi",
                    Cidr = "192.168.1.0/24",
                    Gateway = "192.168.1.1",
                    GatewayMacAddress = "48:B2:5D:F6:CF:36",
                    FirstSeenAt = DateTimeOffset.Now,
                    LastSeenAt = DateTimeOffset.Now
                }
            ]);

            var loaded = Assert.Single(await store.LoadAsync());
            Assert.Equal("家里 Wi-Fi", loaded.CustomName);
            Assert.Equal("家里 Wi-Fi", loaded.EffectiveName);
        }
        finally
        {
            SafeDeleteDirectory(directory);
        }
    }

    private static async Task TestRouterBlankPresence()
    {
        await using var server = await FakeHuaweiServer.StartAsync(
            "{\"hosts\":[{\"MacAddress\":\"AA:BB:CC:DD:EE:90\",\"IPAddress\":\"192.168.1.90\",\"HostName\":\"phone\",\"Active\":\"\"}]}");
        var adapter = new HuaweiHn8546X6Adapter();
        var probe = await adapter.ProbeAsync(server.BaseAddress, CancellationToken.None);
        var login = await adapter.LoginAsync(server.BaseAddress,
            new RouterCredentials("user", "secret"), probe.Fingerprint, CancellationToken.None);
        var read = await adapter.ReadClientsAsync(login.Session!, CancellationToken.None);
        Assert.True(read.Success);
        Assert.Equal(PresenceEvidence.IdentityOnly, Assert.Single(read.Clients).Presence);
        await login.Session!.DisposeAsync();
    }

    private static async Task TestRouterSchemaChange()
    {
        await using var server = await FakeHuaweiServer.StartAsync("{\"message\":\"ok\"}");
        var adapter = new HuaweiHn8546X6Adapter();
        var probe = await adapter.ProbeAsync(server.BaseAddress, CancellationToken.None);
        var login = await adapter.LoginAsync(server.BaseAddress,
            new RouterCredentials("user", "secret"), probe.Fingerprint, CancellationToken.None);
        var read = await adapter.ReadClientsAsync(login.Session!, CancellationToken.None);
        Assert.False(read.Success);
        Assert.Empty(read.Clients);
        await login.Session!.DisposeAsync();
    }

    private static async Task TestJsonRecoveryAndConcurrency()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var store = new NetworkHistoryStore(new AppPaths(directory));
            var first = new[] { Network("first") };
            var second = new[] { Network("second") };
            await store.SaveAsync(first);
            await store.SaveAsync(second);
            await Task.WhenAll(Enumerable.Range(0, 12).Select(index =>
                store.SaveAsync(index % 2 == 0 ? first : second)));
            var valid = await store.LoadAsync();
            Assert.Single(valid);
            Assert.Equal("profile-" + valid[0].Id, valid[0].RouterProfile?.ProfileId);

            await store.SaveAsync(first);
            await store.SaveAsync(second);
            File.WriteAllText(new AppPaths(directory).NetworkHistoryFile, "{not-json");
            var recovered = await store.LoadAsync();
            Assert.Equal("first", Assert.Single(recovered).Id);
            Assert.Contains(StorageDiagnostics.Drain(), message => message.Contains("备份恢复", StringComparison.Ordinal));
        }
        finally
        {
            SafeDeleteDirectory(directory);
        }

        static NetworkHistoryRecord Network(string id) => new()
        {
            Id = id,
            Ssid = id,
            Cidr = "192.168.1.0/24",
            Gateway = "192.168.1.1",
            FirstSeenAt = DateTimeOffset.Now,
            LastSeenAt = DateTimeOffset.Now,
            RouterProfile = new RouterProfile
            {
                ProfileId = "profile-" + id,
                BaseAddress = "http://192.168.1.1"
            }
        };
    }

    private static Task TestDeviceClassification()
    {
        var classification = new DeviceClassifier().Classify(new DeviceRecord
        {
            Key = "mac:AA:BB:CC:DD:EE:91",
            Services = ["打印服务 · 9100"]
        });
        Assert.Equal(DeviceType.Printer, classification.Type);
        Assert.Equal(ClassificationConfidence.High, classification.Confidence);
        Assert.NotEmpty(classification.Evidence);
        return Task.CompletedTask;
    }

    private static async Task TestRouterAutoLoginNeedsGatewayMac()
    {
        var adapter = new FakeRouterAdapter("fingerprint-current");
        var service = new RouterAccessService(
            new RouterAdapterRegistry([adapter]), new FakeNeighborService(null));
        var profile = new RouterProfile
        {
            BaseAddress = "http://192.168.1.1",
            Username = "user",
            AdapterId = adapter.Id,
            BoundFingerprint = "fingerprint-current",
            BoundGatewayMac = "AA:BB:CC:00:00:01"
        };
        var result = await service.ReadAsync(TestTarget(), profile,
            new RouterCredentials("user", "secret"), false, CancellationToken.None);
        Assert.True(result.RequiresAuthorization);
        Assert.Equal(0, adapter.LoginCount);
    }

    private static async Task TestRouterValidEmptyList()
    {
        await using var server = await FakeHuaweiServer.StartAsync("{\"hosts\":[]}");
        var adapter = new HuaweiHn8546X6Adapter();
        var probe = await adapter.ProbeAsync(server.BaseAddress, CancellationToken.None);
        var login = await adapter.LoginAsync(server.BaseAddress,
            new RouterCredentials("user", "secret"), probe.Fingerprint, CancellationToken.None);
        var read = await adapter.ReadClientsAsync(login.Session!, CancellationToken.None);
        Assert.True(read.Success);
        Assert.Empty(read.Clients);
        await login.Session!.DisposeAsync();
    }

    private static async Task TestRouterLoginFailure()
    {
        var adapter = new FakeRouterAdapter("fingerprint-current", loginSucceeds: false);
        var service = new RouterAccessService(
            new RouterAdapterRegistry([adapter]), new FakeNeighborService());
        var result = await service.ReadAsync(TestTarget(), BoundProfile(adapter),
            new RouterCredentials("user", "wrong"), false, CancellationToken.None);
        Assert.False(result.Succeeded);
        Assert.False(result.RequiresAuthorization);
        Assert.Equal(1, adapter.LoginCount);
    }

    private static async Task TestRouterSessionRefresh()
    {
        var adapter = new FakeRouterAdapter("fingerprint-current", expireFirstRead: true);
        var service = new RouterAccessService(
            new RouterAdapterRegistry([adapter]), new FakeNeighborService());
        var result = await service.ReadAsync(TestTarget(), BoundProfile(adapter),
            new RouterCredentials("user", "secret"), false, CancellationToken.None);
        Assert.True(result.Succeeded);
        Assert.Equal(2, adapter.LoginCount);
        Assert.Equal(2, adapter.ReadCount);
    }

    private static RouterProfile BoundProfile(FakeRouterAdapter adapter) => new()
    {
        BaseAddress = "http://192.168.1.1",
        Username = "user",
        AdapterId = adapter.Id,
        BoundFingerprint = "fingerprint-current",
        BoundGatewayMac = "AA:BB:CC:00:00:01",
        BoundBssid = TestTarget().Bssid
    };

    private static NetworkTarget TestTarget() => new(
        "test-interface", 12345, "WLAN", "TestWifi", "AA:BB:CC:00:00:01",
        IPAddress.Parse("192.168.1.20"), 24, IPAddress.Parse("192.168.1.1"), "AA:BB:CC:00:00:20");

    private static ScanCoverage Coverage(params ObservationSource[] sources) =>
        ScanCoverage.From(sources.Select(source =>
            new SourceExecutionResult(source, ScanSourceStatus.Succeeded)));

    private static string CreateTemporaryDirectory()
    {
        var path = Path.Combine(Path.GetTempPath(), "WifiDevicePanelTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static string CreateTemporaryFile(string content)
    {
        var directory = CreateTemporaryDirectory();
        var path = Path.Combine(directory, "data.csv");
        File.WriteAllText(path, content);
        return path;
    }

    private static void SafeDeleteDirectory(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var allowedRoot = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "WifiDevicePanelTests"));
        if (fullPath.StartsWith(allowedRoot, StringComparison.OrdinalIgnoreCase) && Directory.Exists(fullPath))
        {
            Directory.Delete(fullPath, true);
        }
    }

    private sealed class FakeRouterAdapter : IRouterAdapter
    {
        private readonly string _fingerprint;
        private readonly bool _loginSucceeds;
        private readonly bool _expireFirstRead;

        public FakeRouterAdapter(
            string fingerprint,
            bool loginSucceeds = true,
            bool expireFirstRead = false)
        {
            _fingerprint = fingerprint;
            _loginSucceeds = loginSucceeds;
            _expireFirstRead = expireFirstRead;
        }

        public string Id => "fake-router";
        public string DisplayName => "Fake Router";
        public int LoginCount { get; private set; }
        public int ReadCount { get; private set; }

        public Task<RouterProbeResult> ProbeAsync(Uri baseAddress, CancellationToken cancellationToken) =>
            Task.FromResult(new RouterProbeResult(true, Id, "Fake Router", _fingerprint, "ok"));

        public Task<RouterLoginResult> LoginAsync(Uri baseAddress, RouterCredentials credentials, string fingerprint,
            CancellationToken cancellationToken)
        {
            LoginCount++;
            return _loginSucceeds
                ? Task.FromResult(new RouterLoginResult(true, new FakeSession(baseAddress, fingerprint), "ok"))
                : Task.FromResult(new RouterLoginResult(false, null, "login failed"));
        }

        public Task<RouterReadResult> ReadClientsAsync(IRouterSession session, CancellationToken cancellationToken)
        {
            ReadCount++;
            if (_expireFirstRead && ReadCount == 1)
            {
                return Task.FromResult(new RouterReadResult(false, true, [], "expired"));
            }

            return Task.FromResult(new RouterReadResult(true, false,
                [new RouterClient("192.168.1.50", "AA:BB:CC:DD:EE:50", "phone", ConnectionKind.Wireless,
                    PresenceEvidence.ConfirmedOnline, [])], "ok"));
        }

        public Task<RouterLoginResult> RefreshSessionAsync(IRouterSession expiredSession, RouterCredentials credentials,
            CancellationToken cancellationToken) =>
            LoginAsync(expiredSession.BaseAddress, credentials, expiredSession.Fingerprint, cancellationToken);

        public Task LogoutAsync(IRouterSession session, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class FakeSession(Uri baseAddress, string fingerprint) : IRouterSession
    {
        public Uri BaseAddress { get; } = baseAddress;
        public string Fingerprint { get; } = fingerprint;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FakeNeighborService(string? gatewayMac = "AA:BB:CC:00:00:01") : INeighborService
    {
        public NeighborTableReadResult ReadTable() => new([], true);

        public string? GetMacAddress(IPAddress address, int interfaceIndex) =>
            address.Equals(IPAddress.Parse("192.168.1.1")) ? gatewayMac : null;

        public bool TryResolve(IPAddress destination, IPAddress source, out string? macAddress)
        {
            macAddress = GetMacAddress(destination, 0);
            return macAddress is not null;
        }
    }

    private sealed class FailingNeighborService : INeighborService
    {
        public NeighborTableReadResult ReadTable() => new([], false, "simulated failure");
        public string? GetMacAddress(IPAddress address, int interfaceIndex) => null;
        public bool TryResolve(IPAddress destination, IPAddress source, out string? macAddress)
        {
            macAddress = null;
            return false;
        }
    }

    private sealed class CancellableScanner : ILocalNetworkScanner
    {
        public ScanMode SeenMode { get; private set; }

        public async Task<LocalScanOutcome> ScanAsync(ScanRequest request, CancellationToken cancellationToken)
        {
            SeenMode = request.Mode;
            await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);
            return new LocalScanOutcome([], [],
                [new SourceExecutionResult(ObservationSource.LocalHost, ScanSourceStatus.Succeeded)]);
        }
    }

    private sealed class FakeHuaweiServer : IAsyncDisposable
    {
        private readonly HttpListener _listener;
        private readonly CancellationTokenSource _cancellation = new();
        private readonly Task _worker;
        private readonly string _hostPayload;

        private FakeHuaweiServer(HttpListener listener, Uri baseAddress, string hostPayload)
        {
            _listener = listener;
            BaseAddress = baseAddress;
            _hostPayload = hostPayload;
            _worker = RunAsync();
        }

        public Uri BaseAddress { get; }
        public string LastLoginBody { get; private set; } = string.Empty;
        public string LastCookieHeader { get; private set; } = string.Empty;

        public static Task<FakeHuaweiServer> StartAsync(string? hostPayload = null)
        {
            using var portProbe = new TcpListener(IPAddress.Loopback, 0);
            portProbe.Start();
            var port = ((IPEndPoint)portProbe.LocalEndpoint).Port;
            portProbe.Stop();

            var address = new Uri($"http://127.0.0.1:{port}/");
            var listener = new HttpListener();
            listener.Prefixes.Add(address.ToString());
            listener.Start();
            return Task.FromResult(new FakeHuaweiServer(listener, address, hostPayload ??
                "{\"hosts\":[{\"MacAddress\":\"AA:BB:CC:DD:EE:55\",\"IPAddress\":\"192.168.1.55\",\"HostName\":\"phone\",\"Active\":\"1\",\"InterfaceType\":\"WLAN\",\"Band\":\"5G\"}]}"));
        }

        private async Task RunAsync()
        {
            while (!_cancellation.IsCancellationRequested)
            {
                HttpListenerContext context;
                try
                {
                    context = await _listener.GetContextAsync().WaitAsync(_cancellation.Token);
                }
                catch (Exception exception) when (exception is OperationCanceledException or HttpListenerException or ObjectDisposedException)
                {
                    break;
                }

                var path = context.Request.Url?.AbsolutePath ?? "/";
                if (path == "/login.cgi")
                {
                    using var reader = new StreamReader(context.Request.InputStream, context.Request.ContentEncoding);
                    LastLoginBody = await reader.ReadToEndAsync();
                    LastCookieHeader = context.Request.Headers["Cookie"] ?? string.Empty;
                }

                var body = path switch
                {
                    "/" => "<html><head><title>HN8546X6-30</title><script>function SubmitForm(){ Form.addParameter('PassWord', base64encode(Password.value)); document.cookie='Cookie=body:Language:chinese:id=-1;path=/'; }</script></head><body>Huawei<form action='/login.cgi'><input type='hidden' name='x.X_HW_Token' value='page-token'><input name='UserName'><input type='password' name='PassWord'></form></body></html>",
                    "/asp/GetRandCount.asp" => "test-token",
                    "/login.cgi" => "<html><body>dashboard</body></html>",
                    "/api/system/HostInfo" => _hostPayload,
                    "/logout.cgi" => "ok",
                    _ => "not found"
                };
                context.Response.StatusCode = path is "/" or "/asp/GetRandCount.asp" or "/login.cgi" or
                    "/api/system/HostInfo" or "/logout.cgi" ? 200 : 404;
                context.Response.ContentType = path == "/api/system/HostInfo" ? "application/json" : "text/html";
                var bytes = Encoding.UTF8.GetBytes(body);
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
                context.Response.Close();
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cancellation.Cancel();
            _listener.Stop();
            _listener.Close();
            try
            {
                await _worker;
            }
            catch (OperationCanceledException)
            {
                // Expected during shutdown.
            }

            _cancellation.Dispose();
        }
    }
}

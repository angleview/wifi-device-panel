using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using WifiDevicePanel.Core.Devices;
using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Networking;
using WifiDevicePanel.Core.Persistence;
using WifiDevicePanel.Core.Routers;
using WifiDevicePanel.Core.Security;

namespace WifiDevicePanel.App;

public partial class MainWindow : Window
{
    private readonly AppPaths _paths = new();
    private readonly NetworkTargetDiscovery _targetDiscovery = new();
    private readonly ScanCoordinator _scanCoordinator = new();
    private readonly RouterAccessService _routerAccess = new();
    private readonly INeighborService _neighborService = new WindowsNeighborService();
    private readonly NetworkHistoryCatalog _networkHistoryCatalog = new();
    private readonly DeviceClassifier _deviceClassifier = new();
    private readonly ObservableCollection<DeviceRow> _rows = [];
    private readonly SemaphoreSlim _scanGate = new(1, 1);
    private readonly DispatcherTimer _autoRefreshTimer = new();
    private readonly DispatcherTimer _networkChangeTimer = new() { Interval = TimeSpan.FromSeconds(2) };

    private NetworkHistoryStore _networkHistoryStore = null!;
    private SettingsStore _settingsStore = null!;
    private ICredentialStore _credentialStore = null!;
    private DeviceMerger _deviceMerger = null!;
    private UserSettings _settings = new();
    private List<NetworkHistoryRecord> _networkHistory = [];
    private string? _currentNetworkRecordId;
    private NetworkHistoryRecord? _transientNetworkRecord;
    private DeviceReference? _selectedDevice;
    private bool _updatingNetworkHistorySelector;
    private bool _restoringDeviceSelection;
    private bool _updatingNicknameText;
    private bool _nicknameDirty;
    private RouterCredentials? _runtimeCredentials;
    private string? _runtimeCredentialsProfileId;
    private CancellationTokenSource? _scanCancellation;
    private bool _initialized;
    private bool _updatingNetworkSelector;
    private string? _activeTargetInterfaceId;
    private string? _viewedNetworkChoiceId;

    public MainWindow()
    {
        InitializeComponent();
        DeviceDataGrid.ItemsSource = _rows;
        AutoRefreshComboBox.ItemsSource = new[]
        {
            new AutoRefreshChoice(0, "关闭"),
            new AutoRefreshChoice(30, "30 秒"),
            new AutoRefreshChoice(60, "60 秒"),
            new AutoRefreshChoice(300, "5 分钟")
        };
        _autoRefreshTimer.Tick += async (_, _) => await RedetectNetworksAsync(false, forceScan: true);
        _networkChangeTimer.Tick += async (_, _) =>
        {
            _networkChangeTimer.Stop();
            await RedetectNetworksAsync(false);
        };
        NetworkChange.NetworkAddressChanged += NetworkChange_NetworkAddressChanged;
        StatusFilterComboBox.ItemsSource = new[]
        {
            new StatusFilterChoice(null, "全部状态"),
            new StatusFilterChoice(DeviceStatus.Online, "在线"),
            new StatusFilterChoice(DeviceStatus.Unknown, "未知"),
            new StatusFilterChoice(DeviceStatus.Offline, "离线")
        };
        StatusFilterComboBox.SelectedIndex = 0;
        TypeFilterComboBox.ItemsSource = new[]
        {
            new TypeFilterChoice(null, "全部类型")
        }.Concat(Enum.GetValues<DeviceType>().Select(type =>
            new TypeFilterChoice(type, DeviceRow.TypeName(type)))).ToList();
        TypeFilterComboBox.SelectedIndex = 0;
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        _networkHistoryStore = new NetworkHistoryStore(_paths);
        _settingsStore = new SettingsStore(_paths);
        _credentialStore = new ProtectedCredentialStore(_paths);
        _deviceMerger = new DeviceMerger(new VendorLookup(Path.Combine(AppContext.BaseDirectory, "data", "oui.csv")));

        _settings = await _settingsStore.LoadAsync();
        _networkHistory = (await _networkHistoryStore.LoadAsync()).ToList();
        ScanModeComboBox.SelectedIndex = (int)_settings.ScanMode;
        AutoRefreshComboBox.SelectedItem = AutoRefreshComboBox.Items
            .Cast<AutoRefreshChoice>()
            .FirstOrDefault(item => item.Seconds == _settings.AutoRefreshSeconds) ?? AutoRefreshComboBox.Items[0];
        ShowRecentCheckBox.IsChecked = _settings.ShowRecentDevices;
        RangeTextBox.Text = _settings.CustomRangeCidr ?? string.Empty;

        var targets = await Task.Run(_targetDiscovery.Discover);
        SetNetworkTargets(targets, _settings.SelectedInterfaceId);

        _initialized = true;
        ApplyAutoRefresh();
        RefreshNetworkHistoryChoices(selectCurrent: true);
        RefreshRows();
        UpdateNetworkSummary();

        var storageWarnings = StorageDiagnostics.Drain();
        if (storageWarnings.Count > 0)
        {
            StatusText.Text = string.Join(" ", storageWarnings);
            MessageBox.Show(this, StatusText.Text, "本地数据已恢复",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        if (targets.Count == 0)
        {
            StatusText.Text = "没有发现已连接的实体 Wi-Fi。连接后可点击“重新检测”。";
            RefreshButton.IsEnabled = false;
            return;
        }

        await RunScanAsync(false);
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!ResolveNicknameDraft(true, persistSynchronously: true))
        {
            e.Cancel = true;
            return;
        }

        _autoRefreshTimer.Stop();
        _networkChangeTimer.Stop();
        NetworkChange.NetworkAddressChanged -= NetworkChange_NetworkAddressChanged;
        _scanCancellation?.Cancel();
        CaptureSettings();
        try
        {
            _settingsStore.SaveAsync(_settings).GetAwaiter().GetResult();
        }
        catch
        {
            // Closing the window must not be blocked by a settings write failure.
        }
    }

    private async Task RunScanAsync(bool userInitiated)
    {
        if (!_initialized || NetworkComboBox.SelectedItem is not NetworkTarget target)
        {
            return;
        }

        if (!await _scanGate.WaitAsync(0))
        {
            if (userInitiated)
            {
                StatusText.Text = "上一轮扫描仍在进行；可点击“停止”后重试。";
            }

            return;
        }

        if (!TryBuildRange(target, out var range))
        {
            _scanGate.Release();
            return;
        }

        _scanCancellation = new CancellationTokenSource();
        var cancellationToken = _scanCancellation.Token;
        SetScanningState(true);
        try
        {
            CaptureSettings();
            var mode = SelectedScanMode();
            StatusText.Text = $"正在执行{ModeText(mode)}扫描…";
            var request = new ScanRequest(target, mode, range!);
            var identityObservations = await ResolveGatewayIdentityAsync(target, cancellationToken);
            var existingNetworkRecord = _networkHistoryCatalog.FindExisting(
                _networkHistory,
                target,
                identityObservations,
                _currentNetworkRecordId);
            if (existingNetworkRecord is not null &&
                existingNetworkRecord.RouterProfile is null &&
                _settings.RouterProfile is not null)
            {
                existingNetworkRecord.RouterProfile = _settings.RouterProfile;
                _settings.RouterProfile = null;
            }

            var credentials = await ResolveCredentialsAsync(existingNetworkRecord?.RouterProfile);
            var result = await _scanCoordinator.ScanAsync(
                request, existingNetworkRecord?.RouterProfile, credentials, cancellationToken);
            var observations = identityObservations.Concat(result.Observations).ToList();
            var matchedNetworkRecord = _networkHistoryCatalog.FindExisting(
                _networkHistory, target, observations, existingNetworkRecord?.Id);
            var persistNetwork = matchedNetworkRecord is not null ||
                                 _networkHistoryCatalog.HasStableIdentity(target, observations);
            NetworkHistoryRecord networkRecord;
            if (persistNetwork)
            {
                networkRecord = _networkHistoryCatalog.Observe(
                    _networkHistory,
                    target,
                    observations,
                    result.CompletedAt,
                    matchedNetworkRecord?.Id);
                _currentNetworkRecordId = networkRecord.Id;
                _transientNetworkRecord = null;
                if (networkRecord.RouterProfile is null && _settings.RouterProfile is not null)
                {
                    networkRecord.RouterProfile = _settings.RouterProfile;
                    _settings.RouterProfile = null;
                }
            }
            else
            {
                var transientHistory = _transientNetworkRecord is null
                    ? new List<NetworkHistoryRecord>()
                    : [_transientNetworkRecord];
                networkRecord = _networkHistoryCatalog.Observe(
                    transientHistory,
                    target,
                    observations,
                    result.CompletedAt,
                    _transientNetworkRecord?.Id);
                _transientNetworkRecord = networkRecord;
                _currentNetworkRecordId = null;
            }

            if (result.RouterSucceeded && networkRecord.RouterProfile is not null)
            {
                RouterFooterText.Text = $"路由器：{result.RouterStatus}";
            }

            var coverage = ScanCoverage.From(result.SourceExecutions);
            networkRecord.Devices = _deviceMerger.Merge(
                    networkRecord.Devices,
                    observations,
                    coverage,
                    result.CompletedAt,
                    coverage.Covers(ObservationSource.ServiceProbe))
                .ToList();
            await _networkHistoryStore.SaveAsync(_networkHistory, cancellationToken);
            await _settingsStore.SaveAsync(_settings, cancellationToken);

            RefreshNetworkHistoryChoices();
            UpdateNetworkSummary();
            RefreshRows();
            RouterFooterText.Text = $"路由器：{result.RouterStatus}";
            var errorText = result.Errors.Count == 0 ? string.Empty : $"，{result.Errors.Count} 项可选探测失败";
            var identityText = persistNetwork ? string.Empty : "；网络身份暂未确认，本轮结果未写入网络历史";
            StatusText.Text = $"扫描完成：发现 {result.Observations.Count} 条证据，用时 {result.Duration.TotalSeconds:0.0} 秒{errorText}{identityText}。";
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "扫描已停止；已有历史记录保持不变。";
        }
        catch (Exception exception)
        {
            StatusText.Text = $"扫描失败：{exception.Message}";
        }
        finally
        {
            _scanCancellation.Dispose();
            _scanCancellation = null;
            SetScanningState(false);
            _scanGate.Release();
        }
    }

    private Task<IReadOnlyList<DeviceObservation>> ResolveGatewayIdentityAsync(
        NetworkTarget target,
        CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<DeviceObservation>>(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? gatewayMacAddress = null;
            if (_neighborService.TryResolve(
                    target.Gateway,
                    target.LocalAddress,
                    out var resolvedMacAddress))
            {
                gatewayMacAddress = MacAddress.Normalize(resolvedMacAddress);
            }

            gatewayMacAddress ??= MacAddress.Normalize(target.GatewayMacAddress);
            if (gatewayMacAddress is null)
            {
                return [];
            }

            return
            [
                new DeviceObservation(
                    target.Gateway.ToString(),
                    gatewayMacAddress,
                    null,
                    null,
                    ConnectionKind.Wired,
                    ObservationSource.ActiveProbe,
                    [],
                    DateTimeOffset.Now,
                    PresenceEvidence.ConfirmedOnline)
            ];
        }, cancellationToken);

    private bool TryBuildRange(NetworkTarget target, out Ipv4Range? range)
    {
        range = null;
        var value = RangeTextBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(value))
        {
            range = target.DefaultRange;
            RangeTextBox.Text = range.Cidr;
            return true;
        }

        var parts = value.Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address) || !int.TryParse(parts[1], out var prefix))
        {
            MessageBox.Show(this, "扫描范围格式应为 192.168.1.0/24。", "范围无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }

        try
        {
            range = Ipv4Range.CreateManual(address, prefix);
            if (!range.Contains(target.LocalAddress))
            {
                MessageBox.Show(this, "扫描范围必须包含当前 Wi-Fi 的本机地址。", "范围无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                range = null;
                return false;
            }

            RangeTextBox.Text = range.Cidr;
            return true;
        }
        catch (ArgumentException exception)
        {
            MessageBox.Show(this, exception.Message, "范围无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
    }

    private void RefreshRows()
    {
        var networkRecord = SelectedNetworkHistoryRecord();
        var devices = networkRecord?.Devices ?? [];
        var viewingCurrent = IsViewingCurrentNetwork();
        IEnumerable<DeviceRecord> visibleQuery = !viewingCurrent || _settings.ShowRecentDevices
            ? devices
            : devices.Where(item => item.Status == DeviceStatus.Online).ToList();
        if (StatusFilterComboBox.SelectedItem is StatusFilterChoice { Status: { } status })
        {
            visibleQuery = visibleQuery.Where(item => item.Status == status);
        }

        var search = SearchTextBox.Text.Trim();
        if (!string.IsNullOrWhiteSpace(search))
        {
            visibleQuery = visibleQuery.Where(item => SearchableText(item)
                .Contains(search, StringComparison.CurrentCultureIgnoreCase));
        }

        var classified = visibleQuery
            .Select(record => new
            {
                Record = record,
                Classification = _deviceClassifier.Classify(record, networkRecord?.Gateway)
            });
        if (TypeFilterComboBox.SelectedItem is TypeFilterChoice { Type: { } type })
        {
            classified = classified.Where(item => item.Classification.Type == type);
        }

        var visible = classified.ToList();

        var preserveNicknameDraft = _nicknameDirty &&
                                    networkRecord is not null &&
                                    string.Equals(_selectedDevice?.NetworkId, networkRecord.Id, StringComparison.Ordinal);
        var nicknameHadFocus = NicknameTextBox.IsKeyboardFocusWithin;
        var nicknameSelectionStart = NicknameTextBox.SelectionStart;
        var nicknameSelectionLength = NicknameTextBox.SelectionLength;
        var detailScrollOffset = DetailScrollViewer.VerticalOffset;
        DeviceRow? restoredRow = null;
        _restoringDeviceSelection = true;
        try
        {
            DeviceDataGrid.SelectedCells.Clear();
            DeviceDataGrid.CurrentItem = null;
            _rows.Clear();
            foreach (var item in visible)
            {
                _rows.Add(new DeviceRow(item.Record, item.Classification));
            }

            if (networkRecord is not null && _selectedDevice is not null)
            {
                var restoredRecord = _selectedDevice.Resolve(
                    networkRecord.Id,
                    _rows.Select(item => item.Record));
                restoredRow = restoredRecord is null
                    ? null
                    : _rows.First(item => ReferenceEquals(item.Record, restoredRecord));
                if (restoredRow is not null)
                {
                    _selectedDevice = _selectedDevice.Refresh(networkRecord.Id, restoredRow.Record);
                    DeviceDataGrid.CurrentItem = restoredRow;
                    if (DeviceDataGrid.Columns.Count > 0)
                    {
                        DeviceDataGrid.CurrentCell = new DataGridCellInfo(restoredRow, DeviceDataGrid.Columns[0]);
                        DeviceDataGrid.SelectedCells.Add(DeviceDataGrid.CurrentCell);
                    }
                }
            }
        }
        finally
        {
            _restoringDeviceSelection = false;
        }

        DeviceCountText.Text = viewingCurrent
            ? $"在线 {devices.Count(item => item.Status == DeviceStatus.Online)} · 共 {visible.Count} 台"
            : $"历史设备 {visible.Count} 台";
        ShowRecentCheckBox.IsEnabled = viewingCurrent;
        var persistentNetwork = networkRecord is not null && _networkHistory.Contains(networkRecord);
        SaveNetworkNameButton.IsEnabled = persistentNetwork;
        NetworkNameTextBox.IsEnabled = persistentNetwork;
        if (!NetworkNameTextBox.IsKeyboardFocusWithin)
        {
            NetworkNameTextBox.Text = persistentNetwork ? networkRecord!.CustomName ?? string.Empty : string.Empty;
        }

        UpdateViewedNetworkSummary(networkRecord, viewingCurrent);
        if (restoredRow is not null)
        {
            ShowDeviceDetails(restoredRow.Record, preserveNicknameDraft);
            RestoreDetailInteraction(
                restoredRow.Record,
                detailScrollOffset,
                nicknameHadFocus,
                nicknameSelectionStart,
                nicknameSelectionLength);
        }
        else
        {
            ClearDeviceSelection(clearGridSelection: false);
        }
    }

    private void RefreshNetworkHistoryChoices(bool selectCurrent = false)
    {
        if (!_initialized || NetworkComboBox.SelectedItem is not NetworkTarget target)
        {
            return;
        }

        var previous = HistoryNetworkComboBox.SelectedItem as NetworkHistoryChoice;
        var actualCidr = new Ipv4Range(target.LocalAddress, target.PrefixLength).Cidr;
        var currentRecord = _networkHistory.FirstOrDefault(item =>
                                string.Equals(item.Id, _currentNetworkRecordId, StringComparison.Ordinal)) ??
                            _transientNetworkRecord;
        var currentName = currentRecord?.EffectiveName ?? target.AutomaticName;
        var choices = new List<NetworkHistoryChoice>
        {
            new(null, true, $"当前：{currentName} · {actualCidr}")
        };
        choices.AddRange(_networkHistory
            .Where(item => !string.Equals(item.Id, _currentNetworkRecordId, StringComparison.Ordinal))
            .OrderByDescending(item => item.LastSeenAt)
            .Select(item => new NetworkHistoryChoice(
                item.Id,
                false,
                $"{item.EffectiveName} · {item.Cidr} · {item.LastSeenAt:MM-dd HH:mm}")));

        _updatingNetworkHistorySelector = true;
        try
        {
            HistoryNetworkComboBox.ItemsSource = choices;
            if (!selectCurrent && previous is { IsCurrent: false })
            {
                HistoryNetworkComboBox.SelectedItem = choices.FirstOrDefault(item =>
                    string.Equals(item.NetworkId, previous.NetworkId, StringComparison.Ordinal));
            }

            HistoryNetworkComboBox.SelectedItem ??= choices[0];
            _viewedNetworkChoiceId = (HistoryNetworkComboBox.SelectedItem as NetworkHistoryChoice)?.NetworkId ?? "current";
        }
        finally
        {
            _updatingNetworkHistorySelector = false;
        }
    }

    private NetworkHistoryRecord? SelectedNetworkHistoryRecord()
    {
        var selected = HistoryNetworkComboBox.SelectedItem as NetworkHistoryChoice;
        if (selected is not { IsCurrent: false } && _currentNetworkRecordId is null)
        {
            return _transientNetworkRecord;
        }

        var id = selected is { IsCurrent: false } ? selected.NetworkId : _currentNetworkRecordId;
        return id is null
            ? null
            : _networkHistory.FirstOrDefault(item => string.Equals(item.Id, id, StringComparison.Ordinal));
    }

    private bool IsViewingCurrentNetwork() =>
        HistoryNetworkComboBox.SelectedItem is not NetworkHistoryChoice { IsCurrent: false };

    private void UpdateViewedNetworkSummary(NetworkHistoryRecord? record, bool viewingCurrent)
    {
        if (record is null)
        {
            ViewedNetworkSummaryText.Text = viewingCurrent
                ? "当前网络将在本轮扫描后写入本地历史。"
                : string.Empty;
            return;
        }

        var gatewayMac = string.IsNullOrWhiteSpace(record.GatewayMacAddress) ? "未知" : record.GatewayMacAddress;
        var bssid = string.IsNullOrWhiteSpace(record.Bssid) ? "未知" : record.Bssid;
        ViewedNetworkSummaryText.Text =
            $"名称 {record.EffectiveName} · SSID {record.Ssid} · 网关 {record.Gateway} · " +
            $"BSSID {bssid} · 网关 MAC {gatewayMac} · " +
            $"首次 {record.FirstSeenAt:yyyy-MM-dd HH:mm} · 最后 {record.LastSeenAt:yyyy-MM-dd HH:mm}";
    }

    private void UpdateNetworkSummary()
    {
        if (NetworkComboBox.SelectedItem is not NetworkTarget target)
        {
            NetworkSummaryText.Text = "未连接实体 Wi-Fi";
            return;
        }

        var networkRecord = _networkHistory.FirstOrDefault(item =>
                                string.Equals(item.Id, _currentNetworkRecordId, StringComparison.Ordinal)) ??
                            _transientNetworkRecord;
        var displayName = networkRecord?.EffectiveName ?? target.AutomaticName;
        NetworkSummaryText.Text = $"{displayName} · 本机 {target.LocalAddress}/{target.PrefixLength} · 网关 {target.Gateway}";
        RangeTextBox.Text = Ipv4Range.RestoreOrDefault(
            RangeTextBox.Text,
            target.LocalAddress,
            target.PrefixLength).Cidr;

        var profile = networkRecord?.RouterProfile;
        RouterFooterText.Text = profile is null
            ? "路由器：未配置"
            : $"路由器：{profile.Model ?? "已配置"}";
    }

    private void SetScanningState(bool scanning)
    {
        ScanProgressBar.Visibility = scanning ? Visibility.Visible : Visibility.Collapsed;
        StopButton.IsEnabled = scanning;
        RefreshButton.IsEnabled = !scanning;
        NetworkComboBox.IsEnabled = !scanning;
        ScanModeComboBox.IsEnabled = !scanning;
        RangeTextBox.IsEnabled = !scanning;
    }

    private void CaptureSettings()
    {
        if (!_initialized)
        {
            return;
        }

        _settings.SelectedInterfaceId = (NetworkComboBox.SelectedItem as NetworkTarget)?.InterfaceId;
        _settings.ScanMode = SelectedScanMode();
        _settings.ShowRecentDevices = ShowRecentCheckBox.IsChecked == true;
        _settings.AutoRefreshSeconds = (AutoRefreshComboBox.SelectedItem as AutoRefreshChoice)?.Seconds ?? 0;
        _settings.CustomRangeCidr = RangeTextBox.Text.Trim();
    }

    private ScanMode SelectedScanMode() => ScanModeComboBox.SelectedIndex switch
    {
        0 => ScanMode.Quick,
        2 => ScanMode.Deep,
        _ => ScanMode.Standard
    };

    private async Task<RouterCredentials?> ResolveCredentialsAsync(RouterProfile? profile)
    {
        if (profile is null)
        {
            return null;
        }

        if (string.Equals(_runtimeCredentialsProfileId, profile.ProfileId, StringComparison.Ordinal) &&
            _runtimeCredentials is not null)
        {
            return _runtimeCredentials;
        }

        if (!profile.RememberCredentials)
        {
            return null;
        }

        _runtimeCredentials = await _credentialStore.LoadAsync(profile.ProfileId);
        _runtimeCredentialsProfileId = _runtimeCredentials is null ? null : profile.ProfileId;
        return _runtimeCredentials;
    }

    private async void RouterSettingsButton_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkComboBox.SelectedItem is not NetworkTarget target)
        {
            MessageBox.Show(this, "请先连接并选择实体 Wi-Fi。", "无法设置",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (!ResolveNicknameDraft(true))
        {
            return;
        }

        var identityObservations = await ResolveGatewayIdentityAsync(target, CancellationToken.None);
        var networkRecord = _networkHistoryCatalog.FindExisting(
            _networkHistory, target, identityObservations, _currentNetworkRecordId);
        if (networkRecord is null && !_networkHistoryCatalog.HasStableIdentity(target, identityObservations))
        {
            MessageBox.Show(this,
                "暂时无法确认当前网络身份。请先点击“立即刷新”，待网关可访问后再配置路由器。",
                "网络身份未确认", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        networkRecord ??= _networkHistoryCatalog.Observe(
            _networkHistory, target, identityObservations, DateTimeOffset.Now);
        _currentNetworkRecordId = networkRecord.Id;
        _transientNetworkRecord = null;
        if (networkRecord.RouterProfile is null && _settings.RouterProfile is not null)
        {
            networkRecord.RouterProfile = _settings.RouterProfile;
            _settings.RouterProfile = null;
        }

        var credentials = await ResolveCredentialsAsync(networkRecord.RouterProfile);
        var dialog = new RouterSettingsWindow(
            target, networkRecord.RouterProfile, credentials, _routerAccess, _credentialStore)
        {
            Owner = this
        };
        dialog.ShowDialog();
        if (!dialog.Changed)
        {
            return;
        }

        networkRecord.RouterProfile = dialog.UpdatedProfile;
        _runtimeCredentials = dialog.RuntimeCredentials;
        _runtimeCredentialsProfileId = dialog.UpdatedProfile?.ProfileId;
        await _networkHistoryStore.SaveAsync(_networkHistory);
        await _settingsStore.SaveAsync(_settings);
        RouterFooterText.Text = dialog.Cleared
            ? "路由器：未配置"
            : $"路由器：{dialog.StatusSummary}";
        RefreshNetworkHistoryChoices();
    }

    private async void SaveNicknameButton_Click(object sender, RoutedEventArgs e)
    {
        if (!SaveNicknameInMemory())
        {
            return;
        }

        await _networkHistoryStore.SaveAsync(_networkHistory);
        RefreshRows();
        StatusText.Text = "设备昵称已保存。";
    }

    private async void SaveNetworkNameButton_Click(object sender, RoutedEventArgs e)
    {
        var networkRecord = SelectedNetworkHistoryRecord();
        if (networkRecord is null || !_networkHistory.Contains(networkRecord))
        {
            StatusText.Text = "当前网络身份尚未确认，暂时不能保存网络名称。";
            return;
        }

        networkRecord.CustomName = string.IsNullOrWhiteSpace(NetworkNameTextBox.Text)
            ? null
            : NetworkNameTextBox.Text.Trim();
        await _networkHistoryStore.SaveAsync(_networkHistory);
        RefreshNetworkHistoryChoices();
        UpdateNetworkSummary();
        RefreshRows();
        StatusText.Text = networkRecord.CustomName is null
            ? "已恢复自动网络名称。"
            : $"网络名称已保存为“{networkRecord.CustomName}”。";
    }

    private bool SaveNicknameInMemory()
    {
        if (_selectedDevice is null)
        {
            return false;
        }

        var networkRecord = _networkHistory.FirstOrDefault(item =>
            string.Equals(item.Id, _selectedDevice.NetworkId, StringComparison.Ordinal));
        if (networkRecord is null &&
            string.Equals(_transientNetworkRecord?.Id, _selectedDevice.NetworkId, StringComparison.Ordinal))
        {
            StatusText.Text = "当前网络身份尚未确认，昵称暂时不能写入历史。";
            return false;
        }

        var record = networkRecord is null
            ? null
            : _selectedDevice.Resolve(networkRecord.Id, networkRecord.Devices);
        if (record is null)
        {
            ClearDeviceSelection();
            return false;
        }

        record.Nickname = string.IsNullOrWhiteSpace(NicknameTextBox.Text) ? null : NicknameTextBox.Text.Trim();
        _selectedDevice = _selectedDevice.Refresh(networkRecord!.Id, record);
        _nicknameDirty = false;
        return true;
    }

    private bool ResolveNicknameDraft(bool prompt, bool persistSynchronously = false)
    {
        if (!_nicknameDirty)
        {
            return true;
        }

        var decision = prompt
            ? MessageBox.Show(this, "昵称尚未保存。是否保存后继续？", "未保存的昵称",
                MessageBoxButton.YesNoCancel, MessageBoxImage.Question)
            : MessageBoxResult.No;
        if (decision == MessageBoxResult.Cancel)
        {
            return false;
        }

        if (decision == MessageBoxResult.Yes && SaveNicknameInMemory())
        {
            if (persistSynchronously)
            {
                _networkHistoryStore.SaveAsync(_networkHistory).GetAwaiter().GetResult();
            }
            else
            {
                _ = _networkHistoryStore.SaveAsync(_networkHistory);
            }
        }
        else
        {
            _nicknameDirty = false;
        }

        return true;
    }

    private async void ClearHistoryButton_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "这会删除全部网络历史、设备历史、昵称和首次发现时间，是否继续？", "清除全部历史",
                MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        foreach (var profile in _networkHistory.Select(item => item.RouterProfile)
                     .Append(_settings.RouterProfile)
                     .Where(item => item is not null)
                     .Cast<RouterProfile>())
        {
            await _credentialStore.DeleteAsync(profile.ProfileId);
        }

        _networkHistory.Clear();
        _settings.RouterProfile = null;
        _currentNetworkRecordId = null;
        _transientNetworkRecord = null;
        _runtimeCredentials = null;
        _runtimeCredentialsProfileId = null;
        await _networkHistoryStore.ClearAsync();
        await new DeviceHistoryStore(_paths).ClearAsync();
        await _settingsStore.SaveAsync(_settings);
        RefreshNetworkHistoryChoices(selectCurrent: true);
        ClearDeviceSelection();
        RefreshRows();
        StatusText.Text = "全部网络和设备历史已清除。";
    }

    private async void DeleteSelectedDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ResolveNicknameDraft(true))
        {
            return;
        }

        var networkRecord = SelectedNetworkHistoryRecord();
        if (networkRecord is null)
        {
            return;
        }

        var selected = DeviceDataGrid.SelectedCells
            .Select(cell => cell.Item as DeviceRow)
            .Where(row => row is not null)
            .Cast<DeviceRow>()
            .Distinct()
            .Select(row => row.Record)
            .ToList();
        if (selected.Count == 0 && CurrentDeviceRow() is { } current)
        {
            selected.Add(current.Record);
        }

        if (selected.Count == 0)
        {
            StatusText.Text = "请先选择要删除的设备记录。";
            return;
        }

        if (MessageBox.Show(this, $"从此网络历史中删除选中的 {selected.Count} 台设备？",
                "删除设备记录", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        foreach (var record in selected)
        {
            networkRecord.Devices.Remove(record);
        }

        ClearDeviceSelection();
        await _networkHistoryStore.SaveAsync(_networkHistory);
        RefreshRows();
        StatusText.Text = $"已删除 {selected.Count} 台设备记录。";
    }

    private async void DeleteNetworkButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ResolveNicknameDraft(true))
        {
            return;
        }

        var record = SelectedNetworkHistoryRecord();
        if (record is null)
        {
            StatusText.Text = "当前网络尚未形成历史记录。";
            return;
        }

        if (MessageBox.Show(this,
                $"删除“{record.Ssid}”的网络记录、设备昵称和路由器配置？",
                "删除网络记录", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        if (record.RouterProfile is not null)
        {
            await _credentialStore.DeleteAsync(record.RouterProfile.ProfileId);
        }

        if (ReferenceEquals(record, _transientNetworkRecord))
        {
            _transientNetworkRecord = null;
        }
        else
        {
            _networkHistory.Remove(record);
        }

        if (string.Equals(_currentNetworkRecordId, record.Id, StringComparison.Ordinal))
        {
            _currentNetworkRecordId = null;
        }

        _runtimeCredentials = null;
        _runtimeCredentialsProfileId = null;
        ClearDeviceSelection();
        await _networkHistoryStore.SaveAsync(_networkHistory);
        RefreshNetworkHistoryChoices(selectCurrent: true);
        RefreshRows();
        StatusText.Text = "网络历史记录已删除；若仍连接该网络，下次扫描会创建新记录。";
    }

    private void DeviceDataGrid_SelectedCellsChanged(object sender, SelectedCellsChangedEventArgs e)
    {
        var preferredRow = DeviceDataGrid.CurrentCell.Item as DeviceRow ??
                           e.AddedCells.LastOrDefault().Item as DeviceRow;
        TrackCurrentDeviceSelection(preferredRow);
    }

    private DeviceRow? CurrentDeviceRow() =>
        DeviceDataGrid.CurrentCell.Item as DeviceRow ??
        DeviceDataGrid.CurrentItem as DeviceRow ??
        DeviceDataGrid.SelectedCells.LastOrDefault().Item as DeviceRow ??
        DeviceDataGrid.SelectedItem as DeviceRow ??
        ResolveSelectedDeviceRow();

    private DeviceRow? ResolveSelectedDeviceRow()
    {
        var networkRecord = SelectedNetworkHistoryRecord();
        if (_selectedDevice is null || networkRecord is null)
        {
            return null;
        }

        var record = _selectedDevice.Resolve(networkRecord.Id, _rows.Select(item => item.Record));
        return record is null
            ? null
            : _rows.FirstOrDefault(item => ReferenceEquals(item.Record, record));
    }

    private void TrackCurrentDeviceSelection(DeviceRow? preferredRow = null)
    {
        if (_restoringDeviceSelection)
        {
            return;
        }

        var row = preferredRow ?? CurrentDeviceRow();
        var networkRecord = SelectedNetworkHistoryRecord();
        if (row is null || networkRecord is null)
        {
            return;
        }

        var sameDevice = _selectedDevice?.Matches(networkRecord.Id, row.Record) == true;
        if (!sameDevice && !ResolveNicknameDraft(true))
        {
            RestoreSelectedDeviceInGrid();
            return;
        }

        if (!sameDevice)
        {
            _nicknameDirty = false;
        }

        _selectedDevice = DeviceReference.Create(networkRecord.Id, row.Record);
        ShowDeviceDetails(row.Record, sameDevice && _nicknameDirty);
        if (!sameDevice)
        {
            DetailScrollViewer.ScrollToTop();
        }
    }

    private void ClearDeviceSelection(bool clearGridSelection = true)
    {
        _selectedDevice = null;
        _nicknameDirty = false;
        if (clearGridSelection)
        {
            _restoringDeviceSelection = true;
            try
            {
                DeviceDataGrid.SelectedCells.Clear();
                DeviceDataGrid.CurrentItem = null;
            }
            finally
            {
                _restoringDeviceSelection = false;
            }
        }

        ShowDeviceDetails(null);
    }

    private void RestoreSelectedDeviceInGrid()
    {
        var row = ResolveSelectedDeviceRow();
        if (row is null)
        {
            return;
        }

        _restoringDeviceSelection = true;
        try
        {
            DeviceDataGrid.SelectedCells.Clear();
            DeviceDataGrid.CurrentItem = row;
            DeviceDataGrid.CurrentCell = new DataGridCellInfo(row, DeviceDataGrid.Columns[0]);
            DeviceDataGrid.SelectedCells.Add(DeviceDataGrid.CurrentCell);
        }
        finally
        {
            _restoringDeviceSelection = false;
        }
    }

    private void DeviceDataGrid_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.C && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
        {
            e.Handled = true;
            CopySelectedCells();
        }
    }

    private void DeviceDataGrid_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        var element = e.OriginalSource as DependencyObject;
        while (element is not null && element is not DataGridRow)
        {
            element = VisualTreeHelper.GetParent(element);
        }

        if (element is not DataGridRow row || row.Item is not DeviceRow)
        {
            return;
        }

        DeviceDataGrid.CurrentItem = row.Item;
        if (!DeviceDataGrid.SelectedCells.Any(cell => ReferenceEquals(cell.Item, row.Item)))
        {
            DeviceDataGrid.SelectedCells.Clear();
            DeviceDataGrid.SelectedCells.Add(new DataGridCellInfo(row.Item, DeviceDataGrid.Columns[0]));
        }

        TrackCurrentDeviceSelection();
    }

    private void CopySelectedMenuItem_Click(object sender, RoutedEventArgs e) => CopySelectedCells();

    private void CopyDeviceNameMenuItem_Click(object sender, RoutedEventArgs e) =>
        CopyText(CurrentDeviceRow()?.DeviceName, "设备名称");

    private void CopyNicknameMenuItem_Click(object sender, RoutedEventArgs e) =>
        CopyText(CurrentDeviceRow()?.Record.Nickname, "昵称");

    private void CopyIpAddressMenuItem_Click(object sender, RoutedEventArgs e) =>
        CopyText(CurrentDeviceRow()?.Record.IpAddress, "IP 地址");

    private void CopyMacAddressMenuItem_Click(object sender, RoutedEventArgs e) =>
        CopyText(CurrentDeviceRow()?.Record.MacAddress, "MAC 地址");

    private void CopyRowMenuItem_Click(object sender, RoutedEventArgs e)
    {
        var row = CurrentDeviceRow();
        CopyText(row?.ToTabSeparatedText(), "整行");
    }

    private void CopyAllDevicesButton_Click(object sender, RoutedEventArgs e)
    {
        var record = SelectedNetworkHistoryRecord();
        if (record is null || record.Devices.Count == 0)
        {
            StatusText.Text = "当前查看的网络没有可复制的设备信息。";
            return;
        }

        var text = new StringBuilder()
            .Append("网络\t").AppendLine(record.Ssid)
            .Append("网段\t").AppendLine(record.Cidr)
            .Append("网关\t").AppendLine(record.Gateway)
            .Append("首次发现\t").AppendLine(record.FirstSeenAt.ToString("yyyy-MM-dd HH:mm:ss"))
            .Append("最后发现\t").AppendLine(record.LastSeenAt.ToString("yyyy-MM-dd HH:mm:ss"))
            .AppendLine()
            .AppendLine(DeviceRow.TabSeparatedHeaders);
        foreach (var device in record.Devices.OrderByDescending(item => item.Status == DeviceStatus.Online)
                     .ThenBy(item => item.IpAddress, StringComparer.OrdinalIgnoreCase))
        {
            text.AppendLine(new DeviceRow(device).ToTabSeparatedText());
        }

        CopyText(text.ToString().TrimEnd(), $"全部 {record.Devices.Count} 台设备信息");
    }

    private void CopySelectedCells()
    {
        var groups = DeviceDataGrid.SelectedCells
            .Where(cell => cell.Item is DeviceRow)
            .GroupBy(cell => (DeviceRow)cell.Item)
            .OrderBy(group => _rows.IndexOf(group.Key))
            .ToList();
        if (groups.Count == 0)
        {
            var row = CurrentDeviceRow();
            CopyText(row?.ToTabSeparatedText(), "整行");
            return;
        }

        var lines = groups.Select(group => string.Join('\t', group
            .OrderBy(cell => cell.Column.DisplayIndex)
            .Select(cell => group.Key.ColumnValue(cell.Column.DisplayIndex))));
        CopyText(string.Join(Environment.NewLine, lines), "选中内容");
    }

    private void CopyText(string? value, string description)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            StatusText.Text = "没有可复制的内容。";
            return;
        }

        try
        {
            Clipboard.SetText(value);
            StatusText.Text = $"已复制{description}。";
        }
        catch (Exception exception)
        {
            StatusText.Text = $"复制失败：{exception.Message}";
        }
    }

    private void NicknameTextBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_updatingNicknameText && NicknameTextBox.IsEnabled && _selectedDevice is not null)
        {
            _nicknameDirty = true;
            SaveNicknameButton.IsEnabled = true;
        }
    }

    private void NicknameTextBox_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || Keyboard.Modifiers.HasFlag(ModifierKeys.Shift))
        {
            return;
        }

        e.Handled = true;
        SaveNicknameButton_Click(sender, e);
    }

    private void ShowDeviceDetails(DeviceRecord? record, bool preserveNicknameDraft = false)
    {
        if (record is null)
        {
            DetailNameText.Text = "选择一台设备查看详情";
            DetailAddressText.Text = string.Empty;
            DetailEvidenceText.Text = string.Empty;
            SetNicknameText(string.Empty);
            NicknameTextBox.IsEnabled = false;
            SaveNicknameButton.IsEnabled = false;
            return;
        }

        DetailNameText.Text = record.DiscoveredName;
        DetailAddressText.Text =
            $"昵称：{record.Nickname ?? "—"}\n" +
            $"IP：{record.IpAddress ?? "—"}\n" +
            $"MAC：{record.MacAddress ?? "—"} · {record.Vendor ?? "未知厂商"}";
        if (!preserveNicknameDraft)
        {
            SetNicknameText(record.Nickname ?? string.Empty);
            _nicknameDirty = false;
        }

        NicknameTextBox.IsEnabled = true;
        SaveNicknameButton.IsEnabled = _nicknameDirty;
        var classification = _deviceClassifier.Classify(
            record, SelectedNetworkHistoryRecord()?.Gateway);
        var services = record.Services.Count == 0 ? "无" : string.Join("、", record.Services);
        var confirmation = record.LastConfirmedAt is null || record.LastConfirmedSource is null
            ? "尚无明确在线证据"
            : $"{record.LastConfirmedAt:yyyy-MM-dd HH:mm:ss} · {DeviceRow.SourceName(record.LastConfirmedSource.Value)}";
        DetailEvidenceText.Text =
            $"状态：{DeviceRow.StatusName(record.Status)}\n" +
            $"最近确认：{confirmation}\n" +
            $"连续未确认：{record.ConsecutiveMissedScans} 轮\n" +
            $"连接：{DeviceRow.ConnectionName(record.ConnectionKind)}\n" +
            $"推测类型：{DeviceRow.TypeName(classification.Type)}（{DeviceRow.ConfidenceName(classification.Confidence)}）\n" +
            $"推测依据：{string.Join("、", classification.Evidence)}\n" +
            $"来源：{string.Join("、", record.Sources.Select(DeviceRow.SourceName))}\n" +
            $"服务：{services}\n" +
            $"首次发现：{record.FirstSeenAt:yyyy-MM-dd HH:mm:ss}\n" +
            $"最后发现：{record.LastSeenAt:yyyy-MM-dd HH:mm:ss}";
    }

    private void SetNicknameText(string value)
    {
        _updatingNicknameText = true;
        try
        {
            NicknameTextBox.Text = value;
        }
        finally
        {
            _updatingNicknameText = false;
        }
    }

    private void RestoreDetailInteraction(
        DeviceRecord record,
        double scrollOffset,
        bool nicknameHadFocus,
        int nicknameSelectionStart,
        int nicknameSelectionLength)
    {
        var selection = _selectedDevice;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            var networkRecord = SelectedNetworkHistoryRecord();
            if (selection is null ||
                networkRecord is null ||
                !selection.Matches(networkRecord.Id, record) ||
                _selectedDevice?.Matches(networkRecord.Id, record) != true)
            {
                return;
            }

            DetailScrollViewer.ScrollToVerticalOffset(scrollOffset);
            if (!nicknameHadFocus || !NicknameTextBox.IsEnabled)
            {
                return;
            }

            NicknameTextBox.Focus();
            Keyboard.Focus(NicknameTextBox);
            var start = Math.Min(nicknameSelectionStart, NicknameTextBox.Text.Length);
            var length = Math.Min(nicknameSelectionLength, NicknameTextBox.Text.Length - start);
            NicknameTextBox.Select(start, length);
        });
    }

    private async void RefreshButton_Click(object sender, RoutedEventArgs e) =>
        await RedetectNetworksAsync(true, forceScan: true);

    private void StopButton_Click(object sender, RoutedEventArgs e) => _scanCancellation?.Cancel();

    private async void NetworkComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized || _updatingNetworkSelector)
        {
            return;
        }

        if (!ResolveNicknameDraft(true))
        {
            _updatingNetworkSelector = true;
            try
            {
                NetworkComboBox.SelectedItem = NetworkComboBox.Items.Cast<NetworkTarget>().FirstOrDefault(item =>
                    string.Equals(item.InterfaceId, _activeTargetInterfaceId, StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                _updatingNetworkSelector = false;
            }

            return;
        }

        _scanCancellation?.Cancel();
        NetworkHistoryCatalog.MarkDevicesUnknown(
            _networkHistory.FirstOrDefault(item =>
                string.Equals(item.Id, _currentNetworkRecordId, StringComparison.Ordinal)));
        _currentNetworkRecordId = null;
        _transientNetworkRecord = null;
        _activeTargetInterfaceId = (NetworkComboBox.SelectedItem as NetworkTarget)?.InterfaceId;
        _runtimeCredentials = null;
        _runtimeCredentialsProfileId = null;
        ClearDeviceSelection();
        RangeTextBox.Text = string.Empty;
        UpdateNetworkSummary();
        CaptureSettings();
        RefreshNetworkHistoryChoices(selectCurrent: true);
        RefreshRows();
        await _networkHistoryStore.SaveAsync(_networkHistory);
    }

    private void HistoryNetworkComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized || _updatingNetworkHistorySelector)
        {
            return;
        }

        if (!ResolveNicknameDraft(true))
        {
            _updatingNetworkHistorySelector = true;
            try
            {
                HistoryNetworkComboBox.SelectedItem = HistoryNetworkComboBox.Items.Cast<NetworkHistoryChoice>()
                    .FirstOrDefault(item => string.Equals(
                        item.NetworkId ?? "current", _viewedNetworkChoiceId, StringComparison.Ordinal));
            }
            finally
            {
                _updatingNetworkHistorySelector = false;
            }

            return;
        }

        _viewedNetworkChoiceId = (HistoryNetworkComboBox.SelectedItem as NetworkHistoryChoice)?.NetworkId ?? "current";
        ClearDeviceSelection();
        RefreshRows();
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (_initialized && ResolveNicknameDraft(true))
        {
            RefreshRows();
        }
    }

    private void NetworkChange_NetworkAddressChanged(object? sender, EventArgs e)
    {
        if (!_initialized)
        {
            return;
        }

        Dispatcher.BeginInvoke(() =>
        {
            _networkChangeTimer.Stop();
            _networkChangeTimer.Start();
        });
    }

    private async void RedetectNetworksButton_Click(object sender, RoutedEventArgs e) =>
        await RedetectNetworksAsync(true);

    private async void RequestLocationAccessButton_Click(object sender, RoutedEventArgs e)
    {
        var confirmation = MessageBox.Show(this,
            "Windows 将 Wi-Fi 的 SSID/BSSID 视为位置相关信息，因为附近接入点可用于推断设备所在位置。\n\n" +
            "本工具只请求这项权限以显示真实 Wi-Fi 名称，不会读取、保存或上传经纬度。是否继续？",
            "获取 Wi-Fi 名称", MessageBoxButton.YesNo, MessageBoxImage.Information);
        if (confirmation != MessageBoxResult.Yes)
        {
            return;
        }

        var result = await WindowsLocationAccess.RequestAsync();
        StatusText.Text = result.Message;
        if (result.Outcome == LocationAccessOutcome.Allowed)
        {
            LocationAccessButton.Content = "Wi-Fi 名称已授权";
            await RedetectNetworksAsync(true, forceScan: true);
            return;
        }

        if (MessageBox.Show(this,
                $"{result.Message}\n\n是否打开 Windows 的“位置”隐私设置？",
                "需要 Windows 权限", MessageBoxButton.YesNo, MessageBoxImage.Information) == MessageBoxResult.Yes &&
            !WindowsLocationAccess.OpenPrivacySettings())
        {
            MessageBox.Show(this, "无法自动打开设置。请进入“设置 → 隐私和安全性 → 位置”。",
                "无法打开设置", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async Task RedetectNetworksAsync(bool userInitiated, bool forceScan = false)
    {
        var previous = NetworkComboBox.SelectedItem as NetworkTarget;
        var targets = await Task.Run(_targetDiscovery.Discover);
        var preferredId = previous?.InterfaceId ?? _settings.SelectedInterfaceId;
        SetNetworkTargets(targets, preferredId);
        var current = NetworkComboBox.SelectedItem as NetworkTarget;
        if (current is null)
        {
            _scanCancellation?.Cancel();
            NetworkHistoryCatalog.MarkDevicesUnknown(
                _networkHistory.FirstOrDefault(item =>
                    string.Equals(item.Id, _currentNetworkRecordId, StringComparison.Ordinal)));
            _currentNetworkRecordId = null;
            _transientNetworkRecord = null;
            _runtimeCredentials = null;
            _runtimeCredentialsProfileId = null;
            StatusText.Text = "未检测到已连接的实体 Wi-Fi。";
            RefreshButton.IsEnabled = false;
            RefreshNetworkHistoryChoices(selectCurrent: true);
            RefreshRows();
            return;
        }

        RefreshButton.IsEnabled = true;
        var identityChanged = previous is null ||
                              !string.Equals(previous.InterfaceId, current.InterfaceId, StringComparison.OrdinalIgnoreCase) ||
                              !string.Equals(previous.Ssid, current.Ssid, StringComparison.OrdinalIgnoreCase) ||
                              !string.Equals(MacAddress.Normalize(previous.Bssid), MacAddress.Normalize(current.Bssid), StringComparison.OrdinalIgnoreCase) ||
                              !string.Equals(MacAddress.Normalize(previous.GatewayMacAddress), MacAddress.Normalize(current.GatewayMacAddress), StringComparison.OrdinalIgnoreCase) ||
                              !previous.LocalAddress.Equals(current.LocalAddress) ||
                              !previous.Gateway.Equals(current.Gateway) ||
                              previous.PrefixLength != current.PrefixLength;
        if (identityChanged)
        {
            _scanCancellation?.Cancel();
            _currentNetworkRecordId = null;
            _transientNetworkRecord = null;
            _runtimeCredentials = null;
            _runtimeCredentialsProfileId = null;
            RangeTextBox.Text = string.Empty;
            ClearDeviceSelection();
        }

        UpdateNetworkSummary();
        RefreshNetworkHistoryChoices(selectCurrent: identityChanged);
        if (userInitiated || identityChanged || forceScan)
        {
            await RunScanAsync(userInitiated);
        }
    }

    private void SetNetworkTargets(IReadOnlyList<NetworkTarget> targets, string? preferredInterfaceId)
    {
        _updatingNetworkSelector = true;
        try
        {
            NetworkComboBox.ItemsSource = targets;
            NetworkComboBox.SelectedItem = targets.FirstOrDefault(item =>
                string.Equals(item.InterfaceId, preferredInterfaceId, StringComparison.OrdinalIgnoreCase)) ??
                targets.FirstOrDefault();
            _activeTargetInterfaceId = (NetworkComboBox.SelectedItem as NetworkTarget)?.InterfaceId;
        }
        finally
        {
            _updatingNetworkSelector = false;
        }
    }

    private void ScanModeComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_initialized)
        {
            CaptureSettings();
        }
    }

    private void AutoRefreshComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized)
        {
            return;
        }

        CaptureSettings();
        ApplyAutoRefresh();
    }

    private void ShowRecentCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        if (!_initialized)
        {
            return;
        }

        CaptureSettings();
        RefreshRows();
    }

    private void ApplyAutoRefresh()
    {
        _autoRefreshTimer.Stop();
        var seconds = (AutoRefreshComboBox.SelectedItem as AutoRefreshChoice)?.Seconds ?? 0;
        if (seconds > 0)
        {
            _autoRefreshTimer.Interval = TimeSpan.FromSeconds(seconds);
            _autoRefreshTimer.Start();
        }
    }

    private static string ModeText(ScanMode mode) => mode switch
    {
        ScanMode.Quick => "快速",
        ScanMode.Deep => "深度",
        _ => "标准"
    };

    private static string SearchableText(DeviceRecord record) => string.Join(' ',
        new[]
        {
            record.DisplayName,
            record.Nickname,
            record.HostName,
            record.IpAddress,
            record.MacAddress,
            record.Vendor
        }.Concat(record.Services).Where(value => !string.IsNullOrWhiteSpace(value)));

    private sealed record AutoRefreshChoice(int Seconds, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed record NetworkHistoryChoice(string? NetworkId, bool IsCurrent, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed record StatusFilterChoice(DeviceStatus? Status, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed record TypeFilterChoice(DeviceType? Type, string Label)
    {
        public override string ToString() => Label;
    }

}

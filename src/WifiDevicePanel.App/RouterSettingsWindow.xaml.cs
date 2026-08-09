using System.Windows;
using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Routers;
using WifiDevicePanel.Core.Security;

namespace WifiDevicePanel.App;

public partial class RouterSettingsWindow : Window
{
    private readonly NetworkTarget _target;
    private readonly RouterAccessService _routerAccess;
    private readonly ICredentialStore _credentialStore;
    private RouterProfile? _profile;

    public RouterSettingsWindow(
        NetworkTarget target,
        RouterProfile? profile,
        RouterCredentials? credentials,
        RouterAccessService routerAccess,
        ICredentialStore credentialStore)
    {
        InitializeComponent();
        _target = target;
        _profile = profile;
        _routerAccess = routerAccess;
        _credentialStore = credentialStore;
        NetworkText.Text = $"{target.Ssid} · 网关 {target.Gateway}";
        AddressTextBox.Text = profile?.BaseAddress ?? $"http://{target.Gateway}";
        UsernameTextBox.Text = profile?.Username ?? string.Empty;
        PasswordBox.Password = credentials?.Password ?? string.Empty;
        RememberCheckBox.IsChecked = profile?.RememberCredentials == true;
        StatusText.Text = profile?.Model is { Length: > 0 }
            ? $"已绑定：{profile.Model}"
            : "尚未绑定；未知型号会自动降级为本机扫描。";
    }

    public RouterProfile? UpdatedProfile => _profile;
    public RouterCredentials? RuntimeCredentials { get; private set; }
    public bool Changed { get; private set; }
    public bool Cleared { get; private set; }
    public string StatusSummary => StatusText.Text;

    private async void TestButton_Click(object sender, RoutedEventArgs e)
    {
        var username = UsernameTextBox.Text.Trim();
        var password = PasswordBox.Password;
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            MessageBox.Show(this, "请输入路由器管理账号和密码。", "缺少凭据",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var address = AddressTextBox.Text.Trim();
        var candidate = _profile is not null &&
                        string.Equals(_profile.BaseAddress, address, StringComparison.OrdinalIgnoreCase)
            ? Clone(_profile)
            : new RouterProfile();
        candidate.BaseAddress = address;
        candidate.Username = username;
        candidate.RememberCredentials = RememberCheckBox.IsChecked == true;
        var credentials = new RouterCredentials(username, password);

        TestButton.IsEnabled = false;
        StatusText.Text = "正在识别路由器身份…";
        try
        {
            var result = await _routerAccess.ReadAsync(
                _target, candidate, credentials, false, CancellationToken.None);
            if (result.RequiresAuthorization)
            {
                var pending = result.UpdatedProfile;
                if (pending is null)
                {
                    StatusText.Text = result.Status;
                    return;
                }

                var gatewayIdentity = pending.BoundGatewayMac ?? "本次未能读取（不会自动复用凭据）";
                var confirmation = MessageBox.Show(this,
                    $"将把管理账号发送到以下本地网关：\n\n地址：{pending.BaseAddress}\n型号：{pending.Model ?? "未知"}\n网关 MAC：{gatewayIdentity}\n指纹：{pending.BoundFingerprint}\n\n确认这是你的路由器吗？",
                    "确认路由器身份", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (confirmation != MessageBoxResult.Yes)
                {
                    StatusText.Text = "用户取消了路由器绑定。";
                    return;
                }

                result = await _routerAccess.ReadAsync(
                    _target, pending, credentials, true, CancellationToken.None);
            }

            StatusText.Text = result.Status;
            if (!result.Succeeded || result.UpdatedProfile is null)
            {
                return;
            }

            var updated = result.UpdatedProfile;
            updated.Username = username;
            updated.RememberCredentials = RememberCheckBox.IsChecked == true;
            if (updated.RememberCredentials && string.IsNullOrWhiteSpace(updated.BoundGatewayMac))
            {
                updated.RememberCredentials = false;
                RememberCheckBox.IsChecked = false;
                MessageBox.Show(this,
                    "本次无法确认网关 MAC，因此只在当前运行期间使用凭据，不会保存密码。",
                    "未保存密码", MessageBoxButton.OK, MessageBoxImage.Information);
            }

            if (updated.RememberCredentials)
            {
                await _credentialStore.SaveAsync(updated.ProfileId, credentials);
            }
            else
            {
                await _credentialStore.DeleteAsync(updated.ProfileId);
            }

            _profile = updated;
            RuntimeCredentials = credentials;
            Changed = true;
            StatusText.Text = $"绑定成功，读取到 {result.Observations.Count} 台终端。";
        }
        catch (Exception exception)
        {
            StatusText.Text = $"测试失败：{exception.Message}";
        }
        finally
        {
            TestButton.IsEnabled = true;
        }
    }

    private async void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "清除当前网络的路由器绑定和加密凭据？", "清除路由器配置",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }

        if (_profile is not null)
        {
            await _credentialStore.DeleteAsync(_profile.ProfileId);
        }

        _profile = null;
        RuntimeCredentials = null;
        Changed = true;
        Cleared = true;
        AddressTextBox.Text = $"http://{_target.Gateway}";
        UsernameTextBox.Clear();
        PasswordBox.Clear();
        RememberCheckBox.IsChecked = false;
        StatusText.Text = "当前网络的路由器配置已清除。";
    }

    private async void RememberCheckBox_Unchecked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _profile is null || !_profile.RememberCredentials)
        {
            return;
        }

        await _credentialStore.DeleteAsync(_profile.ProfileId);
        _profile.RememberCredentials = false;
        RuntimeCredentials = null;
        Changed = true;
        StatusText.Text = "已删除当前网络保存的加密密码；本次输入仍可用于测试。";
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

    private static RouterProfile Clone(RouterProfile profile) => new()
    {
        ProfileId = profile.ProfileId,
        BaseAddress = profile.BaseAddress,
        Username = profile.Username,
        RememberCredentials = profile.RememberCredentials,
        BoundGatewayMac = profile.BoundGatewayMac,
        BoundBssid = profile.BoundBssid,
        BoundFingerprint = profile.BoundFingerprint,
        AdapterId = profile.AdapterId,
        Model = profile.Model
    };
}

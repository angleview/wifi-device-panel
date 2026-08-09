# 局域网设备面板

[![CI](https://github.com/angleview/wifi-device-panel/actions/workflows/ci.yml/badge.svg)](https://github.com/angleview/wifi-device-panel/actions/workflows/ci.yml)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows)](https://github.com/angleview/wifi-device-panel)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**无需管理员权限、云服务或完整端口扫描，查看当前 Wi-Fi 下有哪些设备。**

这是一个面向 Windows 10/11 x64 的中文局域网设备面板。它自动识别当前实体 Wi-Fi，提供快速、标准、深度三种扫描方式，并把本工具运行期间见过的网络和设备历史保存在本机。

[English](README.md) · [安全政策](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [架构决策](docs/adr/)

![使用虚构示例数据的局域网设备面板预览](docs/images/preview.svg)

> [!IMPORTANT]
> 当前公开源码属于开发预览。华为 HN8546X6 路由器适配器尚待真实运营商固件验收；预编译二进制将在通过该门槛后发布，目前请从源码构建。

## 功能

- 自动选择实体 Wi-Fi，并排除常见 Mihomo、Tailscale、VMware 等虚拟接口。
- 自动适配本机 IPv4 网段；大于 `/24` 的网络默认限制到本机所在 `/24`，手动范围最多 1024 个地址。
- 快速、标准、深度三种模式均支持取消、超时、并发限制和自动刷新防重入。
- 状态分为在线、离线、未知；缓存、名称和来源失败不会被当作确定在线或离线。
- 网络历史只记录本工具实际运行期间见过的 SSID、BSSID、网段、网关、首次/最后连接时间及当时发现的设备。
- 可由用户操作请求 Windows 位置权限以显示真实 SSID；未授权时使用网关 MAC 生成稳定名称，并支持为每个网络设置仅保存在本机的自定义名称。
- 设备昵称优先绑定规范化 MAC；没有 MAC 的名称响应不会仅凭历史 IP 继承旧设备昵称。
- 支持搜索、状态和推测类型筛选、单设备/单网络删除，以及带可信度与依据的设备类型推测。
- 支持单元格、多行和 `Ctrl+C`，右键复制设备名、昵称、IP、MAC 或整行，也可复制当前网络全部设备信息。
- 路由器配置按网络保存；未知型号或读取失败时自动降级为本机扫描。
- 正常运行期间不产生互联网请求。

## 三种扫描模式

| 模式 | 使用的方法 | 适合场景 |
| --- | --- | --- |
| 快速 | 本机、网关身份和 Windows 邻居表 | 快速查看最近可见设备 |
| 标准 | 快速模式 + ICMP/ARP 主动确认 + 反向主机名 | 日常刷新，兼顾速度和准确性 |
| 深度 | 标准模式 + mDNS、SSDP、NetBIOS + 8 个常见服务端口 | 识别设备名称、类型和服务 |

深度模式只检查 `22/53/80/443/445/554/8008/9100`，不做漏洞检测或完整端口扫描。

## 状态含义

- **在线**：本轮获得明确当前证据，例如本机接口、确认后的 ARP/主动探测、实时局域网协议响应或路由器明确在线状态。
- **未知**：只有可能过期的缓存、名称信息、路由器字段缺失，或者相关来源本轮失败。
- **离线**：路由器明确报告离线，或最近确认来源连续两轮成功执行但没有再次确认该设备。

设备可能休眠、屏蔽 ICMP 或由系统缓存保留，因此“未知”是有意的保守结论。

## 开发与测试

需要 Windows 10/11 和 [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)。仓库的 `global.json` 固定使用 `10.0.302` 功能带。

```powershell
dotnet restore .\WifiDevicePanel.sln
dotnet build .\WifiDevicePanel.sln -c Release --no-restore -warnaserror
dotnet test .\WifiDevicePanel.sln -c Release --no-build
dotnet run --project .\src\WifiDevicePanel.App\WifiDevicePanel.App.csproj
```

生成免安装、自带运行环境的 Windows x64 目录：

```powershell
dotnet publish .\src\WifiDevicePanel.App\WifiDevicePanel.App.csproj `
  -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=false -o .\artifacts\portable-win-x64
```

## 安全与隐私

- 不需要管理员权限，不开机自启，不驻留托盘。
- 不访问设备厂商在线查询服务；OUI 厂商表是带来源说明的本地子集。
- 网络历史和配置保存在 `%LOCALAPPDATA%\WifiDevicePanel`，不上传云端。
- Windows 11 可能要求位置权限后才允许读取 SSID/BSSID；应用只请求访问状态，不读取、保存或上传经纬度，拒绝授权不影响设备扫描。
- 路由器密码默认只保存在内存；勾选“记住”后使用 Windows 当前用户 DPAPI 加密。
- 管理地址必须等于当前 Wi-Fi 的私有网关。自动使用已保存凭据还要求网关 MAC、适配器和固件指纹与绑定记录一致。
- 跨来源重定向和要求重复提交凭据的 `307/308` 重定向会被阻止。
- 日志、源码和测试样本不得包含真实密码、Cookie、令牌、完整路由器响应或家庭设备清单。

安全问题请阅读 [SECURITY.md](SECURITY.md)。

## 路由器适配器

第一版只实现华为 HN8546X6 系列常见登录令牌和客户端列表结构。运营商定制固件可能改变登录流程、权限或字段；不识别的页面不会被当作合法空列表，也不会影响本机扫描。

如需报告兼容性问题，请只提供型号、固件版本、脱敏字段结构和错误状态。不要公开上传账号、密码、Cookie、令牌、完整管理页面或家庭设备清单。

## 路线图

- [x] 保守的三模式本机发现
- [x] 按网络保存历史、昵称、复制、筛选和设备类型推测
- [x] 可选 SSID 权限流程和稳定网络名称
- [x] 路由器适配架构与华为模拟流程
- [ ] 完成真实 HN8546X6 运营商固件验收
- [ ] 提供签名或建立信誉后的 Windows 构建
- [ ] 基于脱敏、可复现样本扩展路由器品牌
- [ ] 单独完成隐私和威胁模型评审后再考虑被动发现

欢迎提交安全的兼容性样本、文档改进和聚焦的小型贡献。请先阅读 [贡献指南](CONTRIBUTING.md)。

如果项目对你有帮助，Star 可以让更多 Windows 家庭网络用户发现它。

## 许可证

[MIT](LICENSE) © angleview。离线 OUI 子集的来源说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

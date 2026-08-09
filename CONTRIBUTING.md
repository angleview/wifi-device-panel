# Contributing / 参与贡献

Thanks for helping improve WiFi Device Panel. 欢迎提交问题和改进。

Please search existing issues before opening a new one. Use the dedicated router compatibility form for firmware-specific failures, and never attach credentials, cookies, tokens, complete router pages, or an unredacted household device list.

提交前请先搜索已有问题。固件兼容性问题请使用专门模板；不要上传账号密码、Cookie、令牌、完整路由器页面或未经脱敏的家庭设备清单。

## Development / 开发环境

- Windows 10/11 x64
- .NET SDK 10.0.302 或兼容的 10.0 功能带 SDK

```powershell
dotnet restore .\WifiDevicePanel.sln
dotnet build .\WifiDevicePanel.sln -c Release --no-restore
dotnet test .\WifiDevicePanel.sln -c Release --no-build
```

## Pull requests / 提交要求

- 新的状态判断、设备合并或网络身份规则必须附回归测试。
- 路由器适配器只能读取信息，不得修改配置；必须对未知字段和会话失效安全降级。
- 测试样本必须脱敏，不得包含密码、Cookie、令牌或完整真实响应。
- 不要增加外部设备查询、遥测或云端请求。
- 界面文案保持中文清晰可读；复制、键盘操作和普通用户权限启动不能退化。
- 保持改动聚焦；行为变化应同步更新 README、任务记录或 ADR。
- 提交前运行 Release 构建和完整测试，确保零警告。

路由器固件兼容性问题请只提交型号、固件版本、脱敏字段结构和失败状态，不要上传完整管理页面。

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security vulnerabilities must be reported privately as described in [SECURITY.md](SECURITY.md).

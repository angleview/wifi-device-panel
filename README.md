# WiFi Device Panel

[![CI](https://github.com/angleview/wifi-device-panel/actions/workflows/ci.yml/badge.svg)](https://github.com/angleview/wifi-device-panel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/angleview/wifi-device-panel/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/angleview/wifi-device-panel/security/code-scanning)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows)](https://github.com/angleview/wifi-device-panel)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**See who is on your Wi-Fi—without an admin account, cloud service, or invasive full-port scan.**

A compact, privacy-first Windows desktop panel for discovering devices on the current local network. It combines conservative local observations with an optional, read-only router adapter and keeps all network history on your PC.

[简体中文](README.zh-CN.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Architecture decisions](docs/adr/)

![WiFi Device Panel preview with fictional sample data](docs/images/preview.svg)

> [!IMPORTANT]
> The source is public as a development preview. The Huawei HN8546X6 adapter is experimental until it has been verified against a real carrier-customized firmware. Prebuilt binaries will follow that acceptance gate; for now, build from source.

## Why this project

Router client lists are often incomplete or vendor-specific, while simple ping scanners miss sleeping or ICMP-blocking devices. WiFi Device Panel keeps the uncertainty visible instead of pretending every cached entry is online:

- **Online** means the current scan obtained affirmative evidence.
- **Unknown** means the evidence may be cached, incomplete, or the relevant source failed.
- **Offline** requires an explicit router state or repeated successful coverage without renewed confirmation.

This makes the panel useful for home-network inventory without turning it into a vulnerability scanner.

## Highlights

- Automatically selects a connected physical Wi-Fi adapter and filters common VPN/VM adapters.
- Adapts to the current IPv4 subnet; networks larger than `/24` default to a safe local `/24`, with a manual maximum of 1,024 addresses.
- Offers **Quick**, **Standard**, and **Deep** modes with cancellation, timeouts, concurrency limits, and non-overlapping auto-refresh.
- Discovers names and services through ARP/neighbor data, ICMP, reverse DNS, mDNS, SSDP, NetBIOS, and eight common service ports.
- Keeps network-scoped device history, nicknames, first/last seen times, evidence sources, and conservative status.
- Shows the real SSID when Windows grants access; otherwise derives a stable label from the gateway MAC. Every network can also have a local custom name.
- Supports cell/multi-row copy, `Ctrl+C`, field-specific context-menu copy, and one-click copy of the current device list.
- Includes an experimental, read-only Huawei HN8546X6 adapter with safe fallback to local scanning.
- Makes no internet request during normal operation.

## Scan modes

| Mode | Methods | Typical use |
| --- | --- | --- |
| Quick | Local host, gateway identity, Windows neighbor table | A fast view of recently visible devices |
| Standard | Quick + concurrent ICMP/ARP confirmation + reverse DNS | Everyday refresh with better presence evidence |
| Deep | Standard + mDNS, SSDP, NetBIOS + selected service probes | Device naming, type hints, and common services |

Deep mode checks only `22/53/80/443/445/554/8008/9100`. It does not perform vulnerability detection or a full port scan.

## Build and run

Requirements: Windows 10/11 x64 and the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0). The repository pins SDK feature band `10.0.302` in `global.json`.

```powershell
dotnet restore .\WifiDevicePanel.sln
dotnet build .\WifiDevicePanel.sln -c Release --no-restore -warnaserror
dotnet test .\WifiDevicePanel.sln -c Release --no-build
dotnet run --project .\src\WifiDevicePanel.App\WifiDevicePanel.App.csproj
```

Create a self-contained portable directory:

```powershell
dotnet publish .\src\WifiDevicePanel.App\WifiDevicePanel.App.csproj `
  -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=false -o .\artifacts\portable-win-x64
```

No administrator privileges, installation, startup registration, or tray process are required.

## Privacy and safety

- Network history and settings remain in `%LOCALAPPDATA%\WifiDevicePanel`; there is no telemetry or cloud sync.
- Windows 11 may require location consent before exposing SSID/BSSID. The app requests access only after a user action and never reads, stores, or uploads coordinates. Refusing access does not block device scanning.
- Router passwords stay in memory by default. If the user chooses “remember,” Windows DPAPI encrypts them for the current account.
- Credentials can only be sent to the selected Wi-Fi network's private gateway. Automatic reuse additionally requires the gateway MAC, adapter, and firmware fingerprint to match.
- Cross-origin redirects and `307/308` credential replay are blocked.
- Logs, source, tests, and issue templates must not contain real passwords, cookies, tokens, router responses, or home device lists.

See [SECURITY.md](SECURITY.md) for the reporting policy and trust boundaries.

## Router adapter status

The first adapter recognizes common Huawei HN8546X6 login-token and client-list shapes. Carrier firmware can change authentication, permissions, or fields. An unrecognized response is treated as a safe failure—not as an empty client list—and never stops local scanning.

When reporting compatibility, share only the model, firmware version, redacted field structure, and error state. Never attach credentials, cookies, full admin pages, or a real household device inventory.

## Roadmap

- [x] Conservative three-mode local discovery
- [x] Network-scoped history, copy tools, nicknames, filters, and type hints
- [x] Optional SSID permission flow and stable network naming
- [x] Router adapter architecture and simulated Huawei flows
- [ ] Real HN8546X6 carrier-firmware acceptance
- [ ] Signed or reputation-backed Windows builds
- [ ] Additional router adapters based on redacted, reproducible samples
- [ ] Optional passive discovery after a separate privacy and threat-model review

## Contributing

Bug reports, safe router compatibility samples, documentation improvements, and focused adapter contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and use the issue templates so no sensitive network data is accidentally published.

If this project is useful to you, a star helps other Windows home-network users find it.

## License

[MIT](LICENSE) © angleview. The offline OUI subset has separate source attribution in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

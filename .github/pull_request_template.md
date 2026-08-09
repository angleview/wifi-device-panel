## What changed / 改动内容

<!-- Explain the user-visible outcome and the smallest relevant implementation detail. -->

## Validation / 验证

- [ ] `dotnet build .\WifiDevicePanel.sln -c Release --no-restore -warnaserror`
- [ ] `dotnet test .\WifiDevicePanel.sln -c Release --no-build`
- [ ] New identity, presence, persistence, or adapter behavior has regression tests.

## Privacy and safety / 隐私与安全

- [ ] No credentials, cookies, tokens, complete router responses, or real household device data are included.
- [ ] The change adds no telemetry, cloud lookup, or unannounced external request.
- [ ] Router behavior remains read-only and safely degrades on unknown fields or session failures.

## Documentation / 文档

- [ ] User-facing behavior and architectural decisions are documented where needed.

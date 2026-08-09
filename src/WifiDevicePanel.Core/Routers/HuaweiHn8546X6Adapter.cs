using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using WifiDevicePanel.Core.Models;

namespace WifiDevicePanel.Core.Routers;

public sealed class HuaweiHn8546X6Adapter : IRouterAdapter
{
    private static readonly string[] ClientEndpoints =
    [
        "/api/system/HostInfo",
        "/api/lan/HostInfo",
        "/api/ntwk/lan/host",
        "/html/bbsp/common/GetLanUserDevInfo.asp",
        "/html/bbsp/userdevinfo/GetUserDevInfo.asp",
        "/html/status/userdevinfo/GetUserDevInfo.asp",
        "/html/bbsp/userdevinfo/userdevinfo.asp",
        "/html/status/userdevinfo/userdevinfo.asp"
    ];

    private static readonly Regex TitleRegex = new("<title[^>]*>(?<value>.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
    private static readonly Regex ModelRegex = new(@"\b(?:HN|HG|EG)\d{4}[A-Z0-9-]*\b", RegexOptions.IgnoreCase);
    private static readonly Regex FormActionRegex = new("<form[^>]+action\\s*=\\s*[\"'](?<value>[^\"']+)", RegexOptions.IgnoreCase);
    private static readonly Regex InputRegex = new("<input\\b(?<attrs>[^>]*)>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
    private static readonly Regex AttributeRegex = new("(?<name>[A-Za-z_:][-A-Za-z0-9_:.]*)\\s*=\\s*[\"'](?<value>[^\"']*)[\"']", RegexOptions.IgnoreCase);
    private static readonly Regex MacRegex = new(@"(?<![0-9A-F])(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}(?![0-9A-F])", RegexOptions.IgnoreCase);
    private static readonly Regex IpRegex = new(@"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)");
    private static readonly Regex NameAssignmentRegex = new("(?:HostName|DeviceName|DevName|host_name)\\s*[:=,]\\s*[\"'](?<value>[^\"']{1,128})", RegexOptions.IgnoreCase);
    private static readonly Regex StatusAssignmentRegex = new("(?:Active|Status|Online|active)\\s*[:=,]\\s*[\"']?(?<value>[A-Za-z0-9_\\-\\u4e00-\\u9fff]{1,32})", RegexOptions.IgnoreCase);
    private static readonly string[] ClientSchemaMarkers =
    [
        "hosts", "clients", "devices", "HostInfo", "UserDevInfo", "UserDevinfo", "MacAddress", "PhysAddress",
        "DeviceName", "HostName", "LeaseTimeRemaining", "Layer2Interface"
    ];

    public string Id => "huawei-hn8546x6-family";
    public string DisplayName => "华为 HN8546X6 系列";

    public async Task<RouterProbeResult> ProbeAsync(Uri baseAddress, CancellationToken cancellationToken)
    {
        using var client = CreateClient(baseAddress, out _);
        using var response = await GetSameOriginAsync(client, baseAddress, "/", cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var page = await ReadLimitedAsync(response, cancellationToken).ConfigureAwait(false);
        var title = WebUtility.HtmlDecode(TitleRegex.Match(page).Groups["value"].Value).Trim();
        var modelMatch = ModelRegex.Match(page);
        var model = modelMatch.Success ? modelMatch.Value.ToUpperInvariant() : "Huawei 家庭网关";
        var server = response.Headers.Server.ToString();
        var exactModel = page.Contains("HN8546X6", StringComparison.OrdinalIgnoreCase);
        var hasHuaweiBrand = page.Contains("Huawei", StringComparison.OrdinalIgnoreCase) ||
                             page.Contains("OptiXstar", StringComparison.OrdinalIgnoreCase) ||
                             page.Contains("EchoLife", StringComparison.OrdinalIgnoreCase) ||
                             server.Contains("Huawei", StringComparison.OrdinalIgnoreCase);
        var firmwareMarkers = new[] { "X_HW_Token", "GetRandCount.asp", "login.cgi" }
            .Count(marker => page.Contains(marker, StringComparison.OrdinalIgnoreCase));
        var supported = exactModel || hasHuaweiBrand && firmwareMarkers >= 2;
        var fingerprintMaterial = $"{baseAddress.Host}|{server}|{title}|{model}";
        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fingerprintMaterial)))[..24];
        return new RouterProbeResult(
            supported,
            supported ? Id : string.Empty,
            supported ? model : string.IsNullOrWhiteSpace(title) ? "未知路由器" : title,
            fingerprint,
            supported ? $"识别为 {model}" : "页面不符合当前华为适配器特征。");
    }

    public async Task<RouterLoginResult> LoginAsync(
        Uri baseAddress,
        RouterCredentials credentials,
        string fingerprint,
        CancellationToken cancellationToken)
    {
        var client = CreateClient(baseAddress, out var cookies);
        var session = new HuaweiSession(baseAddress, fingerprint, client, cookies);
        try
        {
            using var landing = await GetSameOriginAsync(client, baseAddress, "/", cancellationToken).ConfigureAwait(false);
            landing.EnsureSuccessStatusCode();
            var loginPage = await ReadLimitedAsync(landing, cancellationToken).ConfigureAwait(false);
            var hidden = ExtractHiddenFields(loginPage);

            try
            {
                using var tokenResponse = await GetSameOriginAsync(
                    client, baseAddress, "/asp/GetRandCount.asp", cancellationToken).ConfigureAwait(false);
                if (tokenResponse.IsSuccessStatusCode)
                {
                    var token = (await ReadLimitedAsync(tokenResponse, cancellationToken).ConfigureAwait(false)).Trim(' ', '\r', '\n', '\'', '"');
                    if (token.Length is > 0 and < 256)
                    {
                        hidden["x.X_HW_Token"] = token;
                    }
                }
            }
            catch (HttpRequestException)
            {
                // Some carrier firmware embeds the token in the page instead.
            }

            var action = FormActionRegex.Match(loginPage).Groups["value"].Value;
            var candidates = new[] { action, "/login.cgi" }
                .Where(value => !string.IsNullOrWhiteSpace(value))
                .Distinct(StringComparer.OrdinalIgnoreCase);
            var usernameField = FindFieldName(loginPage, "UserName", "username", "user", "account");
            var passwordField = FindFieldName(loginPage, "PassWord", "password", "passwd", "pass");
            var submittedPassword = loginPage.Contains("base64encode(Password.value)", StringComparison.OrdinalIgnoreCase)
                ? Convert.ToBase64String(Encoding.ASCII.GetBytes(credentials.Password))
                : credentials.Password;
            if (loginPage.Contains("Cookie=body:", StringComparison.OrdinalIgnoreCase))
            {
                cookies.Add(baseAddress, new Cookie("Cookie", "body:Language:chinese:id=-1", "/"));
            }

            foreach (var candidate in candidates)
            {
                var endpoint = SameHostUri(baseAddress, candidate);
                if (endpoint is null)
                {
                    continue;
                }

                var fields = new Dictionary<string, string>(hidden, StringComparer.OrdinalIgnoreCase)
                {
                    [usernameField] = credentials.Username,
                    [passwordField] = submittedPassword
                };
                fields.TryAdd("Language", "chinese");
                using var content = new FormUrlEncodedContent(fields);
                using var response = await PostWithSafeRedirectAsync(
                    client, baseAddress, endpoint, content, cancellationToken).ConfigureAwait(false);
                if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
                {
                    continue;
                }

                var responseText = await ReadLimitedAsync(response, cancellationToken).ConfigureAwait(false);
                if (!LooksLikeLoginFailure(responseText) &&
                    !LooksLikeLoginPage(responseText) &&
                    response.IsSuccessStatusCode)
                {
                    return new RouterLoginResult(true, session, "路由器登录成功。");
                }
            }

            await session.DisposeAsync().ConfigureAwait(false);
            return new RouterLoginResult(false, null, "登录失败：账号、密码或固件登录流程不匹配。");
        }
        catch
        {
            await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task<RouterReadResult> ReadClientsAsync(IRouterSession session, CancellationToken cancellationToken)
    {
        if (session is not HuaweiSession huaweiSession)
        {
            throw new ArgumentException("会话不属于华为适配器。", nameof(session));
        }

        var clients = new List<RouterClient>();
        var sawRecognizedSchema = false;
        foreach (var endpoint in ClientEndpoints)
        {
            using var response = await GetSameOriginAsync(
                huaweiSession.Client, huaweiSession.BaseAddress, endpoint, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
            {
                continue;
            }

            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                return new RouterReadResult(false, false, [], "账号没有读取终端列表的权限。");
            }

            var page = await ReadLimitedAsync(response, cancellationToken).ConfigureAwait(false);
            var finalUri = response.RequestMessage?.RequestUri;
            if (LooksLikeLoginPage(page) || finalUri?.AbsolutePath.Contains("login", StringComparison.OrdinalIgnoreCase) == true)
            {
                return new RouterReadResult(false, true, [], "路由器会话已失效。");
            }

            if (!response.IsSuccessStatusCode)
            {
                continue;
            }

            var parsed = ParseClients(page);
            sawRecognizedSchema |= parsed.SchemaRecognized;
            clients.AddRange(parsed.Clients);
            if (parsed.SchemaRecognized)
            {
                break;
            }
        }

        if (!sawRecognizedSchema)
        {
            return new RouterReadResult(false, false, [], "终端列表字段与当前适配器不匹配；为避免误判，未将空页面视为成功。");
        }

        var unique = clients
            .GroupBy(client => MacAddress.Normalize(client.MacAddress) ?? $"ip:{client.IpAddress}", StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();
        return new RouterReadResult(true, false, unique, $"路由器已返回 {unique.Count} 台终端。");
    }

    public async Task<RouterLoginResult> RefreshSessionAsync(
        IRouterSession expiredSession,
        RouterCredentials credentials,
        CancellationToken cancellationToken)
    {
        return await LoginAsync(expiredSession.BaseAddress, credentials, expiredSession.Fingerprint, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task LogoutAsync(IRouterSession session, CancellationToken cancellationToken)
    {
        if (session is not HuaweiSession huaweiSession)
        {
            return;
        }

        foreach (var path in new[] { "/logout.cgi", "/html/logout.asp" })
        {
            try
            {
                using var response = await GetSameOriginAsync(
                    huaweiSession.Client, huaweiSession.BaseAddress, path, cancellationToken).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    return;
                }
            }
            catch (HttpRequestException)
            {
                return;
            }
        }
    }

    private static async Task<HttpResponseMessage> GetSameOriginAsync(
        HttpClient client,
        Uri baseAddress,
        string relativeOrAbsolute,
        CancellationToken cancellationToken)
    {
        var current = SameHostUri(baseAddress, relativeOrAbsolute) ??
                      throw new InvalidDataException("路由器请求地址离开了已确认的网关来源。");
        for (var redirectCount = 0; redirectCount <= 5; redirectCount++)
        {
            var response = await client.GetAsync(
                current, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!IsRedirect(response.StatusCode) || response.Headers.Location is null)
            {
                return response;
            }

            var next = new Uri(current, response.Headers.Location);
            response.Dispose();
            current = SameHostUri(baseAddress, next.AbsoluteUri) ??
                      throw new InvalidDataException("路由器尝试跳转到其他来源，已阻止请求。");
        }

        throw new InvalidDataException("路由器重定向次数过多。");
    }

    private static async Task<HttpResponseMessage> PostWithSafeRedirectAsync(
        HttpClient client,
        Uri baseAddress,
        Uri endpoint,
        HttpContent content,
        CancellationToken cancellationToken)
    {
        var response = await client.PostAsync(endpoint, content, cancellationToken).ConfigureAwait(false);
        if (!IsRedirect(response.StatusCode) || response.Headers.Location is null)
        {
            return response;
        }

        if (response.StatusCode is HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
        {
            response.Dispose();
            throw new InvalidDataException("路由器要求跨重定向重复提交凭据，已阻止请求。");
        }

        var next = new Uri(endpoint, response.Headers.Location);
        response.Dispose();
        var safeNext = SameHostUri(baseAddress, next.AbsoluteUri) ??
                       throw new InvalidDataException("路由器尝试把登录跳转到其他来源，已阻止请求。");
        return await GetSameOriginAsync(client, baseAddress, safeNext.AbsoluteUri, cancellationToken)
            .ConfigureAwait(false);
    }

    private static bool IsRedirect(HttpStatusCode statusCode) => statusCode is
        HttpStatusCode.MovedPermanently or
        HttpStatusCode.Found or
        HttpStatusCode.SeeOther or
        HttpStatusCode.TemporaryRedirect or
        HttpStatusCode.PermanentRedirect;

    private static HttpClient CreateClient(Uri baseAddress, out CookieContainer cookies)
    {
        cookies = new CookieContainer();
        var handler = new HttpClientHandler
        {
            CookieContainer = cookies,
            UseCookies = true,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.All
        };
        var client = new HttpClient(handler)
        {
            BaseAddress = baseAddress,
            Timeout = TimeSpan.FromSeconds(6)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WifiDevicePanel/1.0 (local router client)");
        return client;
    }

    private static Dictionary<string, string> ExtractHiddenFields(string page)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match input in InputRegex.Matches(page))
        {
            var attributes = AttributeRegex.Matches(input.Groups["attrs"].Value)
                .ToDictionary(match => match.Groups["name"].Value, match => WebUtility.HtmlDecode(match.Groups["value"].Value), StringComparer.OrdinalIgnoreCase);
            if (attributes.TryGetValue("type", out var type) &&
                type.Equals("hidden", StringComparison.OrdinalIgnoreCase) &&
                attributes.TryGetValue("name", out var name))
            {
                result[name] = attributes.GetValueOrDefault("value") ?? string.Empty;
            }
        }

        return result;
    }

    private static string FindFieldName(string page, params string[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (Regex.IsMatch(page, $"name\\s*=\\s*[\"']{Regex.Escape(candidate)}[\"']", RegexOptions.IgnoreCase))
            {
                return candidate;
            }
        }

        return candidates[0];
    }

    private static Uri? SameHostUri(Uri baseAddress, string relativeOrAbsolute)
    {
        if (!Uri.TryCreate(baseAddress, relativeOrAbsolute, out var result) ||
            !string.Equals(baseAddress.Host, result.Host, StringComparison.OrdinalIgnoreCase) ||
            baseAddress.Scheme != result.Scheme ||
            baseAddress.Port != result.Port)
        {
            return null;
        }

        return result;
    }

    private static bool LooksLikeLoginFailure(string page) =>
        page.Contains("密码错误", StringComparison.OrdinalIgnoreCase) ||
        page.Contains("password error", StringComparison.OrdinalIgnoreCase) ||
        page.Contains("login failed", StringComparison.OrdinalIgnoreCase) ||
        page.Contains("authentication failed", StringComparison.OrdinalIgnoreCase);

    private static bool LooksLikeLoginPage(string page) =>
        (page.Contains("PassWord", StringComparison.OrdinalIgnoreCase) || page.Contains("type=\"password\"", StringComparison.OrdinalIgnoreCase)) &&
        (page.Contains("UserName", StringComparison.OrdinalIgnoreCase) || page.Contains("login", StringComparison.OrdinalIgnoreCase));

    private static RouterClientParseResult ParseClients(string payload)
    {
        var trimmed = payload.TrimStart();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                using var document = JsonDocument.Parse(payload);
                var result = new List<RouterClient>();
                CollectJsonClients(document.RootElement, result);
                if (result.Count > 0)
                {
                    return new RouterClientParseResult(true, result);
                }

                if (ContainsRecognizedJsonSchema(document.RootElement))
                {
                    return new RouterClientParseResult(true, []);
                }
            }
            catch (JsonException)
            {
                // Carrier firmware often returns JavaScript with a JSON-like prefix.
            }
        }

        var textClients = ParseTextClients(payload);
        var recognized = textClients.Count > 0 ||
                         ClientSchemaMarkers.Any(marker => payload.Contains(marker, StringComparison.OrdinalIgnoreCase));
        return new RouterClientParseResult(recognized, textClients);
    }

    private static bool ContainsRecognizedJsonSchema(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (ClientSchemaMarkers.Contains(property.Name, StringComparer.OrdinalIgnoreCase) ||
                    ContainsRecognizedJsonSchema(property.Value))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (ContainsRecognizedJsonSchema(item))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void CollectJsonClients(JsonElement element, List<RouterClient> clients)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var values = element.EnumerateObject().ToDictionary(
                property => property.Name,
                property => JsonValue(property.Value),
                StringComparer.OrdinalIgnoreCase);
            var mac = First(values, "MacAddress", "MAC", "macAddr", "PhysAddress", "mac");
            var ip = First(values, "IPAddress", "IP", "ipAddr", "IPv4Address", "ip");
            if (MacAddress.Normalize(mac) is not null || System.Net.IPAddress.TryParse(ip, out _))
            {
                var name = First(values, "HostName", "hostname", "DeviceName", "DevName", "name");
                var status = First(values, "Active", "Status", "Online", "active");
                var interfaceType = First(values, "InterfaceType", "ConnectionType", "Port", "Layer2Interface");
                var band = First(values, "Band", "SSID", "Radio");
                clients.Add(new RouterClient(ip, mac, name, ParseConnectionKind(interfaceType), ParsePresence(status),
                    string.IsNullOrWhiteSpace(band) ? [] : [$"路由器 · {band}"]));
            }

            foreach (var property in element.EnumerateObject())
            {
                CollectJsonClients(property.Value, clients);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectJsonClients(item, clients);
            }
        }
    }

    private static IReadOnlyList<RouterClient> ParseTextClients(string payload)
    {
        var result = new List<RouterClient>();
        foreach (Match match in MacRegex.Matches(payload))
        {
            var start = Math.Max(0, match.Index - 500);
            var length = Math.Min(payload.Length - start, match.Length + 1000);
            var window = payload.Substring(start, length);
            var ip = IpRegex.Matches(window)
                .Select(item => item.Value)
                .FirstOrDefault(value => System.Net.IPAddress.TryParse(value, out var parsed) && PrivateGatewayGuard.IsPrivateOrLocal(parsed));
            var nameMatch = NameAssignmentRegex.Match(window);
            var name = nameMatch.Success ? WebUtility.HtmlDecode(nameMatch.Groups["value"].Value).Trim() : null;
            var kind = ParseConnectionKind(window);
            var statusMatch = StatusAssignmentRegex.Match(window);
            var presence = statusMatch.Success
                ? ParsePresence(statusMatch.Groups["value"].Value.Trim())
                : PresenceEvidence.IdentityOnly;
            result.Add(new RouterClient(ip, match.Value, name, kind, presence, []));
        }

        return result;
    }

    private static string? JsonValue(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString(),
        JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.ToString(),
        _ => null
    };

    private static string? First(IReadOnlyDictionary<string, string?> values, params string[] names) =>
        names.Select(name => values.GetValueOrDefault(name)).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    private static PresenceEvidence ParsePresence(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return PresenceEvidence.IdentityOnly;
        }

        if (ContainsOfflineMarker(value) ||
            value.Equals("0", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return PresenceEvidence.ConfirmedOffline;
        }

        return value.Equals("1", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               value.Contains("online", StringComparison.OrdinalIgnoreCase) ||
               value.Contains("active", StringComparison.OrdinalIgnoreCase) ||
               value.Contains("connected", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("up", StringComparison.OrdinalIgnoreCase) ||
               value.Contains("已连接", StringComparison.OrdinalIgnoreCase) ||
               value.Contains("在线", StringComparison.OrdinalIgnoreCase)
            ? PresenceEvidence.ConfirmedOnline
            : PresenceEvidence.IdentityOnly;
    }

    private static bool ContainsOfflineMarker(string value) =>
        value.Contains("offline", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("inactive", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("disconnected", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("not connected", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("down", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("离线", StringComparison.OrdinalIgnoreCase);

    private static ConnectionKind ParseConnectionKind(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return ConnectionKind.Unknown;
        }

        if (value.Contains("wifi", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("wlan", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("ssid", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("2.4G", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("5G", StringComparison.OrdinalIgnoreCase))
        {
            return ConnectionKind.Wireless;
        }

        if (value.Contains("ethernet", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("eth", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("lan", StringComparison.OrdinalIgnoreCase))
        {
            return ConnectionKind.Wired;
        }

        return ConnectionKind.Unknown;
    }

    private static async Task<string> ReadLimitedAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        const int maximumCharacters = 1_000_000;
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var reader = new StreamReader(stream, Encoding.UTF8, true, 4096, false);
        var buffer = new char[8192];
        var builder = new StringBuilder();
        while (builder.Length < maximumCharacters)
        {
            var count = await reader.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, maximumCharacters - builder.Length)), cancellationToken)
                .ConfigureAwait(false);
            if (count == 0)
            {
                break;
            }

            builder.Append(buffer, 0, count);
        }

        return builder.ToString();
    }

    private sealed record RouterClientParseResult(
        bool SchemaRecognized,
        IReadOnlyList<RouterClient> Clients);

    private sealed class HuaweiSession : IRouterSession
    {
        public HuaweiSession(Uri baseAddress, string fingerprint, HttpClient client, CookieContainer cookies)
        {
            BaseAddress = baseAddress;
            Fingerprint = fingerprint;
            Client = client;
            Cookies = cookies;
        }

        public Uri BaseAddress { get; }
        public string Fingerprint { get; }
        public HttpClient Client { get; }
        public CookieContainer Cookies { get; }

        public ValueTask DisposeAsync()
        {
            Client.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

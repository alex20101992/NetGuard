using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.AspNetCore.DataProtection;
using MimeKit;
using NetGuard.Server.Data;
using NetGuard.Server.Services;

namespace NetGuard.Server.Notifications;

// ───────────────────────── Configurare (salvată în Settings, secretele criptate) ─────────────────────────

public record ChannelBase
{
    public bool Enabled { get; init; }
    /// <summary>Se trimit doar alertele cu severitatea minimă dată.</summary>
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public AlertSeverity MinSeverity { get; init; } = AlertSeverity.High;
    /// <summary>Canalul primește doar alertele din „Notificări active”, nu toate alertele de la severitatea minimă.</summary>
    public bool RulesOnly { get; init; }
}

public sealed record EmailChannel : ChannelBase
{
    public string Host { get; init; } = "";
    public int Port { get; init; } = 587;
    /// <summary>StartTls (587), SslOnConnect (465) sau None (doar rețea internă).</summary>
    public string Security { get; init; } = "StartTls";
    public string Username { get; init; } = "";
    public string Password { get; init; } = "";
    public string From { get; init; } = "";
    /// <summary>Destinatari separați prin virgulă.</summary>
    public string To { get; init; } = "";
}

public sealed record WebhookChannel : ChannelBase
{
    public string Url { get; init; } = "";
    /// <summary>Doar pentru webhook-ul generic: cheie HMAC-SHA256 pentru antetul X-NetGuard-Signature.</summary>
    public string Secret { get; init; } = "";
}

public sealed record TelegramChannel : ChannelBase
{
    /// <summary>Tokenul botului de la @BotFather (secret).</summary>
    public string BotToken { get; init; } = "";
    /// <summary>Chat-uri destinatare separate prin virgulă: id-ul unei persoane, al unui grup (-100…) sau @canal.</summary>
    public string ChatIds { get; init; } = "";
}

public sealed record SyslogChannel : ChannelBase
{
    public string Host { get; init; } = "";
    public int Port { get; init; } = 514;
    /// <summary>udp sau tcp.</summary>
    public string Protocol { get; init; } = "udp";
    /// <summary>cef (ArcSight / QRadar / Sentinel / Splunk) sau json.</summary>
    public string Format { get; init; } = "cef";
    /// <summary>Trimite și jurnalul de audit (acțiunile administratorilor) către SIEM.</summary>
    public bool IncludeAudit { get; init; } = true;
}

public sealed record NotificationSettings
{
    public EmailChannel Email { get; init; } = new();
    public WebhookChannel Teams { get; init; } = new();
    public WebhookChannel Slack { get; init; } = new();
    public WebhookChannel Webhook { get; init; } = new();
    public TelegramChannel Telegram { get; init; } = new();
    public SyslogChannel Syslog { get; init; } = new() { MinSeverity = AlertSeverity.Low };
}

/// <summary>O notificare de trimis: alerta, canalele cerute de regulile potrivite și dacă e o repetare.</summary>
public sealed record Outgoing(Alert Alert, IReadOnlyList<MatchedRule> Rules, bool Repeat);

public sealed record MatchedRule(long Id, string Name, string[] Channels);

/// <summary>O intrare din istoricul trimiterilor (ultimele 300, în memorie).</summary>
public sealed record NotificationLogEntry(DateTime Time, string Channel, long AlertId, string Hostname, string Title,
    string? Rule, bool Repeat, bool Ok, string? Error);

/// <summary>
/// Trimite alertele (și, opțional, auditul) către e-mail, Telegram, Microsoft Teams, Slack, un webhook generic
/// și un SIEM prin syslog (CEF sau JSON). Trimiterea e asincronă, cu reîncercări, printr-o coadă
/// limitată: o destinație lentă sau căzută nu blochează niciodată ingestia telemetriei.
/// </summary>
public sealed partial class NotificationService(IServiceScopeFactory scopes, IDataProtectionProvider dp,
    IHttpClientFactory http, IConfiguration config, ILogger<NotificationService> log) : BackgroundService
{
    public const string SettingsKey = "Notifications";
    public const string Mask = "********";
    private const string EncPrefix = "enc:";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly IDataProtector _protector = dp.CreateProtector("NetGuard.Notifications.v1");
    private readonly Channel<object> _queue = Channel.CreateBounded<object>(
        new BoundedChannelOptions(2000) { FullMode = BoundedChannelFullMode.DropOldest });
    private volatile NotificationSettings _settings = new();

    public NotificationSettings Current => _settings;

    public static readonly string[] ChannelNames = ["telegram", "email", "teams", "slack", "webhook", "syslog"];

    public static string ChannelLabel(string c) => c switch
    {
        "telegram" => "Telegram", "email" => "E-mail", "teams" => "Teams", "slack" => "Slack",
        "webhook" => "Webhook", "syslog" => "SIEM (syslog)", _ => c
    };

    public ChannelBase ChannelConfig(string name) => Get(_settings, name);

    private static ChannelBase Get(NotificationSettings s, string name) => name switch
    {
        "telegram" => s.Telegram, "email" => s.Email, "teams" => s.Teams, "slack" => s.Slack,
        "webhook" => s.Webhook, "syslog" => s.Syslog, _ => new ChannelBase()
    };

    // ───────────── Istoric ─────────────

    private readonly LinkedList<NotificationLogEntry> _log = new();
    private readonly Lock _logLock = new();

    public IReadOnlyList<NotificationLogEntry> History()
    {
        lock (_logLock) return _log.ToList();
    }

    private void Record(string channel, Alert a, Outgoing? o, string? error)
    {
        var e = new NotificationLogEntry(DateTime.UtcNow, channel, a.Id, a.Hostname, a.Title,
            o is { Rules.Count: > 0 } ? string.Join(", ", o.Rules.Select(r => r.Name)) : null, o?.Repeat ?? false, error is null, error);
        lock (_logLock)
        {
            _log.AddFirst(e);
            while (_log.Count > 300) _log.RemoveLast();
        }
    }

    // ───────────── Notificări active: potrivire, pauză și limită ─────────────

    /// <summary>Se potrivește regula cu alerta? groupAgents = stațiile grupului regulii (dacă are grup).</summary>
    public static bool Matches(Data.NotificationRule r, Alert a, IReadOnlySet<Guid>? groupAgents)
    {
        if (r.LaunchTool is { } tool)
        {
            if (a.Type is not ("launch-watch" or "launch-blocked")) return false;
            if (a.ProcessName is null || !NetGuard.Shared.LaunchControl.Executables(tool).Contains(a.ProcessName, StringComparer.OrdinalIgnoreCase)) return false;
        }
        else if (!string.IsNullOrEmpty(r.AlertType) && !string.Equals(r.AlertType, a.Type, StringComparison.OrdinalIgnoreCase)) return false;
        if (a.Severity < r.MinSeverity) return false;
        if (r.AgentId is { } id && a.AgentId != id) return false;
        if (r.GroupId is not null && (a.AgentId is not { } aid || groupAgents is null || !groupAgents.Contains(aid))) return false;
        if (!string.IsNullOrWhiteSpace(r.Contains))
        {
            var t = r.Contains.Trim();
            bool Has(string? v) => v is not null && v.Contains(t, StringComparison.OrdinalIgnoreCase);
            if (!(Has(a.Title) || Has(a.Details) || Has(a.ProcessName) || Has(a.RemoteAddress) || Has(a.Hostname))) return false;
        }
        return true;
    }

    /// <summary>Maximum de notificări pe oră pentru o regulă (protecție la avalanșe de alerte).</summary>
    public const int MaxPerRulePerHour = 30;
    private readonly Dictionary<(long Rule, long Alert), DateTime> _lastSent = new();
    private readonly Dictionary<long, Queue<DateTime>> _ruleRate = new();
    private readonly Lock _rateLock = new();

    /// <summary>
    /// Decide dacă regula poate trimite acum pentru alertă: o repetare respectă pauza regulii,
    /// iar fiecare regulă are o limită pe oră. Întoarce motivul refuzului sau null.
    /// </summary>
    public string? Admit(Data.NotificationRule r, Alert a, bool repeat)
    {
        var now = DateTime.UtcNow;
        lock (_rateLock)
        {
            if (repeat && _lastSent.TryGetValue((r.Id, a.Id), out var last) && now - last < TimeSpan.FromMinutes(r.CooldownMinutes))
                return "pauză";
            var q = _ruleRate.TryGetValue(r.Id, out var x) ? x : _ruleRate[r.Id] = new Queue<DateTime>();
            while (q.Count > 0 && now - q.Peek() > TimeSpan.FromHours(1)) q.Dequeue();
            if (q.Count >= MaxPerRulePerHour) return "limită";
            q.Enqueue(now);
            _lastSent[(r.Id, a.Id)] = now;
            if (_lastSent.Count > 20_000)
                foreach (var k in _lastSent.Where(kv => now - kv.Value > TimeSpan.FromDays(1)).Select(kv => kv.Key).ToList()) _lastSent.Remove(k);
            return null;
        }
    }

    // ───────────── Publicare (apelat din AlertService / AuditService) ─────────────

    /// <summary>Alertă nouă sau repetată, cu regulile din „Notificări active” care s-au potrivit.</summary>
    public void PublishAlert(Alert a, IReadOnlyList<MatchedRule>? rules = null, bool repeat = false)
    {
        rules ??= [];
        if (repeat && rules.Count == 0) return;
        var s = _settings;
        if (ChannelNames.Any(n => Get(s, n).Enabled))
            _queue.Writer.TryWrite(new Outgoing(Clone(a), rules, repeat));
    }

    public void PublishAudit(AuditEntry e)
    {
        var s = _settings.Syslog;
        if (s.Enabled && s.IncludeAudit) _queue.Writer.TryWrite(e);
    }

    // ───────────── Configurare ─────────────

    public async Task LoadAsync()
    {
        using var scope = scopes.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<SettingsStore>();
        var raw = await store.GetAsync(SettingsKey);
        if (string.IsNullOrEmpty(raw)) { _settings = new(); return; }
        try { _settings = Decrypt(JsonSerializer.Deserialize<NotificationSettings>(raw, Json) ?? new()); }
        catch (Exception ex)
        {
            log.LogError(ex, "Configurația notificărilor nu a putut fi citită (cheile Data Protection s-au schimbat?)");
            _settings = new();
        }
    }

    /// <summary>Configurația pentru dashboard: secretele sunt înlocuite cu o mască.</summary>
    public NotificationSettings Masked()
    {
        var s = _settings;
        return s with
        {
            Email = s.Email with { Password = M(s.Email.Password) },
            Teams = s.Teams with { Url = M(s.Teams.Url) },
            Slack = s.Slack with { Url = M(s.Slack.Url) },
            Webhook = s.Webhook with { Url = s.Webhook.Url, Secret = M(s.Webhook.Secret) },
            Telegram = s.Telegram with { BotToken = M(s.Telegram.BotToken) }
        };
        static string M(string v) => v.Length > 0 ? Mask : "";
    }

    /// <summary>Validează și salvează. Câmpurile secrete lăsate pe mască își păstrează valoarea actuală.</summary>
    public async Task<string?> SaveAsync(NotificationSettings incoming)
    {
        var cur = _settings;
        var s = incoming with
        {
            Email = incoming.Email with { Password = Keep(incoming.Email.Password, cur.Email.Password) },
            Teams = incoming.Teams with { Url = Keep(incoming.Teams.Url, cur.Teams.Url) },
            Slack = incoming.Slack with { Url = Keep(incoming.Slack.Url, cur.Slack.Url) },
            Webhook = incoming.Webhook with { Secret = Keep(incoming.Webhook.Secret, cur.Webhook.Secret) },
            Telegram = (incoming.Telegram ?? new()) with
            {
                BotToken = Keep(incoming.Telegram?.BotToken ?? "", cur.Telegram.BotToken),
                ChatIds = string.Join(", ", SplitList(incoming.Telegram?.ChatIds ?? ""))
            }
        };
        if (Validate(s) is { } err) return err;

        using var scope = scopes.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<SettingsStore>();
        await store.SetAsync(SettingsKey, JsonSerializer.Serialize(Encrypt(s), Json));
        _settings = s;
        return null;
        static string Keep(string v, string old) => v == Mask ? old : v.Trim();
    }

    private static string? Validate(NotificationSettings s)
    {
        if (s.Email.Enabled)
        {
            if (s.Email.Host.Length == 0 || s.Email.From.Length == 0 || s.Email.To.Length == 0)
                return "E-mail: serverul SMTP, expeditorul și destinatarii sunt obligatorii";
            if (s.Email.Port is < 1 or > 65535) return "E-mail: port invalid";
            if (s.Email.Security is not ("StartTls" or "SslOnConnect" or "None")) return "E-mail: securitate invalidă";
            if (!MailboxAddress.TryParse(s.Email.From, out _)) return "E-mail: adresa expeditorului e invalidă";
            foreach (var to in SplitList(s.Email.To))
                if (!MailboxAddress.TryParse(to, out _)) return $"E-mail: destinatar invalid ({to})";
        }
        if (s.Telegram.Enabled)
        {
            if (!TelegramTokenRegex().IsMatch(s.Telegram.BotToken))
                return "Telegram: tokenul botului e invalid (formatul de la @BotFather: 123456789:AA…)";
            var chats = SplitList(s.Telegram.ChatIds).ToList();
            if (chats.Count == 0) return "Telegram: adaugă cel puțin un chat destinatar (folosește „Detectează chat-urile”)";
            if (chats.Count > 20) return "Telegram: cel mult 20 de chat-uri";
            foreach (var c in chats)
                if (!TelegramChatRegex().IsMatch(c)) return $"Telegram: chat invalid ({c}) – un număr (ex. 123456789 sau -1001234567890) sau @canal";
        }
        foreach (var (name, ch) in new[] { ("Teams", s.Teams), ("Slack", s.Slack), ("Webhook", s.Webhook) })
            if (ch.Enabled && ValidateUrl(ch.Url) is { } e) return $"{name}: {e}";
        if (s.Syslog.Enabled)
        {
            if (s.Syslog.Host.Length == 0) return "Syslog: adresa SIEM-ului e obligatorie";
            if (s.Syslog.Port is < 1 or > 65535) return "Syslog: port invalid";
            if (s.Syslog.Protocol is not ("udp" or "tcp")) return "Syslog: protocolul trebuie să fie udp sau tcp";
            if (s.Syslog.Format is not ("cef" or "json")) return "Syslog: formatul trebuie să fie cef sau json";
        }
        return null;
    }

    /// <summary>Webhook-urile pleacă din server spre exterior: cerem HTTPS (HTTP doar spre localhost, pentru teste).</summary>
    private static string? ValidateUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return "URL invalid";
        if (u.Scheme == Uri.UriSchemeHttps) return null;
        if (u.Scheme == Uri.UriSchemeHttp && u.IsLoopback) return null;
        return "URL-ul trebuie să folosească https://";
    }

    private NotificationSettings Encrypt(NotificationSettings s) => s with
    {
        Email = s.Email with { Password = Enc(s.Email.Password) },
        Teams = s.Teams with { Url = Enc(s.Teams.Url) },
        Slack = s.Slack with { Url = Enc(s.Slack.Url) },
        Webhook = s.Webhook with { Secret = Enc(s.Webhook.Secret) },
        Telegram = s.Telegram with { BotToken = Enc(s.Telegram.BotToken) }
    };

    private NotificationSettings Decrypt(NotificationSettings s) => s with
    {
        Email = s.Email with { Password = Dec(s.Email.Password) },
        Teams = s.Teams with { Url = Dec(s.Teams.Url) },
        Slack = s.Slack with { Url = Dec(s.Slack.Url) },
        Webhook = s.Webhook with { Secret = Dec(s.Webhook.Secret) },
        Telegram = (s.Telegram ?? new()) with { BotToken = Dec(s.Telegram?.BotToken ?? "") }
    };

    private string Enc(string v) => v.Length == 0 ? "" : EncPrefix + _protector.Protect(v);
    private string Dec(string v) => v.StartsWith(EncPrefix, StringComparison.Ordinal) ? _protector.Unprotect(v[EncPrefix.Length..]) : v;

    // ───────────── Trimitere ─────────────

    /// <summary>
    /// Distribuitor: fiecare canal are coada și bucla lui de trimitere (cu reîncercări), astfel încât
    /// un canal lent sau căzut nu întârzie celelalte canale.
    /// </summary>
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await LoadAsync();
        var queues = ChannelNames.ToDictionary(n => n, _ => Channel.CreateBounded<object>(
            new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true }));
        var workers = queues.Select(q => Task.Run(() => ChannelLoopAsync(q.Key, q.Value.Reader, ct), ct)).ToList();

        await foreach (var item in _queue.Reader.ReadAllAsync(ct))
        {
            var s = _settings;
            if (item is Outgoing o)
            {
                // Canalele: cele generale (alertă nouă ≥ severitatea minimă) + cele cerute de regulile potrivite, fiecare o singură dată
                var targets = new HashSet<string>();
                if (!o.Repeat)
                    foreach (var n in ChannelNames)
                        if (Get(s, n) is { Enabled: true, RulesOnly: false } ch && o.Alert.Severity >= ch.MinSeverity) targets.Add(n);
                foreach (var n in o.Rules.SelectMany(r => r.Channels).Distinct())
                {
                    if (Get(s, n).Enabled) targets.Add(n);
                    else Record(n, o.Alert, o, "canalul nu e activat în Integrări");
                }
                foreach (var n in targets) queues[n].Writer.TryWrite(o);
            }
            else if (item is AuditEntry && s.Syslog is { Enabled: true, IncludeAudit: true })
                queues["syslog"].Writer.TryWrite(item);
        }
        await Task.WhenAll(workers);
    }

    private async Task ChannelLoopAsync(string channel, ChannelReader<object> reader, CancellationToken ct)
    {
        await foreach (var item in reader.ReadAllAsync(ct))
        {
            var s = _settings; // configurația curentă la momentul trimiterii
            try
            {
                if (item is Outgoing o)
                {
                    var error = await RetryAsync(channel, () => SendAlertAsync(s, channel, o, ct), ct);
                    Record(channel, o.Alert, o, error);
                }
                else if (item is AuditEntry e && channel == "syslog")
                    await RetryAsync(channel, () => SendSyslogAsync(s.Syslog, FormatAudit(s.Syslog, e), 20 * 8 + 6, "audit", ct), ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogError(ex, "Eroare neașteptată la trimiterea notificării prin {Channel}", channel);
            }
        }
    }

    /// <summary>Trimite o alertă pe un canal (cu antetul regulii, dacă vine din „Notificări active”).</summary>
    private Task SendAlertAsync(NotificationSettings s, string channel, Outgoing o, CancellationToken ct)
    {
        var a = o.Alert;
        var shown = o.Rules.Count > 0 ? WithRuleHeader(a, o) : a;
        var rules = o.Rules.Select(r => r.Name).ToArray();
        return channel switch
        {
            "telegram" => SendTelegramAsync(s.Telegram, TelegramText(shown, o), ct),
            "email" => SendEmailAsync(s.Email, shown, ct),
            "teams" => PostJsonAsync(s.Teams.Url, TeamsPayload(shown), null, ct),
            "slack" => PostJsonAsync(s.Slack.Url, SlackPayload(shown), null, ct),
            "webhook" => PostJsonAsync(s.Webhook.Url, new { @event = o.Repeat ? "alert-repeat" : "alert", alert = AlertDto(a), rules }, s.Webhook.Secret, ct),
            "syslog" => SendSyslogAsync(s.Syslog, FormatAlert(s.Syslog, a), Pri(a.Severity), "alert", ct),
            _ => Task.CompletedTask
        };
    }

    private static Alert WithRuleHeader(Alert a, Outgoing o)
    {
        var c = Clone(a);
        c.Details = $"🔔 Notificare activă: {string.Join(", ", o.Rules.Select(r => r.Name))}" +
                    (o.Repeat ? $" – alerta s-a repetat (de {a.Count} ori)" : "") + "\n" + a.Details;
        return c;
    }

    private async Task<string?> RetryAsync(string channel, Func<Task> send, CancellationToken ct)
    {
        int[] delays = [0, 2, 10, 30];
        for (var i = 0; i < delays.Length; i++)
        {
            if (delays[i] > 0) await Task.Delay(TimeSpan.FromSeconds(delays[i]), ct);
            try { await send(); return null; }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                if (i == delays.Length - 1)
                {
                    log.LogError("Notificarea prin {Channel} a eșuat definitiv: {Message}", channel, ex.Message);
                    return ex.Message;
                }
                log.LogWarning("Notificarea prin {Channel} a eșuat ({Message}); reîncerc", channel, ex.Message);
            }
        }
        return null;
    }

    /// <summary>Trimite o alertă de test pe un canal; întoarce eroarea sau null.</summary>
    public async Task<string?> TestAsync(string channel, CancellationToken ct)
    {
        var s = _settings;
        if (!ChannelNames.Contains(channel)) return "Canal necunoscut";
        try
        {
            await SendAlertAsync(s, channel, new Outgoing(SampleAlert(), [], false), ct);
            return null;
        }
        catch (Exception ex) { return ex.Message; }
    }

    /// <summary>Testul unei reguli: trimite alerta dată (sau un exemplu) pe canalele regulii, imediat, fără reîncercări.</summary>
    public async Task<Dictionary<string, string?>> TestRuleAsync(Data.NotificationRule r, Alert? sample, CancellationToken ct)
    {
        var s = _settings;
        var a = sample is null ? SampleAlert() : Clone(sample);
        var o = new Outgoing(a, [new MatchedRule(r.Id, r.Name + " (test)", SplitList(r.Channels).ToArray())], false);
        var result = new Dictionary<string, string?>();
        foreach (var ch in o.Rules[0].Channels)
        {
            if (!Get(s, ch).Enabled) { result[ch] = "canalul nu e activat în Integrări"; continue; }
            try { await SendAlertAsync(s, ch, o, ct); result[ch] = null; }
            catch (Exception ex) { result[ch] = ex.Message; }
            Record(ch, a, o, result[ch]);
        }
        return result;
    }

    private static Alert SampleAlert() => new()
    {
            Id = 0, Hostname = Environment.MachineName, FirstSeen = DateTime.UtcNow, LastSeen = DateTime.UtcNow,
            Severity = AlertSeverity.High, Type = "test", Title = "Test notificare NetGuard",
            Details = "Dacă vezi acest mesaj, canalul de notificare funcționează.", RemoteAddress = "198.51.100.1", RemotePort = 443,
            ProcessName = "netguard-test.exe"
    };

    // ───────────── Telegram ─────────────

    [System.Text.RegularExpressions.GeneratedRegex(@"^\d{5,15}:[A-Za-z0-9_-]{30,64}$")]
    private static partial System.Text.RegularExpressions.Regex TelegramTokenRegex();

    [System.Text.RegularExpressions.GeneratedRegex(@"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31})$")]
    private static partial System.Text.RegularExpressions.Regex TelegramChatRegex();

    private string TelegramApi(string token, string method)
    {
        var b = (config["NetGuard:Notifications:TelegramApiBase"] is { Length: > 0 } v ? v : "https://api.telegram.org").TrimEnd('/');
        if (ValidateUrl(b) is { } err) throw new InvalidOperationException("Telegram API: " + err);
        return $"{b}/bot{token}/{method}";
    }

    private async Task SendTelegramAsync(TelegramChannel c, string html, CancellationToken ct)
    {
        if (c.BotToken.Length == 0) throw new InvalidOperationException("Tokenul botului Telegram nu e configurat");
        var chats = SplitList(c.ChatIds).ToList();
        if (chats.Count == 0) throw new InvalidOperationException("Niciun chat Telegram configurat");
        var errors = new List<string>();
        foreach (var chat in chats)
        {
            object chatId = long.TryParse(chat, out var n) ? n : chat;
            var body = JsonSerializer.Serialize(new { chat_id = chatId, text = html, parse_mode = "HTML", link_preview_options = new { is_disabled = true } });
            using var req = new HttpRequestMessage(HttpMethod.Post, TelegramApi(c.BotToken, "sendMessage"))
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
            using var res = await http.CreateClient("telegram").SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) errors.Add($"{chat}: {await TelegramError(res, ct)}");
        }
        if (errors.Count > 0) throw new HttpRequestException("Telegram – " + string.Join("; ", errors));
    }

    private static async Task<string> TelegramError(HttpResponseMessage res, CancellationToken ct)
    {
        try
        {
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            if (doc.RootElement.TryGetProperty("description", out var d)) return d.GetString() ?? $"HTTP {(int)res.StatusCode}";
        }
        catch (JsonException) { }
        return $"HTTP {(int)res.StatusCode} {res.ReasonPhrase}";
    }

    public sealed record TelegramChat(string Id, string Type, string Name);

    /// <summary>
    /// Chat-urile care au scris recent botului (getUpdates): administratorul trimite /start botului
    /// (sau îl adaugă într-un grup) și apoi alege chat-ul din listă. token = null/mască → tokenul salvat.
    /// </summary>
    public async Task<(List<TelegramChat>? Chats, string? Error)> TelegramChatsAsync(string? token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token) || token == Mask) token = _settings.Telegram.BotToken;
        token = token.Trim();
        if (!TelegramTokenRegex().IsMatch(token)) return (null, "Tokenul botului e invalid (formatul de la @BotFather: 123456789:AA…)");
        try
        {
            using var res = await http.CreateClient("telegram").GetAsync(TelegramApi(token, "getUpdates?limit=100&allowed_updates=%5B%22message%22%2C%22channel_post%22%2C%22my_chat_member%22%5D"), ct);
            if (!res.IsSuccessStatusCode) return (null, await TelegramError(res, ct));
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var chats = new Dictionary<string, TelegramChat>();
            foreach (var u in doc.RootElement.GetProperty("result").EnumerateArray())
                foreach (var key in new[] { "message", "channel_post", "my_chat_member" })
                    if (u.TryGetProperty(key, out var m) && m.TryGetProperty("chat", out var chat))
                    {
                        var id = chat.GetProperty("id").GetRawText();
                        var type = chat.TryGetProperty("type", out var t) ? t.GetString() ?? "" : "";
                        string? P(string n) => chat.TryGetProperty(n, out var v) ? v.GetString() : null;
                        var name = P("title") ?? string.Join(" ", new[] { P("first_name"), P("last_name") }.Where(x => x is not null));
                        if (P("username") is { } un) name += $" (@{un})";
                        chats[id] = new TelegramChat(id, type, name.Trim());
                    }
            return (chats.Values.ToList(), null);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested) { return (null, ex.Message); }
    }

    private string TelegramText(Alert a, Outgoing o)
    {
        static string H(string? v) => WebUtility.HtmlEncode(v ?? "");
        var icon = a.Severity switch { AlertSeverity.Critical => "🚨", AlertSeverity.High => "🔴", AlertSeverity.Medium => "🟠", _ => "⚪" };
        var details = a.Details.Length > 2500 ? a.Details[..2500] + " …" : a.Details;
        var sb = new StringBuilder();
        sb.Append($"{icon} <b>NetGuard · {H(SeverityRo(a.Severity))}</b>\n<b>{H(a.Title)}</b>\n\n");
        sb.Append($"🖥 Stație: <code>{H(a.Hostname)}</code>\n");
        if (a.ProcessName is not null) sb.Append($"⚙ Proces: <code>{H(a.ProcessName)}</code>\n");
        if (a.RemoteAddress is not null) sb.Append($"🌐 Remote: <code>{H(a.RemoteAddress)}{(a.RemotePort is { } p ? ":" + p : "")}</code>\n");
        sb.Append($"🔁 Apariții: {a.Count}\n\n{H(details)}");
        if (DashboardLink(a) is { } link) sb.Append($"\n\n<a href=\"{H(link)}\">Deschide în dashboard</a>");
        return sb.ToString();
    }

    private async Task SendEmailAsync(EmailChannel c, Alert a, CancellationToken ct)
    {
        if (c.Host.Length == 0) throw new InvalidOperationException("Serverul SMTP nu e configurat");
        var msg = new MimeMessage();
        msg.From.Add(MailboxAddress.Parse(c.From));
        foreach (var to in SplitList(c.To)) msg.To.Add(MailboxAddress.Parse(to));
        msg.Subject = $"[NetGuard][{SeverityRo(a.Severity)}] {a.Hostname}: {a.Title}";
        var link = DashboardLink(a);
        msg.Body = new TextPart("plain")
        {
            Text = $"""
                    Alertă NetGuard – severitate {SeverityRo(a.Severity)}

                    Stație:   {a.Hostname}
                    Titlu:    {a.Title}
                    Detalii:  {a.Details}
                    Proces:   {a.ProcessName ?? "-"}
                    Remote:   {a.RemoteAddress ?? "-"}{(a.RemotePort is { } p ? ":" + p : "")}
                    Apariții: {a.Count} (prima: {a.FirstSeen:u}, ultima: {a.LastSeen:u})
                    {(link is null ? "" : "\nDashboard: " + link)}
                    """
        };
        using var smtp = new SmtpClient { Timeout = 20_000 };
        var sec = c.Security switch
        {
            "SslOnConnect" => SecureSocketOptions.SslOnConnect,
            "None" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls
        };
        await smtp.ConnectAsync(c.Host, c.Port, sec, ct);
        if (c.Username.Length > 0) await smtp.AuthenticateAsync(c.Username, c.Password, ct);
        await smtp.SendAsync(msg, ct);
        await smtp.DisconnectAsync(true, ct);
    }

    private async Task PostJsonAsync(string url, object payload, string? hmacSecret, CancellationToken ct)
    {
        if (ValidateUrl(url) is { } err) throw new InvalidOperationException(err);
        var body = JsonSerializer.Serialize(payload, Json);
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrEmpty(hmacSecret))
        {
            var sig = Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(hmacSecret), Encoding.UTF8.GetBytes(body)));
            req.Headers.Add("X-NetGuard-Signature", "sha256=" + sig);
        }
        using var res = await http.CreateClient("notifications").SendAsync(req, ct);
        if (!res.IsSuccessStatusCode)
            throw new HttpRequestException($"HTTP {(int)res.StatusCode} {res.ReasonPhrase}");
    }

    private static async Task SendSyslogAsync(SyslogChannel c, string message, int pri, string msgId, CancellationToken ct)
    {
        if (c.Host.Length == 0) throw new InvalidOperationException("Adresa SIEM-ului nu e configurată");
        // RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
        var line = $"<{pri}>1 {DateTime.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {Environment.MachineName} NetGuard - {msgId} - {message}";
        var bytes = Encoding.UTF8.GetBytes(line + (c.Protocol == "tcp" ? "\n" : ""));
        if (c.Protocol == "tcp")
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            await tcp.ConnectAsync(c.Host, c.Port, cts.Token);
            await tcp.GetStream().WriteAsync(bytes, cts.Token);
        }
        else
        {
            using var udp = new UdpClient();
            await udp.SendAsync(bytes, c.Host, c.Port, ct);
        }
    }

    // ───────────── Formate ─────────────

    private static int Pri(AlertSeverity s) => 20 * 8 + s switch // facility local4
    {
        AlertSeverity.Critical => 2,
        AlertSeverity.High => 3,
        AlertSeverity.Medium => 4,
        _ => 5
    };

    private static int CefSeverity(AlertSeverity s) => s switch
    {
        AlertSeverity.Critical => 10, AlertSeverity.High => 8, AlertSeverity.Medium => 5, _ => 3
    };

    internal static string FormatAlert(SyslogChannel c, Alert a)
    {
        if (c.Format == "json") return JsonSerializer.Serialize(new { type = "alert", alert = AlertDto(a) }, Json);
        var ext = new List<string>
        {
            "rt=" + new DateTimeOffset(a.LastSeen).ToUnixTimeMilliseconds(),
            "dvchost=" + CefExt(a.Hostname),
            "cnt=" + a.Count,
            "msg=" + CefExt(a.Details),
            "cs1Label=alertId", "cs1=" + a.Id,
            "cs2Label=status", "cs2=" + a.Status
        };
        if (a.RemoteAddress is not null) ext.Add("dst=" + CefExt(a.RemoteAddress));
        if (a.RemotePort is { } p) ext.Add("dpt=" + p);
        if (a.ProcessName is not null) ext.Add("sproc=" + CefExt(a.ProcessName));
        if (a.AgentId is { } id) ext.Add("cs3Label=agentId cs3=" + id);
        return $"CEF:0|NetGuard|NetGuard Server|0.3|{CefHeader(a.Type)}|{CefHeader(a.Title)}|{CefSeverity(a.Severity)}|{string.Join(' ', ext)}";
    }

    internal static string FormatAudit(SyslogChannel c, AuditEntry e)
    {
        if (c.Format == "json") return JsonSerializer.Serialize(new { type = "audit", e.Timestamp, e.User, e.Action, e.Details, e.Ip }, Json);
        var ext = $"rt={new DateTimeOffset(e.Timestamp).ToUnixTimeMilliseconds()} suser={CefExt(e.User)} msg={CefExt(e.Details)}"
                  + (e.Ip is null ? "" : " src=" + CefExt(e.Ip));
        return $"CEF:0|NetGuard|NetGuard Server|0.3|audit:{CefHeader(e.Action)}|{CefHeader(e.Action)}|2|{ext}";
    }

    private static string CefHeader(string s) =>
        s.Replace("\\", "\\\\").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    private static string CefExt(string s) =>
        s.Replace("\\", "\\\\").Replace("=", "\\=").Replace("\r", "\\r").Replace("\n", "\\n");

    private static object AlertDto(Alert a) => new
    {
        a.Id, a.AgentId, a.Hostname, a.FirstSeen, a.LastSeen, a.Count,
        Severity = a.Severity.ToString(), a.Type, a.Title, a.Details,
        a.ProcessName, a.RemoteAddress, a.RemotePort, Status = a.Status.ToString()
    };

    private object TeamsPayload(Alert a)
    {
        var facts = new List<object>
        {
            new { title = "Stație", value = a.Hostname },
            new { title = "Severitate", value = SeverityRo(a.Severity) },
            new { title = "Proces", value = a.ProcessName ?? "-" },
            new { title = "Remote", value = (a.RemoteAddress ?? "-") + (a.RemotePort is { } p ? ":" + p : "") },
            new { title = "Apariții", value = a.Count.ToString() }
        };
        var body = new List<object>
        {
            new { type = "TextBlock", text = $"🛡 NetGuard: {a.Title}", weight = "Bolder", size = "Medium", wrap = true,
                  color = a.Severity >= AlertSeverity.High ? "Attention" : "Warning" },
            new { type = "TextBlock", text = a.Details, wrap = true },
            new { type = "FactSet", facts }
        };
        var actions = DashboardLink(a) is { } link ? new object[] { new { type = "Action.OpenUrl", title = "Deschide în dashboard", url = link } } : [];
        // Format pentru fluxurile Teams „Workflows” (webhook-urile Office 365 Connectors sunt retrase)
        return new
        {
            type = "message",
            attachments = new[]
            {
                new
                {
                    contentType = "application/vnd.microsoft.card.adaptive",
                    content = new Dictionary<string, object>
                    {
                        ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
                        ["type"] = "AdaptiveCard", ["version"] = "1.4", ["body"] = body, ["actions"] = actions
                    }
                }
            }
        };
    }

    private object SlackPayload(Alert a)
    {
        var emoji = a.Severity switch { AlertSeverity.Critical => ":rotating_light:", AlertSeverity.High => ":red_circle:", AlertSeverity.Medium => ":large_orange_circle:", _ => ":white_circle:" };
        var link = DashboardLink(a);
        var text = $"{emoji} *NetGuard [{SeverityRo(a.Severity)}]* `{a.Hostname}`: {a.Title}\n{a.Details}" +
                   (a.RemoteAddress is null ? "" : $"\nRemote: `{a.RemoteAddress}{(a.RemotePort is { } p ? ":" + p : "")}`") +
                   (a.ProcessName is null ? "" : $"  Proces: `{a.ProcessName}`") +
                   (link is null ? "" : $"\n<{link}|Deschide în dashboard>");
        return new { text };
    }

    private string? DashboardLink(Alert a)
    {
        var baseUrl = config["NetGuard:PublicUrl"];
        return string.IsNullOrWhiteSpace(baseUrl) ? null : baseUrl.TrimEnd('/') + "/#alerts";
    }

    public static string SeverityRo(AlertSeverity s) => s switch
    {
        AlertSeverity.Critical => "Critică", AlertSeverity.High => "Ridicată", AlertSeverity.Medium => "Medie", _ => "Scăzută"
    };

    private static IEnumerable<string> SplitList(string s) =>
        s.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static Alert Clone(Alert a) => new()
    {
        Id = a.Id, AgentId = a.AgentId, Hostname = a.Hostname, FirstSeen = a.FirstSeen, LastSeen = a.LastSeen,
        Count = a.Count, Severity = a.Severity, Type = a.Type, Title = a.Title, Details = a.Details,
        Status = a.Status,
        ProcessName = a.ProcessName, RemoteAddress = a.RemoteAddress, RemotePort = a.RemotePort
    };
}

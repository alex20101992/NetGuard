using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using System.Threading.RateLimiting;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Server.Endpoints;
using NetGuard.Server.Notifications;
using NetGuard.Server.Services;
using NetGuard.Shared;

var builder = WebApplication.CreateBuilder(args);

// ─────────────── Servicii ───────────────
// Baza de date: SQLite (implicit, o stație–zeci de stații) sau PostgreSQL (instalări mari)
var dbProvider = builder.Configuration.GetValue("NetGuard:Database:Provider", "Sqlite")!;
if (dbProvider.Equals("Postgres", StringComparison.OrdinalIgnoreCase) || dbProvider.Equals("PostgreSQL", StringComparison.OrdinalIgnoreCase))
{
    var cs = builder.Configuration["NetGuard:Database:ConnectionString"];
    if (string.IsNullOrWhiteSpace(cs)) throw new InvalidOperationException("NetGuard:Database:ConnectionString lipsește pentru PostgreSQL");
    builder.Services.AddDbContext<NetGuardDb>(o => o.UseNpgsql(cs));
}
else
{
    var dbPath = builder.Configuration.GetValue("NetGuard:DatabasePath", "netguard.db")!;
    builder.Services.AddDbContext<NetGuardDb>(o => o.UseSqlite($"Data Source={dbPath}"));
}

builder.Services.ConfigureHttpJsonOptions(o =>
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));

builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<SettingsStore>();
builder.Services.AddScoped<AuditService>();
builder.Services.AddSingleton<LiveState>();
builder.Services.AddSingleton<LoginThrottle>();
builder.Services.AddHostedService<RetentionService>();

// Semnarea politicilor + criptarea secretelor MFA (chei persistate langa server, in keys/)
builder.Services.AddSingleton<PolicySigningKey>();
var dataProtection = builder.Services.AddDataProtection()
    .SetApplicationName("NetGuard")
    .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(builder.Environment.ContentRootPath, "keys", "dataprotection")));
// Pe Windows, cheile de pe disc sunt criptate cu DPAPI (legate de mașină); pe Linux: permisiuni restrictive pe keys/
if (OperatingSystem.IsWindows()) dataProtection.ProtectKeysWithDpapi(protectToLocalMachine: true);

// Detecție și alerte
builder.Services.AddHttpClient("threatintel", c =>
{
    c.Timeout = TimeSpan.FromSeconds(60);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("NetGuard-Server/0.2 (+threat-intel)");
});
builder.Services.AddSingleton<ThreatIntelService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ThreatIntelService>());
builder.Services.AddSingleton<DetectionEngine>();
builder.Services.AddSingleton<GeoIpService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<GeoIpService>());
builder.Services.AddHttpClient("virustotal", c =>
{
    c.Timeout = TimeSpan.FromSeconds(20);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("NetGuard-Server");
});
builder.Services.AddSingleton<VirusTotalService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<VirusTotalService>());
builder.Services.AddSingleton<UrlCheckService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<UrlCheckService>());
builder.Services.AddSingleton<TrafficAlertService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<TrafficAlertService>());
builder.Services.AddSingleton<CategoryService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<CategoryService>());

// Notificări (e-mail, Teams, Slack, webhook) și export SIEM (syslog CEF/JSON)
builder.Services.AddHttpClient("notifications", c =>
{
    c.Timeout = TimeSpan.FromSeconds(15);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("NetGuard-Server/0.3 (+notifications)");
});
// Telegram: tokenul botului e în calea URL-ului, deci clientul nu are loggere (nu ajunge în jurnale)
builder.Services.AddHttpClient("telegram", c =>
{
    c.Timeout = TimeSpan.FromSeconds(20);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("NetGuard-Server/0.4 (+notifications)");
}).RemoveAllLoggers();
builder.Services.AddSingleton<NotificationService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<NotificationService>());

// mTLS: CA internă, certificat HTTPS al serverului și endpoint dedicat agenților (cere certificat de client)
builder.Services.AddSingleton<AgentCertificateAuthority>();
var config = builder.Configuration;
builder.Services.AddOptions<KestrelServerOptions>().Configure<AgentCertificateAuthority, ILoggerFactory>((k, ca, lf) =>
{
    var log = lf.CreateLogger("NetGuard.Tls");
    var names = config.GetSection("NetGuard:Tls:Hostnames").Get<string[]>() ?? [];
    var ownCert = config.GetSection("Kestrel:Certificates:Default").Exists();
    X509Certificate2? cert = null;
    X509Certificate2 ServerCert() => cert ??= ca.GetServerCertificate(names);
    if (!ownCert) k.ConfigureHttpsDefaults(o => o.ServerCertificateSelector = (_, _) => ServerCert());

    var agentUrl = config["NetGuard:Tls:AgentUrl"];
    if (string.IsNullOrWhiteSpace(agentUrl)) return;

    // Kestrel ignoră "Urls" când endpoint-urile sunt adăugate din cod, deci le re-adăugăm explicit
    foreach (var url in (config["urls"] ?? "http://localhost:5000").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        ListenOn(k, url, lo => { if (url.StartsWith("https", StringComparison.OrdinalIgnoreCase)) lo.UseHttps(); }, log);

    // Endpoint separat pentru agenți: browserele dashboard-ului nu sunt întrebate niciodată de certificate de client
    ListenOn(k, agentUrl, lo => lo.UseHttps(new HttpsConnectionAdapterOptions
    {
        ServerCertificateSelector = ownCert ? null : (_, _) => ServerCert(),
        ClientCertificateMode = ClientCertificateMode.AllowCertificate,
        // Validarea (CA internă + agentul corect + amprenta înregistrată) se face în API-ul agenților
        ClientCertificateValidation = (_, _, _) => true
    }), log);
});
builder.Services.AddResponseCompression(o =>
{
    // Doar listele de categorii (text simplu, fără secrete) – nu comprimăm răspunsuri cu date sensibile (BREACH)
    o.EnableForHttps = true;
    o.MimeTypes = ["text/plain"];
    o.Providers.Add<GzipCompressionProvider>();
});
builder.Services.AddScoped<AlertService>();
builder.Services.AddHostedService<AgentHealthService>();
builder.Services.AddSignalR().AddJsonProtocol(o =>
    o.PayloadSerializerOptions.Converters.Add(new JsonStringEnumConverter()));

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "netguard.auth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Strict;
        o.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
            ? CookieSecurePolicy.SameAsRequest
            : CookieSecurePolicy.Always;
        o.ExpireTimeSpan = TimeSpan.FromHours(8);
        o.SlidingExpiration = true;
        // API: 401/403 în loc de redirect către o pagină de login
        o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = 401; return Task.CompletedTask; };
        o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = 403; return Task.CompletedTask; };
        // La fiecare cerere: contul trebuie să existe, să fie activ și să aibă același rol ca la login
        o.Events.OnValidatePrincipal = async ctx =>
        {
            var name = ctx.Principal?.Identity?.Name;
            var db = ctx.HttpContext.RequestServices.GetRequiredService<NetGuardDb>();
            var user = name is null ? null : await db.Admins.AsNoTracking().FirstOrDefaultAsync(a => a.Username == name);
            if (user is null || user.Disabled || user.Role != ctx.Principal!.FindFirstValue(ClaimTypes.Role))
            {
                ctx.RejectPrincipal();
                await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            }
        };
    });
builder.Services.AddAuthorizationBuilder()
    .AddPolicy(AdminEndpoints.AdminPolicy, p => p.RequireRole(Roles.Admin))
    .AddPolicy(AdminEndpoints.OperatorPolicy, p => p.RequireRole(Roles.Admin, Roles.Operator));

builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = 429;
    o.AddPolicy("strict", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
});

builder.Services.Configure<Microsoft.AspNetCore.Http.Features.FormOptions>(o => o.MultipartBodyLengthLimit = 1);
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 10 * 1024 * 1024);

var app = builder.Build();

// ─────────────── Inițializare bază de date + secrete ───────────────
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
    SchemaUpgrader.Upgrade(db, app.Logger);
    if (db.Database.IsSqlite()) db.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");
    // Conturile create înainte de introducerea rolurilor devin Admin
    db.Admins.Where(a => a.Role == "" || a.Role == null).ExecuteUpdate(s => s.SetProperty(a => a.Role, Roles.Admin));

    var settings = scope.ServiceProvider.GetRequiredService<SettingsStore>();
    if (string.IsNullOrEmpty(await settings.GetAsync(SettingsStore.EnrollmentTokenKey)))
    {
        var configured = app.Configuration["NetGuard:EnrollmentToken"];
        await settings.SetAsync(SettingsStore.EnrollmentTokenKey,
            string.IsNullOrWhiteSpace(configured) ? Secrets.NewToken() : configured);
    }

    if (!db.Admins.Any())
    {
        var configured = app.Configuration["NetGuard:InitialAdminPassword"];
        var password = string.IsNullOrWhiteSpace(configured) ? Secrets.NewToken(12) : configured;
        db.Admins.Add(new AdminUser
        {
            Username = "admin",
            PasswordHash = PasswordHasher.Hash(password),
            CreatedAt = DateTime.UtcNow
        });
        db.SaveChanges();
        if (string.IsNullOrWhiteSpace(configured))
            app.Logger.LogWarning(
                "Cont admin inițial creat. Utilizator: admin  Parolă: {Password}  — schimb-o după prima autentificare!",
                password);
        else
            app.Logger.LogWarning("Cont admin inițial creat. Utilizator: admin, parola din configurare (NetGuard:InitialAdminPassword) — schimb-o după prima autentificare!");
    }
}

// Listele externe actualizate → politicile care le folosesc sunt republicate (agenții le preiau la următorul contact)
async Task BumpIfAsync(Func<NetGuardDb, SettingsStore, Task<bool>> condition, string reason)
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
    var settings = scope.ServiceProvider.GetRequiredService<SettingsStore>();
    if (!await condition(db, settings)) return;
    var rev = await settings.BumpPolicyRevisionAsync();
    app.Logger.LogInformation("Politică republicată (revizia {Rev}): {Reason}", rev, reason);
}
app.Services.GetRequiredService<ThreatIntelService>().Updated += () => BumpIfAsync(
    async (_, s) => await s.GetAsync(SettingsStore.ThreatIntelAutoBlockKey) == "true", "threat intel actualizat");
app.Services.GetRequiredService<GeoIpService>().Updated += () => BumpIfAsync(
    (db, _) => db.Rules.AnyAsync(r => r.Enabled && r.Type == RuleType.BlockCountry), "baza GeoIP actualizată");
app.Services.GetRequiredService<CategoryService>().Updated += () => BumpIfAsync(
    (db, _) => db.Rules.AnyAsync(r => r.Enabled && r.Type == RuleType.BlockCategory), "liste de categorii actualizate");
app.Services.GetRequiredService<VirusTotalService>().ThreatsChanged += () => BumpIfAsync(
    (_, _) => Task.FromResult(true), "lista site-urilor periculoase (VirusTotal) s-a schimbat");

// ─────────────── Pipeline HTTP ───────────────
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    await next();
});

app.UseResponseCompression();
app.UseDefaultFiles();
var contentTypes = new Microsoft.AspNetCore.StaticFiles.FileExtensionContentTypeProvider();
contentTypes.Mappings[".crx"] = "application/x-chrome-extension"; // extensia NetGuard găzduită (instalare forțată)
var staticFiles = new StaticFileOptions
{
    ContentTypeProvider = contentTypes,
    // index.html nu se păstrează în cache (după o actualizare, browserul preia imediat noua versiune);
    // fișierele din assets/ au hash în nume și pot fi păstrate în cache
    OnPrepareResponse = ctx =>
    {
        if (ctx.File.Name == "index.html")
            ctx.Context.Response.Headers.CacheControl = "no-cache, no-store, must-revalidate";
    }
};
app.UseStaticFiles(staticFiles);
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapAgentEndpoints();
app.MapAdminEndpoints();
app.MapIntegrationEndpoints();
app.MapGroupEndpoints();
app.MapBlockPageEndpoints();
app.MapAppControlEndpoints();
app.MapVirusTotalEndpoints();
app.MapThreatIntelEndpoints();
app.MapTrafficAlertEndpoints();
app.MapNotificationRuleEndpoints();
app.MapXdrEndpoints();
app.MapAllowlistEndpoints();
app.MapTaskManagerEndpoints();
app.MapExecFolderEndpoints();
app.MapLanEndpoints();
app.MapUrlCheckEndpoints();
app.MapHub<LiveHub>("/hubs/live");
app.MapGet("/api/health", () => Results.Ok(new { status = "ok" }));
// Manifestul de actualizare al extensiei NetGuard (Chrome / Edge), cu adresa acestui server
app.MapGet("/ext/update.xml", (HttpContext ctx, IWebHostEnvironment env) =>
{
    var file = env.WebRootFileProvider.GetFileInfo("ext/version.json");
    if (!file.Exists) return Results.NotFound();
    using var stream = file.CreateReadStream();
    var info = System.Text.Json.JsonDocument.Parse(stream).RootElement;
    var id = info.GetProperty("id").GetString();
    var version = info.GetProperty("version").GetString();
    var codebase = $"{ctx.Request.Scheme}://{ctx.Request.Host}/ext/netguard.crx";
    return Results.Text($"<?xml version='1.0' encoding='UTF-8'?>\n<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n" +
        $"  <app appid='{id}'>\n    <updatecheck codebase='{System.Security.SecurityElement.Escape(codebase)}' version='{version}' />\n  </app>\n</gupdate>\n",
        "application/xml");
});
app.MapFallbackToFile("index.html", staticFiles);

app.Run();

static void ListenOn(KestrelServerOptions k, string url, Action<ListenOptions> configure, ILogger log)
{
    var u = new Uri(url.Replace("://*", "://0.0.0.0").Replace("://+", "://0.0.0.0"));
    var host = u.Host.Trim('[', ']');
    if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) k.ListenLocalhost(u.Port, configure);
    else if (IPAddress.TryParse(host, out var ip))
    {
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) k.ListenAnyIP(u.Port, configure);
        else k.Listen(ip, u.Port, configure);
    }
    else
    {
        log.LogWarning("Adresa {Url} nu e un IP; ascult pe toate interfețele, portul {Port}", url, u.Port);
        k.ListenAnyIP(u.Port, configure);
    }
}


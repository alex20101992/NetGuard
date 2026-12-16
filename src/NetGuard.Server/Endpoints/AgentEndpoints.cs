using System.Security.Cryptography;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

/// <summary>
/// API folosit de agenți. Autentificare: ID agent + cheie secretă (emisă la înrolare) și, când e activat,
/// certificat de client mTLS emis de CA internă (NetGuard:Tls:RequireAgentCertificate).
/// </summary>
public static class AgentEndpoints
{
    private const int MaxEventsPerBatch = 5000;
    /// <summary>Adrese per regulă sintetizată (threat intel / țară) – limită practică Windows Firewall.</summary>
    private const int AddressChunk = 400;

    public static void MapAgentEndpoints(this WebApplication app)
    {
        var g = app.MapGroup("/api/agent");

        g.MapPost("/enroll", async (EnrollRequest req, NetGuardDb db, SettingsStore settings,
            AuditService audit, HttpContext ctx, IHubContext<LiveHub> hub, PolicySigningKey signingKey,
            AgentCertificateAuthority ca) =>
        {
            var expected = await settings.GetAsync(SettingsStore.EnrollmentTokenKey) ?? "";
            if (expected.Length == 0 || !Secrets.FixedTimeEquals(req.EnrollmentToken ?? "", expected))
            {
                await audit.LogAsync("agent.enroll.denied", $"Token invalid de la {req.Hostname}", "agent");
                return Results.Unauthorized();
            }

            var key = Secrets.NewToken(48);
            var agent = new AgentEntity
            {
                Id = Guid.NewGuid(),
                Hostname = Trunc(req.Hostname, 255),
                OsVersion = Trunc(req.OsVersion, 255),
                AgentVersion = Trunc(req.AgentVersion, 50),
                LoggedUser = req.LoggedUser is null ? null : Trunc(req.LoggedUser, 255),
                KeyHash = Secrets.Sha256(key),
                EnrolledAt = DateTime.UtcNow,
                LastSeen = DateTime.UtcNow,
                LastIp = ctx.Connection.RemoteIpAddress?.ToString()
            };

            string? clientCert = null;
            if (!string.IsNullOrEmpty(req.Csr))
            {
                try { clientCert = IssueCertificate(agent, req.Csr, ca); }
                catch (Exception ex) when (ex is CryptographicException or FormatException)
                {
                    return Results.BadRequest("CSR invalid: " + ex.Message);
                }
            }

            db.Agents.Add(agent);
            await db.SaveChangesAsync();
            await audit.LogAsync("agent.enroll", $"Stație înrolată: {agent.Hostname} ({agent.Id})" +
                (clientCert is null ? "" : " cu certificat mTLS"), "agent");
            await hub.Clients.All.SendAsync("agentsChanged");
            return Results.Ok(new EnrollResponse(agent.Id, key, signingKey.PublicKey, clientCert, ca.CaBase64));
        }).RequireRateLimiting("strict");

        // Certificatul CA intern (public): agentul îl acceptă doar dacă amprenta = ServerCaSha256 configurat
        g.MapGet("/ca", (AgentCertificateAuthority ca) =>
            Results.Bytes(ca.CaCertificate.RawData, "application/pkix-cert", "netguard-ca.cer"));

        // Emitere / reînnoire certificat de client (agenți înrolați înainte de mTLS sau certificat aproape expirat)
        g.MapPost("/certificate", async (NetGuard.Shared.CertificateRequest req, HttpContext ctx, NetGuardDb db,
            AgentCertificateAuthority ca, AuditService audit) =>
        {
            var agent = await AuthenticateAsync(ctx, db, allowMissingCertificate: true);
            if (agent is null) return Results.Unauthorized();
            // Reînnoirea unui certificat existent cere prezentarea lui (o cheie furată nu poate înlocui certificatul)
            if (agent.CertThumbprint is not null && ctx.Connection.ClientCertificate is null) return Results.Unauthorized();
            string cert;
            try { cert = IssueCertificate(agent, req.Csr, ca); }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                return Results.BadRequest("CSR invalid: " + ex.Message);
            }
            await db.SaveChangesAsync();
            await audit.LogAsync("agent.certificate", $"Certificat mTLS emis pentru {agent.Hostname} ({agent.Id}), valabil până la {agent.CertNotAfter:u}", "agent");
            return Results.Ok(new CertificateResponse(cert, ca.CaBase64));
        }).RequireRateLimiting("strict");

        g.MapPost("/telemetry", async (TelemetryBatch batch, HttpContext ctx, NetGuardDb db,
            SettingsStore settings, LiveState live, IHubContext<LiveHub> hub,
            DetectionEngine detection, AlertService alerts, GeoIpService geo, VirusTotalService vt, PolicySigningKey signingKey) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            if (batch.Connections.Count > MaxEventsPerBatch || batch.DnsQueries.Count > MaxEventsPerBatch)
                return Results.BadRequest("Batch prea mare");

            var previousError = agent.PolicyError;
            agent.LastSeen = DateTime.UtcNow;
            agent.LastIp = ctx.Connection.RemoteIpAddress?.ToString();
            agent.Hostname = Trunc(batch.Hostname, 255);
            agent.LoggedUser = batch.LoggedUser is null ? null : Trunc(batch.LoggedUser, 255);
            agent.AgentVersion = Trunc(batch.AgentVersion, 50);
            agent.AppliedRevision = batch.AppliedPolicyRevision;
            agent.PolicyError = batch.PolicyError is null ? null : Trunc(batch.PolicyError, 2000);

            var records = batch.Connections.Select(e => { var asn = geo.LookupAsn(e.RemoteAddress); return new ConnectionRecord
            {
                AgentId = agent.Id,
                Timestamp = e.Timestamp.UtcDateTime,
                EventType = e.EventType,
                Protocol = e.Protocol,
                Direction = e.Direction,
                LocalAddress = Trunc(e.LocalAddress, 64),
                LocalPort = e.LocalPort,
                RemoteAddress = Trunc(e.RemoteAddress, 64),
                RemotePort = e.RemotePort,
                State = Trunc(e.State, 32),
                Pid = e.Pid,
                ProcessName = Trunc(e.ProcessName, 260),
                ProcessPath = e.ProcessPath is null ? null : Trunc(e.ProcessPath, 1024),
                RemoteDomain = e.RemoteDomain is null ? null : Trunc(e.RemoteDomain, 255),
                BytesSent = Math.Max(0, e.BytesSent),
                BytesReceived = Math.Max(0, e.BytesReceived),
                Source = Trunc(e.Source, 8),
                Country = geo.Lookup(e.RemoteAddress),
                Asn = asn?.Number,
                AsnOrg = asn is null ? null : Trunc(asn.Organization, 200)
            }; }).ToList();
            db.Connections.AddRange(records);
            db.DnsQueries.AddRange(batch.DnsQueries.Select(d => new DnsRecord
            {
                AgentId = agent.Id,
                Timestamp = d.Timestamp.UtcDateTime,
                QueryName = Trunc(d.QueryName, 255),
                Results = Trunc(d.Results, 1024),
                Pid = d.Pid,
                ProcessName = Trunc(d.ProcessName, 260),
                Status = d.Status,
                BlockedBy = d.BlockedBy is null ? null : Trunc(d.BlockedBy, 255)
            }));
            // Site-urile accesate (nedeblocate) ajung în verificarea VirusTotal din fundal (dacă e configurată)
            if (vt.Active)
                foreach (var name in batch.DnsQueries.Where(q => q.BlockedBy is null).Select(q => q.QueryName).Distinct().Take(500))
                    vt.Observe(name, agent.Id);
            var appAlerts = await UpsertApplicationsAsync(db, agent, batch);
            appAlerts.AddRange(await ProcessIngest.IngestAsync(db, agent, batch, vt));
            if (batch.InstalledPrograms is { } programs)
            {
                // Inventarul complet: înlocuim lista stației
                await db.InstalledPrograms.Where(p => p.AgentId == agent.Id).ExecuteDeleteAsync();
                var now = DateTime.UtcNow;
                db.InstalledPrograms.AddRange(programs.Take(3000).Select(p => new InstalledProgramRecord
                {
                    AgentId = agent.Id, Name = Trunc(p.Name, 200), Publisher = TruncN(p.Publisher, 200), Version = TruncN(p.Version, 60),
                    InstallLocation = TruncN(p.InstallLocation, 400), MainExe = TruncN(p.MainExe, 400),
                    Scope = Trunc(p.Scope, 120), InstallDate = TruncN(p.InstallDate, 20), ReportedAt = now,
                    RegistryKey = TruncN(p.RegistryKey, 600), UninstallString = TruncN(p.UninstallString, 1000),
                    QuietUninstallString = TruncN(p.QuietUninstallString, 1000), WindowsInstaller = p.WindowsInstaller
                }));
            }
            await db.SaveChangesAsync();

            if (batch.Snapshot is not null) live.SetSnapshot(agent.Id, batch.Snapshot);

            // Push live către dashboard (cu țara calculată)
            var meta = new { agentId = agent.Id, hostname = agent.Hostname };
            if (batch.Connections.Count > 0)
                await hub.Clients.All.SendAsync("connections", meta,
                    batch.Connections.Zip(records).TakeLast(300).Select(p => p.First with { Country = p.Second.Country, Asn = p.Second.Asn, AsnOrg = p.Second.AsnOrg }));
            if (batch.DnsQueries.Count > 0)
                await hub.Clients.All.SendAsync("dns", meta, batch.DnsQueries.TakeLast(300));
            await hub.Clients.All.SendAsync("agentSeen", agent.Id, agent.LastSeen);

            // Detecție: analiza lotului + țări monitorizate + starea agentului
            var candidates = detection.Analyze(agent.Id, agent.Hostname, batch);
            candidates.AddRange(appAlerts);
            candidates.AddRange(GeoAlerts(agent, records, await settings.GetAsync(SettingsStore.GeoWatchKey)));
            if (agent.PolicyError is not null && agent.PolicyError != previousError)
                candidates.Add(new AlertCandidate(agent.Id, agent.Hostname, AlertSeverity.High, "policy-error",
                    "Politica nu a putut fi aplicată pe stație", agent.PolicyError, DedupKey: $"policy-error|{agent.Id}"));
            await alerts.RaiseAsync(candidates);
            await alerts.ResolveOfflineAsync(agent.Id);

            return Results.Ok(new TelemetryResponse(await settings.GetPolicyRevisionAsync(), await PendingCommandsAsync(db, agent, signingKey),
                SupportsTaskManager(agent.AgentVersion) ? live.LiveRequests(agent.Id) : null));
        }).DisableAntiforgery();

        g.MapGet("/policy", async (HttpContext ctx, NetGuardDb db, SettingsStore settings, IConfiguration config,
            PolicySigningKey signingKey, ThreatIntelService threatIntel, GeoIpService geo, CategoryService categories,
            VirusTotalService vt) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();

            // Regulile stației = globale + ale grupurilor din care face parte + cele individuale
            var groupIds = await db.GroupMembers.AsNoTracking()
                .Where(m => m.AgentId == agent.Id).Select(m => m.GroupId).ToListAsync();
            var entities = await db.Rules.AsNoTracking()
                .Where(r => r.Enabled && ((r.AgentId == null && r.GroupId == null) || r.AgentId == agent.Id
                    || (r.GroupId != null && groupIds.Contains(r.GroupId.Value))))
                .OrderBy(r => r.Id)
                .ToListAsync();

            // Excepțiile (AllowDomain) au prioritate: anulează blocările de domeniu acoperite și ajung
            // la agent ca listă separată, aplicată și peste categorii.
            var allowed = entities.Where(r => r.Type == RuleType.AllowDomain)
                .Select(r => r.Value).Distinct(StringComparer.Ordinal).ToList();
            static bool IsAllowed(string domain, List<string> allow) =>
                allow.Any(a => domain == a || domain.EndsWith("." + a, StringComparison.Ordinal));

            var rules = new List<PolicyRuleDto>();
            var categoryInfos = new Dictionary<string, CategoryListInfo>();
            foreach (var r in entities)
            {
                if (r.Type == RuleType.AllowDomain) continue;
                // Agenții mai vechi nu cunosc tipurile noi: ar respinge întreaga politică
                if (r.Type == RuleType.BlockLaunch && !SupportsLaunchControl(agent.AgentVersion)) continue;
                if (r.Type == RuleType.BlockAppRun && !SupportsAppManagement(agent.AgentVersion)) continue;
                if (r.Type == RuleType.BlockExecFolder && !SupportsExecFolders(agent.AgentVersion)) continue;
                if (r.Type == RuleType.BlockDomain && IsAllowed(r.Value, allowed)) continue;
                var dto = new PolicyRuleDto
                {
                    Id = r.Id, Type = r.Type, Value = r.Value,
                    Direction = r.Direction, Protocol = r.Protocol, Description = r.Description,
                    Schedule = r.GetSchedule(),
                    BlockResources = r.BlockResources
                };
                switch (r.Type)
                {
                    // Țara devine intervale IP (agentul nu are nevoie de baza GeoIP)
                    case RuleType.BlockCountry:
                        var i = 0;
                        foreach (var chunk in geo.GetRanges(r.Value).Chunk(AddressChunk))
                            rules.Add(dto with
                            {
                                Id = -(1_000_000 + r.Id * 1000 + i++), Type = RuleType.BlockIp, Value = string.Join(",", chunk),
                                Description = r.Description ?? $"Țara {r.Value}"
                            });
                        break;
                    case RuleType.BlockCategory:
                        if (categories.Info(r.Value) is { } info) categoryInfos[info.Id] = info;
                        rules.Add(dto);
                        break;
                    default:
                        rules.Add(dto);
                        break;
                }
            }

            // Blocare automată a IP-urilor din feed-urile de threat intel (dacă e activată)
            if (await settings.GetAsync(SettingsStore.ThreatIntelAutoBlockKey) == "true")
            {
                var chunkId = -1;
                foreach (var chunk in threatIntel.GetBlockList().Chunk(AddressChunk))
                    rules.Add(new PolicyRuleDto
                    {
                        Id = chunkId--, Type = RuleType.BlockIp, Value = string.Join(",", chunk),
                        Direction = TrafficDirection.Both, Description = "Threat intel: IP-uri/rețele malițioase cunoscute"
                    });
            }

            var policy = new AgentPolicy
            {
                AgentId = agent.Id,
                IssuedAt = DateTimeOffset.UtcNow,
                Revision = await settings.GetPolicyRevisionAsync(),
                Rules = rules,
                ProtectedAddresses = config.GetSection("NetGuard:ProtectedAddresses").Get<List<string>>() ?? [],
                Categories = categoryInfos.Values.ToList(),
                AllowedDomains = allowed,
                BlockPage = await settings.GetBlockPageAsync(),
                LinkCheck = vt.Active && vt.Settings.BlockBeforeOpen
                    ? new LinkCheckSettings { BlockBeforeOpen = true, TimeoutMs = vt.Settings.TimeoutMs } : null,
                ThreatDomains = await vt.ThreatDomainsAsync(db),
                UrlCheck = vt.Active && vt.Settings.UrlCheck && SupportsUrlCheck(agent.AgentVersion)
                    ? new UrlCheckSettings
                    {
                        Enabled = true, WaitSeconds = vt.Settings.UrlWaitSeconds, FailClosed = vt.Settings.UrlFailClosed,
                        ForceInstallExtension = vt.Settings.ForceInstallExtension, ExtensionId = vt.Settings.ExtensionId,
                        ExtensionUpdateUrl = vt.Settings.ExtensionUpdateUrl,
                        BlockDownloads = vt.Settings.BlockDownloads, RemoveDownloads = vt.Settings.RemoveDownloads,
                        DownloadWatchDays = vt.Settings.DownloadWatchDays,
                        SourceMode = vt.Settings.UrlSourceMode, SourceSites = UrlTools.ExpandSources(vt.Settings.UrlSourceSites),
                        CheckLaunchLinks = vt.Settings.UrlCheckLaunch
                    } : null,
                AppAllowlist = SupportsAllowlist(agent.AgentVersion) ? await AllowlistEndpoints.PolicyForAsync(db, agent.Id, groupIds) : null
            };
            return Results.Ok(signingKey.Sign(policy));
        });

        // Verificarea unui site înainte de deschidere (VirusTotal, prin server: cheia API nu ajunge pe stații)
        g.MapGet("/domain-check", async (HttpContext ctx, NetGuardDb db, VirusTotalService vt, string? d, CancellationToken ct) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            if (string.IsNullOrWhiteSpace(d)) return Results.BadRequest();
            return Results.Ok(await vt.CheckAsync(d, agent.Id, ct));
        });

        // Verificarea unui link complet înainte de deschidere (extensia din browser / link deschis dintr-un program)
        g.MapPost("/url-check", async (UrlCheckRequest req, HttpContext ctx, NetGuardDb db, UrlCheckService urls, CancellationToken ct) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            if (string.IsNullOrWhiteSpace(req.Url) || req.Url.Length > 4096) return Results.BadRequest();
            var source = req.Source is "extension" or "launch" ? req.Source : "extension";
            return Results.Ok(await urls.CheckAsync(req.Url, agent.Id, agent.Hostname, source, TruncN(req.User, 255) ?? agent.LoggedUser,
                TruncN(req.Browser, 60), ct));
        });

        // Fișiere descărcate: verdictul (link, pagina sursă, amprenta) și raportarea celor oprite / puse în carantină
        g.MapPost("/downloads/check", async (List<DownloadCheckItem> items, HttpContext ctx, NetGuardDb db, UrlCheckService urls, CancellationToken ct) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            if (items.Count > 100) return Results.BadRequest();
            var result = new List<DownloadVerdict>(items.Count);
            foreach (var i in items)
                result.Add(await urls.CheckDownloadAsync(i, agent.Id, agent.Hostname, ct));
            return Results.Ok(result);
        });
        g.MapPost("/downloads/event", async (DownloadEventReport e, HttpContext ctx, NetGuardDb db, UrlCheckService urls) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            if (!DownloadEventReport.Actions.Contains(e.Action) || string.IsNullOrWhiteSpace(e.FileName)) return Results.BadRequest();
            await urls.RecordDownloadEventAsync(e, agent.Id, agent.Hostname, agent.LoggedUser);
            return Results.Ok();
        });

        // Instantaneele vederilor live (Manager de activități / Servicii), trimise cât timp dashboard-ul le cere
        g.MapPost("/live/tasks", async (TaskSnapshot data, HttpContext ctx, NetGuardDb db, LiveState live) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            live.SetLive(agent.Id, "tasks", data with { Processes = data.Processes.Take(5000).ToList(), Sessions = data.Sessions.Take(200).ToList() });
            return Results.Ok();
        });
        g.MapPost("/live/services", async (ServicesSnapshot data, HttpContext ctx, NetGuardDb db, LiveState live) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            live.SetLive(agent.Id, "services", data with { Services = data.Services.Take(3000).ToList() });
            return Results.Ok();
        });

        // Rezultatul unei comenzi (dezinstalare / eliminare completă / acțiune din Managerul de activități)
        g.MapPost("/commands/{id:guid}/result", async (Guid id, CommandResult result, HttpContext ctx, NetGuardDb db, AuditService audit,
            IHubContext<LiveHub> hub) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            var cmd = await db.Commands.FirstOrDefaultAsync(c => c.Id == id && c.AgentId == agent.Id);
            if (cmd is null) return Results.NotFound();
            if (result.Status is not ("running" or "done" or "failed")) return Results.BadRequest("Stare invalidă");
            if (cmd.Status is "done" or "failed" or "expired") return Results.Ok(); // rezultat deja primit
            cmd.Status = result.Status;
            cmd.Output = TruncN(result.Output, 20_000);
            if (result.Status != "running")
            {
                cmd.CompletedAt = DateTime.UtcNow;
                // Programul dispare din inventar imediat (următorul inventar al stației confirmă)
                if (result.Status == "done" && cmd.RegistryKey is not null)
                    await db.InstalledPrograms.Where(p => p.AgentId == agent.Id && p.RegistryKey == cmd.RegistryKey).ExecuteDeleteAsync();
            }
            await db.SaveChangesAsync();
            if (result.Status != "running" && cmd.Type == "task")
                await audit.LogAsync("task." + result.Status, $"{agent.Hostname}: {cmd.ProgramName} → {(result.Status == "done" ? "REUȘITĂ" : "EȘUATĂ")}: {TruncN(result.Output, 300)}", "agent:" + agent.Hostname);
            else if (result.Status != "running")
                await audit.LogAsync("program." + cmd.Type + "." + result.Status,
                    $"{agent.Hostname}: {(cmd.Type == "remove" ? "eliminare completă" : "dezinstalare")} „{cmd.ProgramName}” → {(result.Status == "done" ? "REUȘITĂ" : "EȘUATĂ")}", "agent:" + agent.Hostname);
            await hub.Clients.All.SendAsync("commandsChanged", agent.Id);
            return Results.Ok();
        });

        g.MapPost("/unblock-request", async (UnblockRequest req, HttpContext ctx, NetGuardDb db, AlertService alerts) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            await db.SaveChangesAsync();
            if (!RuleValidator.IsValidDomain(req.Domain)) return Results.BadRequest("Domeniu invalid");
            var user = TruncN(req.User, 255) ?? agent.LoggedUser ?? "?";
            var reason = TruncN(req.Reason?.Trim(), 500);
            await alerts.RaiseAsync([new AlertCandidate(agent.Id, agent.Hostname, AlertSeverity.Low, "unblock-request",
                $"Cerere de deblocare: {req.Domain}",
                $"Utilizatorul {user} de pe {agent.Hostname} cere acces la {req.Domain}." +
                (string.IsNullOrEmpty(reason) ? "" : $" Motiv: „{reason}”.") +
                (string.IsNullOrEmpty(req.BlockedBy) ? "" : $" Blocat de: {TruncN(req.BlockedBy, 200)}.") +
                (string.IsNullOrEmpty(req.Reference) ? "" : $" Cod: {TruncN(req.Reference, 20)}."),
                RemoteAddress: req.Domain, DedupKey: $"unblock|{agent.Id}|{req.Domain}")]);
            return Results.Ok();
        }).RequireRateLimiting("strict");

        // Lista de domenii a unei categorii (integritatea e verificată de agent prin hash-ul din politica semnată)
        g.MapGet("/categories/{id}", async (string id, HttpContext ctx, NetGuardDb db, CategoryService categories) =>
        {
            var agent = await AuthenticateAsync(ctx, db);
            if (agent is null) return Results.Unauthorized();
            return categories.Content(id) is { } bytes ? Results.Bytes(bytes, "text/plain; charset=utf-8") : Results.NotFound();
        });
    }

    /// <summary>
    /// Inventarul de aplicații al stației (upsert după cale) și instanțele de proces. O aplicație cu semnătură
    /// invalidă (fișier modificat după semnare – tipic pentru un binar infectat sau „patch-uit”) generează o alertă.
    /// </summary>
    private static async Task<List<AlertCandidate>> UpsertApplicationsAsync(NetGuardDb db, AgentEntity agent, TelemetryBatch batch)
    {
        var alerts = new List<AlertCandidate>();
        var now = DateTime.UtcNow;
        var incoming = batch.Applications.Where(a => a.Path.Length > 0).Take(1000)
            .GroupBy(a => a.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.Last()).ToList();
        if (incoming.Count > 0)
        {
            var paths = incoming.Select(a => Trunc(a.Path, 1024)).ToList();
            var existing = (await db.Applications.Where(x => x.AgentId == agent.Id && paths.Contains(x.Path)).ToListAsync())
                .ToDictionary(x => x.Path, StringComparer.OrdinalIgnoreCase);
            foreach (var a in incoming)
            {
                var path = Trunc(a.Path, 1024);
                if (!existing.TryGetValue(path, out var rec))
                {
                    rec = new AppRecord { AgentId = agent.Id, Path = path, FirstSeen = now };
                    db.Applications.Add(rec);
                }
                var wasInvalid = rec.Signature == "Invalid" && rec.Sha256 == a.Sha256;
                rec.CompanyName = TruncN(a.CompanyName, 300);
                rec.ProductName = TruncN(a.ProductName, 300);
                rec.FileDescription = TruncN(a.FileDescription, 300);
                rec.FileVersion = TruncN(a.FileVersion, 100);
                rec.OriginalFilename = TruncN(a.OriginalFilename, 260);
                rec.Signature = Trunc(a.Signature, 16);
                rec.Signer = TruncN(a.Signer, 300);
                rec.SignatureSource = TruncN(a.SignatureSource, 16);
                rec.Sha256 = TruncN(a.Sha256, 64);
                rec.Size = Math.Max(0, a.Size);
                rec.Modified = a.Modified?.UtcDateTime;
                rec.LastSeen = now;
                if (a.Signature == "Invalid" && !wasInvalid)
                    alerts.Add(new AlertCandidate(agent.Id, agent.Hostname, AlertSeverity.High, "app-signature-invalid",
                        $"Aplicație cu semnătură digitală invalidă: {System.IO.Path.GetFileName(path)}",
                        $"{path} pretinde că e semnat de {a.Signer ?? "?"}, dar conținutul a fost modificat după semnare " +
                        $"(posibil binar infectat sau falsificat). SHA-256: {a.Sha256}",
                        System.IO.Path.GetFileName(path), DedupKey: $"sig-invalid|{agent.Id}|{a.Sha256}"));
            }
        }
        foreach (var p in batch.Processes.Take(2000))
            db.Processes.Add(new ProcessRecord
            {
                AgentId = agent.Id, Pid = p.Pid, StartTime = p.StartTime?.UtcDateTime,
                Path = TruncN(p.Path, 1024), CommandLine = TruncN(p.CommandLine, 2000), User = TruncN(p.User, 255),
                ParentPid = p.ParentPid, ParentName = TruncN(p.ParentName, 260), ParentPath = TruncN(p.ParentPath, 1024),
                SeenAt = now
            });
        return alerts;
    }

    private static string? TruncN(string? s, int max) => s is null ? null : Trunc(s, max);

    /// <summary>Verificarea linkului complet (extensia de browser, linkurile din programe): de la agentul 0.10.0.</summary>
    public static bool SupportsUrlCheck(string? agentVersion) =>
        Version.TryParse((agentVersion ?? "").Split('-', '+')[0], out var v) && v >= new Version(0, 10, 0);

    /// <summary>Dosarele cu execuție interzisă (BlockExecFolder): de la agentul 0.9.0.</summary>
    public static bool SupportsExecFolders(string? agentVersion) =>
        Version.TryParse((agentVersion ?? "").Split('-', '+')[0], out var v) && v >= new Version(0, 9, 0);

    /// <summary>Managerul de activități și Serviciile (vederi live + acțiuni): de la agentul 0.8.0.</summary>
    public static bool SupportsTaskManager(string? agentVersion) =>
        Version.TryParse((agentVersion ?? "").Split('-', '+')[0], out var v) && v >= new Version(0, 8, 0);

    /// <summary>Lista albă de aplicații: de la agentul 0.7.0.</summary>
    public static bool SupportsAllowlist(string? agentVersion) =>
        Version.TryParse((agentVersion ?? "").Split('-', '+')[0], out var v) && v >= new Version(0, 7, 0);

    /// <summary>Pornirea aplicațiilor după cale (BlockAppRun), dezinstalarea și eliminarea completă: de la agentul 0.6.0.</summary>
    public static bool SupportsAppManagement(string? agentVersion) =>
        Version.TryParse((agentVersion ?? "").Split('-', '+')[0], out var v) && v >= new Version(0, 6, 0);

    /// <summary>Comenzile de trimis stației (semnate); o comandă trimisă și fără rezultat e retrimisă după 2 minute.</summary>
    private static async Task<List<SignedPolicy>?> PendingCommandsAsync(NetGuardDb db, AgentEntity agent, PolicySigningKey key)
    {
        if (!SupportsAppManagement(agent.AgentVersion)) return null;
        var now = DateTime.UtcNow;
        var resend = now.AddMinutes(-2);
        var expired = now.AddHours(-24);
        var pending = await db.Commands.Where(c => c.AgentId == agent.Id && (c.Status == "pending" || c.Status == "sent")).ToListAsync();
        if (pending.Count == 0) return null;
        var list = new List<SignedPolicy>();
        foreach (var c in pending)
        {
            if (c.CreatedAt < expired) { c.Status = "expired"; c.CompletedAt = now; c.Output = "Stația nu a preluat comanda în 24 de ore."; continue; }
            if (c.Status == "sent" && c.SentAt > resend) continue;
            var json = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
            var command = new AgentCommand { Id = c.Id, AgentId = agent.Id, IssuedAt = new DateTimeOffset(c.CreatedAt, TimeSpan.Zero), Type = c.Type };
            command = c.Type == "task"
                ? command with { Action = System.Text.Json.JsonSerializer.Deserialize<TaskAction>(c.Payload, json) }
                : command with { Program = System.Text.Json.JsonSerializer.Deserialize<ProgramRef>(c.Payload, json) };
            list.Add(key.Sign(command));
            c.Status = "sent";
            c.SentAt = now;
        }
        await db.SaveChangesAsync();
        return list.Count == 0 ? null : list;
    }

    /// <summary>Blocarea pornirii programelor (BlockLaunch) există de la agentul 0.5.0.</summary>
    public static bool SupportsLaunchControl(string? agentVersion) =>
        Version.TryParse((agentVersion ?? "").Split('-', '+')[0], out var v) && v >= new Version(0, 5, 0);

    private static IEnumerable<AlertCandidate> GeoAlerts(AgentEntity agent, List<ConnectionRecord> records, string? watched)
    {
        if (string.IsNullOrWhiteSpace(watched)) yield break;
        var set = watched.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var g in records.Where(r => r.EventType == ConnectionEventType.Opened && r.Country is not null && set.Contains(r.Country))
                     .GroupBy(r => (r.Country, r.ProcessName, r.Direction)))
        {
            var first = g.First();
            yield return new AlertCandidate(agent.Id, agent.Hostname, AlertSeverity.Medium, "geo-watch",
                $"Conexiune {(first.Direction == TrafficDirection.Inbound ? "din" : "către")} țara monitorizată {first.Country}",
                $"{first.ProcessName} ↔ {first.RemoteAddress}:{first.RemotePort}" + (first.RemoteDomain is null ? "" : $" ({first.RemoteDomain})") +
                $"; {g.Count()} conexiuni în acest lot.",
                first.ProcessName, first.RemoteAddress, first.RemotePort,
                DedupKey: $"geo|{agent.Id}|{first.Country}|{first.ProcessName}|{first.Direction}|{DateTime.UtcNow:yyyyMMdd}");
        }
    }

    private static string IssueCertificate(AgentEntity agent, string csr, AgentCertificateAuthority ca)
    {
        using var cert = ca.IssueClientCertificate(agent.Id, csr);
        agent.CertThumbprint = Convert.ToHexString(SHA256.HashData(cert.RawData));
        agent.CertNotAfter = cert.NotAfter.ToUniversalTime();
        return Convert.ToBase64String(cert.RawData);
    }

    /// <summary>
    /// Autentifică agentul: cheie secretă + (dacă e prezent sau obligatoriu) certificatul de client mTLS,
    /// care trebuie să fie emis de CA internă, pentru același agent, și să fie cel înregistrat (revocare = ștergere).
    /// </summary>
    private static async Task<AgentEntity?> AuthenticateAsync(HttpContext ctx, NetGuardDb db, bool allowMissingCertificate = false)
    {
        if (!Guid.TryParse(ctx.Request.Headers[AgentHeaders.AgentId], out var id)) return null;
        var key = ctx.Request.Headers[AgentHeaders.AgentKey].ToString();
        if (key.Length == 0) return null;
        var agent = await db.Agents.FindAsync(id);
        if (agent is null || !Secrets.FixedTimeEquals(agent.KeyHash, Secrets.Sha256(key))) return null;

        var cert = ctx.Connection.ClientCertificate;
        if (cert is not null)
        {
            var ca = ctx.RequestServices.GetRequiredService<AgentCertificateAuthority>();
            if (ca.ValidateClientCertificate(cert) != agent.Id) return null;
            var thumb = Convert.ToHexString(SHA256.HashData(cert.RawData));
            if (agent.CertThumbprint is null || !Secrets.FixedTimeEquals(agent.CertThumbprint, thumb)) return null;
        }
        else
        {
            var required = ctx.RequestServices.GetRequiredService<IConfiguration>().GetValue("NetGuard:Tls:RequireAgentCertificate", false);
            // Un agent fără certificat poate cere unul (doar dacă nu a avut niciodată), apoi certificatul devine obligatoriu
            if (required && !(allowMissingCertificate && agent.CertThumbprint is null)) return null;
        }

        agent.LastSeen = DateTime.UtcNow;
        return agent;
    }

    private static string Trunc(string? s, int max) =>
        s is null ? "" : s.Length <= max ? s : s[..max];
}

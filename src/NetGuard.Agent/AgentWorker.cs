using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Enforcement;
using NetGuard.Agent.Enforcement.Dns;
using NetGuard.Agent.Monitoring;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent;

/// <summary>
/// Bucla principală: înrolare → trimitere telemetrie (inclusiv coada offline) → preluare, verificare
/// semnătură și aplicare politică → re-sincronizare periodică (anti-tamper, program orar).
/// Funcționează și offline, cu ultima politică semnată salvată local.
/// </summary>
public sealed class AgentWorker(
    IOptions<AgentOptions> options,
    ServerClient server,
    LocalStore store,
    OfflineStore offline,
    EventQueue queue,
    ConnectionMonitor monitor,
    PolicyEnforcer enforcer,
    CategoryStore categories,
    ApplicationCatalog applications,
    ProcessMonitor processes,
    CommandRunner commands,
    LiveView liveView,
    ILogger<AgentWorker> log) : BackgroundService
{
    private readonly AgentOptions _opt = options.Value;
    private const int MaxBatch = 4000;
    private AgentIdentity? _identity;
    private string? _policyRejection;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        log.LogInformation("NetGuard Agent {Version} pornit. Server: {Server}", AgentInfo.Version, _opt.ServerUrl);

        await EnsureEnrolledAsync(ct);
        try { await EnsureCertificateAsync(ct); }
        catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning("Certificatul mTLS nu a putut fi obținut: {Message}", ex.Message); }

        // Re-aplicăm imediat ultima politică cunoscută – doar dacă semnătura e validă
        var cached = store.LoadPolicy();
        if (cached is not null && _identity?.PolicySigningKey is { } key)
        {
            var policy = PolicySigner.Verify(cached, key, out var err);
            if (policy is not null && policy.AgentId == _identity.AgentId)
            {
                log.LogInformation("Aplic politica semnată salvată local (revizia {Rev})", policy.Revision);
                await categories.SyncAsync(policy, allowDownload: true, ct);
                enforcer.Apply(policy, server.ServerAddresses);
            }
            else log.LogError("Politica salvată local a fost respinsă: {Error}", err.Length > 0 ? err : "altă stație");
        }

        var lastSnapshot = DateTime.MinValue;
        var lastResync = DateTime.UtcNow;
        var failures = 0;

        while (!ct.IsCancellationRequested)
        {
            // 1. Golim întâi coada offline (în ordine cronologică), cât timp serverul răspunde
            if (failures == 0 && offline.HasData)
            {
                for (var i = 0; i < 10 && offline.Peek() is { } spooled; i++)
                {
                    try
                    {
                        await SendAsync(spooled.Conns, spooled.Dns, null, ct);
                        offline.Ack(spooled.Id, spooled.Conns.Count + spooled.Dns.Count);
                    }
                    catch (Exception) when (!ct.IsCancellationRequested)
                    {
                        // Lotul rămâne pe disc; cererea principală de mai jos tratează cauza (inclusiv 401)
                        break;
                    }
                }
                if (!offline.HasData) log.LogInformation("Coada offline a fost trimisă integral");
            }

            // 2. Lotul curent
            var conns = queue.TakeConnections(MaxBatch);
            var dns = queue.TakeDns(MaxBatch);
            var apps = applications.TakeApplications(200);
            var procs = applications.TakeProcesses(500);
            var starts = processes.Take(2000);
            // Programele cu pornire automată: verificate la 10 minute, trimise doar dacă lista s-a schimbat
            List<AutorunEntry>? autoruns = null;
            string? autorunsHash = null;
            if (_opt.MonitorProcesses && DateTime.UtcNow - _lastAutorunsScan > TimeSpan.FromMinutes(10))
            {
                _lastAutorunsScan = DateTime.UtcNow;
                try
                {
                    var list = Autoruns.Collect();
                    autorunsHash = Autoruns.Hash(list);
                    if (autorunsHash != _sentAutorunsHash) autoruns = list;
                }
                catch (Exception ex) { log.LogDebug(ex, "Inventarul programelor cu pornire automată a eșuat"); }
            }
            // Programele instalate: verificate la 30 de minute, trimise doar dacă lista s-a schimbat
            List<InstalledProgram>? programs = null;
            string? programsHash = null;
            if (DateTime.UtcNow - _lastProgramsScan > TimeSpan.FromMinutes(30))
            {
                _lastProgramsScan = DateTime.UtcNow;
                try
                {
                    var list = InstalledPrograms.Collect();
                    programsHash = InstalledPrograms.Hash(list);
                    if (programsHash != _sentProgramsHash) programs = list;
                }
                catch (Exception ex) { log.LogDebug(ex, "Inventarul programelor instalate a eșuat"); }
            }
            NetworkSnapshot? snapshot = null;
            if (DateTime.UtcNow - lastSnapshot > TimeSpan.FromSeconds(_opt.SnapshotIntervalSeconds))
                snapshot = monitor.GetSnapshot();

            try
            {
                var response = await SendAsync(conns, dns, snapshot, ct, apps, procs, programs, starts, autoruns);
                if (response.Commands is { Count: > 0 } cmds && _identity?.PolicySigningKey is { } signingKey)
                    commands.Accept(cmds, _identity.AgentId, signingKey, ct);
                if (response.Live is { Count: > 0 } live) liveView.Request(live, ct);
                if (programs is not null) _sentProgramsHash = programsHash;
                if (autoruns is not null) _sentAutorunsHash = autorunsHash;
                if (failures > 0) log.LogInformation("Serverul este din nou accesibil");
                failures = 0;
                if (snapshot is not null) lastSnapshot = DateTime.UtcNow;

                if (response.PolicyRevision != enforcer.AppliedRevision && response.PolicyRevision != _rejectedRevision)
                {
                    await FetchAndApplyPolicyAsync(ct);
                    lastResync = DateTime.UtcNow;
                }
            }
            catch (AgentUnauthorizedException)
            {
                log.LogWarning("Identitatea agentului a fost revocată sau nu mai există pe server – reînrolare");
                offline.Spill(conns, dns);
                applications.Requeue(apps, procs);
                processes.Requeue(starts);
                store.DeleteIdentity();
                _identity = null;
                server.SetClientCertificate(null);
                await EnsureEnrolledAsync(ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // Serverul nu răspunde: evenimentele merg pe disc, nu se pierd
                offline.Spill(conns, dns);
                applications.Requeue(apps, procs);
                processes.Requeue(starts);
                if (programs is not null) _lastProgramsScan = DateTime.MinValue;
                if (autoruns is not null) _lastAutorunsScan = DateTime.MinValue;
                failures++;
                if (failures == 1 || failures % 12 == 0)
                    log.LogWarning("Serverul nu este accesibil ({Message}); {Pending} evenimente în coada offline",
                        ex.Message, offline.PendingEvents);
            }

            // 3. Anti-tamper + program orar: reaplicăm periodic sau când se schimbă starea unei reguli programate
            if (enforcer.Current is not null &&
                (enforcer.NeedsReapply || DateTime.UtcNow - lastResync > TimeSpan.FromSeconds(_opt.PolicyResyncSeconds)))
            {
                try { enforcer.Apply(enforcer.Current, server.ServerAddresses); }
                catch (Exception ex) { log.LogError(ex, "Eroare la re-sincronizarea politicii"); }
                lastResync = DateTime.UtcNow;
            }

            // 4. Certificatul mTLS: reînnoire cu 30 de zile înainte de expirare (verificare la ~oră)
            if (failures == 0 && DateTime.UtcNow - _lastCertCheck > TimeSpan.FromHours(1))
            {
                try { await EnsureCertificateAsync(ct); }
                catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning("Reînnoirea certificatului a eșuat: {Message}", ex.Message); }
            }

            var delay = failures == 0 ? _opt.UploadIntervalSeconds : Math.Min(60, _opt.UploadIntervalSeconds * (1 << Math.Min(failures, 4)));
            await Task.Delay(TimeSpan.FromSeconds(delay), ct);
        }
    }

    private long _rejectedRevision = -1;
    private DateTime _lastCertCheck = DateTime.MinValue;
    private DateTime _lastProgramsScan = DateTime.MinValue;
    private string? _sentProgramsHash;
    private DateTime _lastAutorunsScan = DateTime.MinValue;
    private string? _sentAutorunsHash;

    /// <summary>
    /// mTLS (doar cu server HTTPS): încarcă certificatul de client; dacă lipsește sau expiră în 30 de zile,
    /// generează o cheie nouă pe stație și cere serverului un certificat pe baza CSR-ului.
    /// </summary>
    private async Task EnsureCertificateAsync(CancellationToken ct)
    {
        _lastCertCheck = DateTime.UtcNow;
        if (!server.IsHttps || _identity is null) return;
        var cert = store.LoadClientCertificate();
        if (cert is not null) server.SetClientCertificate(cert);
        if (cert is not null && cert.NotAfter.ToUniversalTime() - DateTime.UtcNow > TimeSpan.FromDays(30)) return;

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var res = await server.RequestCertificateAsync(CreateCsr(key), ct);
        SaveCertificate(res.ClientCertificate, key);
        log.LogInformation(cert is null ? "Certificat mTLS obținut" : "Certificat mTLS reînnoit");
    }

    private static string CreateCsr(ECDsa key) => Convert.ToBase64String(
        new System.Security.Cryptography.X509Certificates.CertificateRequest(
            $"CN={Environment.MachineName}", key, HashAlgorithmName.SHA256).CreateSigningRequest());

    private void SaveCertificate(string certBase64, ECDsa key)
    {
        using var issued = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certBase64));
        using var withKey = issued.CopyWithPrivateKey(key);
        store.SaveClientCertificate(withKey);
        server.SetClientCertificate(store.LoadClientCertificate());
    }

    private Task<TelemetryResponse> SendAsync(List<ConnectionEvent> conns, List<DnsQueryEvent> dns,
        NetworkSnapshot? snapshot, CancellationToken ct,
        List<ApplicationInfo>? apps = null, List<ProcessDetails>? procs = null, List<InstalledProgram>? programs = null,
        List<ProcessStartEvent>? starts = null, List<AutorunEntry>? autoruns = null) =>
        server.SendTelemetryAsync(new TelemetryBatch
        {
            Hostname = Environment.MachineName,
            LoggedUser = NativeMethods.GetConsoleUser(),
            AgentVersion = AgentInfo.Version,
            AppliedPolicyRevision = enforcer.AppliedRevision,
            PolicyError = _policyRejection ?? enforcer.LastError,
            Connections = conns,
            DnsQueries = dns,
            Snapshot = snapshot,
            Applications = apps ?? [],
            Processes = procs ?? [],
            InstalledPrograms = programs,
            ProcessStarts = starts ?? [],
            Autoruns = autoruns
        }, ct);

    private async Task FetchAndApplyPolicyAsync(CancellationToken ct)
    {
        var signed = await server.GetPolicyAsync(ct);
        var policy = PolicySigner.Verify(signed, _identity!.PolicySigningKey!, out var error);

        if (policy is not null && policy.AgentId != _identity.AgentId)
            error = "Politica este destinată altei stații – respinsă.";
        else if (policy is not null && policy.Revision < enforcer.AppliedRevision)
            error = $"Politica are o revizie mai veche ({policy.Revision} < {enforcer.AppliedRevision}) – respinsă (protecție rollback).";

        if (policy is null || error.Length > 0)
        {
            _policyRejection = error;
            _rejectedRevision = policy?.Revision ?? -1;
            log.LogError("{Error}", error);
            return;
        }

        _policyRejection = null;
        _rejectedRevision = -1;
        log.LogInformation("Politică nouă (semnătură validă): revizia {Rev}, {Count} reguli", policy.Revision, policy.Rules.Count);
        await categories.SyncAsync(policy, allowDownload: true, ct);
        enforcer.Apply(policy, server.ServerAddresses);
        store.SavePolicy(signed);
    }

    private async Task EnsureEnrolledAsync(CancellationToken ct)
    {
        var identity = store.LoadIdentity();
        if (identity is not null && string.IsNullOrEmpty(identity.PolicySigningKey))
        {
            log.LogWarning("Identitate veche fără cheie de verificare a politicilor – reînrolare");
            store.DeleteIdentity();
            identity = null;
        }

        // CA internă: fixată la înrolare; până atunci, verificată prin amprenta configurată
        if (identity?.CaCertificate is { Length: > 0 } caB64)
            server.SetTrustedCa(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(caB64)));

        while (identity is null && !ct.IsCancellationRequested)
        {
            if (string.IsNullOrWhiteSpace(_opt.EnrollmentToken))
            {
                log.LogError("Agentul nu este înrolat și lipsește NetGuard:EnrollmentToken din configurare. Reîncerc în 60s.");
                await Task.Delay(TimeSpan.FromSeconds(60), ct);
                continue;
            }
            try
            {
                X509Certificate2? pinnedCa = null;
                if (server.IsHttps && !string.IsNullOrWhiteSpace(_opt.ServerCaSha256))
                {
                    pinnedCa = await server.FetchPinnedCaAsync(ct);
                    server.SetTrustedCa(pinnedCa);
                }
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var res = await server.EnrollAsync(new EnrollRequest(
                    _opt.EnrollmentToken, Environment.MachineName,
                    Environment.OSVersion.VersionString, AgentInfo.Version,
                    NativeMethods.GetConsoleUser(), server.IsHttps ? CreateCsr(key) : null), ct);
                // CA o fixăm doar dacă a sosit pe un canal de încredere (HTTPS validat), nu prin HTTP simplu
                var ca = server.IsHttps ? (pinnedCa is not null ? Convert.ToBase64String(pinnedCa.RawData) : res.CaCertificate) : null;
                identity = new AgentIdentity(res.AgentId, res.AgentKey, res.PolicySigningKey, ca);
                store.SaveIdentity(identity);
                _identity = identity;
                server.SetIdentity(identity);
                if (ca is not null) server.SetTrustedCa(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(ca)));
                if (res.ClientCertificate is not null) SaveCertificate(res.ClientCertificate, key);
                log.LogInformation("Agent înrolat cu succes: {Id}", res.AgentId);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning("Înrolare eșuată: {Message}. Reîncerc în 30s.", ex.Message);
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
        }
        _identity = identity;
        if (identity is not null) server.SetIdentity(identity);
    }
}

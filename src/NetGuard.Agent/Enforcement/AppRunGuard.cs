using System.Diagnostics;
using System.Runtime.InteropServices;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Interzicerea pornirii unei aplicații după cale (regulile BlockAppRun): un executabil sau un dosar întreg.
/// Spre deosebire de blocarea după nume (IFEO), nu afectează alte programe cu același nume de fișier.
/// Procesul e oprit imediat ce monitorul de procese îl vede pornind (ETW kernel: câteva milisecunde),
/// iar utilizatorul primește un mesaj în sesiunea lui. Conturile de sistem (servicii, actualizări,
/// dezinstalări pornite de NetGuard) nu sunt oprite.
/// </summary>
public sealed class AppRunGuard(ILogger<AppRunGuard> log)
{
    private volatile string[] _exes = [];
    private volatile string[] _folders = [];

    public IReadOnlyList<string> Targets => [.. _exes, .. _folders];

    /// <summary>Actualizează lista din politică; oprește instanțele deja pornite (ale utilizatorilor).</summary>
    public void Update(IEnumerable<string> targets)
    {
        var list = targets.Select(t => Environment.ExpandEnvironmentVariables(t.Trim()))
            .Where(t => RuleValidator.ProtectedAppPath(t) is null).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var exes = list.Where(t => !t.EndsWith('\\')).ToArray();
        var folders = list.Where(t => t.EndsWith('\\')).ToArray();
        var changed = !exes.SequenceEqual(_exes, StringComparer.OrdinalIgnoreCase) || !folders.SequenceEqual(_folders, StringComparer.OrdinalIgnoreCase);
        _exes = exes;
        _folders = folders;
        if (changed && list.Count > 0)
        {
            log.LogInformation("Pornire interzisă pentru {Count} aplicații: {Targets}", list.Count, string.Join(", ", list));
            KillRunning();
        }
    }

    // ───────────── Lista albă (doar aplicațiile aprobate pornesc) ─────────────

    private volatile string _allowMode = "";
    private volatile string[] _allowExes = [];
    private volatile string[] _allowFolders = [];
    private readonly string[] _essential = AppAllowlistPolicy.Essential
        .Select(e => Environment.ExpandEnvironmentVariables(e)).Where(e => !e.Contains('%'))
        .Append(Path.GetDirectoryName(Environment.ProcessPath ?? "") + "\\").Where(e => e.Length > 3).ToArray();

    public string AllowlistMode => _allowMode;
    public int AllowlistCount => _allowExes.Length + _allowFolders.Length;

    public void UpdateAllowlist(AppAllowlistPolicy? policy)
    {
        var mode = policy?.Mode is AppAllowlistPolicy.Audit or AppAllowlistPolicy.Enforce ? policy.Mode : "";
        var list = (policy?.Allowed ?? []).Select(t => Environment.ExpandEnvironmentVariables(t.Trim())).Where(t => t.Length > 3).ToList();
        if (mode != _allowMode) log.LogWarning("Lista albă de aplicații: {Mode} ({Count} aprobate)", mode == "" ? "dezactivată" : mode, list.Count);
        _allowExes = list.Where(t => !t.EndsWith('\\')).ToArray();
        _allowFolders = list.Where(t => t.EndsWith('\\')).ToArray();
        _allowMode = mode;
    }

    /// <summary>Modul listei albe dacă aplicația NU e aprobată („audit” / „enforce”), altfel null.</summary>
    public string? NotAllowed(string path)
    {
        var mode = _allowMode;
        if (mode.Length == 0) return null;
        if (_essential.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase))) return null;
        if (_allowExes.Any(e => e.Equals(path, StringComparison.OrdinalIgnoreCase))) return null;
        if (_allowFolders.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase))) return null;
        return mode;
    }

    public bool IsBlocked(string? path) =>
        path is not null && (_exes.Any(e => e.Equals(path, StringComparison.OrdinalIgnoreCase))
                             || _folders.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Oprește procesul interzis și anunță utilizatorul din sesiunea lui. Întoarce true dacă l-a oprit.</summary>
    public bool Stop(int pid, string path, int sessionId, bool notApproved = false, string? message = null)
    {
        var killed = false;
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            killed = true;
        }
        catch (ArgumentException) { killed = true; } // s-a terminat deja
        catch (Exception ex) { log.LogWarning("Procesul interzis {Path} ({Pid}) nu a putut fi oprit: {Message}", path, pid, ex.Message); }
        if (killed) Notify(sessionId, path, notApproved, message);
        return killed;
    }

    /// <summary>Instanțele deja pornite de utilizatori (la aplicarea unei reguli noi).</summary>
    public int KillRunning()
    {
        var n = 0;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id <= 4 || p.SessionId == 0) continue; // sesiunea 0 = servicii
                string? path = null;
                try { path = Native.NativeMethods.GetProcessPath(p.Id); } catch { }
                if (!IsBlocked(path)) continue;
                try { p.Kill(entireProcessTree: true); n++; Notify(p.SessionId, path!); }
                catch (Exception ex) { log.LogDebug(ex, "Oprirea {Path} a eșuat", path); }
            }
        }
        return n;
    }

    private readonly Dictionary<(int, string), DateTime> _notified = new();

    /// <summary>Mesaj în sesiunea utilizatorului (WTSSendMessage: funcționează și din serviciul care rulează ca SYSTEM).</summary>
    /// <summary>Mesaj către utilizator la oprirea aplicației (dezactivat în teste).</summary>
    public bool NotifyUser { get; set; } = true;

    private void Notify(int sessionId, string path, bool notApproved = false, string? message = null)
    {
        if (!NotifyUser) return;
        lock (_notified)
        {
            var key = (sessionId, path.ToLowerInvariant());
            if (_notified.TryGetValue(key, out var last) && DateTime.UtcNow - last < TimeSpan.FromSeconds(30)) return;
            _notified[key] = DateTime.UtcNow;
        }
        var name = Path.GetFileName(path);
        string? description = null;
        try { description = FileVersionInfo.GetVersionInfo(path).FileDescription; } catch { }
        var title = "NetGuard – aplicație blocată";
        var text = message ?? $"{(string.IsNullOrWhiteSpace(description) ? name : $"{description} ({name})")} a fost blocată de administratorul rețelei.\n\n" +
                   (notApproved
                       ? "Aplicația nu se află în lista aplicațiilor aprobate pentru acest calculator. Încercarea a fost înregistrată.\n\n"
                       : "Pornirea acestei aplicații nu este permisă pe acest calculator. Încercarea a fost înregistrată.\n\n") +
                   "Dacă ai nevoie de ea pentru lucru, contactează departamentul IT.";
        try
        {
            WTSSendMessage(IntPtr.Zero, sessionId, title, title.Length * 2, text, text.Length * 2, 0x10 | 0x40000, 60, out _, false);
        }
        catch (Exception ex) { log.LogDebug(ex, "Mesajul de blocare nu a putut fi afișat"); }
    }

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSSendMessage(IntPtr server, int sessionId, string title, int titleLength, string message, int messageLength,
        int style, int timeout, out int response, bool wait);
}

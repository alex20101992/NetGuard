using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Enforcement;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Toate pornirile de procese, cu linia de comandă, procesul părinte, contul și elevarea:
///  • cu drepturi de administrator (serviciu): sesiune ETW kernel (Process) – prinde și procesele care trăiesc câteva
///    milisecunde (ex. „cmd /c …” lansat de un document);
///  • fără drepturi: comparație periodică a listei de procese (la 2 s) – mod de rezervă, poate rata procesele scurte.
/// Încercările blocate de NetGuard (agentul pornit ca „debugger” IFEO) devin evenimente cu Blocked = true.
/// Executabilele noi trec prin catalogul de aplicații (semnătură, SHA-256) pentru verificarea la VirusTotal.
/// </summary>
public sealed class ProcessMonitor(ApplicationCatalog catalog, AppRunGuard appGuard, IOptions<AgentOptions> options, ILogger<ProcessMonitor> log,
    ExecFolderGuard? execGuard = null, SaferEventWatcher? saferEvents = null, NetGuard.Agent.Enforcement.Dns.UrlGuard? urlGuard = null) : BackgroundService
{
    private const string SessionName = "NetGuard-Proc";
    private const int MaxQueued = 20_000;

    /// <summary>Procese de sistem foarte frecvente (din dosarul Windows) care nu aduc informație utilă.</summary>
    private static readonly HashSet<string> Noise = new(StringComparer.OrdinalIgnoreCase)
    {
        "conhost.exe", "backgroundtaskhost.exe", "runtimebroker.exe", "dllhost.exe", "wmiprvse.exe", "searchprotocolhost.exe",
        "searchfilterhost.exe", "taskhostw.exe", "audiodg.exe", "sppsvc.exe", "svchost.exe", "smartscreen.exe", "werfault.exe",
        "musnotification.exe", "usocoreworker.exe", "mobsync.exe", "sihclient.exe", "wuaucltcore.exe", "tiworker.exe",
    };

    private readonly ConcurrentQueue<ProcessStartEvent> _queue = new();
    private readonly ConcurrentDictionary<int, (string Name, string? Path, DateTime Seen)> _recent = new();
    private readonly ConcurrentDictionary<string, string?> _sidNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _ownExe = Environment.ProcessPath ?? "";
    private readonly string _windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    /// <summary>etw, polling sau oprit.</summary>
    public static volatile string Mode = "oprit";
    public long Dropped { get; private set; }

    public List<ProcessStartEvent> Take(int max)
    {
        var list = new List<ProcessStartEvent>();
        while (list.Count < max && _queue.TryDequeue(out var e)) list.Add(e);
        return list;
    }

    public void Requeue(IEnumerable<ProcessStartEvent> events)
    {
        foreach (var e in events) Enqueue(e);
    }

    private void Enqueue(ProcessStartEvent e)
    {
        _queue.Enqueue(e);
        while (_queue.Count > MaxQueued && _queue.TryDequeue(out _)) Dropped++;
    }

    protected override Task ExecuteAsync(CancellationToken ct)
    {
        if (!options.Value.MonitorProcesses) return Task.CompletedTask;
        // Execuțiile refuzate direct de Windows (SRP) nu creează procese: le luăm din jurnalul Application
        saferEvents?.Start((file, user, ts) => Enqueue(new ProcessStartEvent
        {
            Timestamp = new DateTimeOffset(ts, TimeSpan.Zero), Name = Path.GetFileName(file), Path = file, User = user,
            Blocked = true, BlockedFile = file, BlockedFolder = execGuard?.Blocked(file) ?? "Software Restriction Policies"
        }));
        return Task.Factory.StartNew(() =>
        {
            var etwFailures = 0;
            while (!ct.IsCancellationRequested)
            {
                if (Elevation.IsAdministrator() && etwFailures < 3)
                {
                    try { RunEtw(ct); etwFailures = 0; }
                    catch (Exception ex) when (!ct.IsCancellationRequested)
                    {
                        etwFailures++;
                        log.LogError(ex, "Sesiunea ETW pentru procese a eșuat ({N}/3)", etwFailures);
                        ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(10));
                    }
                }
                else
                {
                    if (Elevation.IsAdministrator())
                        log.LogWarning("ETW pentru procese indisponibil – folosesc compararea periodică a listei de procese");
                    else
                        log.LogWarning("Monitorizarea completă a proceselor necesită drepturi de administrator – mod de rezervă (la 2 s)");
                    RunPolling(ct);
                }
            }
            Mode = "oprit";
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    // ───────────────────────── ETW kernel ─────────────────────────

    private void RunEtw(CancellationToken ct)
    {
        using var session = new TraceEventSession(SessionName) { StopOnDispose = true };
        using var reg = ct.Register(() => session.Dispose());
        session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);
        session.Source.Kernel.ProcessStart += OnEtwStart;
        Mode = "etw";
        log.LogInformation("Monitorizarea proceselor a pornit (ETW kernel)");
        session.Source.Process();
    }

    private void OnEtwStart(ProcessTraceData d)
    {
        try
        {
            string? sid = null; // contul se citește din tokenul procesului (evenimentul kernel nu îl conține)
            string? kernelPath = null;
            try { kernelPath = d.KernelImageFileName; } catch { }
            OnStart(d.ProcessID, d.ParentID, d.ImageFileName, kernelPath, d.CommandLine, sid, d.SessionID, d.TimeStamp.ToUniversalTime());
        }
        catch (Exception ex) { log.LogDebug(ex, "Eveniment de proces ignorat"); }
    }

    // ───────────────────────── Rezervă: polling ─────────────────────────

    private void RunPolling(CancellationToken ct)
    {
        Mode = "polling";
        var known = Process.GetProcesses().Select(p => { using (p) return p.Id; }).ToHashSet();
        while (!ct.IsCancellationRequested)
        {
            ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(2));
            var now = new HashSet<int>();
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    now.Add(p.Id);
                    if (known.Contains(p.Id)) continue;
                    try
                    {
                        int ppid = 0, session = 0;
                        try { session = p.SessionId; } catch { }
                        ppid = ParentPid(p.Id);
                        DateTime started;
                        try { started = p.StartTime.ToUniversalTime(); } catch { started = DateTime.UtcNow; }
                        OnStart(p.Id, ppid, p.ProcessName + ".exe", null, CommandLineOf(p.Id), null, session, started);
                    }
                    catch (Exception ex) { log.LogDebug(ex, "Procesul {Pid} ignorat", p.Id); }
                }
            }
            known = now;
            if (Elevation.IsAdministrator() && Mode == "polling" && DateTime.UtcNow.Minute % 10 == 0) return; // reîncearcă ETW periodic
        }
    }

    // ───────────────────────── Construirea evenimentului ─────────────────────────

    /// <summary>Punctul comun pentru ETW și polling (și pentru teste).</summary>
    internal void OnStart(int pid, int ppid, string? imageName, string? kernelPath, string? cmdline, string? sid, int session, DateTime timestampUtc)
    {
        var path = NativeMethods.GetProcessPath(pid) ?? DevicePaths.ToDosPath(kernelPath);
        var name = path is not null ? Path.GetFileName(path) : imageName ?? $"pid:{pid}";
        PruneRecent();
        _recent[pid] = (name, path, DateTime.UtcNow);

        string? user;
        if (sid is not null) user = SidName(sid);
        else (user, sid) = ProcessOwner(pid);
        // după SID: numele conturilor sunt traduse (ex. „NT AUTHORITY\СИСТЕМА” pe Windows în rusă)
        var system = IsSystemAccount(sid, user);
        var (parentName, parentPath) = _recent.TryGetValue(ppid, out var parent)
            ? (parent.Name, parent.Path)
            : NativeMethods.GetProcessPath(ppid) is { } pp ? (Path.GetFileName(pp), pp) : ((string?)null, (string?)null);

        // Agentul pornit de Windows în locul unui program interzis (IFEO): încercare blocată
        if (path is not null && _ownExe.Length > 0 && path.Equals(_ownExe, StringComparison.OrdinalIgnoreCase)
            && cmdline is not null && LaunchBlocker.TryParseBlocked(cmdline, out var target))
        {
            if (system) return; // conturile de sistem sunt lăsate să pornească programul (urmează evenimentul real)
            var targetPath = LaunchBlocker.ImagePath(target);
            Enqueue(new ProcessStartEvent
            {
                Timestamp = new DateTimeOffset(timestampUtc, TimeSpan.Zero), Pid = pid, ParentPid = ppid,
                Name = Path.GetFileName(targetPath), Path = targetPath, CommandLine = Trunc(target, 4000), User = user,
                ParentName = parentName, ParentPath = parentPath, SessionId = session, Blocked = true
            });
            return;
        }

        // Aplicație interzisă după cale (BlockAppRun): oprită imediat, utilizatorul e anunțat
        if (!system && path is not null && appGuard.IsBlocked(path))
        {
            appGuard.Stop(pid, path, session);
            Enqueue(new ProcessStartEvent
            {
                Timestamp = new DateTimeOffset(timestampUtc, TimeSpan.Zero), Pid = pid, ParentPid = ppid, Name = name, Path = path,
                CommandLine = options.Value.CollectCommandLines ? Trunc(cmdline, 4000) : null, User = user,
                ParentName = parentName, ParentPath = parentPath, SessionId = session, Blocked = true
            });
            return;
        }

        // Dosar în care execuția e interzisă: programul din dosar sau scriptul / instalatorul de acolo dat unui interpretor
        if (!system && execGuard?.Check(path, name, cmdline) is { } hit)
        {
            appGuard.Stop(pid, hit.File, session, message:
                $"{Path.GetFileName(hit.File)} nu poate fi rulat: execuția programelor, instalatoarelor și scripturilor " +
                $"din {(hit.Rule == ExecFolders.Removable ? "unitățile amovibile (stick USB, CD/DVD, ISO)" : hit.Rule == ExecFolders.Network ? "partajările de rețea" : "dosarul " + Path.GetDirectoryName(hit.File))} " +
                "este interzisă de administratorul rețelei (protecție împotriva programelor malițioase). Încercarea a fost înregistrată.\n\n" +
                "Dacă ai nevoie de acest program, contactează departamentul IT.");
            Enqueue(new ProcessStartEvent
            {
                Timestamp = new DateTimeOffset(timestampUtc, TimeSpan.Zero), Pid = pid, ParentPid = ppid, Name = name, Path = path,
                CommandLine = options.Value.CollectCommandLines ? Trunc(cmdline, 4000) : null, User = user,
                ParentName = parentName, ParentPath = parentPath, SessionId = session, Blocked = true,
                BlockedFile = hit.File, BlockedFolder = hit.Rule
            });
            return;
        }

        // Lista albă: aplicațiile neaprobate sunt oprite („enforce”) sau doar raportate („audit”)
        var notAllowed = !system && path is not null && appGuard.NotAllowed(path) is { } allowMode ? allowMode : null;
        if (notAllowed == AppAllowlistPolicy.Enforce)
        {
            appGuard.Stop(pid, path!, session, notApproved: true);
            Enqueue(new ProcessStartEvent
            {
                Timestamp = new DateTimeOffset(timestampUtc, TimeSpan.Zero), Pid = pid, ParentPid = ppid, Name = name, Path = path,
                CommandLine = options.Value.CollectCommandLines ? Trunc(cmdline, 4000) : null, User = user,
                ParentName = parentName, ParentPath = parentPath, SessionId = session, Blocked = true, NotAllowed = true
            });
            if (path is not null) catalog.ObservePath(path);
            return;
        }

        // Link deschis dintr-un program: browserul pornește cu linkul în linia de comandă → verificare înainte de încărcare
        if (!system && urlGuard is { Enabled: true } && UrlTools.Browsers.Contains(name))
            foreach (var url in UrlTools.UrlsInCommandLine(cmdline).Take(3)) urlGuard.Announce(url, user, name, session);

        if (Noise.Contains(name) && (path is null || path.StartsWith(_windir, StringComparison.OrdinalIgnoreCase))) return;

        Enqueue(new ProcessStartEvent
        {
            Timestamp = new DateTimeOffset(timestampUtc, TimeSpan.Zero), Pid = pid, ParentPid = ppid, Name = name, Path = path,
            CommandLine = options.Value.CollectCommandLines ? Trunc(cmdline, 4000) : null, User = user,
            ParentName = parentName, ParentPath = parentPath, Elevated = IsElevated(pid), SessionId = session, SystemAccount = system,
            NotAllowed = notAllowed is not null
        });
        if (path is not null) catalog.ObservePath(path);
    }

    private static string? Trunc(string? s, int max) => s is null ? null : s.Length <= max ? s : s[..max];

    private void PruneRecent()
    {
        if (_recent.Count < 5000) return;
        var cutoff = DateTime.UtcNow.AddHours(-1);
        foreach (var kv in _recent)
            if (kv.Value.Seen < cutoff) _recent.TryRemove(kv.Key, out _);
    }

    internal static bool IsSystemAccount(string? sid, string? user) =>
        sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20"
        || user is not null && (user.Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase)
                                || user.Equals(@"NT AUTHORITY\LOCAL SERVICE", StringComparison.OrdinalIgnoreCase)
                                || user.Equals(@"NT AUTHORITY\NETWORK SERVICE", StringComparison.OrdinalIgnoreCase));

    private string? SidName(string sid) => _sidNames.GetOrAdd(sid, s =>
    {
        try { return new SecurityIdentifier(s).Translate(typeof(NTAccount)).Value; }
        catch { return s; }
    });

    // ───────────────────────── Win32 ─────────────────────────

    /// <summary>Contul procesului: numele (localizat) și SID-ul.</summary>
    internal static (string? Name, string? Sid) ProcessOwner(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return (null, null);
        try
        {
            if (!OpenProcessToken(h, 0x0008, out var token)) return (null, null);
            try { using var id = new WindowsIdentity(token); return (id.Name, id.User?.Value); }
            finally { CloseHandle(token); }
        }
        catch { return (null, null); }
        finally { CloseHandle(h); }
    }

    internal static bool? IsElevated(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            if (!OpenProcessToken(h, 0x0008, out var token)) return null;
            try
            {
                return GetTokenInformation(token, 20 /* TokenElevation */, out var elevated, 4, out _) ? elevated != 0 : null;
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(h); }
    }

    /// <summary>Linia de comandă a unui proces în viață (NtQueryInformationProcess, ProcessCommandLineInformation).</summary>
    internal static string? CommandLineOf(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        var buf = IntPtr.Zero;
        try
        {
            NtQueryInformationProcess(h, 60, IntPtr.Zero, 0, out var len);
            if (len <= 0 || len > 1 << 20) return null;
            buf = Marshal.AllocHGlobal(len);
            if (NtQueryInformationProcess(h, 60, buf, len, out _) != 0) return null;
            var length = (ushort)Marshal.ReadInt16(buf);
            var text = Marshal.ReadIntPtr(buf, IntPtr.Size); // UNICODE_STRING: Length, MaximumLength, (aliniere), Buffer
            return length == 0 || text == IntPtr.Zero ? null : Marshal.PtrToStringUni(text, length / 2);
        }
        catch { return null; }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            CloseHandle(h);
        }
    }

    private static int ParentPid(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return 0;
        try
        {
            var pbi = new long[6]; // PROCESS_BASIC_INFORMATION (6 câmpuri de dimensiunea unui pointer)
            var handle = GCHandle.Alloc(pbi, GCHandleType.Pinned);
            try
            {
                return NtQueryInformationProcess(h, 0, handle.AddrOfPinnedObject(), IntPtr.Size * 6, out _) == 0 ? (int)pbi[5] : 0;
            }
            finally { handle.Free(); }
        }
        finally { CloseHandle(h); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int cls, out int info, int len, out int returned);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int cls, IntPtr info, int len, out int returned);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);
}

/// <summary>Conversia căilor NT (\Device\HarddiskVolume3\…) din ETW în căi Windows (C:\…).</summary>
public static class DevicePaths
{
    private static Dictionary<string, string>? _map;
    private static DateTime _built;

    public static string? ToDosPath(string? nt)
    {
        if (string.IsNullOrEmpty(nt)) return null;
        if (nt.Length > 2 && nt[1] == ':') return nt;
        if (_map is null || DateTime.UtcNow - _built > TimeSpan.FromMinutes(10)) Build();
        foreach (var (device, drive) in _map!)
            if (nt.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase)) return drive + nt[device.Length..];
        if (nt.StartsWith(@"\??\")) return nt[4..];
        if (nt.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            return Environment.GetFolderPath(Environment.SpecialFolder.Windows) + nt[11..];
        return null;
    }

    private static void Build()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(1024);
        foreach (var drive in Environment.GetLogicalDrives())
        {
            var d = drive.TrimEnd('\\');
            if (QueryDosDevice(d, sb, sb.Capacity) > 0) map[sb.ToString()] = d;
        }
        _map = map;
        _built = DateTime.UtcNow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int QueryDosDevice(string device, StringBuilder target, int max);
}

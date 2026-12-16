using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Acțiunile din Managerul de activități și Servicii, cerute de administrator: oprirea / suspendarea proceselor,
/// prioritatea, controlul serviciilor (pornire, oprire, repornire, pauză, tip de pornire) și sesiunile utilizatorilor.
/// Procesele și serviciile critice (TaskControl) sunt refuzate și aici, nu doar pe server.
/// </summary>
public sealed class TaskActions(ILogger<TaskActions> log)
{
    private static readonly TimeSpan ServiceTimeout = TimeSpan.FromSeconds(45);

    public CommandResult Execute(TaskAction a)
    {
        if (TaskControl.Validate(a) is { } invalid) return new("failed", invalid);
        log.LogWarning("Acțiune administrator: {Kind} {Op} {Name} {Pid} {Session}", a.Kind, a.Op, a.Name, a.Pid, a.SessionId);
        return a.Kind switch
        {
            "process" => Process(a),
            "service" => Service(a),
            "session" => Session(a),
            _ => new("failed", "Tip de acțiune necunoscut")
        };
    }

    // ───────────────────────── Procese ─────────────────────────

    private static CommandResult Process(TaskAction a)
    {
        var pid = a.Pid!.Value;
        if (pid == Environment.ProcessId) return new("failed", "Agentul NetGuard nu se poate opri singur.");
        using var p = Find(pid, a.Name!, a.Started, out var why);
        if (p is null) return new("failed", why!);
        if (IsCritical(pid)) return new("failed", $"{a.Name} e marcat de Windows ca proces critic – oprirea lui ar bloca stația.");
        if (HostsProtectedService(pid) is { } svc) return new("failed", $"{a.Name} găzduiește serviciul protejat {svc}.");
        try
        {
            switch (a.Op)
            {
                case "kill":
                    p.Kill();
                    return p.WaitForExit(10_000) ? new("done", $"{a.Name} (PID {pid}) a fost oprit.") : new("failed", $"{a.Name} nu s-a oprit în 10 secunde.");
                case "kill-tree":
                    return KillTree(p, a.Name!);
                case "suspend":
                case "resume":
                {
                    var h = OpenProcess(0x0800 /* PROCESS_SUSPEND_RESUME */, false, pid);
                    if (h == IntPtr.Zero) return new("failed", $"Acces refuzat la {a.Name} (proces protejat).");
                    try
                    {
                        var status = a.Op == "suspend" ? NtSuspendProcess(h) : NtResumeProcess(h);
                        return status == 0 ? new("done", $"{a.Name} (PID {pid}) a fost {(a.Op == "suspend" ? "suspendat" : "reluat")}.")
                            : new("failed", $"Operația a eșuat (NTSTATUS 0x{status:X8}).");
                    }
                    finally { CloseHandle(h); }
                }
                case "priority":
                    p.PriorityClass = a.Value switch
                    {
                        "idle" => ProcessPriorityClass.Idle, "belownormal" => ProcessPriorityClass.BelowNormal,
                        "abovenormal" => ProcessPriorityClass.AboveNormal, "high" => ProcessPriorityClass.High, _ => ProcessPriorityClass.Normal
                    };
                    return new("done", $"Prioritatea lui {a.Name} (PID {pid}) este acum {a.Value}.");
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return new("failed", $"{a.Name}: {ex.Message}");
        }
        return new("failed", "Operație necunoscută");
    }

    /// <summary>Procesul cu PID-ul dat, verificat după nume și ora pornirii (PID-urile se refolosesc).</summary>
    private static System.Diagnostics.Process? Find(int pid, string name, long? started, out string? why)
    {
        why = null;
        System.Diagnostics.Process p;
        try { p = System.Diagnostics.Process.GetProcessById(pid); }
        catch (ArgumentException) { why = $"{name} (PID {pid}) nu mai rulează."; return null; }
        var actual = p.ProcessName + ".exe";
        if (!actual.Equals(name, StringComparison.OrdinalIgnoreCase) && !p.ProcessName.Equals(name, StringComparison.OrdinalIgnoreCase))
        {
            why = $"PID {pid} aparține acum altui proces ({actual}) – {name} s-a încheiat între timp.";
            p.Dispose();
            return null;
        }
        if (started is > 0)
        {
            try
            {
                var s = new DateTimeOffset(p.StartTime.ToUniversalTime()).ToUnixTimeMilliseconds();
                if (Math.Abs(s - started.Value) > 1000)
                {
                    why = $"{name} (PID {pid}) s-a încheiat între timp; PID-ul a fost refolosit.";
                    p.Dispose();
                    return null;
                }
            }
            catch { /* ora pornirii nu poate fi citită (proces protejat): numele a fost verificat */ }
        }
        return p;
    }

    private static CommandResult KillTree(System.Diagnostics.Process root, string name)
    {
        // Descendenții: după părinte, doar procesele pornite după părintele lor (PID-ul părintelui poate fi refolosit)
        var all = System.Diagnostics.Process.GetProcesses();
        try
        {
            var parents = all.ToDictionary(p => p.Id, p => (Parent: ParentOf(p.Id), Name: p.ProcessName + ".exe", Started: StartOf(p)));
            var tree = new List<int> { root.Id };
            for (var i = 0; i < tree.Count; i++)
                foreach (var (pid, info) in parents)
                    if (info.Parent == tree[i] && !tree.Contains(pid) && (info.Started is null || parents[tree[i]].Started is null || info.Started >= parents[tree[i]].Started))
                        tree.Add(pid);
            var report = new StringBuilder();
            int killed = 0, skipped = 0;
            foreach (var pid in tree.AsEnumerable().Reverse())
            {
                var n = parents[pid].Name;
                if (pid == Environment.ProcessId || TaskControl.ProcessProtection(pid, n) is not null || IsCritical(pid) || HostsProtectedService(pid) is not null)
                {
                    report.AppendLine($"• {n} (PID {pid}): protejat – lăsat pornit");
                    skipped++;
                    continue;
                }
                try
                {
                    using var p = System.Diagnostics.Process.GetProcessById(pid);
                    p.Kill();
                    p.WaitForExit(5000);
                    report.AppendLine($"• {n} (PID {pid}): oprit");
                    killed++;
                }
                catch (ArgumentException) { report.AppendLine($"• {n} (PID {pid}): se încheiase deja"); }
                catch (Exception ex) { report.AppendLine($"• {n} (PID {pid}): {ex.Message}"); skipped++; }
            }
            return new(killed > 0 ? "done" : "failed",
                $"Arborele lui {name}: {killed} procese oprite{(skipped > 0 ? $", {skipped} neoprite" : "")}.\n{report}".TrimEnd());
        }
        finally { foreach (var p in all) p.Dispose(); }
    }

    private static DateTime? StartOf(System.Diagnostics.Process p) { try { return p.StartTime; } catch { return null; } }

    private static int ParentOf(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return 0;
        try
        {
            var pbi = new long[6];
            var handle = GCHandle.Alloc(pbi, GCHandleType.Pinned);
            try { return NtQueryInformationProcess(h, 0, handle.AddrOfPinnedObject(), IntPtr.Size * 6, out _) == 0 ? (int)pbi[5] : 0; }
            finally { handle.Free(); }
        }
        finally { CloseHandle(h); }
    }

    private static bool IsCritical(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return IsProcessCritical(h, out var critical) && critical; }
        catch (EntryPointNotFoundException) { return false; }
        finally { CloseHandle(h); }
    }

    /// <summary>Un svchost care găzduiește un serviciu protejat nu poate fi oprit (lista serviciilor după PID, prin EnumServicesStatusEx).</summary>
    private static string? HostsProtectedService(int pid) =>
        Monitoring.SystemSnapshot.ServicesByPid().GetValueOrDefault(pid)?.FirstOrDefault(n => TaskControl.ServiceProtection(n) is not null);

    // ───────────────────────── Servicii ─────────────────────────

    private CommandResult Service(TaskAction a)
    {
        ServiceController sc;
        try
        {
            sc = new ServiceController(a.Name!);
            _ = sc.Status; // aruncă dacă serviciul nu există
        }
        catch (InvalidOperationException) { return new("failed", $"Serviciul {a.Name} nu există pe stație."); }
        using (sc)
        {
            var label = $"{sc.DisplayName} ({sc.ServiceName})";
            try
            {
                switch (a.Op)
                {
                    case "start":
                        if (sc.StartType == ServiceStartMode.Disabled) return new("failed", $"{label} este dezactivat – schimbă întâi tipul de pornire.");
                        if (sc.Status == ServiceControllerStatus.Running) return new("done", $"{label} rula deja.");
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                        return new("done", $"{label} a pornit.");
                    case "stop":
                    {
                        if (sc.Status == ServiceControllerStatus.Stopped) return new("done", $"{label} era deja oprit.");
                        if (ProtectedDependent(sc) is { } d) return new("failed", $"Oprirea lui {label} ar opri și serviciul protejat {d}.");
                        var stopped = Stop(sc);
                        return new("done", $"{label} a fost oprit." + (stopped.Count > 0 ? $"\nAu fost oprite și serviciile dependente: {string.Join(", ", stopped)}." : ""));
                    }
                    case "restart":
                    {
                        if (ProtectedDependent(sc) is { } d) return new("failed", $"Repornirea lui {label} ar opri și serviciul protejat {d}.");
                        var stopped = sc.Status == ServiceControllerStatus.Stopped ? [] : Stop(sc);
                        sc.Refresh();
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                        var restarted = new List<string>();
                        foreach (var dep in stopped)
                        {
                            try
                            {
                                using var ds = new ServiceController(dep);
                                ds.Start();
                                ds.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                                restarted.Add(dep);
                            }
                            catch (Exception ex) { log.LogWarning("Serviciul dependent {Name} nu a repornit: {Message}", dep, ex.Message); }
                        }
                        return new("done", $"{label} a fost repornit." +
                            (stopped.Count > 0 ? $"\nServicii dependente repornite: {(restarted.Count > 0 ? string.Join(", ", restarted) : "niciunul")}" +
                                (restarted.Count < stopped.Count ? $"; nerepornite: {string.Join(", ", stopped.Except(restarted))}" : "") + "." : ""));
                    }
                    case "pause":
                        if (!sc.CanPauseAndContinue) return new("failed", $"{label} nu acceptă pauza.");
                        sc.Pause();
                        sc.WaitForStatus(ServiceControllerStatus.Paused, ServiceTimeout);
                        return new("done", $"{label} este în pauză.");
                    case "continue":
                        if (!sc.CanPauseAndContinue) return new("failed", $"{label} nu acceptă pauza.");
                        sc.Continue();
                        sc.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                        return new("done", $"{label} rulează din nou.");
                    case "startup":
                        return StartMode(sc.ServiceName, label, a.Value!);
                }
            }
            catch (System.ServiceProcess.TimeoutException) { return new("failed", $"{label} nu a răspuns în {ServiceTimeout.TotalSeconds:0} de secunde (stare: {Status(sc)})."); }
            catch (InvalidOperationException ex) { return new("failed", $"{label}: {(ex.InnerException ?? ex).Message}"); }
        }
        return new("failed", "Operație necunoscută");
    }

    private static string Status(ServiceController sc) { try { sc.Refresh(); return sc.Status.ToString(); } catch { return "?"; } }

    /// <summary>Oprește serviciul și, înainte, serviciile pornite care depind de el. Întoarce dependenții opriți.</summary>
    private static List<string> Stop(ServiceController sc)
    {
        var stopped = new List<string>();
        foreach (var dep in sc.DependentServices)
            using (dep)
            {
                if (dep.Status is ServiceControllerStatus.Stopped) continue;
                stopped.AddRange(Stop(dep));
                stopped.Add(dep.ServiceName);
            }
        sc.Refresh();
        if (sc.Status != ServiceControllerStatus.Stopped)
        {
            if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
        }
        return stopped;
    }

    private static string? ProtectedDependent(ServiceController sc)
    {
        foreach (var dep in sc.DependentServices)
            using (dep)
            {
                if (dep.Status == ServiceControllerStatus.Stopped) continue;
                if (TaskControl.ServiceProtection(dep.ServiceName) is not null) return dep.ServiceName;
                if (ProtectedDependent(dep) is { } deeper) return deeper;
            }
        return null;
    }

    private static CommandResult StartMode(string name, string label, string mode)
    {
        var arg = mode switch { "auto" => "auto", "delayed" => "delayed-auto", "manual" => "demand", _ => "disabled" };
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        psi.ArgumentList.Add("config");
        psi.ArgumentList.Add(name);
        psi.ArgumentList.Add("start=");
        psi.ArgumentList.Add(arg);
        using var p = System.Diagnostics.Process.Start(psi)!;
        var output = (p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd()).Trim();
        p.WaitForExit(30_000);
        var text = mode switch { "auto" => "Automat", "delayed" => "Automat (pornire întârziată)", "manual" => "Manual", _ => "Dezactivat" };
        return p.ExitCode == 0 ? new("done", $"Tipul de pornire al lui {label} este acum: {text}.")
            : new("failed", $"Tipul de pornire nu a putut fi schimbat (cod {p.ExitCode}): {output}");
    }

    // ───────────────────────── Sesiuni ─────────────────────────

    private static CommandResult Session(TaskAction a)
    {
        var id = a.SessionId!.Value;
        var user = Monitoring.SystemSnapshot.Sessions().FirstOrDefault(s => s.Id == id)?.User;
        if (user is null) return new("failed", $"Sesiunea {id} nu mai există pe stație.");
        switch (a.Op)
        {
            case "logoff":
                return WTSLogoffSession(IntPtr.Zero, id, true) ? new("done", $"Utilizatorul {user} (sesiunea {id}) a fost delogat.")
                    : new("failed", $"Delogarea a eșuat (eroare {Marshal.GetLastWin32Error()}).");
            case "disconnect":
                return WTSDisconnectSession(IntPtr.Zero, id, true) ? new("done", $"Sesiunea {id} ({user}) a fost deconectată; programele rămân deschise.")
                    : new("failed", $"Deconectarea a eșuat (eroare {Marshal.GetLastWin32Error()}).");
            case "message":
            {
                const string title = "Mesaj de la administratorul rețelei";
                var text = a.Value!;
                return WTSSendMessage(IntPtr.Zero, id, title, title.Length * 2, text, text.Length * 2, 0x40 | 0x40000, 0, out _, false)
                    ? new("done", $"Mesajul a fost afișat utilizatorului {user}.")
                    : new("failed", $"Mesajul nu a putut fi afișat (eroare {Marshal.GetLastWin32Error()}).");
            }
        }
        return new("failed", "Operație necunoscută");
    }

    // ───────────────────────── Win32 ─────────────────────────

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessCritical(IntPtr process, out bool critical);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr process);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr process);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int cls, IntPtr info, int len, out int returned);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr server, int session, bool wait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSDisconnectSession(IntPtr server, int session, bool wait);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSSendMessage(IntPtr server, int sessionId, string title, int titleLength, string message, int messageLength,
        int style, int timeout, out int response, bool wait);
}

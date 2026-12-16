using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Instantaneele pentru Managerul de activități și Servicii, cerute de dashboard cât timp pagina e deschisă.
/// Procesele sunt citite dintr-un singur apel NtQuerySystemInformation (ca Managerul de activități): merge și pentru
/// procesele protejate, fără a le deschide. CPU și discul sunt calculate față de instantaneul precedent.
/// </summary>
public sealed class SystemSnapshot
{
    private readonly object _gate = new();
    private Dictionary<(int, long), (long Cpu, long Io)> _prev = [];
    private long _prevIdle, _prevAt;
    private readonly ConcurrentDictionary<(int, long), Static> _static = new();
    private readonly ConcurrentDictionary<string, (string? Description, string? Company)> _versions = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string?> _serviceDescriptions = new(StringComparer.OrdinalIgnoreCase);

    private sealed record Static(string? Path, string? CommandLine, string? User, bool System, bool? Elevated, string? Description, string? Company);

    private sealed record Raw(int Pid, int ParentPid, string Name, long Created, long Cpu, long Io, long PrivateWs, long Commit,
        int Threads, int Handles, int Session, int Priority, bool Suspended);

    // ───────────────────────── Procese ─────────────────────────

    public TaskSnapshot Tasks()
    {
        lock (_gate)
        {
            var (list, idle) = ReadProcesses();
            var now = Stopwatch.GetTimestamp();
            if (_prevAt == 0 || Stopwatch.GetElapsedTime(_prevAt, now) > TimeSpan.FromMinutes(1))
            {
                // Primul instantaneu: a doua măsurătoare după 500 ms, ca să avem CPU / disc
                Remember(list, idle, now);
                Thread.Sleep(500);
                (list, idle) = ReadProcesses();
                now = Stopwatch.GetTimestamp();
            }
            var elapsed = Stopwatch.GetElapsedTime(_prevAt, now);
            var cpus = Environment.ProcessorCount;
            var budget = Math.Max(1, elapsed.Ticks * cpus); // unități de 100 ns
            var services = ServicesByPid();
            var result = new List<ProcessInfo>(list.Count);
            foreach (var r in list)
            {
                if (r.Pid == 0) continue;
                var prev = _prev.TryGetValue((r.Pid, r.Created), out var p) ? p : (Cpu: r.Cpu, Io: r.Io);
                var st = _static.GetOrAdd((r.Pid, r.Created), _ => LoadStatic(r.Pid, r.Name));
                var hosted = services.GetValueOrDefault(r.Pid);
                var prot = TaskControl.ProcessProtection(r.Pid, r.Name)
                    ?? hosted?.Select(TaskControl.ServiceProtection).FirstOrDefault(x => x is not null);
                result.Add(new ProcessInfo
                {
                    Pid = r.Pid, ParentPid = r.ParentPid, Name = r.Name, Path = st.Path, CommandLine = st.CommandLine,
                    Description = st.Description, Company = st.Company, User = st.User, SystemAccount = st.System,
                    SessionId = r.Session, Cpu = Math.Round(Math.Clamp((r.Cpu - prev.Cpu) * 100.0 / budget, 0, 100), 1),
                    Memory = r.PrivateWs, Commit = r.Commit,
                    Disk = (long)Math.Max(0, (r.Io - prev.Io) / Math.Max(0.1, elapsed.TotalSeconds)),
                    Threads = r.Threads, Handles = r.Handles, Priority = r.Priority,
                    Started = r.Created == 0 ? 0 : DateTimeOffset.FromFileTime(r.Created).ToUnixTimeMilliseconds(),
                    Elevated = st.Elevated, Suspended = r.Suspended, Protected = prot, Services = hosted
                });
            }
            var idlePct = Math.Clamp((idle - _prevIdle) * 100.0 / budget, 0, 100);
            Remember(list, idle, now);
            // Curățăm datele proceselor încheiate
            if (_static.Count > list.Count * 2)
            {
                var alive = list.Select(r => (r.Pid, r.Created)).ToHashSet();
                foreach (var k in _static.Keys) if (!alive.Contains(k)) _static.TryRemove(k, out _);
            }
            var mem = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            GlobalMemoryStatusEx(ref mem);
            return new TaskSnapshot
            {
                At = DateTimeOffset.UtcNow, LogicalCpus = cpus, Cpu = Math.Round(100 - idlePct, 1),
                MemoryTotal = (long)mem.ullTotalPhys, MemoryUsed = (long)(mem.ullTotalPhys - mem.ullAvailPhys),
                UptimeSeconds = Environment.TickCount64 / 1000, Processes = result, Sessions = Sessions()
            };
        }
    }

    private void Remember(List<Raw> list, long idle, long now)
    {
        _prev = list.GroupBy(r => (r.Pid, r.Created)).ToDictionary(g => g.Key, g => (g.First().Cpu, g.First().Io));
        _prevIdle = idle;
        _prevAt = now;
    }

    private Static LoadStatic(int pid, string name)
    {
        if (pid == 4) return new(null, null, @"NT AUTHORITY\SYSTEM", true, null, "Nucleul Windows", "Microsoft Corporation");
        var path = NativeMethods.GetProcessPath(pid);
        var (user, sid) = ProcessMonitor.ProcessOwner(pid);
        string? cmd = ProcessMonitor.CommandLineOf(pid);
        if (cmd is { Length: > 2000 }) cmd = cmd[..2000] + "…";
        var (desc, company) = path is null ? (null, null) : _versions.GetOrAdd(path, p =>
        {
            try { var v = FileVersionInfo.GetVersionInfo(p); return (Nz(v.FileDescription), Nz(v.CompanyName)); }
            catch { return (null, null); }
        });
        return new(path, cmd, user, ProcessMonitor.IsSystemAccount(sid, user), ProcessMonitor.IsElevated(pid), desc, company);
    }

    private static string? Nz(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    /// <summary>SYSTEM_PROCESS_INFORMATION (x64): toate procesele, cu timpi, memorie, I/O și firele de execuție.</summary>
    private static (List<Raw>, long Idle) ReadProcesses()
    {
        if (IntPtr.Size != 8) return Fallback();
        var size = 1 << 20;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var status = NtQuerySystemInformation(5, buf, size, out var needed);
                if (status == unchecked((int)0xC0000004)) { size = Math.Max(size * 2, needed + 65536); continue; }
                if (status != 0) return Fallback();
                var list = new List<Raw>(400);
                long idle = 0;
                var offset = 0;
                while (true)
                {
                    var e = buf + offset;
                    var next = Marshal.ReadInt32(e, 0);
                    var threads = Marshal.ReadInt32(e, 4);
                    var privateWs = Marshal.ReadInt64(e, 8);
                    var created = Marshal.ReadInt64(e, 32);
                    var cpu = Marshal.ReadInt64(e, 40) + Marshal.ReadInt64(e, 48);
                    var nameLen = (ushort)Marshal.ReadInt16(e, 56);
                    var namePtr = Marshal.ReadIntPtr(e, 64);
                    var basePriority = Marshal.ReadInt32(e, 72);
                    var pid = (int)Marshal.ReadInt64(e, 80);
                    var ppid = (int)Marshal.ReadInt64(e, 88);
                    var handles = Marshal.ReadInt32(e, 96);
                    var session = Marshal.ReadInt32(e, 100);
                    var commit = Marshal.ReadInt64(e, 184);
                    var io = Marshal.ReadInt64(e, 232) + Marshal.ReadInt64(e, 240);
                    // Suspendat: toate firele așteaptă cu motivul „Suspended” (ThreadState 5, WaitReason 5)
                    var suspended = threads > 0;
                    for (var t = 0; t < threads && suspended; t++)
                    {
                        var th = e + 256 + t * 80;
                        if (Marshal.ReadInt32(th, 68) != 5 || Marshal.ReadInt32(th, 72) != 5) suspended = false;
                    }
                    var name = pid == 0 ? "Idle" : nameLen == 0 || namePtr == IntPtr.Zero ? "System" : Marshal.PtrToStringUni(namePtr, nameLen / 2);
                    if (pid == 0) idle = cpu;
                    list.Add(new Raw(pid, ppid, name, created, cpu, io, privateWs, commit, threads, handles, session, basePriority, suspended && pid > 4));
                    if (next == 0) break;
                    offset += next;
                }
                return (list, idle);
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return Fallback();
    }

    private static (List<Raw>, long) Fallback()
    {
        var list = new List<Raw>();
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                long cpu = 0, created = 0;
                try { cpu = p.TotalProcessorTime.Ticks; created = p.StartTime.ToFileTime(); } catch { }
                list.Add(new Raw(p.Id, 0, p.Id == 0 ? "Idle" : p.ProcessName + (p.Id > 4 ? ".exe" : ""), created, cpu, 0, p.WorkingSet64,
                    p.PrivateMemorySize64, SafeThreads(p), SafeHandles(p), p.SessionId, p.BasePriority, false));
            }
        return (list, 0);
    }

    private static int SafeThreads(Process p) { try { return p.Threads.Count; } catch { return 0; } }
    private static int SafeHandles(Process p) { try { return p.HandleCount; } catch { return 0; } }

    // ───────────────────────── Sesiuni ─────────────────────────

    private static readonly string[] SessionStates = ["active", "connected", "connect-query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init"];

    public static List<SessionInfo> Sessions()
    {
        var result = new List<SessionInfo>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var buf, out var count)) return result;
        try
        {
            var size = IntPtr.Size == 8 ? 24 : 12; // WTS_SESSION_INFO: SessionId, pWinStationName, State
            for (var i = 0; i < count; i++)
            {
                var e = buf + i * size;
                var id = Marshal.ReadInt32(e, 0);
                var station = Marshal.PtrToStringUni(Marshal.ReadIntPtr(e, IntPtr.Size));
                var state = Marshal.ReadInt32(e, IntPtr.Size * 2);
                var user = SessionString(id, 5);
                if (id == 0 || string.IsNullOrEmpty(user)) continue;
                var domain = SessionString(id, 7);
                result.Add(new SessionInfo(id, string.IsNullOrEmpty(domain) ? user : $@"{domain}\{user}",
                    state >= 0 && state < SessionStates.Length ? SessionStates[state] : "unknown", station, Nz(SessionString(id, 10))));
            }
        }
        finally { WTSFreeMemory(buf); }
        return result;
    }

    private static string? SessionString(int session, int cls)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, cls, out var buf, out _)) return null;
        try { return Marshal.PtrToStringUni(buf); }
        finally { WTSFreeMemory(buf); }
    }

    // ───────────────────────── Servicii ─────────────────────────

    private sealed record RawService(string Name, string DisplayName, int Type, int State, int Accepted, int Pid);

    private static readonly string[] States = ["", "stopped", "start-pending", "stop-pending", "running", "continue-pending", "pause-pending", "paused"];

    public ServicesSnapshot Services()
    {
        var raw = EnumServices();
        var deps = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var list = new List<ServiceInfo>(raw.Count);
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        foreach (var s in raw)
        {
            using var key = root?.OpenSubKey(s.Name);
            var start = key?.GetValue("Start") is int st ? st : -1;
            var delayed = key?.GetValue("DelayedAutostart") is int d && d == 1;
            var dependsOn = (key?.GetValue("DependOnService") as string[] ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
            foreach (var dep in dependsOn)
            {
                if (!deps.TryGetValue(dep, out var l)) deps[dep] = l = [];
                l.Add(s.Name);
            }
            list.Add(new ServiceInfo
            {
                Name = s.Name, DisplayName = s.DisplayName,
                Description = _serviceDescriptions.GetOrAdd(s.Name, _ => Indirect(key?.GetValue("Description") as string)),
                Status = s.State > 0 && s.State < States.Length ? States[s.State] : "unknown",
                StartMode = start switch { 0 => "boot", 1 => "system", 2 => delayed ? "delayed" : "auto", 3 => "manual", 4 => "disabled", _ => "unknown" },
                Account = key?.GetValue("ObjectName") as string,
                Path = key?.GetValue("ImagePath", null, RegistryValueOptions.None) is string p ? Environment.ExpandEnvironmentVariables(p) : null,
                Pid = s.Pid, CanStop = (s.Accepted & 1) != 0, CanPause = (s.Accepted & 2) != 0,
                PerUser = (s.Type & 0x40) != 0, DependsOn = dependsOn, Protected = TaskControl.ServiceProtection(s.Name)
            });
        }
        return new ServicesSnapshot(DateTimeOffset.UtcNow,
            list.Select(s => s with { Dependents = deps.GetValueOrDefault(s.Name) ?? [] }).OrderBy(s => s.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToList());
    }

    /// <summary>PID → serviciile găzduite (doar cele pornite).</summary>
    internal static Dictionary<int, List<string>> ServicesByPid()
    {
        try
        {
            return EnumServices().Where(s => s.Pid > 0).GroupBy(s => s.Pid).ToDictionary(g => g.Key, g => g.Select(s => s.Name).ToList());
        }
        catch { return []; }
    }

    private static List<RawService> EnumServices()
    {
        var scm = OpenSCManager(null, null, 0x0004 /* SC_MANAGER_ENUMERATE_SERVICE */);
        if (scm == IntPtr.Zero) return [];
        try
        {
            EnumServicesStatusEx(scm, 0, 0x30 /* SERVICE_WIN32 */, 3, IntPtr.Zero, 0, out var needed, out _, IntPtr.Zero, null);
            for (var attempt = 0; attempt < 4; attempt++)
            {
                var size = needed + 16384;
                var buf = Marshal.AllocHGlobal(size);
                try
                {
                    var resume = Marshal.AllocHGlobal(4);
                    Marshal.WriteInt32(resume, 0);
                    try
                    {
                        if (!EnumServicesStatusEx(scm, 0, 0x30, 3, buf, size, out needed, out var count, resume, null)) continue;
                        var list = new List<RawService>(count);
                        var entry = IntPtr.Size == 8 ? 56 : 44;
                        for (var i = 0; i < count; i++)
                        {
                            var e = buf + i * entry;
                            var name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(e, 0)) ?? "";
                            var display = Marshal.PtrToStringUni(Marshal.ReadIntPtr(e, IntPtr.Size)) ?? name;
                            var st = e + IntPtr.Size * 2;
                            list.Add(new RawService(name, display, Marshal.ReadInt32(st, 0), Marshal.ReadInt32(st, 4), Marshal.ReadInt32(st, 8), Marshal.ReadInt32(st, 28)));
                        }
                        return list;
                    }
                    finally { Marshal.FreeHGlobal(resume); }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return [];
        }
        finally { CloseServiceHandle(scm); }
    }

    /// <summary>Descrierile din registry sunt adesea referințe „@dll,-id” către text localizat.</summary>
    private static string? Indirect(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        if (!s.StartsWith('@')) return s;
        var sb = new StringBuilder(1024);
        return SHLoadIndirectString(s, sb, sb.Capacity, IntPtr.Zero) == 0 ? Nz(sb.ToString()) : null;
    }

    // ───────────────────────── Win32 ─────────────────────────

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int cls, IntPtr info, int length, out int returned);

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll")]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);

    // Unicode explicit: fără CharSet se apelează WTSEnumerateSessionsA, iar numele sesiunii vine în ANSI (caractere stricate)
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "WTSEnumerateSessionsW")]
    private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int cls, out IntPtr buffer, out int bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusEx(IntPtr scm, int level, int type, int state, IntPtr services, int size,
        out int needed, out int count, IntPtr resume, string? group);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr h);

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
    private static extern int SHLoadIndirectString(string source, StringBuilder output, int size, IntPtr reserved);
}

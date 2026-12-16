using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Detalii despre aplicațiile și procesele care folosesc rețeaua, colectate în fundal (nu încetinesc captura):
///  • per executabil (o dată, apoi doar dacă fișierul se schimbă): producător, produs, descriere, versiune,
///    semnătura digitală Authenticode (inclusiv catalog Windows) și semnatarul, SHA-256, dimensiune;
///  • per proces: contul sub care rulează, linia de comandă, procesul părinte, ora pornirii.
/// </summary>
public sealed class ApplicationCatalog(IOptions<AgentOptions> options, ILogger<ApplicationCatalog> log) : BackgroundService
{
    private const long MaxHashBytes = 512L * 1024 * 1024;
    private readonly AgentOptions _opt = options.Value;
    private readonly Channel<(int Pid, string? Path)> _work = Channel.CreateBounded<(int, string?)>(
        new BoundedChannelOptions(5000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly ConcurrentDictionary<string, DateTime> _knownApps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, DateTime> _knownPids = new();
    private readonly ConcurrentQueue<ApplicationInfo> _apps = new();
    private readonly ConcurrentQueue<ProcessDetails> _procs = new();

    /// <summary>Apelat de ProcessCache la fiecare PID nou văzut (ieftin: doar pune în coadă).</summary>
    public void Observe(int pid, string? path)
    {
        if (pid <= 4) return;
        _work.Writer.TryWrite((pid, path));
    }

    /// <summary>Doar detaliile executabilului (semnătură, SHA-256), fără instanța de proces – pentru pornirile de procese.</summary>
    public void ObservePath(string path) => _work.Writer.TryWrite((0, path));

    public List<ApplicationInfo> TakeApplications(int max) => Take(_apps, max);
    public List<ProcessDetails> TakeProcesses(int max) => Take(_procs, max);

    /// <summary>Trimiterea a eșuat: punem detaliile înapoi, ca să ajungă la server mai târziu.</summary>
    public void Requeue(IEnumerable<ApplicationInfo> apps, IEnumerable<ProcessDetails> procs)
    {
        foreach (var a in apps) _apps.Enqueue(a);
        foreach (var p in procs) _procs.Enqueue(p);
    }

    private static List<T> Take<T>(ConcurrentQueue<T> q, int max)
    {
        var list = new List<T>();
        while (list.Count < max && q.TryDequeue(out var x)) list.Add(x);
        return list;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await foreach (var (pid, path) in _work.Reader.ReadAllAsync(ct))
        {
            try
            {
                var proc = pid > 0 ? DescribeProcess(pid, path) : null;
                if (proc is not null && _knownPids.TryAdd(pid, DateTime.UtcNow)) _procs.Enqueue(proc);

                var exe = path ?? proc?.Path;
                if (exe is not null) DescribeApplication(exe);
                if (proc?.ParentPath is { } parent) DescribeApplication(parent);
            }
            catch (Exception ex)
            {
                log.LogDebug(ex, "Detaliile procesului {Pid} nu au putut fi citite", pid);
            }
            if (_knownPids.Count > 20_000)
                foreach (var kv in _knownPids.Where(k => DateTime.UtcNow - k.Value > TimeSpan.FromHours(6)).ToList())
                    _knownPids.TryRemove(kv.Key, out _);
        }
    }

    // ───────────────────────── Executabil ─────────────────────────

    private void DescribeApplication(string path)
    {
        DateTime modified;
        try { modified = File.GetLastWriteTimeUtc(path); }
        catch { return; }
        if (_knownApps.TryGetValue(path, out var seen) && seen == modified) return;
        _knownApps[path] = modified;

        var info = new ApplicationInfo { Path = path, Modified = new DateTimeOffset(modified, TimeSpan.Zero) };
        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            info = info with
            {
                CompanyName = Clean(v.CompanyName), ProductName = Clean(v.ProductName),
                FileDescription = Clean(v.FileDescription), FileVersion = Clean(v.ProductVersion ?? v.FileVersion),
                OriginalFilename = Clean(v.OriginalFilename)
            };
        }
        catch { /* fără resurse de versiune */ }

        var sig = WinTrust.Verify(path);
        info = info with { Signature = sig.Status, Signer = sig.Signer, SignatureSource = sig.Source };

        try
        {
            var fi = new FileInfo(path);
            info = info with { Size = fi.Length };
            if (fi.Length <= MaxHashBytes)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                info = info with { Sha256 = Convert.ToHexString(SHA256.HashData(fs)) };
            }
        }
        catch { /* fișier blocat */ }

        _apps.Enqueue(info);
    }

    private static string? Clean(string? s)
    {
        s = s?.Trim().TrimEnd('\0');
        return string.IsNullOrEmpty(s) ? null : s.Length > 300 ? s[..300] : s;
    }

    // ───────────────────────── Proces ─────────────────────────

    private ProcessDetails? DescribeProcess(int pid, string? path)
    {
        string? cmd = null, parentPath = null, parentName = null;
        int parentPid = 0;
        DateTimeOffset? started = null;
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT ProcessId, ParentProcessId, CommandLine, CreationDate, ExecutablePath FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    if (_opt.CollectCommandLines) cmd = mo["CommandLine"] as string;
                    parentPid = Convert.ToInt32(mo["ParentProcessId"] ?? 0);
                    if (mo["CreationDate"] is string cd) started = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(cd));
                    path ??= mo["ExecutablePath"] as string;
                }
            }
        }
        catch { /* procesul s-a terminat între timp */ }

        if (parentPid > 0)
        {
            parentPath = NativeMethods.GetProcessPath(parentPid);
            parentName = parentPath is not null ? Path.GetFileName(parentPath) : TryName(parentPid);
        }
        if (cmd is null && path is null && started is null) return null;

        return new ProcessDetails
        {
            Pid = pid, StartTime = started, Path = path,
            CommandLine = cmd is null ? null : cmd.Length > 2000 ? cmd[..2000] : cmd,
            User = GetOwner(pid), ParentPid = parentPid, ParentName = parentName, ParentPath = parentPath
        };
    }

    private static string? TryName(int pid)
    {
        try { using var p = Process.GetProcessById(pid); return p.ProcessName + ".exe"; }
        catch { return null; }
    }

    private static string? GetOwner(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            if (!OpenProcessToken(h, 0x0008 /* TOKEN_QUERY */, out var token)) return null;
            try
            {
                using var id = new WindowsIdentity(token);
                return id.Name;
            }
            finally { CloseHandle(token); }
        }
        catch { return null; }
        finally { CloseHandle(h); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);
}

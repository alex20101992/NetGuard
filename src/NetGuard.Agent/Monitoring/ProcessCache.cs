using System.Collections.Concurrent;
using System.Diagnostics;
using NetGuard.Agent.Native;

namespace NetGuard.Agent.Monitoring;

/// <summary>Cache PID → (nume, cale). PID-urile se refolosesc, deci intrările expiră.</summary>
public sealed class ProcessCache(ApplicationCatalog catalog)
{
    private readonly ConcurrentDictionary<int, (string Name, string? Path, DateTime Expires)> _cache = new();
    private static readonly TimeSpan Ttl = TimeSpan.FromMinutes(2);

    public (string Name, string? Path) Get(int pid)
    {
        if (pid == 0) return ("System Idle", null);
        if (pid == 4) return ("System", null);
        if (_cache.TryGetValue(pid, out var c) && c.Expires > DateTime.UtcNow) return (c.Name, c.Path);

        var path = NativeMethods.GetProcessPath(pid);
        string name;
        if (path is not null) name = System.IO.Path.GetFileName(path);
        else
        {
            try { using var p = Process.GetProcessById(pid); name = p.ProcessName + ".exe"; }
            catch { name = $"pid:{pid}"; }
        }
        var isNew = !_cache.ContainsKey(pid);
        _cache[pid] = (name, path, DateTime.UtcNow.Add(Ttl));
        if (isNew) catalog.Observe(pid, path); // detalii (producător, semnătură, comandă…) colectate în fundal
        return (name, path);
    }

    public void Prune()
    {
        var now = DateTime.UtcNow;
        foreach (var kv in _cache)
            if (kv.Value.Expires < now) _cache.TryRemove(kv.Key, out _);
    }
}

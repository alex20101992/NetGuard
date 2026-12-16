using System.Collections;
using System.Diagnostics;

namespace NetGuard.Agent.Enforcement;

public enum FwDirection { In = 1, Out = 2 }

public sealed record FwRuleSpec
{
    public required string Name { get; init; }
    public string Description { get; init; } = "";
    public FwDirection Direction { get; init; } = FwDirection.Out;
    /// <summary>256 = orice, 6 = TCP, 17 = UDP.</summary>
    public int Protocol { get; init; } = 256;
    public string? RemoteAddresses { get; init; }
    public string? RemotePorts { get; init; }
    public string? LocalPorts { get; init; }
    public string? ApplicationName { get; init; }
    /// <summary>Filtru PERMIT cu prioritate (doar WFP: izolare, excepții DNS). Windows Firewall nu îl suportă.</summary>
    public bool Permit { get; init; }
    /// <summary>Greutatea filtrului în sublayer-ul NetGuard (0–15; cea mai mare câștigă). Doar WFP.</summary>
    public int Weight { get; init; } = 10;
}

/// <summary>Motorul care aplică regulile de rețea: WFP direct (implicit) sau Windows Defender Firewall.</summary>
public interface IFirewallEngine
{
    string Name { get; }
    /// <summary>Suportă filtre PERMIT cu prioritate peste BLOCK (izolare fără complement de adrese).</summary>
    bool SupportsPermit { get; }
    /// <summary>Aduce regulile NetGuard la starea dorită. Returnează numărul de modificări.</summary>
    int Sync(IReadOnlyCollection<FwRuleSpec> desired);
    /// <summary>Elimină toate regulile NetGuard (dezinstalare / schimbarea motorului).</summary>
    void RemoveAll();
}

/// <summary>
/// Administrează regulile NetGuard din Windows Defender Firewall prin API-ul COM (INetFwPolicy2).
/// Toate regulile sunt în grupul "NetGuard"; sincronizarea e de tip "stare dorită":
/// regulile lipsă sau dezactivate local sunt recreate, cele în plus sunt șterse.
/// Regulile de tip BLOCK au prioritate față de orice regulă ALLOW din Windows Firewall.
/// Folosit când NetGuard:Enforcement = "WindowsFirewall"; implicit se folosește WFP direct (WfpEngine).
/// </summary>
public sealed class WindowsFirewall(ILogger<WindowsFirewall> log) : IFirewallEngine
{
    public string Name => "Windows Firewall";
    public bool SupportsPermit => false;

    public void RemoveAll() => Sync([]);

    public const string Group = "NetGuard";
    private const int ActionBlock = 0;
    private const int AllProfiles = 0x7FFFFFFF;

    private static dynamic CreatePolicy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    /// <summary>Numele regulilor NetGuard existente și active.</summary>
    public Dictionary<string, bool> GetOurRules()
    {
        var result = new Dictionary<string, bool>(StringComparer.Ordinal);
        dynamic policy = CreatePolicy();
        foreach (dynamic rule in (IEnumerable)policy.Rules)
        {
            string? grouping = rule.Grouping;
            if (grouping == Group)
            {
                string name = rule.Name;
                bool enabled = rule.Enabled;
                result[name] = result.TryGetValue(name, out var prev) ? prev && enabled : enabled;
            }
        }
        return result;
    }

    /// <summary>Aduce regulile din grupul NetGuard la starea dorită. Returnează numărul de modificări.</summary>
    public int Sync(IReadOnlyCollection<FwRuleSpec> desired)
    {
        var existing = GetOurRules();
        var desiredNames = desired.Select(d => d.Name).ToHashSet(StringComparer.Ordinal);
        dynamic policy = CreatePolicy();
        var changes = 0;

        foreach (var (name, enabled) in existing)
        {
            if (desiredNames.Contains(name) && enabled) continue;
            if (!enabled && desiredNames.Contains(name))
                log.LogWarning("Regula {Name} a fost dezactivată local – o recreez (anti-tamper)", name);
            RemoveAll(policy, name);
            changes++;
        }

        foreach (var spec in desired.Where(d => !d.Permit))
        {
            if (existing.TryGetValue(spec.Name, out var en) && en) continue;
            Add(policy, spec);
            changes++;
        }
        return changes;
    }

    private static void RemoveAll(dynamic policy, string name)
    {
        // INetFwRules.Remove elimină o singură regulă cu acel nume; repetăm pentru duplicate
        for (var i = 0; i < 20; i++)
        {
            var found = false;
            foreach (dynamic r in (IEnumerable)policy.Rules)
            {
                if ((string)r.Name == name && (string?)r.Grouping == Group) { found = true; break; }
            }
            if (!found) return;
            policy.Rules.Remove(name);
        }
    }

    private void Add(dynamic policy, FwRuleSpec spec)
    {
        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
        rule.Name = spec.Name;
        rule.Description = spec.Description;
        rule.Grouping = Group;
        rule.Direction = (int)spec.Direction;
        rule.Action = ActionBlock;
        rule.Profiles = AllProfiles;
        rule.InterfaceTypes = "All";
        rule.Protocol = spec.Protocol; // trebuie setat înaintea porturilor
        if (spec.RemoteAddresses is not null) rule.RemoteAddresses = spec.RemoteAddresses;
        if (spec.RemotePorts is not null) rule.RemotePorts = spec.RemotePorts;
        if (spec.LocalPorts is not null) rule.LocalPorts = spec.LocalPorts;
        if (spec.ApplicationName is not null) rule.ApplicationName = spec.ApplicationName;
        rule.Enabled = true;
        policy.Rules.Add(rule);
        log.LogInformation("Regulă firewall adăugată: {Name}", spec.Name);
    }

    /// <summary>Regulile nu au efect dacă firewall-ul e oprit, deci îl pornim pe toate profilurile.</summary>
    public void EnsureFirewallEnabled()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("netsh", "advfirewall set allprofiles state on")
            {
                CreateNoWindow = true, UseShellExecute = false,
                RedirectStandardOutput = true, RedirectStandardError = true
            });
            p?.WaitForExit(15_000);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Nu am putut activa Windows Firewall");
        }
    }
}

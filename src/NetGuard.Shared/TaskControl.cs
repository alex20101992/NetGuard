namespace NetGuard.Shared;

/// <summary>
/// Regulile comune (server + agent) pentru Managerul de activități și Servicii: ce procese și servicii nu pot fi
/// oprite de la distanță (stația s-ar bloca, ar cădea protecția sau agentul însuși) și ce operații sunt valide.
/// </summary>
public static class TaskControl
{
    public const string AgentServiceName = "NetGuardAgent";

    public static readonly string[] ProcessOps = ["kill", "kill-tree", "suspend", "resume", "priority"];
    public static readonly string[] ServiceOps = ["start", "stop", "restart", "pause", "continue", "startup"];
    public static readonly string[] SessionOps = ["logoff", "disconnect", "message"];
    public static readonly string[] Priorities = ["idle", "belownormal", "normal", "abovenormal", "high"];
    public static readonly string[] StartModes = ["auto", "delayed", "manual", "disabled"];

    private static readonly Dictionary<string, string> CriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        ["System"] = "nucleul Windows", ["Registry"] = "nucleul Windows", ["Secure System"] = "nucleul Windows",
        ["Memory Compression"] = "nucleul Windows", ["Idle"] = "nucleul Windows", ["System Idle Process"] = "nucleul Windows",
        ["smss.exe"] = "proces critic Windows", ["csrss.exe"] = "proces critic Windows", ["wininit.exe"] = "proces critic Windows",
        ["services.exe"] = "proces critic Windows", ["lsass.exe"] = "proces critic Windows", ["lsaiso.exe"] = "proces critic Windows",
        ["winlogon.exe"] = "proces critic Windows", ["fontdrvhost.exe"] = "proces critic Windows", ["dwm.exe"] = "afișarea Windows",
        ["MsMpEng.exe"] = "Microsoft Defender", ["NisSrv.exe"] = "Microsoft Defender", ["MsSense.exe"] = "Microsoft Defender",
        ["SecurityHealthService.exe"] = "Microsoft Defender", ["NetGuard.Agent.exe"] = "agentul NetGuard",
    };

    private static readonly Dictionary<string, string> CriticalServices = new(StringComparer.OrdinalIgnoreCase)
    {
        ["RpcSs"] = "serviciu de bază Windows", ["RpcEptMapper"] = "serviciu de bază Windows", ["DcomLaunch"] = "serviciu de bază Windows",
        ["LSM"] = "serviciu de bază Windows", ["SamSs"] = "serviciu de bază Windows", ["Power"] = "serviciu de bază Windows",
        ["PlugPlay"] = "serviciu de bază Windows", ["BrokerInfrastructure"] = "serviciu de bază Windows",
        ["SystemEventsBroker"] = "serviciu de bază Windows", ["CoreMessagingRegistrar"] = "serviciu de bază Windows",
        ["ProfSvc"] = "serviciu de bază Windows", ["gpsvc"] = "serviciu de bază Windows", ["EventLog"] = "jurnalele Windows (audit)",
        ["BFE"] = "filtrarea rețelei folosită de NetGuard", ["mpssvc"] = "Paravanul de protecție Windows",
        ["WinDefend"] = "Microsoft Defender", ["WdNisSvc"] = "Microsoft Defender", ["Sense"] = "Microsoft Defender",
        ["SecurityHealthService"] = "Microsoft Defender", ["wscsvc"] = "Centrul de securitate Windows",
        [AgentServiceName] = "agentul NetGuard",
    };

    /// <summary>Motivul pentru care procesul e protejat, sau null.</summary>
    public static string? ProcessProtection(int pid, string? name) =>
        pid is 0 or 4 ? "nucleul Windows"
        : name is not null && CriticalProcesses.TryGetValue(name, out var why) ? why : null;

    /// <summary>Motivul pentru care serviciul e protejat, sau null.</summary>
    public static string? ServiceProtection(string? name) =>
        name is not null && CriticalServices.TryGetValue(name, out var why) ? why : null;

    /// <summary>Verifică o acțiune (ce se poate verifica fără stație); null dacă e validă, altfel motivul.</summary>
    public static string? Validate(TaskAction a)
    {
        switch (a.Kind)
        {
            case "process":
                if (!ProcessOps.Contains(a.Op)) return "Operație invalidă pentru proces";
                if (a.Pid is not > 0 || string.IsNullOrWhiteSpace(a.Name)) return "Procesul nu e identificat";
                if (a.Op == "priority" && !Priorities.Contains(a.Value ?? "")) return "Prioritate invalidă";
                if (ProcessProtection(a.Pid.Value, a.Name) is { } p) return $"{a.Name} nu poate fi oprit sau modificat ({p}).";
                return null;
            case "service":
                if (!ServiceOps.Contains(a.Op)) return "Operație invalidă pentru serviciu";
                if (string.IsNullOrWhiteSpace(a.Name) || a.Name.Length > 256 || a.Name.IndexOfAny(['\\', '/', '"']) >= 0) return "Nume de serviciu invalid";
                if (a.Op == "startup" && !StartModes.Contains(a.Value ?? "")) return "Tip de pornire invalid";
                if (a.Op != "start" && ServiceProtection(a.Name) is { } s) return $"Serviciul {a.Name} nu poate fi oprit sau modificat ({s}).";
                return null;
            case "session":
                if (!SessionOps.Contains(a.Op)) return "Operație invalidă pentru sesiune";
                if (a.SessionId is not > 0) return "Sesiunea 0 (servicii) nu poate fi închisă";
                if (a.Op == "message" && (string.IsNullOrWhiteSpace(a.Value) || a.Value.Length > 1000)) return "Mesajul trebuie să aibă între 1 și 1000 de caractere";
                return null;
            default:
                return "Tip de acțiune invalid";
        }
    }
}

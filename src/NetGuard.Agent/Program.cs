using Microsoft.Extensions.Configuration.EnvironmentVariables;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using NetGuard.Agent;
using NetGuard.Agent.Enforcement;
using NetGuard.Agent.Enforcement.Dns;
using NetGuard.Agent.Enforcement.Wfp;
using NetGuard.Agent.Monitoring;

// Pornit de Windows în locul unui program interzis (IFEO): mesajul de blocare, fără a porni serviciul
if (args.Length > 0 && args[0].Equals(LaunchBlocker.Switch, StringComparison.OrdinalIgnoreCase))
    return LaunchBlocker.RunBlocked(Environment.CommandLine);

// Consola Windows: diacriticele românești afișate corect (ț, ș, ă…)
try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { /* fără consolă (serviciu) */ }

// ─────────── Comenzi de administrare (rulate de installer / scripturi) ───────────
if (args.Contains("--cleanup", StringComparer.OrdinalIgnoreCase)) return Maintenance.Cleanup();
if (args.Contains("--wfp-list", StringComparer.OrdinalIgnoreCase)) return Maintenance.ListWfp();
if (args.Contains("--test-blockpage", StringComparer.OrdinalIgnoreCase))
    return await BlockPageSelfTest.RunAsync(Maintenance.DataDirectoryForCleanup());

// Pornire fără drepturi de administrator, cu date create anterior de un agent elevat / serviciu:
// directorul e protejat (doar SYSTEM și Administratori) – explicăm clar în loc să cădem
if (Maintenance.DataDirectoryProblem(args) is { } problem)
{
    Console.Error.WriteLine(problem);
    return 5;
}

var builder = Host.CreateApplicationBuilder(args);

// Configurarea scrisă de installer-ul MSI în HKLM\SOFTWARE\NetGuard\Agent (prioritate peste appsettings.json,
// sub variabilele de mediu și linia de comandă)
var registry = Maintenance.ReadRegistryConfig();
if (registry.Count > 0)
{
    var sources = builder.Configuration.Sources;
    // Ultima sursă de variabile de mediu (cea fără prefix); prima e DOTNET_*, încărcată înaintea appsettings.json
    var envIndex = sources.ToList().FindLastIndex(s => s is EnvironmentVariablesConfigurationSource);
    sources.Insert(envIndex < 0 ? sources.Count : envIndex, new MemoryConfigurationSource { InitialData = registry });
}

// Rulează ca serviciu Windows (sau în consolă pentru dezvoltare)
builder.Services.AddWindowsService(o => o.ServiceName = "NetGuardAgent");
builder.Logging.AddEventLog(o => o.SourceName = "NetGuardAgent");

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.Section));

builder.Services.AddSingleton<EventQueue>();
builder.Services.AddSingleton<ApplicationCatalog>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ApplicationCatalog>());
builder.Services.AddSingleton<ProcessCache>();
builder.Services.AddSingleton<LocalStore>();
builder.Services.AddSingleton<ServerClient>();
builder.Services.AddSingleton<WfpEngine>();
builder.Services.AddSingleton<WindowsFirewall>();
builder.Services.AddSingleton<HostsFile>();
builder.Services.AddSingleton<BrowserPolicies>();
builder.Services.AddSingleton<DnsFilter>();
builder.Services.AddSingleton<UpstreamDns>();
builder.Services.AddSingleton<LinkChecker>();
builder.Services.AddSingleton<UrlGuard>();
builder.Services.AddSingleton<ExtensionBridge>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ExtensionBridge>());
builder.Services.AddSingleton<DownloadGuard>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DownloadGuard>());
builder.Services.AddSingleton<BlockPageCa>();
builder.Services.AddSingleton<BlockPageServer>();
builder.Services.AddSingleton<DnsSinkhole>();
builder.Services.AddSingleton<CategoryStore>();
builder.Services.AddSingleton<LaunchBlocker>();
builder.Services.AddSingleton<AppRunGuard>();
builder.Services.AddSingleton<ExecFolderGuard>();
builder.Services.AddSingleton<SaferEventWatcher>();
builder.Services.AddSingleton<ProgramRemover>();
builder.Services.AddSingleton<TaskActions>();
builder.Services.AddSingleton<SystemSnapshot>();
builder.Services.AddSingleton<LiveView>();
builder.Services.AddSingleton<CommandRunner>();
builder.Services.AddSingleton<PolicyEnforcer>();
builder.Services.AddSingleton<ProcessMonitor>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ProcessMonitor>());

builder.Services.AddSingleton<DnsMonitor>();
builder.Services.AddSingleton<FlowTracker>();
builder.Services.AddSingleton<OfflineStore>();
builder.Services.AddHostedService<EtwSession>();
builder.Services.AddSingleton<ConnectionMonitor>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ConnectionMonitor>());
builder.Services.AddHostedService<AgentWorker>();

// Configurarea din registry conține token-ul de înrolare: doar SYSTEM și Administratorii o pot citi
Maintenance.HardenRegistry();

var host = builder.Build();
// O regulă NRPT rămasă după o oprire bruscă ar trimite DNS-ul spre un resolver oprit: o eliminăm la pornire
DnsSinkhole.CleanupStale(host.Services.GetRequiredService<ILogger<DnsSinkhole>>());
host.Run();
return 0;

namespace NetGuard.Agent
{
    internal static class Maintenance
    {
        private const string RegistryKey = @"SOFTWARE\NetGuard\Agent";

        /// <summary>Mesaj de eroare dacă directorul de date există, dar nu poate fi folosit de contul curent.</summary>
        public static string? DataDirectoryProblem(string[] args)
        {
            if (Elevation.IsAdministrator()) return null;
            var custom = Environment.GetEnvironmentVariable("NetGuard__DataDirectory")
                         ?? args.FirstOrDefault(a => a.StartsWith("--NetGuard:DataDirectory=", StringComparison.OrdinalIgnoreCase))?.Split('=', 2)[1];
            var dir = string.IsNullOrWhiteSpace(custom)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetGuard")
                : custom;
            if (!Directory.Exists(dir)) return null;
            try
            {
                var probe = Path.Combine(dir, ".write-test");
                File.WriteAllText(probe, "");
                File.Delete(probe);
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                return $"""
                        NetGuard Agent trebuie pornit ca Administrator.
                        Datele agentului din {dir} (identitate, politică, coadă offline) sunt protejate:
                        doar SYSTEM și Administratorii le pot accesa.

                        Deschide PowerShell cu clic dreapta → „Run as administrator” și rulează din nou comanda
                        (sau: scripts\start-agent.ps1).
                        """;
            }
            catch { return null; }
        }

        public static void HardenRegistry()
        {
            if (!Elevation.IsAdministrator()) return;
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(RegistryKey, writable: true);
                if (key is null) return;
                var sec = new System.Security.AccessControl.RegistrySecurity();
                sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.LocalSystemSid, System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
                    sec.AddAccessRule(new System.Security.AccessControl.RegistryAccessRule(
                        new System.Security.Principal.SecurityIdentifier(sid, null),
                        System.Security.AccessControl.RegistryRights.FullControl,
                        System.Security.AccessControl.InheritanceFlags.ContainerInherit,
                        System.Security.AccessControl.PropagationFlags.None,
                        System.Security.AccessControl.AccessControlType.Allow));
                key.SetAccessControl(sec);
            }
            catch { /* best effort */ }
        }

        public static Dictionary<string, string?> ReadRegistryConfig()
        {
            var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(RegistryKey);
                if (key is null) return result;
                foreach (var name in key.GetValueNames())
                    if (key.GetValue(name) is { } v && v.ToString() is { Length: > 0 } s)
                        result[$"{AgentOptions.Section}:{name}"] = s;
            }
            catch { /* fără drepturi de citire: rămânem pe appsettings */ }
            return result;
        }

        /// <summary>
        /// Elimină tot ce a aplicat agentul pe stație: filtrele WFP (persistente), regulile Windows Firewall,
        /// secțiunea din hosts, regula NRPT a filtrului DNS și politicile de browser. Rulat la dezinstalare.
        /// </summary>
        public static int Cleanup()
        {
            if (!Elevation.IsAdministrator())
            {
                Console.Error.WriteLine("--cleanup necesită drepturi de administrator (sau SYSTEM).");
                return 5;
            }
            var failures = 0;
            void Step(string name, Action action)
            {
                try { action(); Console.WriteLine($"OK   {name}"); }
                catch (Exception ex) { failures++; Console.WriteLine($"FAIL {name}: {ex.Message}"); }
            }
            Step("Filtre WFP NetGuard", () => new WfpEngine(NullLogger<WfpEngine>.Instance).RemoveAll());
            Step("Reguli Windows Firewall NetGuard", () => new WindowsFirewall(NullLogger<WindowsFirewall>.Instance).RemoveAll());
            Step("Secțiunea NetGuard din hosts", () => new HostsFile(NullLogger<HostsFile>.Instance).Apply([]));
            Step("Regula NRPT a filtrului DNS", () => DnsSinkhole.RemoveNrpt());
            Step("Politici DNS-over-HTTPS și certificate din browsere", BrowserPolicies.Remove);
            Step("Blocările de pornire a programelor (IFEO)", () => new LaunchBlocker(NullLogger<LaunchBlocker>.Instance).RemoveAll());
            Step("Dosarele cu execuție interzisă (Software Restriction Policies)", () => new SaferPolicy(NullLogger.Instance).RemoveAll());
            Step("CA-ul local al paginii de blocare", () => BlockPageCa.Remove(DataDirectoryForCleanup()));
            return failures == 0 ? 0 : 1;
        }

        /// <summary>Directorul de date: din registry (instalare MSI) sau implicit %ProgramData%\NetGuard.</summary>
        public static string DataDirectoryForCleanup()
        {
            var configured = ReadRegistryConfig().GetValueOrDefault($"{AgentOptions.Section}:DataDirectory");
            return new AgentOptions { DataDirectory = configured ?? "" }.ResolvedDataDirectory;
        }

        public static int ListWfp()
        {
            try
            {
                foreach (var f in new WfpEngine(NullLogger<WfpEngine>.Instance).ListFilters()) Console.WriteLine(f);
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
        }
    }
}

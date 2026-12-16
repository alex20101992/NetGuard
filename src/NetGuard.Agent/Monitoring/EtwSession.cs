using System.Security.Principal;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace NetGuard.Agent.Monitoring;

public static class Elevation
{
    public static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}

/// <summary>
/// Sesiune ETW unică (real-time) pentru:
///  • Microsoft-Windows-DNS-Client  → interogări DNS (DnsMonitor)
///  • Microsoft-Windows-Kernel-Network → conectări, acceptări, deconectări, octeți TCP/UDP (FlowTracker)
/// Necesită drepturi de administrator; fără ele agentul rămâne pe polling (IP Helper).
/// </summary>
public sealed class EtwSession(DnsMonitor dns, FlowTracker flows, ILogger<EtwSession> log) : BackgroundService
{
    private const string SessionName = "NetGuard-ETW";
    public const string DnsProvider = "Microsoft-Windows-DNS-Client";
    public const string NetworkProvider = "Microsoft-Windows-Kernel-Network";

    public static volatile bool IsRunning;

    protected override Task ExecuteAsync(CancellationToken ct)
    {
        if (!Elevation.IsAdministrator())
        {
            log.LogWarning("ETW (DNS + rețea kernel) necesită drepturi de administrator – rămân pe polling. " +
                           "Rulează agentul ca serviciu (LocalSystem) pentru captură completă.");
            return Task.CompletedTask;
        }

        return Task.Factory.StartNew(() =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    using var session = new TraceEventSession(SessionName) { StopOnDispose = true };
                    using var reg = ct.Register(() => session.Dispose());
                    session.EnableProvider(DnsProvider, TraceEventLevel.Informational);
                    session.EnableProvider(NetworkProvider, TraceEventLevel.Informational);
                    session.Source.Dynamic.All += Dispatch;
                    IsRunning = true;
                    log.LogInformation("Captura ETW a pornit (DNS + rețea kernel)");
                    session.Source.Process();
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    log.LogError(ex, "Sesiunea ETW a eșuat; repornesc în 10s");
                }
                IsRunning = false;
                if (!ct.IsCancellationRequested) ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(10));
            }
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    private void Dispatch(TraceEvent data)
    {
        try
        {
            if (data.ProviderName == NetworkProvider) flows.HandleEtw(data);
            else if (data.ProviderName == DnsProvider) dns.Handle(data);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "Eveniment ETW ignorat");
        }
    }
}

using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Monitoring;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// „NetGuard.Agent.exe --test-blockpage” (ca Administrator, cu agentul oprit): pornește pagina de blocare pentru
/// un nume de test, se conectează prin HTTP și HTTPS exact ca un browser (certificat verificat cu rădăcinile Windows)
/// și afișează rezultatul. La final oprește serverul și elimină legăturile/certificatele temporare.
/// </summary>
public static class BlockPageSelfTest
{
    private const string TestHost = "netguard-blockpage-test.com";

    public static async Task<int> RunAsync(string dataDirectory)
    {
        if (!Elevation.IsAdministrator())
        {
            Console.Error.WriteLine("--test-blockpage necesită drepturi de administrator.");
            return 5;
        }
        var failures = 0;
        void Report(string name, bool ok, string detail = "")
        {
            if (!ok) failures++;
            Console.WriteLine($"{(ok ? "OK  " : "FAIL")} {name}{(detail.Length > 0 ? " – " + detail : "")}");
        }

        using var loggerFactory = LoggerFactory.Create(b => b.AddSimpleConsole(o => o.SingleLine = true).SetMinimumLevel(LogLevel.Information));
        var opt = Options.Create(new AgentOptions { DataDirectory = dataDirectory, ServerUrl = "http://127.0.0.1:9", AllowInsecureHttp = true });
        var filter = new DnsFilter();
        filter.Update([TestHost], []);
        var ca = new BlockPageCa(opt, loggerFactory.CreateLogger<BlockPageCa>());
        using var client = new ServerClient(opt, NullLogger<ServerClient>.Instance);
        var page = new BlockPageServer(filter, ca, client, new UpstreamDns(opt, NullLogger<UpstreamDns>.Instance), opt, loggerFactory.CreateLogger<BlockPageServer>());
        try
        {
            var policy = new AgentPolicy
            {
                Rules = [new PolicyRuleDto { Id = 1, Type = RuleType.BlockDomain, Value = TestHost, Description = "Test NetGuard" }],
                BlockPage = new BlockPageTemplate()
            };
            var err = page.Apply(policy);
            Report("server pagina de blocare pornit", page.Active, err ?? "");
            Report("HTTPS disponibil", page.HttpsEnabled, page.HttpsEnabled ? (page.HttpSysMode ? "prin http.sys (port 443 partajat)" : "socket propriu pe 443") : err ?? "");
            if (!page.Active) return 1;
            page.PrepareHost(TestHost, "domeniu: " + TestHost);

            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                ConnectCallback = async (ctx, ct) =>
                {
                    var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    await s.ConnectAsync(new IPEndPoint(page.Address, ctx.DnsEndPoint.Port), ct);
                    return new NetworkStream(s, true);
                }
                // fără callback de validare: certificatul e verificat de Windows, ca într-un browser
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };

            foreach (var scheme in new[] { "http", "https" })
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, $"{scheme}://{TestHost}/");
                    req.Headers.Add("Sec-Fetch-Mode", "navigate");
                    using var res = await http.SendAsync(req);
                    var body = await res.Content.ReadAsStringAsync();
                    Report($"{scheme.ToUpperInvariant()}: pagina de blocare afișată", (int)res.StatusCode == 403 && body.Contains(TestHost) && body.Contains("<h1>"),
                        $"cod {(int)res.StatusCode}");
                }
                catch (Exception ex)
                {
                    Report($"{scheme.ToUpperInvariant()}: pagina de blocare afișată", false, (ex.InnerException ?? ex).Message);
                }
            }
        }
        finally
        {
            page.Stop();
        }
        Console.WriteLine(failures == 0
            ? "\nPagina de blocare funcționează pe HTTP și HTTPS. CA-ul local rămâne instalat (îl folosește agentul)."
            : $"\n{failures} verificări au eșuat.");
        return failures == 0 ? 0 : 1;
    }
}

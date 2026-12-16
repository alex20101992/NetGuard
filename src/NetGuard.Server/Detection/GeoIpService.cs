using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using MaxMind.Db;

namespace NetGuard.Server.Detection;

public sealed record GeoStatus(bool Enabled, string Source, DateTime? UpdatedAt, string? Error, string Attribution, bool AsnEnabled);

/// <summary>
/// Țara și organizația (ASN: Google, Microsoft, Amazon…) fiecărei adrese IP publice, din baze MMDB locale:
///  • implicit DB-IP „IP to Country Lite” (CC BY 4.0, fără cont), descărcată lunar de server;
///  • sau o bază proprie, ex. MaxMind GeoLite2-Country (NetGuard:GeoIp:DatabasePath).
/// Interogările se fac local – nicio adresă IP nu pleacă spre un serviciu extern.
/// </summary>
public sealed class GeoIpService(IHttpClientFactory http, IConfiguration config, IWebHostEnvironment env,
    ILogger<GeoIpService> log) : BackgroundService
{
    public const string DbIpAttribution = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0";

    private volatile Reader? _reader;
    private readonly ConcurrentDictionary<IPAddress, string?> _cache = new();
    private readonly ConcurrentDictionary<string, IReadOnlyList<string>> _ranges = new();
    private DateTime? _updatedAt;
    private string? _error;

    /// <summary>Se declanșează când baza a fost (re)încărcată – politicile cu reguli pe țară trebuie republicate.</summary>
    public event Func<Task>? Updated;

    private string Dir => Path.Combine(env.ContentRootPath, "geoip");
    private string DefaultFile => Path.Combine(Dir, "dbip-country-lite.mmdb");
    private string? CustomPath => config["NetGuard:GeoIp:DatabasePath"] is { Length: > 0 } p ? p : null;
    public bool Enabled => config.GetValue("NetGuard:GeoIp:Enabled", true);

    public GeoStatus Status() => new(Enabled && _reader is not null,
        CustomPath is not null ? Path.GetFileName(CustomPath) : "DB-IP IP to Country Lite",
        _updatedAt, _error, CustomPath is not null ? "" : DbIpAttribution, _asnReader is not null);

    /// <summary>Codul ISO al țării (ex. "RO") sau null pentru adrese private / necunoscute.</summary>
    public string? Lookup(IPAddress ip)
    {
        var reader = _reader;
        if (reader is null) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (!ThreatIntelService.IsPublic(ip)) return null;
        if (_cache.Count > 200_000) _cache.Clear();
        return _cache.GetOrAdd(ip, a =>
        {
            try { return reader.Find<GeoRecord>(a)?.Country?.IsoCode; }
            catch { return null; }
        });
    }

    public string? Lookup(string ip) => IPAddress.TryParse(ip, out var a) ? Lookup(a) : null;

    /// <summary>
    /// Toate intervalele de adrese ale unei țări (IPv4 + IPv6), comasate în intervale contigue "start-end"
    /// sau CIDR. Calculate o singură dată per țară (o parcurgere a bazei) și păstrate în memorie.
    /// </summary>
    public IReadOnlyList<string> GetRanges(string isoCode)
    {
        var reader = _reader;
        if (reader is null) return [];
        return _ranges.GetOrAdd(isoCode.ToUpperInvariant(), code =>
        {
            var v4 = new List<(BigInteger Start, BigInteger End)>();
            var v6 = new List<(BigInteger Start, BigInteger End)>();
            foreach (var node in reader.FindAll<GeoRecord>())
            {
                if (node.Data?.Country?.IsoCode != code) continue;
                var start = node.Start;
                var prefix = node.PrefixLength;
                if (IsIPv4Alias(start)) continue;
                if (start.IsIPv4MappedToIPv6) { start = start.MapToIPv4(); prefix -= 96; }
                var bits = start.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                if (prefix < 0 || prefix > bits) continue;
                var s = new BigInteger(start.GetAddressBytes(), isUnsigned: true, isBigEndian: true);
                var e = s + (BigInteger.One << (bits - prefix)) - 1;
                (bits == 32 ? v4 : v6).Add((s, e));
            }
            var result = Merge(v4, 32).Concat(Merge(v6, 128)).ToList();
            log.LogInformation("GeoIP: {Code} are {Count} intervale de adrese", code, result.Count);
            return result;
        });
    }

    /// <summary>
    /// Baza MMDB „oglindește” spațiul IPv4 în intervale IPv6 de tranziție (Teredo 2001:0::/32, 6to4 2002::/16);
    /// ele nu sunt rețele reale ale țării, deci le ignorăm.
    /// </summary>
    private static bool IsIPv4Alias(IPAddress a)
    {
        if (a.AddressFamily != AddressFamily.InterNetworkV6 || a.IsIPv4MappedToIPv6) return false;
        var b = a.GetAddressBytes();
        return (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0) || (b[0] == 0x20 && b[1] == 0x02);
    }

    private static IEnumerable<string> Merge(List<(BigInteger Start, BigInteger End)> list, int bits)
    {
        if (list.Count == 0) yield break;
        list.Sort((a, b) => a.Start.CompareTo(b.Start));
        var (cs, ce) = list[0];
        foreach (var (s, e) in list.Skip(1))
        {
            if (s <= ce + 1) { if (e > ce) ce = e; continue; }
            yield return Format(cs, ce, bits);
            (cs, ce) = (s, e);
        }
        yield return Format(cs, ce, bits);
    }

    private static string Format(BigInteger s, BigInteger e, int bits) =>
        s == e ? ToIp(s, bits).ToString() : $"{ToIp(s, bits)}-{ToIp(e, bits)}";

    private static IPAddress ToIp(BigInteger v, int bits)
    {
        var len = bits / 8;
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        var bytes = new byte[len];
        Array.Copy(raw, 0, bytes, len - raw.Length, raw.Length);
        return new IPAddress(bytes);
    }

    // ───────────── Organizația (ASN) care deține adresa ─────────────

    private volatile Reader? _asnReader;
    private readonly ConcurrentDictionary<IPAddress, AsnInfo?> _asnCache = new();
    private string AsnFile => Path.Combine(Dir, "dbip-asn-lite.mmdb");
    private string? CustomAsnPath => config["NetGuard:GeoIp:AsnDatabasePath"] is { Length: > 0 } p ? p : null;
    public bool AsnEnabled => _asnReader is not null;

    /// <summary>Sistemul autonom și organizația care deține adresa (ex. AS15169 „Google LLC”), sau null.</summary>
    public AsnInfo? LookupAsn(string ip)
    {
        var reader = _asnReader;
        if (reader is null || !IPAddress.TryParse(ip, out var a)) return null;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (!ThreatIntelService.IsPublic(a)) return null;
        if (_asnCache.Count > 200_000) _asnCache.Clear();
        return _asnCache.GetOrAdd(a, x =>
        {
            try
            {
                var rec = reader.Find<AsnRecord>(x);
                return rec?.Number is { } n ? new AsnInfo(n, rec.Organization ?? $"AS{n}") : null;
            }
            catch { return null; }
        });
    }

    // ───────────── Încărcare și actualizare lunară ─────────────

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!Enabled) return;
        Directory.CreateDirectory(Dir);
        Load();
        while (!ct.IsCancellationRequested)
        {
            if (config.GetValue("NetGuard:GeoIp:AutoDownload", true))
            {
                if (CustomPath is null && Age(DefaultFile) > TimeSpan.FromDays(32)) await DownloadAsync(ct);
                else if (CustomAsnPath is null && Age(AsnFile) > TimeSpan.FromDays(32)) await DownloadAsync(ct);
            }
            await Task.Delay(TimeSpan.FromHours(24), ct);
        }
    }

    private static TimeSpan Age(string f) => File.Exists(f) ? DateTime.UtcNow - File.GetLastWriteTimeUtc(f) : TimeSpan.MaxValue;

    /// <summary>Descarcă bazele DB-IP Lite (țară + ASN) ale lunii curente (sau ale lunii trecute).</summary>
    public async Task<string?> DownloadAsync(CancellationToken ct)
    {
        var errors = new List<string>();
        if (CustomPath is null && await DownloadOneAsync("country", DefaultFile, ct) is { } e1) errors.Add(e1);
        if (CustomAsnPath is null && await DownloadOneAsync("asn", AsnFile, ct) is { } e2) errors.Add(e2);
        Load();
        if (Updated is not null) await Updated.Invoke();
        return errors.Count == 0 ? null : string.Join("; ", errors);
    }

    private async Task<string?> DownloadOneAsync(string kind, string target, CancellationToken ct)
    {
        var client = http.CreateClient("threatintel");
        var now = DateTime.UtcNow;
        string? error = null;
        foreach (var month in new[] { now, now.AddMonths(-1) })
        {
            var url = $"https://download.db-ip.com/free/dbip-{kind}-lite-{month:yyyy-MM}.mmdb.gz";
            try
            {
                using var res = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                if (!res.IsSuccessStatusCode) { error = $"{url}: HTTP {(int)res.StatusCode}"; continue; }
                var tmp = target + ".tmp";
                await using (var gz = new GZipStream(await res.Content.ReadAsStreamAsync(ct), CompressionMode.Decompress))
                await using (var file = File.Create(tmp))
                    await gz.CopyToAsync(file, ct);
                // Validăm fișierul înainte să înlocuim baza curentă
                using (var test = new Reader(tmp)) _ = test.Metadata.DatabaseType;
                File.Move(tmp, target, overwrite: true);
                log.LogInformation("GeoIP: baza DB-IP {Kind} {Month:yyyy-MM} descărcată", kind, month);
                return null;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                error = ex.Message;
                log.LogWarning("GeoIP: descărcarea {Url} a eșuat: {Message}", url, ex.Message);
            }
        }
        return error ?? $"Baza {kind} nu a putut fi descărcată";
    }

    private void Load()
    {
        var path = CustomPath ?? DefaultFile;
        if (!File.Exists(path))
            _error = CustomPath is null ? "Baza GeoIP nu a fost încă descărcată" : $"Fișierul {path} nu există";
        else
        {
            try
            {
                var reader = new Reader(path, FileAccessMode.Memory);
                var old = _reader;
                _reader = reader;
                _cache.Clear();
                _ranges.Clear();
                _updatedAt = File.GetLastWriteTimeUtc(path);
                _error = null;
                old?.Dispose();
                log.LogInformation("GeoIP încărcat: {Type} ({Date:yyyy-MM-dd})", reader.Metadata.DatabaseType, reader.Metadata.BuildDate);
            }
            catch (Exception ex)
            {
                _error = ex.Message;
                log.LogError(ex, "GeoIP: baza {Path} nu a putut fi încărcată", path);
            }
        }

        var asnPath = CustomAsnPath ?? AsnFile;
        if (!File.Exists(asnPath)) return;
        try
        {
            var asn = new Reader(asnPath, FileAccessMode.Memory);
            var old = _asnReader;
            _asnReader = asn;
            _asnCache.Clear();
            old?.Dispose();
            log.LogInformation("Baza ASN încărcată: {Type} ({Date:yyyy-MM-dd})", asn.Metadata.DatabaseType, asn.Metadata.BuildDate);
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Baza ASN {Path} nu a putut fi încărcată", asnPath);
        }
    }

    public sealed record AsnInfo(long Number, string Organization);

    public sealed class AsnRecord
    {
        [Constructor]
        public AsnRecord([MapKey("autonomous_system_number")] long? number,
                         [MapKey("autonomous_system_organization")] string? organization)
        {
            Number = number;
            Organization = organization;
        }
        public long? Number { get; }
        public string? Organization { get; }
    }

    public sealed class GeoRecord
    {
        [Constructor]
        public GeoRecord([MapKey("country")] GeoCountry? country) => Country = country;
        public GeoCountry? Country { get; }
    }

    public sealed class GeoCountry
    {
        [Constructor]
        public GeoCountry([MapKey("iso_code")] string? isoCode) => IsoCode = isoCode;
        public string? IsoCode { get; }
    }
}

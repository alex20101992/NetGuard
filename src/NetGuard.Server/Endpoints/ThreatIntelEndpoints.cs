using System.Collections.Concurrent;
using System.Net;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;

namespace NetGuard.Server.Endpoints;

/// <summary>
/// Detaliile surselor threat intel: ce IP-uri/rețele conțin, în ce țări sunt, cui aparțin (ASN/organizație, din baza
/// GeoIP locală), detaliile publicate de sursă (familia de malware, dosarul Spamhaus) și ce adrese au fost contactate
/// de stațiile din rețea.
/// </summary>
public static class ThreatIntelEndpoints
{
    private sealed record Enriched(string Value, bool IsNetwork, long Size, string? Country, long? Asn, string? Org, ThreatEntryInfo? Info);

    private static readonly ConcurrentDictionary<string, (DateTime? Version, bool Geo, List<Enriched> Items)> Cache = new();

    private static List<Enriched> Enrich(ThreatIntelService ti, GeoIpService geo, ThreatFeed feed)
    {
        var version = ti.UpdatedAt(feed);
        if (Cache.TryGetValue(feed.Slug, out var c) && c.Version == version && c.Geo == geo.AsnEnabled) return c.Items;
        var items = ti.Entries(feed).Select(e =>
        {
            var address = e.IsNetwork ? e.Value.Split('/')[0] : e.Value;
            var size = 1L;
            if (e.IsNetwork && int.TryParse(e.Value.Split('/')[1], out var prefix))
                size = IPAddress.TryParse(address, out var a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                    ? 1L << (32 - prefix) : 0;
            var asn = geo.LookupAsn(address);
            return new Enriched(e.Value, e.IsNetwork, size, geo.Lookup(address), asn?.Number, asn?.Organization, e.Info);
        }).ToList();
        Cache[feed.Slug] = (version, geo.AsnEnabled, items);
        return items;
    }

    public static void MapThreatIntelEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api/threatintel").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/feeds", (ThreatIntelService ti, GeoIpService geo) =>
        {
            var status = ti.Status().ToDictionary(s => s.Name);
            return ThreatIntelService.DefaultFeeds.Select(f =>
            {
                var items = Enrich(ti, geo, f);
                var st = status[f.Name];
                return new
                {
                    slug = f.Slug, f.Name, f.Category, f.Description, f.Homepage, f.Terms, f.Frequency, url = f.Url, f.DetailsUrl, f.Block,
                    entries = items.Count, ips = items.Count(i => !i.IsNetwork), networks = items.Count(i => i.IsNetwork),
                    addresses = items.Sum(i => i.Size), st.UpdatedAt, st.Error,
                    topCountries = items.Where(i => i.Country is not null).GroupBy(i => i.Country!)
                        .Select(g => new { country = g.Key, entries = g.Count(), addresses = g.Sum(i => i.Size) })
                        .OrderByDescending(x => x.entries).Take(12),
                    topOrgs = items.Where(i => i.Org is not null).GroupBy(i => (i.Asn, i.Org))
                        .Select(g => new { asn = g.Key.Asn, org = g.Key.Org, entries = g.Count(), addresses = g.Sum(i => i.Size) })
                        .OrderByDescending(x => x.entries).Take(12),
                    malware = items.Where(i => i.Info?.Malware is not null).GroupBy(i => i.Info!.Malware!)
                        .Select(g => new { name = g.Key, entries = g.Count() }).OrderByDescending(x => x.entries)
                };
            });
        });

        api.MapGet("/feeds/{slug}/entries", (string slug, ThreatIntelService ti, GeoIpService geo,
            string? q, string? country, long? asn, int? skip, int? take) =>
        {
            if (ThreatIntelService.FeedBySlug(slug) is not { } feed) return Results.NotFound();
            IEnumerable<Enriched> items = Enrich(ti, geo, feed);
            if (!string.IsNullOrWhiteSpace(country)) items = items.Where(i => i.Country == country.ToUpperInvariant());
            if (asn is not null) items = items.Where(i => i.Asn == asn);
            if (!string.IsNullOrWhiteSpace(q))
            {
                var t = q.Trim();
                items = items.Where(i => i.Value.Contains(t, StringComparison.OrdinalIgnoreCase)
                    || (i.Org?.Contains(t, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (i.Info?.Malware?.Contains(t, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (i.Info?.SblId?.Contains(t, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (i.Info?.Hostname?.Contains(t, StringComparison.OrdinalIgnoreCase) ?? false));
            }
            var list = items.OrderByDescending(i => i.Size).ThenBy(i => i.Value, StringComparer.Ordinal).ToList();
            return Results.Ok(new
            {
                matches = list.Count,
                items = list.Skip(Math.Max(0, skip ?? 0)).Take(Math.Clamp(take ?? 100, 1, 500)).Select(i => new
                {
                    value = i.Value, isNetwork = i.IsNetwork, size = i.Size, country = i.Country, asn = i.Asn, org = i.Org,
                    malware = i.Info?.Malware, port = i.Info?.Port, status = i.Info?.Status, hostname = i.Info?.Hostname,
                    firstSeen = i.Info?.FirstSeen, lastOnline = i.Info?.LastOnline, sblId = i.Info?.SblId, rir = i.Info?.Rir
                })
            });
        });

        // Adresele din liste contactate de stațiile din rețea (sau care au contactat stațiile)
        api.MapGet("/contacts", async (NetGuardDb db, ThreatIntelService ti, GeoIpService geo, int? days) =>
        {
            var since = DateTime.UtcNow.AddDays(-Math.Clamp(days ?? 30, 1, 365));
            var remotes = await db.Connections.AsNoTracking().Where(c => c.Timestamp >= since)
                .Select(c => c.RemoteAddress).Distinct().Take(200_000).ToListAsync();
            var hits = remotes.Select(r => (r, m: IPAddress.TryParse(r, out var a) ? ti.Match(a) : null))
                .Where(x => x.m is not null).ToDictionary(x => x.r, x => x.m!);
            if (hits.Count == 0) return Results.Ok(Array.Empty<object>());
            var ips = hits.Keys.ToList();
            var conns = await db.Connections.AsNoTracking().Where(c => c.Timestamp >= since && ips.Contains(c.RemoteAddress))
                .Select(c => new { c.RemoteAddress, c.AgentId, c.Timestamp, c.ProcessName, c.Direction, c.RemotePort }).ToListAsync();
            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            return Results.Ok(conns.GroupBy(c => c.RemoteAddress).Select(g =>
            {
                var asnInfo = geo.LookupAsn(g.Key);
                return new
                {
                    ip = g.Key, feed = hits[g.Key].Feed, category = hits[g.Key].Category, country = geo.Lookup(g.Key),
                    asn = asnInfo?.Number, org = asnInfo?.Organization, connections = g.Count(), lastSeen = g.Max(c => c.Timestamp),
                    stations = g.Select(c => hosts.GetValueOrDefault(c.AgentId, "?")).Distinct().Order().ToList(),
                    processes = g.Select(c => c.ProcessName).Where(p => p.Length > 0).Distinct().Take(5).ToList(),
                    ports = g.Select(c => c.RemotePort).Distinct().Take(5).ToList(),
                    inbound = g.Any(c => c.Direction == NetGuard.Shared.TrafficDirection.Inbound)
                };
            }).OrderByDescending(x => x.lastSeen));
        });

        api.MapGet("/lookup", (ThreatIntelService ti, GeoIpService geo, string? ip) =>
        {
            if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip.Trim(), out var a)) return Results.BadRequest("Adresă IP invalidă");
            var value = a.ToString();
            var feeds = ThreatIntelService.DefaultFeeds.Select(f =>
            {
                var entry = ti.Entries(f).FirstOrDefault(e => e.IsNetwork ? IPNetwork.Parse(e.Value).Contains(a) : e.Value == value);
                return entry.Value is null ? null : new
                {
                    feed = f.Name, slug = f.Slug, category = f.Category, block = f.Block, entry = entry.Value,
                    malware = entry.Info?.Malware, sblId = entry.Info?.SblId, status = entry.Info?.Status
                };
            }).Where(x => x is not null).ToList();
            var asnInfo = geo.LookupAsn(value);
            return Results.Ok(new { ip = value, country = geo.Lookup(value), asn = asnInfo?.Number, org = asnInfo?.Organization, feeds });
        });
    }
}

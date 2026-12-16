using Microsoft.AspNetCore.SignalR;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

/// <summary>Șablonul paginii de blocare: citire, salvare (Admin) și previzualizare.</summary>
public static class BlockPageEndpoints
{
    public static void MapBlockPageEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api/blockpage").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("", async (SettingsStore settings) => await settings.GetBlockPageAsync());

        api.MapPut("", async (BlockPageTemplate req, SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var t = Normalize(req);
            if (BlockPage.Validate(t) is { } error) return Results.BadRequest(error);
            await settings.SetBlockPageAsync(t);
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("blockpage.update",
                $"Pagina de blocare {(t.Enabled ? "activă" : "dezactivată")}: „{t.Title}”" +
                (t.AllowUnblockRequest ? ", cereri de deblocare permise" : "") +
                (t.LogoDataUri is null ? "" : ", cu logo"));
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok(t);
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        // Previzualizare pentru un șablon (salvat sau în curs de editare); afișată în dashboard într-un iframe izolat
        api.MapPost("/preview", (BlockPageTemplate req) =>
        {
            var t = Normalize(req);
            if (BlockPage.Validate(t) is { } error) return Results.BadRequest(error);
            var now = DateTimeOffset.Now;
            var html = BlockPage.Render(t, new BlockPageContext
            {
                Domain = "facebook.com",
                Reason = "Categoria: Rețele sociale",
                Hostname = "PC-CONTABILITATE-01",
                Time = now,
                Reference = BlockPage.Reference("facebook.com", "PC-CONTABILITATE-01", now),
                RequestToken = "preview"
            });
            return Results.Content(html, "text/html; charset=utf-8");
        });
    }

    private static BlockPageTemplate Normalize(BlockPageTemplate t) => t with
    {
        Title = t.Title?.Trim() ?? "",
        Message = t.Message?.Trim() ?? "",
        SecondaryMessage = Empty(t.SecondaryMessage),
        Organization = Empty(t.Organization),
        ContactEmail = Empty(t.ContactEmail),
        ContactPhone = Empty(t.ContactPhone),
        LogoDataUri = Empty(t.LogoDataUri),
        Footer = Empty(t.Footer),
        AccentColor = t.AccentColor?.Trim() ?? "#2563eb"
    };

    private static string? Empty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}

# NetGuard Server (API + dashboard) – imagine Linux pentru Docker / docker compose.
# Agentul rulează pe stațiile Windows și se construiește separat (vezi docs/INSTALL-AGENT.md).

# ── 1. Dashboard (React + Vite) ───────────────────────────────────────────────
FROM node:22-alpine AS web
WORKDIR /src/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
# vite.config.ts scrie în ../src/NetGuard.Server/wwwroot
RUN npm run build

# ── 2. Server (.NET 10) ───────────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/NetGuard.Shared/NetGuard.Shared.csproj src/NetGuard.Shared/
COPY src/NetGuard.Server/NetGuard.Server.csproj src/NetGuard.Server/
RUN dotnet restore src/NetGuard.Server/NetGuard.Server.csproj
COPY src/NetGuard.Shared/ src/NetGuard.Shared/
COPY src/NetGuard.Server/ src/NetGuard.Server/
COPY --from=web /src/src/NetGuard.Server/wwwroot/ src/NetGuard.Server/wwwroot/
RUN dotnet publish src/NetGuard.Server/NetGuard.Server.csproj -c Release -o /app --no-restore /p:UseAppHost=false

# ── 3. Rulare ─────────────────────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app ./
# Datele persistente (montate ca volume în docker-compose.yml):
#   keys/        – CA internă, certificatul HTTPS, cheia de semnare a politicilor, cheile Data Protection
#   geoip/       – bazele GeoIP descărcate automat
#   categories/  – listele de categorii de site-uri (cache)
#   threatintel/ – listele de threat intelligence (cache)
# libgssapi: cerută de driverul PostgreSQL (Npgsql) la încărcare
RUN apt-get update && apt-get install -y --no-install-recommends libgssapi-krb5-2 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p keys geoip categories threatintel && chown -R app:app keys geoip categories threatintel
USER app
# „Urls” (nu doar ASPNETCORE_URLS): appsettings.json are o valoare implicită pentru dezvoltare care altfel ar avea prioritate
ENV ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_RUNNING_IN_CONTAINER=true \
    Urls=https://0.0.0.0:8443 \
    NetGuard__Tls__AgentUrl=https://0.0.0.0:5443
EXPOSE 8443 5443
ENTRYPOINT ["dotnet", "NetGuard.Server.dll"]

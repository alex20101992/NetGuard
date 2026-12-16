#!/usr/bin/env bash
# NetGuard – configurare și pornire a serverului cu Docker (Linux / macOS).
#
#   ./setup.sh                 IP-ul detectat automat
#   ./setup.sh 192.168.1.10    IP-ul dat explicit
#   ./setup.sh --force         regenerează .env (ATENȚIE: parole noi – doar pentru o instalare nouă)
#
# Creează .env cu parole aleatoare (dacă nu există), construiește imaginea, pornește serverul și PostgreSQL,
# apoi afișează adresa dashboard-ului și comanda de instalare a agenților.
set -euo pipefail
cd "$(dirname "$0")"

FORCE=0; IP=""
for a in "$@"; do
  case "$a" in
    --force) FORCE=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) IP="$a" ;;
  esac
done

command -v docker >/dev/null || { echo "Docker nu e instalat: https://docs.docker.com/engine/install/"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Lipsește „docker compose” (Docker Compose v2)."; exit 1; }
command -v curl >/dev/null || { echo "Instalează curl (ex. sudo apt install curl)."; exit 1; }

detect_ip() {
  local ip=""
  if command -v ip >/dev/null; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
  fi
  if [ -z "$ip" ] && hostname -I >/dev/null 2>&1; then ip=$(hostname -I | awk '{print $1}'); fi
  if [ -z "$ip" ] && command -v ipconfig >/dev/null; then ip=$(ipconfig getifaddr en0 2>/dev/null || true); fi
  echo "$ip"
}
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }

if [ ! -f .env ] || [ "$FORCE" = 1 ]; then
  [ -z "$IP" ] && IP=$(detect_ip)
  if [ -z "$IP" ]; then read -rp "IP-ul acestui calculator în rețeaua locală: " IP; fi
  ADMIN_PASSWORD=$(rand 20)
  TZ_NAME=$(cat /etc/timezone 2>/dev/null || timedatectl show -p Timezone --value 2>/dev/null || echo UTC)
  cat > .env <<ENV
SERVER_IP=$IP
SERVER_NAME=$(hostname 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo netguard)
ADMIN_PASSWORD=$ADMIN_PASSWORD
ENROLLMENT_TOKEN=$(rand 40)
POSTGRES_PASSWORD=$(rand 32)
DASHBOARD_PORT=8443
AGENT_PORT=5443
RETENTION_DAYS=30
TZ=$TZ_NAME
REQUIRE_AGENT_CERTIFICATE=false
GEOIP_ENABLED=true
CATEGORIES_ENABLED=true
THREATINTEL_ENABLED=true
ENV
  chmod 600 .env
  echo "Am creat .env (IP: $IP). Parola admin: $ADMIN_PASSWORD   <- noteaz-o, apoi schimb-o din dashboard."
elif [ -n "$IP" ]; then
  sed -i.bak "s/^SERVER_IP=.*/SERVER_IP=$IP/" .env && rm -f .env.bak
  echo "SERVER_IP actualizat în .env: $IP"
fi

set -a; . ./.env; set +a
DASH=${DASHBOARD_PORT:-8443}; AGENT=${AGENT_PORT:-5443}

echo "Construiesc și pornesc NetGuard (prima dată durează câteva minute)…"
docker compose up -d --build

echo -n "Aștept serverul"
for i in $(seq 1 90); do
  if curl -fsk "https://127.0.0.1:$DASH/api/health" >/dev/null 2>&1; then echo " – gata."; break; fi
  echo -n "."; sleep 2
  if [ "$i" = 90 ]; then echo; echo "Serverul nu răspunde. Vezi: docker compose logs server"; exit 1; fi
done

CA_SHA=$(curl -fsk "https://127.0.0.1:$AGENT/api/agent/ca" | sha256sum | awk '{print toupper($1)}')
# Depozitul GitHub din care stațiile descarcă agentul (din „git remote”, altfel proiectul original)
REPO=$(git remote get-url origin 2>/dev/null | sed -E 's#^.*github\.com[:/]##; s#\.git$##')
[ -z "$REPO" ] && REPO="alex20101992/NetGuard"
cat <<MSG

=======================================================================
 NetGuard rulează.

 Dashboard:   https://$SERVER_IP:$DASH
              utilizator: admin   parola: ADMIN_PASSWORD din .env
              (browserul avertizează: certificatul e emis de CA internă NetGuard –
               vezi docs/INSTALL-SERVER.md, „Certificatul în browser”)

 Agenți:      https://$SERVER_IP:$AGENT
 Amprenta CA: $CA_SHA

 Instalare agent pe o stație Windows – PowerShell deschis CA ADMINISTRATOR pe stație, o singură comandă
 (descarcă agentul din GitHub Releases, verifică serverul și instalează; stația NU are nevoie de .NET):

   [Net.ServicePointManager]::SecurityProtocol='Tls12'; & ([scriptblock]::Create((irm https://github.com/$REPO/releases/latest/download/install-netguard-agent.ps1))) -ServerUrl https://$SERVER_IP:$AGENT -EnrollmentToken $ENROLLMENT_TOKEN -ServerCaSha256 $CA_SHA

 Fără internet pe stație (NetGuardAgent.msi copiat pe stick / partajare), cmd ca administrator:
   msiexec /i NetGuardAgent.msi /qn SERVERURL=https://$SERVER_IP:$AGENT ENROLLMENTTOKEN=$ENROLLMENT_TOKEN SERVERCASHA256=$CA_SHA

 Firewall: permite porturile TCP $DASH și $AGENT pe acest calculator
           (ex. sudo ufw allow $DASH/tcp && sudo ufw allow $AGENT/tcp).
=======================================================================
MSG

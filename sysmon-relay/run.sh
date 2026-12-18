#!/bin/sh
# SysMon agent relay - uruchamia agenta w Dockerze jednym poleceniem.
#
#   ./run.sh            pierwsza konfiguracja (pyta o ustawienia, zapisuje .env) i start
#   ./run.sh stop       zatrzymaj agenta
#   ./run.sh logs       logi na żywo
#   ./run.sh status     stan kontenera i agenta
#
# Linux: agent w sieci hosta (widzi Twoją sieć). macOS: nakładka docker-compose.desktop.yml (Docker Desktop).
set -eu
cd "$(dirname "$0")"

need_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        echo "Nie znaleziono polecenia docker. Zainstaluj Docker Desktop albo Docker Engine." >&2
        exit 1
    fi
    if ! docker compose version >/dev/null 2>&1; then
        echo "Brak pluginu 'docker compose' (wymagany Docker Compose v2)." >&2
        exit 1
    fi
}

# Linux - sieć hosta. Docker Desktop (macOS, Windows przez Git Bash) - nakładka z mostkiem i portem.
compose() {
    case "$(uname -s)" in
        Linux) docker compose "$@" ;;
        *) docker compose -f docker-compose.yml -f docker-compose.desktop.yml "$@" ;;
    esac
}

# Pytanie z wartością domyślną (Enter = domyślna).
ask() {
    prompt="$1"
    default="$2"
    if [ -n "$default" ]; then
        printf '%s [%s]: ' "$prompt" "$default" >&2
    else
        printf '%s: ' "$prompt" >&2
    fi
    read -r answer || answer=""
    if [ -z "$answer" ]; then
        answer="$default"
    fi
    printf '%s' "$answer"
}

ensure_env() {
    if [ -f .env ]; then
        return
    fi
    echo "Pierwsza konfiguracja agenta (wartości zapisze plik .env)."
    echo "Sekret SYSMON_RELAY_SECRET to ten sam, co w pliku .env projektu SysMon (portal)."
    agent_id=$(ask "ID agenta (unikalne w łańcuchu, np. siec-biuro)" "")
    while [ -z "$agent_id" ]; do
        agent_id=$(ask "ID agenta (pole obowiązkowe)" "")
    done
    secret=$(ask "Wspólny sekret SYSMON_RELAY_SECRET" "")
    while [ -z "$secret" ]; do
        secret=$(ask "Sekret (pole obowiązkowe)" "")
    done
    upstream=$(ask "Następny hop (np. https://sysmon.firma.pl/api.php)" "")
    insecure=$(ask "Nie sprawdzać certyfikatu następnego hopa? (0/1)" "0")
    port=$(ask "Port nasłuchu agenta na tym hoście" "8443")
    interval=$(ask "Co ile sekund wykrywać sieć" "900")
    {
        echo "SYSMON_AGENT_ID=$agent_id"
        echo "SYSMON_RELAY_SECRET=$secret"
        echo "SYSMON_UPSTREAM_URL=$upstream"
        echo "SYSMON_INSECURE_TLS=$insecure"
        echo "RELAY_PORT=$port"
        echo "SCAN_INTERVAL_SECONDS=$interval"
    } > .env
    chmod 600 .env 2>/dev/null || true
    echo "Zapisano .env."
}

ensure_dirs() {
    mkdir -p config data
}

case "${1:-start}" in
    start)
        need_docker
        ensure_env
        ensure_dirs
        compose up -d --build
        port=$(grep '^RELAY_PORT=' .env | cut -d= -f2)
        echo ""
        echo "Agent działa. Stan:  https://localhost:${port:-8443}/v1/relay/status  (certyfikat samopodpisany)"
        echo "Logi: ./run.sh logs     Stan: ./run.sh status     Stop: ./run.sh stop"
        ;;
    stop)
        need_docker
        compose down
        ;;
    logs)
        need_docker
        compose logs -f --tail 100
        ;;
    status)
        need_docker
        compose ps
        port=$(grep '^RELAY_PORT=' .env 2>/dev/null | cut -d= -f2)
        curl -sk "https://localhost:${port:-8443}/v1/relay/status" || echo "Agent nie odpowiada."
        echo ""
        ;;
    *)
        echo "Użycie: ./run.sh [start|stop|logs|status]" >&2
        exit 2
        ;;
esac

#!/bin/sh
# SIEMDB - portal w Dockerze. Uruchamia wszystko jednym poleceniem.
#
#   ./run.sh            zbuduj i uruchom (to samo co ./install.sh - istniejących danych nie zmienia)
#   ./run.sh update     pobierz i zainstaluj najnowszą wersję (to samo co przycisk w Ustawieniach)
#   ./run.sh stop       zatrzymaj kontenery SIEMDB (projekt + ewentualne pozostałe kontenery sysmon*)
#   ./run.sh stop --docker   j.w. oraz zatrzymaj usługę Dockera na tym komputerze (pyta o potwierdzenie)
#   ./run.sh logs       logi na żywo
#   ./run.sh status     stan kontenerów
#   ./run.sh export     kopia zapasowa: baza + klucz szyfrujący + załączniki + .env -> backups/sysmon-backup-*.tar.gz
#   ./run.sh import <plik.tar.gz>   przywrócenie kopii (nadpisuje bazę i klucz - pyta o potwierdzenie)
#
# Wymaga: Docker z pluginem "docker compose" (Linux, macOS, Windows przez WSL/Git Bash).
set -eu
cd "$(dirname "$0")"

. scripts/lib.sh

DB_ROOT_PASS=$(env_get DB_ROOT_PASS)
DB_ROOT_PASS=${DB_ROOT_PASS:-root_pass}
P=$(prefix)

export_backup() {
    need_docker
    if ! docker ps --format '{{.Names}}' | grep -qx "${P}_db"; then
        echo "Kontener sysmon_db nie działa - uruchom najpierw ./run.sh." >&2
        exit 1
    fi
    stamp=$(date +%Y%m%d-%H%M%S)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    echo "Zrzut bazy (mysqldump)..."
    docker exec -e MYSQL_PWD="$DB_ROOT_PASS" "${P}_db" mysqldump -uroot --single-transaction --routines --triggers --databases sysmon > "$work/sysmon.sql"
    if [ ! -s "$work/sysmon.sql" ]; then
        echo "Zrzut bazy jest pusty - przerywam." >&2
        exit 1
    fi
    if [ -f app/storage/scan_secret.key ]; then
        cp app/storage/scan_secret.key "$work/scan_secret.key"
    else
        echo "UWAGA: brak app/storage/scan_secret.key - hasła w bazie nie będą dało się odszyfrować po przywróceniu." >&2
    fi
    if [ -f .env ]; then
        cp .env "$work/env"
    fi
    if [ -d app/storage/uploads ]; then
        cp -R app/storage/uploads "$work/uploads"
    fi
    # Klucze tunelu: bez nich agenty relay nie rozpoznałyby odtworzonego portalu.
    if docker exec "${P}_tunnel" tar -cf - -C /keys . > "$work/tunnel-keys.tar" 2>/dev/null; then :; else
        rm -f "$work/tunnel-keys.tar"
        echo "UWAGA: kontener ${P}_tunnel nie działa - w kopii nie ma kluczy tunelu agentów relay." >&2
    fi
    mkdir -p backups
    out="$(pwd)/backups/sysmon-backup-$stamp.tar.gz"
    (cd "$work" && tar -czf "$out" .)
    chmod 600 "$out" 2>/dev/null || true
    echo "Gotowe: $out"
    echo "Zawiera bazę, klucz szyfrujący, załączniki i .env (sekrety). Nie wrzucaj do repozytorium."
}

import_backup() {
    need_docker
    file="${1:-}"
    if [ -z "$file" ] || [ ! -f "$file" ]; then
        echo "Użycie: ./run.sh import <plik.tar.gz>" >&2
        exit 2
    fi
    echo "UWAGA: import NADPISZE aktualną bazę sysmon i klucz szyfrujący (poprzedni klucz zostanie zapisany jako .bak)."
    printf "Wpisz TAK, aby kontynuować: "
    read -r answer || answer=""
    if [ "$answer" != "TAK" ]; then
        echo "Przerwano."
        exit 1
    fi
    [ -f .env ] || { echo "Najpierw zainstaluj portal: ./install.sh" >&2; exit 1; }
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    tar -xzf "$file" -C "$work"
    if [ ! -s "$work/sysmon.sql" ]; then
        echo "W archiwum brakuje sysmon.sql." >&2
        exit 1
    fi
    echo "Zatrzymuję app i scheduler..."
    compose_app stop app scheduler >/dev/null 2>&1 || true
    compose_db up -d
    echo "Czekam na bazę..."
    i=0
    until docker exec -e MYSQL_PWD="$DB_ROOT_PASS" "${P}_db" mysqladmin -uroot ping >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -gt 60 ]; then
            echo "Baza nie odpowiada." >&2
            exit 1
        fi
        sleep 2
    done
    echo "Wczytuję bazę..."
    docker exec -i -e MYSQL_PWD="$DB_ROOT_PASS" "${P}_db" mysql -uroot < "$work/sysmon.sql"
    if [ -f "$work/scan_secret.key" ]; then
        mkdir -p app/storage
        if [ -f app/storage/scan_secret.key ]; then
            cp app/storage/scan_secret.key app/storage/scan_secret.key.bak
        fi
        cp "$work/scan_secret.key" app/storage/scan_secret.key
        chmod 600 app/storage/scan_secret.key 2>/dev/null || true
        echo "Przywrócono klucz szyfrujący (poprzedni: app/storage/scan_secret.key.bak)."
    fi
    if [ -d "$work/uploads" ]; then
        mkdir -p app/storage/uploads
        cp -R "$work/uploads/." app/storage/uploads/
        echo "Przywrócono załączniki."
    fi
    if [ -f "$work/env" ]; then
        # Hasła bazy, porty i ścieżki należą do tego hosta; z kopii bierzemy tylko klucze współdzielone z agentami.
        cp .env .env.bak
        for key in SYSMON_TERM_KEY; do
            value=$(sed -n "s/^$key=//p" "$work/env" | tail -n 1)
            [ -z "$value" ] || env_set "$key" "$value"
        done
        echo "Przywrócono klucze agentów do .env (poprzedni: .env.bak)."
    fi
    ./install.sh
    if [ -f "$work/tunnel-keys.tar" ]; then
        docker exec -i "${P}_tunnel" tar -xf - -C /keys < "$work/tunnel-keys.tar"
        docker restart "${P}_tunnel" >/dev/null
        echo "Przywrócono klucze tunelu agentów relay."
    fi
    echo "Import zakończony. Sprawdź: ./run.sh status"
}

stop_stack() {
    need_docker
    compose_app down
    compose_db down
    # Kontenery SIEMDB spoza projektu compose (np. uruchomione ręcznie albo z innego katalogu).
    stray=$(docker ps -a --format '{{.Names}}' | grep "^${P}_" || true)
    if [ -n "$stray" ]; then
        echo "Zatrzymuję pozostałe kontenery SIEMDB: $stray"
        # shellcheck disable=SC2086
        docker stop $stray >/dev/null
    fi
    echo "Kontenery SIEMDB zatrzymane. Dane (wolumeny) zostają."
}

stop_docker_service() {
    printf "Zatrzymać usługę Dockera na tym komputerze? Wszystkie kontenery przestaną działać. (TAK/nie): "
    read -r answer || answer=""
    if [ "$answer" != "TAK" ]; then
        echo "Usługa Dockera działa dalej."
        return
    fi
    case "$(uname -s)" in
        Darwin)
            osascript -e 'quit app "Docker"' >/dev/null 2>&1 || true
            echo "Poproszono Docker Desktop o zamknięcie."
            ;;
        Linux)
            if command -v systemctl >/dev/null 2>&1; then
                sudo systemctl stop docker docker.socket
                echo "Zatrzymano usługę docker (systemctl)."
            else
                echo "Brak systemctl - zatrzymaj Dockera swoim menedżerem usług." >&2
            fi
            ;;
        *)
            echo "Na tym systemie zatrzymaj Docker ręcznie (np. Docker Desktop w zasobniku)." >&2
            ;;
    esac
}

case "${1:-start}" in
    start)
        [ $# -eq 0 ] || shift
        exec ./install.sh "$@"
        ;;
    update)
        need_docker
        docker exec "${P}_updater" sh scripts/update.sh update
        ;;
    stop)
        stop_stack
        if [ "${2:-}" = "--docker" ]; then
            stop_docker_service
        fi
        ;;
    logs)
        need_docker
        compose_app logs -f --tail 100
        ;;
    status)
        need_docker
        compose_db ps
        compose_app ps
        ;;
    export)
        export_backup
        ;;
    import)
        import_backup "${2:-}"
        ;;
    *)
        echo "Użycie: ./run.sh [start|update|stop [--docker]|logs|status|export|import <plik>]" >&2
        exit 2
        ;;
esac

#!/bin/sh
# SIEMDB - portal w Dockerze. Uruchamia wszystko jednym poleceniem.
#
#   ./run.sh            zbuduj i uruchom (to samo co ./install.sh - istniejących danych nie zmienia)
#   ./run.sh start --ports   j.w., ale najpierw zapyta ponownie o porty HTTP i HTTPS (zapisane w .env)
#   ./run.sh update     pobierz i zainstaluj najnowszą wersję (to samo co przycisk w Ustawieniach)
#   ./run.sh stop       zatrzymaj kontenery SIEMDB (projekt + ewentualne pozostałe kontenery sysmon*)
#   ./run.sh stop --docker   j.w. oraz zatrzymaj usługę Dockera na tym komputerze (pyta o potwierdzenie)
#   ./run.sh logs       logi na żywo
#   ./run.sh status     stan kontenerów
#   ./run.sh export     kopia zapasowa: baza + klucz szyfrujący + załączniki + .env -> backups/sysmon-backup-*.tar.gz
#   ./run.sh import <plik.tar.gz>   przywrócenie kopii (nadpisuje bazę i klucz - pyta o potwierdzenie);
#                                   kopia części danych z portalu podmienia tylko swoje tabele, klucz zostaje
#
# Wymaga: Docker z pluginem "docker compose" (Linux, macOS, Windows przez WSL/Git Bash).
set -eu
cd "$(dirname "$0")"

. scripts/lib.sh

P=$(prefix)

export_backup() {
    need_docker
    if ! db_remote && ! docker ps --format '{{.Names}}' | grep -qx "${P}_db"; then
        echo "Kontener sysmon_db nie działa - uruchom najpierw ./run.sh." >&2
        exit 1
    fi
    stamp=$(date +%Y%m%d-%H%M%S)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    echo "Zrzut bazy (mysqldump)..."
    if ! db_dump_sql "$work/sysmon.sql"; then
        echo "Nie udało się zrobić pełnego zrzutu bazy - przerywam." >&2
        exit 1
    fi
    # Katalog storage należy do użytkownika z kontenera (uid 33), więc na Linuksie czyta go kontener, nie konto, które wywołało skrypt.
    mkdir "$work/storage"
    docker run --rm -v "$(pwd)/app/storage:/storage:ro" "${P}-app" sh -c \
        'cd /storage && set -- && for f in scan_secret.key uploads; do [ ! -e "$f" ] || set -- "$@" "$f"; done; [ $# = 0 ] || tar -cf - "$@"' > "$work/storage.tar" \
        || { echo "Nie udało się odczytać app/storage (klucz i załączniki) - przerywam." >&2; exit 1; }
    [ ! -s "$work/storage.tar" ] || tar -xf "$work/storage.tar" -C "$work/storage"
    rm -f "$work/storage.tar"
    [ ! -d "$work/storage/uploads" ] || mv "$work/storage/uploads" "$work/uploads"
    if [ -f "$work/storage/scan_secret.key" ]; then
        mv "$work/storage/scan_secret.key" "$work/scan_secret.key"
    else
        echo "UWAGA: brak klucza app/storage/scan_secret.key. Na nowej instalacji to normalne (powstaje przy pierwszym zapisanym haśle), na używanej oznacza, że haseł z kopii nie da się odczytać." >&2
    fi
    rmdir "$work/storage"
    if [ -f .env ]; then
        cp .env "$work/env"
    fi
    # Klucze tunelu: bez nich agenty relay nie rozpoznałyby odtworzonego portalu.
    if docker exec "${P}_tunnel" tar -cf - -C /keys . > "$work/tunnel-keys.tar" 2>/dev/null; then :; else
        rm -f "$work/tunnel-keys.tar"
        echo "UWAGA: kontener ${P}_tunnel nie działa - w kopii nie ma kluczy tunelu agentów relay." >&2
    fi
    # Konfiguracja SIEM (hasła, certyfikaty OpenSearch). Same logi zostają w OpenSearch - kopia ich nie obejmuje.
    if [ -f siem/opensearch/.env ]; then
        docker run --rm -v "$(pwd)/siem:/siem:ro" "${P}-app" sh -c \
            'cd /siem && set -- && for f in opensearch/.env opensearch/secrets logstash/.env logstash/ca.crt rsyslog/.env rsyslog/docker-compose.override.yml; do [ ! -e "$f" ] || set -- "$@" "$f"; done; tar -cf - "$@"' \
            > "$work/siem-config.tar" || { rm -f "$work/siem-config.tar"; echo "UWAGA: nie udało się dołączyć konfiguracji SIEM." >&2; }
    fi
    mkdir -p backups
    out="$(pwd)/backups/sysmon-backup-$stamp.tar.gz"
    (cd "$work" && tar -czf "$out" .)
    chmod 600 "$out" 2>/dev/null || true
    echo "Gotowe: $out"
    echo "Zawiera bazę, klucz szyfrujący, załączniki, .env, konfigurację SIEM i dane Automatyzacji (sekrety). Nie wrzucaj do repozytorium."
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
    # Kopia części danych (eksport z wybranymi grupami): podmienia tylko swoje tabele, reszta bazy i klucz zostają.
    partial=0
    rekey=0
    if [ -f "$work/manifest.json" ] && grep -q '"partial":true' "$work/manifest.json"; then
        partial=1
        theirs=$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$work/manifest.json")
        ours=$(cat VERSION 2>/dev/null || true)
        if [ "$theirs" != "$ours" ]; then
            echo "Kopia części danych pochodzi z wersji ${theirs:-?}, a ten portal ma wersję ${ours:-?}. Zaktualizuj oba portale do tej samej wersji albo użyj pełnej kopii." >&2
            exit 1
        fi
        [ -s "$work/tables.txt" ] || { echo "W kopii części danych brakuje listy tabel (tables.txt)." >&2; exit 1; }
        echo "To kopia części danych - zostaną podmienione tylko tabele: $(tr '\n' ' ' < "$work/tables.txt")"
    fi
    echo "Zatrzymuję app i scheduler..."
    compose_app stop app scheduler >/dev/null 2>&1 || true
    db_remote || compose_db up -d
    echo "Czekam na bazę..."
    wait_for_db || exit 1
    echo "Wczytuję bazę..."
    db_client mysql < "$work/sysmon.sql"
    if [ "$partial" = 1 ] && [ -f "$work/scan_secret.key" ] \
        && docker run --rm -v "$(pwd)/app/storage:/storage:ro" "${P}-app" sh -c '[ -s /storage/scan_secret.key ] && cat /storage/scan_secret.key' > "$work/local.key" 2>/dev/null \
        && [ -s "$work/local.key" ]; then
        # Portal ma już własny klucz, którym zaszyfrowano resztę bazy: zostaje, a hasła z kopii zostaną na niego przeszyfrowane.
        cmp -s "$work/local.key" "$work/scan_secret.key" || rekey=1
        rm -f "$work/local.key"
        echo "Klucz szyfrujący portalu zostaje bez zmian."
    elif [ -f "$work/scan_secret.key" ]; then
        docker run --rm -i -v "$(pwd)/app/storage:/storage" "${P}-app" sh -c \
            'cd /storage && { [ ! -f scan_secret.key ] || cp -p scan_secret.key scan_secret.key.bak; } && umask 077 && cat > scan_secret.key && chown 33:33 scan_secret.key && chmod 600 scan_secret.key' \
            < "$work/scan_secret.key" || { echo "Nie udało się przywrócić klucza szyfrującego." >&2; exit 1; }
        echo "Przywrócono klucz szyfrujący (poprzedni: app/storage/scan_secret.key.bak)."
    fi
    if [ -d "$work/uploads" ]; then
        (cd "$work" && tar -cf - uploads) | docker run --rm -i -v "$(pwd)/app/storage:/storage" "${P}-app" tar -xf - --no-same-owner -C /storage \
            || { echo "Nie udało się przywrócić załączników." >&2; exit 1; }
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
    if [ "$rekey" = 1 ]; then
        # Stary klucz idzie wejściem, nie argumentem; nazwy tabel pochodzą z kopii, więc przechodzą tylko proste nazwy.
        tables=$(grep -E '^[A-Za-z0-9_]+$' "$work/tables.txt" | tr '\n' ' ')
        # shellcheck disable=SC2086
        docker exec -i -u www-data "${P}_app" php /var/www/app/cli/rekey.php $tables < "$work/scan_secret.key" \
            || echo "UWAGA: nie udało się przeszyfrować haseł z kopii - wpisz je w portalu ponownie." >&2
    fi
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
    db_remote || compose_db down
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
        if db_remote; then echo "Baza: $(env_get SYSMON_DB_HOST):$(env_get SYSMON_DB_HOST_PORT) (inny serwer)"; else compose_db ps; fi
        compose_app ps
        ;;
    export)
        export_backup
        ;;
    import)
        import_backup "${2:-}"
        ;;
    *)
        echo "Użycie: ./run.sh [start [--ports]|update|stop [--docker]|logs|status|export|import <plik>]" >&2
        exit 2
        ;;
esac

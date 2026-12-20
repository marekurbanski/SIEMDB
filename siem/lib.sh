# Wspólne funkcje instalatorów SIEM (POSIX sh). Katalog siem/ można skopiować sam na inny serwer.
# Ustawienia składnika są w siem/<składnik>/.env: ponowne uruchomienie instalatora bierze je jako odpowiedzi domyślne.

ENV_FILE=.env

env_get() {
    [ -f "$ENV_FILE" ] || return 0
    sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1
}

env_set() {
    [ -f "$ENV_FILE" ] || (umask 077; : > "$ENV_FILE")
    if grep -q "^$1=" "$ENV_FILE"; then
        KEY="$1" VALUE="$2" awk 'index($0, ENVIRON["KEY"] "=") == 1 { print ENVIRON["KEY"] "=" ENVIRON["VALUE"]; next } { print }' "$ENV_FILE" > "$ENV_FILE.tmp"
        cat "$ENV_FILE.tmp" > "$ENV_FILE"; rm -f "$ENV_FILE.tmp"
    else
        printf '%s=%s\n' "$1" "$2" >> "$ENV_FILE"
    fi
}

fail() { echo "BŁĄD: $*" >&2; exit 1; }

# Brak Dockera: instaluje go ten sam skrypt co przy portalu. Gdy skopiowano sam katalog siem/, Docker musi już być.
need_docker() {
    if [ -f ../../scripts/docker-install.sh ]; then
        SYSMON_INSTALLER="../$(basename "$0")"; export SYSMON_INSTALLER
        . ../../scripts/docker-install.sh
        docker_ready() {
            docker info >/dev/null 2>&1 || fail "Docker nie działa albo brakuje uprawnień (na Linuksie użyj sudo)."
            docker compose version >/dev/null 2>&1 || fail "Brakuje wtyczki 'docker compose' (v2)."
        }
        case "$(uname -s)" in Linux) ensure_docker_linux ;; Darwin) ensure_docker_mac ;; esac
        docker_ready
        return
    fi
    command -v docker >/dev/null 2>&1 || fail "Nie ma Dockera. Zainstaluj Docker Engine (Linux) albo Docker Desktop i uruchom skrypt ponownie."
    docker info >/dev/null 2>&1 || fail "Docker nie działa albo brakuje uprawnień (na Linuksie użyj sudo)."
    docker compose version >/dev/null 2>&1 || fail "Brakuje wtyczki 'docker compose' (v2)."
}

# ask ZMIENNA "Pytanie" [wartość domyślna] - kolejność: zmienna środowiskowa, odpowiedź, .env, domyślna. Bez terminala nie pyta.
ask() {
    eval "given=\${$1:-}"
    current=$(env_get "$1")
    value=${given:-${current:-${3:-}}}
    if [ -z "$given" ] && [ -t 0 ]; then
        printf '%s%s: ' "$2" "${value:+ [$value]}"
        read -r answer || answer=""
        value=${answer:-$value}
    fi
    case "$value" in *[\'\"\\\$\`\ ]*) fail "Niedozwolony znak w odpowiedzi ($1)." ;; esac
    [ -n "$value" ] || fail "Brak wartości $1. Podaj ją w zmiennej środowiskowej albo uruchom skrypt w terminalu."
    eval "$1=\$value"
    env_set "$1" "$value"
}

# ask_secret ZMIENNA "Pytanie" - bez echa, bez pokazywania zapisanej wartości.
ask_secret() {
    eval "given=\${$1:-}"
    current=$(env_get "$1")
    value=${given:-$current}
    if [ -z "$given" ] && [ -t 0 ]; then
        printf '%s%s: ' "$2" "${current:+ [Enter = bez zmian]}"
        stty -echo 2>/dev/null || true
        read -r answer || answer=""
        stty echo 2>/dev/null || true
        echo
        value=${answer:-$value}
    fi
    case "$value" in *[\'\"\\\$\`\ ]*) fail "Niedozwolony znak w haśle (apostrof, cudzysłów, ukośnik wsteczny, \$, spacja)." ;; esac
    [ -n "$value" ] || fail "Brak wartości $1."
    eval "$1=\$value"
    env_set "$1" "$value"
}

need_port() {
    case "$1" in ''|*[!0-9]*|??????*) fail "Port musi być liczbą od 1 do 65535: $1" ;; esac
    { [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; } || fail "Port musi być liczbą od 1 do 65535: $1"
}

# need_free_port PORT tcp|udp KONTENER - port może być zajęty tylko przez ten sam składnik (ponowna instalacja).
need_free_port() {
    need_port "$1"
    docker ps --format '{{.Names}} {{.Ports}}' | grep -v "^$3 " | grep -q ":$1->[0-9]*/$2" && fail "Port $1/$2 zajmuje już inny kontener."
    docker ps --format '{{.Names}}' | grep -qx "$3" && return 0
    if command -v ss >/dev/null 2>&1; then
        case "$2" in udp) flag=-lunH ;; *) flag=-ltnH ;; esac
        ss $flag 2>/dev/null | awk '{print $4}' | grep -q ":$1\$" && fail "Port $1/$2 jest już zajęty na tym hoście."
    fi
    return 0
}

# Adres tego hosta w sieci lokalnej.
host_address() {
    a=""
    if command -v ip >/dev/null 2>&1; then
        a=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
    elif command -v route >/dev/null 2>&1 && command -v ipconfig >/dev/null 2>&1; then
        a=$(ipconfig getifaddr "$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')" 2>/dev/null || true)
    fi
    echo "${a:-127.0.0.1}"
}

need_address() {
    case "$1" in *[!A-Za-z0-9.:-]*|'') fail "Niepoprawny adres: $1" ;; esac
    case "$1" in localhost|127.*) fail "Adres $1 nie zadziała z innego kontenera ani serwera. Podaj adres w sieci lokalnej." ;; esac
}

random_password() { printf 'Sm7-%s' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }

wait_healthy() {
    i=0
    until [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ]; do
        i=$((i + 1))
        [ "$(docker inspect -f '{{.State.Restarting}}' "$1" 2>/dev/null)" != true ] || [ "$i" -lt 20 ] || fail "$1 ciągle się restartuje. Sprawdź: docker logs $1"
        [ "$i" -le "$2" ] || fail "$1 nie wystartował w $(( $2 * 2 )) s. Sprawdź: docker logs $1"
        sleep 2
    done
}

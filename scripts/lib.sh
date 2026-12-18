# Wspólne funkcje install.sh, run.sh i update.sh (POSIX sh). Wymaga bieżącego katalogu = katalog projektu.

# Wartość z .env bez wykonywania pliku jako skryptu.
env_get() {
    [ -f .env ] || return 0
    sed -n "s/^$1=//p" .env | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# Dopisuje zmienną do .env, jeśli jej nie ma (istniejącej wartości nie zmienia).
env_default() {
    grep -q "^$1=" .env 2>/dev/null || printf '%s=%s\n' "$1" "$2" >> .env
}

# Ustawia zmienną w .env (zmienia albo dopisuje).
env_set() {
    if grep -q "^$1=" .env 2>/dev/null; then
        KEY="$1" VALUE="$2" awk 'index($0, ENVIRON["KEY"] "=") == 1 { print ENVIRON["KEY"] "=" ENVIRON["VALUE"]; next } { print }' .env > .env.tmp
        cat .env.tmp > .env
        rm -f .env.tmp
    else
        printf '%s=%s\n' "$1" "$2" >> .env
    fi
}

random_hex() {
    od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
}

prefix() {
    p=$(env_get SYSMON_PREFIX)
    echo "${p:-sysmon}"
}

need_docker() {
    command -v docker >/dev/null 2>&1 || { echo "Nie znaleziono polecenia docker. Zainstaluj Docker Engine albo Docker Desktop." >&2; exit 1; }
    docker info >/dev/null 2>&1 || { echo "Docker nie działa albo brak uprawnień (uruchom Dockera; na Linuksie użyj sudo lub dodaj się do grupy docker)." >&2; exit 1; }
    docker compose version >/dev/null 2>&1 || { echo "Brak pluginu 'docker compose' (wymagany Docker Compose v2)." >&2; exit 1; }
}

valid_port() {
    case "$1" in ''|*[!0-9]*|??????*) return 1 ;; esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# Czy port jest zajęty przez coś innego niż ten portal. Bez curl nie da się sprawdzić - wtedy zgłosi to dopiero Docker.
port_taken() {
    docker port "$(prefix)_app" 80/tcp 2>/dev/null | grep -q ":$1\$" && return 1
    docker ps --format '{{.Ports}}' | grep -q ":$1->" && return 0
    command -v curl >/dev/null 2>&1 || return 1
    code=0
    curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$1/" || code=$?
    [ "$code" != 7 ]
}

compose_db() { docker compose -f docker-compose.db.yml "$@"; }
compose_app() { docker compose -f docker-compose.yml "$@"; }

wait_for_db() {
    i=0
    until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(prefix)_db" 2>/dev/null)" = "healthy" ]; do
        i=$((i + 1))
        [ "$i" -le 120 ] || { echo "Baza nie wystartowała w 4 minuty. Sprawdź: docker logs $(prefix)_db" >&2; return 1; }
        sleep 2
    done
}

# Zrzut bazy do pliku .sql.gz; sprawdza, czy jest kompletny. Hasło idzie przez środowisko, nie przez argumenty.
db_dump() {
    MYSQL_PWD=$(env_get DB_ROOT_PASS); export MYSQL_PWD
    name=$(env_get DB_NAME)
    umask_old=$(umask); umask 077
    docker exec -e MYSQL_PWD "$(prefix)_db" mysqldump -uroot --single-transaction --routines --triggers --databases "${name:-sysmon}" > "$1.tmp" || { rm -f "$1.tmp"; umask "$umask_old"; unset MYSQL_PWD; return 1; }
    unset MYSQL_PWD
    if ! tail -n 1 "$1.tmp" | grep -q '^-- Dump completed'; then
        rm -f "$1.tmp"; umask "$umask_old"
        return 1
    fi
    gzip -c "$1.tmp" > "$1" && rm -f "$1.tmp"
    umask "$umask_old"
}

db_restore() {
    MYSQL_PWD=$(env_get DB_ROOT_PASS); export MYSQL_PWD
    gzip -dc "$1" | docker exec -i -e MYSQL_PWD "$(prefix)_db" mysql -uroot
    code=$?
    unset MYSQL_PWD
    return $code
}

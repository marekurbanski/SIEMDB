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

# Czy port TCP jest zajęty przez coś innego niż strona WWW tego portalu. Sprawdza kontenery Dockera,
# potem nasłuch na hoście: ss, netstat, lsof, nc albo curl - co jest dostępne.
port_taken() {
    own_port "$1" && return 1
    docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' | grep -q ":$1->" && return 0
    if command -v ss >/dev/null 2>&1; then
        ss -ltnH 2>/dev/null | awk '{print $4}' | grep -q "[:.]$1\$"
        return
    fi
    if command -v netstat >/dev/null 2>&1; then
        netstat -an 2>/dev/null | grep -i listen | awk '{print $4}' | grep -q "[:.]$1\$"
        return
    fi
    if command -v lsof >/dev/null 2>&1; then
        lsof -b -w -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
        return
    fi
    if command -v nc >/dev/null 2>&1; then
        nc -z 127.0.0.1 "$1" >/dev/null 2>&1
        return
    fi
    command -v curl >/dev/null 2>&1 || return 1
    code=0
    curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$1/" || code=$?
    [ "$code" != 7 ]
}

# Port HTTP/HTTPS działającego już portalu (kontener ${prefix}_app) - przy ponownej instalacji nie jest "zajęty".
# Porty bazy, tunelu i terminala zostają zajęte: strona WWW nie może ich przejąć.
own_port() {
    docker port "$(prefix)_app" 2>/dev/null | grep -q ":$1\$" && return 0
    [ "$(env_get SYSMON_NETWORK)" = host ] || return 1
    docker ps --filter "name=^$(prefix)_app\$" --format '{{.Names}}' 2>/dev/null | grep -q . || return 1
    [ "$(env_get SYSMON_HTTP_PORT)" = "$1" ] || [ "$(env_get SYSMON_HTTPS_PORT)" = "$1" ]
}

# Pierwszy wolny port od podanego, pomijając porty wymienione po nim.
free_port() {
    t=$1; shift
    while :; do
        busy=0
        for x in "$@"; do [ "$x" != "$t" ] || busy=1; done
        [ "$busy" = 1 ] || ! port_taken "$t" || busy=1
        [ "$busy" = 1 ] || break
        t=$((t + 1))
    done
    echo "$t"
}

# ask_port OPIS DOMYŚLNY [ZAJĘTE...] - pyta o port aż do podania wolnego; wynik w $asked_port.
ask_port() {
    label=$1; def=$2; shift 2
    while :; do
        printf "%s [%s]: " "$label" "$def"
        if ! read -r asked_port; then
            echo
            echo "Przerwano wybór portu." >&2
            exit 1
        fi
        asked_port=${asked_port:-$def}
        if ! valid_port "$asked_port"; then
            echo "Podaj liczbę od 1 do 65535."
            continue
        fi
        clash=0
        for x in "$@"; do [ "$x" != "$asked_port" ] || clash=1; done
        if [ "$clash" = 1 ]; then
            echo "Port $asked_port jest już przypisany do innej usługi portalu - podaj inny."
        elif port_taken "$asked_port"; then
            echo "Port $asked_port jest już zajęty na tym komputerze - podaj inny (wolny: $(free_port "$asked_port" "$@"))."
        else
            break
        fi
    done
}

compose_db() { docker compose -f docker-compose.db.yml "$@"; }
# Portal: w sieci Dockera (domyślnie) albo wprost w sieci hosta (SYSMON_NETWORK=host).
compose_app() {
    if [ "$(env_get SYSMON_NETWORK)" = host ]; then
        docker compose -f docker-compose.yml -f docker-compose.host.yml "$@"
    else
        docker compose -f docker-compose.yml "$@"
    fi
}

# Port, na którym Apache słucha wewnątrz kontenera.
app_inner_port() {
    p=80
    [ "$(env_get SYSMON_NETWORK)" != host ] || p=$(env_get SYSMON_HTTP_PORT)
    echo "${p:-8080}"
}

# Sieć hosta ma sens tylko w zwykłym Dockerze na Linuksie. Docker Desktop i tryb rootless mają własną, odciętą sieć.
host_network_ok() {
    [ "$(uname -s)" = Linux ] || return 1
    case "$(docker info --format '{{.OperatingSystem}} {{.SecurityOptions}}' 2>/dev/null)" in *"Docker Desktop"*|*rootless*) return 1 ;; esac
    docker compose -f docker-compose.yml -f docker-compose.host.yml config -q >/dev/null 2>&1
}

# Porty tunelu agentów relay: pierwszy wolny od 2222 (SSH) i od 7691 (API, tylko w sieci hosta). Raz wybranych nie zmienia.
tunnel_ports() {
    for pair in SYSMON_TUNNEL_PORT:2222 SYSMON_TUNNEL_API_PORT:7691; do
        [ -z "$(env_get "${pair%%:*}")" ] || continue
        env_set "${pair%%:*}" "$(free_port "${pair#*:}" "$(env_get SYSMON_HTTP_PORT)" "$(env_get SYSMON_HTTPS_PORT)" "$(env_get SYSMON_TERM_PORT)" "$(env_get SYSMON_TUNNEL_PORT)")"
    done
    mkdir -p tunnel/keys
    chmod 700 tunnel tunnel/keys 2>/dev/null || true
}

# Port HTTPS: pierwszy wolny od 8443. Raz wybranego nie zmienia.
https_port() {
    [ -z "$(env_get SYSMON_HTTPS_PORT)" ] || return 0
    # Po aktualizacji portal już słucha na porcie domyślnym - zostaje przy nim.
    t=$(docker exec "$(prefix)_app" printenv SYSMON_HTTPS_PORT 2>/dev/null || true)
    [ -z "$t" ] || { env_set SYSMON_HTTPS_PORT "$t"; return 0; }
    env_set SYSMON_HTTPS_PORT "$(free_port 8443 "$(env_get SYSMON_HTTP_PORT)")"
}

# Baza na innym serwerze (./install-sql.sh)?
db_remote() { [ -n "$(env_get SYSMON_DB_HOST)" ]; }

# db_client PROGRAM [parametry] - mysql albo mysqldump z kontenera bazy; przy bazie na innym serwerze z jednorazowego kontenera.
# Hasło idzie przez środowisko, nie przez argumenty widoczne na liście procesów.
db_client() {
    tool=$1; shift
    if db_remote; then
        MYSQL_PWD=$(env_get DB_PASS); export MYSQL_PWD
        docker run --rm -i -e MYSQL_PWD mysql:8.0 "$tool" -h "$(env_get SYSMON_DB_HOST)" -P "$(env_get SYSMON_DB_HOST_PORT)" -u "$(env_get DB_USER)" "$@"
    else
        MYSQL_PWD=$(env_get DB_ROOT_PASS); export MYSQL_PWD
        docker exec -i -e MYSQL_PWD "$(prefix)_db" "$tool" -uroot "$@"
    fi
    db_code=$?
    unset MYSQL_PWD
    return $db_code
}

wait_for_db() {
    if db_remote; then
        i=0
        until db_error=$(echo 'SELECT 1' | db_client mysql 2>&1 >/dev/null); do
            case "$db_error" in *"Access denied"*|*"is not allowed to connect"*)
                echo "Baza odrzuciła logowanie: złe hasło albo install-sql.sh ma wpisany inny adres portalu." >&2; return 1 ;;
            esac
            i=$((i + 1))
            [ "$i" -le 20 ] || { echo "Brak połączenia z bazą $(env_get SYSMON_DB_HOST):$(env_get SYSMON_DB_HOST_PORT): $db_error" >&2; return 1; }
            sleep 3
        done
        return 0
    fi
    i=0
    until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(prefix)_db" 2>/dev/null)" = "healthy" ]; do
        i=$((i + 1))
        [ "$i" -le 120 ] || { echo "Baza nie wystartowała w 4 minuty. Sprawdź: docker logs $(prefix)_db" >&2; return 1; }
        sleep 2
    done
}

# Zrzut bazy do pliku SQL; sprawdza, czy jest kompletny.
db_dump_sql() {
    name=$(env_get DB_NAME)
    db_client mysqldump --single-transaction --no-tablespaces --set-gtid-purged=OFF --routines --triggers --databases "${name:-sysmon}" > "$1" || return 1
    tail -n 1 "$1" | grep -q '^-- Dump completed'
}

# To samo do pliku .sql.gz.
db_dump() {
    umask_old=$(umask); umask 077
    if db_dump_sql "$1.tmp" && gzip -c "$1.tmp" > "$1"; then code=0; else code=1; fi
    rm -f "$1.tmp"; umask "$umask_old"
    return $code
}

db_restore() { gzip -dc "$1" | db_client mysql; }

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

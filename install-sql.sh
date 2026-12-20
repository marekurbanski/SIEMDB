#!/bin/sh
# SIEMDB - sama baza MySQL na osobnym serwerze. Instaluje się ją przed portalem:
#
#   git clone https://github.com/marekurbanski/SIEMDB.git siemdb && cd siemdb && ./install-sql.sh
#
# Gdy baza ma stać razem z portalem, ten skrypt jest niepotrzebny - robi to ./install.sh.
#
# Bez pytań: SQL_HOST=192.168.1.11 SQL_PORT=3306 SQL_CLIENT=192.168.1.10 SQL_MEMORY=1g ./install-sql.sh
#   SQL_HOST    adres tego serwera, pod którym połączy się portal
#   SQL_PORT    port bazy
#   SQL_CLIENT  adres serwera portalu; tylko z niego można się zalogować do bazy (% = z każdego)
#   SQL_MEMORY  pamięć na dane w bazie (bufor InnoDB)
#
# Można uruchamiać ponownie: hasła i dane zostają, zmieniają się tylko podane ustawienia.
set -eu
cd "$(dirname "$0")"
. scripts/lib.sh
. scripts/docker-install.sh
export SYSMON_INSTALLER=./install-sql.sh

fail() { echo "BŁĄD: $*" >&2; exit 1; }

# ask ZMIENNA "Pytanie" [domyślna]: zmienna środowiskowa, odpowiedź, domyślna. Bez terminala nie pyta.
ask() {
    eval "value=\${$1:-}"
    if [ -z "$value" ]; then
        value=${3:-}
        if [ -t 0 ]; then
            printf '%s%s: ' "$2" "${value:+ [$value]}"
            read -r answer || answer=""
            value=${answer:-$value}
        fi
    fi
    [ -n "$value" ] || fail "Brak wartości $1. Podaj ją w zmiennej środowiskowej albo uruchom skrypt w terminalu."
    case "$value" in *[!A-Za-z0-9.:%_-]*) fail "Niedozwolony znak w odpowiedzi ($1)." ;; esac
    eval "$1=\$value"
}

ensure_docker
P=$(prefix)
[ -z "$(docker ps -aq -f "name=^${P}_app\$")" ] || fail "Na tym serwerze działa portal ze swoją bazą. Osobną bazę instaluj na innym serwerze."

echo "== Baza MySQL dla SIEMDB =="
ask SQL_HOST "Adres tego serwera, pod którym połączy się portal" "$(env_get SQL_HOST | grep . || host_address)"
case "$SQL_HOST" in localhost|127.*) fail "Pod adresem $SQL_HOST portal z innego serwera się nie połączy." ;; esac
saved_port=$(env_get SYSMON_DB_PORT)
ask SQL_PORT "Port bazy" "${saved_port:-3306}"
valid_port "$SQL_PORT" || fail "Port musi być liczbą od 1 do 65535."
[ "$SQL_PORT" = "$saved_port" ] || ! port_taken "$SQL_PORT" || fail "Port $SQL_PORT jest już zajęty na tym serwerze."
ask SQL_CLIENT "Adres serwera portalu (tylko z niego będzie można się zalogować; % = z każdego)" "$(env_get SQL_CLIENT)"
case "$SQL_CLIENT" in %|*.*.*.*|*:*) ;; *) fail "Podaj adres IP serwera portalu albo %." ;; esac
ask SQL_MEMORY "Pamięć na dane w bazie (około połowy pamięci serwera)" "$(env_get SYSMON_DB_MEMORY | grep . || echo 1g)"
case "$SQL_MEMORY" in *[!0-9gGmM]*|[!0-9]*|*[0-9]) fail "Pamięć podaj jak 1g albo 1536m." ;; esac

if [ ! -f .env ]; then
    (umask 077; printf '# Konfiguracja bazy SIEMDB. Zawiera hasła - nie udostępniaj i nie commituj.\n' > .env)
    echo "Tworzę .env z losowymi hasłami."
fi
chmod 600 .env
new=0
if [ -z "$(env_get DB_PASS)" ]; then
    if docker volume inspect "${P}_mysql_data" >/dev/null 2>&1; then
        fail "Wolumen bazy ${P}_mysql_data już istnieje, a w .env nie ma jego hasła. Przywróć plik .env z tamtej instalacji."
    fi
    new=1
    env_set DB_PASS "$(random_hex 20)"
    env_set DB_ROOT_PASS "$(random_hex 20)"
fi
env_set SYSMON_DB_ONLY 1
env_default DB_NAME sysmon
env_default DB_USER sysmon
env_default SYSMON_PREFIX sysmon
env_default SYSMON_DB_VOLUME "${P}_mysql_data"
env_set SYSMON_DB_BIND 0.0.0.0
env_set SYSMON_DB_PORT "$SQL_PORT"
env_set SYSMON_DB_MEMORY "$SQL_MEMORY"
env_set SQL_HOST "$SQL_HOST"
env_set SQL_CLIENT "$SQL_CLIENT"
env_set SYSMON_DIR "$(pwd)"

chmod -R a+rX db 2>/dev/null || true
docker network inspect "${P}_data" >/dev/null 2>&1 || docker network create "${P}_data" >/dev/null
v=$(env_get SYSMON_DB_VOLUME)
docker volume inspect "$v" >/dev/null 2>&1 || docker volume create "$v" >/dev/null

echo "1/2 Uruchamianie bazy (pierwszy raz kilka minut)..."
compose_db up -d
wait_for_db

echo "2/2 Dostęp tylko dla portalu..."
user=$(env_get DB_USER)
sql() {
    MYSQL_PWD=$(env_get DB_ROOT_PASS); export MYSQL_PWD
    docker exec -i -e MYSQL_PWD "${P}_db" mysql -uroot -N
    code=$?
    unset MYSQL_PWD
    return $code
}
# Obraz MySQL zakłada konta dostępne z każdego adresu. root zostaje tylko na tym serwerze, konto portalu dostaje jego adres.
echo "DROP USER IF EXISTS 'root'@'%';" | sql || fail "Nie udało się ograniczyć konta root."
hosts=$(echo "SELECT host FROM mysql.user WHERE user = '$user';" | sql)
if ! echo "$hosts" | grep -qxF "$SQL_CLIENT"; then
    echo "RENAME USER '$user'@'$(echo "$hosts" | head -n 1)' TO '$user'@'$SQL_CLIENT';" | sql || fail "Nie udało się ustawić adresu portalu."
fi

echo
echo "Baza działa: $SQL_HOST:$SQL_PORT, dostęp z: $SQL_CLIENT"
echo
echo "Na serwerze portalu uruchom ./install.sh i podaj:"
echo "  Adres bazy:  $SQL_HOST"
echo "  Port bazy:   $SQL_PORT"
if [ "$new" = 1 ]; then
    echo "  Hasło bazy:  $(env_get DB_PASS)"
    echo
    echo "Hasło jest też w pliku .env na tym serwerze (DB_PASS). Zrób jego kopię."
else
    echo "  Hasło bazy:  DB_PASS z pliku .env na tym serwerze"
fi
echo "Połączenie portalu z bazą nie jest szyfrowane. Używaj sieci wewnętrznej i nie wystawiaj portu $SQL_PORT do internetu."
[ "${SYSMON_IN_GROUP:-}" != 1 ] || echo "Wyloguj się i zaloguj ponownie, zanim użyjesz polecenia docker (nowa grupa)."

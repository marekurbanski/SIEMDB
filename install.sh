#!/bin/sh
# SIEMDB - instalacja na nowym hoście. Jedno polecenie stawia całość w Dockerze:
#
#   git clone https://github.com/marekurbanski/SIEMDB.git siemdb && cd siemdb && ./install.sh
#
#   ./install.sh [--port 8080] [--https-port 8443] [--network host|bridge] [--admin-email ktos@firma.pl] [--db-host 192.168.1.11] [--db-port 3306]
#
# --db-host: baza na innym serwerze, postawiona przez ./install-sql.sh. Hasło podaj w zmiennej DB_PASSWORD albo na pytanie skryptu.
# Jeśli na hoście nie ma Dockera, skrypt go instaluje (Linux: pakiety Dockera, macOS: Docker Desktop przez Homebrew).
# --network host: portal i skany działają wprost w sieci hosta - najlepsze do skanowania (tylko Linux, tam domyślne).
# Bez --port pierwsza instalacja pyta o port strony WWW (Enter = 8080). Zmiana portu później: ./install.sh --port 9090
# HTTPS działa obok HTTP: pierwszy wolny port od 8443, własny certyfikat. Pod domeną: ./install.sh --https-port 443 i Ustawienia → HTTPS i domena.
#
# Można uruchamiać wielokrotnie: istniejących haseł, bazy ani kont nie zmienia, tylko doprowadza instalację do porządku.
# Powstają dwa zestawy kontenerów: baza (docker-compose.db.yml) i portal (docker-compose.yml).
set -eu
cd "$(dirname "$0")"
. scripts/lib.sh
. scripts/docker-install.sh

port="${INSTALL_PORT:-}"
https_port="${INSTALL_HTTPS_PORT:-}"
admin_email="${INSTALL_EMAIL:-}"
network="${INSTALL_NETWORK:-}"
db_host="${INSTALL_DB_HOST:-}"
db_port="${INSTALL_DB_PORT:-}"
while [ $# -gt 0 ]; do
    case "$1" in
        --port) port="${2:?podaj numer portu}"; shift 2 ;;
        --https-port) https_port="${2:?podaj numer portu}"; shift 2 ;;
        --network) network="${2:?podaj host albo bridge}"; shift 2 ;;
        --admin-email) admin_email="${2:?podaj adres e-mail}"; shift 2 ;;
        --db-host) db_host="${2:?podaj adres bazy}"; shift 2 ;;
        --db-port) db_port="${2:?podaj port bazy}"; shift 2 ;;
        *) echo "Użycie: ./install.sh [--port 8080] [--https-port 8443] [--network host|bridge] [--admin-email ktos@firma.pl] [--db-host adres] [--db-port 3306]" >&2; exit 2 ;;
    esac
done
[ -z "$port" ] || valid_port "$port" || { echo "Port musi być liczbą od 1 do 65535." >&2; exit 2; }
[ -z "$https_port" ] || valid_port "$https_port" || { echo "Port HTTPS musi być liczbą od 1 do 65535." >&2; exit 2; }
case "$network" in ''|host|bridge) ;; *) echo "Sieć: host albo bridge." >&2; exit 2 ;; esac
[ -z "$db_port" ] || valid_port "$db_port" || { echo "Port bazy musi być liczbą od 1 do 65535." >&2; exit 2; }
case "$db_host" in *[!A-Za-z0-9.:-]*) echo "Niepoprawny adres bazy." >&2; exit 2 ;; esac
if [ "$(env_get SYSMON_DB_ONLY)" = 1 ]; then
    echo "Na tym serwerze działa baza dla portalu z innego serwera (install-sql.sh). Portal zainstaluj na osobnym serwerze." >&2
    exit 1
fi
export INSTALL_DB_HOST="$db_host" INSTALL_DB_PORT="$db_port"

ensure_docker

# ---------- Port strony WWW: z parametru, z .env albo z pytania przy pierwszej instalacji ----------
current_port=$(env_get SYSMON_HTTP_PORT)
if [ -z "$port" ] && [ -z "$current_port" ]; then
    if [ -t 0 ]; then
        while :; do
            printf "Na jakim porcie ma działać strona WWW? [8080]: "
            read -r port || port=""
            port=${port:-8080}
            if ! valid_port "$port"; then
                echo "Podaj liczbę od 1 do 65535."
            elif port_taken "$port"; then
                echo "Port $port jest już zajęty na tym komputerze - podaj inny."
            else
                break
            fi
        done
    else
        port=8080
    fi
fi
new_install=0
[ -n "$current_port" ] || [ -n "$(env_get DB_PASS)" ] || new_install=1
if [ -n "$port" ] && [ "$port" != "$current_port" ] && port_taken "$port"; then
    echo "Port $port jest już zajęty na tym komputerze. Podaj inny, np.: ./install.sh --port 9090" >&2
    exit 1
fi

if [ -n "$https_port" ] && [ "$https_port" != "$(env_get SYSMON_HTTPS_PORT)" ]; then
    if [ "$https_port" = "${port:-$current_port}" ] || port_taken "$https_port"; then
        echo "Port HTTPS $https_port jest już zajęty na tym komputerze." >&2
        exit 1
    fi
fi

# ---------- .env: hasła i ustawienia tej instalacji (nigdy nie trafia do repozytorium) ----------
if [ ! -f .env ]; then
    (umask 077; printf '# Konfiguracja tej instalacji SIEMDB. Zawiera hasła - nie udostępniaj i nie commituj.\n' > .env)
    echo "Tworzę .env z losowymi hasłami."
fi
chmod 600 .env 2>/dev/null || true
[ -z "$(tail -c 1 .env)" ] || echo >> .env

# ---------- Baza: w kontenerze obok (domyślnie) albo na innym serwerze ----------
if [ "$new_install" = 1 ] && [ -z "$db_host" ] && [ -t 0 ]; then
    printf "Adres serwera bazy z install-sql.sh (Enter = baza na tym hoście): "
    read -r db_host || db_host=""
    case "$db_host" in *[!A-Za-z0-9.:-]*) echo "Niepoprawny adres bazy." >&2; exit 2 ;; esac
fi
if [ -n "$db_host" ]; then
    if [ "$new_install" = 0 ] && ! db_remote; then
        echo "Ta instalacja ma już bazę na tym hoście. Żeby ją przenieść: ./run.sh export tutaj, nowa instalacja z --db-host i ./run.sh import." >&2
        exit 1
    fi
    if [ -z "$db_port" ] && [ "$new_install" = 1 ] && [ -t 0 ]; then
        printf "Port bazy [3306]: "
        read -r db_port || db_port=""
        valid_port "${db_port:-3306}" || { echo "Port bazy musi być liczbą od 1 do 65535." >&2; exit 2; }
    fi
    db_password=${DB_PASSWORD:-}
    if [ -z "$db_password" ] && [ -z "$(env_get DB_PASS)" ] && [ -t 0 ]; then
        printf "Hasło bazy: "
        stty -echo 2>/dev/null || true
        read -r db_password || db_password=""
        stty echo 2>/dev/null || true
        echo
    fi
    [ -n "$db_password" ] || db_password=$(env_get DB_PASS)
    [ -n "$db_password" ] || { echo "Brak hasła bazy. Podaj je w zmiennej DB_PASSWORD." >&2; exit 1; }
    case "$db_password" in *[\'\"\\\$\`\ ]*) echo "Niedozwolony znak w haśle bazy." >&2; exit 1 ;; esac
    env_set SYSMON_DB_HOST "$db_host"
    db_port=${db_port:-$(env_get SYSMON_DB_HOST_PORT)}
    env_set SYSMON_DB_HOST_PORT "${db_port:-3306}"
    env_set DB_PASS "$db_password"
    env_default DB_NAME sysmon
    env_default DB_USER sysmon
    echo "Sprawdzam połączenie z bazą $db_host..."
    if ! wait_for_db; then
        # Przy pierwszej instalacji błędne dane nie mogą zostać w .env - następne uruchomienie pyta od nowa.
        [ "$new_install" = 0 ] || rm -f .env
        exit 1
    fi
fi

legacy=0
if [ -z "$(env_get DB_PASS)" ]; then
    if docker volume inspect sysmon_sysmon_mysql_data >/dev/null 2>&1 && [ "$(prefix)" = "sysmon" ]; then
        # Instalacja sprzed rozdzielenia bazy i portalu: ta sama baza, te same hasła, te same wolumeny.
        legacy=1
        env_set DB_PASS sysmon_pass
        env_set DB_ROOT_PASS root_pass
        env_default SYSMON_DB_VOLUME sysmon_sysmon_mysql_data
        env_default SYSMON_SESSIONS_VOLUME sysmon_sysmon_sessions
        env_default SYSMON_DB_BIND 0.0.0.0
    else
        volume=$(env_get SYSMON_DB_VOLUME)
        if docker volume inspect "${volume:-$(prefix)_mysql_data}" >/dev/null 2>&1; then
            echo "Wolumen bazy ${volume:-$(prefix)_mysql_data} już istnieje, a w .env nie ma jego hasła (DB_PASS, DB_ROOT_PASS)." >&2
            echo "Przywróć plik .env z tamtej instalacji - nowe hasło nie otworzyłoby starej bazy." >&2
            exit 1
        fi
        env_set DB_PASS "$(random_hex 20)"
        env_set DB_ROOT_PASS "$(random_hex 20)"
    fi
fi
env_default DB_NAME sysmon
env_default DB_USER sysmon
env_default SYSMON_PREFIX sysmon
db_remote || env_default SYSMON_DB_VOLUME "$(prefix)_mysql_data"
env_default SYSMON_SESSIONS_VOLUME "$(prefix)_sessions"
env_default SYSMON_HTTP_PORT 8080
env_default SYSMON_DB_BIND 127.0.0.1
env_default SYSMON_DB_PORT 3307
env_default SYSMON_TERM_KEY "$(random_hex 32)"
env_default SYSMON_UPDATE_BRANCH main
# Token tylko do odczytu, potrzebny wyłącznie przy prywatnym repozytorium (przycisk Aktualizuj).
env_default SYSMON_GIT_TOKEN ""
[ -z "$port" ] || env_set SYSMON_HTTP_PORT "$port"
env_set SYSMON_DIR "$(pwd)"

# ---------- Sieć portalu: pytanie tylko przy nowej instalacji na Linuksie; istniejącej nie przełączamy bez --network ----------
if [ "$network" = host ] && ! host_network_ok; then
    echo "Sieć hosta nie jest tu dostępna: działa tylko w zwykłym Dockerze na Linuksie (nie w Docker Desktop ani rootless) i wymaga Docker Compose 2.24 lub nowszego." >&2
    exit 1
fi
if [ -z "$network" ] && [ "$new_install" = 1 ] && host_network_ok; then
    network=host
    if [ -t 0 ]; then
        printf "Uruchomić portal i skany wprost w sieci tego hosta? Najlepsze do skanowania. [T/n]: "
        read -r answer || answer=""
        case "$answer" in [nN]*) network=bridge ;; esac
    fi
fi
[ -z "$network" ] || env_set SYSMON_NETWORK "$network"
env_default SYSMON_NETWORK bridge
if [ "$(env_get SYSMON_NETWORK)" = host ] && [ -z "$(env_get SYSMON_TERM_PORT)" ]; then
    t=7681
    while port_taken "$t" || [ "$t" = "$(env_get SYSMON_HTTP_PORT)" ]; do t=$((t + 1)); done
    env_set SYSMON_TERM_PORT "$t"
fi

tunnel_ports
[ -z "$https_port" ] || env_set SYSMON_HTTPS_PORT "$https_port"
https_port

P=$(prefix)
mkdir -p app/storage update/in update/out backups
chmod 700 backups 2>/dev/null || true
# Apache w kontenerze musi móc czytać pliki, nawet gdy klonowano z restrykcyjnym umask.
chmod -R a+rX agent db docker sysmon-relay VERSION 2>/dev/null || true
chmod a+rX app public update update/out 2>/dev/null || true
find app public -path app/storage -prune -o -exec chmod a+rX {} + 2>/dev/null || true

# ---------- Stary układ: baza w jednym zestawie z portalem ----------
if [ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "${P}_db" 2>/dev/null || true)" = "$P" ]; then
    echo "Baza działa jeszcze w starym układzie. Robię kopię i przenoszę ją do osobnego zestawu (dane zostają w tym samym wolumenie)."
    copy="backups/przed-rozdzieleniem-$(date +%Y%m%d-%H%M%S).sql.gz"
    db_dump "$copy" || { echo "Nie udało się zrobić kopii bazy - przerywam, nic nie zmieniono." >&2; exit 1; }
    echo "Kopia: $copy"
    for c in scheduler app term db; do
        docker stop -t "$([ "$c" = db ] && echo 60 || echo 10)" "${P}_$c" >/dev/null 2>&1 || true
        docker rm "${P}_$c" >/dev/null 2>&1 || true
    done
elif [ "$legacy" = 1 ]; then
    echo "Znaleziono bazę z wcześniejszej instalacji - zostanie użyta."
fi

# ---------- Sieć i wolumeny (zewnętrzne, żeby żadne "down -v" ich nie skasowało) ----------
docker network inspect "${P}_data" >/dev/null 2>&1 || docker network create "${P}_data" >/dev/null
for v in "$(env_get SYSMON_DB_VOLUME)" "$(env_get SYSMON_SESSIONS_VOLUME)"; do
    [ -z "$v" ] || docker volume inspect "$v" >/dev/null 2>&1 || docker volume create "$v" >/dev/null
done

echo "1/4 Baza danych..."
db_remote || compose_db up -d
wait_for_db || exit 1
echo "2/4 Budowanie obrazów (za pierwszym razem kilka minut)..."
compose_app build
# Portal działa jako www-data (uid 33): do zapisu tylko app/storage i skrzynka próśb o aktualizację.
docker run --rm -v "$(pwd)/app/storage:/storage" -v "$(pwd)/update/in:/in" "${P}-app" \
    sh -c 'chown -R 33:33 /storage /in && chmod 750 /storage && { [ ! -f /storage/scan_secret.key ] || chmod 600 /storage/scan_secret.key; }' \
    || echo "UWAGA: nie udało się ustawić właściciela app/storage (ma być uid 33)." >&2
echo "3/4 Portal..."
compose_app up -d
echo "4/4 Struktura bazy..."
docker exec -u www-data "${P}_app" php /var/www/app/cli/migrate.php

password="Sm7-$(random_hex 8)"       # wielka i mała litera, cyfra, znak - domyślne wymagania hasła
if SYSMON_ADMIN_PASSWORD="$password" docker exec -u www-data -e SYSMON_ADMIN_PASSWORD "${P}_app" php /var/www/app/cli/create-admin.php "${admin_email:-admin@example.com}"; then
    created=1
else
    created=0
fi

echo ""
echo "Portal działa: http://$(host_address):$(env_get SYSMON_HTTP_PORT)  (na tym komputerze także http://localhost:$(env_get SYSMON_HTTP_PORT))"
echo "HTTPS: https://$(host_address):$(env_get SYSMON_HTTPS_PORT) (własny certyfikat - przeglądarka ostrzeże; certyfikat domeny wgrasz w Ustawieniach)"
if [ "$created" = 1 ]; then
    echo ""
    echo "  Login:  ${admin_email:-admin@example.com}"
    echo "  Hasło:  $password"
    echo ""
    echo "Zapisz hasło - nie zostanie pokazane ponownie. Przy pierwszym logowaniu zeskanujesz kod QR (logowanie dwuetapowe)."
fi
if [ "$(env_get SYSMON_NETWORK)" = host ]; then
    echo "Portal i skany działają w sieci tego hosta. Jeśli host ma zaporę (ufw, firewalld), otwórz w niej porty $(env_get SYSMON_HTTP_PORT) i $(env_get SYSMON_HTTPS_PORT)."
fi
echo "Agenty relay w trybie klient łączą się z portem $(env_get SYSMON_TUNNEL_PORT) (SSH, tylko klucze). Nie używasz ich - nie otwieraj go w zaporze."
if [ "${SYSMON_IN_GROUP:-}" = 1 ]; then
    echo "Wyloguj się i zaloguj ponownie, zanim użyjesz ./run.sh (nowa grupa docker)."
fi
echo "Zrób kopię plików .env i app/storage/scan_secret.key - bez nich nie odczytasz zapisanych haseł urządzeń (./run.sh export robi całość)."

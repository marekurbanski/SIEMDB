#!/bin/sh
# SIEMDB - rsyslog: odbiera syslog z urządzeń, serwerów i portalu, przekazuje do Logstasha. Instaluje się na końcu.
#
#   ./install-rsyslog.sh             pyta o port i o adres Logstasha
#
# Bez pytań: RSYSLOG_HOST=… RSYSLOG_PORT=514 LOGSTASH_HOST=192.168.1.10 LOGSTASH_PORT=5140 ./install-rsyslog.sh
set -eu
cd "$(dirname "$0")/rsyslog"
. ../lib.sh
need_docker

echo "== rsyslog =="
local_ls() { [ ! -f ../logstash/.env ] || (ENV_FILE=../logstash/.env; env_get "$1"); }
ask RSYSLOG_HOST "Adres tego serwera, pod który urządzenia wyślą logi" "$(host_address)"
need_address "$RSYSLOG_HOST"
ask RSYSLOG_PORT "Port syslog (UDP i TCP)" 514
need_free_port "$RSYSLOG_PORT" udp siemdb_rsyslog
need_free_port "$RSYSLOG_PORT" tcp siemdb_rsyslog
ask LOGSTASH_HOST "Adres Logstasha" "$(local_ls LOGSTASH_HOST)"
need_address "$LOGSTASH_HOST"
ask LOGSTASH_PORT "Port Logstasha" "$(local_ls LOGSTASH_PORT | grep . || echo 5140)"
need_port "$LOGSTASH_PORT"

# Logstash na tym samym komputerze: łączymy się z nim siecią kontenerów, nie przez opublikowany port. Docker Desktop przyjmuje na nim
# połączenia także wtedy, gdy Logstash jeszcze nie słucha - rsyslog uznałby logi za dostarczone i przepadłyby.
if docker network inspect siemdb-logstash_default >/dev/null 2>&1 && [ "$LOGSTASH_HOST" = "$(local_ls LOGSTASH_HOST)" ]; then
    cat > docker-compose.override.yml <<'YML'
# Tworzy install-rsyslog.sh, gdy Logstash jest na tym samym komputerze.
services:
  rsyslog:
    environment:
      LOGSTASH_HOST: siemdb_logstash
      LOGSTASH_PORT: "5140"
    networks: [default, logstash]
networks:
  logstash:
    name: siemdb-logstash_default
    external: true
YML
else
    printf 'services: {}\n' > docker-compose.override.yml
fi

echo "1/2 Budowanie obrazu..."
docker compose build -q
docker run --rm -e LOGSTASH_HOST="$LOGSTASH_HOST" -e LOGSTASH_PORT="$LOGSTASH_PORT" siemdb-rsyslog rsyslogd -N1 -iNONE >/dev/null 2>&1 || fail "Błąd w siem/rsyslog/rsyslog.conf."
echo "2/2 Uruchamianie..."
docker compose up -d
if docker exec siemdb_rsyslog bash -c 'exec 3<>/dev/tcp/$LOGSTASH_HOST/$LOGSTASH_PORT' 2>/dev/null; then
    echo "Połączenie z Logstashem działa."
else
    echo "UWAGA: Logstash $LOGSTASH_HOST:$LOGSTASH_PORT nie odpowiada. Logi czekają na dysku (do 1 GB) i pójdą, gdy wstanie."
fi

echo
echo "rsyslog działa: $RSYSLOG_HOST:$RSYSLOG_PORT (UDP i TCP)"
[ "${SIEMDB_FROM_INSTALLER:-}" = 1 ] || echo "W portalu: Ustawienia → Ogólne → Logi i syslog, wpisz ten adres, port i TCP."
case "$(docker info --format '{{.OperatingSystem}}')" in
    *"Docker Desktop"*) echo "Docker Desktop ukrywa adresy nadawców (każdy wygląda jak brama Dockera). Hosty rozpoznajemy wtedy po nazwie w logu; do urządzeń sieciowych użyj serwera z Linuksem." ;;
esac

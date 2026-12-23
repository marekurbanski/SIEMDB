#!/bin/sh
# SIEMDB - Logstash: odbiera logi z rsysloga, porządkuje je i zapisuje w OpenSearch. Instaluje się po OpenSearch.
#
#   ./install-logstash.sh            pyta o port i o dane OpenSearch (pokazał je install-opensearch.sh)
#
# Bez pytań: LOGSTASH_HOST=… LOGSTASH_PORT=5140 OPENSEARCH_HOST=… OPENSEARCH_PORT=9200 OPENSEARCH_PASSWORD=… OPENSEARCH_CA_SHA256=… OPENSEARCH_CA_FILE=… ./install-logstash.sh
set -eu
cd "$(dirname "$0")/logstash"
. ../lib.sh
need_docker
command -v openssl >/dev/null 2>&1 || fail "Zainstaluj openssl (sprawdza certyfikat OpenSearch)."
command -v curl >/dev/null 2>&1 || fail "Zainstaluj curl."

echo "== Logstash =="
# OpenSearch na tym samym serwerze: odpowiedzi bierzemy z jego instalacji.
local_os() { [ ! -f ../opensearch/.env ] || (ENV_FILE=../opensearch/.env; env_get "$1"); }
ask LOGSTASH_HOST "Adres tego serwera, pod którym połączy się rsyslog" "$(host_address)"
need_address "$LOGSTASH_HOST"
ask LOGSTASH_PORT "Port Logstasha" 5140
need_free_port "$LOGSTASH_PORT" tcp siemdb_logstash
ask OPENSEARCH_HOST "Adres OpenSearch" "$(local_os OPENSEARCH_HOST)"
need_address "$OPENSEARCH_HOST"
ask OPENSEARCH_PORT "Port OpenSearch" "$(local_os OPENSEARCH_PORT | grep . || echo 9200)"
need_port "$OPENSEARCH_PORT"
[ -n "$(env_get OPENSEARCH_PASSWORD)" ] || [ -z "$(local_os LOGSTASH_PASSWORD)" ] || env_set OPENSEARCH_PASSWORD "$(local_os LOGSTASH_PASSWORD)"
ask_secret OPENSEARCH_PASSWORD "Hasło użytkownika siemdb_logstash"
ask LOGSTASH_HEAP "Pamięć dla Logstasha" 512m

# Certyfikat CA: z instalacji obok albo z pliku porównanego z odciskiem, który pokazał install-opensearch.sh.
fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//'; }
if [ -f ../opensearch/secrets/certs/ca.crt ] && [ "$(local_os OPENSEARCH_HOST)" = "$OPENSEARCH_HOST" ]; then
    cat ../opensearch/secrets/certs/ca.crt > ca.crt
elif [ ! -s ca.crt ]; then
    ask OPENSEARCH_CA_SHA256 "Odcisk certyfikatu CA (SHA-256) z install-opensearch.sh"
    ask OPENSEARCH_CA_FILE "Ścieżka do pliku ca.crt skopiowanego z serwera OpenSearch (siem/opensearch/secrets/certs/ca.crt)"
    [ -f "$OPENSEARCH_CA_FILE" ] || fail "Nie ma pliku $OPENSEARCH_CA_FILE."
    [ "$(fingerprint "$OPENSEARCH_CA_FILE")" = "$OPENSEARCH_CA_SHA256" ] || fail "Odcisk pliku ca.crt nie zgadza się z podanym."
    cat "$OPENSEARCH_CA_FILE" > ca.crt
fi
chmod 644 ca.crt

echo "1/3 Sprawdzam połączenie z OpenSearch..."
# Nazwę host.docker.internal znają tylko kontenery (Docker Desktop); z hosta to ten sam komputer.
route=""
[ "$OPENSEARCH_HOST" != host.docker.internal ] || route="--connect-to ::127.0.0.1:"
code=$(printf 'user = "siemdb_logstash:%s"\n' "$OPENSEARCH_PASSWORD" | curl -sS -K - $route --cacert ca.crt --max-time 10 -o /dev/null -w '%{http_code}' "https://$OPENSEARCH_HOST:$OPENSEARCH_PORT/_cluster/health" || true)
case "$code" in
    200) ;;
    401) fail "OpenSearch odrzucił hasło użytkownika siemdb_logstash." ;;
    *) fail "Brak połączenia z https://$OPENSEARCH_HOST:$OPENSEARCH_PORT (kod ${code:-brak}). Sprawdź adres, port i zaporę." ;;
esac

echo "2/3 Budowanie obrazu (pierwszy raz kilka minut)..."
docker compose build -q
echo "3/3 Uruchamianie (około minuty)..."
docker compose up -d
wait_healthy siemdb_logstash 120

echo
# Z ./install.sh Logstash słucha tylko lokalnie i nie ma nic do zrobienia ręcznie.
[ "${SIEMDB_FROM_INSTALLER:-}" != 1 ] || { echo "Logstash działa (port $LOGSTASH_PORT tylko na tym serwerze)."; exit 0; }
echo "Logstash działa: $LOGSTASH_HOST:$LOGSTASH_PORT (TCP)"
echo "Połączenie rsyslog → Logstash nie jest szyfrowane. Port $LOGSTASH_PORT otwórz w zaporze tylko dla rsysloga."
echo "Następny krok: ./install-rsyslog.sh"

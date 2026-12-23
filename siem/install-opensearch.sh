#!/bin/sh
# SIEMDB - OpenSearch z Security Analytics (magazyn logów, detekcja, korelacja). Instaluje się pierwszy.
#
#   ./install-opensearch.sh          pyta o adres, port, pamięć i czas trzymania logów
#
# Bez pytań: OPENSEARCH_HOST=192.168.1.10 OPENSEARCH_PORT=9200 OPENSEARCH_HEAP=1g SIEM_RETENTION_DAYS=30 ./install-opensearch.sh
# Można uruchamiać ponownie: hasła, certyfikaty i dane zostają. Security Analytics jest częścią OpenSearch, nie ma osobnego kontenera.
set -eu
cd "$(dirname "$0")/opensearch"
. ../lib.sh
need_docker
command -v openssl >/dev/null 2>&1 || fail "Zainstaluj openssl (potrzebny do certyfikatów)."
command -v curl >/dev/null 2>&1 || fail "Zainstaluj curl."

echo "== OpenSearch + Security Analytics =="
ask OPENSEARCH_HOST "Adres tego serwera, pod którym połączą się Logstash i portal" "$(host_address)"
need_address "$OPENSEARCH_HOST"
ask OPENSEARCH_PORT "Port OpenSearch" 9200
need_free_port "$OPENSEARCH_PORT" tcp siemdb_opensearch
ask OPENSEARCH_HEAP "Pamięć dla OpenSearch (kontener zajmie mniej więcej 1,5 raza tyle)" 1g
case "$OPENSEARCH_HEAP" in *[!0-9gm]*|[gm]*|*[0-9]) fail "Pamięć podaj jak 1g albo 1536m." ;; esac
ask SIEM_RETENTION_DAYS "Po ilu dniach kasować logi" 30
case "$SIEM_RETENTION_DAYS" in *[!0-9]*|0*) fail "Liczba dni musi być większa od zera." ;; esac

# OpenSearch wymaga na Linuksie większego limitu map pamięci.
if [ "$(uname -s)" = Linux ] && [ "$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)" -lt 262144 ]; then
    echo "Ustawiam vm.max_map_count=262144 (wymagane przez OpenSearch)."
    if [ "$(id -u)" = 0 ]; then SUDO=""; else SUDO=sudo; fi
    $SUDO sysctl -q -w vm.max_map_count=262144 || fail "Ustaw ręcznie: sysctl -w vm.max_map_count=262144"
    echo "vm.max_map_count=262144" | $SUDO tee /etc/sysctl.d/90-siemdb-opensearch.conf >/dev/null
fi

IMAGE="opensearchproject/opensearch:$(env_get OPENSEARCH_VERSION | grep . || echo 3.10.1)"
echo "1/4 Pobieranie obrazu ($IMAGE)..."
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull -q "$IMAGE" >/dev/null

echo "2/4 Certyfikaty i konta..."
mkdir -p secrets/certs
chmod 755 secrets secrets/certs
C=secrets/certs
if [ ! -f "$C/ca.crt" ]; then
    (
        umask 077
        openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 -subj "/CN=SIEMDB CA" -keyout secrets/ca.key -out "$C/ca.crt" 2>/dev/null
    ) || fail "Nie udało się utworzyć certyfikatu CA."
fi
# Certyfikat serwera powstaje od nowa, gdy zmieni się adres.
if [ ! -f "$C/node.crt" ] || [ "$(cat secrets/node.host 2>/dev/null)" != "$OPENSEARCH_HOST" ]; then
    case "$OPENSEARCH_HOST" in *[!0-9.]*) san="DNS:$OPENSEARCH_HOST" ;; *) san="IP:$OPENSEARCH_HOST" ;; esac
    work=$(mktemp -d)
    printf 'subjectAltName=%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE\n' "$san" > "$work/ext"
    openssl req -newkey rsa:3072 -sha256 -nodes -subj "/CN=siemdb-node" -keyout "$work/key" -out "$work/csr" 2>/dev/null
    openssl x509 -req -sha256 -days 3650 -in "$work/csr" -CA "$C/ca.crt" -CAkey secrets/ca.key -set_serial "0x$(openssl rand -hex 12)" -extfile "$work/ext" -out "$work/crt" 2>/dev/null || fail "Nie udało się podpisać certyfikatu."
    openssl pkcs8 -topk8 -nocrypt -in "$work/key" -out "$work/pk8"
    # Pliki kluczy należą do użytkownika 1000 z kontenera; kopiuje je kontener, żeby nie wymagać roota na hoście.
    docker run --rm --user 0 --entrypoint sh -v "$work:/w:ro" -v "$PWD/$C:/c" "$IMAGE" -c \
        'cp /w/pk8 /c/node.key && cp /w/crt /c/node.crt && chown 1000:1000 /c/node.key /c/node.crt && chmod 600 /c/node.key && chmod 644 /c/node.crt /c/ca.crt'
    for part in ext key csr crt pk8; do rm -f "${work:?}/${part:?}"; done
    rmdir "$work"
    printf '%s' "$OPENSEARCH_HOST" > secrets/node.host
fi

new=0
if [ ! -f secrets/internal_users.yml ]; then
    if docker volume inspect siemdb_opensearch_data >/dev/null 2>&1; then
        fail "Dane OpenSearch (wolumen siemdb_opensearch_data) już istnieją, a brakuje plików z katalogu siem/opensearch/secrets. Przywróć je z kopii."
    fi
    new=1
    for user in ADMIN LOGSTASH PORTAL; do [ -n "$(env_get "${user}_PASSWORD")" ] || env_set "${user}_PASSWORD" "$(random_password)"; done
    hash_of() { SP=$1 docker run --rm -e SP --entrypoint bash "$IMAGE" plugins/opensearch-security/tools/hash.sh -env SP 2>/dev/null | grep '^\$2' | tail -n 1; }
    {
        printf -- '---\n_meta:\n  type: "internalusers"\n  config_version: 2\n\n'
        for row in "admin ADMIN" "siemdb_logstash LOGSTASH" "siemdb_portal PORTAL"; do
            set -- $row
            h=$(hash_of "$(env_get "$2_PASSWORD")")
            [ -n "$h" ] || exit 1
            printf '%s:\n  hash: "%s"\n  reserved: false\n' "$1" "$h"
            [ "$1" != admin ] || printf '  backend_roles: ["admin"]\n'
        done
    } > secrets/internal_users.tmp || fail "Nie udało się przygotować kont."
    docker run --rm --user 0 --entrypoint sh -v "$PWD/secrets:/s" "$IMAGE" -c 'mv /s/internal_users.tmp /s/internal_users.yml && chown 1000:1000 /s/internal_users.yml && chmod 600 /s/internal_users.yml'
fi

echo "3/4 Uruchamianie (pierwszy raz około minuty)..."
docker compose up -d
wait_healthy siemdb_opensearch 150

echo "4/4 Szablony indeksów i kasowanie starych logów..."
BASE="https://127.0.0.1:$OPENSEARCH_PORT"
# Hasło idzie przez stdin (plik konfiguracyjny curl), nie przez argumenty widoczne na liście procesów.
api() {
    printf 'user = "admin:%s"\n' "$(env_get ADMIN_PASSWORD)" | curl -sS -K - --cacert "$C/ca.crt" -X "$1" "$BASE/$2" -H 'Content-Type: application/json' ${3:+-d "$3"}
}
i=0
until api GET _cluster/health | grep -q '"status":"\(green\|yellow\)"'; do
    i=$((i + 1)); [ "$i" -le 60 ] || fail "OpenSearch nie przyjmuje zapytań. Sprawdź: docker logs siemdb_opensearch"; sleep 2
done
# Te same nazwy szablonów i zasad ma portal; "Uruchom detekcję" w portalu dopisze do nich pola reguł.
for kind in linux tools network portal; do
    template=$(sed "s/__KIND__/$kind/g" config/index-template.json)
    api PUT "_index_template/siem-$kind" "$template" | grep -q '"acknowledged":true' || fail "Nie udało się zapisać szablonu indeksów."
done
old=$(api GET _plugins/_ism/policies/siem-retention)
policy=$(sed "s/__DAYS__/$SIEM_RETENTION_DAYS/" config/retention.json)
query=""
case "$old" in *'"_seq_no"'*) query="?if_seq_no=$(echo "$old" | sed 's/.*"_seq_no":\([0-9]*\).*/\1/')&if_primary_term=$(echo "$old" | sed 's/.*"_primary_term":\([0-9]*\).*/\1/')" ;; esac
api PUT "_plugins/_ism/policies/siem-retention$query" "$policy" | grep -q '"_id"' || fail "Nie udało się ustawić czasu trzymania logów."

echo
echo "OpenSearch działa: https://$OPENSEARCH_HOST:$OPENSEARCH_PORT"
# Z ./install.sh portal dostaje hasło i certyfikat sam - nie ma czego przepisywać.
if [ "${SIEMDB_FROM_INSTALLER:-}" = 1 ]; then
    echo "Hasła są w siem/opensearch/.env i siem/opensearch/secrets - ./run.sh export dołącza je do kopii."
    exit 0
fi
echo
echo "  Logstash   użytkownik: siemdb_logstash   hasło: $(env_get LOGSTASH_PASSWORD)"
echo "  Portal     użytkownik: siemdb_portal     hasło: $(env_get PORTAL_PASSWORD)"
echo "  Certyfikat CA do wklejenia w portalu (Ustawienia → SIEM): siem/opensearch/secrets/certs/ca.crt"
echo "  Odcisk certyfikatu CA (SHA-256), do porównania przy instalacji Logstasha na innym serwerze:"
echo "  $(openssl x509 -in "$C/ca.crt" -noout -fingerprint -sha256 | sed 's/.*=//')"
echo
[ "$new" = 0 ] || echo "Hasła są też w pliku siem/opensearch/.env. Zrób kopię tego pliku i katalogu siem/opensearch/secrets."
echo "Otwórz port $OPENSEARCH_PORT w zaporze tylko dla Logstasha i portalu. Następny krok: ./install-logstash.sh"

#!/bin/sh
# Serwer WWW portalu: HTTP i HTTPS. Certyfikat i klucz są w bazie (klucz zaszyfrowany); tu trafiają tylko do katalogu roota
# wewnątrz kontenera. Po zmianie w Ustawieniach (znacznik storage/tls.flag) Apache wczytuje nowy certyfikat bez zrywania połączeń.
set -u
DIR=/etc/apache2/siemdb
FLAG=/var/www/app/storage/tls.flag
export SIEMDB_HTTP="${SYSMON_LISTEN:-80}" SIEMDB_HTTPS="${SYSMON_LISTEN_TLS:-443}"
# Tryb mod_security: On (blokuje), DetectionOnly (tylko zapis, domyślnie), Off. Inna wartość = DetectionOnly.
case "${SIEMDB_WAF:-}" in
    On|on) SIEMDB_WAF=On ;;
    Off|off) SIEMDB_WAF=Off ;;
    *) SIEMDB_WAF=DetectionOnly ;;
esac
export SIEMDB_WAF
# Automatyzacja (n8n): adres usługi, do której Apache przekazuje /automation/.
export SIEMDB_N8N="${SYSMON_N8N_URL:-http://automation:5678}"
umask 022
mkdir -p "$DIR" && chmod 700 "$DIR"

portal() { runuser -u www-data -- php /var/www/app/cli/tls.php "$@"; }
fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//'; }
config_ok() { ( . /etc/apache2/envvars; apache2 -t -DSIEMDB_TLS ) >/dev/null 2>&1; }
say() { echo "[siemdb-web] $*"; }

# Pobiera certyfikat z bazy i podmienia go, jeśli Apache przyjmie konfigurację. 1 = baza jeszcze nie odpowiada.
load() {
    ( umask 077; portal --export > "$DIR/new.pem" 2>/dev/null ) || return 1
    openssl x509 -in "$DIR/new.pem" -noout 2>/dev/null || return 1
    cp -p "$DIR/current.pem" "$DIR/old.pem"
    mv "$DIR/new.pem" "$DIR/current.pem"
    error=""
    if ! config_ok; then
        mv "$DIR/old.pem" "$DIR/current.pem"
        error=config
        say "Apache odrzucił certyfikat z bazy - zostaje poprzedni."
    fi
    rm -f "$DIR/old.pem"
}

watch() {
    loaded=$1
    while :; do
        if [ "$loaded" = 0 ] || [ "$FLAG" -nt "$DIR/seen" ]; then
            touch "$DIR/seen"
            if load; then
                loaded=1
                kill -USR1 "$(cat /var/run/apache2/apache2.pid 2>/dev/null)" 2>/dev/null
                sleep 1
                portal --applied="$(fingerprint "$DIR/current.pem")" --error="$error"
            else
                loaded=0
                sleep 10
            fi
        fi
        sleep 2
    done
}

# Port zajęty przez inny program: portal ma działać dalej po HTTP, zamiast nie wystartować wcale.
if ! php -r '$s = @stream_socket_server("tcp://0.0.0.0:" . $argv[1]); exit($s ? 0 : 1);' "$SIEMDB_HTTPS"; then
    say "Port $SIEMDB_HTTPS jest zajęty - HTTPS wyłączony."
    portal --applied= --error=port 2>/dev/null
    exec apache2-foreground
fi

# Tymczasowy certyfikat na czas, zanim odpowie baza.
[ -s "$DIR/current.pem" ] || ( umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -keyout "$DIR/k.pem" -out "$DIR/c.pem" 2>/dev/null
    cat "$DIR/k.pem" "$DIR/c.pem" > "$DIR/current.pem"; rm -f "$DIR/k.pem" "$DIR/c.pem" )
touch "$DIR/seen"
watch 0 &
exec apache2-foreground -DSIEMDB_TLS

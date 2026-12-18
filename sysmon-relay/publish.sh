#!/bin/sh
# Buduje sysmon-relay.zip - katalog agenta do pobrania z menu „Agent relay” w portalu.
#
#   sh sysmon-relay/publish.sh
#
# Co robi:
#  1. odświeża w katalogu sysmon-relay kopie silnika (app/), skryptu agenta (agent/) i instrukcji (README.md)
#     z głównego projektu,
#  2. pakuje katalog do public/downloads/sysmon-relay.zip,
#  3. pomija dane wrażliwe i lokalne: .env, config/targets.json, config/agent.json, config/tls/, data/, cache Pythona.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$ROOT/public/downloads"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ ! -f "$ROOT/app/probe_bootstrap.php" ] || [ ! -f "$ROOT/agent/sysmon-agent.sh" ]; then
    echo "Nie znaleziono projektu SysMon w $ROOT (brak app/probe_bootstrap.php albo agent/sysmon-agent.sh)." >&2
    exit 1
fi

# 1. Kopie z projektu
mkdir -p "$HERE/app/cli" "$HERE/agent"
rsync -a --delete "$ROOT/app/config/" "$HERE/app/config/"
rsync -a --delete "$ROOT/app/lib/" "$HERE/app/lib/"
cp "$ROOT/app/probe_bootstrap.php" "$HERE/app/probe_bootstrap.php"
cp "$ROOT/app/cli/relay_scan.php" "$HERE/app/cli/relay_scan.php"
cp "$ROOT/app/cli/relay_rce.php" "$HERE/app/cli/relay_rce.php"
cp "$ROOT/agent/sysmon-agent.sh" "$HERE/agent/sysmon-agent.sh"
cp "$ROOT/app/help/05b-relay.md" "$HERE/README.md"

# 2. Katalog do spakowania (bez danych wrażliwych)
rsync -a \
    --exclude '.env' \
    --exclude 'config/targets.json' \
    --exclude 'config/agent.json' \
    --exclude 'config/tls/' \
    --exclude 'data/' \
    --exclude '__pycache__/' \
    --exclude '*.pyc' \
    --exclude '.DS_Store' \
    --exclude 'publish.sh' \
    "$HERE/" "$TMP/sysmon-relay/"

# 3. Zip
mkdir -p "$OUT"
rm -f "$OUT/sysmon-relay.zip"
(cd "$TMP" && zip -r -q "$OUT/sysmon-relay.zip" sysmon-relay)
echo "Gotowe: $OUT/sysmon-relay.zip ($(du -h "$OUT/sysmon-relay.zip" | cut -f1))"

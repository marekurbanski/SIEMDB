#!/bin/sh
# Aktualizacja SIEMDB z repozytorium git. Działa w kontenerze sysmon_updater (przycisk w Ustawieniach albo ./run.sh update).
#
#   check    pobiera listę zmian, niczego nie zmienia
#   update   kopia bazy -> nowe pliki -> obrazy -> migracja bazy -> sprawdzenie; przy błędzie wraca poprzednia wersja i baza
#   resume   po przerwanej aktualizacji (np. restart hosta)
#
# Zmieniają się tylko pliki z repozytorium. Baza, app/storage (klucz, załączniki) i .env nie są nadpisywane.
set -u
cd "${SYSMON_DIR:?}" || exit 1
. scripts/lib.sh
umask 022

OUT=update/out
P=$(prefix)
BRANCH=$(env_get SYSMON_UPDATE_BRANCH); BRANCH=${BRANCH:-main}
export GIT_ASKPASS="$PWD/scripts/git-askpass.sh" GIT_TERMINAL_PROMPT=0
OWNER=$(stat -c '%u:%g' .)

g() { git -c safe.directory='*' -c core.fileMode=false "$@"; }
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$OUT/update.log"; }

# status <stan> <komunikat>  - zapis atomowy, portal czyta ten plik
status() {
    remote=$(g rev-parse -q --verify "refs/remotes/origin/$BRANCH" 2>/dev/null || true)
    behind=0; changes='[]'; newver=""
    if [ -n "$remote" ]; then
        behind=$(g rev-list --count "HEAD..$remote" 2>/dev/null || echo 0)
        newver=$(g show "$remote:VERSION" 2>/dev/null | head -c 40 | tr -d '\n')
        changes=$(g log -50 --format='%h%x09%cs%x09%s' "HEAD..$remote" 2>/dev/null | jq -R -s 'split("\n") | map(select(length > 0) | split("\t") | {hash: .[0], date: .[1], subject: (.[2:] | join(" "))})')
    fi
    jq -n --arg state "$1" --arg message "$2" --arg version "$(head -c 40 VERSION | tr -d '\n')" --arg commit "$(g rev-parse --short HEAD 2>/dev/null)" \
        --arg date "$(g log -1 --format=%cs 2>/dev/null)" --arg newver "$newver" --arg branch "$BRANCH" --argjson behind "${behind:-0}" --argjson changes "${changes:-[]}" \
        --arg time "$(date '+%Y-%m-%d %H:%M')" \
        '{state: $state, message: $message, version: $version, commit: $commit, commit_date: $date, new_version: $newver, branch: $branch, behind: $behind, changes: $changes, time: $time}' \
        > "$OUT/status.json.tmp" && chmod 644 "$OUT/status.json.tmp" && mv "$OUT/status.json.tmp" "$OUT/status.json"
}
fail() { log "BŁĄD: $1"; status error "$1"; exit 1; }
# Rezygnacja, zanim zmieniły się jakiekolwiek pliki.
# Stop przed startem: po przerwaniu Docker może jeszcze kończyć poprzednie zatrzymywanie.
abort() { rm -f "$OUT/maintenance"; docker stop -t 20 "${P}_scheduler" >/dev/null 2>&1; docker start "${P}_scheduler" >/dev/null 2>&1; fail "$1 Nic nie zmieniono."; }
step() { log "$1"; status running "$1"; }

# Pliki zapisane przez roota w kontenerze oddajemy właścicielowi katalogu.
fix_owner() {
    g ls-files -z | xargs -0 -r chown -h "$OWNER" 2>/dev/null
    chown -R "$OWNER" .git backups 2>/dev/null
    return 0
}

fetch() {
    url=$(g config --get remote.origin.url || true)
    [ -n "$url" ] || fail "Ta instalacja nie ma ustawionego repozytorium (git remote origin)."
    # Kontener nie ma kluczy SSH hosta, więc adres git@host:repo zamieniamy na https.
    case "$url" in git@*:*) url="https://$(echo "${url#git@}" | sed 's/:/\//')" ;; esac
    if ! g fetch --no-tags "$url" "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH" > "$OUT/fetch.log" 2>&1; then
        cat "$OUT/fetch.log" >> "$OUT/update.log"
        hint=$(tail -n 1 "$OUT/fetch.log" | cut -c1-200)
        fix_owner
        fail "Nie udało się pobrać zmian z repozytorium: $hint. Przy prywatnym repozytorium sprawdź SYSMON_GIT_TOKEN w .env."
    fi
    fix_owner
    date +%s > "$OUT/checked"
}

# Uruchamia kod, który leży na dysku. $1 = "build", gdy zmieniły się obrazy.
start_app() {
    # Po powrocie do wersji sprzed 2.0 w pliku nie ma usługi tunnel. Bez zmiany obrazu tunelu nie ruszamy - agenty zostają połączone.
    if [ "$1" = build ]; then
        tunnel=$(compose_app config --services 2>/dev/null | grep -x tunnel || true)
        # shellcheck disable=SC2086
        compose_app build app scheduler term $tunnel >> "$OUT/update.log" 2>&1 || return 1
        [ -z "$tunnel" ] || { tunnel_ports; compose_app up -d --no-deps tunnel >> "$OUT/update.log" 2>&1 || log "Tunel agentów relay nie wystartował - szczegóły w logu."; }
    fi
    compose_app up -d --no-deps --force-recreate app scheduler term >> "$OUT/update.log" 2>&1 || return 1
    # Automatyzacja (n8n): przy pierwszej aktualizacji do 2.9 pobiera obraz (ok. 2 GB). Nowy kontener wczytuje też nowe bloki SIEMDB.
    if compose_app config --services 2>/dev/null | grep -qx automation; then
        compose_app up -d --no-deps --force-recreate automation >> "$OUT/update.log" 2>&1 || log "Automatyzacja (n8n) nie wystartowała - szczegóły w logu. Portal działa bez niej."
    fi
}

# Składniki SIEM z tego katalogu (siem/logstash, siem/rsyslog) startują od nowa, gdy zmieniły się ich pliki -
# inaczej działałaby dalej stara konfiguracja. Błąd nie cofa aktualizacji portalu.
siem_refresh() {
    for c in logstash rsyslog; do
        [ -f "siem/$c/.env" ] && docker ps -a --format '{{.Names}}' | grep -qx "siemdb_$c" || continue
        g diff --quiet "$1" "$2" -- "siem/$c" && continue
        step "Uruchamiam od nowa SIEM: $c…"
        (cd "siem/$c" && docker compose up -d --build --force-recreate) >> "$OUT/update.log" 2>&1 \
            || log "SIEM ($c) nie wystartował po aktualizacji - szczegóły w logu."
    done
}

migrate() {
    i=0
    until docker exec "${P}_app" php -r 'exit(0);' >/dev/null 2>&1; do
        i=$((i + 1)); [ "$i" -le 30 ] || return 1; sleep 1
    done
    docker exec -u www-data "${P}_app" php /var/www/app/cli/migrate.php "$(g rev-parse HEAD)" >> "$OUT/update.log" 2>&1
}

healthy() {
    i=0
    while [ "$i" -lt 15 ]; do
        code=$(docker exec "${P}_app" curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(app_inner_port)/index.php?page=login&health=1" 2>/dev/null)
        [ "$code" = 200 ] && return 0
        i=$((i + 1)); sleep 2
    done
    log "Strona logowania odpowiada kodem ${code:-brak}."
    return 1
}

images_changed() { ! g diff --quiet "$1" "$2" -- docker term docker-compose.yml docker-compose.host.yml; }

# Powrót do poprzedniej wersji plików i bazy. Dane z przerwy technicznej nie giną, bo portal i skany wtedy nie zapisują.
rollback() {
    reason="$1"; old=$(sed -n 1p "$OUT/maintenance"); backup=$(sed -n 2p "$OUT/maintenance"); now=$(g rev-parse HEAD)
    log "Wycofuję aktualizację: $reason"
    status running "Coś poszło nie tak – przywracam poprzednią wersję…"
    if [ "$old" != "$now" ]; then
        g reset --hard "$old" >> "$OUT/update.log" 2>&1
        fix_owner
    fi
    ok=1
    mode=""; images_changed "$old" "$now" && mode=build
    start_app "$mode" || ok=0
    if [ -n "$backup" ] && [ -f "$backup" ]; then
        db_restore "$backup" >> "$OUT/update.log" 2>&1 || ok=0
    fi
    healthy || ok=0
    if [ "$ok" = 1 ]; then
        rm -f "$OUT/maintenance"
        fail "Aktualizacja nie powiodła się ($reason). Przywrócono poprzednią wersję i bazę – portal działa jak wcześniej."
    fi
    rm -f "$OUT/maintenance"
    fail "Aktualizacja nie powiodła się ($reason), a pełne przywrócenie też zgłosiło błąd. Kopia bazy: ${backup:-brak}. Szczegóły: update/out/update.log."
}

do_update() {
    : > "$OUT/update.log"
    step "Sprawdzam repozytorium…"
    fetch
    old=$(g rev-parse HEAD); new=$(g rev-parse "refs/remotes/origin/$BRANCH")
    if g merge-base --is-ancestor "$new" "$old"; then
        status ok "Masz najnowszą wersję."
        return
    fi
    current=$(g symbolic-ref --short -q HEAD || echo "bez gałęzi")
    [ "$current" = "$BRANCH" ] || fail "Ta instalacja jest na gałęzi „$current”, a aktualizacje są z „$BRANCH”. Nic nie zmieniono."
    dirty=$(g status --porcelain --untracked-files=no | cut -c4- | head -n 5 | paste -sd, -)
    [ -z "$dirty" ] || fail "Pliki programu zostały zmienione ręcznie na tym hoście: $dirty. Nic nie zmieniono."
    g merge-base --is-ancestor "$old" "$new" || fail "Ta instalacja ma własne commity, których nie ma w repozytorium. Nic nie zmieniono."
    wait_for_db || fail "Baza nie odpowiada. Nic nie zmieniono."

    # Od tej chwili portal pokazuje przerwę, a skany czekają. 1. wiersz: poprzedni commit, 2.: kopia bazy (gdy gotowa).
    printf '%s\n' "$old" > "$OUT/maintenance"
    docker stop -t 20 "${P}_scheduler" >/dev/null 2>&1      # trwający skan nie może pisać do bazy po zrobieniu kopii
    step "Robię kopię bazy…"
    mkdir -p backups
    backup="backups/przed-aktualizacja-$(date +%Y%m%d-%H%M%S).sql.gz"
    db_dump "$backup" || abort "Nie udało się zrobić kopii bazy (może brakuje miejsca)."
    printf '%s\n%s\n' "$old" "$backup" > "$OUT/maintenance"
    log "Kopia bazy: $backup"

    step "Pobieram nowe pliki…"
    if ! g merge --ff-only "$new" >> "$OUT/update.log" 2>&1; then
        abort "Git nie mógł podmienić plików – szczegóły w logu."
    fi
    fix_owner
    finish "$old" "$new"
}

# Druga połowa aktualizacji: pliki są już nowe.
finish() {
    mode=""
    if images_changed "$1" "$2"; then mode=build; step "Przebudowuję kontenery (kilka minut)…"; else step "Uruchamiam nową wersję…"; fi
    start_app "$mode" || rollback "nie udało się uruchomić kontenerów"
    step "Aktualizuję strukturę bazy…"
    migrate || rollback "migracja bazy zgłosiła błąd"
    step "Sprawdzam, czy portal działa…"
    healthy || rollback "portal nie odpowiada po aktualizacji"
    rm -f "$OUT/maintenance"
    siem_refresh "$1" "$2"
    # Zostaje 5 ostatnich kopii sprzed aktualizacji.
    ls -1t backups/przed-aktualizacja-*.sql.gz 2>/dev/null | tail -n +6 | while read -r f; do rm -f "$f"; done
    log "Zaktualizowano do $(cat VERSION) ($(g rev-parse --short HEAD))."
    status ok "Zaktualizowano do wersji $(cat VERSION)."
    if ! g diff --quiet "$1" "$2" -- docker/updater.Dockerfile docker-compose.yml; then
        # Ten kontener nie może podmienić sam siebie - robi to jednorazowy pomocnik.
        docker run -d --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" "${P}-updater" \
            sh -c 'sleep 3; docker compose -f docker-compose.yml up -d --build --no-deps updater' >> "$OUT/update.log" 2>&1
    fi
}

case "${1:-check}" in
    check)
        status checking "Sprawdzam…"
        fetch
        if [ "$(g rev-list --count "HEAD..refs/remotes/origin/$BRANCH")" -gt 0 ]; then status available "Jest nowa wersja."; else status ok "Masz najnowszą wersję."; fi
        ;;
    update) do_update ;;
    resume)
        old=$(sed -n 1p "$OUT/maintenance"); now=$(g rev-parse HEAD)
        if [ "$old" = "$now" ]; then
            abort "Poprzednia aktualizacja została przerwana na samym początku."
        fi
        log "Wznawiam przerwaną aktualizację."
        wait_for_db || true
        finish "$old" "$now"
        ;;
    *) echo "Użycie: update.sh check|update|resume" >&2; exit 2 ;;
esac

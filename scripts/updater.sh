#!/bin/sh
# Pętla kontenera aktualizacji: co 3 s sprawdza, czy portal zostawił prośbę, co 12 h sam sprawdza, czy jest nowa wersja.
cd "${SYSMON_DIR:?}" || exit 1
mkdir -p update/in update/out
next_check=$(( $(date +%s) + 20 ))

# Restart w trakcie aktualizacji (np. wyłączenie hosta): dokończ albo wycofaj, zanim zrobisz cokolwiek innego.
[ ! -f update/out/maintenance ] || sh scripts/update.sh resume

# Aktualizacja ze starszej wersji uruchamia tylko usługi, które tamta znała - tunel agentów relay dokładamy tutaj.
. scripts/lib.sh
if docker inspect "$(prefix)_app" >/dev/null 2>&1 && ! docker inspect "$(prefix)_tunnel" >/dev/null 2>&1; then
    tunnel_ports
    compose_app up -d --build --no-deps tunnel >> update/out/update.log 2>&1 || echo "Tunel agentów relay nie wystartował - zobacz update/out/update.log"
fi

while true; do
    date +%s > update/out/alive
    action=""
    if [ -f update/in/request ]; then
        # Liczy się tylko jedno z dwóch słów; reszta zawartości jest ignorowana.
        [ -L update/in/request ] || action=$(head -c 16 update/in/request | tr -cd 'a-z')
        rm -f update/in/request
    elif [ "$(date +%s)" -ge "$next_check" ]; then
        action=check
    fi
    case "$action" in
        check|update)
            sh scripts/update.sh "$action"
            exec sh scripts/updater.sh      # po aktualizacji działa już nowa wersja tego skryptu
            ;;
    esac
    sleep 3
    # exec zeruje licznik, więc kolejne samodzielne sprawdzenie wypada 12 h po ostatnim
    [ -f update/out/checked ] && next_check=$(( $(cat update/out/checked) + 43200 ))
done

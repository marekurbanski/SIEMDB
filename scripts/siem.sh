# SIEM przy instalacji portalu (POSIX sh, wczytywany przez install.sh): OpenSearch z Security Analytics, Logstash i rsyslog
# na tym samym serwerze, a potem portal podłączony do nich bez ręcznego wpisywania czegokolwiek.
# Pytania padają na początku instalacji (siem_ask), instalacja idzie po uruchomieniu portalu (siem_install).
# Wybór zapisuje SYSMON_SIEM w .env; kolejne ./run.sh tylko pilnują, żeby kontenery SIEM działały.

# yes_no "Pytanie" T|N - Enter wybiera wartość domyślną. Bez terminala zwraca domyślną.
yes_no() {
    [ -t 0 ] || { [ "$2" = T ]; return; }
    hint="[T/n]"; [ "$2" = T ] || hint="[t/N]"
    while :; do
        printf "%s %s: " "$1" "$hint"
        if ! read -r yn_answer; then echo; echo "Przerwano." >&2; exit 1; fi
        case "${yn_answer:-$2}" in [TtYy]*) return 0 ;; [Nn]*) return 1 ;; esac
        echo "Odpowiedz t (tak) albo n (nie)."
    done
}

# Czy port UDP jest zajęty (kontener Dockera albo nasłuch na hoście).
udp_port_taken() {
    docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' | grep -q ":$1->[0-9]*/udp" && return 0
    if command -v ss >/dev/null 2>&1; then
        ss -lunH 2>/dev/null | awk '{print $4}' | grep -q "[:.]$1\$"
        return
    fi
    if command -v netstat >/dev/null 2>&1; then
        netstat -an 2>/dev/null | grep -i '^udp' | awk '{print $4}' | grep -q "[:.]$1\$"
        return
    fi
    return 1
}

# Port syslog musi być wolny i w TCP, i w UDP.
syslog_port_taken() { port_taken "$1" || udp_port_taken "$1"; }

siem_env() { [ ! -f "siem/$1/.env" ] || sed -n "s/^$2=//p" "siem/$1/.env" | tail -n 1; }
siem_installed() { [ -f siem/opensearch/.env ] && docker ps -a --format '{{.Names}}' | grep -qx siemdb_opensearch; }

# Pamięć dostępna dla kontenerów (MB) i wolne miejsce tam, gdzie Docker trzyma dane (GB).
mem_available_mb() {
    if [ -r /proc/meminfo ]; then
        awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo
    else
        echo $(( $(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0) / 1048576 ))
    fi
}
disk_free_gb() {
    # Docker Desktop trzyma dane w maszynie wirtualnej - wtedy liczy się dysk tego komputera.
    d=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)
    [ -n "$d" ] && [ -d "$d" ] || d=/
    df -Pk "$d" 2>/dev/null | awk 'NR == 2 {print int($4 / 1048576)}' | grep . || echo 0
}

# ask_number "Pytanie" DOMYŚLNA MIN MAX - wynik w $asked_number.
ask_number() {
    asked_number=$2
    [ -t 0 ] || return 0
    while :; do
        printf "%s [%s]: " "$1" "$2"
        if ! read -r asked_number; then echo; echo "Przerwano." >&2; exit 1; fi
        asked_number=${asked_number:-$2}
        case "$asked_number" in ''|*[!0-9]*) ;; *) [ "$asked_number" -lt "$3" ] || [ "$asked_number" -gt "$4" ] || return 0 ;; esac
        echo "Podaj liczbę od $3 do $4."
    done
}

# siem_ask - decyzja i odpowiedzi, zanim zacznie się długa instalacja. Ustawia siem_do=install|start|no.
siem_ask() {
    siem_do=no
    choice=${siem_choice:-$(env_get SYSMON_SIEM)}
    if siem_installed && [ "$choice" != no ]; then
        env_set SYSMON_SIEM yes
        # Zainstalowany: przy zwykłym ./run.sh tylko uruchamiamy; --siem instaluje ponownie z zapisanymi odpowiedziami.
        if [ "${siem_choice:-}" = yes ]; then siem_do=install; else siem_do=start; return 0; fi
    fi
    mem=$(mem_available_mb); disk=$(disk_free_gb)
    if [ -z "$choice" ]; then
        [ -t 0 ] || { env_set SYSMON_SIEM no; return 0; }
        echo ""
        echo "SIEM zbiera logi z urządzeń, serwerów i portalu, wykrywa ataki (reguły Sigma) i tworzy incydenty w portalu."
        echo "Instaluje OpenSearch, Logstash i rsyslog na tym serwerze. Potrzebuje około 3 GB RAM i 5 GB dysku plus miejsce na logi."
        echo "Ten serwer: wolne ${mem} MB RAM, ${disk} GB na dysku Dockera."
        default=T
        if [ "$mem" -lt 3000 ] || [ "$disk" -lt 10 ]; then
            echo "UWAGA: za mało zasobów (zalecane co najmniej 3000 MB RAM i 10 GB dysku) - domyślnie nie instaluję."
            default=N
        fi
        if yes_no "Zainstalować i skonfigurować SIEM?" "$default"; then choice=yes; else choice=no; fi
    fi
    env_set SYSMON_SIEM "$choice"
    [ "$choice" = yes ] || return 0
    siem_do=install

    # Porty: zapisane przy wcześniejszej instalacji albo pierwsze wolne. HTTP i HTTPS portalu nie mogą się powtórzyć.
    taken="$(env_get SYSMON_HTTP_PORT) $(env_get SYSMON_HTTPS_PORT) ${want_http:-} ${want_https:-}"
    siem_os_port=$(siem_env opensearch OPENSEARCH_PORT)
    if [ -z "$siem_os_port" ]; then
        # shellcheck disable=SC2086
        d=$(free_port 9200 $taken)
        if [ -t 0 ]; then ask_port "Port OpenSearch (portal łączy się z nim po HTTPS)" "$d" $taken; d=$asked_port; fi
        siem_os_port=$d
    fi
    siem_ls_port=$(siem_env logstash LOGSTASH_PORT)
    # shellcheck disable=SC2086
    [ -n "$siem_ls_port" ] || siem_ls_port=$(free_port 5140 $taken "$siem_os_port")
    siem_sys_port=$(siem_env rsyslog RSYSLOG_PORT)
    if [ -z "$siem_sys_port" ]; then
        d=514
        if syslog_port_taken 514; then
            d=5514
            while syslog_port_taken "$d" || [ "$d" = "$siem_os_port" ] || [ "$d" = "$siem_ls_port" ]; do d=$((d + 1)); done
            echo "Port 514 (standardowy syslog) jest zajęty - proponuję $d."
        fi
        while [ -t 0 ]; do
            printf "Port syslog, na który urządzenia wyślą logi (UDP i TCP) [%s]: " "$d"
            if ! read -r a; then echo; echo "Przerwano." >&2; exit 1; fi
            a=${a:-$d}
            if ! valid_port "$a"; then echo "Podaj liczbę od 1 do 65535."
            elif [ "$a" != "$d" ] && syslog_port_taken "$a"; then echo "Port $a jest zajęty (TCP albo UDP) - podaj inny."
            elif [ "$a" = "$siem_os_port" ] || [ "$a" = "$siem_ls_port" ]; then echo "Port $a jest już przypisany do SIEM - podaj inny."
            else d=$a; break; fi
        done
        siem_sys_port=$d
    fi
    siem_days=$(siem_env opensearch SIEM_RETENTION_DAYS)
    if [ -z "$siem_days" ]; then
        # Bez szacunku dziennej ilości logów nie da się policzyć miejsca; 30 dni to bezpieczny początek, zmiana w Ustawieniach → SIEM.
        ask_number "Po ilu dniach kasować logi w SIEM" 30 1 3650
        siem_days=$asked_number
    fi
    siem_heap=$(siem_env opensearch OPENSEARCH_HEAP)
    [ -n "$siem_heap" ] || { siem_heap=1g; [ "$mem" -lt 12000 ] || siem_heap=2g; }
}

# siem_install - po uruchomieniu portalu: instalacja składników i podłączenie portalu.
siem_install() {
    case "${siem_do:-no}" in
        start)
            for c in opensearch logstash rsyslog; do
                [ ! -f "siem/$c/.env" ] || (cd "siem/$c" && docker compose up -d >/dev/null 2>&1) || echo "UWAGA: nie wystartował składnik SIEM: $c (docker compose w siem/$c)." >&2
            done
            return 0 ;;
        install) ;;
        *) return 0 ;;
    esac
    # Docker Desktop: kontenery widzą ten komputer jako host.docker.internal; urządzenia z sieci - po adresie w LAN.
    h=$(siem_env opensearch OPENSEARCH_HOST)
    if [ -z "$h" ]; then
        case "$(docker info --format '{{.OperatingSystem}}' 2>/dev/null)" in *"Docker Desktop"*) h=host.docker.internal ;; *) h=$(host_address) ;; esac
    fi
    dev=$h
    [ "$h" != host.docker.internal ] || dev=$(host_address)
    echo ""
    echo "SIEM 1/4 OpenSearch z Security Analytics (pierwszy raz kilka minut)..."
    OPENSEARCH_HOST=$h OPENSEARCH_PORT=$siem_os_port OPENSEARCH_HEAP=$siem_heap SIEM_RETENTION_DAYS=$siem_days SIEMDB_FROM_INSTALLER=1 \
        sh siem/install-opensearch.sh </dev/null || { siem_failed opensearch; return 0; }
    echo "SIEM 2/4 Logstash..."
    # Logstash słucha tylko lokalnie: rsyslog z tego serwera łączy się z nim siecią kontenerów.
    (cd siem/logstash && { grep -q '^LOGSTASH_BIND=' .env 2>/dev/null || { (umask 077; touch .env); echo "LOGSTASH_BIND=127.0.0.1" >> .env; }; })
    LOGSTASH_HOST=$h LOGSTASH_PORT=$siem_ls_port LOGSTASH_HEAP=512m OPENSEARCH_HOST=$h OPENSEARCH_PORT=$siem_os_port SIEMDB_FROM_INSTALLER=1 \
        sh siem/install-logstash.sh </dev/null || { siem_failed logstash; return 0; }
    echo "SIEM 3/4 rsyslog..."
    RSYSLOG_HOST=$h RSYSLOG_PORT=$siem_sys_port LOGSTASH_HOST=$h LOGSTASH_PORT=$siem_ls_port SIEMDB_FROM_INSTALLER=1 \
        sh siem/install-rsyslog.sh </dev/null || { siem_failed rsyslog; return 0; }
    echo "SIEM 4/4 Podłączam portal (połączenie, logi portalu, adres dla urządzeń, detekcja)..."
    ca=$(awk '{printf "%s\\n", $0}' siem/opensearch/secrets/certs/ca.crt)
    printf '{"url":"https://%s:%s","user":"siemdb_portal","password":"%s","ca":"%s","syslog_host":"%s","syslog_port":%s,"device_host":"%s","retention":%s}' \
        "$h" "$siem_os_port" "$(siem_env opensearch PORTAL_PASSWORD)" "$ca" "$h" "$siem_sys_port" "$dev" "$siem_days" \
        | docker exec -i -u www-data "$(prefix)_app" php /var/www/app/cli/siem-setup.php \
        || echo "UWAGA: portal nie dokończył konfiguracji SIEM - sprawdź Ustawienia → SIEM." >&2
    siem_summary="SIEM: logi z urządzeń wysyłaj na $dev port $siem_sys_port (UDP albo TCP). OpenSearch: https://$h:$siem_os_port."
}

siem_failed() {
    echo "UWAGA: instalacja SIEM ($1) nie powiodła się. Portal działa bez SIEM. Ponów później: ./install.sh --siem" >&2
}

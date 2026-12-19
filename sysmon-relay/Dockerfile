# SysMon - agent relay. Ten sam obraz na Linux, Windows i macOS (Docker Desktop).
# Zmiana tego pliku albo launcher.py = podnieś "image" w version.json (agent nie podmieni ich sam, trzeba ./start.sh).
FROM php:8.2-cli

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 openssh-client telnet sshpass openssl ca-certificates iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Silnik skanów (ten sam kod co portal i sonda), skrypt zbierający dane z hostów oraz agent.
# To wersja startowa; nowsze agent pobiera z portalu do /data/code.
COPY app /app/app
COPY agent /app/agent
COPY launcher.py sysmon_relay.py sysmon_term.py package.json /app/

# Konfiguracja, certyfikat, kolejka i aktualizacje są na zewnątrz obrazu (katalogi config/ i data/ obok pliku compose).
VOLUME ["/config", "/data"]
EXPOSE 8443

ENTRYPOINT ["python3", "-B", "/app/launcher.py"]
CMD ["/config/agent.json"]

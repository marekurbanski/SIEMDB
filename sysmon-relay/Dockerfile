# SysMon - agent relay (łańcuch agentów). Ten sam obraz na Linux, Windows i macOS (Docker Desktop).
FROM php:8.2-cli

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 openssh-client sshpass openssl ca-certificates iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Silnik skanów (ten sam kod co portal i sonda) oraz agent.
COPY app /app/app
# Skrypt zbierający dane z hostów Linux/ESXi (wysyłany przez SSH); kopia z projektu SysMon.
COPY agent /app/agent
COPY sysmon_relay.py /app/sysmon_relay.py

# Konfiguracja, certyfikat i kolejka są na zewnątrz obrazu (katalogi config/ i data/ obok pliku compose).
VOLUME ["/config", "/data"]
EXPOSE 8443

ENTRYPOINT ["python3", "/app/sysmon_relay.py"]
CMD ["/config/agent.json"]

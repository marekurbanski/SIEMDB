# SysMon - agent relay: serwer SSH dla portalu, tunel i uruchamianie skryptów. Linux, Windows i macOS (Docker Desktop).
# Skrypty (app/, agent/, sysmon_relay.py) portal wymienia sam przez tunel. Zmiana tego pliku, launcher.py albo gate.py
# wymaga nowego obrazu: podnieś "image" w version.json, a portal poprosi o pobranie paczki.
FROM php:8.2-cli

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 openssh-client openssh-server sshpass ca-certificates iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*

COPY launcher.py gate.py /opt/sysmon/
# Wersja startowa skryptów; nowsze leżą w /data/code.
COPY app /app/app
COPY agent /app/agent
COPY sysmon_relay.py package.json /app/

# Klucze i ustawienia (config/) oraz kolejka i skrypty (data/) są na zewnątrz obrazu.
VOLUME ["/config", "/data"]

ENTRYPOINT ["python3", "-B", "/opt/sysmon/launcher.py"]

FROM python:3.12-slim

# ssh i telnet to klienty konsoli; skrypt działa tylko na stdlib Pythona.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client telnet \
    && rm -rf /var/lib/apt/lists/*

COPY sysmon_term.py /opt/sysmon/sysmon_term.py

USER nobody
EXPOSE 7681
CMD ["python3", "/opt/sysmon/sysmon_term.py"]

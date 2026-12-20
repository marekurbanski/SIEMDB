FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends rsyslog && rm -rf /var/lib/apt/lists/*
COPY rsyslog.conf /etc/rsyslog.conf
EXPOSE 5514/udp 5514/tcp
CMD ["rsyslogd", "-n", "-iNONE"]

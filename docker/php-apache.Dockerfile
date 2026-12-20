FROM php:8.2-apache

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass nmap libcap2-bin iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    # nmap służy skanowi głębokiemu; cap_net_raw pozwala użytkownikowi www-data na -sS / -O (bez tego działa tylko -sT -sV)
    && (setcap cap_net_raw+eip "$(command -v nmap)" || true)

RUN apt-get update && apt-get install -y --no-install-recommends libzip-dev && rm -rf /var/lib/apt/lists/* \
    && docker-php-ext-install pdo pdo_mysql zip

RUN a2enmod rewrite

# Sesje PHP w katalogu, który compose mapuje na trwały wolumen (przebudowa nie wylogowuje użytkowników).
RUN mkdir -p /var/lib/php/sessions && chown www-data:www-data /var/lib/php/sessions \
    && echo 'session.save_path=/var/lib/php/sessions' > /usr/local/etc/php/conf.d/sysmon-sessions.ini

# HTTP i HTTPS; porty i certyfikat ustawia siemdb-web przy starcie (docker/siemdb-web.sh).
RUN a2enmod ssl
COPY docker/apache.conf /etc/apache2/sites-available/000-default.conf
COPY docker/ports.conf /etc/apache2/ports.conf
COPY --chmod=755 docker/siemdb-web.sh /usr/local/bin/siemdb-web
CMD ["siemdb-web"]

FROM php:8.2-apache

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass nmap libcap2-bin iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    # nmap służy skanowi głębokiemu; cap_net_raw pozwala użytkownikowi www-data na -sS / -O (bez tego działa tylko -sT -sV)
    && (setcap cap_net_raw+eip "$(command -v nmap)" || true)

RUN apt-get update && apt-get install -y --no-install-recommends libzip-dev && rm -rf /var/lib/apt/lists/* \
    && docker-php-ext-install pdo pdo_mysql zip

RUN a2enmod rewrite

# mod_security z regułami OWASP CRS; własna konfiguracja zamiast przykładowej z pakietu (tryb z SIEMDB_WAF).
RUN apt-get update && apt-get install -y --no-install-recommends libapache2-mod-security2 modsecurity-crs \
    && rm -rf /var/lib/apt/lists/* && a2enmod security2
COPY docker/modsecurity.conf /etc/modsecurity/modsecurity.conf

# Sesje PHP w katalogu, który compose mapuje na trwały wolumen (przebudowa nie wylogowuje użytkowników).
RUN mkdir -p /var/lib/php/sessions && chown www-data:www-data /var/lib/php/sessions \
    && echo 'session.save_path=/var/lib/php/sessions' > /usr/local/etc/php/conf.d/sysmon-sessions.ini

# HTTP i HTTPS; porty i certyfikat ustawia siemdb-web przy starcie (docker/siemdb-web.sh).
RUN a2enmod ssl
# Automatyzacja (n8n) przez portal: proxy z WebSocket i doklejenie kolorów portalu do strony edytora.
RUN a2enmod proxy proxy_http proxy_wstunnel headers substitute
COPY docker/automation.conf /etc/apache2/siemdb-automation.conf
COPY docker/apache.conf /etc/apache2/sites-available/000-default.conf
COPY docker/ports.conf /etc/apache2/ports.conf
COPY --chmod=755 docker/siemdb-web.sh /usr/local/bin/siemdb-web
# Biblioteki PHP (Composer) poza katalogiem kodu, który compose podmontowuje: klient API Claude dla asystenta AI.
# Wersje przypięte w docker/composer/composer.lock; sam Composer nie zostaje w obrazie.
COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer
COPY docker/composer/composer.json docker/composer/composer.lock /opt/siemdb/
RUN cd /opt/siemdb \
    && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev --no-interaction --no-progress --classmap-authoritative \
    && rm /usr/local/bin/composer

CMD ["siemdb-web"]

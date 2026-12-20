<?php

/**
 * Wersje systemów i oprogramowania oraz osoba odpowiedzialna za utrzymanie urządzenia.
 *
 *  - system operacyjny każdego urządzenia: kolumny os_name + os_version (wirtualizator: typ + wersja),
 *  - firmware sprzętu (BIOS / UEFI, bootloader) i wersja sprzętu (rewizja płyty, wersja sprzętu wirtualnego):
 *    kolumny firmware_version + hardware_version,
 *  - oprogramowanie wykryte przez skany (pakiety, programy, firmware) → tabela detected_software,
 *  - każda zmiana wersji między skanami → version_changes,
 *  - maintainer_contact_id: osoba kontaktowa, do której zgłasza się sprawy urządzenia (np. podatność).
 */

/** Typy elementów, które mają system operacyjny / firmware i osobę odpowiedzialną. */
function versions_types(): array
{
    return [
        'network_devices' => t('Urządzenie sieciowe'),
        'physical_servers' => t('Serwer fizyczny'),
        'hypervisors' => t('Wirtualizator'),
        'virtual_machines' => t('Maszyna VM'),
    ];
}

function migrate_versions(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS detected_software (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        product VARCHAR(120) NOT NULL,
        version VARCHAR(120) NOT NULL DEFAULT '',
        category VARCHAR(40) NULL,
        detail VARCHAR(255) NULL,
        source VARCHAR(20) NOT NULL DEFAULT 'pakiet',
        running TINYINT(1) NULL,
        is_key TINYINT(1) NOT NULL DEFAULT 0,
        first_seen_at DATETIME NOT NULL,
        last_seen_at DATETIME NOT NULL,
        UNIQUE KEY uq_detected_software (entity_type, entity_id, product, version),
        KEY idx_detected_product (product, version)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS version_changes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        product VARCHAR(120) NOT NULL,
        old_version VARCHAR(255) NULL,
        new_version VARCHAR(255) NULL,
        changed_at DATETIME NOT NULL,
        KEY idx_version_changes_entity (entity_type, entity_id),
        KEY idx_version_changes_at (changed_at)
    ) {$charset}");
    // Ostatnio znany system urządzenia - do wykrycia zmiany wersji niezależnie od tego, kto i kiedy zapisał kolumny.
    $pdo->exec("CREATE TABLE IF NOT EXISTS version_os_state (
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        label VARCHAR(255) NOT NULL,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (entity_type, entity_id)
    ) {$charset}");

    // Kolumny dodajemy raz: ostatnia z listy jest znacznikiem, że migracja już przeszła.
    if ($pdo->query("SHOW COLUMNS FROM virtual_machines LIKE 'maintainer_contact_id'")->fetch()) {
        return;
    }
    foreach ([
        'ALTER TABLE network_devices ADD COLUMN os_name VARCHAR(120) NULL AFTER firmware',
        'ALTER TABLE network_devices ADD COLUMN os_version VARCHAR(120) NULL AFTER os_name',
        'ALTER TABLE network_devices ADD COLUMN firmware_version VARCHAR(120) NULL AFTER os_version',
        'ALTER TABLE network_devices ADD COLUMN hardware_version VARCHAR(120) NULL AFTER firmware_version',
        'ALTER TABLE network_devices ADD COLUMN maintainer_contact_id INT NULL',
        'ALTER TABLE physical_servers ADD COLUMN os_name VARCHAR(190) NULL AFTER serial_number',
        'ALTER TABLE physical_servers ADD COLUMN os_version VARCHAR(120) NULL AFTER os_name',
        'ALTER TABLE physical_servers ADD COLUMN firmware_version VARCHAR(120) NULL AFTER os_version',
        'ALTER TABLE physical_servers ADD COLUMN hardware_version VARCHAR(120) NULL AFTER firmware_version',
        'ALTER TABLE physical_servers ADD COLUMN maintainer_contact_id INT NULL',
        'ALTER TABLE hypervisors ADD COLUMN maintainer_contact_id INT NULL',
        'ALTER TABLE virtual_machines ADD COLUMN os_name VARCHAR(190) NULL AFTER os_type',
        'ALTER TABLE virtual_machines ADD COLUMN os_version VARCHAR(120) NULL AFTER os_name',
        'ALTER TABLE virtual_machines ADD COLUMN hardware_version VARCHAR(120) NULL AFTER os_version',
        'ALTER TABLE virtual_machines ADD COLUMN maintainer_contact_id INT NULL',
    ] as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // kolumna już istnieje
        }
    }
    try {
        versions_backfill($pdo);
    } catch (Throwable $e) {
        // uzupełnienie z istniejących danych jest dodatkiem - następny skan i tak zapisze wersje
    }
}

/** Jednorazowo po dodaniu kolumn: wersje z tego, co skany zapisały już wcześniej (firmware, wersja wirtualizatora, pakiety). */
function versions_backfill(PDO $pdo): void
{
    foreach ($pdo->query("SELECT id, vendor, firmware FROM network_devices WHERE firmware IS NOT NULL AND firmware <> ''")->fetchAll() as $row) {
        [$name, $version] = versions_split_firmware((string) $row['firmware'], (string) $row['vendor']);
        $pdo->prepare('UPDATE network_devices SET os_name = NULLIF(?, ""), os_version = NULLIF(?, "") WHERE id = ?')->execute([$name, $version, (int) $row['id']]);
        versions_log_os($pdo, 'network_devices', (int) $row['id']);
    }
    foreach ($pdo->query("SELECT id, physical_server_id, type, version FROM hypervisors WHERE version IS NOT NULL AND version <> ''")->fetchAll() as $row) {
        $pdo->prepare('UPDATE physical_servers SET os_name = ?, os_version = ? WHERE id = ? AND (os_name IS NULL OR os_name = "")')
            ->execute([versions_hypervisor_label((string) $row['type']), (string) $row['version'], (int) $row['physical_server_id']]);
        versions_log_os($pdo, 'hypervisors', (int) $row['id']);
        versions_log_os($pdo, 'physical_servers', (int) $row['physical_server_id']);
    }
    // Hosty skanowane agentem: system z ostatniego raportu + rozbiór zapisanej listy pakietów.
    $agents = $pdo->query('SELECT virtual_machine_id, physical_server_id, os_name, os_version FROM agent_hosts ORDER BY last_seen_at')->fetchAll();
    foreach ($agents as $agent) {
        foreach ([['virtual_machines', $agent['virtual_machine_id']], ['physical_servers', $agent['physical_server_id']]] as [$type, $id]) {
            if (!$id || trim((string) $agent['os_name']) === '') {
                continue;
            }
            $pdo->prepare("UPDATE {$type} SET os_name = ?, os_version = NULLIF(?, '') WHERE id = ?")->execute([trim((string) $agent['os_name']), trim((string) $agent['os_version']), (int) $id]);
            versions_log_os($pdo, $type, (int) $id);
        }
    }
    foreach (['virtual_machines', 'physical_servers'] as $type) {
        foreach ($pdo->query("SELECT id, installed_packages, detected_services, os_name FROM {$type} WHERE installed_packages IS NOT NULL AND installed_packages <> ''")->fetchAll() as $row) {
            $payload = ['os' => ['name' => (string) $row['os_name']], 'packages' => explode("\n", (string) $row['installed_packages']), 'services' => explode("\n", (string) $row['detected_services'])];
            versions_store($pdo, $type, (int) $row['id'], versions_from_payload($payload), ['pakiet']);
        }
    }
}

/* ====================== Rozpoznawanie wersji ====================== */

function versions_hypervisor_label(string $type): string
{
    return ['esxi' => 'VMware ESXi', 'proxmox' => 'Proxmox VE', 'hyper-v' => 'Microsoft Hyper-V', 'kvm' => 'KVM', 'other' => 'Wirtualizator'][$type] ?? $type;
}

/**
 * Opis firmware ze skanu ("RouterOS 7.24.5 (stable)", "IOS 15.2(4)E10", "FortiOS v7.2.5 build1517") → [system, wersja].
 * Nazwa to początkowe słowa bez numeru; gdy skan podał sam numer, nazwę podpowiada producent.
 */
function versions_split_firmware(string $text, string $vendor = ''): array
{
    $text = trim((string) preg_replace('/\s+/', ' ', $text));
    if ($text === '') {
        return ['', ''];
    }
    $name = '';
    $version = $text;
    if (preg_match('/^((?:(?!v?\d)\S+\s+)+)v?(\d.*)$/u', $text, $m)) {
        $name = trim($m[1]);
        $version = trim($m[2]);
    } elseif (preg_match('/^v(\d.*)$/', $text, $m)) {
        $version = $m[1];
    } elseif (!preg_match('/\d/', $text)) {
        return [$text, ''];
    }
    $vendorKey = strtolower(trim($vendor));
    if ($name === '') {
        foreach (['cisco' => 'Cisco IOS', 'mikrotik' => 'RouterOS', 'forti' => 'FortiOS', 'juniper' => 'Junos', 'aruba' => 'ArubaOS', 'ubiquiti' => 'UniFi / EdgeOS'] as $needle => $default) {
            if (str_contains($vendorKey, $needle)) {
                $name = $default;
                break;
            }
        }
    } elseif (str_contains($vendorKey, 'cisco') && !str_starts_with(strtolower($name), 'cisco')) {
        $name = 'Cisco ' . $name;
    }
    return [mb_substr($name, 0, 120), mb_substr($version, 0, 120)];
}

/** Nazwa systemu gościa podana przez wirtualizator, bez dopisku o architekturze ("Ubuntu Linux (64-bit)" → "Ubuntu Linux"). */
function versions_guest_label(string $guestOs): string
{
    return trim((string) preg_replace('/\s*\((?:64|32)[- ]bit\)\s*$/i', '', trim($guestOs)));
}

/**
 * Linia z listy pakietów → [nazwa, wersja pakietu] albo null.
 * Formaty: dpkg i nowy agent rpm "nazwa wersja", apk "nazwa-wersja-rN - opis", starszy agent rpm "nazwa-wersja-wydanie.arch".
 */
function versions_parse_package(string $line): ?array
{
    $line = trim($line);
    if ($line === '') {
        return null;
    }
    // dpkg: "pakiet wersja" albo - z nowszego agenta - "pakiet wersja pakiet_źródłowy wersja_źródłowa"
    if (preg_match('/^(\S+)\s+(\S+)(?:\s+(\S+)\s+(\S+))?$/', $line, $m)) {
        return isset($m[3]) ? [$m[1], $m[2], $m[3], $m[4]] : [$m[1], $m[2]];
    }
    if (preg_match('/^(\S+?)-(\d[^-\s]*-r\d+)(?:\s+-\s.*)?$/', $line, $m)) {
        return [$m[1], $m[2]];
    }
    if (preg_match('/^(\S+)-([^-\s]+)-([^-\s]+)$/', $line, $m)) {
        return [$m[1], $m[2] . '-' . $m[3]];
    }
    return null;
}

/** Wersja pakietu → wersja programu: bez epoki ("1:"), rewizji dystrybucji ("-2+deb12u3", "-5.el9") i dopisków przepakowania. */
function versions_upstream(string $version): string
{
    $version = (string) preg_replace('/^\d+:/', '', trim($version));
    if (preg_match('/^(.+)-[^-]+$/', $version, $m)) {
        $version = $m[1];
    }
    $clean = (string) preg_replace('/(?:[+~](?:dfsg|ds|deb|ubuntu|really|repack|git|svn|bpo|b\d|\d{8}).*|\.dfsg.*)$/i', '', $version);
    return $clean !== '' ? $clean : $version;
}

/** Pierwszy numer wersji w tekście ("Server version: Apache/2.4.57 (Debian)" → "2.4.57", "OpenSSH_9.2p1 Debian" → "9.2p1"). */
function versions_from_text(string $text): string
{
    return preg_match('/(?<![\d.])(\d+(?:\.\d+)+(?:[a-z]+\d*)?)/i', $text, $m) ? $m[1] : '';
}

/**
 * Katalog rozpoznawanego oprogramowania na Linuksie: produkt, kategoria, wzorzec nazwy pakietu, wzorzec działającej usługi.
 * "key" = oprogramowanie pokazywane w kolumnie "Oprogramowanie" na listach (serwery WWW, bazy, środowiska, kontenery).
 * Pozostałe pakiety zostają w pełnej liście hosta i są przeszukiwane w zakładce "Pakiety".
 */
function versions_catalog(): array
{
    static $catalog = null;
    if ($catalog !== null) {
        return $catalog;
    }
    $rows = [
        // [produkt, kategoria, pakiet, usługa, kluczowe]
        ['Apache HTTP Server', 'Serwer WWW', '/^(apache2|httpd)$/', '/^(apache2|httpd)[.@]/', true],
        ['nginx', 'Serwer WWW', '/^nginx(-core|-full|-light|-extras|-mainline)?$/', '/^nginx[.@]/', true],
        ['Lighttpd', 'Serwer WWW', '/^lighttpd$/', '/^lighttpd[.@]/', true],
        ['Apache Tomcat', 'Serwer WWW', '/^tomcat\d*$/', '/^tomcat/', true],
        ['HAProxy', 'Serwer WWW', '/^haproxy$/', '/^haproxy[.@]/', true],
        ['Varnish', 'Serwer WWW', '/^varnish$/', '/^varnish/', true],
        ['Squid', 'Serwer WWW', '/^squid\d?$/', '/^squid/', true],
        ['PHP', 'Język / środowisko', '/^(php\d*(\.\d+)?-(cli|fpm|common)|libapache2-mod-php\d*(\.\d+)?|php\d\d-php-(cli|fpm|common))$/', '/^php.*fpm/', true],
        ['Node.js', 'Język / środowisko', '/^nodejs$/', null, true],
        ['Java (OpenJDK)', 'Język / środowisko', '/^(openjdk-\d+-(jre|jdk)(-headless)?|java-[\d.]+-openjdk(-headless)?|temurin-\d+-(jdk|jre))$/', null, true],
        ['Python', 'Język / środowisko', '/^(python3|python3\.\d+|python2\.7|python\d*)$/', null, false],
        ['Ruby', 'Język / środowisko', '/^(ruby|ruby\d\.\d)$/', null, false],
        ['Go', 'Język / środowisko', '/^(golang|golang-go)$/', null, false],
        ['Perl', 'Język / środowisko', '/^perl$/', null, false],
        ['MySQL', 'Baza danych', '/^(mysql-server(-\d[\d.]*)?|mysql-server-core-\d[\d.]*|mysql-community-server|percona-server-server.*)$/', '/^mysqld?[.@]/', true],
        ['MariaDB', 'Baza danych', '/^(mariadb-server(-core)?(-\d[\d.]*)?|mariadb-server)$/i', '/^(mariadb|mysql)d?[.@]/', true],
        ['PostgreSQL', 'Baza danych', '/^(postgresql-\d+|postgresql\d*-server|postgresql-server)$/', '/^postgresql/', true],
        ['Redis', 'Baza danych', '/^(redis-server|redis)$/', '/^redis/', true],
        ['MongoDB', 'Baza danych', '/^(mongodb-org-server|mongodb-server|mongodb)$/', '/^mongod/', true],
        ['Memcached', 'Baza danych', '/^memcached$/', '/^memcached/', true],
        ['Elasticsearch / OpenSearch', 'Baza danych', '/^(elasticsearch|opensearch)$/', '/^(elasticsearch|opensearch)/', true],
        ['InfluxDB', 'Baza danych', '/^influxdb2?$/', '/^influx/', true],
        ['RabbitMQ', 'Kolejki i komunikacja', '/^rabbitmq-server$/', '/^rabbitmq/', true],
        ['Mosquitto', 'Kolejki i komunikacja', '/^mosquitto$/', '/^mosquitto/', true],
        ['Asterisk', 'Kolejki i komunikacja', '/^asterisk$/', '/^asterisk/', true],
        ['Docker', 'Kontenery i wirtualizacja', '/^(docker-ce|docker\.io|docker-engine|moby-engine|docker)$/', '/^docker[.@]/', true],
        ['containerd', 'Kontenery i wirtualizacja', '/^(containerd|containerd\.io)$/', '/^containerd/', false],
        ['Podman', 'Kontenery i wirtualizacja', '/^podman$/', null, true],
        ['Kubernetes (kubelet)', 'Kontenery i wirtualizacja', '/^kubelet$/', '/^kubelet/', true],
        ['QEMU / KVM', 'Kontenery i wirtualizacja', '/^(qemu-kvm|qemu-system-x86|pve-qemu-kvm)$/', null, false],
        ['libvirt', 'Kontenery i wirtualizacja', '/^(libvirt-daemon|libvirt)$/', '/^libvirtd/', false],
        ['Proxmox VE', 'Kontenery i wirtualizacja', '/^pve-manager$/', '/^pve/', true],
        ['open-vm-tools', 'Kontenery i wirtualizacja', '/^open-vm-tools$/', null, false],
        ['QEMU guest agent', 'Kontenery i wirtualizacja', '/^qemu-guest-agent$/', null, false],
        ['OpenSSH', 'Dostęp zdalny i VPN', '/^(openssh-server|openssh)$/', '/^sshd?[.@]/', false],
        ['OpenVPN', 'Dostęp zdalny i VPN', '/^openvpn$/', '/^openvpn/', true],
        ['WireGuard', 'Dostęp zdalny i VPN', '/^wireguard-tools$/', '/^wg-quick/', true],
        ['strongSwan', 'Dostęp zdalny i VPN', '/^(strongswan|strongswan-charon|libstrongswan)$/', '/^(strongswan|ipsec)/', true],
        ['Webmin', 'Dostęp zdalny i VPN', '/^webmin$/', '/^webmin/', true],
        ['Postfix', 'Poczta', '/^postfix$/', '/^postfix/', true],
        ['Exim', 'Poczta', '/^(exim4|exim4-daemon-light|exim4-daemon-heavy|exim)$/', '/^exim/', true],
        ['Dovecot', 'Poczta', '/^(dovecot-core|dovecot)$/', '/^dovecot/', true],
        ['SpamAssassin', 'Poczta', '/^spamassassin$/', null, false],
        ['BIND', 'DNS / DHCP', '/^(bind9|bind)$/', '/^(named|bind9)/', true],
        ['Unbound', 'DNS / DHCP', '/^unbound$/', '/^unbound/', true],
        ['dnsmasq', 'DNS / DHCP', '/^(dnsmasq|dnsmasq-base)$/', '/^dnsmasq/', true],
        ['ISC DHCP', 'DNS / DHCP', '/^(isc-dhcp-server|dhcp-server)$/', '/^(isc-dhcp-server|dhcpd)/', true],
        ['Kea DHCP', 'DNS / DHCP', '/^(kea|kea-dhcp4-server|isc-kea-dhcp4-server)$/', '/^(kea|isc-kea)/', true],
        ['Samba', 'Pliki i kopie', '/^(samba|samba-common-bin)$/', '/^(smbd|smb)[.@]/', true],
        ['NFS (serwer)', 'Pliki i kopie', '/^(nfs-kernel-server|nfs-utils)$/', '/^nfs-server/', true],
        ['vsftpd', 'Pliki i kopie', '/^vsftpd$/', '/^vsftpd/', true],
        ['ProFTPD', 'Pliki i kopie', '/^proftpd(-basic|-core)?$/', '/^proftpd/', true],
        ['rsync', 'Pliki i kopie', '/^rsync$/', null, false],
        ['Ceph', 'Pliki i kopie', '/^(ceph|ceph-common)$/', '/^ceph/', false],
        ['ZFS', 'Pliki i kopie', '/^(zfsutils-linux|zfs)$/', null, false],
        ['Bacula / Bareos', 'Pliki i kopie', '/^(bacula-fd|bacula-client|bareos-filedaemon|bareos-client)$/', '/^(bacula|bareos)/', false],
        ['Veeam Agent', 'Pliki i kopie', '/^veeam$/', '/^veeam/', false],
        ['Zabbix agent', 'Monitoring', '/^zabbix-agent2?$/', '/^zabbix-agent/', false],
        ['Zabbix server', 'Monitoring', '/^zabbix-server-(mysql|pgsql)$/', '/^zabbix-server/', true],
        ['Grafana', 'Monitoring', '/^grafana(-enterprise)?$/', '/^grafana/', true],
        ['Prometheus', 'Monitoring', '/^prometheus$/', '/^prometheus[.@]/', true],
        ['Telegraf', 'Monitoring', '/^telegraf$/', '/^telegraf/', false],
        ['Net-SNMP', 'Monitoring', '/^(snmpd|net-snmp)$/', '/^snmpd/', false],
        ['Jenkins', 'Narzędzia', '/^jenkins$/', '/^jenkins/', true],
        ['GitLab', 'Narzędzia', '/^gitlab-(ce|ee)$/', '/^gitlab/', true],
        ['Git', 'Narzędzia', '/^git$/', null, false],
        ['phpMyAdmin', 'Narzędzia', '/^phpmyadmin$/i', null, true],
        ['OpenLDAP', 'Katalog i logowanie', '/^(slapd|openldap-servers)$/', '/^slapd/', true],
        ['FreeRADIUS', 'Katalog i logowanie', '/^freeradius$/', '/^(freeradius|radiusd)/', true],
        ['Fail2ban', 'Bezpieczeństwo', '/^fail2ban$/', '/^fail2ban/', false],
        ['ClamAV', 'Bezpieczeństwo', '/^clamav(-daemon)?$/', '/^clamav/', false],
        ['Suricata', 'Bezpieczeństwo', '/^suricata$/', '/^suricata/', false],
        ['Wazuh agent', 'Bezpieczeństwo', '/^wazuh-agent$/', '/^wazuh/', false],
        ['CrowdSec', 'Bezpieczeństwo', '/^crowdsec$/', '/^crowdsec/', false],
        ['Certbot', 'Bezpieczeństwo', '/^certbot$/', null, false],
        ['OpenSSL', 'Biblioteka systemowa', '/^(openssl|libssl\d[\w.\-]*|openssl-libs)$/', null, false],
        ['glibc', 'Biblioteka systemowa', '/^(libc6|glibc)$/', null, false],
        ['curl', 'Biblioteka systemowa', '/^(curl|libcurl4|libcurl)$/', null, false],
        ['xz (liblzma)', 'Biblioteka systemowa', '/^(xz-utils|xz|liblzma5|xz-libs)$/', null, false],
        ['Log4j', 'Biblioteka systemowa', '/^(liblog4j2-java|liblog4j1\.2-java|log4j)$/', null, false],
        ['sudo', 'System', '/^sudo$/', null, false],
        ['Bash', 'System', '/^bash$/', null, false],
        ['systemd', 'System', '/^systemd$/', null, false],
        ['polkit', 'System', '/^(policykit-1|polkit|polkitd)$/', null, false],
        ['CUPS', 'System', '/^(cups|cups-daemon)$/', '/^cups/', false],
    ];
    $catalog = [];
    foreach ($rows as [$product, $category, $package, $service, $key]) {
        $catalog[] = ['product' => $product, 'category' => $category, 'package' => $package, 'service' => $service, 'key' => $key];
    }
    return $catalog;
}

/** Programy sprawdzane przez agenta poleceniem "--version": [nazwa z agenta => [produkt, kategoria, kluczowe]]. */
function versions_program_map(): array
{
    return [
        'apache' => ['Apache HTTP Server', 'Serwer WWW', true],
        'nginx' => ['nginx', 'Serwer WWW', true],
        'php' => ['PHP', 'Język / środowisko', true],
        'mysql' => ['MySQL', 'Baza danych', true],
        'postgresql' => ['PostgreSQL', 'Baza danych', true],
        'redis' => ['Redis', 'Baza danych', true],
        'mongodb' => ['MongoDB', 'Baza danych', true],
        'docker' => ['Docker', 'Kontenery i wirtualizacja', true],
        'podman' => ['Podman', 'Kontenery i wirtualizacja', true],
        'node' => ['Node.js', 'Język / środowisko', true],
        'java' => ['Java (OpenJDK)', 'Język / środowisko', true],
        'python' => ['Python', 'Język / środowisko', false],
        'openssl' => ['OpenSSL', 'Biblioteka systemowa', false],
        'openssh' => ['OpenSSH', 'Dostęp zdalny i VPN', false],
        'haproxy' => ['HAProxy', 'Serwer WWW', true],
        'bind' => ['BIND', 'DNS / DHCP', true],
        'samba' => ['Samba', 'Pliki i kopie', true],
        'squid' => ['Squid', 'Serwer WWW', true],
        'postfix' => ['Postfix', 'Poczta', true],
    ];
}

/** Kategoria programu z listy "Programy i funkcje" Windows: [kategoria, kluczowe]. */
function versions_windows_category(string $name): array
{
    $map = [
        '/^(Microsoft )?SQL Server \d{4}|^Microsoft SQL Server|^MySQL Server|^PostgreSQL|^MariaDB|^MongoDB|^Oracle Database/i' => ['Baza danych', true],
        '/^Apache (HTTP Server|Tomcat)|^nginx|^IIS |^XAMPP|^WampServer/i' => ['Serwer WWW', true],
        '/^PHP\b|^Node\.js|^Python \d|^(Java|OpenJDK|Eclipse Temurin|Amazon Corretto)|^Go Programming/i' => ['Język / środowisko', true],
        '/^Microsoft Exchange Server|^hMailServer|^MDaemon/i' => ['Poczta', true],
        '/^Docker Desktop|^VMware (Workstation|Player|vSphere|vCenter)|^Oracle VM VirtualBox/i' => ['Kontenery i wirtualizacja', true],
        '/^VMware Tools|^QEMU guest agent|^Hyper-V Integration/i' => ['Kontenery i wirtualizacja', false],
        '/^Veeam|^Acronis|^Backup Exec|^Macrium|^Synology Active Backup/i' => ['Pliki i kopie', true],
        '/^Zabbix|^PRTG|^Nagios|^NSClient|^Datadog/i' => ['Monitoring', false],
        '/^ESET|^Kaspersky|^Bitdefender|^Sophos|^McAfee|^Symantec|^Trend Micro|^CrowdStrike|^SentinelOne|^Windows Defender|^Microsoft Defender/i' => ['Bezpieczeństwo', false],
        '/^OpenSSH|^OpenVPN|^WireGuard|^TeamViewer|^AnyDesk|^RustDesk|^PuTTY|^FortiClient|^TightVNC|^UltraVNC|^RealVNC/i' => ['Dostęp zdalny i VPN', false],
        '/^Mozilla Firefox|^Google Chrome|^Microsoft Edge|^Opera\b|^Brave/i' => ['Przeglądarka', false],
        '/^Microsoft (Office|365)|^LibreOffice|^Adobe Acrobat|^Adobe Reader/i' => ['Biuro', false],
        '/Redistributable|^Microsoft \.NET|^Microsoft Visual C\+\+|^Microsoft ASP\.NET|Runtime|^Windows SDK|^Microsoft Windows Desktop Runtime/i' => ['Biblioteka systemowa', false],
    ];
    foreach ($map as $regex => $result) {
        if (preg_match($regex, $name)) {
            return $result;
        }
    }
    return ['Program', false];
}

/**
 * Dane skanu hosta → lista oprogramowania: [['product', 'version', 'category', 'detail', 'source', 'running', 'key'], ...].
 * Źródła: lista pakietów (Linux), "Programy i funkcje" (Windows), wersje podane przez same programy (agent), jądro.
 */
function versions_from_payload(array $payload): array
{
    $entries = [];
    $add = function (string $product, string $version, string $category, string $detail, string $source, bool $key) use (&$entries): void {
        $product = mb_substr(trim($product), 0, 120);
        $version = mb_substr(trim($version), 0, 120);
        if ($product === '') {
            return;
        }
        $id = mb_strtolower($product . "\n" . $version);
        if (!isset($entries[$id])) {
            $entries[$id] = ['product' => $product, 'version' => $version, 'category' => $category, 'detail' => mb_substr($detail, 0, 255), 'source' => $source, 'running' => null, 'key' => $key];
        }
    };
    $osName = (string) ($payload['os']['name'] ?? '');
    $packages = array_values(array_filter(array_map(fn ($line) => trim((string) $line), (array) ($payload['packages'] ?? [])), fn ($line) => $line !== ''));
    $services = array_map(fn ($line) => strtolower(trim((string) $line)), (array) ($payload['services'] ?? []));

    if (stripos($osName, 'windows') !== false) {
        foreach (array_slice($packages, 0, 800) as $line) {
            if (preg_match('/^(Update for|Security Update for|Hotfix for|Service Pack \d+ for|Aktualizacja )/i', $line)) {
                continue;
            }
            $name = $line;
            $version = '';
            if (preg_match('/^(.*\S)\s+v?(\d[\w.\-]*)$/', $line, $m)) {
                [$name, $version] = [$m[1], $m[2]];
            }
            // Numer wersji bywa też w nazwie ("7-Zip 23.01 (x64)") - bez niego ten sam program ma jedną nazwę we wszystkich wersjach.
            if ($version !== '') {
                $name = trim((string) preg_replace('/\s+/', ' ', str_replace([' ' . $version, ' v' . $version], '', ' ' . $name)));
            }
            [$category, $key] = versions_windows_category($name);
            $add($name, $version, $category, 'program: ' . $line, 'pakiet', $key);
        }
    } else {
        $catalog = versions_catalog();
        foreach ($packages as $line) {
            $parsed = versions_parse_package($line);
            if (!$parsed) {
                continue;
            }
            [$package, $packageVersion] = $parsed;
            foreach ($catalog as $item) {
                if (!preg_match($item['package'], $package)) {
                    continue;
                }
                // Metapakiety Debiana ("php 2:8.2+93") nie niosą wersji programu.
                if (preg_match('/^(\d+:)?\d+(\.\d+)?\+\d+/', $packageVersion)) {
                    continue 2;
                }
                $add($item['product'], versions_upstream($packageVersion), $item['category'], 'pakiet ' . $package . ' ' . $packageVersion, 'pakiet', $item['key']);
                continue 2;
            }
        }
        // Jądro: trzecie pole "uname -a".
        $kernel = trim((string) ($payload['kernel'] ?? ''));
        if (preg_match('/^Linux\s+\S+\s+(\S+)/', $kernel, $m)) {
            $add('Jądro Linux', $m[1], 'System', mb_substr($kernel, 0, 250), 'system', false);
        }
    }

    // Wersje podane przez same programy: uzupełniają to, czego nie ma w pakietach (kompilacja ze źródeł, obce repozytoria).
    $programs = versions_program_map();
    foreach ((array) ($payload['software'] ?? []) as $program) {
        $key = strtolower(trim((string) ($program['name'] ?? '')));
        $output = trim((string) ($program['output'] ?? ''));
        $version = versions_from_text($output);
        if (!isset($programs[$key]) || $version === '') {
            continue;
        }
        [$product, $category, $isKey] = $programs[$key];
        if ($key === 'mysql' && stripos($output, 'mariadb') !== false) {
            $product = 'MariaDB';
        }
        $known = false;
        foreach ($entries as $entry) {
            if ($entry['product'] === $product && ($entry['version'] === '' || str_starts_with($entry['version'], $version) || str_starts_with($version, $entry['version']))) {
                $known = true;
                break;
            }
        }
        if (!$known) {
            $add($product, $version, $category, 'program: ' . $output, 'program', $isKey);
        }
    }

    // Działające usługi: produkt, którego usługa jest na liście uruchomionych.
    if ($services) {
        foreach (versions_catalog() as $item) {
            if ($item['service'] === null) {
                continue;
            }
            foreach ($services as $service) {
                if (preg_match($item['service'], $service)) {
                    foreach ($entries as &$entry) {
                        if ($entry['product'] === $item['product']) {
                            $entry['running'] = 1;
                        }
                    }
                    unset($entry);
                    break;
                }
            }
        }
    }
    return array_values($entries);
}

/** Wartości, którymi producenci wypełniają puste pola SMBIOS. */
function versions_dmi_value(mixed $value): string
{
    $value = trim((string) $value, " \t\n\r\0\x0B\"");
    return preg_match('/^(|none|n\/a|not specified|not available|default string|to be filled by o\.?e\.?m\.?|system version|system product name|unknown|0+|x+|\.+|-+)$/i', $value) ? '' : $value;
}

/**
 * Dane sprzętowe ze skanu hosta (SMBIOS / DMI) → ['firmware' => wersja BIOS / UEFI, 'firmware_detail' => producent i data,
 * 'hardware' => wersja sprzętu i płyta główna, 'vendor', 'model'].
 */
function versions_hardware_from_payload(array $payload): array
{
    $hw = (array) ($payload['hardware'] ?? []);
    $get = fn (string $key) => versions_dmi_value($hw[$key] ?? '');
    $biosDate = $get('bios_date');
    $firmware = $get('bios_version');
    $board = trim($get('board_name') . ($get('board_version') !== '' ? ' rev. ' . $get('board_version') : ''));
    $boardVendor = $get('board_vendor');
    $vendor = $get('sys_vendor') ?: versions_dmi_value($hw['manufacturer'] ?? ($hw['vendor'] ?? ''));
    $parts = [];
    if ($get('product_version') !== '') {
        $parts[] = $get('product_version');
    }
    if ($board !== '') {
        // Producent płyty tylko wtedy, gdy jest inny niż producent całego urządzenia.
        $parts[] = 'płyta ' . ($boardVendor !== '' && stripos($board, $boardVendor) === false && strcasecmp($boardVendor, $vendor) !== 0 ? $boardVendor . ' ' : '') . $board;
    }
    return [
        'firmware' => mb_substr($firmware . ($firmware !== '' && $biosDate !== '' ? ' (' . $biosDate . ')' : ''), 0, 120),
        'firmware_plain' => mb_substr($firmware, 0, 120),
        'firmware_detail' => mb_substr(trim('BIOS / UEFI ' . $get('bios_vendor') . ($biosDate !== '' ? ', data wydania ' . $biosDate : '')), 0, 255),
        'hardware' => mb_substr(implode(' · ', $parts), 0, 120),
        'vendor' => mb_substr($vendor, 0, 120),
        'model' => mb_substr($get('product_name') ?: versions_dmi_value($hw['model'] ?? ''), 0, 120),
    ];
}

/** Sekcje "BIOS Info" i "Board Info" z wyjścia smbiosDump (ESXi) → pola jak z DMI Linuksa. */
function versions_parse_smbios(string $dump): array
{
    $out = [];
    $section = '';
    $seen = [];
    foreach (explode("\n", $dump) as $line) {
        if (preg_match('/^\s{0,4}(\S[^:#]*?) Info:\s*#/', $line, $m)) {
            $section = isset($seen[$m[1]]) ? '' : $m[1];     // tylko pierwsza sekcja danego rodzaju
            $seen[$m[1]] = true;
            continue;
        }
        if ($section === '' || !preg_match('/^\s+([A-Za-z ]+):\s*(.*)$/', $line, $m)) {
            continue;
        }
        $key = trim($m[1]);
        $value = trim(trim($m[2]), '"');
        $map = [
            'BIOS' => ['Vendor' => 'bios_vendor', 'Version' => 'bios_version', 'Date' => 'bios_date'],
            'Board' => ['Manufacturer' => 'board_vendor', 'Product' => 'board_name', 'Version' => 'board_version'],
            'System' => ['Version' => 'product_version'],
        ];
        if (isset($map[$section][$key]) && !isset($out[$map[$section][$key]])) {
            $out[$map[$section][$key]] = $value;
        }
    }
    return $out;
}

/** Numer wersji VMware Tools podawany przez ESXi (10346) → zapis kropkowy (10.3.10); pusty dla narzędzi spoza VMware. */
function versions_vmware_tools(mixed $number): string
{
    $n = (int) $number;
    if ($n <= 0 || $n >= 2147483647) {
        return '';
    }
    return intdiv($n, 1024) . '.' . intdiv($n % 1024, 32) . '.' . ($n % 32);
}

/* ====================== Zapis ====================== */

/**
 * Zapisuje oprogramowanie elementu i notuje zmiany wersji.
 * $sources: źródła, dla których skan dał pełny obraz - tylko ich wiersze są porównywane i usuwane, gdy zniknęły
 * (np. sama lista pakietów bez sekcji programów nie kasuje wpisów pochodzących z programów).
 */
function versions_store(PDO $pdo, string $type, int $id, array $entries, array $sources): void
{
    if (!isset(versions_types()[$type]) || $id <= 0 || !$sources) {
        return;
    }
    $entries = array_values(array_filter($entries, fn ($entry) => in_array($entry['source'], $sources, true)));
    $in = implode(',', array_fill(0, count($sources), '?'));
    $stmt = $pdo->prepare("SELECT id, product, version FROM detected_software WHERE entity_type = ? AND entity_id = ? AND source IN ({$in})");
    $stmt->execute(array_merge([$type, $id], $sources));
    $old = [];
    $oldIds = [];
    foreach ($stmt->fetchAll() as $row) {
        $old[$row['product']][] = (string) $row['version'];
        $oldIds[mb_strtolower($row['product'] . "\n" . $row['version'])] = (int) $row['id'];
    }
    $anyBefore = (bool) $pdo->query('SELECT 1 FROM detected_software WHERE entity_type = ' . $pdo->quote($type) . ' AND entity_id = ' . $id . ' LIMIT 1')->fetchColumn();

    $new = [];
    $upsert = $pdo->prepare('INSERT INTO detected_software (entity_type, entity_id, product, version, category, detail, source, running, is_key, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
        ON DUPLICATE KEY UPDATE category = VALUES(category), detail = VALUES(detail), source = VALUES(source), running = VALUES(running), is_key = VALUES(is_key), last_seen_at = NOW()');
    foreach ($entries as $entry) {
        $upsert->execute([$type, $id, $entry['product'], $entry['version'], $entry['category'], $entry['detail'], $entry['source'], $entry['running'], $entry['key'] ? 1 : 0]);
        $new[$entry['product']][] = (string) $entry['version'];
        unset($oldIds[mb_strtolower($entry['product'] . "\n" . $entry['version'])]);
    }
    if ($oldIds) {
        $pdo->exec('DELETE FROM detected_software WHERE id IN (' . implode(',', array_map('intval', $oldIds)) . ')');
    }

    // Historia: zmiana wersji zawsze; pojawienie się i zniknięcie produktu dopiero od drugiego skanu (pierwszy to stan zastany).
    $log = $pdo->prepare('INSERT INTO version_changes (entity_type, entity_id, product, old_version, new_version, changed_at) VALUES (?, ?, ?, ?, ?, NOW())');
    $label = function (array $versions): string {
        sort($versions, SORT_NATURAL);
        return mb_substr(implode(', ', array_unique($versions)), 0, 255);
    };
    foreach (array_unique(array_merge(array_keys($old), array_keys($new))) as $product) {
        $was = isset($old[$product]) ? $label($old[$product]) : null;
        $is = isset($new[$product]) ? $label($new[$product]) : null;
        if ($was === $is || (!$anyBefore && $was === null)) {
            continue;
        }
        $log->execute([$type, $id, $product, $was, $is]);
    }
}

/** System urządzenia: [nazwa, wersja, źródło] - z kolumn; maszyna bez skanu agentem dostaje nazwę systemu gościa z wirtualizatora. */
function versions_os_of(string $type, array $row): array
{
    if ($type === 'hypervisors') {
        $version = trim((string) ($row['version'] ?? ''));
        return [versions_hypervisor_label((string) ($row['type'] ?? '')), $version, !empty($row['last_agent_scan_at']) ? 'skan' : ($version !== '' ? 'ręcznie' : '')];
    }
    $name = trim((string) ($row['os_name'] ?? ''));
    $version = trim((string) ($row['os_version'] ?? ''));
    if ($type === 'network_devices') {
        if ($name === '' && $version === '' && trim((string) ($row['firmware'] ?? '')) !== '') {
            [$name, $version] = versions_split_firmware((string) $row['firmware'], (string) ($row['vendor'] ?? ''));
        }
        return [$name, $version, $name . $version === '' ? '' : (!empty($row['last_scan_at']) ? 'skan' : 'ręcznie')];
    }
    if ($name !== '' || $version !== '') {
        return [$name, $version, !empty($row['last_agent_scan_at']) ? 'skan' : 'ręcznie'];
    }
    if ($type === 'virtual_machines') {
        $guest = versions_guest_label((string) ($row['guest_os'] ?? ''));
        if ($guest !== '') {
            return [$guest, '', 'wirtualizator'];
        }
        $osType = (string) ($row['os_type'] ?? '');
        if ($osType !== '' && $osType !== 'other') {
            return [['linux' => 'Linux', 'windows' => 'Windows', 'bsd' => 'BSD'][$osType] ?? $osType, '', 'typ'];
        }
    }
    return ['', '', ''];
}

/** Porównuje system urządzenia z ostatnio znanym i notuje zmianę (wywoływane po skanie i po ręcznym zapisie). */
function versions_log_os(PDO $pdo, string $type, int $id): void
{
    if (!isset(versions_types()[$type]) || $id <= 0) {
        return;
    }
    $table = $type;
    $stmt = $pdo->prepare("SELECT * FROM {$table} WHERE id = ?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) {
        return;
    }
    [$name, $version, $source] = versions_os_of($type, $row);
    $label = mb_substr(trim($name . ' ' . $version), 0, 255);
    if ($label === '' || in_array($source, ['wirtualizator', 'typ'], true)) {
        return;     // przybliżenie z wirtualizatora nie jest "wersją" - nie zapisujemy go jako stanu
    }
    $state = $pdo->prepare('SELECT label FROM version_os_state WHERE entity_type = ? AND entity_id = ?');
    $state->execute([$type, $id]);
    $known = $state->fetchColumn();
    if ($known === $label) {
        return;
    }
    if ($known !== false) {
        $pdo->prepare('INSERT INTO version_changes (entity_type, entity_id, product, old_version, new_version, changed_at) VALUES (?, ?, ?, ?, ?, NOW())')
            ->execute([$type, $id, 'System operacyjny', (string) $known, $label]);
    }
    $pdo->prepare('INSERT INTO version_os_state (entity_type, entity_id, label, updated_at) VALUES (?, ?, ?, NOW()) ON DUPLICATE KEY UPDATE label = VALUES(label), updated_at = NOW()')
        ->execute([$type, $id, $label]);
}

/** Po imporcie danych hosta (agent, skan SSH, Windows, wirtualizator): system i oprogramowanie. Błąd nie przerywa importu. */
function versions_sync_host(PDO $pdo, ?int $vmId, ?int $physicalId, ?int $hypervisorId, array $payload): void
{
    try {
        $osName = mb_substr(trim((string) ($payload['os']['name'] ?? '')), 0, 190);
        $osVersion = mb_substr(trim((string) ($payload['os']['version'] ?? '')), 0, 120);
        $entries = versions_from_payload($payload);
        $sources = [];
        if (array_filter((array) ($payload['packages'] ?? []))) {
            $sources[] = 'pakiet';
        }
        if (array_key_exists('software', $payload)) {
            $sources[] = 'program';
        }
        if (trim((string) ($payload['kernel'] ?? '')) !== '') {
            $sources[] = 'system';
        }

        // Sprzęt: firmware (BIOS / UEFI) i wersja sprzętu należą do serwera fizycznego; maszyna VM dostaje wersję sprzętu wirtualnego.
        $hardware = versions_hardware_from_payload($payload);
        if ($physicalId && ($hardware['firmware'] !== '' || $hardware['hardware'] !== '' || $hardware['model'] !== '')) {
            $pdo->prepare('UPDATE physical_servers SET firmware_version = COALESCE(NULLIF(?, ""), firmware_version), hardware_version = COALESCE(NULLIF(?, ""), hardware_version),
                vendor = COALESCE(NULLIF(vendor, ""), NULLIF(?, "")), model = COALESCE(NULLIF(model, ""), NULLIF(?, "")) WHERE id = ?')
                ->execute([$hardware['firmware'], $hardware['hardware'], $hardware['vendor'], $hardware['model'], $physicalId]);
            if ($hardware['firmware_plain'] !== '') {
                versions_store($pdo, 'physical_servers', $physicalId, [[
                    'product' => 'BIOS / UEFI', 'version' => $hardware['firmware_plain'], 'category' => 'Firmware', 'detail' => $hardware['firmware_detail'], 'source' => 'firmware', 'running' => null, 'key' => false,
                ]], ['firmware']);
            }
        } elseif ($vmId && !$physicalId) {
            $virtual = versions_dmi_value(((array) ($payload['hardware'] ?? []))['product_version'] ?? '');
            if ($virtual !== '') {
                $pdo->prepare('UPDATE virtual_machines SET hardware_version = COALESCE(NULLIF(hardware_version, ""), ?) WHERE id = ?')->execute([mb_substr($virtual, 0, 120), $vmId]);
            }
        }

        if ($hypervisorId) {
            // Wersję wirtualizatora zapisał import inwentarza; serwer pod spodem pracuje pod tym samym systemem.
            if ($physicalId && $osName !== '') {
                $pdo->prepare('UPDATE physical_servers SET os_name = ?, os_version = NULLIF(?, "") WHERE id = ?')->execute([$osName, $osVersion, $physicalId]);
                versions_log_os($pdo, 'physical_servers', $physicalId);
            }
            versions_log_os($pdo, 'hypervisors', $hypervisorId);
            versions_store($pdo, 'hypervisors', $hypervisorId, $entries, $sources);
            return;
        }
        foreach ([['virtual_machines', $vmId], ['physical_servers', $physicalId]] as [$type, $id]) {
            if (!$id) {
                continue;
            }
            if ($osName !== '') {
                $pdo->prepare("UPDATE {$type} SET os_name = ?, os_version = NULLIF(?, '') WHERE id = ?")->execute([$osName, $osVersion, $id]);
            }
            // Nazwa kodowa wydania (bookworm, jammy...) - po niej dobierana jest baza poprawek dystrybucji.
            $codename = strtolower(trim((string) ($payload['os']['codename'] ?? '')));
            if (preg_match('/^[a-z][a-z0-9-]{1,30}$/', $codename)) {
                try {
                    $pdo->prepare("UPDATE {$type} SET os_codename = ? WHERE id = ?")->execute([$codename, $id]);
                } catch (Throwable $e) {
                    // kolumna z nowszej migracji
                }
            }
            versions_log_os($pdo, $type, (int) $id);
            versions_store($pdo, $type, (int) $id, $entries, $sources);
        }
    } catch (Throwable $e) {
        error_log('SIEMDB: zapis wersji hosta nie powiódł się: ' . $e->getMessage());
    }
}

/** Po skanie urządzenia sieciowego: system z opisu firmware + to, co urządzenie podało o firmware płyty i pakietach. */
function versions_sync_network_device(PDO $pdo, int $deviceId, array $dev): void
{
    try {
        [$name, $version] = versions_split_firmware((string) ($dev['firmware'] ?? ''), (string) ($dev['vendor'] ?? ''));
        if ($name !== '' || $version !== '') {
            $pdo->prepare('UPDATE network_devices SET os_name = NULLIF(?, ""), os_version = NULLIF(?, "") WHERE id = ?')->execute([$name, $version, $deviceId]);
        }
        $boot = mb_substr(trim((string) ($dev['boot'] ?? '')), 0, 120);
        $hardware = mb_substr(trim((string) ($dev['hw'] ?? '')), 0, 120);
        if ($boot !== '' || $hardware !== '') {
            $pdo->prepare('UPDATE network_devices SET firmware_version = COALESCE(NULLIF(?, ""), firmware_version), hardware_version = COALESCE(NULLIF(?, ""), hardware_version) WHERE id = ?')
                ->execute([$boot, $hardware, $deviceId]);
        }
        versions_log_os($pdo, 'network_devices', $deviceId);
        $software = (array) ($dev['software'] ?? []);
        if ($boot !== '' && !in_array('firmware', array_column($software, 'source'), true)) {
            $software[] = ['product' => 'Firmware / bootloader', 'version' => $boot, 'category' => 'Firmware', 'detail' => 'firmware rozruchowy urządzenia', 'source' => 'firmware', 'running' => null, 'key' => false];
        }
        $sources = array_values(array_unique(array_merge((array) ($dev['software_sources'] ?? []), array_column($software, 'source'))));
        versions_store($pdo, 'network_devices', $deviceId, $software, $sources);
    } catch (Throwable $e) {
        error_log('SIEMDB: zapis wersji urządzenia sieciowego nie powiódł się: ' . $e->getMessage());
    }
}

/** MikroTik: firmware płyty (RouterBOOT) i doinstalowane pakiety RouterOS jako oprogramowanie urządzenia. */
function versions_mikrotik_software(array $routerboard, array $packages, string $osVersion): array
{
    $out = [];
    $current = trim((string) ($routerboard['current-firmware'] ?? ''));
    if ($current !== '') {
        $upgrade = trim((string) ($routerboard['upgrade-firmware'] ?? ''));
        $detail = 'firmware płyty' . ($upgrade !== '' && $upgrade !== $current ? '; do wgrania czeka wersja ' . $upgrade : '');
        $out[] = ['product' => 'RouterBOOT', 'version' => $current, 'category' => 'Firmware', 'detail' => $detail, 'source' => 'firmware', 'running' => null, 'key' => false];
    }
    foreach ($packages as $package) {
        $name = trim((string) ($package['name'] ?? ''));
        $version = trim((string) ($package['version'] ?? ''));
        if ($name === '' || $version === '' || ($package['disabled'] ?? '') === 'true') {
            continue;
        }
        // Pakiet główny to sam system - jest już w kolumnie "System / wersja".
        if (in_array($name, ['routeros', 'system'], true) || str_starts_with($name, 'routeros-')) {
            continue;
        }
        $out[] = ['product' => 'RouterOS: pakiet ' . $name, 'version' => $version, 'category' => 'Pakiet systemu', 'detail' => 'pakiet RouterOS ' . $name, 'source' => 'pakiet', 'running' => null, 'key' => false];
    }
    return $out;
}

/** Maszyna widziana przez wirtualizator: wersja sprzętu wirtualnego i wersja narzędzi gościa. */
function versions_sync_guest(PDO $pdo, int $vmId, array $vm): void
{
    try {
        $hardware = mb_substr(trim((string) ($vm['hw_version'] ?? '')), 0, 120);
        if ($hardware !== '') {
            $pdo->prepare('UPDATE virtual_machines SET hardware_version = ? WHERE id = ?')->execute([$hardware, $vmId]);
        }
        $tools = trim((string) ($vm['tools_version'] ?? ''));
        if ($tools !== '') {
            versions_store($pdo, 'virtual_machines', $vmId, [[
                'product' => 'VMware Tools', 'version' => $tools, 'category' => 'Kontenery i wirtualizacja', 'detail' => 'wersja podana przez wirtualizator', 'source' => 'wirtualizator', 'running' => null, 'key' => false,
            ]], ['wirtualizator']);
        }
    } catch (Throwable $e) {
        error_log('SIEMDB: zapis wersji maszyny z wirtualizatora nie powiódł się: ' . $e->getMessage());
    }
}

/** Po usunięciu elementu: jego oprogramowanie, historia wersji i zapamiętany system. */
function versions_forget(PDO $pdo, string $type, int $id): void
{
    foreach (['detected_software', 'version_changes', 'version_os_state'] as $table) {
        $pdo->prepare("DELETE FROM {$table} WHERE entity_type = ? AND entity_id = ?")->execute([$type, $id]);
    }
}

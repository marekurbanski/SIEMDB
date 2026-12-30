<?php

function run_migrations(): void
{
    static $done = false;
    if ($done) {
        return;
    }
    $done = true;

    $pdo = db();
    $code = migrations_fingerprint();
    $applied = function () use ($pdo): string {
        try {
            return (string) $pdo->query('SELECT fingerprint FROM sysmon_schema_state WHERE id = 1')->fetchColumn();
        } catch (PDOException $e) {
            return '';      // nowa baza albo wersja sprzed tej tabeli
        }
    };
    if (!defined('SYSMON_MIGRATING') && $applied() === $code) {
        return;
    }

    // Strony, skany i harmonogram startują równolegle, a strukturę może zmieniać tylko jeden proces naraz.
    $lock = $pdo->query("SELECT GET_LOCK(CONCAT('sysmon_migrations:', DATABASE()), 300)")->fetchColumn();
    if ((int) $lock !== 1) {
        throw new RuntimeException('Inny proces od kilku minut zmienia strukturę bazy – spróbuj ponownie za chwilę.');
    }
    try {
        if (defined('SYSMON_MIGRATING') || $applied() !== $code) {
            // Dwa przebiegi: część kroków uzupełnia tabele zakładane przez kroki dalsze.
            run_migration_steps($pdo);
            run_migration_steps($pdo);
            $pdo->exec('CREATE TABLE IF NOT EXISTS sysmon_schema_state (id TINYINT PRIMARY KEY, fingerprint CHAR(32) NOT NULL, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP) ENGINE=InnoDB');
            $pdo->prepare('REPLACE INTO sysmon_schema_state (id, fingerprint) VALUES (1, ?)')->execute([$code]);
        }
    } finally {
        $pdo->query("SELECT RELEASE_LOCK(CONCAT('sysmon_migrations:', DATABASE()))")->fetchAll();
    }
}

/** Odcisk plików, od których zależy struktura bazy: po każdej zmianie kodu migracje wykonują się raz. */
function migrations_fingerprint(): string
{
    $parts = [getenv('SYSMON_DEMO_DATA') ?: '0'];
    foreach (array_merge(glob(__DIR__ . '/*.php') ?: [], glob(dirname(__DIR__) . '/config/*.php') ?: []) as $file) {
        $parts[] = basename($file) . ':' . filemtime($file) . ':' . filesize($file);
    }
    return md5(implode('|', $parts));
}

/**
 * Wszystkie kroki od najstarszego. Zasady dla nowych kroków (aktualizacja może przyjść z dowolnej starszej wersji):
 * sprawdź stan bazy i dołóż to, czego brakuje; nie usuwaj kolumn ani tabel z danymi; jednorazowe przeróbki danych
 * oznaczaj w sysmon_seed_state; nie zmieniaj kroków już opublikowanych - dopisz następny na końcu.
 */
function run_migration_steps(PDO $pdo): void
{
    $statements = [
        "CREATE TABLE IF NOT EXISTS networks (
            id INT AUTO_INCREMENT PRIMARY KEY,
            company_id INT NULL,
            data_center_id INT NULL,
            vlan_id INT NULL,
            name VARCHAR(190) NOT NULL,
            cidr VARCHAR(80) NOT NULL,
            gateway VARCHAR(80) NULL,
            purpose VARCHAR(190) NULL,
            security_zone VARCHAR(120) NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_networks_company (company_id),
            INDEX idx_networks_dc (data_center_id),
            INDEX idx_networks_vlan (vlan_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS network_device_interfaces (
            id INT AUTO_INCREMENT PRIMARY KEY,
            network_device_id INT NOT NULL,
            network_id INT NULL,
            name VARCHAR(120) NOT NULL,
            ip_address VARCHAR(80) NULL,
            mac_address VARCHAR(80) NULL,
            mode ENUM('access', 'trunk', 'routed', 'loopback') NOT NULL DEFAULT 'routed',
            allowed_vlans VARCHAR(190) NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_ndi_device (network_device_id),
            INDEX idx_ndi_network (network_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS physical_server_networks (
            id INT AUTO_INCREMENT PRIMARY KEY,
            physical_server_id INT NOT NULL,
            network_id INT NOT NULL,
            interface_name VARCHAR(120) NULL,
            ip_address VARCHAR(80) NULL,
            mac_address VARCHAR(80) NULL,
            switch_device_id INT NULL,
            switch_port VARCHAR(80) NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_psn_server (physical_server_id),
            INDEX idx_psn_network (network_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS virtual_machine_networks (
            id INT AUTO_INCREMENT PRIMARY KEY,
            virtual_machine_id INT NOT NULL,
            network_id INT NOT NULL,
            interface_name VARCHAR(120) NULL,
            ip_address VARCHAR(80) NULL,
            mac_address VARCHAR(80) NULL,
            open_ports VARCHAR(255) NULL,
            firewall_profile VARCHAR(190) NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_vmn_vm (virtual_machine_id),
            INDEX idx_vmn_network (network_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS access_credentials (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            target_type ENUM('system', 'application', 'vm', 'physical_server', 'hypervisor', 'network_device', 'database', 'ftp', 'ssh', 'other') NOT NULL,
            business_system_id INT NULL,
            application_id INT NULL,
            virtual_machine_id INT NULL,
            physical_server_id INT NULL,
            hypervisor_id INT NULL,
            network_device_id INT NULL,
            protocol VARCHAR(80) NULL,
            login VARCHAR(190) NOT NULL,
            password_secret TEXT NULL,
            url VARCHAR(255) NULL,
            port INT NULL,
            scope VARCHAR(190) NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
            INDEX idx_access_user (user_id),
            INDEX idx_access_system (business_system_id),
            INDEX idx_access_hypervisor (hypervisor_id),
            INDEX idx_access_device (network_device_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS discovered_ports (
            id INT AUTO_INCREMENT PRIMARY KEY,
            virtual_machine_id INT NULL,
            physical_server_id INT NULL,
            hypervisor_id INT NULL,
            network_device_id INT NULL,
            ip_address VARCHAR(80) NULL,
            protocol ENUM('tcp', 'udp') NOT NULL DEFAULT 'tcp',
            port INT NOT NULL,
            service_name VARCHAR(255) NULL,
            source ENUM('manual', 'agent') NOT NULL DEFAULT 'manual',
            last_seen_at TIMESTAMP NULL DEFAULT NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_discovered_ports_vm (virtual_machine_id),
            INDEX idx_discovered_ports_server (physical_server_id),
            INDEX idx_discovered_ports_device (network_device_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS agent_hosts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            token VARCHAR(120) NOT NULL UNIQUE,
            hostname VARCHAR(190) NOT NULL,
            ip_address VARCHAR(80) NULL,
            virtual_machine_id INT NULL,
            physical_server_id INT NULL,
            os_name VARCHAR(190) NULL,
            os_version VARCHAR(190) NULL,
            cpu_summary VARCHAR(255) NULL,
            ram_mb INT NULL,
            disk_summary TEXT NULL,
            firewall_summary TEXT NULL,
            services_summary MEDIUMTEXT NULL,
            packages_summary MEDIUMTEXT NULL,
            last_seen_at TIMESTAMP NULL DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_agent_hosts_vm (virtual_machine_id),
            INDEX idx_agent_hosts_server (physical_server_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS agent_scan_results (
            id INT AUTO_INCREMENT PRIMARY KEY,
            agent_host_id INT NOT NULL,
            payload JSON NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_agent_scan_results_host (agent_host_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS virtual_machine_partitions (
            id INT AUTO_INCREMENT PRIMARY KEY,
            virtual_machine_id INT NOT NULL,
            filesystem VARCHAR(190) NULL,
            size_text VARCHAR(80) NULL,
            used_text VARCHAR(80) NULL,
            used_percent INT NULL,
            mount_point VARCHAR(255) NULL,
            source ENUM('manual', 'agent') NOT NULL DEFAULT 'manual',
            last_seen_at TIMESTAMP NULL DEFAULT NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_vm_partitions_vm (virtual_machine_id),
            INDEX idx_vm_partitions_mount (mount_point)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS physical_server_partitions (
            id INT AUTO_INCREMENT PRIMARY KEY,
            physical_server_id INT NOT NULL,
            filesystem VARCHAR(190) NULL,
            size_text VARCHAR(80) NULL,
            used_text VARCHAR(80) NULL,
            used_percent INT NULL,
            mount_point VARCHAR(255) NULL,
            source ENUM('manual', 'agent') NOT NULL DEFAULT 'manual',
            last_seen_at TIMESTAMP NULL DEFAULT NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_physical_partitions_server (physical_server_id),
            INDEX idx_physical_partitions_mount (mount_point)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
        "CREATE TABLE IF NOT EXISTS system_virtual_machines (
            id INT AUTO_INCREMENT PRIMARY KEY,
            business_system_id INT NOT NULL,
            virtual_machine_id INT NOT NULL,
            role VARCHAR(120) NULL,
            notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_system_virtual_machines (business_system_id, virtual_machine_id),
            INDEX idx_svm_system (business_system_id),
            INDEX idx_svm_vm (virtual_machine_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
    ];

    foreach ($statements as $sql) {
        $pdo->exec($sql);
    }

    migrate_access_credentials_targets($pdo);
    migrate_resource_access_tables($pdo);
    migrate_resource_access_flags($pdo);
    migrate_agent_inventory_columns($pdo);
    migrate_hypervisor_inventory_columns($pdo);
    migrate_scan_targets_tables($pdo);
    migrate_metrics_and_links($pdo);
    migrate_relations($pdo);
    migrate_netdev_extras($pdo);
    migrate_access_paths($pdo);
    migrate_fix_seed_encoding($pdo);
    migrate_permissions($pdo);
    migrate_tags($pdo);
    migrate_accesses($pdo);
    migrate_discovery($pdo);
    migrate_power($pdo);
    migrate_l2($pdo);
    migrate_availability($pdo);
    migrate_listtools($pdo);
    migrate_settings($pdo);
    migrate_logs($pdo);
    migrate_wifi($pdo);
    migrate_agent_block($pdo);
    migrate_scan_queue($pdo);
    migrate_scan_connections($pdo);
    migrate_discovery_assign($pdo);
    migrate_deepscan($pdo);
    migrate_discovery_sync($pdo);
    migrate_hostmerge($pdo);
    migrate_reach($pdo);
    migrate_versions($pdo);
    migrate_api($pdo);
    migrate_probe($pdo);
    migrate_relay($pdo);
    migrate_relay_nets($pdo);
    migrate_packages($pdo);
    migrate_term($pdo);
    migrate_relay_versions($pdo);
    migrate_relay_tunnel($pdo);
    migrate_device_routes($pdo);
    migrate_host_nets($pdo);
    migrate_i18n($pdo);
    migrate_rce($pdo);
    migrate_rce_variables($pdo);
    migrate_portal_metrics($pdo);
    migrate_scan_limits($pdo);
    migrate_health($pdo);
    migrate_totp($pdo);
    migrate_profiles($pdo);
    migrate_passwords($pdo);
    migrate_messaging($pdo);
    migrate_remember($pdo);
    migrate_notifications($pdo);
    migrate_monitors($pdo);
    migrate_device_components($pdo);
    migrate_seais_id($pdo);
    migrate_component_raw($pdo);
    migrate_remedy_id($pdo);
    migrate_seed_state_table($pdo);
    migrate_projects_merge($pdo);
    migrate_scan_accounts($pdo);
    migrate_job_functions($pdo);
    migrate_sim_cards($pdo);
    sim_cards_backfill_from_components($pdo);     // karty SIM z komponentów zapisanych przed 2.5.11
    migrate_tasks($pdo);
    migrate_siem($pdo);
    migrate_siem_exclusions($pdo);
    migrate_netsec($pdo);
    migrate_syslog_routes($pdo);
    migrate_zones($pdo);
    migrate_documents($pdo);
    migrate_licenses_v2($pdo);
    migrate_services($pdo);
    migrate_compliance($pdo);
    migrate_risks($pdo);
    migrate_remediation($pdo);
    migrate_compliance_review($pdo);
    migrate_device_geo($pdo);
    migrate_ipam($pdo);
    migrate_cve($pdo);
    migrate_cve_distro($pdo);
    migrate_versions_log($pdo);
    migrate_rename_siemdb($pdo);
    migrate_ai($pdo);
    migrate_containers($pdo);
    migrate_automation($pdo);
    migrate_flows($pdo);
    migrate_ai_usage($pdo);     // po automatyzacjach: stare zużycie dopasowuje do kroków
    migrate_reports($pdo);
    migrate_ipgeo($pdo);
    migrate_vendor_backfill($pdo);
    migrate_devices($pdo);     // na końcu: przebudowuje tabele urządzeń, więc wszystkie muszą już istnieć

    // Przykładowe dane tylko na wyraźne życzenie (SYSMON_DEMO_DATA=1 w .env) - zwykła instalacja startuje pusta.
    if (getenv('SYSMON_DEMO_DATA') !== '1') {
        return;
    }
    seed_extended_demo_data($pdo);
    seed_once($pdo, 'large_demo_data', 'virtual_machines', 'name', 'vm-pos-sync-01', fn () => seed_large_demo_data($pdo));
    seed_once($pdo, 'resource_access_demo', 'virtual_machine_users', 'login', 'root', fn () => seed_resource_access_demo($pdo));
}




/** Portal nazywał się SysMon. Zmieniane są tylko jego własne opisy, nie dane wpisane przez użytkownika. */
function migrate_rename_siemdb(PDO $pdo): void
{
    if ($pdo->query("SELECT 1 FROM sysmon_seed_state WHERE seed_name = 'rename_siemdb'")->fetchColumn()) {
        return;
    }
    $pdo->exec("UPDATE discovered_ports SET seen_from = REPLACE(seen_from, 'portal SysMon', 'portal SIEMDB'), notes = REPLACE(notes, 'portal SysMon', 'portal SIEMDB'), updated_at = updated_at
        WHERE seen_from LIKE '%portal SysMon%' OR notes LIKE '%portal SysMon%'");
    $pdo->exec("UPDATE app_settings SET value = 'SIEMDB' WHERE name = 'smtp_from_name' AND value = 'SysMon CMDB'");
    $pdo->exec("INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES ('rename_siemdb')");
}

function migrate_seed_state_table(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS sysmon_seed_state (
        seed_name VARCHAR(120) PRIMARY KEY,
        applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

function seed_once(PDO $pdo, string $seedName, string $markerTable, string $markerColumn, string $markerValue, callable $seed): void
{
    $stmt = $pdo->prepare('SELECT seed_name FROM sysmon_seed_state WHERE seed_name = ? LIMIT 1');
    $stmt->execute([$seedName]);
    if ($stmt->fetchColumn()) {
        return;
    }

    if (demo_find_id($pdo, $markerTable, $markerColumn, $markerValue)) {
        $stmt = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
        $stmt->execute([$seedName]);
        return;
    }

    $seed();
    $stmt = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
    $stmt->execute([$seedName]);
}

function migrate_agent_inventory_columns(PDO $pdo): void
{
    $alters = [
        "ALTER TABLE discovered_ports MODIFY service_name VARCHAR(255) NULL",
        "ALTER TABLE agent_hosts ADD COLUMN services_summary MEDIUMTEXT NULL AFTER firewall_summary",
        "ALTER TABLE agent_hosts ADD COLUMN packages_summary MEDIUMTEXT NULL AFTER services_summary",
        "ALTER TABLE virtual_machines ADD COLUMN detected_services MEDIUMTEXT NULL AFTER notes",
        "ALTER TABLE virtual_machines ADD COLUMN installed_packages MEDIUMTEXT NULL AFTER detected_services",
        "ALTER TABLE virtual_machines ADD COLUMN last_agent_scan_at TIMESTAMP NULL DEFAULT NULL AFTER installed_packages",
        "ALTER TABLE physical_servers ADD COLUMN detected_services MEDIUMTEXT NULL AFTER notes",
        "ALTER TABLE physical_servers ADD COLUMN installed_packages MEDIUMTEXT NULL AFTER detected_services",
        "ALTER TABLE physical_servers ADD COLUMN last_agent_scan_at TIMESTAMP NULL DEFAULT NULL AFTER installed_packages",
    ];

    foreach ($alters as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // Column already exists or type is already compatible.
        }
    }
}

function migrate_scan_targets_tables(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS scan_targets (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        device_type ENUM('esxi', 'proxmox', 'linux', 'windows', 'cisco', 'mikrotik', 'fortigate') NOT NULL,
        host VARCHAR(190) NOT NULL,
        port INT NOT NULL DEFAULT 22,
        connection_type ENUM('ssh', 'api') NOT NULL DEFAULT 'ssh',
        username VARCHAR(190) NOT NULL,
        secret_enc TEXT NULL,
        verify_tls TINYINT(1) NOT NULL DEFAULT 0,
        enabled TINYINT(1) NOT NULL DEFAULT 1,
        notes TEXT NULL,
        last_scan_at TIMESTAMP NULL DEFAULT NULL,
        last_status ENUM('never', 'running', 'ok', 'warning', 'error') NOT NULL DEFAULT 'never',
        last_message TEXT NULL,
        last_duration_ms INT NULL,
        linked_type VARCHAR(40) NULL,
        linked_id INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_scan_targets_host (host)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $pdo->exec("CREATE TABLE IF NOT EXISTS scan_runs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scan_target_id INT NOT NULL,
        started_at TIMESTAMP NULL DEFAULT NULL,
        finished_at TIMESTAMP NULL DEFAULT NULL,
        status ENUM('running', 'ok', 'warning', 'error') NOT NULL DEFAULT 'running',
        message TEXT NULL,
        summary_json TEXT NULL,
        log_text MEDIUMTEXT NULL,
        INDEX idx_scan_runs_target (scan_target_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Jeden VLAN może mieć wiele urządzeń, a jedno urządzenie wiele VLANów.
    $pdo->exec("CREATE TABLE IF NOT EXISTS vlan_members (
        id INT AUTO_INCREMENT PRIMARY KEY,
        vlan_id INT NOT NULL,
        member_type ENUM('network_device', 'physical_server', 'hypervisor', 'virtual_machine') NOT NULL,
        member_id INT NOT NULL,
        interface_name VARCHAR(120) NOT NULL DEFAULT '',
        mode ENUM('access', 'tagged', 'untagged', 'native', 'svi', 'subinterface', 'portgroup', 'bridge', 'defined', 'other') NOT NULL DEFAULT 'other',
        ip_address VARCHAR(80) NULL,
        source ENUM('manual', 'scan', 'agent') NOT NULL DEFAULT 'scan',
        origin VARCHAR(60) NOT NULL DEFAULT 'host',
        scan_target_id INT NULL,
        last_seen_at TIMESTAMP NULL DEFAULT NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_vlan_members (vlan_id, member_type, member_id, interface_name),
        INDEX idx_vlan_members_member (member_type, member_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $alters = [
        "ALTER TABLE vlan_members ADD COLUMN origin VARCHAR(60) NOT NULL DEFAULT 'host' AFTER source",
        "ALTER TABLE network_devices ADD COLUMN hostname VARCHAR(190) NULL AFTER name",
        "ALTER TABLE network_devices ADD COLUMN firmware VARCHAR(190) NULL AFTER serial_number",
        "ALTER TABLE network_devices ADD COLUMN uptime VARCHAR(120) NULL AFTER firmware",
        "ALTER TABLE network_devices ADD COLUMN inventory_json MEDIUMTEXT NULL AFTER notes",
        "ALTER TABLE network_devices ADD COLUMN last_scan_at TIMESTAMP NULL DEFAULT NULL AFTER inventory_json",
        "ALTER TABLE network_device_interfaces ADD COLUMN description VARCHAR(255) NULL AFTER allowed_vlans",
        "ALTER TABLE network_device_interfaces ADD COLUMN status VARCHAR(40) NULL AFTER description",
        "ALTER TABLE network_device_interfaces ADD COLUMN access_vlan INT NULL AFTER status",
        "ALTER TABLE network_device_interfaces ADD COLUMN last_seen_at TIMESTAMP NULL DEFAULT NULL AFTER access_vlan",
        "ALTER TABLE network_device_interfaces ADD COLUMN default_name VARCHAR(120) NULL AFTER name",
    ];
    foreach ($alters as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // Kolumna już istnieje.
        }
    }

    $modeType = (string) $pdo->query("SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'network_device_interfaces' AND COLUMN_NAME = 'mode'")->fetchColumn();
    if ($modeType !== '' && !str_contains($modeType, "'bridge'")) {
        $pdo->exec("ALTER TABLE network_device_interfaces MODIFY mode ENUM('access', 'trunk', 'routed', 'loopback', 'vlan', 'bridge', 'other') NOT NULL DEFAULT 'routed'");
    }
}

/**
 * Jednorazowa naprawa: dane startowe z db/init wgrały się kiedyś w złym kodowaniu ("UÅ¼ytkownik" zamiast "Użytkownik").
 * Poprawiamy tylko teksty, które są w całości zapisem latin1 i zawierają typowe pary zepsutych znaków.
 */
function migrate_fix_seed_encoding(PDO $pdo): void
{
    $seed = 'fix_seed_encoding_v2';
    try {
        $state = $pdo->prepare('SELECT 1 FROM sysmon_seed_state WHERE seed_name = ? LIMIT 1');
        $state->execute([$seed]);
        if ($state->fetchColumn()) {
            return;
        }
        $claim = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
        $claim->execute([$seed]);
        if ($claim->rowCount() !== 1) {
            return;
        }
    } catch (Throwable $e) {
        return;   // tabela stanu jeszcze nie istnieje - spróbujemy przy kolejnym żądaniu
    }

    $skipTables = ['agent_scan_results', 'metric_samples', 'scan_runs', 'sysmon_seed_state', 'attachments'];
    $columns = $pdo->query("SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND DATA_TYPE IN ('char', 'varchar', 'text', 'mediumtext') AND COLUMN_NAME NOT REGEXP '(_json|_enc|_dump|_hash)$' AND COLUMN_NAME NOT IN ('payload', 'log_text', 'stored_name')")->fetchAll();
    $pattern = '[ÃÄÅ][\\x{80}-\\x{BF}\\x{152}-\\x{17E}\\x{2C6}\\x{2DC}\\x{2013}-\\x{203A}\\x{20AC}\\x{2122}]';
    foreach ($columns as $col) {
        $table = $col['TABLE_NAME'];
        $column = $col['COLUMN_NAME'];
        if (in_array($table, $skipTables, true) || !preg_match('/^[a-z0-9_]+$/i', $table . $column)) {
            continue;
        }
        try {
            $fixed = "CONVERT(CAST(CONVERT(`{$column}` USING latin1) AS BINARY) USING utf8mb4)";
            $stmt = $pdo->prepare("UPDATE `{$table}` SET `{$column}` = {$fixed} WHERE `{$column}` REGEXP ? AND CONVERT(CONVERT(`{$column}` USING latin1) USING utf8mb4) = `{$column}` COLLATE utf8mb4_bin AND {$fixed} IS NOT NULL");
            $stmt->execute([$pattern]);
        } catch (Throwable $e) {
            // Kolumna z unikalnym indeksem albo nietypowym tekstem - zostaje bez zmian.
        }
    }
}

function migrate_metrics_and_links(PDO $pdo): void
{
    // Historia zużycia (CPU/RAM/dyski...) z każdego skanu - źródło wykresów.
    $pdo->exec("CREATE TABLE IF NOT EXISTS metric_samples (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        metric VARCHAR(120) NOT NULL,
        value DOUBLE NOT NULL,
        sampled_at DATETIME NOT NULL,
        INDEX idx_metric_lookup (entity_type, entity_id, metric, sampled_at),
        INDEX idx_metric_time (sampled_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Powiązanie dowolnego elementu infrastruktury z systemem biznesowym.
    $pdo->exec("CREATE TABLE IF NOT EXISTS system_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        business_system_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        role VARCHAR(120) NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_system_links (business_system_id, entity_type, entity_id),
        INDEX idx_system_links_entity (entity_type, entity_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $alters = [
        "ALTER TABLE hypervisors ADD COLUMN hostname VARCHAR(190) NULL AFTER name",
        "ALTER TABLE virtual_machines ADD COLUMN tools_status VARCHAR(60) NULL AFTER guest_os",
        "ALTER TABLE virtual_machines ADD COLUMN guest_hostname VARCHAR(190) NULL AFTER tools_status",
        "ALTER TABLE virtual_machines ADD COLUMN cpu_usage_percent INT NULL AFTER guest_hostname",
        "ALTER TABLE virtual_machines ADD COLUMN memory_usage_percent INT NULL AFTER cpu_usage_percent",
        "ALTER TABLE virtual_machines ADD COLUMN disk_usage_percent INT NULL AFTER memory_usage_percent",
        "ALTER TABLE virtual_machines ADD COLUMN uptime_seconds BIGINT NULL AFTER disk_usage_percent",
        "ALTER TABLE virtual_machines ADD COLUMN stats_json MEDIUMTEXT NULL AFTER uptime_seconds",
        "ALTER TABLE virtual_machines ADD COLUMN stats_at TIMESTAMP NULL DEFAULT NULL AFTER stats_json",
        "ALTER TABLE physical_servers ADD COLUMN stats_json MEDIUMTEXT NULL AFTER installed_packages",
        "ALTER TABLE physical_servers ADD COLUMN stats_at TIMESTAMP NULL DEFAULT NULL AFTER stats_json",
    ];
    foreach ($alters as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // Kolumna już istnieje.
        }
    }
}

function migrate_hypervisor_inventory_columns(PDO $pdo): void
{
    $alters = [
        "ALTER TABLE hypervisors ADD COLUMN cpu_usage_percent INT NULL AFTER vlan_summary",
        "ALTER TABLE hypervisors ADD COLUMN memory_usage_percent INT NULL AFTER cpu_usage_percent",
        "ALTER TABLE hypervisors ADD COLUMN storage_usage_percent INT NULL AFTER memory_usage_percent",
        "ALTER TABLE hypervisors ADD COLUMN vm_total INT NULL AFTER storage_usage_percent",
        "ALTER TABLE hypervisors ADD COLUMN vm_running INT NULL AFTER vm_total",
        "ALTER TABLE hypervisors ADD COLUMN inventory_json MEDIUMTEXT NULL AFTER vm_running",
        "ALTER TABLE hypervisors ADD COLUMN last_agent_scan_at TIMESTAMP NULL DEFAULT NULL AFTER inventory_json",
        "ALTER TABLE virtual_machines ADD COLUMN power_state VARCHAR(80) NULL AFTER ip_address",
        "ALTER TABLE virtual_machines ADD COLUMN guest_os VARCHAR(190) NULL AFTER power_state",
        "ALTER TABLE virtual_machines ADD COLUMN hypervisor_path VARCHAR(255) NULL AFTER guest_os",
        "ALTER TABLE virtual_machines ADD COLUMN last_hypervisor_scan_at TIMESTAMP NULL DEFAULT NULL AFTER hypervisor_path",
    ];

    foreach ($alters as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // Column already exists or the current schema cannot apply this optional inventory field.
        }
    }
}

function migrate_resource_access_tables(PDO $pdo): void
{
    $common = "
        id INT AUTO_INCREMENT PRIMARY KEY,
        login VARCHAR(190) NOT NULL,
        password_secret TEXT NULL,
        first_name VARCHAR(120) NULL,
        last_name VARCHAR(120) NULL,
        email VARCHAR(190) NULL,
        protocol VARCHAR(80) NULL,
        port INT NULL,
        role VARCHAR(120) NULL,
        access_level ENUM('admin', 'user') NOT NULL DEFAULT 'user',
        is_root TINYINT(1) NOT NULL DEFAULT 0,
        is_technical TINYINT(1) NOT NULL DEFAULT 0,
        active TINYINT(1) NOT NULL DEFAULT 1,
        creation_date DATE NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ";

    $pdo->exec("CREATE TABLE IF NOT EXISTS network_device_users (
        network_device_id INT NOT NULL,
        {$common},
        INDEX idx_network_device_users_device (network_device_id),
        INDEX idx_network_device_users_login (login)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $pdo->exec("CREATE TABLE IF NOT EXISTS hypervisor_users (
        hypervisor_id INT NOT NULL,
        {$common},
        INDEX idx_hypervisor_users_hypervisor (hypervisor_id),
        INDEX idx_hypervisor_users_login (login)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $pdo->exec("CREATE TABLE IF NOT EXISTS virtual_machine_users (
        virtual_machine_id INT NOT NULL,
        {$common},
        INDEX idx_virtual_machine_users_vm (virtual_machine_id),
        INDEX idx_virtual_machine_users_login (login)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $pdo->exec("CREATE TABLE IF NOT EXISTS application_users (
        application_id INT NOT NULL,
        {$common},
        INDEX idx_application_users_application (application_id),
        INDEX idx_application_users_login (login)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $pdo->exec("CREATE TABLE IF NOT EXISTS business_system_users (
        business_system_id INT NOT NULL,
        {$common},
        INDEX idx_business_system_users_system (business_system_id),
        INDEX idx_business_system_users_login (login)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

function migrate_resource_access_flags(PDO $pdo): void
{
    foreach (['network_device_users', 'hypervisor_users', 'virtual_machine_users', 'application_users', 'business_system_users'] as $table) {
        foreach ([
            "ALTER TABLE {$table} ADD COLUMN access_level ENUM('admin', 'user') NOT NULL DEFAULT 'user' AFTER role",
            "ALTER TABLE {$table} ADD COLUMN is_root TINYINT(1) NOT NULL DEFAULT 0 AFTER access_level",
            "ALTER TABLE {$table} ADD COLUMN is_technical TINYINT(1) NOT NULL DEFAULT 0 AFTER is_root",
        ] as $sql) {
            try {
                $pdo->exec($sql);
            } catch (Throwable $e) {
                // Column already exists on upgraded databases.
            }
        }
    }
}

function resource_access_exists(PDO $pdo, string $table, string $resourceColumn, int $resourceId, string $login): bool
{
    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $safeColumn = preg_replace('/[^a-z0-9_]/i', '', $resourceColumn);
    $stmt = $pdo->prepare("SELECT id FROM {$safeTable} WHERE {$safeColumn} = ? AND login = ? LIMIT 1");
    $stmt->execute([$resourceId, $login]);
    return (bool) $stmt->fetchColumn();
}

function add_resource_access(PDO $pdo, string $table, string $resourceColumn, int $resourceId, string $login, string $password, string $firstName, string $lastName, string $protocol, int $port, string $role, bool $active = true, ?string $accessLevel = null, ?bool $isRoot = null, ?bool $isTechnical = null): void
{
    if (resource_access_exists($pdo, $table, $resourceColumn, $resourceId, $login)) {
        return;
    }

    $normalizedRole = strtolower($role);
    $accessLevel = $accessLevel ?: (str_contains($normalizedRole, 'admin') || in_array($normalizedRole, ['root', 'sudo'], true) ? 'admin' : 'user');
    $isRoot = $isRoot ?? ($login === 'root' || $normalizedRole === 'root');
    $isTechnical = $isTechnical ?? ($isRoot || in_array($login, ['deploy', 'dashboard_app', 'pos-sync'], true) || str_contains($normalizedRole, 'operator'));

    demo_insert_row($pdo, $table, [
        $resourceColumn => $resourceId,
        'login' => $login,
        'password_secret' => $password,
        'first_name' => $firstName,
        'last_name' => $lastName,
        'email' => strtolower($firstName . '.' . $lastName) . '@example.com',
        'protocol' => $protocol,
        'port' => $port,
        'role' => $role,
        'access_level' => $accessLevel === 'admin' ? 'admin' : 'user',
        'is_root' => $isRoot ? 1 : 0,
        'is_technical' => $isTechnical ? 1 : 0,
        'active' => $active ? 1 : 0,
        'creation_date' => date('Y-m-d'),
        'notes' => 'Demo resource account',
    ]);
}

function seed_resource_access_demo(PDO $pdo): void
{
    $devices = [];
    foreach ($pdo->query('SELECT id, name FROM network_devices') as $row) {
        $devices[$row['name']] = (int) $row['id'];
    }
    $hypervisors = [];
    foreach ($pdo->query('SELECT id, name FROM hypervisors') as $row) {
        $hypervisors[$row['name']] = (int) $row['id'];
    }
    $vms = [];
    foreach ($pdo->query('SELECT id, name FROM virtual_machines') as $row) {
        $vms[$row['name']] = (int) $row['id'];
    }
    $apps = [];
    foreach ($pdo->query('SELECT id, name FROM applications') as $row) {
        $apps[$row['name']] = (int) $row['id'];
    }
    $systems = [];
    foreach ($pdo->query('SELECT id, name FROM business_systems') as $row) {
        $systems[$row['name']] = (int) $row['id'];
    }

    foreach ([
        ['SW-CORE-01', 'sw-admin', 'demo-sw-admin', 'Ewa', 'Admin', 'SSH', 22, 'network-admin'],
        ['SW-CORE-01', 'sw-readonly', 'demo-sw-readonly', 'Anna', 'Nowak', 'SSH', 22, 'readonly'],
        ['SW-KRK-DR-01', 'krk-switch-admin', 'demo-krk-switch', 'Piotr', 'Zielinski', 'SSH', 22, 'network-admin'],
        ['SW-GDA-EDGE-01', 'gda-switch-ops', 'demo-gda-switch', 'Jan', 'Kowalski', 'SSH', 22, 'operator'],
    ] as [$resource, $login, $pass, $first, $last, $protocol, $port, $role]) {
        if (isset($devices[$resource])) add_resource_access($pdo, 'network_device_users', 'network_device_id', $devices[$resource], $login, $pass, $first, $last, $protocol, $port, $role);
    }

    foreach ([
        ['RTR-EDGE-01', 'router-admin', 'demo-router-admin', 'Ewa', 'Admin', 'SSH', 22, 'network-admin'],
        ['RTR-KRK-DR-01', 'krk-router-ops', 'demo-krk-router', 'Piotr', 'Zielinski', 'SSH', 22, 'operator'],
        ['RTR-GDA-EDGE-01', 'gda-router-ops', 'demo-gda-router', 'Jan', 'Kowalski', 'SSH', 22, 'operator'],
        ['FW-DMZ-01', 'fw-admin', 'demo-fw-admin', 'Ewa', 'Admin', 'HTTPS', 443, 'firewall-admin'],
    ] as [$resource, $login, $pass, $first, $last, $protocol, $port, $role]) {
        if (isset($devices[$resource])) add_resource_access($pdo, 'network_device_users', 'network_device_id', $devices[$resource], $login, $pass, $first, $last, $protocol, $port, $role);
    }

    foreach ([
        ['pve-waw-01', 'root', 'demo-pve-root', 'Ewa', 'Admin', 'HTTPS', 8006, 'root'],
        ['pve-waw-01', 'pve-operator', 'demo-pve-operator', 'Jan', 'Kowalski', 'HTTPS', 8006, 'operator'],
        ['esxi-app-02', 'administrator@vsphere.local', 'demo-esxi-admin', 'Piotr', 'Zielinski', 'HTTPS', 443, 'admin'],
        ['pve-krk-01', 'krk-pve-admin', 'demo-krk-pve', 'Ewa', 'Admin', 'HTTPS', 8006, 'admin'],
    ] as [$resource, $login, $pass, $first, $last, $protocol, $port, $role]) {
        if (isset($hypervisors[$resource])) add_resource_access($pdo, 'hypervisor_users', 'hypervisor_id', $hypervisors[$resource], $login, $pass, $first, $last, $protocol, $port, $role);
    }

    foreach ([
        ['vm-dashboard-web-01', 'root', 'demo-web-root', 'Ewa', 'Admin', 'SSH', 22, 'root'],
        ['vm-dashboard-web-01', 'deploy', 'demo-web-deploy', 'Jan', 'Kowalski', 'SSH', 22, 'deploy'],
        ['vm-dashboard-db-01', 'root', 'demo-db-root', 'Ewa', 'Admin', 'SSH', 22, 'root'],
        ['vm-erp-app-01', 'Administrator', 'demo-erp-rdp', 'Piotr', 'Zielinski', 'RDP', 3389, 'admin'],
        ['vm-helpdesk-01', 'helpdesk-ops', 'demo-helpdesk-ssh', 'Anna', 'Nowak', 'SSH', 22, 'operator'],
    ] as [$resource, $login, $pass, $first, $last, $protocol, $port, $role]) {
        if (isset($vms[$resource])) add_resource_access($pdo, 'virtual_machine_users', 'virtual_machine_id', $vms[$resource], $login, $pass, $first, $last, $protocol, $port, $role);
    }

    foreach ([
        ['Apache Dashboard Frontend', 'dashboard-admin', 'demo-dashboard-admin', 'Ewa', 'Admin', 'HTTPS', 443, 'admin'],
        ['Apache Dashboard Frontend', 'dashboard-viewer', 'demo-dashboard-viewer', 'Anna', 'Nowak', 'HTTPS', 443, 'viewer'],
        ['Dashboard MySQL', 'dashboard_app', 'demo-dashboard-db-app', 'Jan', 'Kowalski', 'MySQL', 3306, 'app'],
        ['Zabbix Server', 'zabbix-admin', 'demo-zabbix-admin', 'Piotr', 'Zielinski', 'HTTPS', 8080, 'admin'],
        ['ERP IIS', 'erp-admin', 'demo-erp-admin', 'Ewa', 'Admin', 'HTTPS', 443, 'admin'],
    ] as [$resource, $login, $pass, $first, $last, $protocol, $port, $role]) {
        if (isset($apps[$resource])) add_resource_access($pdo, 'application_users', 'application_id', $apps[$resource], $login, $pass, $first, $last, $protocol, $port, $role);
    }

    foreach ([
        ['Dashboard', 'dashboard-owner', 'demo-system-dashboard-owner', 'Jan', 'Kowalski', 'HTTPS', 443, 'owner'],
        ['Dashboard', 'dashboard-auditor', 'demo-system-dashboard-auditor', 'Anna', 'Nowak', 'HTTPS', 443, 'auditor'],
        ['Monitoring', 'monitoring-admin', 'demo-system-monitoring', 'Piotr', 'Zielinski', 'HTTPS', 443, 'admin'],
        ['ERP Produkcja', 'erp-owner', 'demo-system-erp-owner', 'Ewa', 'Admin', 'HTTPS', 443, 'owner'],
        ['Helpdesk Retail', 'helpdesk-supervisor', 'demo-system-helpdesk', 'Anna', 'Nowak', 'HTTPS', 443, 'supervisor'],
    ] as [$resource, $login, $pass, $first, $last, $protocol, $port, $role]) {
        if (isset($systems[$resource])) add_resource_access($pdo, 'business_system_users', 'business_system_id', $systems[$resource], $login, $pass, $first, $last, $protocol, $port, $role);
    }
}

function migrate_access_credentials_targets(PDO $pdo): void
{
    try {
        $pdo->exec("ALTER TABLE access_credentials ADD COLUMN hypervisor_id INT NULL AFTER physical_server_id");
    } catch (Throwable $e) {
        // Column already exists or database user cannot alter; keep app usable.
    }

    try {
        $pdo->exec("ALTER TABLE access_credentials MODIFY target_type ENUM('system', 'application', 'vm', 'physical_server', 'hypervisor', 'network_device', 'database', 'ftp', 'ssh', 'other') NOT NULL");
    } catch (Throwable $e) {
        // Existing enum is good enough for older demo rows; new installs get the wider enum below.
    }
}

function seed_extended_demo_data(PDO $pdo): void
{
    if ((int) $pdo->query('SELECT COUNT(*) FROM networks')->fetchColumn() > 0) {
        return;
    }
    if ((int) $pdo->query('SELECT COUNT(*) FROM business_systems WHERE id = 1')->fetchColumn() === 0) {
        return;
    }

    $pdo->exec("INSERT INTO networks (company_id, data_center_id, vlan_id, name, cidr, gateway, purpose, security_zone, notes) VALUES
        (1, 1, 1, 'DC-WAW-MGMT', '10.10.10.0/24', '10.10.10.1', 'Zarządzanie routerami, switchami i hypervisorami', 'management', 'Sieć administracyjna'),
        (1, 1, 2, 'DC-WAW-APP', '10.10.20.0/24', '10.10.20.1', 'Ruch aplikacyjny WWW/API', 'application', 'Frontend Dashboard'),
        (1, 1, 3, 'DC-WAW-DB', '10.10.30.0/24', '10.10.30.1', 'Ruch baz danych', 'database', 'Backend MySQL'),
        (1, 1, NULL, 'VPN-USERS', '10.20.0.0/24', '10.20.0.1', 'Dostęp zdalny użytkowników', 'vpn', 'Źródło ruchu użytkowników')");

    $pdo->exec("INSERT INTO network_device_interfaces (network_device_id, network_id, name, ip_address, mode, allowed_vlans, notes) VALUES
        (2, 1, 'ether-mgmt', '10.10.10.1', 'routed', '10', 'Brama MGMT'),
        (2, 2, 'ether-app', '10.10.20.1', 'routed', '20', 'Brama APP'),
        (2, 3, 'ether-db', '10.10.30.1', 'routed', '30', 'Brama DB'),
        (1, 1, 'Vlan10', '10.10.10.2', 'routed', '10', 'SVI zarządzania'),
        (1, 2, 'Te1/1/1', NULL, 'trunk', '20', 'Trunk APP'),
        (1, 3, 'Te1/1/2', NULL, 'trunk', '30', 'Trunk DB')");

    $pdo->exec("INSERT INTO physical_server_networks (physical_server_id, network_id, interface_name, ip_address, mac_address, switch_device_id, switch_port, notes) VALUES
        (1, 1, 'eno1', '10.10.10.20', '00:11:22:33:44:10', 1, 'Te1/0/20', 'iDRAC / host management'),
        (1, 2, 'bond0.20', '10.10.20.20', '00:11:22:33:44:20', 1, 'Te1/0/21', 'Trunk dla VM APP'),
        (1, 3, 'bond0.30', '10.10.30.20', '00:11:22:33:44:30', 1, 'Te1/0/21', 'Trunk dla VM DB')");

    $pdo->exec("INSERT INTO virtual_machine_networks (virtual_machine_id, network_id, interface_name, ip_address, mac_address, open_ports, firewall_profile, notes) VALUES
        (1, 2, 'eth0', '10.10.20.11', '52:54:00:20:00:11', '22,80,443', 'ufw: allow 22/tcp,80/tcp,443/tcp', 'Dashboard web'),
        (2, 3, 'eth0', '10.10.30.11', '52:54:00:30:00:11', '22,3306', 'ufw: allow 22/tcp,3306/tcp from APP', 'Dashboard database')");

    $pdo->exec("INSERT INTO access_credentials (user_id, target_type, business_system_id, application_id, virtual_machine_id, hypervisor_id, network_device_id, protocol, login, password_secret, url, port, scope, notes) VALUES
        (1, 'system', 1, NULL, NULL, NULL, NULL, 'HTTPS', 'admin.dashboard', 'demo-dashboard-admin', 'https://dashboard.example.local', 443, 'admin', 'Dostęp administracyjny do systemu Dashboard'),
        (1, 'vm', 1, NULL, 1, NULL, NULL, 'SSH', 'root', 'demo-ssh-web', NULL, 22, 'root', 'SSH do web VM'),
        (1, 'vm', 1, NULL, 2, NULL, NULL, 'SSH', 'root', 'demo-ssh-db', NULL, 22, 'root', 'SSH do DB VM'),
        (1, 'application', 1, 2, 2, NULL, NULL, 'MySQL', 'dashboard_app', 'demo-mysql-app', NULL, 3306, 'app', 'Konto aplikacyjne do MySQL'),
        (1, 'network_device', NULL, NULL, NULL, NULL, 2, 'SSH', 'netadmin', 'demo-router-pass', NULL, 22, 'network-admin', 'Dostęp do routera brzegowego'),
        (1, 'network_device', NULL, NULL, NULL, NULL, 1, 'SSH', 'netadmin', 'demo-switch-pass', NULL, 22, 'network-admin', 'Dostęp do switcha core')");

    $pdo->exec("INSERT INTO discovered_ports (virtual_machine_id, ip_address, protocol, port, service_name, source, last_seen_at, notes) VALUES
        (1, '10.10.20.11', 'tcp', 22, 'ssh', 'agent', NOW(), 'Wykryte przez agenta'),
        (1, '10.10.20.11', 'tcp', 80, 'http', 'agent', NOW(), 'Wykryte przez agenta'),
        (1, '10.10.20.11', 'tcp', 443, 'https', 'agent', NOW(), 'Wykryte przez agenta'),
        (2, '10.10.30.11', 'tcp', 22, 'ssh', 'agent', NOW(), 'Wykryte przez agenta'),
        (2, '10.10.30.11', 'tcp', 3306, 'mysql', 'agent', NOW(), 'Wykryte przez agenta')");

    $pdo->exec("INSERT INTO agent_hosts (token, hostname, ip_address, virtual_machine_id, os_name, os_version, cpu_summary, ram_mb, disk_summary, firewall_summary, last_seen_at) VALUES
        ('demo-agent-token', 'vm-dashboard-web-01', '10.10.20.11', 1, 'Debian GNU/Linux', '12', '4 vCPU', 8192, '/ 120G ext4', 'ufw active: 22,80,443/tcp', NOW())");
}

function demo_find_id(PDO $pdo, string $table, string $column, mixed $value): ?int
{
    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $safeColumn = preg_replace('/[^a-z0-9_]/i', '', $column);
    $stmt = $pdo->prepare("SELECT id FROM {$safeTable} WHERE {$safeColumn} = ? LIMIT 1");
    $stmt->execute([$value]);
    $id = $stmt->fetchColumn();
    return $id ? (int) $id : null;
}

function demo_insert(PDO $pdo, string $table, string $column, mixed $value, array $data): int
{
    $existing = demo_find_id($pdo, $table, $column, $value);
    if ($existing) {
        return $existing;
    }
    $fields = array_keys($data);
    $placeholders = array_map(fn ($field) => ':' . $field, $fields);
    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $stmt = $pdo->prepare("INSERT INTO {$safeTable} (" . implode(', ', $fields) . ") VALUES (" . implode(', ', $placeholders) . ")");
    $stmt->execute($data);
    return (int) $pdo->lastInsertId();
}

function demo_insert_row(PDO $pdo, string $table, array $data): int
{
    $fields = array_keys($data);
    $placeholders = array_map(fn ($field) => ':' . $field, $fields);
    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $stmt = $pdo->prepare("INSERT INTO {$safeTable} (" . implode(', ', $fields) . ") VALUES (" . implode(', ', $placeholders) . ")");
    $stmt->execute($data);
    return (int) $pdo->lastInsertId();
}

function demo_has(PDO $pdo, string $table, array $where): bool
{
    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $parts = [];
    foreach ($where as $field => $value) {
        $safeField = preg_replace('/[^a-z0-9_]/i', '', $field);
        $parts[] = "{$safeField} = :{$field}";
    }
    $stmt = $pdo->prepare("SELECT id FROM {$safeTable} WHERE " . implode(' AND ', $parts) . ' LIMIT 1');
    $stmt->execute($where);
    return (bool) $stmt->fetchColumn();
}

function demo_vlan(PDO $pdo, int $tag, string $name, string $subnet, string $gateway): int
{
    $stmt = $pdo->prepare('SELECT id FROM vlans WHERE vlan_tag = ? LIMIT 1');
    $stmt->execute([$tag]);
    $id = $stmt->fetchColumn();
    if ($id) {
        return (int) $id;
    }
    $stmt = $pdo->prepare('INSERT INTO vlans (vlan_tag, name, subnet, gateway, notes) VALUES (?, ?, ?, ?, ?)');
    $stmt->execute([$tag, $name, $subnet, $gateway, 'Demo VLAN']);
    return (int) $pdo->lastInsertId();
}

function demo_app_link(PDO $pdo, int $systemId, int $appId, string $role): void
{
    if (!demo_has($pdo, 'system_applications', ['business_system_id' => $systemId, 'application_id' => $appId])) {
        demo_insert_row($pdo, 'system_applications', ['business_system_id' => $systemId, 'application_id' => $appId, 'role' => $role, 'notes' => 'Demo relation']);
    }
}

function demo_port(PDO $pdo, int $vmId, string $ip, int $port, string $service): void
{
    if (!demo_has($pdo, 'discovered_ports', ['virtual_machine_id' => $vmId, 'port' => $port, 'service_name' => $service])) {
        demo_insert_row($pdo, 'discovered_ports', [
            'virtual_machine_id' => $vmId,
            'ip_address' => $ip,
            'protocol' => 'tcp',
            'port' => $port,
            'service_name' => $service,
            'source' => 'agent',
            'last_seen_at' => date('Y-m-d H:i:s'),
            'notes' => 'Demo scan',
        ]);
    }
}

function demo_path(PDO $pdo, int $systemId, int $seq, string $from, string $to, ?int $deviceId, ?int $vlanId, string $protocol, int $port, string $notes): void
{
    if (!demo_has($pdo, 'system_paths', ['business_system_id' => $systemId, 'sequence_no' => $seq])) {
        demo_insert_row($pdo, 'system_paths', [
            'business_system_id' => $systemId,
            'sequence_no' => $seq,
            'from_label' => $from,
            'to_label' => $to,
            'via_device_id' => $deviceId,
            'vlan_id' => $vlanId,
            'protocol' => $protocol,
            'port' => $port,
            'notes' => $notes,
        ]);
    }
}

function demo_access(PDO $pdo, int $userId, string $targetType, ?int $systemId, ?int $appId, ?int $vmId, ?int $deviceId, string $protocol, string $login, string $secret, int $port, string $scope, ?int $hypervisorId = null): void
{
    if (!demo_has($pdo, 'access_credentials', ['user_id' => $userId, 'login' => $login, 'protocol' => $protocol])) {
        demo_insert_row($pdo, 'access_credentials', [
            'user_id' => $userId,
            'target_type' => $targetType,
            'business_system_id' => $systemId,
            'application_id' => $appId,
            'virtual_machine_id' => $vmId,
            'physical_server_id' => null,
            'hypervisor_id' => $hypervisorId,
            'network_device_id' => $deviceId,
            'protocol' => $protocol,
            'login' => $login,
            'password_secret' => $secret,
            'url' => $systemId ? 'https://' . strtolower(str_replace(' ', '-', (string) row_label($systemId, 'business_systems'))) . '.example.local' : null,
            'port' => $port,
            'scope' => $scope,
            'notes' => 'Demo credential',
        ]);
    }
}

function seed_large_demo_data(PDO $pdo): void
{
    $passwordHash = '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi';

    $demoCompany = demo_insert($pdo, 'companies', 'name', 'Demo Sp. z o.o.', ['name' => 'Demo Sp. z o.o.', 'tax_id' => '0000000000', 'contact_email' => 'it@example.com', 'phone' => '+48 000 000 000', 'notes' => 'Przykładowa firma startowa.']);
    $northwind = demo_insert($pdo, 'companies', 'name', 'Northwind Retail', ['name' => 'Northwind Retail', 'tax_id' => '5250001112', 'contact_email' => 'noc@northwind.local', 'phone' => '+48 22 100 20 30', 'notes' => 'Sieć sklepów z rozproszoną infrastrukturą.']);
    $factory = demo_insert($pdo, 'companies', 'name', 'Fabryka Alfa', ['name' => 'Fabryka Alfa', 'tax_id' => '6790007788', 'contact_email' => 'it@fabryka-alfa.local', 'phone' => '+48 12 300 40 50', 'notes' => 'Produkcja, ERP i systemy OT/SCADA.']);

    $userIds = [];
    foreach ([
        ['Jan Kowalski', 'jan.kowalski@example.com', 'editor'],
        ['Anna Nowak', 'anna.nowak@example.com', 'viewer'],
        ['Piotr Zielinski', 'piotr.zielinski@example.com', 'editor'],
        ['Ewa Admin', 'ewa.admin@example.com', 'admin'],
    ] as [$name, $email, $role]) {
        $userIds[$email] = demo_find_id($pdo, 'users', 'email', $email) ?: demo_insert_row($pdo, 'users', ['name' => $name, 'email' => $email, 'password_hash' => $passwordHash, 'role' => $role]);
    }
    $adminId = demo_find_id($pdo, 'users', 'email', 'admin@example.com') ?: $userIds['ewa.admin@example.com'];

    $dc = [];
    $dc['WAW'] = demo_insert($pdo, 'data_centers', 'name', 'DC Warszawa', ['company_id' => $demoCompany, 'name' => 'DC Warszawa', 'city' => 'Warszawa', 'address' => 'ul. Serwerowa 1', 'notes' => 'Główna serwerownia produkcyjna.']);
    $dc['KRK'] = demo_insert($pdo, 'data_centers', 'name', 'DC Krakow DR', ['company_id' => $factory, 'name' => 'DC Krakow DR', 'city' => 'Krakow', 'address' => 'ul. Przemyslowa 7', 'notes' => 'Zapasowa lokalizacja i ERP.']);
    $dc['GDA'] = demo_insert($pdo, 'data_centers', 'name', 'DC Gdansk Edge', ['company_id' => $northwind, 'name' => 'DC Gdansk Edge', 'city' => 'Gdansk', 'address' => 'ul. Portowa 12', 'notes' => 'Edge dla oddzialow polnocnych.']);
    $dc['POZ'] = demo_insert($pdo, 'data_centers', 'name', 'Oddzial Poznan', ['company_id' => $northwind, 'name' => 'Oddzial Poznan', 'city' => 'Poznan', 'address' => 'ul. Handlowa 4', 'notes' => 'Mala serwerownia oddzialowa.']);

    $rack = [];
    foreach ([
        ['A', 'RACK-A01', $dc['WAW'], 'A', 42], ['B', 'RACK-B02', $dc['WAW'], 'B', 42], ['K', 'KRK-RACK-DR01', $dc['KRK'], 'DR', 42], ['G', 'GDA-RACK-EDGE01', $dc['GDA'], 'EDGE', 24], ['P', 'POZ-RACK-BR01', $dc['POZ'], 'BR', 18],
    ] as [$key, $name, $dcId, $row, $height]) {
        $rack[$key] = demo_insert($pdo, 'racks', 'name', $name, ['data_center_id' => $dcId, 'name' => $name, 'row_label' => $row, 'height_u' => $height, 'notes' => 'Demo rack']);
    }

    $vlan = [];
    foreach ([[10,'MGMT','10.10.10.0/24','10.10.10.1'],[20,'APP','10.10.20.0/24','10.10.20.1'],[30,'DB','10.10.30.0/24','10.10.30.1'],[40,'DMZ','10.10.40.0/24','10.10.40.1'],[50,'MONITORING','10.10.50.0/24','10.10.50.1'],[60,'BACKUP','10.10.60.0/24','10.10.60.1'],[120,'KRK-APP','10.12.20.0/24','10.12.20.1'],[130,'KRK-DB','10.12.30.0/24','10.12.30.1'],[220,'GDA-EDGE','10.22.20.0/24','10.22.20.1'],[320,'POZ-BRANCH','10.32.20.0/24','10.32.20.1']] as [$tag, $name, $subnet, $gw]) {
        $vlan[$tag] = demo_vlan($pdo, $tag, $name, $subnet, $gw);
    }

    $net = [];
    foreach ([
        ['DC-WAW-MGMT',$dc['WAW'],10,'10.10.10.0/24','10.10.10.1','management'], ['DC-WAW-APP',$dc['WAW'],20,'10.10.20.0/24','10.10.20.1','application'], ['DC-WAW-DB',$dc['WAW'],30,'10.10.30.0/24','10.10.30.1','database'], ['DC-WAW-DMZ',$dc['WAW'],40,'10.10.40.0/24','10.10.40.1','dmz'], ['DC-WAW-MON',$dc['WAW'],50,'10.10.50.0/24','10.10.50.1','monitoring'], ['DC-WAW-BACKUP',$dc['WAW'],60,'10.10.60.0/24','10.10.60.1','backup'], ['DC-KRK-APP',$dc['KRK'],120,'10.12.20.0/24','10.12.20.1','application'], ['DC-KRK-DB',$dc['KRK'],130,'10.12.30.0/24','10.12.30.1','database'], ['DC-GDA-EDGE',$dc['GDA'],220,'10.22.20.0/24','10.22.20.1','edge'], ['POZ-BRANCH-LAN',$dc['POZ'],320,'10.32.20.0/24','10.32.20.1','branch'], ['VPN-USERS',$dc['WAW'],null,'10.20.0.0/24','10.20.0.1','vpn'], ['WAN-MPLS',$dc['WAW'],null,'172.16.0.0/24','172.16.0.1','wan']
    ] as [$name, $dcId, $tag, $cidr, $gw, $zone]) {
        $net[$name] = demo_insert($pdo, 'networks', 'name', $name, ['company_id' => $demoCompany, 'data_center_id' => $dcId, 'vlan_id' => $tag ? $vlan[$tag] : null, 'name' => $name, 'cidr' => $cidr, 'gateway' => $gw, 'purpose' => $zone, 'security_zone' => $zone, 'notes' => 'Demo network']);
    }

    $dev = [];
    foreach ([
        ['RTR-EDGE-01',$rack['A'],'router','MikroTik','CCR','U39','10.10.10.1'], ['SW-CORE-01',$rack['A'],'switch','Cisco','C9300','U40','10.10.10.2'], ['FW-DMZ-01',$rack['A'],'firewall','Fortinet','FortiGate 100F','U38','10.10.10.3'], ['RTR-KRK-DR-01',$rack['K'],'router','MikroTik','CCR2004','U20','10.12.10.1'], ['SW-KRK-DR-01',$rack['K'],'switch','Aruba','CX6100','U21','10.12.10.2'], ['RTR-GDA-EDGE-01',$rack['G'],'router','Cisco','ISR4331','U10','10.22.10.1'], ['SW-GDA-EDGE-01',$rack['G'],'switch','Cisco','C9200','U11','10.22.10.2'], ['RTR-POZ-BR-01',$rack['P'],'router','MikroTik','RB5009','U5','10.32.20.1'], ['SW-POZ-BR-01',$rack['P'],'switch','Ubiquiti','USW-Pro','U6','10.32.20.2'],
    ] as [$name, $rackId, $type, $vendor, $model, $ru, $ip]) {
        $dev[$name] = demo_insert($pdo, 'network_devices', 'name', $name, ['rack_id' => $rackId, 'name' => $name, 'type' => $type, 'vendor' => $vendor, 'model' => $model, 'serial_number' => 'SN-' . $name, 'rack_unit' => $ru, 'management_ip' => $ip, 'notes' => 'Demo device']);
    }

    foreach ([['RTR-EDGE-01','DC-WAW-MGMT','ether-mgmt','10.10.10.1','routed','10'],['RTR-EDGE-01','DC-WAW-APP','ether-app','10.10.20.1','routed','20'],['RTR-EDGE-01','DC-WAW-DB','ether-db','10.10.30.1','routed','30'],['RTR-EDGE-01','DC-WAW-DMZ','ether-dmz','10.10.40.1','routed','40'],['SW-CORE-01','DC-WAW-MGMT','Vlan10','10.10.10.2','routed','10,20,30,40,50,60'],['RTR-KRK-DR-01','DC-KRK-APP','vlan120','10.12.20.1','routed','120'],['RTR-KRK-DR-01','DC-KRK-DB','vlan130','10.12.30.1','routed','130'],['RTR-GDA-EDGE-01','DC-GDA-EDGE','vlan220','10.22.20.1','routed','220'],['RTR-POZ-BR-01','POZ-BRANCH-LAN','bridge-lan','10.32.20.1','routed','320']] as [$deviceName,$networkName,$iface,$ip,$mode,$allowed]) {
        if (!demo_has($pdo, 'network_device_interfaces', ['network_device_id' => $dev[$deviceName], 'name' => $iface])) {
            demo_insert_row($pdo, 'network_device_interfaces', ['network_device_id' => $dev[$deviceName], 'network_id' => $net[$networkName], 'name' => $iface, 'ip_address' => $ip, 'mac_address' => null, 'mode' => $mode, 'allowed_vlans' => $allowed, 'notes' => 'Demo interface']);
        }
    }

    foreach ([['WAN WAW-KRK','RTR-EDGE-01','RTR-KRK-DR-01','WAN-MPLS'],['WAN WAW-GDA','RTR-EDGE-01','RTR-GDA-EDGE-01','WAN-MPLS'],['WAN WAW-POZ','RTR-EDGE-01','RTR-POZ-BR-01','WAN-MPLS'],['Core do DMZ','SW-CORE-01','FW-DMZ-01','DC-WAW-DMZ'],['KRK router-switch','RTR-KRK-DR-01','SW-KRK-DR-01','DC-KRK-APP'],['GDA router-switch','RTR-GDA-EDGE-01','SW-GDA-EDGE-01','DC-GDA-EDGE'],['POZ router-switch','RTR-POZ-BR-01','SW-POZ-BR-01','POZ-BRANCH-LAN']] as [$name,$from,$to,$networkName]) {
        if (!demo_has($pdo, 'network_links', ['name' => $name])) {
            demo_insert_row($pdo, 'network_links', ['vlan_id' => null, 'from_device_id' => $dev[$from], 'to_device_id' => $dev[$to], 'name' => $name, 'from_port' => 'uplink', 'to_port' => 'uplink', 'notes' => 'Demo WAN/LAN link via ' . $networkName]);
        }
    }

    $srv = [];
    foreach ([
        ['srv-pve-01',$rack['A'],'Dell','PowerEdge R740','U20-U21','10.10.10.20'], ['srv-app-02',$rack['B'],'HPE','DL380 Gen10','U12-U13','10.10.10.22'], ['srv-backup-01',$rack['B'],'Dell','PowerEdge R540','U18-U19','10.10.10.30'], ['srv-krk-pve-01',$rack['K'],'Lenovo','SR650','U14-U15','10.12.10.20'], ['srv-gda-edge-01',$rack['G'],'Dell','R450','U12-U13','10.22.10.20'], ['srv-poz-branch-01',$rack['P'],'HPE','MicroServer','U8','10.32.20.10']
    ] as [$host, $rackId, $vendor, $model, $ru, $ip]) {
        $srv[$host] = demo_insert($pdo, 'physical_servers', 'hostname', $host, ['rack_id' => $rackId, 'hostname' => $host, 'vendor' => $vendor, 'model' => $model, 'serial_number' => 'SN-' . $host, 'rack_unit' => $ru, 'cpu' => '2x Intel Xeon / AMD EPYC demo', 'ram_gb' => 128, 'storage' => 'SSD RAID / NVMe demo', 'lan' => '2x10GbE trunk', 'management_ip' => $ip, 'notes' => 'Demo physical host']);
    }

    foreach ([['srv-pve-01','DC-WAW-MGMT','eno1','10.10.10.20','SW-CORE-01','Te1/0/20'],['srv-app-02','DC-WAW-APP','bond0.20','10.10.20.22','SW-CORE-01','Te1/0/22'],['srv-backup-01','DC-WAW-BACKUP','bond0.60','10.10.60.30','SW-CORE-01','Te1/0/30'],['srv-krk-pve-01','DC-KRK-APP','bond0.120','10.12.20.20','SW-KRK-DR-01','Gi1/0/20'],['srv-gda-edge-01','DC-GDA-EDGE','bond0.220','10.22.20.20','SW-GDA-EDGE-01','Gi1/0/12'],['srv-poz-branch-01','POZ-BRANCH-LAN','eth0','10.32.20.10','SW-POZ-BR-01','Gi1/0/8']] as [$host,$networkName,$iface,$ip,$switch,$port]) {
        if (!demo_has($pdo, 'physical_server_networks', ['physical_server_id' => $srv[$host], 'network_id' => $net[$networkName]])) {
            demo_insert_row($pdo, 'physical_server_networks', ['physical_server_id' => $srv[$host], 'network_id' => $net[$networkName], 'interface_name' => $iface, 'ip_address' => $ip, 'mac_address' => null, 'switch_device_id' => $dev[$switch], 'switch_port' => $port, 'notes' => 'Demo server uplink']);
        }
    }

    $hyp = [];
    foreach ([['pve-waw-01','srv-pve-01','proxmox','10.10.10.21'],['esxi-app-02','srv-app-02','esxi','10.10.10.23'],['pve-krk-01','srv-krk-pve-01','proxmox','10.12.10.21'],['pve-gda-edge-01','srv-gda-edge-01','proxmox','10.22.10.21'],['kvm-poz-01','srv-poz-branch-01','kvm','10.32.20.11']] as [$name,$host,$type,$ip]) {
        $hyp[$name] = demo_insert($pdo, 'hypervisors', 'name', $name, ['physical_server_id' => $srv[$host], 'name' => $name, 'type' => $type, 'version' => 'demo', 'management_ip' => $ip, 'vlan_summary' => 'Trunk demo', 'notes' => 'Demo hypervisor']);
    }

    $vm = [];
    foreach ([
        ['vm-dashboard-web-01','pve-waw-01','DC-WAW-APP',20,'linux',4,8,120,'10.10.20.11'], ['vm-dashboard-db-01','pve-waw-01','DC-WAW-DB',30,'linux',4,16,300,'10.10.30.11'], ['vm-monitoring-01','esxi-app-02','DC-WAW-MON',50,'linux',4,12,160,'10.10.50.11'], ['vm-gitlab-01','esxi-app-02','DC-WAW-APP',20,'linux',8,32,500,'10.10.20.21'], ['vm-backup-01','pve-waw-01','DC-WAW-BACKUP',60,'linux',4,16,2000,'10.10.60.11'], ['vm-erp-app-01','pve-krk-01','DC-KRK-APP',120,'windows',8,24,250,'10.12.20.11'], ['vm-erp-db-01','pve-krk-01','DC-KRK-DB',130,'windows',8,32,800,'10.12.30.11'], ['vm-helpdesk-01','pve-gda-edge-01','DC-GDA-EDGE',220,'linux',4,8,120,'10.22.20.11'], ['vm-hr-portal-01','kvm-poz-01','POZ-BRANCH-LAN',320,'linux',2,4,80,'10.32.20.21'], ['vm-pos-sync-01','pve-gda-edge-01','DC-GDA-EDGE',220,'linux',2,4,80,'10.22.20.31']
    ] as [$name,$hypName,$networkName,$tag,$os,$cpu,$ram,$disk,$ip]) {
        $vm[$name] = demo_insert($pdo, 'virtual_machines', 'name', $name, ['hypervisor_id' => $hyp[$hypName], 'vlan_id' => $vlan[$tag], 'name' => $name, 'os_type' => $os, 'cpu_count' => $cpu, 'ram_gb' => $ram, 'storage_gb' => $disk, 'ip_address' => $ip, 'notes' => 'Demo VM']);
        if (!demo_has($pdo, 'virtual_machine_networks', ['virtual_machine_id' => $vm[$name], 'network_id' => $net[$networkName]])) {
            demo_insert_row($pdo, 'virtual_machine_networks', ['virtual_machine_id' => $vm[$name], 'network_id' => $net[$networkName], 'interface_name' => 'eth0', 'ip_address' => $ip, 'mac_address' => null, 'open_ports' => '22,80,443', 'firewall_profile' => 'demo firewall rules', 'notes' => 'Demo VM network']);
        }
    }

    $app = [];
    foreach ([
        ['Apache Dashboard Frontend','vm-dashboard-web-01','apache','2.4',443], ['Dashboard MySQL','vm-dashboard-db-01','mysql','8.0',3306], ['Zabbix Server','vm-monitoring-01','app','6.4',8080], ['Zabbix PostgreSQL','vm-monitoring-01','postgres','15',5432], ['GitLab Rails','vm-gitlab-01','nginx','16.x',443], ['GitLab PostgreSQL','vm-gitlab-01','postgres','14',5432], ['Veeam Backup API','vm-backup-01','app','12',9398], ['ERP IIS','vm-erp-app-01','app','10',443], ['ERP MSSQL','vm-erp-db-01','mssql','2019',1433], ['Helpdesk Nginx','vm-helpdesk-01','nginx','1.24',443], ['Helpdesk MySQL','vm-helpdesk-01','mysql','8.0',3306], ['HR Portal Apache','vm-hr-portal-01','apache','2.4',443], ['POS Sync API','vm-pos-sync-01','app','1.0',8443]
    ] as [$name,$vmName,$type,$version,$port]) {
        $app[$name] = demo_insert($pdo, 'applications', 'name', $name, ['virtual_machine_id' => $vm[$vmName], 'name' => $name, 'type' => $type, 'version' => $version, 'port' => $port, 'config_path' => '/etc/demo/' . strtolower(str_replace(' ', '-', $name)), 'notes' => 'Demo application']);
    }

    $sys = [];
    foreach ([['Dashboard',$demoCompany,'IT Operations','high','Wewnętrzny dashboard operacyjny firmy.'], ['Monitoring',$demoCompany,'NOC','critical','Monitoring infrastruktury i usług.'], ['GitLab',$demoCompany,'DevOps','high','Repozytoria kodu i CI/CD.'], ['Backup Centralny',$demoCompany,'Backup Team','critical','Kopie zapasowe VM i baz danych.'], ['ERP Produkcja',$factory,'Finance/Production','critical','ERP fabryki i planowanie produkcji.'], ['Helpdesk Retail',$northwind,'Service Desk','medium','Zgłoszenia sklepów i oddziałów.'], ['HR Portal',$northwind,'HR','medium','Portal kadrowy w oddziale Poznan.'], ['POS Synchronizacja',$northwind,'Retail IT','high','Synchronizacja kas i stanów magazynowych.']] as [$name,$company,$owner,$crit,$desc]) {
        $sys[$name] = demo_insert($pdo, 'business_systems', 'name', $name, ['company_id' => $company, 'name' => $name, 'owner' => $owner, 'criticality' => $crit, 'description' => $desc]);
    }

    foreach ([['Dashboard','Apache Dashboard Frontend','web'],['Dashboard','Dashboard MySQL','database'],['Monitoring','Zabbix Server','monitoring'],['Monitoring','Zabbix PostgreSQL','database'],['GitLab','GitLab Rails','web'],['GitLab','GitLab PostgreSQL','database'],['Backup Centralny','Veeam Backup API','backup-api'],['ERP Produkcja','ERP IIS','app'],['ERP Produkcja','ERP MSSQL','database'],['Helpdesk Retail','Helpdesk Nginx','web'],['Helpdesk Retail','Helpdesk MySQL','database'],['HR Portal','HR Portal Apache','web'],['POS Synchronizacja','POS Sync API','sync-api']] as [$systemName,$appName,$role]) {
        demo_app_link($pdo, $sys[$systemName], $app[$appName], $role);
    }

    foreach ([['vm-dashboard-web-01','10.10.20.11',[22=>'ssh',80=>'http',443=>'https']],['vm-dashboard-db-01','10.10.30.11',[22=>'ssh',3306=>'mysql']],['vm-monitoring-01','10.10.50.11',[22=>'ssh',8080=>'zabbix',5432=>'postgres']],['vm-gitlab-01','10.10.20.21',[22=>'ssh',80=>'http',443=>'https',5432=>'postgres']],['vm-backup-01','10.10.60.11',[22=>'ssh',9398=>'veeam']],['vm-erp-app-01','10.12.20.11',[3389=>'rdp',443=>'https']],['vm-erp-db-01','10.12.30.11',[3389=>'rdp',1433=>'mssql']],['vm-helpdesk-01','10.22.20.11',[22=>'ssh',443=>'https',3306=>'mysql']],['vm-hr-portal-01','10.32.20.21',[22=>'ssh',443=>'https']],['vm-pos-sync-01','10.22.20.31',[22=>'ssh',8443=>'api']]] as [$vmName,$ip,$ports]) {
        foreach ($ports as $port => $service) {
            demo_port($pdo, $vm[$vmName], $ip, (int) $port, $service);
        }
    }

    $routes = [
        ['Dashboard', [[1,'VPN-USERS','RTR-EDGE-01','RTR-EDGE-01',20,'HTTPS',443],[2,'RTR-EDGE-01','SW-CORE-01','SW-CORE-01',20,'HTTPS',443],[3,'SW-CORE-01','vm-dashboard-web-01','SW-CORE-01',20,'HTTPS',443],[4,'vm-dashboard-web-01','vm-dashboard-db-01','SW-CORE-01',30,'MySQL',3306]]],
        ['Monitoring', [[1,'NOC VPN','RTR-EDGE-01','RTR-EDGE-01',50,'HTTPS',443],[2,'RTR-EDGE-01','SW-CORE-01','SW-CORE-01',50,'HTTPS',443],[3,'SW-CORE-01','vm-monitoring-01','SW-CORE-01',50,'Zabbix',8080]]],
        ['GitLab', [[1,'Developer VPN','FW-DMZ-01','FW-DMZ-01',40,'HTTPS',443],[2,'FW-DMZ-01','SW-CORE-01','SW-CORE-01',20,'HTTPS',443],[3,'SW-CORE-01','vm-gitlab-01','SW-CORE-01',20,'HTTPS',443]]],
        ['ERP Produkcja', [[1,'Oddzial / VPN','RTR-EDGE-01','RTR-EDGE-01',120,'HTTPS',443],[2,'RTR-EDGE-01','RTR-KRK-DR-01','RTR-KRK-DR-01',120,'MPLS',443],[3,'RTR-KRK-DR-01','vm-erp-app-01','SW-KRK-DR-01',120,'HTTPS',443],[4,'vm-erp-app-01','vm-erp-db-01','SW-KRK-DR-01',130,'MSSQL',1433]]],
        ['Helpdesk Retail', [[1,'Sklepy VPN','RTR-EDGE-01','RTR-EDGE-01',220,'HTTPS',443],[2,'RTR-EDGE-01','RTR-GDA-EDGE-01','RTR-GDA-EDGE-01',220,'MPLS',443],[3,'RTR-GDA-EDGE-01','vm-helpdesk-01','SW-GDA-EDGE-01',220,'HTTPS',443]]],
        ['HR Portal', [[1,'Pracownicy POZ','RTR-POZ-BR-01','RTR-POZ-BR-01',320,'HTTPS',443],[2,'RTR-POZ-BR-01','vm-hr-portal-01','SW-POZ-BR-01',320,'HTTPS',443]]],
        ['POS Synchronizacja', [[1,'Kasy sklepowe','RTR-GDA-EDGE-01','RTR-GDA-EDGE-01',220,'API',8443],[2,'RTR-GDA-EDGE-01','vm-pos-sync-01','SW-GDA-EDGE-01',220,'API',8443]]],
    ];
    foreach ($routes as [$systemName, $steps]) {
        foreach ($steps as [$seq,$from,$to,$deviceName,$tag,$proto,$port]) {
            demo_path($pdo, $sys[$systemName], $seq, $from, $to, $dev[$deviceName] ?? null, $vlan[$tag] ?? null, $proto, $port, 'Demo route');
        }
    }

    $accessUsers = [$adminId, $userIds['jan.kowalski@example.com'], $userIds['anna.nowak@example.com'], $userIds['piotr.zielinski@example.com'], $userIds['ewa.admin@example.com']];
    foreach ([['Dashboard','Apache Dashboard Frontend','vm-dashboard-web-01','SSH','dashboard-admin',22,'admin'],['Monitoring','Zabbix Server','vm-monitoring-01','HTTPS','zabbix-operator',443,'operator'],['GitLab','GitLab Rails','vm-gitlab-01','HTTPS','gitlab-maintainer',443,'maintainer'],['ERP Produkcja','ERP IIS','vm-erp-app-01','RDP','erp-admin',3389,'admin'],['Helpdesk Retail','Helpdesk Nginx','vm-helpdesk-01','HTTPS','helpdesk-agent',443,'agent'],['HR Portal','HR Portal Apache','vm-hr-portal-01','HTTPS','hr-user',443,'user'],['POS Synchronizacja','POS Sync API','vm-pos-sync-01','SSH','pos-sync',22,'operator']] as $i => [$systemName,$appName,$vmName,$protocol,$login,$port,$scope]) {
        demo_access($pdo, $accessUsers[$i % count($accessUsers)], $protocol === 'SSH' || $protocol === 'RDP' ? 'vm' : 'system', $sys[$systemName], $app[$appName], $vm[$vmName], null, $protocol, $login, 'demo-' . strtolower($login), $port, $scope);
    }
    foreach ([['RTR-EDGE-01','netadmin-waw'],['RTR-KRK-DR-01','netadmin-krk'],['RTR-GDA-EDGE-01','netadmin-gda'],['RTR-POZ-BR-01','netadmin-poz'],['FW-DMZ-01','fw-admin']] as [$deviceName,$login]) {
        demo_access($pdo, $adminId, 'network_device', null, null, null, $dev[$deviceName], 'SSH', $login, 'demo-' . $login, 22, 'network-admin');
    }

    foreach ([['pve-waw-01','pve-admin-waw'],['esxi-app-02','esxi-admin-app'],['pve-krk-01','pve-admin-krk'],['pve-gda-edge-01','pve-admin-gda'],['kvm-poz-01','kvm-admin-poz']] as [$hypervisorName,$login]) {
        demo_access($pdo, $adminId, 'hypervisor', null, null, null, null, 'HTTPS', $login, 'demo-' . $login, 8006, 'hypervisor-admin', $hyp[$hypervisorName]);
    }

    foreach ([['demo-agent-waw-web','vm-dashboard-web-01','10.10.20.11','Debian GNU/Linux','12'],['demo-agent-waw-monitoring','vm-monitoring-01','10.10.50.11','Ubuntu','22.04'],['demo-agent-krk-erp','vm-erp-app-01','10.12.20.11','Windows Server','2022'],['demo-agent-gda-helpdesk','vm-helpdesk-01','10.22.20.11','Debian GNU/Linux','12'],['demo-agent-poz-hr','vm-hr-portal-01','10.32.20.21','Rocky Linux','9']] as [$token,$vmName,$ip,$os,$ver]) {
        if (!demo_find_id($pdo, 'agent_hosts', 'token', $token)) {
            demo_insert_row($pdo, 'agent_hosts', ['token' => $token, 'hostname' => $vmName, 'ip_address' => $ip, 'virtual_machine_id' => $vm[$vmName], 'physical_server_id' => null, 'os_name' => $os, 'os_version' => $ver, 'cpu_summary' => 'Demo CPU', 'ram_mb' => 8192, 'disk_summary' => '/ demo disk', 'firewall_summary' => 'demo firewall', 'last_seen_at' => date('Y-m-d H:i:s')]);
        }
    }
}

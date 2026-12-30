<?php

/**
 * Eksport bazy do pliku i czyszczenie całej bazy (Ustawienia → Eksport i czyszczenie, tylko administrator).
 *
 * Plik ma układ rozumiany przez "./run.sh import": sysmon.sql, scan_secret.key, uploads/, manifest.json i tables.txt.
 * Kopia części danych (wybrane grupy) zawiera tylko tabele tych grup; import podmienia wtedy same te tabele.
 * Czyszczenie zawsze najpierw zapisuje taki plik w app/storage/backups. Tabele, które zostają, są wymienione niżej;
 * nowa tabela z danymi jest czyszczona bez dopisywania czegokolwiek.
 */

/** Zostają zawsze: stan struktury, słowniki i katalog podatności (dane publiczne, pobierają się wiele godzin). */
const WIPE_KEEP_ALWAYS = ['sysmon_schema_state', 'sysmon_seed_state', 'sysmon_versions', 'job_functions', 'document_types', 'network_zones',
    'cve_feeds', 'cve_records', 'cve_criteria', 'cve_distro_fixes', 'cve_distro_text', 'cve_kev', 'cve_checks', 'cve_hits', 'ip_country'];

/** Zostają przy czyszczeniu samych danych: konta, ustawienia i połączenia agentów. */
const WIPE_KEEP_CONFIG = ['users', 'permission_profiles', 'user_view_prefs', 'app_settings', 'notifications', 'notify_schedules', 'translations', 'api_tokens',
    'relay_agents', 'scan_probes', 'report_defs', 'agent_blocked', 'password_resets', 'auth_throttle', 'login_remember'];

/** Fraza do przepisania przed czyszczeniem - ta sama we wszystkich językach, żeby nie dało się jej pomylić. */
const WIPE_PHRASE = 'SIEMDB-WIPE';

function storage_path(string $name = ''): string
{
    return dirname(__DIR__) . '/storage' . ($name !== '' ? '/' . $name : '');
}

function backup_dir(): string
{
    $dir = storage_path('backups');
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException(t('Nie można utworzyć katalogu na kopie (app/storage/backups).'));
    }
    return $dir;
}

/** Tabele z historią, które można pominąć, żeby plik był mniejszy. */
function backup_history_tables(): array
{
    return ['metric_samples', 'availability_spans', 'app_log', 'api_log', 'action_log', 'agent_scan_results', 'scan_runs', 'discovered_host_observations', 'outbox', 'alert_events'];
}

/** Tabele stanu struktury: trafiają tylko do pełnej kopii, bo opisują całą bazę, a nie jej część. */
const BACKUP_STATE_TABLES = ['sysmon_schema_state', 'sysmon_seed_state', 'sysmon_versions'];

/**
 * Grupy danych do wyboru przy eksporcie: [kod => [nazwa, opis, tabele]]. Ostatnia grupa („other”) nie ma listy -
 * należy do niej każda tabela spoza pozostałych grup, więc nowa tabela nigdy nie wypadnie z kopii.
 */
function backup_groups(): array
{
    return [
        'settings' => [t('Konta i ustawienia'), t('Użytkownicy, profile uprawnień, ustawienia portalu z kluczami API (AI, NVD), konfiguracja e-mail i SMS, powiadomienia, harmonogramy, tokeny API, agenty relay, tłumaczenia, zapisane raporty.'),
            [...WIPE_KEEP_CONFIG, 'user_grants', 'retention_rules', 'relay_credentials', 'relay_net_rules']],
        'automation' => [t('Automatyzacje i RCE'), t('Automatyzacje z historią uruchomień, grupy wykluczeń, skrypty RCE, zmienne i hasła RCE.'),
            ['flows', 'flow_runs', 'flow_run_steps', 'automation_approvals', 'siem_exclusion_groups', 'siem_exclusions', 'rce_scripts', 'rce_variable_sets', 'rce_variable_rows', 'rce_credentials', 'rce_runs']],
        'devices' => [t('Urządzenia'), t('Serwery, wirtualizacja, urządzenia sieciowe, wykryte hosty, aplikacje, wyniki skanów, monitory oraz dostępy skanujące i dane dostępowe.'),
            [...WIPE_DEVICE_TABLES, 'scan_targets', 'access_credentials', 'host_container_events', 'device_routes', 'entity_aliases', 'external_refs']],
        'cve' => [t('Katalog podatności CVE'), t('Duży i publiczny - portal pobiera go sam, ale trwa to wiele godzin.'),
            ['cve_feeds', 'cve_records', 'cve_criteria', 'cve_distro_fixes', 'cve_distro_text', 'cve_kev', 'cve_checks', 'cve_hits', 'ip_country']],
        'other' => [t('Pozostała ewidencja'), t('Projekty, zadania, dokumenty i załączniki, firmy, osoby, licencje, sieci i VLAN-y, incydenty, zgodność, słowniki, rozmowy z AI.'), null],
    ];
}

/** Do której grupy należy tabela (null = tabela stanu struktury). */
function backup_table_group(string $table): ?string
{
    static $map = null;
    if ($map === null) {
        $map = [];
        foreach (backup_groups() as $code => [, , $tables]) {
            foreach ((array) $tables as $name) {
                $map[$name] ??= $code;
            }
        }
    }
    return in_array($table, BACKUP_STATE_TABLES, true) ? null : ($map[$table] ?? 'other');
}

/** Poprawia wybór grup z formularza; null albo wszystkie grupy = pełna kopia. */
function backup_groups_pick(?array $groups): ?array
{
    $all = array_keys(backup_groups());
    if ($groups === null) {
        return null;
    }
    $picked = array_values(array_intersect($all, array_map('strval', $groups)));
    if (!$picked) {
        throw new RuntimeException(t('Zaznacz przynajmniej jedną grupę danych.'));
    }
    return count($picked) === count($all) ? null : $picked;
}

/** Zrzut całej bazy do pliku SQL, w jednej spójnej transakcji i bez wczytywania tabel do pamięci. */
function backup_dump_sql(string $file, bool $withHistory = true, ?array $groups = null): array
{
    $done = [];
    $out = fopen($file, 'w');
    if (!$out) {
        throw new RuntimeException(t('Nie można zapisać kopii.'));
    }
    chmod($file, 0600);
    $name = getenv('DB_NAME') ?: 'sysmon';
    $pdo = new PDO('mysql:host=' . (getenv('DB_HOST') ?: '127.0.0.1') . ';port=' . (int) (getenv('DB_PORT') ?: 3306) . ";dbname={$name};charset=utf8mb4", getenv('DB_USER') ?: 'sysmon', getenv('DB_PASS') ?: 'sysmon_pass', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_NUM, PDO::ATTR_STRINGIFY_FETCHES => true,
    ]);
    $pdo->exec("SET time_zone = '+00:00'");
    $pdo->exec('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ');
    $pdo->exec('START TRANSACTION WITH CONSISTENT SNAPSHOT');
    $write = function (string $text) use ($out): void {
        if (fwrite($out, $text) !== strlen($text)) {
            throw new RuntimeException(t('Nie można zapisać kopii - brak miejsca na dysku?'));
        }
    };
    $write("-- SIEMDB " . app_version() . ', ' . date('Y-m-d H:i:s') . "\nSET NAMES utf8mb4;\nSET time_zone = '+00:00';\nSET FOREIGN_KEY_CHECKS = 0;\nSET UNIQUE_CHECKS = 0;\nSET sql_mode = 'NO_AUTO_VALUE_ON_ZERO';\n"
        . "CREATE DATABASE IF NOT EXISTS `{$name}` DEFAULT CHARACTER SET utf8mb4;\nUSE `{$name}`;\n\n");
    $columns = $pdo->prepare("SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = ? AND table_name = ? AND extra NOT LIKE '%STORED GENERATED%' AND extra NOT LIKE '%VIRTUAL GENERATED%' ORDER BY ordinal_position");
    foreach ($pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' ORDER BY table_name")->fetchAll(PDO::FETCH_COLUMN) as $table) {
        // Kopia części danych: pominięta tabela nie trafia do pliku wcale, więc import zostawia ją na miejscu bez zmian.
        if ($groups !== null && !in_array(backup_table_group($table), $groups, true)) {
            continue;
        }
        $done[] = $table;
        $create = (string) $pdo->query("SHOW CREATE TABLE `{$table}`")->fetch()[1];
        $write("DROP TABLE IF EXISTS `{$table}`;\n{$create};\n");
        if (!$withHistory && in_array($table, backup_history_tables(), true)) {
            $write("\n");
            continue;
        }
        $columns->execute([$name, $table]);
        $cols = $columns->fetchAll();
        $list = implode(', ', array_map(fn ($c) => "`{$c[0]}`", $cols));
        $binary = array_map(fn ($c) => preg_match('/binary|blob|^bit$/', $c[1]) === 1, $cols);
        $pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, false);
        $rows = $pdo->query("SELECT {$list} FROM `{$table}`");
        $buffer = '';
        foreach ($rows as $row) {
            $values = [];
            foreach ($row as $i => $value) {
                $values[] = $value === null ? 'NULL' : ($binary[$i] ? ($value === '' ? "''" : '0x' . bin2hex($value)) : $pdo->quote($value));
            }
            $buffer .= ($buffer === '' ? "INSERT INTO `{$table}` ({$list}) VALUES\n(" : ",\n(") . implode(',', $values) . ')';
            if (strlen($buffer) > 500000) {
                $write($buffer . ";\n");
                $buffer = '';
            }
        }
        $rows->closeCursor();
        $pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, true);
        $write(($buffer !== '' ? $buffer . ";\n" : '') . "\n");
    }
    // Widoki (układ urządzeń: dawne nazwy tabel to widoki na devices + szczegóły) - po tabelach, bo się do nich odwołują.
    $views = $groups === null || in_array('devices', $groups, true)
        ? $pdo->query("SELECT table_name FROM information_schema.views WHERE table_schema = DATABASE() ORDER BY table_name")->fetchAll(PDO::FETCH_COLUMN) : [];
    foreach ($views as $view) {
        $create = (string) $pdo->query("SHOW CREATE VIEW `{$view}`")->fetch(PDO::FETCH_NUM)[1];
        $create = preg_replace('/^CREATE .*? VIEW /', 'CREATE VIEW ', $create);     // bez DEFINER: konto na innym serwerze może się nazywać inaczej
        $write("DROP TABLE IF EXISTS `{$view}`;\nDROP VIEW IF EXISTS `{$view}`;\n{$create};\n");
    }
    $pdo->exec('COMMIT');
    $write("SET FOREIGN_KEY_CHECKS = 1;\nSET UNIQUE_CHECKS = 1;\n");
    fclose($out);
    return $done;
}

/** Tworzy kopię w app/storage/backups i zwraca jej nazwę. */
function backup_create(string $label = 'export', bool $withHistory = true, ?array $groups = null): string
{
    $groups = backup_groups_pick($groups);
    @set_time_limit(0);
    $dir = backup_dir();
    $work = $dir . '/.tmp-' . bin2hex(random_bytes(6));
    mkdir($work, 0700);
    $name = 'sysmon-' . $label . ($groups !== null ? '-czesc' : '') . '-' . date('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.tar.gz';
    try {
        $tables = backup_dump_sql($work . '/sysmon.sql', $withHistory, $groups);
        // Opis zawartości: "./run.sh import" po nim poznaje kopię części danych (wtedy nie rusza reszty bazy ani klucza).
        file_put_contents($work . '/manifest.json', json_encode(['app' => 'SIEMDB', 'version' => app_version(), 'partial' => $groups !== null,
            'groups' => $groups ?? array_keys(backup_groups()), 'history' => $withHistory], JSON_UNESCAPED_SLASHES) . "\n");
        file_put_contents($work . '/tables.txt', implode("\n", $tables) . "\n");
        $args = ['-C', $work, './sysmon.sql', './manifest.json', './tables.txt'];
        if (is_file(storage_path('scan_secret.key'))) {
            copy(storage_path('scan_secret.key'), $work . '/scan_secret.key');
            chmod($work . '/scan_secret.key', 0600);
            $args[] = './scan_secret.key';
        }
        if (is_dir(storage_path('uploads')) && ($groups === null || in_array('other', $groups, true))) {
            array_push($args, '-C', storage_path(), './uploads');
        }
        exec('umask 077; tar -czf ' . escapeshellarg($dir . '/' . $name) . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1', $output, $code);
        if ($code !== 0 || !is_file($dir . '/' . $name)) {
            @unlink($dir . '/' . $name);
            throw new RuntimeException(t('Nie udało się spakować kopii.') . ' ' . mb_substr(implode(' ', $output), 0, 200));
        }
    } finally {
        array_map('unlink', glob($work . '/*') ?: []);
        @rmdir($work);
    }
    return $name;
}

/** Kopie zapisane na serwerze: [nazwa => ['size', 'at']], od najnowszej. */
function backup_list(): array
{
    $files = [];
    foreach (glob(storage_path('backups/sysmon-*.tar.gz')) ?: [] as $path) {
        $files[basename($path)] = ['size' => (int) filesize($path), 'at' => (int) filemtime($path)];
    }
    uasort($files, fn ($a, $b) => $b['at'] <=> $a['at']);
    return $files;
}

function backup_path(string $name): string
{
    if (!isset(backup_list()[$name])) {
        throw new RuntimeException(t('Nie ma takiej kopii.'));
    }
    return backup_dir() . '/' . $name;
}

/* ====================== Czyszczenie ====================== */

/** „Tylko urządzenia”: te tabele zawierają wyłącznie urządzenia i to, co o nich zebrano - czyszczone w całości. */
const WIPE_DEVICE_TABLES = [
    // to, co wisi na urządzeniu (przed samymi urządzeniami)
    'application_users', 'system_applications', 'system_virtual_machines', 'applications', 'agent_scan_results', 'agent_hosts',
    'detected_software', 'version_changes', 'version_os_state', 'package_state', 'package_changes', 'cve_host_cache', 'cve_reviews',
    'discovered_ports', 'discovered_host_aliases', 'discovered_host_assignments', 'discovered_host_observations', 'relay_hosts', 'relay_net_assigned',
    'scan_runs', 'scan_target_assigned', 'network_device_interfaces', 'network_device_users', 'network_links', 'netsec_configs', 'netsec_logins',
    'netsec_risks', 'netsec_state', 'wifi_clients', 'wifi_radios', 'wifi_access_points', 'wifi_networks', 'l2_links', 'physical_server_networks',
    'physical_server_partitions', 'physical_server_users', 'virtual_machine_networks', 'virtual_machine_partitions', 'virtual_machine_users',
    'hypervisor_users', 'server_components', 'vlan_members', 'metric_samples', 'availability_spans', 'siem_host_tools', 'management_accesses',
    'monitor_notifications', 'alert_events', 'monitors', 'zone_overrides',
    // same urządzenia: układ dawny (tabele) albo wspólny (tabele *_details i devices)
    'host_containers', 'host_containers_details', 'discovered_hosts', 'discovered_hosts_details', 'virtual_machines', 'virtual_machines_details',
    'hypervisors', 'hypervisors_details', 'physical_servers', 'physical_servers_details', 'network_devices', 'network_devices_details',
    'device_members', 'devices',
];

/** Hasła zapisane przy konkretnym urządzeniu (dostępy skanujące, hasła do RCE i hasła projektów zostają). */
const WIPE_DEVICE_CREDENTIALS = 'virtual_machine_id IS NOT NULL OR physical_server_id IS NOT NULL OR hypervisor_id IS NOT NULL OR network_device_id IS NOT NULL OR application_id IS NOT NULL';

/** Tabele do wyczyszczenia: [tabela => liczba wierszy]. $mode: 'devices' = same urządzenia, 'data' = dane, 'all' = także konta i ustawienia. */
function wipe_tables(string $mode): array
{
    $all = $mode === 'all';
    $keep = array_flip($all ? [...WIPE_KEEP_ALWAYS, 'users', 'permission_profiles'] : [...WIPE_KEEP_ALWAYS, ...WIPE_KEEP_CONFIG]);
    $pdo = db();
    $tables = [];
    foreach ($pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' ORDER BY table_name")->fetchAll(PDO::FETCH_COLUMN) as $table) {
        if ($mode === 'devices' ? in_array($table, WIPE_DEVICE_TABLES, true) : !isset($keep[$table])) {
            $tables[$table] = (int) $pdo->query("SELECT COUNT(*) FROM `{$table}`")->fetchColumn();
        }
    }
    if ($mode === 'devices') {
        $tables['access_credentials'] = (int) $pdo->query('SELECT COUNT(*) FROM access_credentials WHERE ' . WIPE_DEVICE_CREDENTIALS)->fetchColumn();
    }
    return $tables;
}

/**
 * Usuwa urządzenia i zebrane o nich dane; reszta (dostępy skanujące, automatyzacje, projekty, sieci…) zostaje.
 * DELETE zamiast TRUNCATE i jedna transakcja: numery nie są używane ponownie, więc stary wpis historii nie wskaże nowego urządzenia.
 */
function wipe_devices(PDO $pdo): void
{
    $present = array_flip($pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'")->fetchAll(PDO::FETCH_COLUMN));
    $pdo->beginTransaction();
    try {
        $pdo->exec('DELETE FROM access_credentials WHERE ' . WIPE_DEVICE_CREDENTIALS);
        foreach (WIPE_DEVICE_TABLES as $table) {
            if (isset($present[$table])) {
                $pdo->exec("DELETE FROM `{$table}`");
            }
        }
        // to, co zostaje, traci tylko wskazanie na usunięte urządzenie
        $pdo->exec('UPDATE scan_targets SET linked_type = NULL, linked_id = NULL, scan_requested_at = NULL');
        $pdo->exec('UPDATE sim_cards SET device_type = NULL, device_id = NULL');
        $pdo->exec("UPDATE siem_incidents SET entity_type = NULL, entity_id = NULL WHERE entity_type IN ('network_devices', 'physical_servers', 'hypervisors', 'virtual_machines', 'host_containers', 'discovered_hosts')");
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    cleanup_orphans($pdo);      // przypisania do projektów, zadań, tagów, zdjęcia itp.
    devices_sync($pdo);         // baza bez urządzeń przechodzi na wspólny układ
}

/**
 * Przerywa wszystko, co właśnie pracuje na bazie (skany, pętle w tle, inne żądania): zamyka ich połączenia, więc nic już
 * nie zapiszą. Działa także między kontenerami (panel i harmonogram), bo każde zadanie pracuje przez bazę. Potem bierze
 * wolne blokady, żeby w czasie czyszczenia nie ruszyło nowe zadanie; na zajęte nie czeka. Zwraca [blokady, przerwane].
 */
function wipe_stop_jobs(): array
{
    @unlink(storage_path('scan-queue.flag'));
    $pdo = db();
    $ids = $pdo->query("SELECT id FROM information_schema.processlist WHERE db = DATABASE() AND user = SUBSTRING_INDEX(CURRENT_USER(), '@', 1) AND id <> CONNECTION_ID()")->fetchAll(PDO::FETCH_COLUMN);
    $stopped = 0;
    foreach ($ids as $id) {
        try {
            $pdo->exec('KILL ' . (int) $id);
            $stopped++;
        } catch (PDOException $e) {
            // połączenie skończyło się samo
        }
    }
    usleep(1500000);       // przerwane programy kończą się i zwalniają blokady
    $locks = [];
    foreach (glob(storage_path('*.lock')) ?: [] as $file) {
        $lock = @fopen($file, 'ce');
        if ($lock && flock($lock, LOCK_EX | LOCK_NB)) {
            $locks[] = $lock;
        }
    }
    return [$locks, $stopped];
}

/** Czyści bazę. Najpierw robi kopię; bez udanej kopii nic nie usuwa. Zwraca [nazwa kopii, liczba usuniętych wierszy]. */
function wipe_database(string $mode, int $myId): array
{
    require_once __DIR__ . '/cleanup.php';
    $all = $mode === 'all';
    @set_time_limit(0);
    ignore_user_abort(true);
    [$locks] = wipe_stop_jobs();
    $backup = backup_create('przed-czyszczeniem');
    $tables = wipe_tables($mode);
    $pdo = db();
    if ($mode === 'devices') {
        wipe_devices($pdo);
        foreach ($locks as $lock) {
            fclose($lock);
        }
        return [$backup, array_sum($tables)];
    }
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
    try {
        foreach (array_keys($tables) as $table) {
            $pdo->exec("TRUNCATE TABLE `{$table}`");
        }
        if ($all) {
            $pdo->prepare('DELETE FROM users WHERE id <> ?')->execute([$myId]);
            $pdo->exec('DELETE FROM permission_profiles WHERE code IS NULL');
            // Konfiguracja SMS znika, więc logowanie kodem z SMS przestałoby działać.
            $pdo->prepare("UPDATE users SET twofa_method = 'app' WHERE id = ?")->execute([$myId]);
        }
    } finally {
        $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
    }
    $uploads = storage_path('uploads');
    if (is_dir($uploads)) {
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($uploads, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
            $item->isDir() && !$item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
    }
    foreach ($locks as $lock) {
        fclose($lock);
    }
    return [$backup, array_sum($tables)];
}

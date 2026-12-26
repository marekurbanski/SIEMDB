<?php

/**
 * Eksport bazy do pliku i czyszczenie całej bazy (Ustawienia → Eksport i czyszczenie, tylko administrator).
 *
 * Plik ma układ rozumiany przez "./run.sh import": sysmon.sql, scan_secret.key i uploads/.
 * Czyszczenie zawsze najpierw zapisuje taki plik w app/storage/backups. Tabele, które zostają, są wymienione niżej;
 * nowa tabela z danymi jest czyszczona bez dopisywania czegokolwiek.
 */

/** Zostają zawsze: stan struktury, słowniki i katalog podatności (dane publiczne, pobierają się wiele godzin). */
const WIPE_KEEP_ALWAYS = ['sysmon_schema_state', 'sysmon_seed_state', 'sysmon_versions', 'job_functions', 'document_types', 'network_zones',
    'cve_feeds', 'cve_records', 'cve_criteria', 'cve_distro_fixes', 'cve_distro_text', 'cve_kev', 'cve_checks', 'cve_hits'];

/** Zostają przy czyszczeniu samych danych: konta, ustawienia i połączenia agentów. */
const WIPE_KEEP_CONFIG = ['users', 'permission_profiles', 'user_view_prefs', 'app_settings', 'notifications', 'notify_schedules', 'translations', 'api_tokens',
    'relay_agents', 'scan_probes', 'agent_blocked', 'password_resets', 'auth_throttle', 'login_remember'];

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

/** Zrzut całej bazy do pliku SQL, w jednej spójnej transakcji i bez wczytywania tabel do pamięci. */
function backup_dump_sql(string $file, bool $withHistory = true): void
{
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
    foreach ($pdo->query("SELECT table_name FROM information_schema.views WHERE table_schema = DATABASE() ORDER BY table_name")->fetchAll(PDO::FETCH_COLUMN) as $view) {
        $create = (string) $pdo->query("SHOW CREATE VIEW `{$view}`")->fetch(PDO::FETCH_NUM)[1];
        $create = preg_replace('/^CREATE .*? VIEW /', 'CREATE VIEW ', $create);     // bez DEFINER: konto na innym serwerze może się nazywać inaczej
        $write("DROP TABLE IF EXISTS `{$view}`;\nDROP VIEW IF EXISTS `{$view}`;\n{$create};\n");
    }
    $pdo->exec('COMMIT');
    $write("SET FOREIGN_KEY_CHECKS = 1;\nSET UNIQUE_CHECKS = 1;\n");
    fclose($out);
}

/** Tworzy kopię w app/storage/backups i zwraca jej nazwę. */
function backup_create(string $label = 'export', bool $withHistory = true): string
{
    @set_time_limit(0);
    $dir = backup_dir();
    $work = $dir . '/.tmp-' . bin2hex(random_bytes(6));
    mkdir($work, 0700);
    $name = 'sysmon-' . $label . '-' . date('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.tar.gz';
    try {
        backup_dump_sql($work . '/sysmon.sql', $withHistory);
        $args = ['-C', $work, './sysmon.sql'];
        if (is_file(storage_path('scan_secret.key'))) {
            copy(storage_path('scan_secret.key'), $work . '/scan_secret.key');
            chmod($work . '/scan_secret.key', 0600);
            $args[] = './scan_secret.key';
        }
        if (is_dir(storage_path('uploads'))) {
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

/** Tabele do wyczyszczenia: [tabela => liczba wierszy]. $all = także konta i ustawienia. */
function wipe_tables(bool $all): array
{
    $keep = array_flip($all ? [...WIPE_KEEP_ALWAYS, 'users', 'permission_profiles'] : [...WIPE_KEEP_ALWAYS, ...WIPE_KEEP_CONFIG]);
    $pdo = db();
    $tables = [];
    foreach ($pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' ORDER BY table_name")->fetchAll(PDO::FETCH_COLUMN) as $table) {
        if (!isset($keep[$table])) {
            $tables[$table] = (int) $pdo->query("SELECT COUNT(*) FROM `{$table}`")->fetchColumn();
        }
    }
    return $tables;
}

/** Zatrzymuje na czas czyszczenia pracę w tle; skan w toku = odmowa, bo dopisałby dane do pustej bazy. */
function wipe_lock_workers(): array
{
    $locks = [];
    foreach (glob(storage_path('*.lock')) ?: [] as $file) {
        $lock = @fopen($file, 'c');
        for ($i = 0; $lock && !($locked = flock($lock, LOCK_EX | LOCK_NB)) && $i < 20; $i++) {
            usleep(500000);       // wysyłka wiadomości i kolejka skryptów trzymają blokadę tylko chwilę
        }
        if (!$lock || !$locked) {
            throw new RuntimeException(t('Właśnie trwa skan albo inna praca w tle. Spróbuj ponownie za kilka minut.'));
        }
        $locks[] = $lock;
    }
    return $locks;
}

/** Czyści bazę. Najpierw robi kopię; bez udanej kopii nic nie usuwa. Zwraca [nazwa kopii, liczba usuniętych wierszy]. */
function wipe_database(bool $all, int $myId): array
{
    @set_time_limit(0);
    ignore_user_abort(true);
    $locks = wipe_lock_workers();
    $backup = backup_create('przed-czyszczeniem');
    $tables = wipe_tables($all);
    $pdo = db();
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

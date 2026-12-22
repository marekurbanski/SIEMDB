<?php

/**
 * Wersje skryptów na agentach relay. Aktualizacją zarządza portal.
 *
 * Skrypty mają własny numer wersji (sysmon-relay/version.json), niezależny od wersji portalu, oraz „kompilację” - skrót
 * zawartości wszystkich plików, które dostaje agent. O aktualizacji decyduje kompilacja, więc zmiana kodu skanów trafia do
 * agentów nawet wtedy, gdy nikt nie podniósł numeru, a zmiana samego portalu niczego nie wysyła.
 *
 * Portal pamięta wersję każdego agenta (relay_agents.build). Gdy jest inna niż jego własna, co minutę próbuje wysłać skrypty
 * przez tunel (relay_tunnel_cron). Agent przy każdym pytaniu o zlecenia podaje wersję, która naprawdę działa - to ona trafia do bazy.
 *
 * „image” w version.json to numer obrazu Dockera agenta (Dockerfile, launcher.py, gate.py): gdy rośnie, trzeba pobrać paczkę.
 */

function migrate_relay_versions(PDO $pdo): void
{
    $has = array_column($pdo->query('SHOW COLUMNS FROM relay_agents')->fetchAll(PDO::FETCH_ASSOC), 'Field');
    foreach ([
        'version' => 'VARCHAR(32) NULL',
        'build' => 'VARCHAR(12) NULL',
        'image' => 'INT NULL',
        'version_at' => 'DATETIME NULL',
        'auto_update' => 'TINYINT NOT NULL DEFAULT 1',
        'update_requested' => 'TINYINT NOT NULL DEFAULT 0',
        'update_sent_at' => 'DATETIME NULL',
        'failed_build' => 'VARCHAR(12) NULL',
        'update_error' => 'VARCHAR(500) NULL',
        'update_build' => 'VARCHAR(12) NULL',
    ] as $column => $type) {
        if (!in_array($column, $has, true)) {
            $pdo->exec("ALTER TABLE relay_agents ADD COLUMN {$column} {$type}");
        }
    }
}

/** Pliki kodu agenta: nazwa w paczce => ścieżka. Z silnika portalu tylko te, które agent naprawdę wczytuje. */
function relay_package_files(): array
{
    $root = dirname(__DIR__, 2);
    $bootstrap = $root . '/app/probe_bootstrap.php';
    $files = [
        'sysmon_relay.py' => $root . '/sysmon-relay/sysmon_relay.py',
        'agent/sysmon-agent.sh' => $root . '/agent/sysmon-agent.sh',
        'app/probe_bootstrap.php' => $bootstrap,
        'app/cli/relay_scan.php' => $root . '/app/cli/relay_scan.php',
        'app/cli/relay_rce.php' => $root . '/app/cli/relay_rce.php',
        'app/cli/relay_fingerprint.php' => $root . '/app/cli/relay_fingerprint.php',
        'app/lib/relay_crypto.php' => $root . '/app/lib/relay_crypto.php',
    ];
    preg_match_all("~'((?:config|lib)/[a-z0-9_]+\\.php)'~", (string) @file_get_contents($bootstrap), $m);
    foreach ($m[1] as $file) {
        $files['app/' . $file] = $root . '/app/' . $file;
    }
    ksort($files);
    foreach ($files as $name => $path) {
        if (!is_readable($path)) {
            throw new RuntimeException('Brak pliku w paczce agenta: ' . $name);
        }
    }
    return $files;
}

/** Wersja agenta, którą ma ten portal: ['version' => '1.1.0', 'build' => 12 znaków, 'image' => 2]. */
function relay_package_info(): array
{
    static $info = null;
    if ($info === null) {
        $meta = json_decode((string) @file_get_contents(dirname(__DIR__, 2) . '/sysmon-relay/version.json'), true) ?: [];
        $info = ['version' => (string) ($meta['version'] ?? '0'), 'image' => (int) ($meta['image'] ?? 0)];
        $sum = hash_init('sha256');
        hash_update($sum, $info['version'] . '|' . $info['image']);
        foreach (relay_package_files() as $name => $path) {
            hash_update($sum, "\n" . $name . '|' . hash_file('sha256', $path));
        }
        $info['build'] = substr(hash_final($sum), 0, 12);
    }
    return $info;
}

/** ZIP ze skryptami dla agenta (bez kluczy i ustawień) - ten sam dla wszystkich. */
function relay_scripts_zip(): string
{
    static $data = null;
    if ($data === null) {
        $tmp = tempnam(sys_get_temp_dir(), 'relayupd');
        $zip = new ZipArchive();
        if ($zip->open($tmp, ZipArchive::OVERWRITE) !== true) {
            throw new RuntimeException('Nie udało się utworzyć paczki skryptów.');
        }
        foreach (relay_package_files() as $name => $path) {
            $zip->addFile($path, $name);
        }
        $zip->addFromString('package.json', json_encode(relay_package_info()));
        $zip->close();
        $data = (string) file_get_contents($tmp);
        @unlink($tmp);
    }
    return $data;
}

/** Wersja z nagłówka X-Sysmon-Version (base64 z JSON). */
function relay_version_header(): ?array
{
    $data = json_decode((string) base64_decode((string) ($_SERVER['HTTP_X_SYSMON_VERSION'] ?? ''), true), true);
    return is_array($data) ? $data : null;
}

/** Zapisuje wersję zameldowaną przez agenta; zmiana wersji i nieudana aktualizacja trafiają do dziennika. */
function relay_note_version(string $agentId, ?array $info): void
{
    $build = (string) ($info['build'] ?? '');
    if (!preg_match('/^[0-9a-f]{12}$/', $build)) {
        return;
    }
    $version = mb_substr(preg_replace('/[^0-9A-Za-z._-]/', '', (string) ($info['version'] ?? '')), 0, 32);
    $failed = is_array($info['failed'] ?? null) ? $info['failed'] : [];
    $failedBuild = preg_match('/^[0-9a-f]{12}$/', (string) ($failed['build'] ?? '')) ? (string) $failed['build'] : null;
    $error = $failedBuild ? mb_substr(trim((string) ($failed['message'] ?? '')), 0, 500) : null;
    relay_syslog_note($agentId, is_array($info['syslog'] ?? null) ? $info['syslog'] : null);
    portal_metrics_relay_running($agentId, $info);
    $row = relay_agent_row($agentId);
    if ($row && ($row['queue_size'] === null || (int) $row['queue_size'] !== (int) ($info['queue'] ?? 0))) {
        db()->prepare('UPDATE relay_agents SET queue_size = ? WHERE agent_id = ?')->execute([max(0, (int) ($info['queue'] ?? 0)), $agentId]);
    }
    if (!$row || ($row['build'] === $build && (string) $row['version'] === $version && (int) $row['image'] === (int) ($info['image'] ?? 0)
        && $row['failed_build'] === $failedBuild)) {
        return;
    }
    $changed = $row['build'] !== $build;
    db()->prepare('UPDATE relay_agents SET version = ?, build = ?, image = ?, failed_build = ?, update_error = ?,
            version_at = IF(?, NOW(), version_at), update_requested = IF(?, 0, update_requested), update_sent_at = IF(?, NULL, update_sent_at) WHERE agent_id = ?')
        ->execute([$version, $build, (int) ($info['image'] ?? 0), $failedBuild, $error, (int) $changed, (int) $changed, (int) $changed, $agentId]);
    if ($changed) {
        log_event('relay', 'version', 'Agent „' . $agentId . '”: wersja ' . $version . ' (' . $build . ')' . ($row['build'] ? ', wcześniej ' . $row['version'] . ' (' . $row['build'] . ')' : ''));
    }
    if ($failedBuild && $row['failed_build'] !== $failedBuild) {
        log_event('relay', 'version', 'Agent „' . $agentId . '”: nieudana aktualizacja do ' . $failedBuild . ' - ' . $error, 'warning');
    }
}

/**
 * Stan wersji agenta: 'unknown' (sprzed wersjonowania albo jeszcze bez kontaktu), 'current', 'outdated',
 * 'image' (potrzebny nowy obraz - pobranie paczki), 'failed' (ta wersja już się nie udała).
 */
function relay_version_state(array $row): string
{
    if (empty($row['build'])) {
        return 'unknown';
    }
    $latest = relay_package_info();
    return match (true) {
        $row['build'] === $latest['build'] => 'current',
        (int) $row['image'] < $latest['image'] => 'image',
        $row['failed_build'] === $latest['build'] => 'failed',
        default => 'outdated',
    };
}

/**
 * Czy agentowi należy teraz wysłać skrypty. Po udanej wysyłce czekamy 30 minut (agent kończy skany), po wycofaniu przez agenta
 * ponawiamy co godzinę. Nieudana wysyłka niczego nie zapisuje, więc następna próba jest za minutę.
 */
function relay_update_due(array $row): bool
{
    $state = relay_version_state($row);
    if (empty($row['active']) || !in_array($state, ['outdated', 'failed'], true)) {
        return false;
    }
    if (!empty($row['update_requested']) || $row['update_build'] !== relay_package_info()['build']) {
        // na żądanie z panelu albo tej wersji jeszcze nie dostał
        return !empty($row['update_requested']) || !empty($row['auto_update']);
    }
    $wait = $state === 'failed' ? 3600 : 1800;
    return !empty($row['auto_update']) && (empty($row['update_sent_at']) || strtotime((string) $row['update_sent_at']) < time() - $wait);
}

/** Kolumna „Wersja” w tabeli agentów. */
function relay_version_html(array $row): string
{
    $label = empty($row['build']) ? '' : '<span title="' . te('Kompilacja') . ' ' . e((string) $row['build']) . ($row['version_at'] ? ', ' . te('od') . ' ' . e((string) $row['version_at']) : '') . '">' . e((string) $row['version'])
        . ' <code class="small">' . e(substr((string) $row['build'], 0, 6)) . '</code></span><br>';
    $error = empty($row['update_error']) ? '' : '<div class="small text-danger">' . e((string) $row['update_error']) . '</div>';
    return $label . match (relay_version_state($row)) {
        'current' => '<span class="badge badge-success">' . te('aktualna') . '</span>',
        'outdated' => !empty($row['update_sent_at'])
            ? '<span class="badge badge-info" title="' . tf('Agent ma nowe skrypty od {update_sent_at} i przełączy się, gdy skończy skany i zlecenia', ['update_sent_at' => e((string) $row['update_sent_at'])]) . '">' . te('aktualizuje się') . '</span>'
            : '<span class="badge badge-warning">' . (empty($row['auto_update']) && empty($row['update_requested']) ? te('jest nowsza') : ($error !== '' ? te('portal ponawia wysyłkę') : te('czeka na wysyłkę'))) . '</span>' . $error,
        'image' => '<span class="badge badge-warning" title="' . te('Zmienił się obraz Dockera agenta') . '">' . te('pobierz nową paczkę i uruchom start.sh') . '</span>',
        'failed' => '<span class="badge badge-danger">' . te('nowa nie zadziałała, agent wrócił do tej') . '</span>' . $error,
        default => '<span class="text-muted small">' . te('jeszcze się nie zgłosił') . '</span>',
    };
}

<?php

/**
 * Wersje agentów relay i ich aktualizacja.
 *
 * Agent ma własny numer wersji (sysmon-relay/version.json), niezależny od wersji portalu, oraz „kompilację” - skrót
 * zawartości wszystkich plików, które dostaje. O aktualizacji decyduje kompilacja, więc zmiana kodu skanów trafia do
 * agentów nawet wtedy, gdy nikt nie podniósł numeru, a zmiana samego portalu ich nie rusza.
 *
 *  - tryb klient (uplink): agent melduje wersję przy każdym kontakcie, w odpowiedzi na pytanie o zlecenia dostaje
 *    zapowiedź nowej wersji i pobiera paczkę (GET /v1/relay/package),
 *  - tryb serwer (listen): portal poznaje wersję przy odbiorze danych i sam wysyła paczkę (POST /v1/relay/update).
 *
 * Paczka jest podpisana kluczem tego agenta (HMAC), więc podmieniona po drodze zostanie odrzucona.
 * „image” w version.json to numer obrazu Dockera: gdy rośnie, agent nie zaktualizuje się sam - trzeba pobrać paczkę.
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
        'sysmon_term.py' => $root . '/term/sysmon_term.py',
        'agent/sysmon-agent.sh' => $root . '/agent/sysmon-agent.sh',
        'app/probe_bootstrap.php' => $bootstrap,
        'app/cli/relay_scan.php' => $root . '/app/cli/relay_scan.php',
        'app/cli/relay_rce.php' => $root . '/app/cli/relay_rce.php',
        'app/lib/relay_crypto.php' => $root . '/app/lib/relay_crypto.php',
    ];
    preg_match_all("~'((?:config|lib)/[a-z0-9_]+\\.php)'~", (string) @file_get_contents($bootstrap), $m);
    foreach ($m[1] as $file) {
        $files['app/' . $file] = $root . '/app/' . $file;
    }
    ksort($files);
    foreach ($files as $name => $path) {
        if (!is_readable($path)) {
            throw new RuntimeException('Brak pliku w paczce agenta: ' . $name . ($name === 'sysmon_term.py' ? ' (uruchom ./run.sh, żeby odświeżyć kontenery)' : ''));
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

/** Paczka aktualizacji dla jednego agenta: kod w ZIP (base64) z podpisem jego kluczem. */
function relay_update_package(string $agentId, string $secret): array
{
    $info = relay_package_info();
    $tmp = tempnam(sys_get_temp_dir(), 'relayupd');
    $zip = new ZipArchive();
    if ($zip->open($tmp, ZipArchive::OVERWRITE) !== true) {
        throw new RuntimeException('Nie udało się utworzyć paczki aktualizacji.');
    }
    foreach (relay_package_files() as $name => $path) {
        $zip->addFile($path, $name);
    }
    $zip->addFromString('package.json', json_encode($info));
    $zip->close();
    $data = (string) file_get_contents($tmp);
    @unlink($tmp);
    $time = time();
    $signed = implode('|', [$agentId, $info['build'], $info['version'], $info['image'], $time, hash('sha256', $data)]);
    return $info + [
        'time' => $time,
        'zip' => base64_encode($data),
        'signature' => hash_hmac('sha256', $signed, relay_derive_key($secret, 'sysmon-relay-update')),
    ];
}

/** Osobny klucz na każde zastosowanie (to samo robi derive() w sysmon_relay.py). */
function relay_derive_key(string $secret, string $purpose): string
{
    return hash_hmac('sha256', $purpose, $secret);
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
    $row = relay_agent_row($agentId);
    if (!$row || ($row['build'] === $build && (string) $row['version'] === $version && (int) $row['image'] === (int) ($info['image'] ?? 0)
        && $row['failed_build'] === $failedBuild && $row['update_error'] === $error)) {
        return;
    }
    $changed = $row['build'] !== $build;
    db()->prepare('UPDATE relay_agents SET version = ?, build = ?, image = ?, failed_build = ?, update_error = ?,
            version_at = IF(?, NOW(), version_at), update_requested = IF(?, 0, update_requested), update_sent_at = IF(?, NULL, update_sent_at) WHERE agent_id = ?')
        ->execute([$version, $build, (int) ($info['image'] ?? 0), $failedBuild, $error, (int) $changed, (int) $changed, (int) ($changed || $row['failed_build'] !== $failedBuild), $agentId]);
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

/** Czy agentowi należy teraz dać nową wersję (automatycznie albo na żądanie z panelu). */
function relay_update_due(array $row): bool
{
    $state = relay_version_state($row);
    if (!in_array($state, ['outdated', 'failed'], true) || empty($row['active'])) {
        return false;
    }
    return !empty($row['update_requested']) || ($state === 'outdated' && !empty($row['auto_update']));
}

function relay_mark_update_sent(string $agentId): void
{
    db()->prepare('UPDATE relay_agents SET update_sent_at = NOW(), update_requested = 0 WHERE agent_id = ?')->execute([$agentId]);
}

/** Kolumna „Wersja” w tabeli agentów. */
function relay_version_html(array $row): string
{
    $label = empty($row['build']) ? '' : '<span title="Kompilacja ' . e((string) $row['build']) . ($row['version_at'] ? ', od ' . e((string) $row['version_at']) : '') . '">' . e((string) $row['version'])
        . ' <code class="small">' . e(substr((string) $row['build'], 0, 6)) . '</code></span><br>';
    return $label . match (relay_version_state($row)) {
        'current' => '<span class="badge badge-success">aktualna</span>',
        'outdated' => !empty($row['update_sent_at'])
            ? '<span class="badge badge-info" title="Agent ma paczkę od ' . e((string) $row['update_sent_at']) . ' i przełączy się, gdy skończy skany, zlecenia i konsole">aktualizuje się</span>'
            : '<span class="badge badge-warning">' . (!empty($row['auto_update']) || !empty($row['update_requested']) ? 'zaktualizuje się przy najbliższym kontakcie' : 'jest nowsza') . '</span>',
        'image' => '<span class="badge badge-warning" title="Zmienił się obraz Dockera agenta">pobierz nową paczkę i uruchom start.sh</span>',
        'failed' => '<span class="badge badge-danger">aktualizacja nieudana</span><div class="small text-danger">' . e((string) $row['update_error']) . '</div>',
        default => empty($row['last_seen_at']) ? '<span class="text-muted small">jeszcze się nie zgłosił</span>'
            : '<span class="badge badge-secondary" title="Agent sprzed wersji 1.1.0 nie umie się aktualizować">nieznana – pobierz nową paczkę</span>',
    };
}

<?php

/**
 * Pełna lista zainstalowanych pakietów hosta (dpkg / rpm / apk / programy Windows): stan z sumą kontrolną i historia zmian.
 *
 * - Pierwsza lista to stan zastany (bez zgłoszeń). Każda następna jest porównywana po sumie SHA-256 posortowanej listy;
 *   ta sama suma = nic się nie zmieniło (tylko data sprawdzenia).
 * - Agent wysyła pełną listę tylko wtedy, gdy jego suma się zmieniła albo raz na dobę; w pozostałych raportach samą sumę
 *   (<packages hash="…" unchanged="1"/>). Suma zgodna z zapisaną potwierdza stan bez przesyłania listy.
 * - Zmiana (dodane, usunięte, zmienione wersje) trafia do historii i - jeśli tak ustawiono w SIEM - do incydentu.
 */

const PACKAGES_RULE_ID = 'siemdb-packages-changed';

function migrate_packages(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS package_state (
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        hash CHAR(64) NOT NULL,
        package_count INT NOT NULL DEFAULT 0,
        packages MEDIUMBLOB NULL,
        checked_at DATETIME NOT NULL,
        changed_at DATETIME NULL,
        PRIMARY KEY (entity_type, entity_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS package_changes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        changed_at DATETIME NOT NULL,
        added_count INT NOT NULL DEFAULT 0,
        removed_count INT NOT NULL DEFAULT 0,
        upgraded_count INT NOT NULL DEFAULT 0,
        details MEDIUMTEXT NULL,
        KEY idx_package_changes_entity (entity_type, entity_id, changed_at)
    ) {$charset}");
}

/** Lista pakietów → [nazwa => wersja] (nazwa z architekturą / pakietem źródłowym tak, jak podał system). */
function packages_map(array $lines): array
{
    $map = [];
    foreach ($lines as $line) {
        $line = trim((string) $line);
        if ($line === '') {
            continue;
        }
        $parsed = function_exists('versions_parse_package') ? versions_parse_package($line) : null;
        if ($parsed) {
            $map[(string) $parsed[0]] = (string) $parsed[1];
        } elseif (preg_match('/^(.*\S)\s+v?(\d[\w.\-+~:]*)$/', $line, $m)) {
            $map[$m[1]] = $m[2];      // program Windows: "Nazwa 1.2.3"
        } else {
            $map[$line] = '';
        }
    }
    ksort($map, SORT_STRING);
    return $map;
}

/** Suma kontrolna listy - ta sama co w agencie: SHA-256 posortowanych (LC_ALL=C) linii, każda zakończona znakiem nowej linii. */
function packages_hash(array $lines): string
{
    $lines = array_values(array_filter(array_map(fn ($l) => trim((string) $l), $lines), fn ($l) => $l !== ''));
    sort($lines, SORT_STRING);
    return hash('sha256', $lines ? implode("\n", $lines) . "\n" : '');
}

/**
 * Zapisuje listę pakietów elementu z raportu. Zwraca 'baseline' | 'same' | 'changed' | 'confirmed' | 'unknown' | ''.
 * 'unknown' - agent przysłał samą sumę, a portal ma inną (np. po odtworzeniu bazy): lista przyjdzie z najbliższym pełnym raportem.
 */
function packages_sync(PDO $pdo, string $type, int $id, array $payload, string $hostLabel = '', string $ip = ''): string
{
    if ($id <= 0 || !in_array($type, ['virtual_machines', 'physical_servers', 'hypervisors'], true)) {
        return '';
    }
    $lines = array_values(array_filter(array_map(fn ($l) => trim((string) $l), (array) ($payload['packages'] ?? [])), fn ($l) => $l !== ''));
    $stmt = $pdo->prepare('SELECT hash, packages FROM package_state WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    $state = $stmt->fetch() ?: null;

    if (!$lines) {
        $sentHash = strtolower(trim((string) ($payload['packages_hash'] ?? '')));
        if ($sentHash === '' || empty($payload['packages_unchanged'])) {
            return '';
        }
        if ($state && hash_equals((string) $state['hash'], $sentHash)) {
            $pdo->prepare('UPDATE package_state SET checked_at = NOW() WHERE entity_type = ? AND entity_id = ?')->execute([$type, $id]);
            return 'confirmed';
        }
        return 'unknown';
    }

    $hash = packages_hash($lines);
    if ($state && hash_equals((string) $state['hash'], $hash)) {
        $pdo->prepare('UPDATE package_state SET checked_at = NOW() WHERE entity_type = ? AND entity_id = ?')->execute([$type, $id]);
        return 'same';
    }
    $new = packages_map($lines);
    $blob = gzcompress(json_encode($new, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 6);
    if (!$state) {
        $pdo->prepare('INSERT INTO package_state (entity_type, entity_id, hash, package_count, packages, checked_at, changed_at) VALUES (?, ?, ?, ?, ?, NOW(), NULL)
            ON DUPLICATE KEY UPDATE hash = VALUES(hash), package_count = VALUES(package_count), packages = VALUES(packages), checked_at = NOW()')
            ->execute([$type, $id, $hash, count($new), $blob]);
        return 'baseline';
    }

    $old = json_decode((string) @gzuncompress((string) $state['packages']), true) ?: [];
    $added = array_diff_key($new, $old);
    $removed = array_diff_key($old, $new);
    $upgraded = [];
    foreach (array_intersect_key($new, $old) as $name => $version) {
        if ((string) $old[$name] !== (string) $version) {
            $upgraded[$name] = [(string) $old[$name], (string) $version];
        }
    }
    $pdo->prepare('UPDATE package_state SET hash = ?, package_count = ?, packages = ?, checked_at = NOW(), changed_at = NOW() WHERE entity_type = ? AND entity_id = ?')
        ->execute([$hash, count($new), $blob, $type, $id]);
    if (!$added && !$removed && !$upgraded) {
        return 'same';     // inna kolejność albo duplikaty - ta sama zawartość
    }
    $limit = 500;
    $details = [
        'added' => array_slice(array_map(fn ($n, $v) => trim($n . ' ' . $v), array_keys($added), $added), 0, $limit),
        'removed' => array_slice(array_map(fn ($n, $v) => trim($n . ' ' . $v), array_keys($removed), $removed), 0, $limit),
        'upgraded' => array_slice(array_map(fn ($n, $v) => $n . ' ' . $v[0] . ' → ' . $v[1], array_keys($upgraded), $upgraded), 0, $limit),
    ];
    $pdo->prepare('INSERT INTO package_changes (entity_type, entity_id, changed_at, added_count, removed_count, upgraded_count, details) VALUES (?, ?, NOW(), ?, ?, ?, ?)')
        ->execute([$type, $id, count($added), count($removed), count($upgraded), json_encode($details, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)]);
    packages_raise_incident($type, $id, $hostLabel, $ip, $details, [count($added), count($removed), count($upgraded)]);
    return 'changed';
}

/** Poziom incydentu przy zmianie pakietów (Bezpieczeństwo → SIEM → Reakcja na incydent); '' = nie zgłaszaj. */
function packages_incident_level(): string
{
    $level = (string) setting_get('packages_incident_level', 'low');
    return isset(SIEM_LEVELS[$level]) ? $level : '';
}

function packages_raise_incident(string $type, int $id, string $host, string $ip, array $details, array $counts): void
{
    $level = function_exists('siem_incident_raise') ? packages_incident_level() : '';
    if ($level === '') {
        return;
    }
    try {
        siem_incident_raise([
            'rule_id' => PACKAGES_RULE_ID, 'rule_name' => 'SIEMDB: Zmiana zainstalowanych pakietów', 'level' => $level, 'log_type' => 'inventory', 'tags' => '',
            'host' => $host, 'ip' => $ip, 'entity_type' => $type, 'entity_id' => $id, 'source' => '',
            'sample' => ['dodane' => $counts[0], 'usunięte' => $counts[1], 'zmienione wersje' => $counts[2]] + ['lista dodanych' => array_slice($details['added'], 0, 100), 'lista usuniętych' => array_slice($details['removed'], 0, 100), 'lista zmienionych' => array_slice($details['upgraded'], 0, 100)],
            'at' => date('Y-m-d H:i:s'),
        ]);
    } catch (Throwable $e) {
        // Brak tabel SIEM (stara baza) nie może przerwać importu raportu.
    }
}

/** Zakładka „Wersje i oprogramowanie”: stan listy pakietów i ostatnie zmiany. */
function render_package_changes(string $type, int $id): string
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT hash, package_count, checked_at, changed_at FROM package_state WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    $state = $stmt->fetch();
    if (!$state) {
        return '';
    }
    $stmt = $pdo->prepare('SELECT * FROM package_changes WHERE entity_type = ? AND entity_id = ? ORDER BY changed_at DESC, id DESC LIMIT 30');
    $stmt->execute([$type, $id]);
    $changes = $stmt->fetchAll();
    ob_start();
    ?>
    <div class="card card-outline card-secondary mt-3" id="package-changes">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-box-open mr-1"></i><?= te('Zainstalowane pakiety – zmiany') ?></h3></div>
        <div class="card-body">
            <p class="small text-muted mb-2">
                <?= te('Pakietów') ?>: <strong><?= (int) $state['package_count'] ?></strong> ·
                <?= te('ostatnio sprawdzone') ?>: <?= e((string) $state['checked_at']) ?> ·
                <?= te('ostatnia zmiana') ?>: <?= $state['changed_at'] ? e((string) $state['changed_at']) : te('brak od pierwszego skanu') ?> ·
                <span title="<?= te('suma kontrolna listy pakietów (SHA-256)') ?>"><i class="fas fa-fingerprint mr-1"></i><code><?= e(substr((string) $state['hash'], 0, 12)) ?></code></span>
            </p>
            <?php if (!$changes): ?>
                <p class="text-muted mb-0"><?= te('Lista pakietów nie zmieniła się od pierwszego skanu.') ?></p>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead><tr><th><?= te('Kiedy') ?></th><th><?= te('Dodane') ?></th><th><?= te('Usunięte') ?></th><th><?= te('Zmienione wersje') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($changes as $c): ?>
                            <?php $d = json_decode((string) $c['details'], true) ?: []; ?>
                            <tr>
                                <td class="text-nowrap small"><?= e((string) $c['changed_at']) ?></td>
                                <?php foreach (['added' => 'added_count', 'removed' => 'removed_count', 'upgraded' => 'upgraded_count'] as $key => $countKey): ?>
                                    <td class="small">
                                        <?php if ((int) $c[$countKey] > 0): ?>
                                            <details><summary><?= (int) $c[$countKey] ?></summary><div class="text-monospace" style="max-height:240px;overflow:auto"><?= implode('<br>', array_map('e', (array) ($d[$key] ?? []))) ?><?= (int) $c[$countKey] > count((array) ($d[$key] ?? [])) ? '<br>…' : '' ?></div></details>
                                        <?php else: ?><span class="text-muted">0</span><?php endif; ?>
                                    </td>
                                <?php endforeach; ?>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

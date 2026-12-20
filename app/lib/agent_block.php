<?php

/**
 * Tożsamość i blokowanie agentów.
 *
 * Każdy agent przedstawia się stałym identyfikatorem (agent_uid: machine-id + MAC, UUID ESXi / Windows albo wylosowany i zapisany na hoście).
 * Usunięcie agenta w panelu - przyciskiem albo razem z elementem, do którego należał - dopisuje go do listy zablokowanych:
 * dane z takiego agenta są odrzucane, nawet jeśli skrypt dalej działa na hoście (np. w cronie).
 * Blokadę zdejmuje: przycisk "Odblokuj", ręczne "Aktualizuj" przy dostępie skanującym albo ponowne dodanie urządzenia do skanowania -
 * wtedy stary wpis jest nadpisywany, a nie dublowany.
 */

class AgentBlockedException extends RuntimeException
{
}

function migrate_agent_block(PDO $pdo): void
{
    foreach (['agent_uid' => 'VARCHAR(120) NULL', 'scan_target_id' => 'INT NULL'] as $column => $definition) {
        try {
            $pdo->exec("ALTER TABLE agent_hosts ADD COLUMN {$column} {$definition}");
            if ($column === 'agent_uid') {
                $pdo->exec('ALTER TABLE agent_hosts ADD INDEX idx_agent_hosts_uid (agent_uid)');
            }
            if ($column === 'scan_target_id') {
                // Jednorazowo: raporty pochodzące ze skanów - dopasowanie po adresie skanowanego urządzenia.
                $pdo->exec('UPDATE agent_hosts a JOIN scan_targets t ON t.host = a.ip_address SET a.scan_target_id = t.id WHERE a.scan_target_id IS NULL');
            }
        } catch (Throwable $e) {
            // kolumna już istnieje albo tabela agentów powstanie w migracji bazowej
        }
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS agent_blocked (
        id INT AUTO_INCREMENT PRIMARY KEY,
        agent_uid VARCHAR(120) NULL,
        host_key VARCHAR(250) NOT NULL,
        hostname VARCHAR(190) NOT NULL,
        ip_address VARCHAR(80) NULL,
        reason VARCHAR(255) NULL,
        blocked_by VARCHAR(190) NULL,
        blocked_at DATETIME NOT NULL,
        rejected_count INT NOT NULL DEFAULT 0,
        last_rejected_at DATETIME NULL,
        KEY idx_agent_blocked_uid (agent_uid),
        KEY idx_agent_blocked_host (host_key)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Identyfikator przysłany przez agenta, oczyszczony; pusty, gdy agent go nie podał albo podał wartość-zaślepkę. */
function agent_clean_uid(mixed $uid): string
{
    $uid = strtolower(trim((string) $uid));
    $uid = substr((string) preg_replace('/[^a-z0-9:_.\-]/', '', $uid), 0, 100);
    $hex = preg_replace('/[^a-f0-9]/', '', $uid);
    // Zaślepki producentów płyt (same zera, same f, "03000200-0400-0500-0006-000700080009") nie identyfikują maszyny.
    if (strlen($uid) < 8 || preg_match('/^(0+|f+)$/', (string) $hex) || $hex === '03000200040005000006000700080009') {
        return '';
    }
    return $uid;
}

/** Klucz zastępczy dla agentów bez identyfikatora: nazwa hosta, a przy nazwie domyślnej (localhost...) także adres IP. */
function agent_host_key(string $hostname, ?string $ip): string
{
    $hostname = strtolower(trim($hostname));
    $ip = trim((string) $ip);
    return function_exists('agent_generic_hostname') && agent_generic_hostname($hostname) && $ip !== '' ? $hostname . '@' . $ip : $hostname;
}

/** Wpis blokady pasujący do przysłanych danych (albo null). */
function agent_block_lookup(PDO $pdo, string $uid, string $hostKey): ?array
{
    try {
        if ($uid !== '') {
            $stmt = $pdo->prepare('SELECT * FROM agent_blocked WHERE agent_uid = ? OR (agent_uid IS NULL AND host_key = ?) ORDER BY id DESC LIMIT 1');
            $stmt->execute([$uid, $hostKey]);
        } else {
            $stmt = $pdo->prepare('SELECT * FROM agent_blocked WHERE host_key = ? ORDER BY id DESC LIMIT 1');
            $stmt->execute([$hostKey]);
        }
        return $stmt->fetch() ?: null;
    } catch (Throwable $e) {
        return null;
    }
}

function agent_block_add(PDO $pdo, ?string $uid, string $hostname, ?string $ip, string $reason): void
{
    $uid = agent_clean_uid($uid);
    $hostKey = agent_host_key($hostname, $ip);
    if (agent_block_lookup($pdo, $uid, $hostKey)) {
        return;
    }
    $user = function_exists('current_user') ? current_user() : null;
    $pdo->prepare('INSERT INTO agent_blocked (agent_uid, host_key, hostname, ip_address, reason, blocked_by, blocked_at) VALUES (?, ?, ?, ?, ?, ?, NOW())')
        ->execute([$uid !== '' ? $uid : null, $hostKey, mb_substr($hostname, 0, 190), $ip ?: null, mb_substr($reason, 0, 255), $user ? mb_substr((string) ($user['name'] ?? $user['email'] ?? ''), 0, 190) : 'system']);
}

function agent_unblock(PDO $pdo, int $blockId): void
{
    $pdo->prepare('DELETE FROM agent_blocked WHERE id = ?')->execute([$blockId]);
}

function agent_blocked_list(PDO $pdo): array
{
    try {
        return $pdo->query('SELECT * FROM agent_blocked ORDER BY blocked_at DESC')->fetchAll();
    } catch (Throwable $e) {
        return [];
    }
}

/**
 * Bramka przy imporcie danych agenta. Zwraca oczyszczony identyfikator.
 * Agent zablokowany: dane są odrzucane (wyjątek), chyba że to świadome ponowne dodanie - ręczny skan z panelu
 * albo skan dostępem utworzonym już po zablokowaniu - wtedy blokada jest zdejmowana i stary wpis zostanie nadpisany.
 */
function agent_import_gate(PDO $pdo, array $payload, ?array $target): string
{
    $uid = agent_clean_uid($payload['agent_uid'] ?? '');
    $hostname = trim((string) ($payload['hostname'] ?? ''));
    $block = agent_block_lookup($pdo, $uid, agent_host_key($hostname, (string) ($payload['primary_ip'] ?? '')));
    if (!$block) {
        return $uid;
    }
    $manual = $target !== null && empty($GLOBALS['sysmon_scheduled_scan']);
    $readded = $target !== null && !empty($target['created_at']) && strtotime((string) $target['created_at']) > strtotime((string) $block['blocked_at']);
    if ($manual || $readded) {
        agent_unblock($pdo, (int) $block['id']);
        return $uid;
    }
    $pdo->prepare('UPDATE agent_blocked SET rejected_count = rejected_count + 1, last_rejected_at = NOW() WHERE id = ?')->execute([(int) $block['id']]);
    throw new AgentBlockedException('Agent hosta „' . $hostname . '” został usunięty w panelu i jest zablokowany – dane odrzucono. '
        . ($target !== null ? 'Kliknij „Aktualizuj” przy tym urządzeniu albo „Odblokuj” na liście zablokowanych agentów.' : 'Usuń zadanie agenta z crona na tym hoście albo odblokuj agenta w panelu (Agenty skanujące).'));
}

/**
 * Usuwa raport agenta i blokuje dalsze dane z niego. Dostęp skanujący, który go zasila, jest wyłączany
 * (inaczej harmonogram co 15 minut próbowałby wgrać go ponownie). Zwraca uwagi dla użytkownika.
 */
function agent_remove(PDO $pdo, int $agentId, string $reason, bool $deleteRow = true): array
{
    $stmt = $pdo->prepare('SELECT * FROM agent_hosts WHERE id = ?');
    $stmt->execute([$agentId]);
    $agent = $stmt->fetch();
    if (!$agent) {
        return [];
    }
    $notes = [];
    agent_block_add($pdo, (string) ($agent['agent_uid'] ?? ''), (string) $agent['hostname'], (string) $agent['ip_address'], $reason);
    $notes[] = t('Agent „{hostname}” został usunięty i zablokowany – jego dane będą odrzucane, dopóki go nie odblokujesz albo nie dodasz urządzenia ponownie.', ['hostname' => $agent['hostname']]);

    try {
        $targets = $pdo->prepare("SELECT id, name FROM scan_targets WHERE enabled = 1 AND device_type IN ('linux', 'esxi', 'proxmox', 'windows') AND (id = ? OR (host = ? AND ? <> ''))");
        $targets->execute([(int) ($agent['scan_target_id'] ?? 0), (string) $agent['ip_address'], (string) $agent['ip_address']]);
        foreach ($targets->fetchAll() as $target) {
            $pdo->prepare("UPDATE scan_targets SET enabled = 0, last_message = 'Wyłączony: raport agenta z tego urządzenia został usunięty w panelu. Włącz ponownie i kliknij Aktualizuj, żeby wznowić.' WHERE id = ?")->execute([(int) $target['id']]);
            $notes[] = t('Skanowanie „{name}” zostało wyłączone, bo to ono dostarczało ten raport.', ['name' => $target['name']]);
        }
    } catch (Throwable $e) {
        // brak tabeli dostępów skanujących
    }
    $pdo->prepare('DELETE FROM agent_scan_results WHERE agent_host_id = ?')->execute([$agentId]);
    if ($deleteRow) {
        $pdo->prepare('DELETE FROM agent_hosts WHERE id = ?')->execute([$agentId]);
    }
    return $notes;
}

/** Usuwa (z blokadą) wszystkie raporty agentów przypięte do elementu: kolumna virtual_machine_id albo physical_server_id. */
function agent_remove_for(PDO $pdo, string $column, int $id, string $reason): array
{
    if (!in_array($column, ['virtual_machine_id', 'physical_server_id'], true)) {
        return [];
    }
    $notes = [];
    try {
        $stmt = $pdo->prepare("SELECT id FROM agent_hosts WHERE {$column} = ?");
        $stmt->execute([$id]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $agentId) {
            $notes = array_merge($notes, agent_remove($pdo, (int) $agentId, $reason));
        }
    } catch (Throwable $e) {
        // brak tabeli agentów
    }
    return $notes;
}

/**
 * Sprzątanie po usunięciu urządzenia z listy skanowania: znikają raporty agentów, które ten skan dostarczał
 * (z blokadą - zdejmie ją ponowne dodanie urządzenia), jego historia dostępności i wskazania z innych tabel.
 * Elementy ewidencji (wirtualizator, VM, urządzenie sieciowe) zostają. Zwraca liczbę usuniętych raportów.
 */
function agent_cleanup_scan_target(PDO $pdo, int $targetId): int
{
    $stmt = $pdo->prepare('SELECT * FROM scan_targets WHERE id = ?');
    $stmt->execute([$targetId]);
    $target = $stmt->fetch();
    if (!$target) {
        return 0;
    }
    $removed = 0;
    $agents = $pdo->prepare("SELECT id, hostname, ip_address, agent_uid FROM agent_hosts WHERE scan_target_id = ? OR (ip_address = ? AND ? <> '')");
    $agents->execute([$targetId, (string) $target['host'], (string) $target['host']]);
    foreach ($agents->fetchAll() as $agent) {
        agent_block_add($pdo, (string) ($agent['agent_uid'] ?? ''), (string) $agent['hostname'], (string) $agent['ip_address'], 'usunięto urządzenie „' . $target['name'] . '” ze skanowania');
        $pdo->prepare('DELETE FROM agent_scan_results WHERE agent_host_id = ?')->execute([(int) $agent['id']]);
        $pdo->prepare('DELETE FROM agent_hosts WHERE id = ?')->execute([(int) $agent['id']]);
        $removed++;
    }
    foreach ([
        "DELETE FROM availability_spans WHERE entity_type = 'scan_targets' AND entity_id = ?",
        'DELETE FROM scan_runs WHERE scan_target_id = ?',
        'UPDATE vlan_members SET scan_target_id = NULL WHERE scan_target_id = ?',
        'UPDATE discovered_ports SET scan_target_id = NULL WHERE scan_target_id = ?',
        'UPDATE discovered_host_observations SET scan_target_id = NULL WHERE scan_target_id = ?',
        'DELETE FROM scan_target_assigned WHERE scan_target_id = ?',
        'UPDATE l2_links SET scan_target_id = NULL WHERE scan_target_id = ?',
        'UPDATE action_log SET scan_target_id = NULL WHERE scan_target_id = ?',
    ] as $sql) {
        try {
            $pdo->prepare($sql)->execute([$targetId]);
        } catch (Throwable $e) {
            // tabela z nowszej migracji może jeszcze nie istnieć
        }
    }
    return $removed;
}

function agent_uid_short(?string $uid): string
{
    $uid = (string) $uid;
    return $uid === '' ? '' : (strlen($uid) > 14 ? substr($uid, 0, 8) . '…' . substr($uid, -4) : $uid);
}

<?php

/**
 * Automatyzacja: działania kroków (incydenty, ewidencja, podatności, RCE, powiadomienia, zadania, AI), zgody w portalu
 * i API /v1/automation. Silnik przepływów i bloki: app/lib/flow.php, app/lib/flow_nodes.php.
 *
 *  - Kroki działają z uprawnieniami właściciela przepływu (automation_as_user); konto systemowe = administratorzy.
 *  - Krok z "Wymagaj zgody" (i blok "Zgoda człowieka") zapisuje prośbę w automation_approvals; decyzja w portalu
 *    wznawia uruchomienie (cli/flow-run.php).
 *  - Do 2.9.x Automatyzacja działała na n8n (osobny kontener). 3.0.0 usuwa n8n: migracja kasuje konta n8n,
 *    ich tokeny API i rejestracje zdarzeń.
 */

const AUTOMATION_LEVELS = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];

function migrate_automation(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS automation_approvals (
        id INT AUTO_INCREMENT PRIMARY KEY,
        token_id INT NULL,
        user_id INT NULL,
        workflow VARCHAR(190) NULL,
        operation VARCHAR(60) NOT NULL,
        params MEDIUMTEXT NOT NULL,
        summary VARCHAR(500) NULL,
        status VARCHAR(12) NOT NULL DEFAULT 'pending',
        result MEDIUMTEXT NULL,
        decided_by VARCHAR(190) NULL,
        decided_at DATETIME NULL,
        created_at DATETIME NOT NULL,
        expires_at DATETIME NOT NULL,
        INDEX idx_automation_approvals_status (status)
    ) {$charset}");
    foreach (['run_id' => 'BIGINT NULL', 'node_id' => 'INT NULL'] as $col => $ddl) {
        $has = (int) $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'automation_approvals' AND COLUMN_NAME = '{$col}'")->fetchColumn();
        if (!$has) {
            $pdo->exec("ALTER TABLE automation_approvals ADD COLUMN {$col} {$ddl}");
        }
    }
    // Token API przypisany do osoby (wywołania /v1/automation działają z jej uprawnieniami); NULL = token ogólny.
    if (!$pdo->query("SHOW COLUMNS FROM api_tokens LIKE 'user_id'")->fetch()) {
        try { $pdo->exec('ALTER TABLE api_tokens ADD COLUMN user_id INT NULL'); }
        catch (PDOException $e) { if ((int) ($e->errorInfo[1] ?? 0) !== 1060) { throw $e; } }
    }
    // Po n8n (do 2.9.x): tokeny kont n8n odwołane, konta, rejestracje zdarzeń i zapamiętane sesje usunięte.
    if ($pdo->query("SHOW TABLES LIKE 'automation_accounts'")->fetch()) {
        foreach ($pdo->query('SELECT token_id FROM automation_accounts WHERE token_id IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN) as $tokenId) {
            $pdo->prepare('UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, NOW()) WHERE id = ?')->execute([(int) $tokenId]);
        }
        $pdo->exec('DROP TABLE automation_accounts');
    }
    $pdo->exec('DROP TABLE IF EXISTS automation_hooks');
    $pdo->exec('DROP TABLE IF EXISTS automation_events');
    $pdo->exec("DELETE FROM app_settings WHERE name LIKE 'automation\\_session\\_%'");
    $pdo->exec("UPDATE automation_approvals SET status = 'expired' WHERE status IN ('pending', 'approved') AND run_id IS NULL");
}

function db_user_name(int $id): ?string
{
    $stmt = db()->prepare('SELECT name FROM users WHERE id = ?');
    $stmt->execute([$id]);
    $name = $stmt->fetchColumn();
    return $name === false ? null : (string) $name;
}

/** Zdarzenie portalu dla wyzwalaczy automatyzacji. Nigdy nie przerywa działania, które je wywołało. */
function automation_emit(string $event, array $data, ?string $level = null): void
{
    flow_dispatch($event, $data, $level);
}

/* ====================== Zgody ====================== */

function automation_approval(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM automation_approvals WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Czy bieżąca osoba może rozstrzygnąć prośbę: administrator albo osoba, w której imieniu działa blok. */
function automation_can_decide(array $approval): bool
{
    return user_is_admin_role() || ((int) $approval['user_id'] > 0 && (int) $approval['user_id'] === (int) (current_user()['id'] ?? 0));
}

function automation_pending_approvals(): array
{
    $rows = db()->query("SELECT * FROM automation_approvals WHERE status = 'pending' AND expires_at >= NOW() ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
    return array_values(array_filter($rows, 'automation_can_decide'));
}

/** Decyzja w portalu: zapis i natychmiastowe wznowienie uruchomienia, które czeka na tę zgodę. */
function automation_approval_decide(int $id, bool $approve): array
{
    $approval = automation_approval($id);
    if (!$approval || $approval['status'] !== 'pending' || strtotime((string) $approval['expires_at']) < time()) {
        throw new RuntimeException(t('Ta prośba została już rozstrzygnięta albo wygasła.'));
    }
    if (!automation_can_decide($approval)) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    $claim = db()->prepare("UPDATE automation_approvals SET status = ?, decided_by = ?, decided_at = NOW() WHERE id = ? AND status = 'pending'");
    $claim->execute([$approve ? 'approved' : 'rejected', (string) (current_user()['name'] ?? ''), $id]);
    if (!$claim->rowCount()) {
        throw new RuntimeException(t('Ta prośba została już rozstrzygnięta albo wygasła.'));
    }
    log_event('data', 'automation_approval', 'Automatyzacja: ' . ($approve ? 'zgoda' : 'odmowa') . ' #' . $id . ' (' . $approval['operation'] . ')');
    if ($approval['run_id']) {
        db()->prepare("UPDATE flow_runs SET wait_until = NOW() WHERE id = ? AND status = 'waiting'")->execute([(int) $approval['run_id']]);
        flow_run_spawn((int) $approval['run_id']);
    }
    return ['status' => $approve ? 'approved' : 'rejected'];
}

function automation_operation_labels(): array
{
    return [
        'incident.list' => t('Incydenty: lista'), 'incident.get' => t('Incydenty: szczegóły'), 'incident.create' => t('Incydenty: dodaj'),
        'incident.update' => t('Incydenty: zmień'), 'incident.analyze' => t('Incydenty: analiza AI'), 'incident.report' => t('Incydenty: raport NIS2 / DORA'),
        'element.list' => t('Elementy: lista'), 'element.get' => t('Elementy: szczegóły'), 'device.list' => t('Urządzenia: wyszukaj'),
        'vulnerability.list' => t('Podatności: lista'), 'vulnerability.report' => t('Podatności: raport PDF'), 'report.run' => t('Raport z menu Raporty'), 'rce.run' => t('RCE: uruchom skrypt'), 'rce.result' => t('RCE: wynik'),
        'notify.send' => t('Powiadomienie: wyślij'), 'task.create' => t('Zadania: dodaj'), 'ai.prompt' => t('AI: zapytaj'), 'ai.filter' => t('AI: filtruj'),
        'alert.list' => t('Alarmy: aktywne'), 'flow.approval' => t('Zgoda w automatyzacji'),
    ];
}

/* ====================== Działania bloków SIEMDB ====================== */

/**
 * Wykonuje $fn jako osoba $userId (prawa z jej profilu); null = konto systemowe (administratorzy).
 * Bloki SIEMDB nie mają sesji przeglądarki - tu ustawiamy ją tylko w pamięci, bez zapisu.
 */
function automation_as_user(?int $userId, callable $fn): mixed
{
    if ($userId) {
        $stmt = db()->prepare('SELECT * FROM users WHERE id = ? AND active = 1');
        $stmt->execute([$userId]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$user) {
            throw new ApiError(403, 'forbidden', 'Konto, do którego należy token, jest wyłączone albo usunięte.');
        }
        $_SESSION['user'] = ['id' => (int) $user['id'], 'name' => $user['name'], 'email' => $user['email'], 'role' => $user['role'], 'automation' => true];
        if (!menu_allowed('automation')) {
            throw new ApiError(403, 'forbidden', 'Profil tej osoby nie ma już dostępu do Automatyzacji.');
        }
    } else {
        $_SESSION['user'] = ['id' => 0, 'name' => 'Automatyzacja', 'email' => '', 'role' => 'admin', 'automation' => true, 'system' => true];
    }
    return $fn();
}

function automation_is_system(): bool
{
    return !empty($_SESSION['user']['system']);
}

/** Sprawdzenie prawa w działaniu bloku (konto systemowe = administrator). */
function automation_require(bool $allowed): void
{
    if (!automation_is_system() && !$allowed) {
        throw new ApiError(403, 'forbidden', 'Osoba, w której imieniu działa automatyzacja, nie ma do tego uprawnień w portalu.');
    }
}

function automation_actor(): string
{
    return automation_is_system() ? 'Automatyzacja' : 'Automatyzacja (' . (string) ($_SESSION['user']['name'] ?? '') . ')';
}

function automation_incident_out(array $i): array
{
    $out = [];
    foreach (['id', 'rule_id', 'rule_name', 'level', 'status', 'source', 'log_type', 'tags', 'host_name', 'host_ip', 'entity_type', 'entity_id', 'source_ip', 'hits',
        'first_seen', 'last_seen', 'detected_at', 'resolved_at', 'incident_type', 'description', 'root_cause', 'mitigation', 'lessons', 'handler_user_id',
        'nis2_significant', 'dora_major'] as $key) {
        if (array_key_exists($key, $i)) {
            $out[$key] = $i[$key];
        }
    }
    $out['title'] = $i['rule_name'] ?? '';
    $out['link'] = portal_url() !== '' ? portal_url() . '/index.php?page=incidents&id=' . (int) $i['id'] : '';
    if (isset($i['entity_type'], $i['entity_id']) && $i['entity_type'] && $i['entity_id']) {
        $out['element'] = entity_display_name((string) $i['entity_type'], (int) $i['entity_id']);
    }
    return $out;
}

/**
 * Raport podatności: liczby, krótki tekst do wiadomości i plik PDF (base64).
 * @param array $items pozycje z api_vulnerabilities()
 */
function automation_vulnerability_report(array $items, string $title): array
{
    $count = ['alert' => 0, 'warning' => 0];
    $devices = [];
    $kev = 0;
    foreach ($items as $item) {
        $count[$item['status']] = ($count[$item['status']] ?? 0) + 1;
        $devices[$item['device']['type'] . ':' . $item['device']['id']] = true;
        $kev += $item['actively_exploited'] ? 1 : 0;
    }
    usort($items, fn ($a, $b) => [$a['status'] === 'alert' ? 0 : 1, $a['actively_exploited'] ? 0 : 1, -(float) $a['score'], $a['cve_id']]
        <=> [$b['status'] === 'alert' ? 0 : 1, $b['actively_exploited'] ? 0 : 1, -(float) $b['score'], $b['cve_id']]);
    $now = date('Y-m-d H:i');
    $summary = t('Podatności: {n} (alert: {a}, ostrzeżenie: {w}), aktywnie wykorzystywane: {k}, urządzenia: {d}.',
        ['n' => count($items), 'a' => $count['alert'], 'w' => $count['warning'], 'k' => $kev, 'd' => count($devices)]);
    $lines = [];
    foreach (array_slice($items, 0, 15) as $item) {
        $lines[] = '- ' . $item['cve_id'] . ' (' . ($item['severity'] ?: '?') . ($item['score'] !== null ? ' ' . $item['score'] : '') . ($item['actively_exploited'] ? ', KEV' : '') . ') - '
            . $item['device']['name'] . ': ' . $item['component'] . ($item['fix'] ? ' → ' . $item['fix'] : '');
    }
    if (count($items) > 15) {
        $lines[] = t('… i {n} więcej (pełna lista w pliku PDF).', ['n' => count($items) - 15]);
    }

    $doc = pdf_new(true);
    pdf_page($doc);
    $y = 36.0;
    pdf_text($doc, 36, $y, 'SIEMDB - ' . $title, 16, true);
    $y += 22;
    pdf_text($doc, 36, $y, t('Wygenerowano: {t}', ['t' => $now]) . (portal_url() !== '' ? ' · ' . portal_url() : ''), 8.5, false, [108, 117, 125]);
    $y += 20;
    $boxes = [[t('Alert'), $count['alert'], [220, 53, 69]], [t('Ostrzeżenie'), $count['warning'], [255, 193, 7]],
        [t('Aktywnie wykorzystywane (KEV)'), $kev, [111, 66, 193]], [t('Urządzenia'), count($devices), [0, 123, 255]]];
    foreach ($boxes as $i => [$label, $value, $color]) {
        $x = 36 + $i * 194;
        pdf_rect($doc, $x, $y, 186, 40, [248, 249, 250]);
        pdf_rect($doc, $x, $y, 4, 40, $color);
        pdf_text($doc, $x + 12, $y + 7, (string) $value, 15, true);
        pdf_text($doc, $x + 12, $y + 26, $label, 8, false, [108, 117, 125]);
    }
    $y += 56;
    $cols = [[t('Status'), 50], ['CVE', 92], [t('Ważność'), 62], ['CVSS', 34], ['KEV', 30], [t('Urządzenie'), 150], [t('Składnik'), 170], [t('Poprawka'), 182]];
    $header = function () use (&$doc, &$y, $cols) {
        pdf_rect($doc, 36, $y, 770, 16, [52, 58, 64]);
        $x = 36;
        foreach ($cols as [$label, $w]) {
            pdf_text($doc, $x + 4, $y + 4, $label, 8, true, [255, 255, 255]);
            $x += $w;
        }
        $y += 16;
    };
    if (!$items) {
        pdf_text($doc, 36, $y, t('Brak podatności spełniających kryteria.'), 10);
    } else {
        $header();
        foreach ($items as $n => $item) {
            if ($y > $doc['h'] - 56) {
                pdf_page($doc);
                $y = 36.0;
                $header();
            }
            if ($n % 2) {
                pdf_rect($doc, 36, $y, 770, 14, [248, 249, 250]);
            }
            $alert = $item['status'] === 'alert';
            pdf_rect($doc, 40, $y + 3, 42, 9, $alert ? [220, 53, 69] : [255, 193, 7]);
            pdf_text($doc, 43, $y + 4, $alert ? 'ALERT' : 'WARN', 6.5, true, $alert ? [255, 255, 255] : [33, 37, 41]);
            $cells = [$item['cve_id'], (string) ($item['severity'] ?? ''), $item['score'] !== null ? (string) $item['score'] : '', $item['actively_exploited'] ? t('tak') : '',
                (string) $item['device']['name'], (string) $item['component'], $item['fix'] ? (string) $item['fix'] : ($item['paid_support_only'] ? t('tylko płatne wsparcie') : '')];
            $x = 36 + $cols[0][1];
            foreach (array_slice($cols, 1) as $i => [, $w]) {
                pdf_text($doc, $x + 4, $y + 3.5, pdf_fit($cells[$i], $w - 8, 7.5), 7.5, $i === 0);
                $x += $w;
            }
            $y += 14;
        }
    }
    $pdf = pdf_output($doc, 'SIEMDB - ' . $title, fn ($page, $pages) => 'SIEMDB · ' . $title . ' · ' . $now . ' · ' . t('strona {p} z {n}', ['p' => $page, 'n' => $pages]));
    return ['title' => $title, 'generated_at' => date('c'), 'total' => count($items), 'alert' => $count['alert'], 'warning' => $count['warning'],
        'actively_exploited' => $kev, 'devices' => count($devices), 'summary' => $summary, 'text' => $summary . "\n\n" . implode("\n", $lines),
        'file' => ['name' => 'siemdb-podatnosci-' . date('Y-m-d') . '.pdf', 'mime' => 'application/pdf', 'data' => base64_encode($pdf)]];
}

/** Załączniki z bloku (name, mime, data base64): tylko bezpieczne typy, razem do 8 MB. */
function automation_attachments(array $list): array
{
    $allowed = ['application/pdf', 'text/csv', 'text/plain', 'application/json', 'image/png', 'image/jpeg',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/zip'];
    $files = [];
    $total = 0;
    foreach (array_slice($list, 0, 10) as $file) {
        if (!is_array($file)) {
            continue;
        }
        $data = base64_decode((string) ($file['data'] ?? ''), true);
        $mime = strtolower(trim((string) ($file['mime'] ?? '')));
        $name = mb_substr(trim(str_replace(['/', '\\', '"', "\r", "\n"], '_', (string) ($file['name'] ?? ''))), 0, 120);
        if ($data === false || $data === '' || $name === '') {
            throw new ApiError(422, 'validation_failed', 'Załącznik bez nazwy albo treści.');
        }
        if (!in_array($mime, $allowed, true)) {
            throw new ApiError(422, 'validation_failed', 'Niedozwolony typ załącznika: ' . mb_substr($mime, 0, 80));
        }
        $total += strlen($data);
        if ($total > 8 * 1024 * 1024) {
            throw new ApiError(413, 'too_large', 'Załączniki są większe niż 8 MB.');
        }
        $files[] = ['name' => $name, 'mime' => $mime, 'data' => base64_encode($data)];
    }
    return $files;
}

function automation_param_int(array $p, string $key, int $default = 0): int
{
    return isset($p[$key]) && is_numeric($p[$key]) ? (int) $p[$key] : $default;
}

function automation_param_str(array $p, string $key, int $max = 8000): string
{
    return mb_substr(trim(is_scalar($p[$key] ?? null) ? (string) $p[$key] : ''), 0, $max);
}

/** Jedno działanie bloku SIEMDB. Wywoływane przez API (od razu) albo po zgodzie w portalu. */
function automation_perform(string $operation, array $p): array
{
    $pdo = db();
    switch ($operation) {
        case 'incident.list':
            automation_require(menu_allowed('incidents'));
            $where = [];
            $args = [];
            $status = automation_param_str($p, 'status', 20) ?: 'unresolved';
            if ($status === 'unresolved') {
                $where[] = "status NOT IN ('closed', 'mitigated', 'accepted')";
            } elseif ($status !== 'all') {
                $where[] = 'status = ?';
                $args[] = $status;
            }
            $min = automation_param_str($p, 'min_level', 10);
            if (isset(AUTOMATION_LEVELS[$min])) {
                $where[] = 'FIELD(level, "low", "medium", "high", "critical") >= ?';
                $args[] = AUTOMATION_LEVELS[$min];
            }
            if ($since = automation_param_int($p, 'since_minutes')) {
                $where[] = 'COALESCE(detected_at, first_seen) >= DATE_SUB(NOW(), INTERVAL ? MINUTE)';
                $args[] = $since;
            }
            if (($search = automation_param_str($p, 'search', 190)) !== '') {
                $where[] = '(rule_name LIKE ? OR host_name LIKE ? OR host_ip LIKE ? OR source_ip LIKE ?)';
                array_push($args, ...array_fill(0, 4, '%' . $search . '%'));
            }
            $limit = max(1, min(500, automation_param_int($p, 'limit', 50)));
            $stmt = $pdo->prepare('SELECT * FROM siem_incidents' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY FIELD(level, "low", "medium", "high", "critical") DESC, id DESC LIMIT ' . $limit);
            $stmt->execute($args);
            $items = array_map('automation_incident_out', $stmt->fetchAll(PDO::FETCH_ASSOC));
            if (!automation_is_system() && user_is_restricted()) {
                $items = array_values(array_filter($items, fn ($i) => $i['entity_type'] && user_can('view', (string) $i['entity_type'], (int) $i['entity_id'])));
            }
            return ['items' => $items, 'count' => count($items)];

        case 'incident.get':
            automation_require(menu_allowed('incidents'));
            $incident = siem_incident(automation_param_int($p, 'id'));
            if (!$incident) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego incydentu.');
            }
            return ['item' => automation_incident_out($incident) + ['sample' => $incident['sample'] ?? null, 'elements' => incident_elements($incident)]];

        case 'incident.create':
            automation_require(menu_allowed('incidents'));
            $title = automation_param_str($p, 'title', 255);
            if ($title === '') {
                throw new ApiError(422, 'validation_failed', 'Podaj tytuł incydentu.');
            }
            $level = isset(AUTOMATION_LEVELS[$p['level'] ?? '']) ? (string) $p['level'] : 'medium';
            $elements = array_values(array_filter(array_map('trim', explode(',', automation_param_str($p, 'elements', 2000)))));
            [$mainType, $mainId] = [null, null];
            foreach ($elements as $element) {
                [$t, $i] = array_pad(explode(':', $element, 2), 2, 0);
                if (isset(incident_link_types()[$t]) && (int) $i > 0 && !in_array($t, ['services', 'companies'], true)) {
                    [$mainType, $mainId] = [$t, (int) $i];
                    break;
                }
            }
            $now = date('Y-m-d H:i:s');
            $pdo->prepare("INSERT INTO siem_incidents (dedup_key, rule_id, rule_name, level, source, entity_type, entity_id, first_seen, last_seen, detected_at, description) VALUES (?, 'automation', ?, ?, 'manual', ?, ?, ?, ?, ?, ?)")
                ->execute([hash('sha256', 'automation|' . microtime(true) . '|' . random_int(0, PHP_INT_MAX)), $title, $level, $mainType, $mainId, $now, $now, $now,
                    automation_param_str($p, 'description') ?: null]);
            $id = (int) $pdo->lastInsertId();
            $valid = array_values(array_filter($elements, function ($v) {
                [$t, $i] = array_pad(explode(':', $v, 2), 2, 0);
                return isset(incident_link_types()[$t]) && (int) $i > 0;
            }));
            element_links_sync('incident_links', 'incident_id', $id, $valid, incident_link_types());
            log_event('data', 'incident_add', 'Dodano incydent #' . $id . ': ' . $title . ' (' . automation_actor() . ')');
            siem_react($id);
            return ['item' => automation_incident_out(siem_incident($id))];

        case 'incident.update':
            automation_require(menu_allowed('incidents'));
            $id = automation_param_int($p, 'id');
            $incident = siem_incident($id);
            if (!$incident) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego incydentu.');
            }
            $sets = [];
            $args = [];
            if (isset($p['status']) && $p['status'] !== '' && isset(incident_status_labels()[$p['status']])) {
                $sets[] = 'status = ?';
                $args[] = (string) $p['status'];
                // Daty zamknięcia tak samo jak przy zmianie w karcie incydentu (incident_set_status).
                if (in_array($p['status'], incident_done_statuses(), true)) {
                    $sets[] = 'closed_at = COALESCE(closed_at, NOW()), resolved_at = COALESCE(resolved_at, NOW()), closed_by = COALESCE(closed_by, ?)';
                    $args[] = mb_substr(automation_actor(), 0, 190);
                } else {
                    $sets[] = 'closed_at = NULL, closed_by = NULL';
                }
            }
            if (isset(AUTOMATION_LEVELS[$p['level'] ?? ''])) {
                $sets[] = 'level = ?';
                $args[] = (string) $p['level'];
            }
            foreach (['root_cause', 'mitigation', 'lessons', 'description'] as $field) {
                if (($value = automation_param_str($p, $field)) !== '') {
                    $sets[] = $field . ' = ?';
                    $args[] = !empty($p['append']) && trim((string) $incident[$field]) !== '' ? mb_substr($incident[$field] . "\n\n" . $value, 0, 8000) : $value;
                }
            }
            if (!$sets) {
                throw new ApiError(422, 'validation_failed', 'Nic do zmiany - podaj status, poziom albo tekst.');
            }
            $pdo->prepare('UPDATE siem_incidents SET ' . implode(', ', $sets) . ' WHERE id = ?')->execute([...$args, $id]);
            log_event('data', 'incident_edit', 'Incydent #' . $id . ' zmieniony (' . automation_actor() . ')');
            $fresh = siem_incident($id);
            automation_emit('incident.updated', automation_incident_out($fresh), (string) $fresh['level']);
            return ['item' => automation_incident_out($fresh)];

        case 'incident.analyze':
            automation_require(menu_allowed('incidents'));
            if (!ai_configured()) {
                throw new ApiError(409, 'ai_not_configured', 'Asystent AI nie ma klucza API (Ustawienia → Asystent AI).');
            }
            $id = automation_param_int($p, 'id');
            if (!siem_incident($id)) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego incydentu.');
            }
            return ['analysis_id' => incident_ai_queue($id), 'incident_id' => $id, 'message' => 'Analiza AI ruszyła w tle; wynik pojawi się w podsumowaniu incydentu.'];

        case 'incident.report':
            automation_require(menu_allowed('incidents'));
            $incident = siem_incident(automation_param_int($p, 'id'));
            if (!$incident) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego incydentu.');
            }
            $stages = [];
            foreach (incident_stages($incident) as $stage) {
                $stages[] = ['regime' => $stage['regime'], 'stage' => $stage['stage'], 'seq' => $stage['seq'], 'label' => $stage['label'], 'basis' => $stage['basis'],
                    'due_at' => $stage['due'] ? date('Y-m-d H:i:s', (int) $stage['due']) : null, 'sent_at' => $stage['row']['sent_at'] ?? null,
                    'reference' => $stage['row']['reference'] ?? null, 'state' => incident_stage_state($stage), 'text' => compliance_report_text($incident, $stage)];
            }
            $wanted = automation_param_str($p, 'stage', 40);
            if ($wanted !== '') {
                $stages = array_values(array_filter($stages, fn ($s) => $s['stage'] === $wanted));
            }
            return ['regime' => compliance_regime(), 'incident' => automation_incident_out($incident), 'stages' => $stages];

        case 'alert.list':
            automation_require(menu_allowed('alerts'));
            $items = [];
            foreach (alerts_active() as $alert) {
                $items[] = array_intersect_key($alert, array_flip(['id', 'entity_type', 'entity_id', 'label', 'param', 'cur_value', 'reason', 'state_since'])) + [
                    'element' => entity_display_name((string) $alert['entity_type'], (int) $alert['entity_id'])];
            }
            return ['items' => $items, 'count' => count($items)];

        case 'element.list':
        case 'element.get':
            $type = automation_param_str($p, 'type', 40);
            if ($type === 'business_systems') {
                $type = 'projects';
            }
            $def = api_types()[$type] ?? null;
            if (!$def) {
                throw new ApiError(404, 'not_found', 'Nieznany rodzaj elementu. Lista: GET /v1/types.');
            }
            automation_require(user_type_visible($type));
            if ($operation === 'element.get') {
                $id = automation_param_int($p, 'id');
                automation_require(user_can('view', $type, $id));
                $item = api_fetch($type, $def, $id);
                if (!$item) {
                    throw new ApiError(404, 'not_found', "Nie ma elementu {$type} o id {$id}.");
                }
                return ['item' => $item];
            }
            $query = array_filter(['q' => automation_param_str($p, 'search', 190), 'limit' => (string) max(1, min(1000, automation_param_int($p, 'limit', 100)))], fn ($v) => $v !== '');
            $list = api_list($type, $def, $query + (array) ($p['filters'] ?? []));
            if (!automation_is_system()) {
                $list['items'] = array_values(array_filter($list['items'] ?? [], fn ($i) => user_can('view', $type, (int) ($i['id'] ?? 0))));
            }
            return $list;

        case 'device.list':
            automation_require(automation_is_system() || user_is_admin_role() || !user_is_restricted());
            return api_devices(array_map('strval', array_filter((array) ($p['filters'] ?? []), 'is_scalar')));

        case 'vulnerability.list':
            automation_require(automation_is_system() || user_is_admin_role() || !user_is_restricted());
            $filters = array_map('strval', array_filter((array) ($p['filters'] ?? []), 'is_scalar'));
            $refs = automation_refs(automation_param_str($p, 'elements', 4000));
            $limit = max(1, min(5000, (int) ($filters['limit'] ?? 50)));
            $q = mb_strtolower(trim((string) ($filters['q'] ?? '')));
            unset($filters['q']);
            $filters['limit'] = '5000';
            $items = [];
            foreach (api_vulnerabilities($filters)['items'] as $item) {
                $item['device']['ref'] = $item['device']['type'] . ':' . (int) $item['device']['id'];
                $item['device_ref'] = $item['device']['ref'];
                $item['device_name'] = (string) $item['device']['name'];
                $item['device_type'] = (string) $item['device']['type'];
                $item['device_id'] = (int) $item['device']['id'];
                if ($refs && !in_array($item['device_ref'], $refs, true)) {
                    continue;
                }
                if (!empty($p['kev_only']) && !$item['actively_exploited']) {
                    continue;
                }
                if ($q !== '' && !str_contains(mb_strtolower($item['cve_id'] . ' ' . $item['component'] . ' ' . $item['device_name']), $q)) {
                    continue;
                }
                $items[] = $item;
            }
            $devices = [];
            foreach ($items as $item) {
                $devices[$item['device_ref']] ??= ['ref' => $item['device_ref'], 'type' => $item['device_type'], 'id' => $item['device_id'], 'name' => $item['device_name'], 'cves' => []];
                $devices[$item['device_ref']]['cves'][] = $item['cve_id'];
            }
            return ['items' => array_slice($items, 0, $limit), 'count' => min($limit, count($items)), 'total' => count($items), 'devices' => array_values($devices)];

        case 'incident.devices':
            automation_require(menu_allowed('incidents'));
            $incident = siem_incident(automation_param_int($p, 'id'));
            if (!$incident) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego incydentu.');
            }
            $items = [];
            foreach (incident_elements($incident) as $ref) {
                [$type, $eid] = array_pad(explode(':', $ref, 2), 2, 0);
                $eid = (int) $eid;
                if (!$eid || (!automation_is_system() && !user_can('view', $type, $eid))) {
                    continue;
                }
                $rce = in_array($type, RCE_ELEMENT_TYPES, true);
                if (!empty($p['rce_only']) && !$rce) {
                    continue;
                }
                $row = $rce ? rce_element_row($type, $eid) : null;
                $items[] = ['ref' => $type . ':' . $eid, 'type' => $type, 'id' => $eid, 'name' => entity_display_name($type, $eid), 'type_label' => entity_label($type),
                    'ip' => (string) ($row['ip'] ?? ''), 'kind' => $row ? rce_kind($type, $row) : '', 'rce' => $rce,
                    'main' => $type === (string) $incident['entity_type'] && $eid === (int) $incident['entity_id']];
            }
            return ['items' => $items, 'count' => count($items), 'main' => $items[0] ?? null, 'incident' => automation_incident_out($incident)];

        case 'incident.tasks':
            automation_require(menu_allowed('incidents'));
            $incident = siem_incident(automation_param_int($p, 'id'));
            if (!$incident) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego incydentu.');
            }
            $items = automation_incident_tasks($incident);
            $done = count(array_filter($items, fn ($t) => $t['status'] === 'done'));
            return ['items' => $items, 'count' => count($items), 'done' => $done, 'open' => count($items) - $done,
                'progress' => $items ? (int) round(array_sum(array_column($items, 'progress')) / count($items)) : 0, 'incident' => automation_incident_out($incident)];

        case 'incident.digest':
            automation_require(menu_allowed('incidents'));
            return automation_incident_digest(max(1, min(720, automation_param_int($p, 'hours', 24))), automation_param_str($p, 'min_level', 10));

        case 'incident.progress':
            automation_require(menu_allowed('incidents'));
            return automation_incident_progress(automation_param_str($p, 'min_level', 10), !empty($p['only_with_tasks']));

        case 'siem.logs':
            automation_require(automation_is_system() || user_is_admin_role() || menu_allowed('siem'));
            if (!siem_configured()) {
                throw new ApiError(409, 'siem_not_configured', 'SIEM nie jest skonfigurowany (Ustawienia → SIEM).');
            }
            $minutes = max(1, min(10080, automation_param_int($p, 'minutes', 60)));
            $limit = max(1, min(500, automation_param_int($p, 'limit', 50)));
            // Puste frazy po podstawieniu (np. "" OR "10.0.0.1") wypadają razem z osieroconym AND / OR.
            $query = trim(preg_replace('/^\s*(AND|OR)\s+|\s+(AND|OR)\s*$/', '', preg_replace('/(\s+(AND|OR)\s+)?""(\s+(AND|OR)\s+)?/', ' ', automation_param_str($p, 'query', 1000))));
            if ($query === '') {
                // Wyrażenie dało pusty tekst (np. incydent bez adresu) - nie zwracamy przypadkowych logów. Wszystkie logi: zapytanie *.
                return ['items' => [], 'count' => 0, 'total' => 0, 'note' => 'Puste zapytanie - brak logów do pobrania.'];
            }
            $must = [['range' => ['@timestamp' => ['gte' => 'now-' . $minutes . 'm']]], ['query_string' => ['query' => $query, 'default_operator' => 'AND', 'lenient' => true]]];
            $index = automation_param_str($p, 'index', 40) === 'linux' ? 'siem-linux' : (automation_param_str($p, 'index', 40) === 'network' ? 'siem-network' : 'siem-linux,siem-network,siem-tools');
            try {
                $res = siem_request('POST', $index . '/_search?ignore_unavailable=true', ['size' => $limit, 'sort' => [['@timestamp' => 'desc']], 'track_total_hits' => true,
                    'query' => ['bool' => ['must' => $must]]]);
            } catch (RuntimeException $ex) {
                throw new ApiError(502, 'siem_error', $ex->getMessage());
            }
            $items = [];
            foreach ($res['hits']['hits'] ?? [] as $hit) {
                $src = (array) ($hit['_source'] ?? []);
                $host = $src['host']['name'] ?? $src['host']['hostname'] ?? $src['hostname'] ?? $src['host'] ?? '';
                $items[] = ['time' => (string) ($src['@timestamp'] ?? ''), 'host' => is_scalar($host) ? (string) $host : '', 'ip' => (string) ($src['source_ip'] ?? $src['host']['ip'] ?? ''),
                    'program' => (string) ($src['program'] ?? $src['process']['name'] ?? ''), 'message' => mb_substr((string) ($src['message'] ?? ''), 0, 2000), 'index' => (string) ($hit['_index'] ?? '')];
            }
            return ['items' => $items, 'count' => count($items), 'total' => (int) ($res['hits']['total']['value'] ?? count($items))];

        case 'report.run':
            return report_run($p);

        case 'vulnerability.report':
            automation_require(automation_is_system() || user_is_admin_role() || !user_is_restricted());
            $filters = ['limit' => '5000'];
            if (in_array($p['status'] ?? '', ['alert', 'warning'], true)) {
                $filters['status'] = (string) $p['status'];
            }
            if (!empty($p['include_reviewed'])) {
                $filters['include_reviewed'] = '1';
            }
            $items = api_vulnerabilities($filters)['items'];
            if (!empty($p['kev_only'])) {
                $items = array_values(array_filter($items, fn ($i) => $i['actively_exploited']));
            }
            return automation_vulnerability_report($items, automation_param_str($p, 'title', 120) ?: t('Raport podatności'));

        case 'rce.run':
            automation_require(menu_allowed('rce') && user_has('manage_inventory'));
            $type = automation_param_str($p, 'element_type', 40);
            $id = automation_param_int($p, 'element_id');
            automation_require(user_can('edit', $type, $id));
            $vars = [];
            foreach ((array) ($p['variables'] ?? []) as $name => $value) {
                if (is_string($name) && preg_match('/^[A-Za-z0-9_]{1,40}$/', $name) && is_scalar($value)) {
                    $vars[$name] = (string) $value;
                }
            }
            $summary = rce_queue([automation_param_int($p, 'script_id')], [[$type, $id]], automation_actor(), automation_param_int($p, 'credential_id'), $vars);
            $stmt = $pdo->prepare('SELECT id FROM rce_runs WHERE element_type = ? AND element_id = ? AND script_id = ? ORDER BY id DESC LIMIT 1');
            $stmt->execute([$type, $id, automation_param_int($p, 'script_id')]);
            $runId = $summary['queued'] ? (int) $stmt->fetchColumn() : 0;
            return ['queued' => $summary['queued'], 'run_id' => $runId ?: null,
                'skipped' => array_map(fn ($s) => ['element' => $s[0], 'reason' => $s[1]], $summary['skipped'])];

        case 'rce.result':
            automation_require(menu_allowed('rce_runs'));
            $stmt = $pdo->prepare('SELECT id, script_id, script_name, element_type, element_id, element_name, ip, route, status, message, output, requested_by, requested_at, started_at, finished_at FROM rce_runs WHERE id = ?');
            $stmt->execute([automation_param_int($p, 'run_id')]);
            $run = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$run) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego uruchomienia.');
            }
            $run['finished'] = in_array($run['status'], ['ok', 'error'], true);
            return ['item' => $run];

        case 'notify.send':
            automation_require(automation_is_system() || user_is_admin_role() || menu_allowed('notifications'));
            $notification = notifications_all(true)[automation_param_int($p, 'notification_id')] ?? null;
            if (!$notification) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego powiadomienia (Ustawienia → Powiadomienia).');
            }
            if (!$notification['active']) {
                throw new ApiError(409, 'inactive', 'To powiadomienie jest wyłączone.');
            }
            $subject = automation_param_str($p, 'subject', 255);
            $body = automation_param_str($p, 'body', 20000);
            if ($subject !== '') {
                $notification['subject'] = $subject;
            }
            if ($body !== '') {
                $notification['body'] = $body;
            }
            $values = ['state' => 'INFO', 'time' => date('Y-m-d H:i'), 'link' => portal_url() !== '' ? portal_url() . '/index.php' : ''];
            foreach ((array) ($p['values'] ?? []) as $key => $value) {
                if (is_string($key) && preg_match('/^[a-z_]{1,30}$/', $key) && is_scalar($value)) {
                    $values[$key] = (string) $value;
                }
            }
            $files = automation_attachments((array) ($p['attachments'] ?? []));
            if ($files && $notification['channel'] !== 'email') {
                throw new ApiError(422, 'validation_failed', 'Załączniki można wysłać tylko e-mailem.');
            }
            $ids = i18n_with((string) $notification['lang'], fn () => notification_queue($notification, $values, 'automation', $files ? ['attachments' => $files] : []));
            log_event('system', 'automation_notify', 'Automatyzacja: powiadomienie „' . $notification['name'] . '” (' . count($ids) . ' wiad.) - ' . automation_actor());
            return ['queued' => count($ids), 'outbox_ids' => $ids, 'channel' => $notification['channel'], 'attachments' => array_map(fn ($f) => $f['name'], $files)];

        case 'task.create':
            automation_require(automation_is_system() || user_can('create', 'tasks', 0) || user_is_admin_role());
            $title = automation_param_str($p, 'title', 255);
            $projectId = automation_param_int($p, 'project_id');
            if ($title === '' || !$projectId) {
                throw new ApiError(422, 'validation_failed', 'Podaj projekt i tytuł zadania.');
            }
            $def = api_types()['tasks'] ?? null;
            if (!$def) {
                throw new ApiError(500, 'server_error', 'Brak definicji zadań.');
            }
            // Termin (due_date) to koniec zadania; start dziś. Zadanie do incydentu ma wysoki priorytet jak w planie naprawczym.
            $due = automation_param_str($p, 'due_date', 10);
            $due = preg_match('/^\d{4}-\d{2}-\d{2}$/', $due) ? $due : '';
            $priority = automation_param_str($p, 'priority', 20) ?: (automation_param_int($p, 'incident_id') ? 'high' : '');
            $start = automation_param_str($p, 'start_date', 10);
            $start = preg_match('/^\d{4}-\d{2}-\d{2}$/', $start) ? $start : date('Y-m-d');
            $body = array_filter(['project_id' => $projectId, 'title' => $title, 'description' => automation_param_str($p, 'description') ?: null, 'status' => 'planned',
                'start_date' => $start, 'end_date' => $due !== '' ? max($due, $start) : null, 'priority' => $priority ?: null], fn ($v) => $v !== null);
            $token = ['id' => 0, 'name' => automation_actor(), 'source' => 'automation'];
            [, $payload] = api_write('tasks', $def, null, $body, $token, '');
            $taskId = (int) ($payload['id'] ?? $payload['item']['id'] ?? 0);
            $incidentId = automation_param_int($p, 'incident_id');
            if ($taskId && $incidentId) {
                automation_task_to_incident($taskId, $incidentId, $projectId);
                $payload['incident_id'] = $incidentId;
            }
            if ($taskId) {
                // Osoby odpowiedzialne: aktywni użytkownicy portalu.
                foreach (array_slice(array_unique(array_map('intval', (array) ($p['assignees'] ?? []))), 0, 20) as $userId) {
                    $pdo->prepare("INSERT IGNORE INTO task_assignees (task_id, person_type, person_id) SELECT ?, 'user', id FROM users WHERE id = ? AND active = 1")->execute([$taskId, $userId]);
                }
                foreach (automation_refs(automation_param_str($p, 'elements', 4000)) as $ref) {
                    [$type, $eid] = explode(':', $ref);
                    if (isset(task_device_types()[$type])) {
                        $pdo->prepare('INSERT IGNORE INTO task_links (task_id, entity_type, entity_id) VALUES (?, ?, ?)')->execute([$taskId, $type, (int) $eid]);
                    }
                }
            }
            return $payload;

        case 'ai.prompt':
        case 'ai.filter':
            automation_require(automation_is_system() || user_is_admin_role() || menu_allowed('ai'));
            return automation_ai($operation, $p);
    }
    throw new ApiError(404, 'not_found', 'Nieznane działanie: ' . $operation);
}

/** „rodzaj:id” z tekstu (po przecinku, spacji albo w liniach). */
function automation_refs(string $text): array
{
    $out = [];
    foreach (preg_split('/[\s,;]+/', $text) as $part) {
        if (preg_match('/^([a-z_]{2,40}):(\d{1,10})$/', $part, $m)) {
            $out[] = $m[1] . ':' . (int) $m[2];
        }
    }
    return array_values(array_unique($out));
}

/** Zadanie z automatyzacji trafia do planu naprawczego incydentu (karta incydentu, raporty postępu) i dostaje jego urządzenia. */
function automation_task_to_incident(int $taskId, int $incidentId, int $projectId): void
{
    $pdo = db();
    $incident = siem_incident($incidentId);
    if (!$incident) {
        return;
    }
    $stmt = $pdo->prepare("SELECT id FROM remediation_plans WHERE kind = 'incident' AND ref_key = ? AND template_key = 'automation' AND project_id = ? ORDER BY id DESC LIMIT 1");
    $stmt->execute([(string) $incidentId, $projectId]);
    $planId = (int) $stmt->fetchColumn();
    if (!$planId) {
        $pdo->prepare("INSERT INTO remediation_plans (kind, ref_key, template_key, project_id, ai_used, created_by) VALUES ('incident', ?, 'automation', ?, 0, ?)")
            ->execute([(string) $incidentId, $projectId, automation_actor()]);
        $planId = (int) $pdo->lastInsertId();
    }
    $pdo->prepare('INSERT IGNORE INTO remediation_plan_tasks (plan_id, task_id) VALUES (?, ?)')->execute([$planId, $taskId]);
    foreach (incident_elements($incident) as $ref) {
        [$type, $eid] = array_pad(explode(':', $ref, 2), 2, 0);
        if (isset(task_device_types()[$type]) && (int) $eid > 0) {
            $pdo->prepare('INSERT IGNORE INTO task_links (task_id, entity_type, entity_id) VALUES (?, ?, ?)')->execute([$taskId, $type, (int) $eid]);
        }
    }
    $pdo->prepare('UPDATE siem_incidents SET task_id = COALESCE(task_id, ?) WHERE id = ?')->execute([$taskId, $incidentId]);
}

/** Zadania incydentu: z planów naprawczych i zadanie przypięte do incydentu. */
function automation_incident_tasks(array $incident): array
{
    $pdo = db();
    $rows = [];
    foreach (remediation_plan_tasks('incident', (string) $incident['id']) as $task) {
        $rows[(int) $task['id']] = $task;
    }
    if (!empty($incident['task_id']) && !isset($rows[(int) $incident['task_id']])) {
        $stmt = $pdo->prepare('SELECT * FROM tasks WHERE id = ?');
        $stmt->execute([(int) $incident['task_id']]);
        if ($task = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $rows[(int) $task['id']] = $task;
        }
    }
    $people = $rows ? task_people_map() : [];
    $base = portal_url();
    $items = [];
    foreach ($rows as $id => $task) {
        $status = (string) $task['status'];
        $progress = $status === 'done' ? 100 : (int) ($task['progress'] ?? 0);
        $end = (string) ($task['end_date'] ?? '');
        $items[] = ['id' => $id, 'title' => (string) $task['title'], 'status' => $status, 'status_label' => task_statuses()[$status] ?? $status, 'progress' => $progress,
            'start' => (string) ($task['start_date'] ?? ''), 'end' => $end, 'overdue' => $status !== 'done' && $end !== '' && $end < date('Y-m-d'),
            'people' => implode(', ', array_map(fn ($p) => (string) ($p['name'] ?? ''), $people[$id] ?? [])),
            'link' => $base !== '' ? $base . '/' . entity_url('tasks', $id) : ''];
    }
    return $items;
}

/** Linia incydentu w raporcie. */
function automation_incident_line(array $i): string
{
    $host = $i['entity_id'] ? entity_display_name((string) $i['entity_type'], (int) $i['entity_id']) : (string) ($i['host_name'] ?: $i['host_ip']);
    $age = max(0, (int) floor((time() - strtotime((string) incident_detected_at($i))) / 86400));
    return '#' . (int) $i['id'] . ' [' . siem_level_label((string) $i['level']) . '] ' . siem_rule_label($i) . ($host !== '' ? ' - ' . $host : '')
        . ' (' . t('od {n} dni', ['n' => $age]) . ', ' . (incident_status_labels()[$i['status']] ?? $i['status']) . ')';
}

/** Dzienny przegląd incydentów: nowe (z ostatnich godzin), podjęte (w toku), stare nierozwiązane, zamknięte w tym czasie. */
function automation_incident_digest(int $hours, string $minLevel): array
{
    $pdo = db();
    $since = date('Y-m-d H:i:s', time() - $hours * 3600);
    $where = '';
    $args = [];
    if (isset(AUTOMATION_LEVELS[$minLevel])) {
        $where = ' AND FIELD(level, "low", "medium", "high", "critical") >= ' . (int) AUTOMATION_LEVELS[$minLevel];
    }
    $done = "'" . implode("','", incident_done_statuses()) . "'";
    $open = $pdo->query("SELECT * FROM siem_incidents WHERE status NOT IN ({$done}){$where} ORDER BY FIELD(level, 'critical', 'high', 'medium', 'low'), id")->fetchAll(PDO::FETCH_ASSOC);
    $stmt = $pdo->prepare("SELECT * FROM siem_incidents WHERE status IN ({$done}) AND COALESCE(resolved_at, closed_at, last_seen) >= ?{$where} ORDER BY id");
    $stmt->execute([$since]);
    $closed = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $groups = ['new' => [], 'in_progress' => [], 'old_open' => [], 'closed' => []];
    foreach ($open as $i) {
        if (!automation_is_system() && !siem_can_view($i)) {
            continue;
        }
        $key = incident_detected_at($i) >= $since ? 'new' : ($i['status'] === 'ack' || $i['handler_user_id'] ? 'in_progress' : 'old_open');
        $groups[$key][] = $i;
    }
    $groups['closed'] = array_values(array_filter($closed, fn ($i) => automation_is_system() || siem_can_view($i)));
    $titles = ['new' => t('Nowe (ostatnie {h} godz.)', ['h' => $hours]), 'in_progress' => t('Podjęte - w toku'), 'old_open' => t('Stare, nierozwiązane i niepodjęte'), 'closed' => t('Zamknięte w tym czasie')];
    $text = t('Incydenty bezpieczeństwa - przegląd z {date}', ['date' => date('Y-m-d H:i')]) . "
";
    $out = [];
    foreach ($groups as $key => $list) {
        $text .= "
" . $titles[$key] . ': ' . count($list) . "
";
        foreach ($list as $i) {
            $text .= '  - ' . automation_incident_line($i) . "
";
        }
        $out[$key] = array_map('automation_incident_out', $list);
    }
    if (portal_url() !== '') {
        $text .= "
" . portal_url() . "/index.php?page=incidents
";
    }
    return ['text' => $text, 'new' => $out['new'], 'in_progress' => $out['in_progress'], 'old_open' => $out['old_open'], 'closed' => $out['closed'],
        'count_new' => count($out['new']), 'count_in_progress' => count($out['in_progress']), 'count_old_open' => count($out['old_open']), 'count_closed' => count($out['closed']),
        'count_open' => count($out['new']) + count($out['in_progress']) + count($out['old_open'])];
}

/** Postęp zadań per nierozwiązany incydent: ile zrobione, średni postęp, zadania po terminie. */
function automation_incident_progress(string $minLevel, bool $onlyWithTasks): array
{
    $pdo = db();
    $where = '';
    if (isset(AUTOMATION_LEVELS[$minLevel])) {
        $where = ' AND FIELD(level, "low", "medium", "high", "critical") >= ' . (int) AUTOMATION_LEVELS[$minLevel];
    }
    $done = "'" . implode("','", incident_done_statuses()) . "'";
    $rows = $pdo->query("SELECT * FROM siem_incidents WHERE status NOT IN ({$done}){$where} ORDER BY FIELD(level, 'critical', 'high', 'medium', 'low'), id")->fetchAll(PDO::FETCH_ASSOC);
    $items = [];
    $text = t('Postęp zadań naprawczych - stan z {date}', ['date' => date('Y-m-d H:i')]) . "
";
    $noTasks = [];
    $overdueTotal = 0;
    foreach ($rows as $i) {
        if (!automation_is_system() && !siem_can_view($i)) {
            continue;
        }
        $tasks = automation_incident_tasks($i);
        if (!$tasks) {
            $noTasks[] = $i;
            if ($onlyWithTasks) {
                continue;
            }
        }
        $doneCount = count(array_filter($tasks, fn ($t) => $t['status'] === 'done'));
        $overdue = array_values(array_filter($tasks, fn ($t) => $t['overdue']));
        $overdueTotal += count($overdue);
        $progress = $tasks ? (int) round(array_sum(array_column($tasks, 'progress')) / count($tasks)) : 0;
        $items[] = ['incident' => automation_incident_out($i), 'tasks' => $tasks, 'total' => count($tasks), 'done' => $doneCount, 'progress' => $progress, 'overdue' => count($overdue)];
        if ($tasks) {
            $text .= "
" . automation_incident_line($i) . "
  " . t('Zadania: {done} z {total} zakończone, postęp {p}%', ['done' => $doneCount, 'total' => count($tasks), 'p' => $progress])
                . ($overdue ? ', ' . t('po terminie: {n}', ['n' => count($overdue)]) : '') . "
";
            foreach ($tasks as $task) {
                $text .= '   ' . ($task['status'] === 'done' ? '[x]' : '[ ]') . ' ' . $task['title'] . ' - ' . $task['status_label'] . ', ' . $task['progress'] . '%'
                    . ($task['end'] !== '' ? ', ' . t('termin') . ' ' . $task['end'] : '') . ($task['overdue'] ? ' (' . t('po terminie') . ')' : '')
                    . ($task['people'] !== '' ? ' - ' . $task['people'] : '') . "
";
            }
        }
    }
    if ($noTasks) {
        $text .= "
" . t('Nierozwiązane incydenty bez zadań: {n}', ['n' => count($noTasks)]) . "
";
        foreach ($noTasks as $i) {
            $text .= '  - ' . automation_incident_line($i) . "
";
        }
    }
    return ['text' => $text, 'items' => $items, 'count' => count($items), 'without_tasks' => count($noTasks), 'overdue' => $overdueTotal];
}

/** Zapytanie do AI z bloku: odpowiedź na polecenie albo wybór pasujących pozycji. Adresy IP maskowane jak w Asystencie. */
function automation_ai(string $operation, array $p): array
{
    if (!ai_configured()) {
        throw new ApiError(409, 'ai_not_configured', 'Asystent AI nie ma klucza API (Ustawienia → Asystent AI).');
    }
    $data = $p['data'] ?? ($p['items'] ?? null);
    $json = $data === null ? '' : (string) json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
    if (mb_strlen($json) > 200000) {
        throw new ApiError(413, 'too_large', 'Za dużo danych dla AI (limit ok. 200 tys. znaków) - zawęź listę wcześniejszym blokiem.');
    }
    $nonce = bin2hex(random_bytes(4));
    if ($operation === 'ai.filter') {
        $items = array_values(is_array($p['items'] ?? null) ? $p['items'] : []);
        $criteria = automation_param_str($p, 'criteria', 4000);
        if ($criteria === '') {
            throw new ApiError(422, 'validation_failed', 'Podaj kryterium filtrowania.');
        }
        if (!$items) {
            return ['items' => [], 'kept' => 0, 'total' => 0];
        }
        $request = "The data is a JSON array of " . count($items) . " items (index from 0). Keep only the items that match this criterion:\n" . $criteria
            . "\nReply with one JSON object only: {\"keep\":[indexes],\"reasons\":{\"index\":\"short reason\"}}";
        $system = flow_ai_system('In this step you filter a list: decide for every item by the criterion. When the criterion is about threats and an item is unclear, keep it. Reply with the requested JSON only.');
    } else {
        $request = automation_param_str($p, 'prompt', 20000);
        if ($request === '') {
            throw new ApiError(422, 'validation_failed', 'Podaj polecenie dla AI.');
        }
        $system = flow_ai_system('In this step you answer the instruction on the basis of the data.');
    }
    // Położenie w automatyzacji, fakty o adresach, maskowanie i koszt - wspólne dla wszystkich kroków AI (flow_nodes.php, flow_ai.php).
    $r = flow_ai_call($system, $request, $json, $nonce);
    [$text, $model, $cost] = [$r['text'], $r['model'], $r['cost_usd']];
    if ($operation === 'ai.prompt') {
        return ['answer' => $text, 'model' => $model, 'cost_usd' => round($cost, 4)];
    }
    $start = strpos($text, '{');
    $end = strrpos($text, '}');
    $parsed = $start !== false && $end !== false ? json_decode(substr($text, $start, $end - $start + 1), true) : null;
    if (!is_array($parsed) || !is_array($parsed['keep'] ?? null)) {
        throw new RuntimeException('Odpowiedź AI nie zawiera listy pozycji.');
    }
    $kept = [];
    foreach (array_unique(array_map('intval', $parsed['keep'])) as $index) {
        if (isset($items[$index])) {
            $reason = (string) ($parsed['reasons'][(string) $index] ?? '');
            $kept[] = is_array($items[$index]) && !array_is_list($items[$index]) ? $items[$index] + ['ai_reason' => $reason] : ['item' => $items[$index], 'ai_reason' => $reason];
        }
    }
    return ['items' => $kept, 'kept' => count($kept), 'total' => count($items), 'cost_usd' => round($cost, 4)];
}

/* ====================== API: /v1/automation/... ====================== */

function automation_flow_out(array $flow): array
{
    return ['id' => (int) $flow['id'], 'name' => (string) $flow['name'], 'enabled' => (bool) $flow['enabled'], 'trigger' => (string) $flow['trigger_type'],
        'last_run_at' => $flow['last_run_at'], 'last_status' => $flow['last_status'], 'updated_at' => $flow['updated_at']];
}

/**
 * GET /v1/automation/flows, POST /v1/automation/flows/{id}/run (treść JSON = dane wyzwalacza),
 * GET /v1/automation/runs/{id}. Token z zakresem "automation"; token osoby widzi tylko jej automatyzacje.
 */
function automation_api_route(string $method, array $segments, array $query, array &$ctx): array
{
    $ctx['token'] = api_authenticate('automation');
    $token = $ctx['token'];
    $userId = !empty($token['user_id']) ? (int) $token['user_id'] : null;
    $what = $segments[1] ?? '';
    $only = function (string ...$allowed) use ($method): void {
        if (!in_array($method, $allowed, true)) {
            throw new ApiError(405, 'method_not_allowed', 'Ta ścieżka obsługuje: ' . implode(', ', $allowed) . '.');
        }
    };
    return automation_as_user($userId, function () use ($what, $segments, $method, $query, $only, $token, &$ctx): array {
        if ($what === 'flows' && !isset($segments[2])) {
            $only('GET');
            return [200, ['items' => array_map('automation_flow_out', flow_list())]];
        }
        if ($what === 'flows' && ctype_digit((string) $segments[2]) && ($segments[3] ?? '') === 'run') {
            $only('POST');
            $flow = flow_get((int) $segments[2]);
            if (!$flow || !flow_visible($flow)) {
                throw new ApiError(404, 'not_found', 'Nie ma takiej automatyzacji.');
            }
            if (!in_array($flow['trigger_type'], ['trigger.api', 'trigger.manual'], true)) {
                throw new ApiError(409, 'wrong_trigger', 'Przez API można uruchomić automatyzację z wyzwalaczem "Wywołanie API" albo "Ręcznie".');
            }
            if ($flow['trigger_type'] === 'trigger.api' && !$flow['enabled']) {
                throw new ApiError(409, 'disabled', 'Ta automatyzacja jest wyłączona.');
            }
            $body = api_json_body();
            $ctx['summary'] = 'flow #' . $flow['id'];
            $runId = flow_run_create($flow, (string) $flow['trigger_type'], $body, 'API: ' . (string) $token['name'], false, 0, 'API: ' . (string) $token['name']);
            if (!$runId) {
                throw new ApiError(429, 'too_many', 'Za dużo czekających uruchomień tej automatyzacji.');
            }
            flow_run_spawn($runId);
            return [202, ['run_id' => $runId, 'status' => 'queued']];
        }
        if ($what === 'runs' && ctype_digit((string) ($segments[2] ?? ''))) {
            $only('GET');
            $run = flow_run_get((int) $segments[2]);
            $flow = $run ? flow_get((int) $run['flow_id']) : null;
            if (!$run || !$flow || !flow_visible($flow)) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego uruchomienia.');
            }
            $stmt = db()->prepare('SELECT node_id, node_type, node_label, status, port, error, started_at, finished_at, ms FROM flow_run_steps WHERE run_id = ? ORDER BY id');
            $stmt->execute([(int) $run['id']]);
            return [200, ['id' => (int) $run['id'], 'flow_id' => (int) $run['flow_id'], 'status' => $run['status'], 'error' => $run['error'], 'created_at' => $run['created_at'],
                'finished_at' => $run['finished_at'], 'steps' => $stmt->fetchAll(PDO::FETCH_ASSOC)]];
        }
        if ($what === 'reports' && !isset($segments[2])) {
            $only('GET');
            return [200, ['items' => array_values(array_map(fn ($d) => ['id' => (string) $d['id'], 'type' => $d['type'], 'name' => $d['name'], 'description' => (string) $d['description'], 'builtin' => $d['builtin'],
                'options' => report_options((string) $d['type'], $d['options'])], report_defs()))]];
        }
        if ($what === 'reports') {
            $only('GET', 'POST');
            $ref = (string) $segments[2];
            $p = ($method === 'POST' ? api_json_body() : []) + $query;
            if (!isset(report_defs()[$ref])) {
                throw new ApiError(404, 'not_found', 'Nie ma takiego raportu.');
            }
            $ctx['summary'] = 'report ' . $ref;
            try {
                $out = report_run(['report' => $ref, 'format' => $p['format'] ?? 'none'] + $p);
            } catch (RuntimeException $e) {
                throw new ApiError(422, 'invalid', $e->getMessage());
            }
            unset($out['file']['_file']);
            return [200, $out];
        }
        throw new ApiError(404, 'not_found', 'Dostępne: GET /v1/automation/flows, POST /v1/automation/flows/{id}/run, GET /v1/automation/runs/{id}, GET /v1/automation/reports, GET /v1/automation/reports/{id}.');
    });
}

<?php
declare(strict_types=1);

/*
 * Dziennik zużycia AI: jeden wiersz = jedno zapytanie do API, z modułem, zadaniem (automatyzacja i krok, incydent, raport…),
 * tokenami i kosztem. Zapis jest w ai_stream(), więc żaden moduł nie może go pominąć - także gdy odpowiedź okaże się
 * odmową albo złym JSON-em (za nią też się płaci). Korzysta z tego raport zużycia AI (reports.php).
 */

function migrate_ai_usage(PDO $pdo): void
{
    $new = !$pdo->query("SHOW TABLES LIKE 'ai_usage_log'")->fetch();
    $pdo->exec("CREATE TABLE IF NOT EXISTS ai_usage_log (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        module VARCHAR(30) NOT NULL,
        ref_id BIGINT NULL,
        label VARCHAR(190) NOT NULL DEFAULT '',
        step VARCHAR(190) NOT NULL DEFAULT '',
        run_id BIGINT NULL,
        model VARCHAR(60) NOT NULL DEFAULT '',
        input_tokens INT NOT NULL DEFAULT 0,
        output_tokens INT NOT NULL DEFAULT 0,
        cache_read_tokens INT NOT NULL DEFAULT 0,
        cache_write_tokens INT NOT NULL DEFAULT 0,
        cost_usd DECIMAL(12,6) NOT NULL DEFAULT 0,
        status VARCHAR(12) NOT NULL DEFAULT 'ok',
        ms INT NULL,
        requested_by VARCHAR(190) NULL,
        INDEX idx_ai_usage_time (created_at),
        INDEX idx_ai_usage_module (module, created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if ($new) {
        ai_usage_backfill($pdo);
    }
}

/** Moduły w raporcie; kolejność stała (od niej zależą kolory na wykresie). */
function ai_usage_modules(): array
{
    return ['automation' => t('Automatyzacja'), 'assistant' => t('Asystent AI: analiza'), 'assistant_chat' => t('Asystent AI: rozmowa'), 'incident' => t('Analiza incydentu'),
        'remediation' => t('Plan naprawczy'), 'automation_agent' => t('Agent budujący automatyzacje'), 'report' => t('Podpowiedzi w raportach')];
}

/**
 * Zapis jednego zapytania. $usage: module, ref_id, label, step, by; bez modułu w trakcie automatyzacji - bieżący krok.
 * Błąd zapisu nie może zabrać odpowiedzi, za którą już zapłacono.
 */
function ai_usage_record(array $usage, string $model, ?\Anthropic\Beta\Messages\BetaMessage $message, int $ms, string $status = 'ok'): void
{
    try {
        $flow = $GLOBALS['flow_current'] ?? null;
        $module = (string) ($usage['module'] ?? ($flow ? 'automation' : 'assistant'));
        $row = ['module' => $module, 'ref_id' => $usage['ref_id'] ?? null, 'label' => (string) ($usage['label'] ?? ''), 'step' => (string) ($usage['step'] ?? ''), 'run_id' => null];
        if ($flow) {
            $row['run_id'] = (int) $flow['run_id'];
            if ($module === 'automation') {
                $node = $flow['nodes'][$flow['node_id'] ?? 0] ?? null;
                $row = ['ref_id' => (int) $flow['flow_id'], 'label' => (string) $flow['name'], 'step' => $node ? flow_node_label($node) : ''] + $row;
            }
        }
        [$in, $out, $read, $write, $cost] = $message ? ai_usage($message, $model) : [0, 0, 0, 0, 0.0];
        if ($status === 'ok' && $message && in_array((string) ($message->stopReason ?? ''), ['refusal', 'max_tokens'], true)) {
            $status = (string) $message->stopReason;
        }
        $by = (string) ($usage['by'] ?? '') ?: (automation_is_system() ? 'Automatyzacja' : (string) (current_user()['name'] ?? ''));
        db()->prepare('INSERT INTO ai_usage_log (module, ref_id, label, step, run_id, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_usd, status, ms, requested_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([$row['module'], $row['ref_id'], mb_substr($row['label'], 0, 190), mb_substr($row['step'], 0, 190), $row['run_id'], mb_substr($model, 0, 60), $in, $out, $read, $write,
                round((float) $cost, 6), $status, $ms, $by !== '' ? mb_substr($by, 0, 190) : null]);
    } catch (Throwable $e) {
        log_event('ai', 'usage', 'AI: nie zapisano zużycia: ' . $e->getMessage(), 'warning');
    }
}

/** Zużycie sprzed dziennika: z tabel Asystenta, analiz incydentów i planów, a automatyzacje z wpisów dziennika zdarzeń. */
function ai_usage_backfill(PDO $pdo): void
{
    $cols = '(created_at, module, ref_id, label, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_usd, status, requested_by)';
    $status = "IF(%s.status = 'error', 'error', 'ok')";
    $pdo->exec("INSERT INTO ai_usage_log {$cols} SELECT r.created_at, 'assistant', r.id, '', r.model, r.input_tokens, r.output_tokens, r.cache_read_tokens, r.cache_write_tokens, r.cost_usd, "
        . sprintf($status, 'r') . ', r.requested_by FROM ai_runs r WHERE r.cost_usd > 0');
    $pdo->exec("INSERT INTO ai_usage_log {$cols} SELECT m.created_at, 'assistant_chat', m.run_id, '', COALESCE(r.model, ''), m.input_tokens, m.output_tokens, m.cache_read_tokens, m.cache_write_tokens, m.cost_usd, "
        . sprintf($status, 'm') . ", COALESCE(u.email, '') FROM ai_messages m LEFT JOIN ai_runs r ON r.id = m.run_id LEFT JOIN users u ON u.id = m.user_id WHERE m.role = 'assistant' AND m.cost_usd > 0");
    $pdo->exec("INSERT INTO ai_usage_log {$cols} SELECT a.created_at, 'incident', a.incident_id, COALESCE(i.rule_name, ''), a.model, 0, 0, 0, 0, a.cost_usd, "
        . sprintf($status, 'a') . ', a.requested_by FROM incident_ai a LEFT JOIN siem_incidents i ON i.id = a.incident_id WHERE a.cost_usd > 0');
    $pdo->exec("INSERT INTO ai_usage_log {$cols} SELECT a.created_at, 'remediation', NULL, CONCAT(a.kind, ' ', a.ref_key), COALESCE(a.model, ''), 0, 0, 0, 0, a.cost_usd, "
        . sprintf($status, 'a') . ', a.requested_by FROM remediation_ai a WHERE a.cost_usd > 0');

    // Automatyzacje: koszt był tylko w tekście dziennika; nazwę i krok dopasowujemy po czasie do kroku AI, który wtedy trwał.
    $steps = $pdo->query("SELECT s.run_id, s.node_label, s.started_at, COALESCE(s.finished_at, s.started_at) AS finished_at, r.flow_id, r.flow_name
        FROM flow_run_steps s JOIN flow_runs r ON r.id = s.run_id WHERE s.node_type LIKE 'ai.%' ORDER BY s.started_at")->fetchAll(PDO::FETCH_ASSOC);
    $insert = $pdo->prepare("INSERT INTO ai_usage_log (created_at, module, ref_id, label, step, run_id, model, input_tokens, output_tokens, cost_usd, requested_by) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)");
    $log = $pdo->query("SELECT id, DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') AS at, message FROM app_log WHERE action = 'automation_ai' ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
    $used = [];
    foreach ($log as $entry) {
        if (!preg_match('~\((\d+)/(\d+) tokenów, ([\d.]+) USD\) - (.*)$~u', (string) $entry['message'], $m)) {
            continue;
        }
        $at = strtotime((string) $entry['at']);
        $match = null;
        foreach ($steps as $i => $s) {
            if (strtotime((string) $s['started_at']) > $at) {
                break;
            }
            // Odpowiedź jest tuż przed końcem kroku, więc przy krokach równoległych wygrywa ten, który kończył się najbliżej.
            $gap = strtotime((string) $s['finished_at']) - $at;
            if ($gap >= -1 && ($match === null || $gap < $match[0]) && ($used[$i] ?? 0) < 2) {
                $match = [$gap, $i];
            }
        }
        $s = $match ? $steps[$match[1]] : null;
        if ($match) {
            $used[$match[1]] = ($used[$match[1]] ?? 0) + 1;
        }
        $insert->execute([$entry['at'], 'automation', $s ? (int) $s['flow_id'] : null, $s ? (string) $s['flow_name'] : '', $s ? (string) $s['node_label'] : '', $s ? (int) $s['run_id'] : null,
            (int) $m[1], (int) $m[2], (float) $m[3], mb_substr($m[4], 0, 190)]);
    }
}

/** Zapytania z okresu do raportu. */
function ai_usage_rows(string $from, string $to, string $module = ''): array
{
    $stmt = db()->prepare('SELECT * FROM ai_usage_log WHERE created_at >= ? AND created_at <= ?' . ($module !== '' ? ' AND module = ?' : '') . ' ORDER BY created_at');
    $stmt->execute($module !== '' ? [$from, $to, $module] : [$from, $to]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

<?php

/**
 * Sondy: maszyny stojące w sieciach, których portal nie widzi. Sonda uruchamia ten sam silnik skanów co portal
 * (app/cli/probe.php, bez bazy), a wyniki odsyła przez API - tu jest strona portalu:
 *  - scan_probes: lista sond (każda ma własny token API o zakresie "probe"),
 *  - scan_targets.probe_id: kto skanuje urządzenie (NULL = portal),
 *  - GET  /v1/probe/jobs      → urządzenia, na które przyszła pora (zlecone "Aktualizuj" albo okno harmonogramu),
 *  - POST /v1/probe/results   → zebrane dane; zapis tymi samymi funkcjami co przy skanie z portalu,
 *  - POST /v1/probe/discovery → drugi krok skanu otoczenia (ping z urządzenia i porty sprawdzone przez sondę).
 * Połączenia są wyłącznie wychodzące: sonda → portal.
 */

function migrate_probe(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS scan_probes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        token_id INT NULL,
        notes VARCHAR(255) NULL,
        version VARCHAR(40) NULL,
        hostname VARCHAR(190) NULL,
        last_seen_at DATETIME NULL,
        last_ip VARCHAR(60) NULL,
        created_at DATETIME NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if ($pdo->query("SHOW COLUMNS FROM scan_targets LIKE 'secret_on_probe'")->fetch()) {
        return;
    }
    foreach ([
        'ALTER TABLE scan_targets ADD COLUMN probe_id INT NULL',
        'ALTER TABLE scan_targets ADD COLUMN probe_started_at DATETIME NULL',
        'ALTER TABLE scan_targets ADD COLUMN secret_on_probe TINYINT(1) NOT NULL DEFAULT 0',
    ] as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // kolumna już istnieje
        }
    }
}

/** Odstęp pełnych skanów - ten sam co w harmonogramie portalu (SCAN_INTERVAL_SECONDS, domyślnie 15 minut). */
function probe_interval(): int
{
    return max(60, (int) (getenv('SCAN_INTERVAL_SECONDS') ?: 900));
}

/** Lista sond z liczbą urządzeń i stanem tokenu. */
function probe_all(): array
{
    return db()->query('SELECT p.*, t.token_prefix, t.revoked_at AS token_revoked_at,
            (SELECT COUNT(*) FROM scan_targets s WHERE s.probe_id = p.id) AS target_count
        FROM scan_probes p LEFT JOIN api_tokens t ON t.id = p.token_id ORDER BY p.name')->fetchAll();
}

/** Stan sondy: [opis, klasa znacznika]. Sonda odpytuje portal co kilkadziesiąt sekund. */
function probe_state(array $probe): array
{
    if ($probe['last_seen_at'] === null) {
        return [t('jeszcze się nie połączyła'), 'secondary'];
    }
    $age = time() - strtotime((string) $probe['last_seen_at']);
    if ($age < 180) {
        return [t('połączona'), 'success'];
    }
    return [t('brak połączenia od') . ' ' . format_duration($age), $age < 3600 ? 'warning' : 'danger'];
}

/** Tworzy sondę razem z jej tokenem. Zwraca [id sondy, token] - token widać tylko teraz. */
function probe_create(string $name, ?string $notes = null, ?string $createdBy = null): array
{
    $name = mb_substr(trim($name), 0, 100);
    if ($name === '') {
        throw new InvalidArgumentException(t('Podaj nazwę sondy (np. sieć albo lokalizacja, którą obsługuje).'));
    }
    $pdo = db();
    [$tokenId, $token] = api_token_create('Sonda: ' . $name, ['probe'], 'sonda-' . $name, null, 'token sondy – zarządzany w „Agenty skanujące”', $createdBy);
    $pdo->prepare('INSERT INTO scan_probes (name, token_id, notes, created_at) VALUES (?, ?, ?, NOW())')
        ->execute([$name, $tokenId, $notes !== null && trim($notes) !== '' ? mb_substr(trim($notes), 0, 255) : null]);
    return [(int) $pdo->lastInsertId(), $token];
}

/** Nowy token dla sondy (stary przestaje działać) - np. po przeniesieniu sondy albo wycieku. */
function probe_rotate_token(int $probeId, ?string $createdBy = null): ?string
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM scan_probes WHERE id = ?');
    $stmt->execute([$probeId]);
    $probe = $stmt->fetch();
    if (!$probe) {
        return null;
    }
    if ($probe['token_id']) {
        api_token_revoke((int) $probe['token_id']);
    }
    [$tokenId, $token] = api_token_create('Sonda: ' . $probe['name'], ['probe'], 'sonda-' . $probe['name'], null, 'token sondy – zarządzany w „Agenty skanujące”', $createdBy);
    $pdo->prepare('UPDATE scan_probes SET token_id = ? WHERE id = ?')->execute([$tokenId, $probeId]);
    return $token;
}

/** Usuwa sondę: token odwołany, a jej urządzenia zostają na liście wyłączone (portal ich nie dosięgnie). Zwraca liczbę takich urządzeń. */
function probe_delete(int $probeId): int
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM scan_probes WHERE id = ?');
    $stmt->execute([$probeId]);
    $probe = $stmt->fetch();
    if (!$probe) {
        return 0;
    }
    if ($probe['token_id']) {
        api_token_revoke((int) $probe['token_id']);
    }
    $update = $pdo->prepare("UPDATE scan_targets SET probe_id = NULL, probe_started_at = NULL, enabled = 0, scan_requested_at = NULL,
        last_status = IF(last_status = 'running', 'error', last_status),
        last_message = 'Wyłączone: sonda, która skanowała to urządzenie, została usunięta. Przypisz inną sondę albo włącz skan z portalu.' WHERE probe_id = ?");
    $update->execute([$probeId]);
    $pdo->prepare('DELETE FROM scan_probes WHERE id = ?')->execute([$probeId]);
    return $update->rowCount();
}

function probe_for_token(array $token): ?array
{
    $stmt = db()->prepare('SELECT * FROM scan_probes WHERE token_id = ?');
    $stmt->execute([(int) $token['id']]);
    return $stmt->fetch() ?: null;
}

function probe_touch(array $probe, string $version, string $hostname): void
{
    db()->prepare('UPDATE scan_probes SET last_seen_at = NOW(), last_ip = ?, version = COALESCE(NULLIF(?, ""), version), hostname = COALESCE(NULLIF(?, ""), hostname) WHERE id = ?')
        ->execute([api_client_ip(), mb_substr($version, 0, 40), mb_substr($hostname, 0, 190), (int) $probe['id']]);
}

/**
 * Urządzenia sondy, na które przyszła pora: zlecone z panelu ("Aktualizuj", "Zapisz i skanuj") albo jeszcze
 * nieskanowane w bieżącym oknie harmonogramu. Wydane zlecenie jest oznaczane jako "w toku"; jeśli sonda
 * nie odeśle wyniku w 20 minut, urządzenie wraca do kolejki.
 */
function probe_jobs(array $probe): array
{
    $pdo = db();
    $interval = probe_interval();
    $slot = time() - time() % $interval;
    $stmt = $pdo->prepare("SELECT * FROM scan_targets WHERE probe_id = ?
        AND (scan_requested_at IS NOT NULL OR (enabled = 1 AND (last_scan_at IS NULL OR UNIX_TIMESTAMP(last_scan_at) < ?)))
        AND NOT (last_status = 'running' AND probe_started_at IS NOT NULL AND probe_started_at > NOW() - INTERVAL 20 MINUTE)
        ORDER BY (scan_requested_at IS NULL), scan_requested_at, id LIMIT 25");
    $stmt->execute([(int) $probe['id'], $slot]);
    $mark = $pdo->prepare("UPDATE scan_targets SET last_status = 'running', last_message = ?, probe_started_at = NOW(), scan_requested_at = NULL WHERE id = ?");
    $jobs = [];
    foreach ($stmt->fetchAll() as $target) {
        $mark->execute(['Skan w toku (sonda „' . $probe['name'] . '”)...', (int) $target['id']]);
        $onProbe = !empty($target['secret_on_probe']);
        $jobs[] = [
            'reason' => $target['scan_requested_at'] !== null ? 'queued' : 'scheduled',
            // Sieci dodatkowe tylko, gdy pora (odstęp z ustawień), i z liczbą procesów naraz.
            'target' => array_replace(array_diff_key($target, ['secret_enc' => 1, 'notes' => 1, 'last_message' => 1, 'discover_summary' => 1]) + probe_security_fields($target),
                sweep_due($target) ? [] : ['extra_networks' => ''], ['sweep_workers_run' => sweep_effective($target)[0]]),
            'secret_on_probe' => $onProbe,
            // Hasło jedzie do sondy tylko wtedy, gdy jest trzymane w portalu; przy "hasło na sondzie" portal go nie zna.
            'secret' => $onProbe ? null : scan_decrypt($target['secret_enc']),
        ] + probe_hop_field($target);
    }
    return ['probe' => ['id' => (int) $probe['id'], 'name' => $probe['name']], 'poll_seconds' => 30, 'interval_seconds' => $interval, 'jobs' => $jobs];
}

/** Hop dla sondy: urządzenie pośredniczące z hasłem z portalu (albo null, gdy hasło trzyma sonda w pliku haseł). */
function probe_hop_field(array $target): array
{
    $hop = scan_hop_for_target($target);
    return $hop ? ['hop' => ['id' => $hop['id'], 'name' => $hop['name'], 'host' => $hop['host'], 'port' => $hop['port'], 'username' => $hop['username'], 'secret' => $hop['secret']]] : [];
}

/** Zlecenia narzędzi bezpieczeństwa dla celu skanu (sonda i agent relay wykonają je przy skanie SSH). */
function probe_security_fields(array $target): array
{
    $host = siem_agent_host_for_target($target);
    $want = $host ? scan_security_want((int) $host['id']) : '';
    if ($want === '' && (!$host || $host['security_at'] === null)) {
        return [];
    }
    return ['sec_want' => $want, 'sec_collect' => logs_syslog_config() !== null ? 1 : 0];
}

function probe_target(array $probe, mixed $targetId): array
{
    $target = scan_target_load((int) $targetId);
    if (!$target || (int) $target['probe_id'] !== (int) $probe['id']) {
        throw new ApiError(404, 'not_found', 'To urządzenie nie jest przypisane do tej sondy.');
    }
    return $target;
}

/** Linie logu z sondy: tekst, ograniczona liczba i długość. */
function probe_log_lines(mixed $lines): array
{
    $out = [];
    foreach (array_slice(is_array($lines) ? $lines : [], 0, 5000) as $line) {
        if (is_scalar($line)) {
            $out[] = mb_substr((string) $line, 0, 4000);
        }
    }
    return $out;
}

/**
 * Wynik skanu z sondy: zapis tymi samymi funkcjami, których używa skan z portalu, i zamknięcie przebiegu.
 * W odpowiedzi - jeśli urządzenie służy do skanu otoczenia - plan drugiego kroku (kogo pingować, gdzie sprawdzić porty).
 */
function probe_store_result(array $probe, array $body): array
{
    @set_time_limit(900);
    $pdo = db();
    $target = probe_target($probe, $body['target_id'] ?? 0);
    $id = (int) $target['id'];
    $status = in_array($body['status'] ?? '', ['ok', 'warning', 'error'], true) ? (string) $body['status'] : 'error';
    $duration = max(0, min(3600000, (int) ($body['duration_ms'] ?? 0)));

    $pdo->prepare('INSERT INTO scan_runs (scan_target_id, started_at, status) VALUES (?, NOW() - INTERVAL ? SECOND, "running")')->execute([$id, (int) round($duration / 1000)]);
    $runId = (int) $pdo->lastInsertId();
    $ctx = ['target' => $target, 'secret' => '', 'log' => probe_log_lines($body['log'] ?? []), 'warnings' => probe_log_lines($body['warnings'] ?? [])];
    $result = ['status' => 'error', 'message' => '', 'summary' => [], 'linked_type' => null, 'linked_id' => null];
    $plan = null;
    try {
        if ($status === 'error') {
            throw new RuntimeException(is_scalar($body['message'] ?? null) && trim((string) $body['message']) !== '' ? mb_substr((string) $body['message'], 0, 2000) : 'Sonda zgłosiła błąd skanu.');
        }
        $collected = $body['collected'] ?? null;
        if (!is_array($collected) || !$collected) {
            throw new RuntimeException('Sonda nie przysłała danych skanu.');
        }
        $messages = [];
        $neighbors = null;
        foreach ($collected as $item) {
            $kind = is_array($item) ? (string) ($item['kind'] ?? '') : '';
            if ($kind === 'host' && is_array($item['payload'] ?? null)) {
                $payload = $item['payload'];
                $payload['token'] = 'scan-target-' . $id;
                $out = scan_import_host_payload($ctx, $payload);
            } elseif ($kind === 'network_device' && is_array($item['dev'] ?? null)) {
                $out = import_network_device_scan($ctx, $item['dev']);
            } elseif ($kind === 'neighbors') {
                // Agent relay wykonał plan skanu otoczenia z poprzedniego skanu - zapis po danych urządzenia (niżej).
                $neighbors = $item;
                continue;
            } elseif ($kind === 'netsweep') {
                // Sieci dodatkowe przeszukane z urządzenia (po danych urządzenia, więc portal zna już jego element).
                try {
                    $sweepCtx = $ctx;
                    $sweepCtx['target']['linked_type'] = $result['linked_type'] ?? ($target['linked_type'] ?? null);
                    $sweepCtx['target']['linked_id'] = $result['linked_id'] ?? ($target['linked_id'] ?? null);
                    $sweep = discovery_sweep_store($sweepCtx, $item);
                    $ctx['log'] = $sweepCtx['log'];
                    if ($sweep) {
                        $messages[] = (string) $sweep['message'];
                        $result['summary']['extra_networks'] = $sweep['summary'];
                    }
                } catch (Throwable $e) {
                    $ctx['warnings'][] = 'Sieci dodatkowe: ' . mb_substr($e->getMessage(), 0, 200);
                }
                continue;
            } elseif ($kind === 'security' && is_string($item['body'] ?? null)) {
                // Raport narzędzi bezpieczeństwa z hosta (po danych hosta, więc portal zna już jego agenta).
                try {
                    siem_tools_ingest($item['body']);
                    scan_log($ctx, 'Portal: zapisano raport narzędzi bezpieczeństwa.');
                } catch (Throwable $e) {
                    $ctx['warnings'][] = 'Narzędzia bezpieczeństwa: ' . $e->getMessage();
                }
                continue;
            } else {
                throw new RuntimeException('Nieznany rodzaj danych z sondy.');
            }
            if (trim((string) ($out['message'] ?? '')) !== '') {
                $messages[] = trim((string) $out['message']);
            }
            foreach ((array) ($out['summary'] ?? []) as $key => $value) {
                $result['summary'][$key] = is_numeric($value) && is_numeric($result['summary'][$key] ?? 0) ? ($result['summary'][$key] ?? 0) + $value : $value;
            }
            $result['linked_type'] ??= $out['linked_type'] ?? null;
            $result['linked_id'] ??= $out['linked_id'] ?? null;
        }
        scan_log($ctx, 'Portal: zapisano dane zebrane przez sondę „' . $probe['name'] . '”.');
        $byRelay = !empty($probe['relay_agent_id']);

        if (!empty($target['discover_enabled'])) {
            $withLink = ['linked_type' => $result['linked_type'] ?? ($target['linked_type'] ?? null), 'linked_id' => $result['linked_id'] ?? ($target['linked_id'] ?? null)] + $target;
            // Agent relay: pingi z urządzenia i porty sprawdzone przez agenta według planu z poprzedniego skanu.
            if ($neighbors !== null) {
                try {
                    [$pings, $ports] = probe_clean_discovery($neighbors);
                    $neighborCtx = ['target' => $withLink] + $ctx;
                    $done = discovery_run_for_target($neighborCtx, ['pings' => $pings, 'ports' => $ports, 'label' => (string) $probe['name']]);
                    $ctx['log'] = $neighborCtx['log'];
                    if ($done) {
                        $messages[] = (string) $done['message'];
                        $result['summary']['discovery'] = $done['summary'];
                    }
                } catch (Throwable $e) {
                    scan_log($ctx, 'Skan otoczenia przerwany: ' . mb_substr($e->getMessage(), 0, 200));
                }
            }
            try {
                $plan = discovery_plan($withLink);
                scan_log($ctx, !$plan ? 'Skan otoczenia: urządzenie nie zgłasza żadnych sąsiadów do sprawdzenia.'
                    : ($byRelay ? 'Skan otoczenia: agent relay sprawdzi ' . count($plan['ips']) . ' hostów przy kolejnym skanie.'
                    : 'Skan otoczenia: sonda dostała ' . count($plan['ips']) . ' hostów do sprawdzenia.'));
            } catch (Throwable $e) {
                scan_log($ctx, 'Skan otoczenia pominięty: ' . mb_substr($e->getMessage(), 0, 200));
            }
        }
        // Agent relay nie odbiera odpowiedzi na wynik (wysyła z kolejki) - plan dostanie z listą urządzeń.
        if ($byRelay) {
            $pdo->prepare('UPDATE scan_targets SET discovery_plan = ? WHERE id = ?')
                ->execute([$plan ? json_encode($plan, JSON_UNESCAPED_UNICODE) : null, $id]);
        }
        $result['message'] = implode(' ', $messages);
        scan_apply_assign($pdo, $ctx, $target, $result);
        $result['status'] = $ctx['warnings'] ? 'warning' : 'ok';
        if ($ctx['warnings']) {
            $result['message'] .= ' Uwagi: ' . implode(' ', array_unique($ctx['warnings']));
        }
    } catch (Throwable $e) {
        $result['status'] = 'error';
        $result['message'] = $e->getMessage();
        scan_log($ctx, 'BŁĄD: ' . $e->getMessage());
        $plan = null;
    }
    scan_log($ctx, 'Koniec: ' . $result['status'] . ' w ' . round($duration / 1000, 1) . ' s (sonda „' . $probe['name'] . '”)');
    scan_finish_run($pdo, $target, $runId, $ctx, $result, $duration);
    $pdo->prepare('UPDATE scan_targets SET probe_started_at = NULL WHERE id = ?')->execute([$id]);

    return ['status' => $result['status'], 'message' => $result['message'], 'run_id' => $runId, 'discovery' => $plan];
}

/** Wyniki drugiego kroku skanu otoczenia od sondy albo agenta relay: [pingi (null = ping nieobsługiwany), porty]. */
function probe_clean_discovery(array $body): array
{
    $pings = null;
    if (is_array($body['pings'] ?? null)) {
        $pings = [];
        foreach ($body['pings'] as $ip => $ping) {
            if (is_array($ping) && filter_var((string) $ip, FILTER_VALIDATE_IP)) {
                $pings[(string) $ip] = ['ok' => !empty($ping['ok']), 'ttl' => isset($ping['ttl']) && is_numeric($ping['ttl']) ? (int) $ping['ttl'] : null, 'rtt' => isset($ping['rtt']) && is_numeric($ping['rtt']) ? (float) $ping['rtt'] : null];
            }
        }
    }
    $ports = [];
    foreach (is_array($body['ports'] ?? null) ? $body['ports'] : [] as $ip => $open) {
        if (is_array($open) && filter_var((string) $ip, FILTER_VALIDATE_IP)) {
            $ports[(string) $ip] = $open;
        }
    }
    return [$pings, $ports];
}

/** Drugi krok skanu otoczenia: sonda odsyła wyniki pingów i portów, portal zapisuje je jak własne. */
function probe_store_discovery(array $probe, array $body): array
{
    $pdo = db();
    $target = probe_target($probe, $body['target_id'] ?? 0);
    $id = (int) $target['id'];
    $ctx = ['target' => $target, 'secret' => '', 'log' => probe_log_lines($body['log'] ?? []), 'warnings' => []];
    [$pings, $ports] = probe_clean_discovery($body);
    $message = '';
    $summary = null;
    try {
        $done = discovery_run_for_target($ctx, ['pings' => $pings, 'ports' => $ports, 'label' => (string) $probe['name']]);
        if ($done) {
            $message = (string) $done['message'];
            $summary = $done['summary'];
        }
    } catch (Throwable $e) {
        scan_log($ctx, 'Skan otoczenia przerwany: ' . $e->getMessage());
    }

    // Dopisanie do przebiegu skanu, którego ten krok jest dalszym ciągiem.
    $run = $pdo->prepare('SELECT id, summary_json FROM scan_runs WHERE scan_target_id = ? ORDER BY id DESC LIMIT 1');
    $run->execute([$id]);
    $run = $run->fetch();
    if ($run) {
        $runSummary = json_decode((string) $run['summary_json'], true) ?: [];
        if ($summary !== null) {
            $runSummary['discovery'] = $summary;
        }
        $pdo->prepare('UPDATE scan_runs SET message = TRIM(CONCAT(COALESCE(message, ""), " ", ?)), summary_json = ?, log_text = CONCAT(COALESCE(log_text, ""), "\n", ?) WHERE id = ?')
            ->execute([$message, json_encode($runSummary, JSON_UNESCAPED_UNICODE), implode("\n", $ctx['log']), (int) $run['id']]);
    }
    if ($message !== '') {
        $pdo->prepare('UPDATE scan_targets SET last_message = LEFT(TRIM(CONCAT(COALESCE(last_message, ""), " ", ?)), 2000) WHERE id = ?')->execute([$message, $id]);
    }
    return ['message' => $message];
}

/** Obsługa ścieżek /v1/probe/... (token o zakresie "probe", przypisany do sondy). */
function probe_api_route(string $method, array $segments, array $query, array &$ctx): array
{
    $ctx['token'] = api_authenticate('probe');
    $probe = probe_for_token($ctx['token']);
    if (!$probe) {
        throw new ApiError(403, 'no_probe', 'Ten token nie należy do żadnej sondy. Sondy dodaje się w „Agenty skanujące”.');
    }
    $what = $segments[1] ?? '';
    if ($what === 'jobs' && $method === 'GET') {
        probe_touch($probe, is_scalar($query['version'] ?? null) ? (string) $query['version'] : '', is_scalar($query['hostname'] ?? null) ? (string) $query['hostname'] : '');
        $jobs = probe_jobs($probe);
        if ($jobs['jobs']) {
            $ctx['summary'] = 'sonda „' . $probe['name'] . '”: wydano zleceń ' . count($jobs['jobs']);
        } else {
            $ctx['skip_log'] = true;     // puste odpytania (co 30 s) nie zaśmiecają dziennika
        }
        return [200, $jobs];
    }
    if ($what === 'results' && $method === 'POST') {
        $out = probe_store_result($probe, api_json_body());
        $ctx['summary'] = 'sonda „' . $probe['name'] . '”: wynik skanu (' . $out['status'] . ')';
        return [200, $out];
    }
    if ($what === 'discovery' && $method === 'POST') {
        $out = probe_store_discovery($probe, api_json_body());
        $ctx['summary'] = 'sonda „' . $probe['name'] . '”: skan otoczenia';
        return [200, $out];
    }
    throw new ApiError(404, 'not_found', 'Dostępne: GET /v1/probe/jobs, POST /v1/probe/results, POST /v1/probe/discovery.');
}

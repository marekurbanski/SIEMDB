<?php

/**
 * Historia dostępności: przy każdym sprawdzeniu (skan co 15 min, "Aktualizuj", zgłoszenie agenta, ping z otoczenia)
 * zapisywane jest, czy element wtedy "żył". Z tego powstaje pasek w komórce "Stan" na listach
 * oraz oś czasu z listą przerw w szczegółach elementu.
 *
 * Zapis nie trzyma każdej próbki osobno, tylko okresy: kolejne sprawdzenia z tym samym wynikiem wydłużają
 * bieżący okres (started_at → last_at, licznik checks). Zmiana wyniku albo dłuższa cisza zaczyna nowy okres,
 * więc przerwa w sprawdzaniu jest widoczna jako "brak danych", a nie doklejana do sąsiedniego stanu.
 *
 * Porządkowanie starej historii (okres przechowywania) należy do modułu "Ustawienia" - tutaj nic nie jest kasowane.
 * Tabela: availability_spans; czas ostatniego sprawdzenia w okresie: last_at (początek okresu: started_at).
 *
 * Kontrakt używany przez listy (app/pages/entity.php):
 *  - availability_tracked($type): czy dla tego typu jest prowadzona historia,
 *  - availability_preload($type, $ids): wczytanie danych dla wielu wierszy jednym zapytaniem,
 *  - render_availability_cell($type, $id): stan bieżący + mały wykres do komórki "Stan",
 *  - availability_state_text($type, $id): sam tekst (do eksportu i filtrów).
 */

/* ---------- Schemat i uzupełnienie wstecz ---------- */

function migrate_availability(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS availability_spans (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        state VARCHAR(12) NOT NULL,
        detail VARCHAR(255) NULL,
        source VARCHAR(40) NULL,
        started_at DATETIME NOT NULL,
        last_at DATETIME NOT NULL,
        checks INT NOT NULL DEFAULT 1,
        INDEX idx_availability_entity (entity_type, entity_id, last_at),
        INDEX idx_availability_last (last_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    try {
        $stmt = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
        $stmt->execute(['availability_backfill_v1']);
        if ($stmt->rowCount() === 1) {
            availability_backfill($pdo);
        }
    } catch (Throwable $e) {
        // brak tabeli stanu albo danych źródłowych - historia zacznie się od najbliższego skanu
    }
}

/**
 * Jednorazowo: historia sprzed wprowadzenia tej funkcji, odtworzona z tego, co już jest w bazie -
 * próbki zużycia (była próbka = element wtedy odpowiadał) i zachowane przebiegi skanów.
 */
function availability_backfill(PDO $pdo): void
{
    $events = [];   // [czas, typ, id, stan, opis, źródło]
    $add = function (string $at, string $type, int $id, string $state, ?string $detail, string $source) use (&$events) {
        if ($id > 0 && $at !== '') {
            $events[] = [$at, $type, $id, $state, $detail, $source];
        }
    };

    $physicalOf = [];
    foreach ($pdo->query('SELECT id, physical_server_id FROM hypervisors WHERE physical_server_id IS NOT NULL')->fetchAll() as $row) {
        $physicalOf[(int) $row['id']] = (int) $row['physical_server_id'];
    }
    $vmPower = [];
    foreach ($pdo->query('SELECT id, power_state FROM virtual_machines')->fetchAll() as $row) {
        $vmPower[(int) $row['id']] = strtolower((string) $row['power_state']);
    }

    // Wirtualizatory, urządzenia sieciowe i serwery: próbka zużycia w danej chwili = urządzenie wtedy odpowiadało.
    $simple = ['hypervisor' => 'hypervisors', 'network_device' => 'network_devices', 'physical_server' => 'physical_servers'];
    foreach ($pdo->query("SELECT DISTINCT entity_type, entity_id, sampled_at FROM metric_samples WHERE entity_type IN ('hypervisor', 'network_device', 'physical_server')")->fetchAll() as $row) {
        $type = $simple[$row['entity_type']];
        $add((string) $row['sampled_at'], $type, (int) $row['entity_id'], 'up', null, 'historia metryk');
        if ($type === 'hypervisors' && isset($physicalOf[(int) $row['entity_id']])) {
            $add((string) $row['sampled_at'], 'physical_servers', $physicalOf[(int) $row['entity_id']], 'up', 'wirtualizator odpowiada', 'historia metryk');
        }
    }

    // VM: wirtualizator zapisuje próbki także dla wyłączonych maszyn, więc o pracy świadczy pamięć zajęta na hoście.
    $vmRows = $pdo->query("SELECT entity_id, sampled_at, MAX(IF(metric = 'mem_host_mb', value, NULL)) AS mem_host, MAX(IF(metric = 'cpu_mhz', value, NULL)) AS cpu_mhz, MAX(IF(metric = 'mem_guest_mb', value, NULL)) AS mem_guest FROM metric_samples WHERE entity_type = 'virtual_machine' GROUP BY entity_id, sampled_at")->fetchAll();
    foreach ($vmRows as $row) {
        $vmId = (int) $row['entity_id'];
        $running = (float) $row['mem_host'] > 0 || (float) $row['cpu_mhz'] > 0;
        if ($row['mem_host'] === null && $row['cpu_mhz'] === null) {
            $running = true;   // próbka od agenta wewnątrz maszyny - skoro raportował, to działała
        }
        if ($running) {
            $add((string) $row['sampled_at'], 'virtual_machines', $vmId, 'up', null, 'historia metryk');
        } elseif (in_array($vmPower[$vmId] ?? '', ['suspended', 'paused'], true)) {
            $add((string) $row['sampled_at'], 'virtual_machines', $vmId, 'paused', 'wstrzymana', 'historia metryk');
        } else {
            $add((string) $row['sampled_at'], 'virtual_machines', $vmId, 'down', 'wyłączona', 'historia metryk');
        }
    }

    // Zachowane przebiegi skanów: stan samego dostępu skanującego i (dla błędów) powiązanego elementu.
    $runs = $pdo->query('SELECT r.scan_target_id, r.finished_at, r.started_at, r.status, r.message, t.linked_type, t.linked_id FROM scan_runs r JOIN scan_targets t ON t.id = r.scan_target_id WHERE r.status IN ("ok", "warning", "error")')->fetchAll();
    foreach ($runs as $run) {
        $at = (string) ($run['finished_at'] ?: $run['started_at']);
        $ok = $run['status'] !== 'error';
        $add($at, 'scan_targets', (int) $run['scan_target_id'], $ok ? 'up' : 'down', $ok ? ($run['status'] === 'warning' ? 'skan z uwagami' : null) : mb_substr((string) $run['message'], 0, 250), 'skan');
        $class = availability_classify_scan((string) $run['status'], (string) $run['message']);
        if ($class && $run['linked_type'] && $run['linked_id'] && availability_tracked((string) $run['linked_type'])) {
            $add($at, (string) $run['linked_type'], (int) $run['linked_id'], $class[0], $class[1], 'skan');
            if ($run['linked_type'] === 'hypervisors' && isset($physicalOf[(int) $run['linked_id']])) {
                $add($at, 'physical_servers', $physicalOf[(int) $run['linked_id']], $class[0], $class[1], 'skan');
            }
        }
    }

    usort($events, fn ($a, $b) => strcmp($a[0], $b[0]));
    foreach ($events as [$at, $type, $id, $state, $detail, $source]) {
        availability_record($pdo, $type, $id, $state, $source, $detail, $at);
    }
}

/* ---------- Ustawienia ---------- */

/** Odstęp między skanami harmonogramu (sekundy) - od niego zależy, jak długo "obowiązuje" jedno sprawdzenie. */
function availability_interval(): int
{
    // Odstęp pełnego przebiegu z Ustawień (zmienna środowiska to tylko wartość zapasowa, gdy ustawień nie da się odczytać).
    try {
        if (function_exists('scan_full_interval_minutes')) {
            return max(300, min(86400, scan_full_interval_minutes() * 60));
        }
    } catch (Throwable) {
    }
    $env = (int) (getenv('SCAN_INTERVAL_SECONDS') ?: 900);
    return max(300, min(86400, $env ?: 900));
}

/** Dłuższa cisza między sprawdzeniami zaczyna nowy okres (pomiędzy: brak danych). */
function availability_gap_seconds(): int
{
    return availability_interval() * 2 + 600;
}

/** Tyle czasu po ostatnim sprawdzeniu wynik jest jeszcze rysowany jako obowiązujący. */
function availability_fill_seconds(): int
{
    return availability_interval() + 300;
}

/** Po takim czasie bez sprawdzenia bieżący stan uznajemy za nieznany. */
function availability_stale_seconds(): int
{
    return max(3600, availability_interval() * 3);
}

function availability_tracked(string $type): bool
{
    return in_array($type, ['virtual_machines', 'hypervisors', 'physical_servers', 'network_devices', 'network_device_interfaces'], true);
}

function availability_ranges(): array
{
    return ['24h' => ['24 h', 86400, t('ostatnie 24 godziny')], '7d' => [t('7 dni'), 7 * 86400, t('ostatnie 7 dni')], '30d' => [t('30 dni'), 30 * 86400, t('ostatnie 30 dni')]];
}

function availability_states(): array
{
    // [etykieta ogólna, ikona, klasa]
    return [
        'up' => [t('działa'), 'fas fa-check-circle', 'up'],
        'down' => [t('nie odpowiada'), 'fas fa-times-circle', 'down'],
        'paused' => [t('wstrzymana'), 'fas fa-pause-circle', 'paused'],
        'none' => [t('brak danych'), 'far fa-question-circle', 'none'],
    ];
}

/** Etykieta stanu dopasowana do rodzaju elementu (VM "wyłączona", port "brak łącza", dostęp "skan nieudany"). */
function availability_state_label(string $type, string $state, ?string $detail = null): string
{
    $detail = trim((string) $detail);
    if ($state === 'down' && in_array($detail, ['wyłączona', 'brak łącza'], true)) {
        return td($detail);
    }
    $perType = [
        'scan_targets' => ['up' => t('skan udany'), 'down' => t('skan nieudany')],
        'network_device_interfaces' => ['up' => t('łącze aktywne'), 'down' => t('brak łącza')],
        'discovered_hosts' => ['up' => t('odpowiada'), 'down' => t('brak odpowiedzi')],
        'virtual_machines' => ['up' => t('włączona')],
    ];
    return $perType[$type][$state] ?? (availability_states()[$state][0] ?? $state);
}

/* ---------- Zapis ---------- */

function availability_normalize_state(string|bool $state): ?string
{
    if (is_bool($state)) {
        return $state ? 'up' : 'down';
    }
    $state = strtolower(trim($state));
    return in_array($state, ['up', 'down', 'paused'], true) ? $state : null;
}

/**
 * Jedno sprawdzenie jednego elementu. $state: true/'up', false/'down', 'paused'.
 * $detail - krótki powód / opis (np. "wyłączona", treść błędu połączenia); $at - czas sprawdzenia (domyślnie teraz).
 */
function availability_record(PDO $pdo, string $type, int $id, string|bool $state, string $source, ?string $detail = null, ?string $at = null): void
{
    availability_record_many($pdo, $type, [$id => [$state, $detail]], $source, $at);
}

/**
 * Wiele elementów jednego typu naraz: [id => stan] albo [id => [stan, opis]].
 * Jedno zapytanie o ostatnie okresy, potem wydłużenie okresu albo otwarcie nowego.
 */
function availability_record_many(PDO $pdo, string $type, array $states, string $source, ?string $at = null): int
{
    $clean = [];
    foreach ($states as $id => $value) {
        [$state, $detail] = is_array($value) ? [$value[0] ?? null, $value[1] ?? null] : [$value, null];
        $state = $state === null ? null : availability_normalize_state($state);
        if ((int) $id > 0 && $state !== null) {
            $detail = trim((string) $detail);
            $clean[(int) $id] = [$state, $detail !== '' ? mb_substr($detail, 0, 250) : null];
        }
    }
    if (!$clean) {
        return 0;
    }
    $at = $at ?: (string) $pdo->query('SELECT NOW()')->fetchColumn();
    $atTs = strtotime($at);
    if ($atTs === false) {
        return 0;
    }
    $gap = availability_gap_seconds();
    $source = mb_substr($source, 0, 40);

    $last = [];
    foreach (array_chunk(array_keys($clean), 400) as $chunk) {
        $marks = implode(',', array_fill(0, count($chunk), '?'));
        $stmt = $pdo->prepare("SELECT s.id, s.entity_id, s.state, s.detail, s.last_at FROM availability_spans s JOIN (SELECT MAX(id) AS max_id FROM availability_spans WHERE entity_type = ? AND entity_id IN ({$marks}) GROUP BY entity_id) x ON x.max_id = s.id");
        $stmt->execute(array_merge([$type], $chunk));
        foreach ($stmt->fetchAll() as $row) {
            $last[(int) $row['entity_id']] = $row;
        }
    }

    $extend = $pdo->prepare('UPDATE availability_spans SET last_at = ?, checks = checks + 1, detail = COALESCE(?, detail), source = ? WHERE id = ?');
    $insert = $pdo->prepare('INSERT INTO availability_spans (entity_type, entity_id, state, detail, source, started_at, last_at, checks) VALUES (?, ?, ?, ?, ?, ?, ?, 1)');
    $written = 0;
    foreach ($clean as $id => [$state, $detail]) {
        $prev = $last[$id] ?? null;
        $prevTs = $prev ? strtotime((string) $prev['last_at']) : false;
        if ($prev && $prevTs !== false && $atTs <= $prevTs) {
            continue;   // sprawdzenie starsze niż już zapisane (np. drugie źródło w tym samym skanie) - historia się nie cofa
        }
        if ($prev && $prev['state'] === $state && $prevTs !== false && $atTs - $prevTs <= $gap) {
            $extend->execute([$at, $detail, $source, (int) $prev['id']]);
        } else {
            $insert->execute([$type, $id, $state, $detail, $source, $at, $at]);
        }
        $written++;
    }

    unset($GLOBALS['sysmon_availability']);
    return $written;
}

/**
 * Wynik skanu → stan urządzenia. Zwraca [stan, opis] albo null, gdy z błędu nie da się wywnioskować, czy host żyje
 * (np. problem po stronie portalu: brak klucza szyfrującego, nieobsługiwane połączenie).
 */
function availability_classify_scan(string $status, string $message): ?array
{
    if ($status === 'ok' || $status === 'warning') {
        return ['up', null];
    }
    if ($status !== 'error') {
        return null;
    }
    $short = mb_substr(trim(preg_replace('/\s+/', ' ', $message)), 0, 200);
    $has = fn (array $needles) => (bool) array_filter($needles, fn ($n) => stripos($message, $n) !== false);

    // Odpowiada, ale nie wpuszcza: host żyje, zepsuty jest tylko dostęp.
    if ($has(['Błędny login lub hasło', 'Permission denied', 'odrzuciło logowanie', 'odrzucił logowanie', 'Problem z kluczem hosta', 'Too many authentication', 'sprawdź uprawnienia konta'])) {
        return ['up', 'odpowiada, logowanie nieudane'];
    }
    // Brak połączenia: host (albo droga do niego) nie odpowiada.
    if ($has(['timed out', 'Timeout', 'No route to host', 'Connection refused', 'Brak połączenia', 'Could not resolve', 'Network is unreachable', 'Host is down', 'Connection reset', 'Connection closed', 'kex_exchange_identification', 'Błąd połączenia SSH'])) {
        return ['down', $short];
    }
    // Problem po stronie portalu - o urządzeniu nic nie wiadomo.
    if ($has(['odszyfrować', 'klucz szyfrujący', 'zapisanego hasła', 'zapisane hasło', 'nie jest obsługiwane', 'sshpass', 'sysmon-agent.sh', 'Nie znaleziono urządzenia', 'Nie mogę utworzyć katalogu'])) {
        return null;
    }
    // Pozostałe błędy pojawiają się już po nawiązaniu połączenia (zły wynik komendy, błąd API, błąd importu).
    return ['up', 'odpowiada, skan zakończony błędem'];
}

/** Zaczep po każdym skanie: stan dostępu skanującego, powiązanego elementu i serwera pod wirtualizatorem. */
function availability_after_scan(PDO $pdo, array $target, array $result): void
{
    $status = (string) ($result['status'] ?? '');
    $message = (string) ($result['message'] ?? '');
    $targetId = (int) ($target['id'] ?? 0);
    if ($targetId <= 0 || !in_array($status, ['ok', 'warning', 'error'], true)) {
        return;
    }
    $at = (string) $pdo->query('SELECT NOW()')->fetchColumn();

    availability_record($pdo, 'scan_targets', $targetId, $status !== 'error', 'skan', $status === 'error' ? $message : ($status === 'warning' ? 'skan z uwagami' : null), $at);

    $class = availability_classify_scan($status, $message);
    $linkedType = (string) (($result['linked_type'] ?? null) ?: ($target['linked_type'] ?? ''));
    $linkedId = (int) (($result['linked_id'] ?? null) ?: ($target['linked_id'] ?? 0));
    if (!$class || $linkedId <= 0 || !availability_tracked($linkedType)) {
        return;
    }
    $source = 'skan: ' . mb_substr((string) ($target['name'] ?? ''), 0, 30);
    availability_record($pdo, $linkedType, $linkedId, $class[0], $source, $class[1], $at);

    if ($linkedType === 'hypervisors') {
        $stmt = $pdo->prepare('SELECT physical_server_id FROM hypervisors WHERE id = ?');
        $stmt->execute([$linkedId]);
        $physicalId = (int) $stmt->fetchColumn();
        if ($physicalId > 0) {
            availability_record($pdo, 'physical_servers', $physicalId, $class[0], $source, $class[1] ?? 'wirtualizator odpowiada', $at);
        }
    }
}

/** Stany zasilania VM z inwentarza wirtualizatora: [vmId => power_state]. */
function availability_record_vm_states(PDO $pdo, array $powerStates, ?string $at = null, string $source = 'wirtualizator'): int
{
    $states = [];
    foreach ($powerStates as $vmId => $power) {
        $power = strtolower(trim((string) $power));
        if (in_array($power, ['poweredon', 'running'], true)) {
            $states[(int) $vmId] = ['up', null];
        } elseif (in_array($power, ['poweredoff', 'stopped'], true)) {
            $states[(int) $vmId] = ['down', 'wyłączona'];
        } elseif (in_array($power, ['suspended', 'paused'], true)) {
            $states[(int) $vmId] = ['paused', 'wstrzymana'];
        }
    }
    return availability_record_many($pdo, 'virtual_machines', $states, $source, $at);
}

/** Stany łącza interfejsów urządzenia sieciowego: [interfaceId => status ze skanu]. Wyłączone administracyjnie są pomijane. */
function availability_record_interface_states(PDO $pdo, array $statuses, ?string $at = null): int
{
    $states = [];
    foreach ($statuses as $ifaceId => $status) {
        $status = strtolower(trim((string) $status));
        if (in_array($status, ['up', 'connected', 'running'], true)) {
            $states[(int) $ifaceId] = ['up', null];
        } elseif (in_array($status, ['down', 'notconnect', 'notconnected', 'no link', 'lower layer down'], true)) {
            $states[(int) $ifaceId] = ['down', 'brak łącza'];
        }
    }
    return availability_record_many($pdo, 'network_device_interfaces', $states, 'skan urządzenia', $at);
}

/**
 * Ping z otoczenia: historia wykrytego hosta, a dla powiązanego elementu bez własnego źródła (serwer / urządzenie /
 * wirtualizator bez dostępu skanującego) także jego historia. Brak odpowiedzi liczy się elementowi dopiero wtedy,
 * gdy wcześniej odpowiadał - zapora blokująca ping nie robi z urządzenia "martwego".
 */
function availability_record_pings(PDO $pdo, array $pings, ?string $at = null): void
{
    // $pings: [hostId => ['ok' => bool, 'entity_type' => ?string, 'entity_id' => ?int]]
    if (!$pings) {
        return;
    }
    $hostStates = [];
    $byType = [];
    foreach ($pings as $hostId => $ping) {
        $hostStates[(int) $hostId] = [!empty($ping['ok']) ? 'up' : 'down', !empty($ping['ok']) ? null : 'brak odpowiedzi na ping'];
        $type = (string) ($ping['entity_type'] ?? '');
        $id = (int) ($ping['entity_id'] ?? 0);
        if ($id > 0 && in_array($type, ['physical_servers', 'network_devices', 'hypervisors'], true)) {
            $byType[$type][$id] = !empty($ping['ok']) || !empty($byType[$type][$id]);
        }
    }
    availability_record_many($pdo, 'discovered_hosts', $hostStates, 'ping z otoczenia', $at);

    foreach ($byType as $type => $items) {
        $ids = array_keys($items);
        $marks = implode(',', array_fill(0, count($ids), '?'));
        // Element z własnym dostępem skanującym ma lepsze źródło niż ping.
        $stmt = $pdo->prepare("SELECT DISTINCT linked_id FROM scan_targets WHERE enabled = 1 AND linked_type = ? AND linked_id IN ({$marks})");
        $stmt->execute(array_merge([$type], $ids));
        $scanned = array_flip(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
        if ($type === 'physical_servers') {
            $stmt = $pdo->prepare("SELECT DISTINCT h.physical_server_id FROM hypervisors h JOIN scan_targets t ON t.linked_type = 'hypervisors' AND t.linked_id = h.id AND t.enabled = 1 WHERE h.physical_server_id IN ({$marks})");
            $stmt->execute($ids);
            $scanned += array_flip(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
        }
        $stmt = $pdo->prepare("SELECT DISTINCT entity_id FROM availability_spans WHERE entity_type = ? AND state = 'up' AND entity_id IN ({$marks})");
        $stmt->execute(array_merge([$type], $ids));
        $everUp = array_flip(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));

        $states = [];
        foreach ($items as $id => $ok) {
            if (isset($scanned[$id])) {
                continue;
            }
            if ($ok) {
                $states[$id] = ['up', 'odpowiada na ping'];
            } elseif (isset($everUp[$id])) {
                $states[$id] = ['down', 'brak odpowiedzi na ping'];
            }
        }
        availability_record_many($pdo, $type, $states, 'ping z otoczenia', $at);
    }
}

/* ---------- Odczyt ---------- */

/** Okresy z okna [od, teraz] dla wielu elementów: [id => [okres, ...]] w kolejności czasu. */
function availability_load(string $type, array $ids, int $fromTs): array
{
    $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
    $out = array_fill_keys($ids, []);
    if (!$ids) {
        return $out;
    }
    $from = date('Y-m-d H:i:s', $fromTs - availability_fill_seconds());
    foreach (array_chunk($ids, 500) as $chunk) {
        $marks = implode(',', array_fill(0, count($chunk), '?'));
        $stmt = db()->prepare("SELECT id, entity_id, state, detail, source, started_at, last_at, checks FROM availability_spans WHERE entity_type = ? AND entity_id IN ({$marks}) AND last_at >= ? ORDER BY entity_id, started_at, id");
        $stmt->execute(array_merge([$type], $chunk, [$from]));
        foreach ($stmt->fetchAll() as $row) {
            $row['from_ts'] = (int) strtotime((string) $row['started_at']);
            $row['to_ts'] = (int) strtotime((string) $row['last_at']);
            $out[(int) $row['entity_id']][] = $row;
        }
    }
    return $out;
}

/** Wczytuje ostatnie 24 h dla całej listy (jedno zapytanie + stany zasilania VM). */
function availability_preload(string $type, array $ids): void
{
    $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
    $missing = array_values(array_filter($ids, fn ($id) => !isset($GLOBALS['sysmon_availability'][$type][$id])));
    if (!$missing) {
        return;
    }
    foreach (availability_load($type, $missing, time() - 86400) as $id => $spans) {
        $GLOBALS['sysmon_availability'][$type][$id] = $spans;
    }
    if ($type === 'virtual_machines') {
        foreach (array_chunk($missing, 500) as $chunk) {
            $marks = implode(',', array_fill(0, count($chunk), '?'));
            $stmt = db()->prepare("SELECT id, power_state FROM virtual_machines WHERE id IN ({$marks})");
            $stmt->execute($chunk);
            foreach ($stmt->fetchAll() as $row) {
                $GLOBALS['sysmon_availability_power'][(int) $row['id']] = (string) $row['power_state'];
            }
        }
    }
}

function availability_spans_24h(string $type, int $id): array
{
    availability_preload($type, [$id]);
    return $GLOBALS['sysmon_availability'][$type][$id] ?? [];
}

/**
 * Okresy → odcinki do narysowania w oknie [from, to] + podsumowanie.
 * Odcinek trwa od pierwszego do ostatniego sprawdzenia i jeszcze chwilę po nim (do następnego okresu,
 * najwyżej o jeden odstęp skanu) - dalej jest "brak danych".
 */
function availability_summarize(array $spans, int $from, int $to): array
{
    $fill = availability_fill_seconds();
    $segments = [];
    $seconds = ['up' => 0, 'down' => 0, 'paused' => 0];
    $count = count($spans);
    foreach ($spans as $index => $span) {
        $next = $index + 1 < $count ? $spans[$index + 1]['from_ts'] : PHP_INT_MAX;
        $end = max($span['to_ts'], min($next, $span['to_ts'] + $fill, $to));
        if ($end < $from || $span['from_ts'] > $to) {
            continue;
        }
        $segFrom = max($from, $span['from_ts']);
        $segTo = max($segFrom, min($to, $end));
        $segments[] = [
            'state' => (string) $span['state'], 'from' => $segFrom, 'to' => $segTo,
            'span_from' => $span['from_ts'], 'span_to' => $span['to_ts'],
            'detail' => (string) ($span['detail'] ?? ''), 'source' => (string) ($span['source'] ?? ''), 'checks' => (int) $span['checks'],
            'open' => $index === $count - 1 && $end >= $to,
        ];
        if (isset($seconds[$span['state']])) {
            $seconds[$span['state']] += $segTo - $segFrom;
        }
    }
    $known = array_sum($seconds);
    $last = $count ? $spans[$count - 1] : null;
    $outages = array_values(array_filter($segments, fn ($s) => $s['state'] !== 'up'));
    return [
        'segments' => $segments,
        'seconds' => $seconds,
        'known' => $known,
        'percent' => $known > 0 ? $seconds['up'] * 100 / $known : null,
        'outages' => $outages,
        'last' => $last,
        'stale' => $last ? ($to - $last['to_ts'] > availability_stale_seconds()) : true,
    ];
}

function availability_percent_label(?float $percent): string
{
    if ($percent === null) {
        return t('brak danych');
    }
    $decimals = ($percent >= 99.95 || $percent < 0.05) ? 0 : 1;
    return number_format($percent, $decimals, i18n_dec(), '') . '%';
}

function availability_duration(int $seconds): string
{
    if ($seconds < 60) {
        return $seconds <= 0 ? '0 min' : t('poniżej minuty');
    }
    if ($seconds < 3600) {
        return intdiv($seconds, 60) . ' min';
    }
    if ($seconds < 86400) {
        $minutes = intdiv($seconds % 3600, 60);
        return intdiv($seconds, 3600) . ' h' . ($minutes > 0 ? ' ' . $minutes . ' min' : '');
    }
    $hours = intdiv($seconds % 86400, 3600);
    return intdiv($seconds, 86400) . ' d' . ($hours > 0 ? ' ' . $hours . ' h' : '');
}

function availability_time_label(int $ts, int $now): string
{
    if (date('Y-m-d', $ts) === date('Y-m-d', $now)) {
        return date('H:i', $ts);
    }
    return date($now - $ts < 300 * 86400 ? 'd.m H:i' : 'd.m.Y H:i', $ts);
}

/** Bieżący stan elementu: ['state' => up|down|paused|none, 'label', 'stale', 'last_ts', 'detail']. */
function availability_current(string $type, int $id): array
{
    $now = time();
    $sum = availability_summarize(availability_spans_24h($type, $id), $now - 86400, $now);
    $last = $sum['last'];
    if (!$last) {
        return ['state' => 'none', 'label' => t('brak danych'), 'stale' => true, 'last_ts' => null, 'detail' => '', 'summary' => $sum];
    }
    return [
        'state' => (string) $last['state'],
        'label' => availability_state_label($type, (string) $last['state'], $last['detail'] ?? null),
        'stale' => $sum['stale'],
        'last_ts' => $last['to_ts'],
        'detail' => (string) ($last['detail'] ?? ''),
        'summary' => $sum,
    ];
}

/* ---------- Rysowanie: komórka listy ---------- */

function availability_assets(bool $withScript = false): void
{
    if (function_exists('layout_add_style')) {
        layout_add_style('assets/availability.css?v=2');
    }
    if ($withScript && function_exists('layout_add_script')) {
        layout_add_script('assets/availability.js?v=20261219-lang3');
    }
}

function availability_state_icon(string $state, string $label, bool $stale = false): string
{
    [, $icon, $class] = availability_states()[$state] ?? availability_states()['none'];
    return '<span class="avail-now avail-now-' . $class . ($stale ? ' avail-now-stale' : '') . '"><i class="' . $icon . '" aria-hidden="true"></i>' . e($label) . '</span>';
}

/** Mały pasek ostatnich 24 h (czysty SVG, bez JS): zielony = odpowiadał, czerwony = nie, żółty = wstrzymany, szary = brak sprawdzenia. */
function render_availability_strip(string $type, int $id, int $width = 96, int $height = 14): string
{
    availability_assets();
    $now = time();
    $from = $now - 86400;
    $sum = availability_summarize(availability_spans_24h($type, $id), $from, $now);
    $rects = '';
    // Kolory wpisane także w atrybutach: pasek wygląda poprawnie nawet tam, gdzie arkusz availability.css nie jest wczytany (np. fragment AJAX).
    $fills = ['up' => '#0ca30c', 'down' => '#d03b3b', 'paused' => '#fab219'];
    // Kolejność rysowania: działa → wstrzymana → nie odpowiada, żeby krótka przerwa nie znikła pod sąsiadem.
    foreach (['up', 'paused', 'down'] as $state) {
        foreach ($sum['segments'] as $seg) {
            if ($seg['state'] !== $state) {
                continue;
            }
            $x = ($seg['from'] - $from) * $width / 86400;
            $w = max(1.0, ($seg['to'] - $seg['from']) * $width / 86400);
            $x = min($x, $width - $w);
            $rects .= '<rect class="avail-seg-' . $state . '" fill="' . $fills[$state] . '" x="' . round($x, 2) . '" y="0" width="' . round($w, 2) . '" height="' . $height . '"/>';
        }
    }
    $title = availability_strip_title($type, $sum, $now);
    return '<span class="avail-strip-wrap" title="' . e($title) . '">'
        . '<svg class="avail-strip" width="' . $width . '" height="' . $height . '" viewBox="0 0 ' . $width . ' ' . $height . '" preserveAspectRatio="none" role="img" aria-label="' . e($title) . '">'
        . '<rect class="avail-seg-none" fill="#e1e0d9" x="0" y="0" width="' . $width . '" height="' . $height . '"/>' . $rects . '</svg></span>';
}

function availability_strip_title(string $type, array $sum, int $now): string
{
    if (!$sum['last'] || $sum['known'] <= 0) {
        return t('Ostatnie 24 h: brak sprawdzeń') . ($sum['last'] ? ' (' . t('ostatnie') . ': ' . availability_time_label($sum['last']['to_ts'], $now) . ')' : '');
    }
    $parts = [t('Ostatnie 24 h: dostępność') . ' ' . availability_percent_label($sum['percent'])];
    $outages = count($sum['outages']);
    if ($outages > 0) {
        $parts[] = t('przerwy: {outages} (łącznie', ['outages' => $outages]) . ' ' . availability_duration($sum['seconds']['down'] + $sum['seconds']['paused']) . ')';
    }
    $unknown = 86400 - $sum['known'];
    if ($unknown > 1800) {
        $parts[] = t('bez sprawdzenia') . ': ' . availability_duration($unknown);
    }
    $parts[] = t('ostatnie sprawdzenie') . ' ' . availability_time_label($sum['last']['to_ts'], $now) . ' – ' . availability_state_label($type, (string) $sum['last']['state'], $sum['last']['detail'] ?? null);
    return implode(' · ', $parts);
}

/** Zawartość komórki "Stan": bieżący stan (ikona + etykieta) + pasek 24 h + % dostępności. */
function render_availability_cell(string $type, int $id): string
{
    availability_assets();
    $now = time();
    $current = availability_current($type, $id);
    $sum = $current['summary'];

    if ($type === 'virtual_machines') {
        $power = (string) ($GLOBALS['sysmon_availability_power'][$id] ?? '');
        $stateHtml = $power !== '' ? power_state_badge($power) : availability_state_icon('none', t('brak danych'));
    } elseif ($current['state'] === 'none') {
        $stateHtml = availability_state_icon('none', t('brak danych'));
    } else {
        $stateHtml = availability_state_icon($current['state'], $current['label']);
    }
    if ($current['last_ts'] !== null && $current['stale']) {
        $stateHtml .= '<span class="avail-stale" title="' . tf('Stan z ostatniego sprawdzenia: {now} – od tego czasu brak nowych danych', ['now' => e(availability_time_label($current['last_ts'], $now))]) . '"><i class="far fa-clock" aria-hidden="true"></i>' . e(availability_time_label($current['last_ts'], $now)) . '</span>';
    }
    if (!$sum['last']) {
        return '<span class="avail-cell">' . $stateHtml . '</span>';
    }
    return '<span class="avail-cell">' . $stateHtml . render_availability_strip($type, $id)
        . '<span class="avail-pct">' . e($sum['known'] > 0 ? availability_percent_label($sum['percent']) : '') . '</span></span>';
}

/** Sam tekst stanu (eksport, filtrowanie kolumny), np. "włączona · 98,9% / 24 h". */
function availability_state_text(string $type, int $id): string
{
    $current = availability_current($type, $id);
    $label = $current['label'];
    if ($type === 'virtual_machines') {
        $power = strtolower((string) ($GLOBALS['sysmon_availability_power'][$id] ?? ''));
        $map = ['poweredon' => t('włączona'), 'running' => t('włączona'), 'poweredoff' => t('wyłączona'), 'stopped' => t('wyłączona'), 'suspended' => t('wstrzymana'), 'paused' => t('wstrzymana')];
        $label = $map[$power] ?? ($power !== '' ? $power : $label);
    }
    $text = mb_strtoupper(mb_substr($label, 0, 1)) . mb_substr($label, 1);
    $sum = $current['summary'];
    if ($sum['known'] > 0) {
        $text .= ' · ' . availability_percent_label($sum['percent']) . ' / 24 h';
    }
    if ($current['last_ts'] !== null && $current['stale']) {
        $text .= ' · ' . t('dane z') . ' ' . availability_time_label($current['last_ts'], time());
    }
    return $text;
}

/* ---------- Rysowanie: szczegóły elementu ---------- */

function availability_current_range(): string
{
    $range = (string) ($_GET['avail'] ?? '24h');
    return isset(availability_ranges()[$range]) ? $range : '24h';
}

/** Wąski pasek do zakładki "Przegląd": stan, % z 24 h i odnośnik do pełnej historii. */
function render_availability_summary(string $type, int $id): string
{
    if (!availability_tracked($type)) {
        return '';
    }
    $now = time();
    $current = availability_current($type, $id);
    if ($current['last_ts'] === null) {
        return '';
    }
    $sum = $current['summary'];
    ob_start();
    ?>
    <div class="avail-summary">
        <span class="avail-summary-label"><?= te('Dostępność') ?> <?= monitor_bell($type, $id, 'avail') ?></span>
        <?= availability_state_icon($current['stale'] ? 'none' : $current['state'], $current['stale'] ? t('brak świeżych danych (ostatnio') . ': ' . $current['label'] . ')' : $current['label']) ?>
        <?= render_availability_strip($type, $id, 240, 14) ?>
        <span class="avail-summary-text">
            <?php if ($sum['known'] > 0): ?><strong><?= e(availability_percent_label($sum['percent'])) ?></strong> <?= te('w ostatnich 24 h') ?> · <?php endif; ?>
            <?= te('ostatnie sprawdzenie') ?> <?= e(availability_time_label($current['last_ts'], $now)) ?>
        </span>
        <a class="avail-summary-link" href="#tab-availability"><?= te('historia i przerwy') ?></a>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Znaczniki osi czasu: pełne godziny / doby zależnie od zakresu. [[ts, etykieta], ...] */
function availability_axis_ticks(string $range, int $from, int $to): array
{
    $ticks = [];
    if ($range === '24h') {
        $ts = (int) strtotime(date('Y-m-d H:00:00', $from));
        for (; $ts <= $to; $ts += 3600) {
            if ($ts >= $from && (int) date('G', $ts) % 3 === 0) {
                $ticks[] = [$ts, date('H:i', $ts)];
            }
        }
        return $ticks;
    }
    $step = $range === '7d' ? 1 : 5;
    $day = new DateTimeImmutable(date('Y-m-d 00:00:00', $to));
    for ($i = 0; $i <= 31; $i += $step) {
        $ts = $day->modify("-{$i} day")->getTimestamp();
        if ($ts < $from) {
            break;
        }
        $ticks[] = [$ts, date('d.m', $ts)];
    }
    return array_reverse($ticks);
}

/** Panel "Dostępność" (zakładka w szczegółach): przełącznik zakresu, podsumowanie, oś czasu, przerwy, tabela okresów. */
function render_availability_panel(string $type, int $id, ?string $range = null): string
{
    if (!availability_tracked($type) && !in_array($type, ['scan_targets', 'discovered_hosts'], true)) {
        return '';
    }
    availability_assets(true);
    $ranges = availability_ranges();
    $range = $range !== null && isset($ranges[$range]) ? $range : availability_current_range();
    [$rangeLabel, $rangeSeconds, $rangeLong] = $ranges[$range];
    $now = time();
    $from = $now - $rangeSeconds;
    $spans = availability_load($type, [$id], $from)[$id] ?? [];
    $sum = availability_summarize($spans, $from, $now);
    $states = availability_states();
    $last = $sum['last'];
    $pageUrl = entity_url($type, $id);
    $position = fn (int $ts) => round(max(0, min(100, ($ts - $from) * 100 / $rangeSeconds)), 3);

    $outageSeconds = $sum['seconds']['down'] + $sum['seconds']['paused'];
    $longest = 0;
    foreach ($sum['outages'] as $o) {
        $longest = max($longest, $o['to'] - $o['from']);
    }
    $currentState = !$last ? 'none' : ($sum['stale'] ? 'none' : (string) $last['state']);
    $currentLabel = !$last ? t('brak danych') : ($sum['stale'] ? t('brak świeżych danych') : availability_state_label($type, (string) $last['state'], $last['detail'] ?? null));

    ob_start();
    ?>
    <div class="avail-panel" data-avail-url="index.php?page=availability&amp;type=<?= e($type) ?>&amp;id=<?= (int) $id ?>">
        <div class="avail-panel-head">
            <div class="btn-group btn-group-sm avail-ranges" role="group" aria-label="<?= te('Zakres czasu') ?>">
                <?php foreach ($ranges as $key => [$label]): ?>
                    <a class="btn btn-default<?= $key === $range ? ' active' : '' ?>" data-avail-range="<?= e($key) ?>" href="<?= e($pageUrl . '&avail=' . $key) ?>#tab-availability"<?= $key === $range ? ' aria-current="true"' : '' ?>><?= e($label) ?></a>
                <?php endforeach; ?>
            </div>
            <span class="avail-panel-note"><?= te('Stan zapisywany przy każdym skanie (co') ?> <?= (int) round(availability_interval() / 60) ?> <?= te('min) i ręcznym „Aktualizuj”.') ?></span>
        </div>

        <?php if (!$last): ?>
            <div class="avail-empty">
                <i class="far fa-question-circle mr-1" aria-hidden="true"></i><?= te('Brak sprawdzeń w tym zakresie') ?> (<?= e($rangeLong) ?>).
                <?= te('Historia powstaje, gdy element jest skanowany: przez własny dostęp w „Agenty skanujące”, przez swój wirtualizator (maszyny VM), przez urządzenie sieciowe (interfejsy) albo przez agenta zainstalowanego w systemie.') ?>

            </div>
        <?php else: ?>
            <div class="avail-tiles">
                <div class="avail-tile">
                    <div class="avail-tile-label"><?= te('Stan teraz') ?></div>
                    <div class="avail-tile-value"><?= availability_state_icon($currentState, $currentLabel) ?></div>
                    <div class="avail-tile-sub"><?= $sum['stale'] ? te('ostatnio') . ': ' . e(availability_state_label($type, (string) $last['state'], $last['detail'] ?? null)) : te('od') . ' ' . e(availability_time_label((int) $last['from_ts'], $now)) ?></div>
                </div>
                <div class="avail-tile">
                    <div class="avail-tile-label"><?= te('Dostępność') ?> · <?= e($rangeLabel) ?></div>
                    <div class="avail-tile-value avail-tile-number"><?= e(availability_percent_label($sum['percent'])) ?></div>
                    <div class="avail-tile-sub"><?= $sum['known'] > 0 ? tf('z {known} objętych sprawdzaniem', ['known' => e(availability_duration($sum['known']))]) : te('brak sprawdzeń') ?></div>
                </div>
                <div class="avail-tile">
                    <div class="avail-tile-label"><?= te('Przerwy') ?></div>
                    <div class="avail-tile-value avail-tile-number"><?= count($sum['outages']) ?></div>
                    <div class="avail-tile-sub"><?= $outageSeconds > 0 ? tf('łącznie {outage_seconds}, najdłuższa', ['outage_seconds' => e(availability_duration($outageSeconds))]) . ' ' . e(availability_duration($longest)) : te('bez przerw w tym zakresie') ?></div>
                </div>
                <div class="avail-tile">
                    <div class="avail-tile-label"><?= te('Ostatnie sprawdzenie') ?></div>
                    <div class="avail-tile-value avail-tile-number"><?= e(availability_time_label((int) $last['to_ts'], $now)) ?></div>
                    <div class="avail-tile-sub"><?= e(td((string) ($last['source'] ?: t('skan')))) ?><?= $rangeSeconds - $sum['known'] > 1800 ? ' · ' . te('bez danych') . ': ' . e(availability_duration($rangeSeconds - $sum['known'])) : '' ?></div>
                </div>
            </div>

            <div class="avail-timeline">
                <div class="avail-track" role="img" tabindex="0" data-from="<?= $from ?>" data-to="<?= $now ?>"
                     aria-label="<?= te('Oś czasu dostępności,') ?> <?= e($rangeLong) ?>: <?= te('dostępność') ?> <?= e(availability_percent_label($sum['percent'])) ?>, <?= te('przerw:') ?> <?= count($sum['outages']) ?>">
                    <?php foreach (['up', 'paused', 'down'] as $drawState): ?>
                        <?php foreach ($sum['segments'] as $seg): ?>
                            <?php
                            if ($seg['state'] !== $drawState) {
                                continue;
                            }
                            $stateLabel = availability_state_label($type, $seg['state'], $seg['detail']);
                            $tipWhen = availability_time_label($seg['from'], $now) . ' – ' . ($seg['open'] ? t('teraz') : availability_time_label($seg['to'], $now));
                            $tipExtra = trim(($seg['detail'] !== '' && td($seg['detail']) !== $stateLabel ? td($seg['detail']) . ' · ' : '') . t('sprawdzeń') . ': ' . $seg['checks'] . ($seg['source'] !== '' ? ' · ' . td($seg['source']) : ''));
                            $left = $position($seg['from']);
                            $widthPct = max(0.0, $position($seg['to']) - $left);
                            ?>
                            <div class="avail-seg avail-seg-<?= e($seg['state']) ?>" style="left: min(<?= $left ?>%, calc(100% - 3px)); width: <?= $widthPct ?>%"
                                 data-state="<?= e($stateLabel) ?>" data-when="<?= e($tipWhen) ?>" data-duration="<?= e(availability_duration(max(0, $seg['to'] - $seg['from']))) ?>" data-extra="<?= e($tipExtra) ?>"
                                 title="<?= e($stateLabel . ' · ' . $tipWhen . ' (' . availability_duration(max(0, $seg['to'] - $seg['from'])) . ')' . ($seg['detail'] !== '' && td($seg['detail']) !== $stateLabel ? ' · ' . td($seg['detail']) : '')) ?>"></div>
                        <?php endforeach; ?>
                    <?php endforeach; ?>
                </div>
                <div class="avail-axis" aria-hidden="true">
                    <?php foreach (availability_axis_ticks($range, $from, $now) as [$tickTs, $tickLabel]): ?>
                        <?php $tickPos = $position($tickTs); ?>
                        <span class="avail-tick<?= $tickPos < 2.5 || $tickPos > 95 ? ' avail-tick-edge' : '' ?>" style="left: <?= $tickPos ?>%"><?= e($tickLabel) ?></span>
                    <?php endforeach; ?>
                    <span class="avail-tick avail-tick-now" style="left: 100%"><?= te('teraz') ?></span>
                </div>
            </div>

            <div class="avail-legend">
                <?php foreach (['up', 'down', 'paused'] as $legendState): ?>
                    <?php if ($legendState === 'paused' && $sum['seconds']['paused'] <= 0) { continue; } ?>
                    <span class="avail-legend-item"><span class="avail-swatch avail-seg-<?= $legendState ?>"></span><i class="<?= e($states[$legendState][1]) ?> avail-icon-<?= $legendState ?>" aria-hidden="true"></i><?= e(availability_state_label($type, $legendState)) ?><?= $legendState === 'down' && $type === 'virtual_machines' ? ' / ' . te('wyłączona') : '' ?> <span class="avail-legend-time"><?= e(availability_duration($sum['seconds'][$legendState])) ?></span></span>
                <?php endforeach; ?>
                <span class="avail-legend-item"><span class="avail-swatch avail-seg-none"></span><i class="<?= e($states['none'][1]) ?> avail-icon-none" aria-hidden="true"></i><?= te('brak sprawdzenia') ?> <span class="avail-legend-time"><?= e(availability_duration(max(0, $rangeSeconds - $sum['known']))) ?></span></span>
            </div>

            <h6 class="avail-heading"><?= te('Przerwy w tym zakresie') ?></h6>
            <?php if (!$sum['outages']): ?>
                <p class="text-muted mb-3"><i class="fas fa-check-circle avail-icon-up mr-1" aria-hidden="true"></i><?= te('Żadne sprawdzenie nie wykazało przerwy.') ?></p>
            <?php else: ?>
                <div class="table-responsive mb-3">
                    <table class="table table-sm avail-table">
                        <thead><tr><th><?= te('Stan') ?></th><th><?= te('Od') ?></th><th><?= te('Do') ?></th><th class="text-right"><?= te('Czas trwania') ?></th><th><?= te('Powód') ?></th><th><?= te('Źródło') ?></th></tr></thead>
                        <tbody>
                        <?php foreach (array_reverse($sum['outages']) as $o): ?>
                            <?php $outageLabel = availability_state_label($type, $o['state'], $o['detail']); ?>
                            <tr>
                                <td><?= availability_state_icon($o['state'], $outageLabel) ?></td>
                                <td><?= e(availability_time_label($o['from'], $now)) ?><?= $o['span_from'] < $from ? ' <span class="text-muted">(' . te('wcześniej') . ')</span>' : '' ?></td>
                                <td><?= $o['open'] ? '<span class="text-muted">' . te('trwa') . '</span>' : e(availability_time_label($o['to'], $now)) ?></td>
                                <td class="text-right"><?= e(availability_duration(max(0, $o['to'] - $o['from']))) ?></td>
                                <td class="text-wrap"><?= e($o['detail'] !== '' && td($o['detail']) !== $outageLabel ? td($o['detail']) : '') ?></td>
                                <td><?= e(td($o['source'])) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>

            <details class="avail-all">
                <summary><?= te('Wszystkie okresy w tabeli') ?> (<?= count($sum['segments']) ?>)</summary>
                <div class="table-responsive mt-2">
                    <table class="table table-sm avail-table">
                        <thead><tr><th><?= te('Stan') ?></th><th><?= te('Pierwsze sprawdzenie') ?></th><th><?= te('Ostatnie sprawdzenie') ?></th><th class="text-right"><?= te('Czas') ?></th><th class="text-right"><?= te('Sprawdzeń') ?></th><th><?= te('Opis') ?></th><th><?= te('Źródło') ?></th></tr></thead>
                        <tbody>
                        <?php foreach (array_reverse($sum['segments']) as $seg): ?>
                            <?php $segLabel = availability_state_label($type, $seg['state'], $seg['detail']); ?>
                            <tr>
                                <td><?= availability_state_icon($seg['state'], $segLabel) ?></td>
                                <td><?= e(availability_time_label($seg['span_from'], $now)) ?></td>
                                <td><?= e(availability_time_label($seg['span_to'], $now)) ?></td>
                                <td class="text-right"><?= e(availability_duration(max(0, $seg['to'] - $seg['from']))) ?></td>
                                <td class="text-right"><?= (int) $seg['checks'] ?></td>
                                <td class="text-wrap"><?= e(td($seg['detail']) !== $segLabel ? td($seg['detail']) : '') ?></td>
                                <td><?= e(td($seg['source'])) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </details>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

<?php
declare(strict_types=1);

/*
 * Dane raportów (kształt sekcji: reports.php, report_build()). Jedna funkcja na rodzaj: report_data_<rodzaj>($ctx),
 * gdzie $ctx = from, to, rows (limit wierszy), chars (limit opisu), detail, f (filtry), want (wybrane sekcje).
 * Sekcje liczone są tylko wtedy, gdy ktoś je wybrał. Komórka tabeli: tekst albo ['t' => tekst, 'href', 'tone', 'sub'].
 */

/** Kolory poziomów incydentów i ważności: od spokojnego do alarmowego, zawsze z legendą i tabelą. */
const REPORT_LEVEL_COLORS = ['low' => '#7fa8d9', 'medium' => '#eda100', 'high' => '#eb6834', 'critical' => '#a3182d'];

function report_table(array $cols, array $rows, int $limit, string $empty = ''): array
{
    return ['table' => ['cols' => $cols, 'rows' => array_slice(array_values($rows), 0, $limit)], 'total' => count($rows), 'empty' => $empty !== '' ? $empty : t('Brak pozycji.')];
}

/** Podział okresu na słupki: [etykiety, funkcja czas → numer słupka]. */
function report_buckets(string $from, string $to): array
{
    $a = strtotime($from);
    $b = strtotime($to);
    $span = max(3600, $b - $a);
    $labels = [];
    if ($span <= 3 * 86400) {
        $step = $span <= 86400 ? 3600 : ($span <= 2 * 86400 ? 7200 : 10800);
        $start = $a - $a % 3600;
        for ($ts = $start; $ts <= $b; $ts += $step) {
            $labels[] = date($span <= 86400 ? 'H:i' : 'd.m H:i', $ts);
        }
        return [$labels, fn (string $at): int => (int) floor((strtotime($at) - $start) / $step)];
    }
    $days = $span <= 62 * 86400 ? 1 : ($span <= 430 * 86400 ? 7 : 30);
    $start = strtotime(date('Y-m-d', $a));
    for ($ts = $start; $ts <= $b; $ts = strtotime('+' . $days . ' days', $ts)) {
        $labels[] = date('d.m', $ts);
    }
    // Dni liczone kalendarzowo (zmiana czasu ma 23 albo 25 godzin).
    return [$labels, fn (string $at): int => (int) floor(round((strtotime(date('Y-m-d', strtotime($at))) - $start) / 86400) / $days)];
}

/** Wykres słupkowy: $points = [[czas, klucz serii, wartość]]; serie bez danych wypadają, kolor zostaje przy serii. */
function report_stack(string $from, string $to, array $points, array $series, string $unit = ''): array
{
    [$labels, $index] = report_buckets($from, $to);
    $data = array_fill_keys(array_keys($series), array_fill(0, count($labels), 0));
    foreach ($points as [$at, $key, $value]) {
        $i = $index($at);
        if (isset($data[$key][$i])) {
            $data[$key][$i] += $value;
        }
    }
    $out = [];
    foreach ($series as $key => [$label, $color]) {
        if (array_sum($data[$key]) > 0) {
            $out[] = ['label' => $label, 'color' => $color, 'data' => $data[$key]];
        }
    }
    return ['kind' => 'stack', 'labels' => $labels, 'series' => $out, 'unit' => $unit];
}

/** Wykres poziomy: [[etykieta, wartość, kolor]]. */
function report_bars(array $rows, string $unit = ''): array
{
    return ['kind' => 'bars', 'rows' => $rows, 'unit' => $unit];
}

function report_when(?string $at): string
{
    return $at ? substr($at, 0, 16) : '';
}

function report_median(array $values): ?float
{
    if (!$values) {
        return null;
    }
    sort($values);
    $mid = intdiv(count($values), 2);
    return count($values) % 2 ? (float) $values[$mid] : ($values[$mid - 1] + $values[$mid]) / 2;
}

function report_usd(float $v): string
{
    return number_format($v, $v > 0 && $v < 0.1 ? 4 : 2, ',', ' ') . ' USD';
}

function report_num(float|int $v): string
{
    return number_format((float) $v, 0, ',', ' ');
}

/* ====================== Podatności ====================== */

function report_data_vulns(array $c): array
{
    $filters = array_filter($c['f'], fn ($v) => $v !== '');
    $open = vulns_rows('open', $filters);
    $records = cve_records(array_column($open, 'cve_id'));
    $in = fn (?string $at): bool => $at !== null && $at !== '' && $at >= substr($c['from'], 0, strlen($at)) && $at <= substr($c['to'], 0, strlen($at));
    $device = fn (array $item): string => (string) ($item['device']['alias'] ?? $item['device']['name']);
    $names = function (array $row, int $max = 4) use ($device): string {
        $list = array_values(array_map($device, $row['devices']));
        return implode(', ', array_slice($list, 0, $max)) . (count($list) > $max ? ' +' . (count($list) - $max) : '');
    };
    $cve = fn (string $id) => $id === 'EOL' ? t('koniec wsparcia') : ['t' => $id, 'href' => 'https://nvd.nist.gov/vuln/detail/' . $id];
    $severity = function (array $r): array {
        [$label, $class] = cve_severity_meta($r['severity']);
        return ['t' => $label . ($r['score'] !== null ? ' ' . number_format((float) $r['score'], 1, ',', '') : ''), 'tone' => $class];
    };
    $fix = fn (array $r): string => $r['fix'] !== '' ? ($r['cve_id'] === 'EOL' ? td((string) $r['fix']) : t('Aktualizacja') . ' ' . td((string) $r['fix'])) : t('sprawdź biuletyn producenta');
    $line = fn (array $r): array => [$cve((string) $r['cve_id']), $severity($r) + ['sub' => $r['kev'] ? t('wykorzystywana w atakach') : ''], td((string) $r['component']), $names($r), $fix($r),
        ai_clip((string) ($records[$r['cve_id']]['description'] ?? ''), min(300, $c['chars']))];
    $cols = [['CVE', 13], [t('Ważność'), 11], [t('Składnik'), 17], [t('Urządzenia'), 18], [t('Rozwiązanie'), 18], [t('Opis'), 23]];

    $alerts = array_filter($open, fn ($r) => $r['level'] === 'alert');
    $kev = array_filter($open, fn ($r) => $r['kev']);
    $eol = array_filter($open, fn ($r) => $r['cve_id'] === 'EOL');
    $bySeverity = ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0, 'LOW' => 0, '' => 0];
    $devices = $fixes = [];
    foreach ($open as $r) {
        if ($r['cve_id'] !== 'EOL') {
            $bySeverity[isset($bySeverity[(string) $r['severity']]) ? (string) $r['severity'] : '']++;
        }
        foreach ($r['devices'] as $key => $item) {
            $devices[$key] ??= ['device' => $item['device'], 'n' => 0, 'alert' => 0, 'kev' => 0, 'progress' => 0];
            $devices[$key]['n']++;
            $devices[$key]['alert'] += $r['level'] === 'alert' ? 1 : 0;
            $devices[$key]['kev'] += $r['kev'] ? 1 : 0;
            $devices[$key]['progress'] += $item['progress'] ? 1 : 0;
        }
        if ($r['cve_id'] !== 'EOL') {
            $k = (string) $r['component'];
            $fixes[$k] ??= ['component' => $k, 'fix' => '', 'version' => '', 'packages' => [], 'paid' => false, 'n' => 0, 'alert' => 0, 'kev' => 0, 'devices' => []];
            $fixes[$k]['n']++;
            $fixes[$k]['alert'] += $r['level'] === 'alert' ? 1 : 0;
            $fixes[$k]['kev'] += $r['kev'] ? 1 : 0;
            $fixes[$k]['devices'] += $r['devices'];
            // Treść rozwiązania jest po polsku w danych: pakiety systemu zbieramy w listę, z wersji produktu zostaje najwyższa.
            $text = (string) $r['fix'];
            $fixes[$k]['paid'] = $fixes[$k]['paid'] || str_contains($text, 'płatnym wsparciu');
            if (preg_match('/^pakietu (\S+)/u', $text, $m)) {
                $fixes[$k]['packages'][$m[1]] = true;
            } elseif (preg_match('/wersji (\S+)/u', $text, $m) && ($fixes[$k]['version'] === '' || version_compare(versions_upstream($m[1]), versions_upstream($fixes[$k]['version']), '>'))) {
                $fixes[$k]['version'] = $m[1];
                $fixes[$k]['fix'] = $text;
            }
        }
    }
    uasort($devices, fn ($a, $b) => [$b['kev'], $b['alert'], $b['n']] <=> [$a['kev'], $a['alert'], $a['n']]);
    uasort($fixes, fn ($a, $b) => [$b['kev'], $b['alert'], $b['n']] <=> [$a['kev'], $a['alert'], $a['n']]);
    $handled = [];
    foreach (isset($c['want']['handled']) || isset($c['want']['summary']) ? vulns_rows('handled', $filters) : [] as $r) {
        $hit = array_filter($r['devices'], fn ($i) => $in(substr((string) $i['review']['reviewed_at'], 0, 19)));
        if ($hit) {
            $handled[] = ['devices' => $hit] + $r;
        }
    }
    $recent = array_filter($open, fn ($r) => $in(substr((string) ($records[$r['cve_id']]['published'] ?? ''), 0, 10)));
    $states = cve_review_states();
    $s = [];
    $s['severity'] = ['chart' => report_bars([[t('krytyczna'), $bySeverity['CRITICAL'], REPORT_LEVEL_COLORS['critical']], [t('wysoka'), $bySeverity['HIGH'], REPORT_LEVEL_COLORS['high']],
        [t('średnia'), $bySeverity['MEDIUM'], REPORT_LEVEL_COLORS['medium']], [t('niska'), $bySeverity['LOW'], REPORT_LEVEL_COLORS['low']], [t('nieokreślona'), $bySeverity[''], '#9aa0a6']])];
    // Ta sama podatność w kilku wersjach produktu to jeden wiersz ze wszystkimi urządzeniami.
    $merged = [];
    foreach (array_filter($open, fn ($r) => $r['level'] === 'alert' || $r['kev']) as $r) {
        $id = (string) $r['cve_id'];
        if (!isset($merged[$id])) {
            $merged[$id] = $r + ['components' => []];
        }
        $merged[$id]['components'][td((string) $r['component'])] = true;
        $merged[$id]['devices'] += $r['devices'];
    }
    $s['important'] = report_table($cols, array_map(fn ($r) => array_replace($line($r), [2 => implode(', ', array_slice(array_keys($r['components']), 0, 4)) . (count($r['components']) > 4 ? ' …' : '')]), $merged), $c['rows'], t('Brak groźnych podatności.'));
    $s['fixes'] = report_table([[t('Składnik'), 30], [t('Rozwiązanie'), 26], [t('Usuwa podatności'), 12, 'r'], [t('w tym groźne'), 10, 'r'], [t('Urządzenia'), 22]],
        array_map(fn ($f) => [td($f['component']), ['t' => $f['packages'] ? t('Aktualizacja pakietów ({n}): {list}', ['n' => count($f['packages']), 'list' => implode(', ', array_slice(array_keys($f['packages']), 0, $c['detail'] === 'full' ? 200 : 8)) . (count($f['packages']) > 8 && $c['detail'] !== 'full' ? ' …' : '')])
            : ($f['fix'] !== '' ? t('Aktualizacja') . ' ' . td($f['fix']) : t('sprawdź biuletyn producenta')), 'sub' => $f['paid'] ? t('część poprawek jest tylko w płatnym wsparciu') : ''], $f['n'],
            ['t' => (string) $f['alert'], 'tone' => $f['alert'] ? 'danger' : '', 'sub' => $f['kev'] ? 'KEV: ' . $f['kev'] : ''], $names($f)], $fixes), $c['rows']);
    $s['fixes']['intro'] = t('Jedna aktualizacja usuwa zwykle wiele podatności. Kolejność: najpierw wykorzystywane w atakach, potem groźne.');
    $s['devices'] = report_table([[t('Urządzenie'), 40], [t('Podatności'), 15, 'r'], [t('w tym groźne'), 15, 'r'], [t('wykorzystywane w atakach'), 15, 'r'], [t('w trakcie naprawy'), 15, 'r']],
        array_map(fn ($d) => [['t' => $device($d), 'href' => entity_url($d['device']['type'], (int) $d['device']['id'])], $d['n'], ['t' => (string) $d['alert'], 'tone' => $d['alert'] ? 'danger' : ''],
            ['t' => (string) $d['kev'], 'tone' => $d['kev'] ? 'danger' : ''], $d['progress']], $devices), $c['rows']);
    $s['recent'] = report_table($cols, array_map($line, $recent), $c['rows'], t('W tym okresie nie opublikowano podatności, które dotyczą Twoich urządzeń.'));
    $s['handled'] = report_table([['CVE', 14], [t('Składnik'), 22], [t('Urządzenia'), 22], [t('Decyzja'), 30], [t('Kto i kiedy'), 12]], array_map(function ($r) use ($cve, $names, $states) {
        $review = reset($r['devices'])['review'];
        return [$cve((string) $r['cve_id']), td((string) $r['component']), $names($r), ($states[$review['state']] ?? $review['state']) . ($review['note'] ? ' – ' . $review['note'] : ''),
            $review['reviewed_by'] . ', ' . report_when((string) $review['reviewed_at'])];
    }, $handled), $c['rows'], t('W tym okresie nikt nie obsłużył podatności.'));
    $s['eol'] = report_table([[t('System'), 34], [t('Urządzenia'), 33], [t('Co zrobić'), 33]], array_map(fn ($r) => [td((string) $r['component']), $names($r, 8), td((string) $r['fix'])], $eol), $c['rows'],
        t('Wszystkie rozpoznane systemy mają wsparcie producenta.'));
    $s['list'] = report_table($cols, array_map($line, $open), max($c['rows'], 500));

    $hints = [];
    if ($kev) {
        $row = reset($kev);
        $hints[] = ['danger', t('Podatności używane już w prawdziwych atakach: {n}. Zacznij od {cve} ({component}) na: {devices}.', ['n' => count($kev), 'cve' => $row['cve_id'], 'component' => td((string) $row['component']), 'devices' => $names($row)])];
    }
    $best = $fixes;
    usort($best, fn ($a, $b) => [$b['alert'], $b['n']] <=> [$a['alert'], $a['n']]);
    if ($best && $best[0]['alert'] > 1) {
        $f = $best[0];
        $hints[] = ['warning', t('Najwięcej da aktualizacja {component}: usuwa podatności: {n}, w tym groźne: {a}.', ['component' => td($f['component']), 'n' => $f['n'], 'a' => $f['alert']])];
    }
    // Atakowane urządzenie z groźną podatnością jest pilniejsze niż to samo na urządzeniu w spokojnej sieci.
    $attacked = report_attacked_devices($c['from'], $c['to']);
    foreach ($devices as $key => $d) {
        if ($d['alert'] && isset($attacked[$key])) {
            $hints[] = ['danger', t('{device}: ataki w tym okresie (incydenty: {n}) i groźne podatności (liczba: {a}). Załataj to urządzenie w pierwszej kolejności.', ['device' => $device($d), 'n' => $attacked[$key], 'a' => $d['alert']])];
        }
    }
    $hints = array_slice($hints, 0, 8);
    if ($eol) {
        $hints[] = ['warning', t('Systemy bez wsparcia producenta: {n}. Nie dostaną już poprawek, zaplanuj wymianę albo odizoluj je w sieci.', ['n' => count($eol)])];
    }
    $idle = count(array_filter($alerts, fn ($r) => !array_filter($r['devices'], fn ($i) => $i['progress'])));
    if ($idle) {
        $hints[] = ['info', t('Groźne podatności bez statusu „W trakcie naprawy”: {n}. Zaznacz je w menu Podatności i utwórz z nich zadanie.', ['n' => $idle])];
    }
    if (!$hints) {
        $hints[] = ['success', t('Nic pilnego: brak groźnych podatności i systemów bez wsparcia.')];
    }
    $s['hints'] = ['bullets' => $hints];
    return ['kpis' => [['total', t('Podatności'), count($open) - count($eol), ''], ['alert', t('Groźne (Alert)'), count($alerts), $alerts ? 'danger' : 'success'], ['kev', t('Wykorzystywane w atakach'), count($kev), $kev ? 'danger' : 'success'],
        ['devices', t('Urządzenia z podatnościami'), count($devices), ''], ['eol', t('Systemy bez wsparcia'), count($eol), $eol ? 'warning' : 'success'], ['handled', t('Obsłużone w okresie'), count($handled), 'success']],
        'lead' => t('Nieobsłużone podatności: {n} (urządzenia: {d}), w tym groźne: {a}, wykorzystywane w atakach: {k}. Stan z chwili przygotowania raportu; okres dotyczy sekcji o nowych i obsłużonych.',
            ['d' => count($devices), 'n' => count($open) - count($eol), 'a' => count($alerts), 'k' => count($kev)]), 'sections' => $s];
}

/** Urządzenia, których dotyczyły incydenty z adresem atakującego: "typ:id" => liczba. */
function report_attacked_devices(string $from, string $to): array
{
    if (!automation_is_system() && !menu_allowed('incidents')) {
        return [];
    }
    $stmt = db()->prepare("SELECT entity_type, entity_id, COUNT(*) AS n FROM siem_incidents WHERE entity_id IS NOT NULL AND source_ip <> '' AND last_seen >= ? AND first_seen <= ? GROUP BY entity_type, entity_id ORDER BY n DESC");
    $stmt->execute([$from, $to]);
    $out = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $out[$r['entity_type'] . ':' . $r['entity_id']] = (int) $r['n'];
    }
    return $out;
}

/* ====================== Incydenty ====================== */

/** Reakcje automatyzacji na incydenty: [incydent => [[skrypt, urządzenie, status, kiedy]]]. */
function report_incident_reactions(string $from): array
{
    $stmt = db()->prepare("SELECT JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(r.context), r.context, '{}'), '$.trigger.id')) AS incident_id, s.node_label, s.status, s.output, COALESCE(s.finished_at, s.started_at) AS at
        FROM flow_runs r JOIN flow_run_steps s ON s.run_id = r.id AND s.node_type = 'act.rce' WHERE r.trigger_type = 'trigger.incident' AND r.test = 0 AND r.created_at >= ? ORDER BY s.id");
    $stmt->execute([$from]);
    $out = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $data = (array) json_decode((string) $r['output'], true);
        $out[(int) $r['incident_id']][] = ['script' => (string) ($data['script_name'] ?? $r['node_label']), 'element' => (string) ($data['element_name'] ?? ''), 'status' => (string) $r['status'], 'at' => (string) $r['at']];
    }
    return $out;
}

/** Przykładowe zdarzenie incydentu (JSON) jako zdanie: treść komunikatu, lista zmian albo pola bez zagnieżdżeń. */
function report_sample_text(string $sample): string
{
    $data = json_decode($sample, true);
    if (!is_array($data)) {
        // Przycięty JSON: sama treść komunikatu.
        return preg_match('/"message"\s*:\s*"((?:[^"\\\\]|\\\\.)*)/', $sample, $m) ? (string) (json_decode('"' . $m[1] . '"') ?? $m[1]) : $sample;
    }
    if (is_string($data['message'] ?? null) && $data['message'] !== '') {
        return $data['message'];
    }
    foreach (['changes', 'settings'] as $key) {
        if (is_array($data[$key] ?? null)) {
            return implode("\n", array_filter($data[$key], 'is_scalar'));
        }
    }
    return implode(', ', array_map(fn ($k) => $k . ': ' . $data[$k], array_keys(array_filter($data, 'is_scalar'))));
}

function report_data_incidents(array $c): array
{
    $f = $c['f'];
    $where = $f['basis'] === 'active' ? 'last_seen >= ? AND COALESCE(detected_at, first_seen) <= ?' : 'COALESCE(detected_at, first_seen) >= ? AND COALESCE(detected_at, first_seen) <= ?';
    $args = [$c['from'], $c['to']];
    if (isset(AUTOMATION_LEVELS[$f['min_level']])) {
        $where .= " AND FIELD(level, 'low', 'medium', 'high', 'critical') >= " . (int) AUTOMATION_LEVELS[$f['min_level']];
    }
    $done = "'" . implode("','", incident_done_statuses()) . "'";
    $where .= $f['status'] === 'open' ? " AND status NOT IN ({$done})" : ($f['status'] === 'done' ? " AND status IN ({$done})" : '');
    $where .= $f['attacks'] ? " AND source_ip <> ''" : '';
    if ($f['q'] !== '') {
        $where .= ' AND (rule_name LIKE ? OR host_name LIKE ? OR host_ip LIKE ? OR source_ip LIKE ?)';
        array_push($args, ...array_fill(0, 4, '%' . $f['q'] . '%'));
    }
    $stmt = db()->prepare("SELECT * FROM siem_incidents WHERE {$where} ORDER BY FIELD(level, 'critical', 'high', 'medium', 'low'), last_seen DESC");
    $stmt->execute($args);
    $rows = array_values(array_filter($stmt->fetchAll(PDO::FETCH_ASSOC), fn ($i) => automation_is_system() || siem_can_view($i)));
    $reactions = report_incident_reactions(min($c['from'], $rows ? min(array_map(fn ($i) => (string) incident_detected_at($i), $rows)) : $c['from']));
    $reactions = array_intersect_key($reactions, array_flip(array_map(fn ($i) => (int) $i['id'], $rows)));
    $statuses = incident_status_labels();
    $isDone = fn (array $i): bool => in_array($i['status'], incident_done_statuses(), true);
    static $names = [];
    $host = function (array $i) use (&$names): string {
        $key = $i['entity_type'] . ':' . $i['entity_id'];
        return $i['entity_id'] ? ($names[$key] ??= entity_display_name((string) $i['entity_type'], (int) $i['entity_id'], $i['host_name'] ?: null)) : (string) ($i['host_name'] ?: $i['host_ip']);
    };
    $url = fn (array $i): string => 'index.php?page=incidents&id=' . (int) $i['id'];
    $clip = fn (?string $text, ?int $max = null): string => mb_strimwidth(trim(preg_replace("/\n{3,}/", "\n\n", str_replace("\r", '', (string) $text))), 0, $max ?? $c['chars'], '…');
    $strip = fn (?string $text): string => trim(str_replace(array_values(INCIDENT_AI_PREFIX), '', (string) $text));
    $rank = fn (array $i): int => max(SIEM_LEVELS[$i['level']] ?? 1, 0);
    $status = fn (array $i): array => ['t' => (string) ($statuses[$i['status']] ?? $i['status']), 'tone' => $isDone($i) ? 'success' : ($i['status'] === 'ack' ? 'info' : 'warning')];
    $level = fn (array $i): array => ['t' => siem_level_label((string) $i['level']), 'tone' => ['low' => 'info', 'medium' => 'warning'][$i['level']] ?? 'danger'];
    $ok = fn (array $list): array => array_values(array_filter($list, fn ($r) => $r['status'] === 'ok'));
    $reacted = function (array $i) use ($reactions): string {
        $parts = [];
        foreach ($reactions[(int) $i['id']] ?? [] as $r) {
            $parts[] = $r['script'] . ($r['element'] !== '' ? ' → ' . $r['element'] : '') . ' (' . ($r['status'] === 'ok' ? t('wykonane') : ($r['status'] === 'error' ? t('błąd') : t('w toku'))) . ')';
        }
        return implode('; ', array_unique($parts));
    };
    // Czas reakcji: od wykrycia do pierwszego udanego skryptu automatyzacji.
    $delays = [];
    foreach ($rows as $i) {
        $first = $ok($reactions[(int) $i['id']] ?? [])[0] ?? null;
        if ($first) {
            $delays[(int) $i['id']] = max(0, strtotime($first['at']) - strtotime((string) incident_detected_at($i)));
        }
    }
    $delay = function (int|float $s): string {
        return $s < 120 ? t('{n} s', ['n' => (int) round($s)]) : compliance_duration((int) $s);
    };

    // Powtórki (ta sama reguła, źródło i urządzenie) to jedna karta: skaner potrafi zrobić ich kilkadziesiąt.
    $group = function (array $list) use ($host): array {
        $out = [];
        foreach ($list as $i) {
            $key = $i['rule_name'] . '|' . $i['source_ip'] . '|' . $host($i);
            $out[$key] ??= ['i' => $i, 'n' => 0, 'hits' => 0, 'ids' => [], 'open' => 0];
            $out[$key]['n']++;
            $out[$key]['hits'] += (int) $i['hits'];
            $out[$key]['ids'][] = (int) $i['id'];
            // Najwięcej mówi wpis z opisaną przyczyną.
            if (trim((string) $out[$key]['i']['root_cause']) === '' && trim((string) $i['root_cause']) !== '') {
                $out[$key]['i'] = $i;
            }
        }
        return array_values($out);
    };
    $card = function (array $g, array $body) use ($url, $level, $status, $host): array {
        $i = $g['i'];
        return ['title' => '#' . $i['id'] . ' ' . siem_rule_label($i) . ($g['n'] > 1 ? ' (×' . $g['n'] . ')' : ''), 'href' => $url($i), 'tone' => $level($i)['tone'], 'badge' => $level($i)['t'],
            'meta' => array_values(array_filter([$host($i) !== '' ? t('Urządzenie') . ': ' . $host($i) : '', $i['source_ip'] ? t('Źródło') . ': ' . $i['source_ip'] : '', t('Wykryto') . ': ' . report_when((string) incident_detected_at($i)),
                t('Trafienia') . ': ' . report_num($g['hits']), t('Stan') . ': ' . $status($i)['t']])), 'body' => array_values(array_filter($body, fn ($b) => trim((string) $b[1]) !== ''))];
    };

    $minImportant = SIEM_LEVELS[$f['important']] ?? 3;
    $important = array_filter($rows, fn ($i) => $rank($i) >= $minImportant || (int) $i['nis2_significant'] === 1 || (int) $i['dora_major'] === 1);
    $mitigated = array_filter($rows, fn ($i) => $i['status'] === 'mitigated' || trim((string) $i['mitigation']) !== '' || $ok($reactions[(int) $i['id']] ?? []));
    $open = array_filter($rows, fn ($i) => !$isDone($i));
    $s = [];
    $points = array_map(fn ($i) => [max((string) incident_detected_at($i), $c['from']), (string) $i['level'], 1], $rows);
    $s['trend'] = ['chart' => report_stack($c['from'], $c['to'], $points, array_combine(array_keys(REPORT_LEVEL_COLORS), array_map(fn ($k) => [siem_level_label($k), REPORT_LEVEL_COLORS[$k]], array_keys(REPORT_LEVEL_COLORS)))),
        'intro' => t('Liczba wykrytych incydentów według poziomu.')];

    $groups = $group($important);
    $s['important'] = ['items' => array_map(fn ($g) => $card($g, [
        [t('Co się stało'), $clip($strip($g['i']['root_cause']) ?: ((string) $g['i']['description'] ?: report_sample_text((string) $g['i']['sample'])))],
        [t('Co zrobiono'), $clip($strip($g['i']['mitigation']) ?: $reacted($g['i']))],
        [t('Skutki'), $clip($g['i']['impact'])],
    ]), array_slice($groups, 0, $c['rows'])), 'total' => count($groups), 'empty' => t('Brak incydentów o tym poziomie.')];

    $groups = $group($mitigated);
    $s['mitigations'] = report_table([[t('Incydent'), 26], [t('Źródło'), 13], [t('Urządzenie'), 14], [t('Co zatrzymało atak'), 37], [t('Reakcja po'), 10]], array_map(function ($g) use ($url, $host, $strip, $clip, $reacted, $delays, $delay) {
        $i = $g['i'];
        $times = array_intersect_key($delays, array_flip($g['ids']));
        $auto = $reacted($i);
        $text = $strip($i['mitigation']) ?: ($auto !== '' ? '' : (string) $i['description']);
        return [['t' => '#' . $i['id'] . ' ' . siem_rule_label($i) . ($g['n'] > 1 ? ' (×' . $g['n'] . ')' : ''), 'href' => $url($i)], (string) $i['source_ip'], $host($i),
            ['t' => $text !== '' ? $clip($text) : $auto, 'sub' => $text !== '' && $auto !== '' ? t('Automatyzacja') . ': ' . $auto : ''], $times ? $delay(min($times)) : ''];
    }, $groups), $c['rows'], t('Żaden incydent nie ma opisanej mitygacji ani reakcji automatyzacji.'));

    $solved = [];
    foreach (isset($c['want']['solutions']) || isset($c['want']['hints']) ? $group($rows) : [] as $g) {
        $tasks = [];
        foreach ($g['ids'] as $id) {
            foreach (remediation_plan_tasks('incident', (string) $id) as $task) {
                $tasks[(int) $task['id']] = $task;
            }
        }
        $i = $g['i'];
        if ($i['task_id'] && !$tasks) {
            $stmt = db()->prepare('SELECT * FROM tasks WHERE id = ?');
            $stmt->execute([(int) $i['task_id']]);
            $tasks = array_column($stmt->fetchAll(PDO::FETCH_ASSOC), null, 'id');
        }
        if ($tasks || trim((string) $i['lessons']) !== '' || trim((string) $i['root_cause']) !== '') {
            $solved[] = $g + ['tasks' => $tasks];
        }
    }
    $s['solutions'] = ['items' => array_map(function ($g) use ($card, $clip, $strip, $c) {
        $doneTasks = count(array_filter($g['tasks'], fn ($t) => $t['status'] === 'done'));
        $left = array_map(fn ($t) => $t['title'] . ($t['end_date'] ? ' (' . t('termin') . ' ' . $t['end_date'] . ')' : ''), array_filter($g['tasks'], fn ($t) => $t['status'] !== 'done'));
        return $card($g, [[t('Przyczyna'), $clip($strip($g['i']['root_cause']))], [t('Na przyszłość'), $clip($strip($g['i']['lessons']))],
            [t('Zadania'), $g['tasks'] ? t('{done} z {total} zakończonych', ['done' => $doneTasks, 'total' => count($g['tasks'])]) . ($left ? '. ' . t('Zostało') . ': ' . implode('; ', array_slice($left, 0, 6)) : '') : ''],
            [t('Rozwiązano'), ($g['i']['resolved_at'] ?: $g['i']['closed_at']) ? report_when((string) ($g['i']['resolved_at'] ?: $g['i']['closed_at'])) . ($g['i']['closed_by'] ? ', ' . $g['i']['closed_by'] : '') : '']]);
    }, array_slice($solved, 0, $c['rows'])), 'total' => count($solved), 'empty' => t('Żaden incydent nie ma jeszcze opisanej przyczyny, wniosków ani zadań.')];

    $s['open'] = report_table([[t('Incydent'), 34], [t('Poziom'), 10], [t('Stan'), 12], [t('Urządzenie'), 18], [t('Źródło'), 14], [t('Od'), 12]],
        array_map(fn ($i) => [['t' => '#' . $i['id'] . ' ' . siem_rule_label($i), 'href' => $url($i)], $level($i), $status($i), $host($i), (string) $i['source_ip'], report_when((string) incident_detected_at($i))], $open),
        $c['rows'], t('Wszystkie incydenty z tego okresu są rozwiązane.'));

    $sources = $targets = $kinds = [];
    foreach ($rows as $i) {
        if ((string) $i['source_ip'] !== '') {
            $a = &$sources[$i['source_ip']];
            $a ??= ['ip' => (string) $i['source_ip'], 'n' => 0, 'hits' => 0, 'hosts' => [], 'rules' => [], 'top' => 0, 'last' => '', 'acts' => 0];
            $a['n']++;
            $a['hits'] += (int) $i['hits'];
            $a['hosts'][$host($i)] = true;
            $a['rules'][siem_rule_label($i)] = true;
            $a['top'] = max($a['top'], $rank($i));
            $a['last'] = max($a['last'], (string) $i['last_seen']);
            $a['acts'] += $ok($reactions[(int) $i['id']] ?? []) ? 1 : 0;
            unset($a);
        }
        if ($host($i) !== '') {
            $a = &$targets[$host($i)];
            $a ??= ['host' => $host($i), 'href' => $i['entity_id'] ? entity_url((string) $i['entity_type'], (int) $i['entity_id']) : '', 'n' => 0, 'hits' => 0, 'important' => 0, 'ips' => [], 'open' => 0];
            $a['n']++;
            $a['hits'] += (int) $i['hits'];
            $a['important'] += $rank($i) >= $minImportant ? 1 : 0;
            $a['open'] += $isDone($i) ? 0 : 1;
            if ($i['source_ip']) {
                $a['ips'][$i['source_ip']] = true;
            }
            unset($a);
        }
        $a = &$kinds[siem_rule_label($i)];
        $a ??= ['name' => siem_rule_label($i), 'n' => 0, 'hits' => 0, 'top' => 0, 'important' => 0, 'quiet' => 0];
        $a['n']++;
        $a['hits'] += (int) $i['hits'];
        $a['top'] = max($a['top'], $rank($i));
        $a['quiet'] += $i['level'] === 'low' || $i['status'] === 'accepted' ? 1 : 0;
        unset($a);
    }
    uasort($sources, fn ($a, $b) => [$b['n'], $b['hits']] <=> [$a['n'], $a['hits']]);
    uasort($targets, fn ($a, $b) => [$b['n'], $b['hits']] <=> [$a['n'], $a['hits']]);
    uasort($kinds, fn ($a, $b) => [$b['n'], $b['hits']] <=> [$a['n'], $a['hits']]);
    $own = $sources && !user_is_restricted() ? flow_ai_devices_by_ip(array_slice(array_map('strval', array_keys($sources)), 0, 500)) : [];
    $levelName = array_flip(SIEM_LEVELS);
    $s['attackers'] = report_table([[t('Adres'), 20], [t('Incydenty'), 9, 'r'], [t('Trafienia'), 9, 'r'], [t('Najwyższy poziom'), 11], [t('Reakcje automatyzacji'), 11, 'r'], [t('Atakowane urządzenia'), 18], [t('Rodzaje wykryć'), 22]],
        array_map(fn ($a) => [['t' => $a['ip'], 'sub' => isset($own[$a['ip']]) ? t('nasze urządzenie') . ': ' . implode(', ', array_map(fn ($d) => $d['name'], $own[$a['ip']])) : ''], $a['n'], report_num($a['hits']),
            siem_level_label((string) ($levelName[$a['top']] ?? 'low')), $a['acts'], implode(', ', array_slice(array_keys($a['hosts']), 0, 4)), $clip(implode(', ', array_slice(array_keys($a['rules']), 0, 4)), 200)], $sources),
        $c['rows'], t('W tym okresie żaden incydent nie miał adresu atakującego.'));
    if (isset($c['want']['geo'])) {
        $s['geo'] = ipgeo_report_section($sources, $c['rows']);
    }
    $s['targets'] = report_table([[t('Urządzenie'), 34], [t('Incydenty'), 13, 'r'], [t('w tym istotne'), 13, 'r'], [t('nadal otwarte'), 13, 'r'], [t('Trafienia'), 13, 'r'], [t('Różne adresy'), 14, 'r']],
        array_map(fn ($a) => [['t' => $a['host'], 'href' => $a['href']], $a['n'], $a['important'], ['t' => (string) $a['open'], 'tone' => $a['open'] ? 'warning' : ''], report_num($a['hits']), count($a['ips'])], $targets), $c['rows']);
    $s['kinds'] = report_table([[t('Rodzaj wykrycia'), 52], [t('Incydenty'), 14, 'r'], [t('Trafienia'), 14, 'r'], [t('Najwyższy poziom'), 20]],
        array_map(fn ($a) => [$a['name'], $a['n'], report_num($a['hits']), siem_level_label((string) ($levelName[$a['top']] ?? 'low'))], $kinds), $c['rows']);
    $s['list'] = report_table([[t('Incydent'), 30], [t('Poziom'), 9], [t('Stan'), 11], [t('Urządzenie'), 16], [t('Źródło'), 13], [t('Trafienia'), 8, 'r'], [t('Wykryto'), 13]],
        array_map(fn ($i) => [['t' => '#' . $i['id'] . ' ' . siem_rule_label($i), 'href' => $url($i)], $level($i), $status($i), $host($i), (string) $i['source_ip'], report_num((int) $i['hits']), report_when((string) incident_detected_at($i))], $rows), max(500, $c['rows']));

    $median = report_median(array_values($delays));
    $s['hints'] = ['bullets' => isset($c['want']['hints']) ? report_incident_hints($c, $rows, $open, $sources, $targets, $kinds, $own, $solved, $delays, $important) : []];
    $kpis = [['incidents', t('Incydenty'), count($rows), ''], ['important', t('Istotne'), count($important), $important ? 'danger' : 'success'], ['mitigated', t('Z mitygacją'), count($mitigated), 'success'],
        ['open', t('Nadal otwarte'), count($open), $open ? 'warning' : 'success'], ['attackers', t('Atakujące adresy'), count($sources), ''], ['hits', t('Trafienia'), array_sum(array_map(fn ($i) => (int) $i['hits'], $rows)), '']];
    if ($median !== null) {
        $kpis[] = ['reaction_seconds', t('Typowa reakcja automatyzacji (s)'), (int) round($median), 'success'];
    }
    $lead = $rows ? t('Incydenty w tym okresie: {n}, w tym istotne: {i}. Z mitygacją: {m}, nadal otwarte: {o}. Różne atakujące adresy: {a}.', ['n' => count($rows), 'i' => count($important), 'm' => count($mitigated), 'o' => count($open), 'a' => count($sources)])
        . ($median !== null ? ' ' . t('Automatyzacja reagowała typowo po {t}.', ['t' => $delay($median)]) : '') : t('W tym okresie nie było incydentów spełniających warunki raportu.');
    return ['kpis' => $kpis, 'lead' => $lead, 'sections' => $s];
}

/** Podpowiedzi liczone z danych (bez AI): powtarzający się atakujący, luki w obsłudze, szum, terminy zgłoszeń. */
function report_incident_hints(array $c, array $rows, array $open, array $sources, array $targets, array $kinds, array $own, array $solved, array $delays, array $important): array
{
    $hints = [];
    foreach ($sources as $a) {
        if (isset($own[$a['ip']])) {
            $hints[] = ['warning', t('{ip} to nasze urządzenie ({name}), a jest źródłem incydentów (liczba: {n}). Sprawdź, co na nim działa; jeśli to zaplanowany ruch, dodaj adres do Wykluczeń.', ['ip' => $a['ip'], 'name' => $own[$a['ip']][0]['name'], 'n' => $a['n']])];
        }
    }
    $again = array_values(array_filter($sources, fn ($a) => $a['n'] >= 3 && !isset($own[$a['ip']]) && filter_var($a['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)));
    if ($again) {
        $hints[] = ['danger', t('Adresy, które wracają mimo reakcji: {list}. Zablokuj je na dłużej niż dobę.', ['list' => implode(', ', array_map(fn ($a) => $a['ip'] . ' (' . $a['n'] . '×)', array_slice($again, 0, 8)))])];
    }
    // Wiele adresów z jednej sieci /24 to zwykle jeden atakujący.
    $nets = [];
    foreach ($sources as $a) {
        if (filter_var($a['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE) && !isset($own[$a['ip']])) {
            $nets[substr($a['ip'], 0, (int) strrpos($a['ip'], '.')) . '.0/24'][] = $a['ip'];
        }
    }
    foreach (array_filter($nets, fn ($n) => count($n) >= 3) as $net => $ips) {
        $hints[] = ['warning', t('Kilka atakujących adresów ({n}) jest z jednej sieci {net}. Rozważ blokadę całej sieci.', ['n' => count($ips), 'net' => $net])];
    }
    $urgent = array_filter($open, fn ($i) => in_array($i['level'], ['high', 'critical'], true) && !$i['handler_user_id']);
    if ($urgent) {
        $hints[] = ['danger', t('Istotne incydenty bez osoby prowadzącej: {list}.', ['list' => implode(', ', array_map(fn ($i) => '#' . $i['id'], array_slice($urgent, 0, 10)))])];
    }
    $missed = array_filter($important, fn ($i) => $i['source_ip'] && !isset($delays[(int) $i['id']]) && trim((string) $i['mitigation']) === '' && !isset($own[$i['source_ip']]));
    if ($missed && $delays) {
        $hints[] = ['warning', t('Na te istotne ataki nie zareagowała żadna automatyzacja: {list}. Sprawdź warunki wyzwalacza i Wykluczenia.', ['list' => implode(', ', array_map(fn ($i) => '#' . $i['id'], array_slice($missed, 0, 10)))])];
    } elseif ($missed) {
        $hints[] = ['info', t('Żadna automatyzacja nie reagowała na ataki z tego okresu. Szybką blokadę adresu zbudujesz w menu Automatyzacja z wyzwalaczem „Incydent”.')];
    }
    if (automation_is_system() || menu_allowed('vulns')) {
        $risky = [];
        $devices = [];
        foreach (vulns_rows('open') as $r) {
            foreach ($r['level'] === 'alert' ? $r['devices'] : [] as $item) {
                $name = (string) ($item['device']['alias'] ?? $item['device']['name']);
                $devices[$name] = ($devices[$name] ?? 0) + 1;
            }
        }
        foreach ($targets as $a) {
            if (isset($devices[$a['host']])) {
                $risky[] = $a['host'] . ' (' . $devices[$a['host']] . ')';
            }
        }
        if ($risky) {
            $hints[] = ['danger', t('Atakowane urządzenia z groźnymi podatnościami (w nawiasie liczba): {list}. Aktualizacja jest tu ważniejsza niż kolejna blokada.', ['list' => implode(', ', array_slice($risky, 0, 6))])];
        }
    }
    foreach (compliance_due_incidents() as $due) {
        $hints[] = [$due['state'] === 'late' ? 'danger' : 'warning', t('Incydent #{id}: {stage} - termin {date}.', ['id' => (int) $due['incident']['id'], 'stage' => $due['stage']['label'], 'date' => date('Y-m-d H:i', (int) $due['stage']['due'])])];
    }
    foreach ($kinds as $k) {
        if ($k['n'] >= 5 && $k['n'] >= count($rows) * 0.3 && $k['quiet'] >= $k['n'] * 0.8) {
            $hints[] = ['info', t('„{name}” to {n} z {all} incydentów, prawie same drobne. Jeśli to szum, podnieś minimalny poziom w Ustawienia → SIEM albo zaakceptuj ryzyko.', ['name' => $k['name'], 'n' => $k['n'], 'all' => count($rows)])];
            break;
        }
    }
    $late = 0;
    foreach ($solved as $g) {
        $late += count(array_filter($g['tasks'], 'task_is_late'));
    }
    if ($late) {
        $hints[] = ['warning', t('Zadania naprawcze po terminie: {n}. Zobacz raport zadań.', ['n' => $late])];
    }
    $undescribed = count(array_filter($important, fn ($i) => trim((string) $i['root_cause']) === ''));
    if ($undescribed) {
        $hints[] = ['info', t('Istotne incydenty bez opisanej przyczyny: {n}. Uzupełnisz je w zakładce „Przyczyna i wnioski” incydentu, także z pomocą AI.', ['n' => $undescribed])];
    }
    return array_slice($hints ?: [['success', t('Nic do poprawy: brak powracających atakujących, zaległości i luk w obsłudze.')]], 0, 14);
}

/* ====================== System ====================== */

function report_data_system(array $c): array
{
    $pdo = db();
    $from = strtotime($c['from']);
    $to = strtotime($c['to']);
    $minGap = (int) $c['f']['down_minutes'] * 60;
    $types = ['physical_servers' => t('Serwery fizyczne'), 'hypervisors' => t('Wirtualizatory'), 'network_devices' => t('Urządzenia sieciowe'), 'virtual_machines' => t('Maszyny VM')];
    $inventory = $outages = [];
    $total = $down = 0;
    $percents = [];
    foreach ($types as $type => $label) {
        $extra = $type === 'virtual_machines' ? ', power_state' : '';
        $rows = $pdo->query('SELECT id, ' . ($type === 'physical_servers' ? 'hostname' : 'name') . " AS name{$extra} FROM `{$type}`")->fetchAll(PDO::FETCH_ASSOC);
        $rows = array_filter($rows, fn ($r) => automation_is_system() || user_can('view', $type, (int) $r['id']));
        $spans = availability_load($type, array_column($rows, 'id'), $from);
        $count = ['up' => 0, 'down' => 0, 'off' => 0, 'none' => 0];
        $list = [];
        foreach ($rows as $r) {
            $id = (int) $r['id'];
            $sum = availability_summarize($spans[$id] ?? [], $from, $to);
            $state = (string) ($sum['last']['state'] ?? 'none');
            $off = strtolower((string) ($r['power_state'] ?? '')) === 'poweredoff' || ($sum['last']['detail'] ?? '') === 'wyłączona';
            $count[$state === 'paused' || ($off && $state !== 'up') ? 'off' : (isset($count[$state]) ? $state : 'none')]++;
            if ($sum['percent'] !== null && !$off) {
                $list[] = $sum['percent'];
            }
            // Wyłączona maszyna to decyzja, nie awaria.
            $gaps = array_values(array_filter($sum['outages'], fn ($o) => $o['state'] === 'down' && $o['detail'] !== 'wyłączona' && $o['to'] - $o['from'] >= $minGap));
            if ($gaps && !$off) {
                $outages[] = ['type' => $type, 'id' => $id, 'name' => entity_display_name($type, $id, (string) $r['name']), 'percent' => $sum['percent'], 'n' => count($gaps), 'seconds' => array_sum(array_map(fn ($o) => $o['to'] - $o['from'], $gaps)),
                    'last' => end($gaps), 'open' => end($gaps)['open']];
            }
        }
        $total += count($rows);
        $down += $count['down'];
        array_push($percents, ...$list);
        $inventory[] = [$label, count($rows), $count['up'], ['t' => (string) $count['down'], 'tone' => $count['down'] ? 'danger' : ''], $count['off'], $count['none'], $list ? availability_percent_label(array_sum($list) / count($list)) : '–'];
    }
    usort($outages, fn ($a, $b) => [$b['open'], $b['seconds']] <=> [$a['open'], $a['seconds']]);
    $avg = $percents ? array_sum($percents) / count($percents) : null;
    $s = [];
    $s['inventory'] = report_table([[t('Rodzaj'), 28], [t('Razem'), 12, 'r'], [t('działa'), 12, 'r'], [t('nie odpowiada'), 12, 'r'], [t('wyłączone / wstrzymane'), 12, 'r'], [t('brak danych'), 12, 'r'], [t('Dostępność w okresie'), 12, 'r']], $inventory, 20);
    $s['outages'] = report_table([[t('Urządzenie'), 32], [t('Przerwy'), 10, 'r'], [t('Łącznie'), 16, 'r'], [t('Dostępność'), 14, 'r'], [t('Ostatnia przerwa'), 28]],
        array_map(fn ($o) => [['t' => $o['name'], 'href' => entity_url($o['type'], $o['id'])], $o['n'], availability_duration((int) $o['seconds']), availability_percent_label($o['percent']),
            ['t' => date('Y-m-d H:i', (int) $o['last']['from']) . ($o['open'] ? '' : ' – ' . date('Y-m-d H:i', (int) $o['last']['to'])), 'sub' => $o['open'] ? t('trwa nadal') : '', 'tone' => $o['open'] ? 'danger' : '']], $outages),
        $c['rows'], t('W tym okresie nie było przerw dłuższych niż ustawiony próg.'));

    $canSee = fn (array $r): bool => automation_is_system() || user_can('view', (string) $r['entity_type'], (int) $r['entity_id']);
    $stmt = $pdo->prepare("SELECT entity_type, entity_id, label, COUNT(*) AS n, MAX(created_at) AS last, SUBSTRING_INDEX(GROUP_CONCAT(reason ORDER BY id DESC SEPARATOR '\n'), '\n', 1) AS reason
        FROM alert_events WHERE state = 'alert' AND created_at BETWEEN ? AND ? GROUP BY entity_type, entity_id, label ORDER BY n DESC, last DESC");
    $stmt->execute([$c['from'], $c['to']]);
    $alarms = array_filter($stmt->fetchAll(PDO::FETCH_ASSOC), $canSee);
    $active = [];
    foreach ($pdo->query("SELECT entity_type, entity_id, label FROM monitors WHERE state = 'alert' AND active = 1")->fetchAll(PDO::FETCH_ASSOC) as $m) {
        if ($canSee($m)) {
            $active[$m['entity_type'] . $m['entity_id'] . $m['label']] = true;
        }
    }
    $s['alarms'] = report_table([[t('Urządzenie'), 26], [t('Alarm'), 24], [t('Ile razy'), 9, 'r'], [t('Ostatnio'), 15], [t('Powód'), 26]],
        array_map(fn ($a) => [['t' => entity_display_name((string) $a['entity_type'], (int) $a['entity_id']), 'href' => entity_url((string) $a['entity_type'], (int) $a['entity_id'])],
            ['t' => td((string) $a['label']), 'sub' => isset($active[$a['entity_type'] . $a['entity_id'] . $a['label']]) ? t('trwa nadal') : ''], (int) $a['n'], report_when((string) $a['last']), td((string) $a['reason'])], $alarms),
        $c['rows'], t('W tym okresie nie było alarmów.'));

    $limit = max(1, (int) $c['f']['disk']);
    $full = [];
    foreach (['virtual_machines' => ['virtual_machine_partitions', 'virtual_machine_id'], 'physical_servers' => ['physical_server_partitions', 'physical_server_id']] as $type => [$table, $key]) {
        foreach ($pdo->query("SELECT {$key} AS id, mount_point, filesystem, used_percent, used_text, size_text FROM {$table} WHERE used_percent >= {$limit}")->fetchAll(PDO::FETCH_ASSOC) as $p) {
            $full[] = ['type' => $type, 'what' => t('dysk') . ' ' . ($p['mount_point'] ?: $p['filesystem']), 'pct' => (int) $p['used_percent'], 'size' => trim($p['used_text'] . ' / ' . $p['size_text'], ' /')] + $p;
        }
    }
    foreach (['virtual_machines' => ['cpu_usage_percent' => 'CPU', 'memory_usage_percent' => 'RAM'], 'hypervisors' => ['cpu_usage_percent' => 'CPU', 'memory_usage_percent' => 'RAM', 'storage_usage_percent' => t('magazyn danych')],
        'network_devices' => ['cpu_usage_percent' => 'CPU', 'memory_usage_percent' => 'RAM']] as $type => $cols) {
        foreach ($cols as $col => $what) {
            foreach ($pdo->query("SELECT id, {$col} AS pct FROM {$type} WHERE {$col} >= {$limit}")->fetchAll(PDO::FETCH_ASSOC) as $p) {
                $full[] = ['type' => $type, 'id' => (int) $p['id'], 'what' => $what, 'pct' => (int) round((float) $p['pct']), 'size' => ''];
            }
        }
    }
    $full = array_filter($full, fn ($p) => automation_is_system() || user_can('view', $p['type'], (int) $p['id']));
    usort($full, fn ($a, $b) => $b['pct'] <=> $a['pct']);
    $s['capacity'] = report_table([[t('Urządzenie'), 40], [t('Co'), 28], [t('Zajęte'), 12, 'r'], [t('Rozmiar'), 20]],
        array_map(fn ($p) => [['t' => entity_display_name($p['type'], (int) $p['id']), 'href' => entity_url($p['type'], (int) $p['id'])], $p['what'], ['t' => $p['pct'] . '%', 'tone' => $p['pct'] >= 90 ? 'danger' : 'warning'], $p['size']], $full),
        $c['rows'], t('Nic nie przekracza {n}%.', ['n' => $limit]));
    $s['capacity']['intro'] = t('Stan z ostatniego skanu, nie z całego okresu.');

    $stmt = $pdo->prepare('SELECT status, COUNT(*) AS n FROM scan_runs WHERE started_at BETWEEN ? AND ? GROUP BY status');
    $stmt->execute([$c['from'], $c['to']]);
    $runs = array_map('intval', $stmt->fetchAll(PDO::FETCH_KEY_PAIR)) + ['ok' => 0, 'warning' => 0, 'error' => 0];
    $bad = $pdo->query("SELECT t.id, t.name, t.host, t.last_message, t.last_scan_at, (SELECT MAX(r.started_at) FROM scan_runs r WHERE r.scan_target_id = t.id AND r.status IN ('ok', 'warning')) AS good
        FROM scan_targets t WHERE t.enabled = 1 AND t.last_status = 'error' ORDER BY t.last_scan_at DESC")->fetchAll(PDO::FETCH_ASSOC);
    $silent = $pdo->query("SELECT hostname, last_seen_at FROM agent_hosts WHERE scan_target_id IS NULL AND last_seen_at < NOW() - INTERVAL 1 DAY AND last_seen_at > NOW() - INTERVAL 60 DAY ORDER BY last_seen_at DESC")->fetchAll(PDO::FETCH_ASSOC);
    $s['scans'] = report_table([[t('Urządzenie'), 28], [t('Problem'), 44], [t('Ostatni dobry wynik'), 28]], array_merge(
        array_map(fn ($t) => [['t' => $t['name'], 'sub' => (string) $t['host']], ai_clip(td((string) $t['last_message']), min(400, $c['chars'])), report_when((string) $t['good']) ?: t('nigdy')], $bad),
        array_map(fn ($a) => [(string) $a['hostname'], t('Agent milczy ponad dobę'), report_when((string) $a['last_seen_at'])], $silent)), $c['rows'], t('Wszystkie urządzenia skanują się poprawnie, a agenty raportują.'));
    $s['scans']['intro'] = t('Skany w okresie: {ok} udanych, {w} z ostrzeżeniem, {e} nieudanych.', ['ok' => $runs['ok'], 'w' => $runs['warning'], 'e' => $runs['error']]);

    $flows = [];
    if (automation_is_system() || menu_allowed('automation')) {
        $visible = array_column(flow_list(), null, 'id');
        $stmt = $pdo->prepare("SELECT flow_id, MAX(flow_name) AS name, COUNT(*) AS n, SUM(status = 'error') AS errors, AVG(TIMESTAMPDIFF(SECOND, started_at, finished_at)) AS avg_s, MAX(created_at) AS last,
                SUBSTRING_INDEX(GROUP_CONCAT(IF(status = 'error', error, NULL) ORDER BY id DESC SEPARATOR '\n'), '\n', 1) AS error
            FROM flow_runs WHERE test = 0 AND created_at BETWEEN ? AND ? GROUP BY flow_id ORDER BY errors DESC, n DESC");
        $stmt->execute([$c['from'], $c['to']]);
        $flows = array_filter($stmt->fetchAll(PDO::FETCH_ASSOC), fn ($r) => automation_is_system() || user_is_admin_role() || isset($visible[(int) $r['flow_id']]));
    }
    $s['automation'] = report_table([[t('Automatyzacja'), 34], [t('Uruchomienia'), 11, 'r'], [t('Błędy'), 9, 'r'], [t('Średni czas'), 11, 'r'], [t('Ostatni błąd'), 35]],
        array_map(fn ($r) => [['t' => (string) $r['name'], 'href' => 'index.php?page=automation&view=runs&flow=' . (int) $r['flow_id']], (int) $r['n'], ['t' => (string) (int) $r['errors'], 'tone' => $r['errors'] ? 'danger' : ''],
            $r['avg_s'] !== null ? availability_duration((int) round((float) $r['avg_s'])) : '', ai_clip(td((string) $r['error']), min(300, $c['chars']))], $flows), $c['rows'], t('W tym okresie nie działała żadna automatyzacja.'));
    $s['automation']['intro'] = t('Portal trzyma ostatnie {n} uruchomień każdej automatyzacji, więc przy dłuższym okresie częste automatyzacje mają niepełną liczbę.', ['n' => FLOW_KEEP_RUNS]);

    $stmt = $pdo->prepare('SELECT AVG(cpu_pct) AS cpu, MAX(cpu_pct) AS cpu_max, AVG(mem_pct) AS mem, MAX(mem_pct) AS mem_max, MAX(disk_pct) AS disk, AVG(db_conn) AS db, MAX(db_conn) AS db_max, COUNT(*) AS n FROM portal_metrics WHERE ts BETWEEN ? AND ?');
    $stmt->execute([$c['from'], $c['to']]);
    $pm = $stmt->fetch(PDO::FETCH_ASSOC) ?: [];
    $pct = fn ($v): string => $v === null ? '–' : number_format((float) $v, 0) . '%';
    $s['portal'] = report_table([[t('Zasób'), 40], [t('Średnio'), 30, 'r'], [t('Najwięcej'), 30, 'r']], (int) ($pm['n'] ?? 0) ? [['CPU', $pct($pm['cpu']), $pct($pm['cpu_max'])], ['RAM', $pct($pm['mem']), $pct($pm['mem_max'])], [t('dysk'), '', $pct($pm['disk'])],
        [t('połączenia z bazą'), number_format((float) $pm['db'], 0), (string) (int) $pm['db_max']]] : [], 10, t('Brak próbek z tego okresu.'));

    $hints = [];
    $now = array_filter($outages, fn ($o) => $o['open']);
    if ($now) {
        $hints[] = ['danger', t('Nie odpowiada teraz: {list}.', ['list' => implode(', ', array_column(array_slice($now, 0, 8), 'name'))])];
    }
    $often = array_filter($outages, fn ($o) => $o['n'] >= 5 && !$o['open']);
    if ($often) {
        usort($often, fn ($a, $b) => $b['n'] <=> $a['n']);
        $hints[] = ['warning', t('Najczęściej traciły łączność: {list}. Sprawdź łącze, zasilanie albo obciążenie; wiele urządzeń naraz to zwykle wspólne łącze albo przerwa w pracy portalu.',
            ['list' => implode(', ', array_map(fn ($o) => $o['name'] . ' (' . $o['n'] . '×)', array_slice($often, 0, 8)))])];
    }
    foreach (array_slice(array_filter($full, fn ($p) => $p['pct'] >= 90), 0, 5) as $p) {
        $hints[] = ['danger', t('{name}: {what} zajęte w {n}%. Zwolnij miejsce albo powiększ zasób.', ['name' => entity_display_name($p['type'], (int) $p['id']), 'what' => $p['what'], 'n' => $p['pct']])];
    }
    if ($bad) {
        $hints[] = ['warning', t('Skan nie działa (urządzenia: {n}), więc dane, podatności i alarmy są tam nieaktualne: {list}.', ['n' => count($bad), 'list' => implode(', ', array_column(array_slice($bad, 0, 6), 'name'))])];
    }
    if ($silent) {
        $hints[] = ['warning', t('Agenty, które przestały raportować: {list}. Bez nich SIEM nie widzi logów tych hostów.', ['list' => implode(', ', array_column(array_slice($silent, 0, 6), 'hostname'))])];
    }
    foreach (array_filter($flows, fn ($r) => $r['errors'] >= 3 && $r['errors'] >= $r['n'] * 0.2) as $r) {
        $hints[] = ['danger', t('Automatyzacja „{name}” kończyła się błędem {e} z {n} razy.', ['name' => $r['name'], 'e' => (int) $r['errors'], 'n' => (int) $r['n']])];
    }
    if (user_type_visible('licenses') && ($lic = licenses_expiring())) {
        $hints[] = ['warning', t('Licencje do odnowienia: {n}.', ['n' => count($lic)])];
    }
    $s['hints'] = ['bullets' => array_slice($hints ?: [['success', t('Wszystko działa: brak przerw, pełnych dysków i problemów ze skanami.')]], 0, 14)];
    $alarmCount = array_sum(array_map(fn ($a) => (int) $a['n'], $alarms));
    $flowErrors = array_sum(array_map(fn ($r) => (int) $r['errors'], $flows));
    return ['kpis' => [['devices', t('Urządzenia'), $total, ''], ['down', t('Nie odpowiadają teraz'), $down, $down ? 'danger' : 'success'], ['availability', t('Średnia dostępność (%)'), $avg !== null ? (string) round($avg, 2) : '–', $avg !== null && $avg < 99 ? 'warning' : 'success'],
        ['alarms', t('Alarmy w okresie'), $alarmCount, $alarmCount ? 'warning' : 'success'], ['full', t('Zasoby ponad próg'), count($full), $full ? 'warning' : 'success'], ['scan_errors', t('Urządzenia z błędem skanu'), count($bad), $bad ? 'warning' : 'success'],
        ['flow_errors', t('Błędy automatyzacji'), $flowErrors, $flowErrors ? 'warning' : 'success']],
        'lead' => t('Urządzenia: {n}, teraz nie odpowiada: {d}. Średnia dostępność w okresie: {p}. Alarmy: {a}, urządzenia z błędem skanu: {e}.',
            ['n' => $total, 'd' => $down, 'p' => availability_percent_label($avg), 'a' => $alarmCount, 'e' => count($bad)]), 'sections' => $s];
}

/* ====================== Zadania ====================== */

function report_data_tasks(array $c): array
{
    $f = $c['f'];
    $visible = tasks_visible();
    $people = task_people_map();
    $tasks = [];
    foreach (db()->query('SELECT t.*, p.name AS project_name FROM tasks t LEFT JOIN projects p ON p.id = t.project_id ORDER BY t.end_date IS NULL, t.end_date, t.id')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $id = (int) $row['id'];
        $mine = $people[$id] ?? [];
        if (!isset($visible[$id]) || ($f['project'] !== '' && (int) $f['project'] !== (int) $row['project_id']) || ($f['priority'] !== '' && $f['priority'] !== $row['priority'])
            || ($f['person'] === 'none' && $mine) || ($f['person'] !== '' && $f['person'] !== 'none' && !array_filter($mine, fn ($p) => $p['person_type'] . ':' . $p['person_id'] === $f['person']))) {
            continue;
        }
        $tasks[$id] = $row + ['people' => $mine, 'late' => task_is_late($row)];
    }
    $in = fn (?string $at): bool => $at !== null && $at >= $c['from'] && $at <= $c['to'];
    $isDone = fn (array $t): bool => $t['status'] === 'done';
    $open = array_filter($tasks, fn ($t) => !$isDone($t));
    $late = array_filter($open, fn ($t) => $t['late']);
    $soonEnd = date('Y-m-d', time() + 7 * 86400);
    $soon = array_filter($open, fn ($t) => !$t['late'] && $t['end_date'] && $t['end_date'] <= $soonEnd);
    $done = array_filter($tasks, fn ($t) => $isDone($t) && $in((string) $t['updated_at']));
    $created = array_filter($tasks, fn ($t) => $in((string) $t['created_at']));
    $statuses = task_statuses();
    $who = fn (array $t): string => implode(', ', array_column($t['people'], 'name')) ?: '–';
    $cols = [[t('Zadanie'), 36], [t('Projekt'), 18], [t('Osoby'), 18], [t('Stan'), 12], [t('Postęp'), 7, 'r'], [t('Termin'), 9]];
    $line = fn (array $t): array => [['t' => '#' . $t['id'] . ' ' . $t['title'], 'href' => entity_url('tasks', (int) $t['id']), 'sub' => $c['detail'] === 'full' ? ai_clip((string) $t['description'], 400) : ''], (string) $t['project_name'], $who($t),
        $statuses[$t['status']] ?? $t['status'], (int) $t['progress'] . '%', ['t' => (string) $t['end_date'], 'tone' => $t['late'] ? 'danger' : '',
            'sub' => $t['late'] ? t('{n} dni po terminie', ['n' => max(1, (int) floor((time() - strtotime((string) $t['end_date'])) / 86400))]) : '']];
    $s = [];
    $s['overdue'] = report_table($cols, array_map($line, $late), $c['rows'], t('Żadne zadanie nie jest po terminie.'));
    $s['soon'] = report_table($cols, array_map($line, $soon), $c['rows'], t('W najbliższych 7 dniach nie ma terminów.'));
    $s['done'] = report_table($cols, array_map($line, $done), $c['rows'], t('W tym okresie nie zakończono zadań.'));
    $s['done']['intro'] = t('Liczy się data ostatniej zmiany zakończonego zadania.');
    $s['created'] = report_table($cols, array_map($line, $created), $c['rows'], t('W tym okresie nie dodano zadań.'));
    $s['list'] = report_table($cols, array_map($line, $open), max(500, $c['rows']));
    $byPerson = $byProject = [];
    foreach ($tasks as $id => $t) {
        $add = function (array &$box, string $key, string $name) use ($t, $id, $isDone, $done): void {
            $box[$key] ??= ['name' => $name, 'open' => 0, 'late' => 0, 'done' => 0, 'progress' => []];
            $box[$key]['open'] += $isDone($t) ? 0 : 1;
            $box[$key]['late'] += $t['late'] ? 1 : 0;
            $box[$key]['done'] += isset($done[$id]) ? 1 : 0;
            $box[$key]['progress'][] = (int) $t['progress'];
        };
        foreach ($t['people'] ?: [['person_type' => 'none', 'person_id' => 0, 'name' => t('bez przypisanej osoby')]] as $p) {
            $add($byPerson, $p['person_type'] . ':' . $p['person_id'], (string) $p['name']);
        }
        $add($byProject, (string) $t['project_id'], (string) $t['project_name']);
    }
    foreach (['people' => [$byPerson, t('Osoba')], 'projects' => [$byProject, t('Projekt')]] as $key => [$box, $label]) {
        $box = array_filter($box, fn ($b) => $b['open'] || $b['done']);
        uasort($box, fn ($a, $b) => [$b['late'], $b['open']] <=> [$a['late'], $a['open']]);
        $s[$key] = report_table([[$label, 40], [t('niezakończone'), 15, 'r'], [t('po terminie'), 15, 'r'], [t('zakończone w okresie'), 15, 'r'], [t('Średni postęp'), 15, 'r']],
            array_map(fn ($b) => [$b['name'], $b['open'], ['t' => (string) $b['late'], 'tone' => $b['late'] ? 'danger' : ''], $b['done'], round(array_sum($b['progress']) / count($b['progress'])) . '%'], $box), $c['rows']);
    }
    $security = [];
    if (isset($c['want']['security'])) {
        $links = db()->query("SELECT pt.task_id, p.kind, p.ref_key FROM remediation_plan_tasks pt JOIN remediation_plans p ON p.id = pt.plan_id")->fetchAll(PDO::FETCH_ASSOC);
        foreach (db()->query('SELECT task_id, id FROM siem_incidents WHERE task_id IS NOT NULL')->fetchAll(PDO::FETCH_ASSOC) as $i) {
            $links[] = ['task_id' => $i['task_id'], 'kind' => 'incident', 'ref_key' => $i['id']];
        }
        foreach ($links as $l) {
            if (isset($tasks[(int) $l['task_id']]) && !$isDone($tasks[(int) $l['task_id']])) {
                $row = $line($tasks[(int) $l['task_id']]);
                $row[1] = $l['kind'] === 'incident' ? t('Incydent #{id}', ['id' => $l['ref_key']]) : t('Ryzyko #{id}', ['id' => $l['ref_key']]);
                $security[(int) $l['task_id']] = $row;
            }
        }
    }
    $s['security'] = report_table(array_replace($cols, [1 => [t('Skąd'), 18]]), $security, $c['rows'], t('Brak niezakończonych zadań z planów naprawczych.'));
    $nobody = array_filter($open, fn ($t) => !$t['people']);
    $noDate = array_filter($open, fn ($t) => !$t['end_date']);
    $stale = array_filter($open, fn ($t) => $t['status'] === 'in_progress' && strtotime((string) $t['updated_at']) < time() - 14 * 86400);
    $ids = fn (array $list): string => implode(', ', array_map(fn ($t) => '#' . $t['id'], array_slice($list, 0, 8))) . (count($list) > 8 ? ' …' : '');
    $hints = [];
    $lateHigh = array_filter($late, fn ($t) => $t['priority'] === 'high');
    if ($lateHigh) {
        $hints[] = ['danger', t('Po terminie są zadania o wysokim priorytecie: {list}.', ['list' => $ids($lateHigh)])];
    }
    if ($nobody) {
        $hints[] = ['warning', t('Zadania bez osoby: {n} ({list}). Nikt nie dostanie o nich przypomnienia.', ['n' => count($nobody), 'list' => $ids($nobody)])];
    }
    if ($stale) {
        $hints[] = ['warning', t('W trakcie, ale bez zmian od 14 dni: {list}. Zapytaj, co je blokuje.', ['list' => $ids($stale)])];
    }
    if ($noDate) {
        $hints[] = ['info', t('Bez terminu: {n} ({list}).', ['n' => count($noDate), 'list' => $ids($noDate)])];
    }
    if (count($created) > count($done) && count($created) >= 5) {
        $hints[] = ['info', t('Zadań przybywa szybciej, niż ubywa: dodano {a}, zakończono {b}.', ['a' => count($created), 'b' => count($done)])];
    }
    $s['hints'] = ['bullets' => $hints ?: [['success', t('Zadania są pod kontrolą: brak zaległości, wszystkie mają osobę i termin.')]]];
    $progress = $open ? round(array_sum(array_map(fn ($t) => (int) $t['progress'], $open)) / count($open)) : 0;
    return ['kpis' => [['open', t('Niezakończone'), count($open), ''], ['overdue', t('Po terminie'), count($late), $late ? 'danger' : 'success'], ['soon', t('Termin w 7 dni'), count($soon), $soon ? 'warning' : ''], ['done', t('Zakończone w okresie'), count($done), 'success'],
        ['created', t('Dodane w okresie'), count($created), ''], ['unassigned', t('Bez osoby'), count($nobody), $nobody ? 'warning' : 'success']],
        'lead' => t('Niezakończonych zadań: {n} (średni postęp {p}%), po terminie: {l}. W tym okresie zakończono {d}, a dodano {c}.', ['n' => count($open), 'p' => $progress, 'l' => count($late), 'd' => count($done), 'c' => count($created)]), 'sections' => $s];
}

/* ====================== Zużycie AI ====================== */

function report_data_ai(array $c): array
{
    $rows = ai_usage_rows($c['from'], $c['to'], $c['f']['module']);
    $modules = ai_usage_modules();
    $name = fn (array $r): string => $modules[$r['module']] ?? $r['module'];
    $task = function (array $r) use ($name): string {
        return match ($r['module']) {
            'automation' => ($r['label'] ?: t('automatyzacja sprzed dziennika zużycia')) . ($r['step'] !== '' ? ' → ' . $r['step'] : ''),
            'incident' => t('Incydent #{id}', ['id' => (int) $r['ref_id']]) . ($r['label'] !== '' ? ': ' . siem_rule_label(['rule_name' => $r['label']]) : ''),
            default => $r['label'] !== '' ? $r['label'] : $name($r),
        };
    };
    $tokens = fn (array $r): int => (int) $r['input_tokens'] + (int) $r['output_tokens'] + (int) $r['cache_read_tokens'] + (int) $r['cache_write_tokens'];
    $cost = array_sum(array_map(fn ($r) => (float) $r['cost_usd'], $rows));
    $failed = array_filter($rows, fn ($r) => $r['status'] !== 'ok');
    $sum = function (callable $key) use ($rows, $tokens): array {
        $out = [];
        foreach ($rows as $r) {
            $k = $key($r);
            $out[$k] ??= ['name' => $k, 'module' => $r['module'], 'n' => 0, 'cost' => 0.0, 'in' => 0, 'out' => 0, 'tokens' => 0, 'ref' => (int) $r['ref_id'], 'last' => ''];
            $out[$k]['n']++;
            $out[$k]['cost'] += (float) $r['cost_usd'];
            $out[$k]['in'] += (int) $r['input_tokens'] + (int) $r['cache_read_tokens'] + (int) $r['cache_write_tokens'];
            $out[$k]['out'] += (int) $r['output_tokens'];
            $out[$k]['tokens'] += $tokens($r);
            $out[$k]['last'] = max($out[$k]['last'], (string) $r['created_at']);
        }
        uasort($out, fn ($a, $b) => [$b['cost'], $b['n']] <=> [$a['cost'], $a['n']]);
        return $out;
    };
    $share = fn (float $v): string => $cost > 0 ? round($v * 100 / $cost) . '%' : '–';
    $cols = fn (string $first): array => [[$first, 40], [t('Zapytania'), 10, 'r'], [t('Tokeny na wejściu'), 13, 'r'], [t('Tokeny na wyjściu'), 13, 'r'], [t('Koszt'), 14, 'r'], [t('Udział'), 10, 'r']];
    $line = fn (array $g): array => [$g['name'], $g['n'], report_num($g['in']), report_num($g['out']), report_usd($g['cost']), $share($g['cost'])];
    $colors = [...CHART_COLORS, '#4a3aa7'];
    $series = [];
    foreach (array_keys($modules) as $i => $key) {
        $series[$key] = [$modules[$key], $colors[$i] ?? '#9aa0a6'];
    }
    $byModule = $sum($name);
    $byTask = $sum($task);
    $s = [];
    $s['trend'] = ['chart' => report_stack($c['from'], $c['to'], array_map(fn ($r) => [(string) $r['created_at'], (string) $r['module'], (float) $r['cost_usd']], $rows), $series, 'USD'), 'intro' => t('Koszt w USD według modułów.')];
    $s['modules'] = report_table($cols(t('Moduł')), array_map($line, $byModule), 20);
    $s['tasks'] = report_table($cols(t('Zadanie')), array_map(function ($g) use ($line, $modules) {
        $row = $line($g);
        $row[0] = ['t' => $g['name'], 'sub' => $modules[$g['module']] ?? $g['module'], 'href' => $g['module'] === 'automation' && $g['ref'] ? 'index.php?page=automation&view=editor&id=' . $g['ref'] : ($g['module'] === 'incident' && $g['ref'] ? 'index.php?page=incidents&id=' . $g['ref'] : '')];
        return $row;
    }, $byTask), $c['rows']);
    $s['models'] = report_table($cols(t('Model')), array_map($line, $sum(fn ($r) => $r['model'] ?: t('nieznany (sprzed dziennika zużycia)'))), 20);
    $s['users'] = report_table($cols(t('Kto zlecił')), array_map($line, $sum(fn ($r) => $r['requested_by'] ?: '–')), $c['rows']);
    $callCols = [[t('Kiedy'), 14], [t('Moduł'), 18], [t('Zadanie'), 38], [t('Tokeny'), 10, 'r'], [t('Czas'), 8, 'r'], [t('Koszt'), 12, 'r']];
    $call = fn (array $r): array => [report_when((string) $r['created_at']), $name($r), $task($r), report_num($tokens($r)), $r['ms'] !== null ? round($r['ms'] / 1000) . ' s' : '', report_usd((float) $r['cost_usd'])];
    $top = $rows;
    usort($top, fn ($a, $b) => (float) $b['cost_usd'] <=> (float) $a['cost_usd']);
    $s['top'] = report_table($callCols, array_map($call, array_slice($top, 0, 10)), 10);
    $s['errors'] = report_table([[t('Kiedy'), 16], [t('Moduł'), 22], [t('Zadanie'), 38], [t('Co się stało'), 24]], array_map(fn ($r) => [report_when((string) $r['created_at']), $name($r), $task($r),
        ['error' => t('błąd połączenia albo odmowa API'), 'refusal' => t('model odmówił odpowiedzi'), 'max_tokens' => t('odpowiedź ucięta')][$r['status']] ?? $r['status']], array_reverse($failed)), $c['rows'], t('Wszystkie zapytania się udały.'));
    $s['list'] = report_table($callCols, array_map($call, array_reverse($rows)), max(500, $c['rows']));

    $days = max(1 / 24, (strtotime($c['to']) - strtotime($c['from'])) / 86400);
    // Prognoza od pierwszego zapytania w okresie: AI włączone wczoraj nie ma się dzielić przez 30 dni.
    $since = $rows ? max(1, (strtotime($c['to']) - strtotime((string) $rows[0]['created_at'])) / 86400) : $days;
    $month = $cost / min($days < 1 ? 1 : $days, $since) * 30;
    $hints = [];
    if ($byTask && $cost > 0) {
        $g = reset($byTask);
        if ($g['cost'] >= $cost * 0.4 && count($byTask) > 1) {
            $hints[] = ['info', t('Najwięcej kosztuje „{name}”: {cost} ({share}), średnio {avg} za zapytanie.', ['name' => $g['name'], 'cost' => report_usd($g['cost']), 'share' => $share($g['cost']), 'avg' => report_usd($g['cost'] / $g['n'])])];
        }
        foreach ($byTask as $g) {
            if ($g['module'] === 'automation' && $g['n'] >= 5 && $g['in'] / $g['n'] > 30000) {
                $hints[] = ['warning', t('„{name}” wysyła średnio {n} tokenów. Skróć dane blokiem „Skrót danych dla AI” przed krokiem AI albo pobieraj mniej wpisów.', ['name' => $g['name'], 'n' => report_num($g['in'] / $g['n'])])];
            }
            if ($g['module'] === 'automation' && $g['n'] / $since >= 100) {
                $hints[] = ['warning', t('„{name}” pyta AI około {n} razy dziennie. Dodaj warunek przed krokiem AI, żeby pomijać drobne zdarzenia, albo rzadszy harmonogram.', ['name' => $g['name'], 'n' => report_num($g['n'] / $since)])];
            }
        }
    }
    if (count($failed) >= 3 && count($failed) >= count($rows) * 0.05) {
        $hints[] = ['warning', t('Nieudane zapytania: {n} z {all}. Sprawdź limity i środki na koncie API.', ['n' => count($failed), 'all' => count($rows)])];
    }
    $s['hints'] = ['bullets' => array_slice($hints ?: [['success', $rows ? t('Zużycie jest równomierne, nic nie wymaga zmian.') : t('W tym okresie nikt nie używał AI.')]], 0, 10)];
    return ['kpis' => [['cost_usd', t('Koszt (USD)'), (string) round($cost, 2), ''], ['calls', t('Zapytania'), count($rows), ''], ['tokens', t('Tokeny'), array_sum(array_map($tokens, $rows)), ''],
        ['avg_usd', t('Średnio za zapytanie (USD)'), (string) ($rows ? round($cost / count($rows), 4) : 0), ''], ['month_usd', t('Prognoza na 30 dni (USD)'), (string) ($rows ? round($month, 2) : 0), ''], ['errors', t('Nieudane'), count($failed), $failed ? 'warning' : 'success']],
        'lead' => $rows ? t('Zapytania do AI w tym okresie: {n}, koszt: {cost}. Najwięcej: {name} ({share}). W tym tempie miesiąc kosztuje około {month}.',
            ['n' => count($rows), 'cost' => report_usd($cost), 'name' => reset($byModule)['name'], 'share' => $share(reset($byModule)['cost']), 'month' => report_usd($month)])
            . ' ' . t('Koszt liczony z cennika API, rachunek dostawcy może się nieznacznie różnić.') : t('W tym okresie nikt nie używał AI.'), 'sections' => $s];
}

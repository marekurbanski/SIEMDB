<?php

/**
 * Automatyzacja: własny silnik przepływów portalu (zastąpił n8n w 3.0.0).
 *
 *  - Przepływ to graf bloków zapisany przez edytor (Drawflow) w tabeli flows: jeden wyzwalacz i dowolne kroki.
 *    Strzałka idzie z wyjścia bloku do wejścia następnego; blok może mieć kilka wyjść (warunek: tak / nie).
 *  - Uruchomienie (flow_runs) wykonuje osobny proces cli/flow-run.php, krok po kroku, z uprawnieniami właściciela
 *    przepływu (konto systemowe = administratorzy). Stan (wyniki kroków, zmienne, pętle, kolejka) jest zapisywany
 *    po każdym kroku, więc krok może czekać (pauza, zgoda w portalu, wynik skryptu RCE) i wrócić później.
 *  - Dane między krokami: {{ trigger.pole }}, {{ prev.pole }} (poprzedni krok), {{ steps.3.pole }} (krok #3),
 *    {{ vars.nazwa }}, {{ loop.item }}, {{ now }}; filtry po "|", np. {{ steps.2.items | count }}.
 *  - Wyzwalacze: harmonogram (cli/notify.php co minutę), zdarzenia portalu (automation_emit), ręcznie, API.
 *  - Bezpieczeństwo: limity kroków i powtórzeń, głębokość łańcucha zdarzeń, skrypt wybrany przez AI tylko z listy
 *    dozwolonych w bloku, zmienne skryptu sprawdzane wzorcem, kroki z "Wymagaj zgody" czekają na decyzję człowieka.
 */

const FLOW_MAX_STEPS = 1000;        // kroków w jednym uruchomieniu
const FLOW_MAX_LOOP = 1000;         // powtórzeń jednej pętli
const FLOW_MAX_PARALLEL = 5;        // uruchomień wykonywanych naraz
const FLOW_FAST_PARALLEL = 3;       // dodatkowe miejsca tylko dla szybkich reakcji (zdarzenie, bez kroków AI)
const FLOW_MAX_DEPTH = 3;           // przepływ uruchomiony zdarzeniem z innego przepływu (łańcuch)
const FLOW_MAX_QUEUED = 50;         // czekających uruchomień jednego przepływu (zalew zdarzeń)
const FLOW_MAX_QUEUED_FAST = 500;   // to samo dla szybkich reakcji: przy ataku z wielu adresów każdy ma zostać obsłużony
const FLOW_KEEP_RUNS = 200;         // historia na przepływ
const FLOW_MAX_NODES = 200;
const FLOW_TRIGGER_EVENTS = [
    'incident.created' => 'trigger.incident', 'incident.updated' => 'trigger.incident', 'incident.escalated' => 'trigger.incident',
    'alert.raised' => 'trigger.alert', 'alert.resolved' => 'trigger.alert',
    'rce.finished' => 'trigger.rce', 'scan.finished' => 'trigger.scan', 'health.changed' => 'trigger.health',
];

function migrate_flows(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS flows (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        description TEXT NULL,
        enabled TINYINT(1) NOT NULL DEFAULT 0,
        owner_user_id INT NULL,
        graph MEDIUMTEXT NOT NULL,
        trigger_type VARCHAR(40) NULL,
        trigger_config TEXT NULL,
        next_run_at DATETIME NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        last_run_at DATETIME NULL,
        last_status VARCHAR(12) NULL,
        INDEX idx_flows_trigger (enabled, trigger_type)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS flow_runs (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        flow_id INT NOT NULL,
        flow_name VARCHAR(190) NOT NULL,
        trigger_type VARCHAR(40) NOT NULL,
        trigger_label VARCHAR(255) NULL,
        test TINYINT(1) NOT NULL DEFAULT 0,
        status VARCHAR(12) NOT NULL DEFAULT 'queued',
        depth TINYINT NOT NULL DEFAULT 0,
        graph MEDIUMTEXT NOT NULL,
        context MEDIUMTEXT NOT NULL,
        steps INT NOT NULL DEFAULT 0,
        error VARCHAR(1000) NULL,
        requested_by VARCHAR(190) NULL,
        created_at DATETIME NOT NULL,
        started_at DATETIME NULL,
        updated_at DATETIME NULL,
        finished_at DATETIME NULL,
        wait_until DATETIME NULL,
        INDEX idx_flow_runs_flow (flow_id, id),
        INDEX idx_flow_runs_status (status, wait_until)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS flow_run_steps (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        run_id BIGINT NOT NULL,
        node_id INT NOT NULL,
        node_type VARCHAR(40) NOT NULL,
        node_label VARCHAR(190) NULL,
        status VARCHAR(12) NOT NULL,
        port TINYINT NULL,
        output MEDIUMTEXT NULL,
        error VARCHAR(1000) NULL,
        started_at DATETIME NOT NULL,
        finished_at DATETIME NULL,
        ms INT NULL,
        INDEX idx_flow_run_steps_run (run_id, id)
    ) {$charset}");
    // Ostatni opis dla agenta AI - widoczny w edytorze, żeby można było go poprawić i zbudować schemat od nowa.
    // Sprawdzenie bez pamięci podręcznej table_has_column: migracja może przejść dwa razy w jednym procesie.
    if (!$pdo->query("SHOW COLUMNS FROM flow_runs LIKE 'fast'")->fetch()) {
        $pdo->exec('ALTER TABLE flow_runs ADD COLUMN fast TINYINT(1) NOT NULL DEFAULT 0');
    }
    if (!$pdo->query("SHOW COLUMNS FROM flows LIKE 'ai_prompt'")->fetch()) {
        $pdo->exec('ALTER TABLE flows ADD COLUMN ai_prompt MEDIUMTEXT NULL, ADD COLUMN ai_prompt_at DATETIME NULL');
    }
}

/** Zapamiętuje opis, z którego agent AI zbudował schemat tej automatyzacji. */
function flow_store_prompt(int $flowId, string $prompt): void
{
    $prompt = trim($prompt);
    if ($flowId > 0 && $prompt !== '') {
        db()->prepare('UPDATE flows SET ai_prompt = ?, ai_prompt_at = NOW() WHERE id = ?')->execute([mb_substr($prompt, 0, FLOW_AGENT_PROMPT_MAX), $flowId]);
    }
}

/* ====================== Wyrażenia {{ … }} ====================== */

/** Szablon: jedno wyrażenie na całe pole daje wartość (lista, liczba, plik), w tekście - jej zapis tekstowy. */
function flow_tpl(mixed $tpl, array $ctx): mixed
{
    if (!is_string($tpl)) {
        return $tpl;
    }
    if (preg_match('/^\s*\{\{(.+?)\}\}\s*$/s', $tpl, $m) && substr_count($tpl, '{{') === 1) {
        return flow_expr($m[1], $ctx);
    }
    if (!str_contains($tpl, '{{')) {
        return $tpl;
    }
    return preg_replace_callback('/\{\{(.+?)\}\}/s', fn ($m) => flow_str(flow_expr($m[1], $ctx)), $tpl);
}

function flow_text(mixed $tpl, array $ctx): string
{
    return flow_str(flow_tpl($tpl, $ctx));
}

function flow_is_file(mixed $v): bool
{
    return is_array($v) && !empty($v['_file']) && isset($v['data'], $v['name']);
}

function flow_json(mixed $v, bool $pretty = true): string
{
    return (string) json_encode(flow_strip_files($v), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR | ($pretty ? JSON_PRETTY_PRINT : 0));
}

/** Zapis tekstowy wartości (w wiadomości, w poleceniu dla AI). Plik = jego nazwa, nie treść. */
function flow_str(mixed $v): string
{
    return match (true) {
        $v === null => '',
        is_bool($v) => $v ? 'true' : 'false',
        is_scalar($v) => (string) $v,
        flow_is_file($v) => (string) $v['name'],
        default => flow_json($v),
    };
}

/** Kopia danych bez treści plików (do podglądu, historii i polecenia dla AI). */
function flow_strip_files(mixed $v, int $depth = 0): mixed
{
    if (!is_array($v) || $depth > 30) {
        return $v;
    }
    if (flow_is_file($v)) {
        return ['name' => $v['name'], 'mime' => $v['mime'] ?? '', 'size' => (int) ($v['size'] ?? 0)];
    }
    foreach ($v as $k => $item) {
        $v[$k] = flow_strip_files($item, $depth + 1);
    }
    return $v;
}

/** Dzieli tekst po znaku poza cudzysłowami. */
function flow_split_outside_quotes(string $s, string $sep): array
{
    $parts = [];
    $buf = '';
    $quote = '';
    $len = strlen($s);
    for ($i = 0; $i < $len; $i++) {
        $ch = $s[$i];
        if ($quote !== '') {
            if ($ch === $quote) {
                $quote = '';
            }
            $buf .= $ch;
        } elseif ($ch === '"' || $ch === "'") {
            $quote = $ch;
            $buf .= $ch;
        } elseif ($ch === $sep) {
            $parts[] = $buf;
            $buf = '';
        } else {
            $buf .= $ch;
        }
    }
    $parts[] = $buf;
    return $parts;
}

function flow_unquote(string $s): string
{
    $s = trim($s);
    if (strlen($s) >= 2 && ($s[0] === '"' || $s[0] === "'") && substr($s, -1) === $s[0]) {
        return stripcslashes(substr($s, 1, -1));
    }
    return $s;
}

function flow_expr(string $expr, array $ctx): mixed
{
    $parts = flow_split_outside_quotes($expr, '|');
    $value = flow_path(trim((string) array_shift($parts)), $ctx);
    foreach ($parts as $filter) {
        $args = flow_split_outside_quotes(trim($filter), ':');
        $name = strtolower(trim((string) array_shift($args)));
        $args = array_map('flow_unquote', $args);
        $value = flow_filter($name, $value, $args);
    }
    return $value;
}

/** Ścieżka: trigger.title, steps.3.items.0.name, steps.3.items[0], "tekst", 42, now. */
function flow_path(string $path, array $ctx): mixed
{
    if ($path === '') {
        return null;
    }
    if ($path[0] === '"' || $path[0] === "'") {
        return flow_unquote($path);
    }
    if (is_numeric($path)) {
        return $path + 0;
    }
    $lower = strtolower($path);
    if (in_array($lower, ['true', 'false', 'null'], true)) {
        return ['true' => true, 'false' => false, 'null' => null][$lower];
    }
    $path = preg_replace('/\[(\d+)\]/', '.$1', $path);
    $segments = explode('.', $path);
    $root = array_shift($segments);
    $value = match ($root) {
        'now' => date('Y-m-d H:i:s'),
        'today' => date('Y-m-d'),
        default => $ctx[$root] ?? null,
    };
    foreach ($segments as $seg) {
        if ($seg === '') {
            continue;
        }
        if (is_array($value) && array_key_exists($seg, $value)) {
            $value = $value[$seg];
        } elseif (is_array($value) && $seg === 'length') {
            $value = count($value);
        } else {
            return null;
        }
    }
    return $value;
}

function flow_filter(string $name, mixed $v, array $args): mixed
{
    $list = fn ($x) => is_array($x) ? array_values($x) : ($x === null || $x === '' ? [] : [$x]);
    switch ($name) {
        case 'json': return flow_json($v);
        case 'text': return flow_str($v);
        case 'upper': return mb_strtoupper(flow_str($v));
        case 'lower': return mb_strtolower(flow_str($v));
        case 'trim': return trim(flow_str($v));
        case 'count': return is_array($v) ? count($v) : ($v === null || $v === '' ? 0 : 1);
        case 'first': return $list($v)[0] ?? null;
        case 'last': $l = $list($v); return $l ? $l[count($l) - 1] : null;
        case 'keys': return is_array($v) ? array_keys($v) : [];
        case 'lines': return array_values(array_filter(array_map('trim', preg_split('/\r?\n/', flow_str($v))), fn ($s) => $s !== ''));
        case 'join': return implode($args[0] ?? ', ', array_map('flow_str', $list($v)));
        case 'default': return $v === null || $v === '' || $v === [] ? ($args[0] ?? '') : $v;
        case 'number': return is_numeric($v) ? $v + 0 : 0;
        case 'round': return round((float) $v, (int) ($args[0] ?? 0));
        case 'replace': return str_replace($args[0] ?? '', $args[1] ?? '', flow_str($v));
        case 'date':
            $ts = is_numeric($v) ? (int) $v : strtotime(flow_str($v));
            return $ts ? date($args[0] ?? 'Y-m-d H:i', $ts) : '';
        case 'slice':
            $start = (int) ($args[0] ?? 0);
            $len = isset($args[1]) && $args[1] !== '' ? (int) $args[1] : null;
            return is_array($v) ? array_slice(array_values($v), $start, $len) : mb_substr(flow_str($v), $start, $len);
        case 'pluck':
            $field = $args[0] ?? '';
            return array_map(fn ($i) => is_array($i) ? flow_path('x.' . $field, ['x' => $i]) : null, $list($v));
    }
    return $v;
}

/* ====================== Warunki ====================== */

function flow_operators(): array
{
    return [
        'eq' => t('równa się'), 'ne' => t('różne od'), 'gt' => '>', 'ge' => '≥', 'lt' => '<', 'le' => '≤',
        'contains' => t('zawiera'), 'not_contains' => t('nie zawiera'), 'starts' => t('zaczyna się od'), 'ends' => t('kończy się na'),
        'regex' => t('pasuje do wzorca (regex)'), 'empty' => t('jest puste'), 'not_empty' => t('nie jest puste'),
    ];
}

function flow_cond(array $row, array $ctx): bool
{
    $left = flow_tpl((string) ($row['left'] ?? ''), $ctx);
    $right = flow_tpl((string) ($row['right'] ?? ''), $ctx);
    $op = (string) ($row['op'] ?? 'eq');
    $isEmpty = fn ($x) => $x === null || $x === '' || $x === [] || $x === false;
    if ($op === 'empty') {
        return $isEmpty($left);
    }
    if ($op === 'not_empty') {
        return !$isEmpty($left);
    }
    $l = flow_str($left);
    $r = flow_str($right);
    $numeric = is_numeric($l) && is_numeric($r);
    return match ($op) {
        'eq' => $numeric ? (float) $l == (float) $r : $l === $r,
        'ne' => $numeric ? (float) $l != (float) $r : $l !== $r,
        'gt' => $numeric ? (float) $l > (float) $r : strcmp($l, $r) > 0,
        'ge' => $numeric ? (float) $l >= (float) $r : strcmp($l, $r) >= 0,
        'lt' => $numeric ? (float) $l < (float) $r : strcmp($l, $r) < 0,
        'le' => $numeric ? (float) $l <= (float) $r : strcmp($l, $r) <= 0,
        'contains' => is_array($left) ? in_array($r, array_map('flow_str', $left), true) : ($r === '' || mb_stripos($l, $r) !== false),
        'not_contains' => is_array($left) ? !in_array($r, array_map('flow_str', $left), true) : ($r !== '' && mb_stripos($l, $r) === false),
        'starts' => $r === '' || mb_stripos($l, $r) === 0,
        'ends' => $r === '' || mb_strtolower(mb_substr($l, -mb_strlen($r))) === mb_strtolower($r),
        'regex' => flow_regex_match($r, $l),
        default => false,
    };
}

function flow_regex(string $pattern): string
{
    $pattern = trim($pattern);
    if ($pattern !== '' && preg_match('~^([/#~!%]).+\1[imsxuU]*$~s', $pattern)) {
        return $pattern;
    }
    return '~' . str_replace('~', '\~', $pattern) . '~u';
}

function flow_regex_match(string $pattern, string $subject): bool
{
    return $pattern !== '' && @preg_match(flow_regex($pattern), $subject) === 1;
}

function flow_conds(array $rows, string $mode, array $ctx): bool
{
    $rows = array_values(array_filter($rows, fn ($r) => is_array($r) && trim((string) ($r['left'] ?? '')) !== ''));
    if (!$rows) {
        return true;
    }
    foreach ($rows as $row) {
        $ok = flow_cond($row, $ctx);
        if ($mode === 'any' && $ok) {
            return true;
        }
        if ($mode !== 'any' && !$ok) {
            return false;
        }
    }
    return $mode !== 'any';
}

/* ====================== Harmonogram (cron) ====================== */

function flow_cron_field(string $field, int $value, int $min, int $max): bool
{
    foreach (explode(',', $field) as $part) {
        $step = 1;
        if (str_contains($part, '/')) {
            [$part, $s] = explode('/', $part, 2);
            $step = max(1, (int) $s);
        }
        if ($part === '*' || $part === '') {
            [$from, $to] = [$min, $max];
        } elseif (str_contains($part, '-')) {
            [$from, $to] = array_map('intval', explode('-', $part, 2));
        } else {
            $from = (int) $part;
            $to = $step > 1 ? $max : $from;
        }
        if ($value >= $from && $value <= $to && ($value - $from) % $step === 0) {
            return true;
        }
    }
    return false;
}

function flow_cron_valid(string $expr): bool
{
    $f = preg_split('/\s+/', trim($expr));
    if (count($f) !== 5) {
        return false;
    }
    // Zakresy pól: minuta, godzina, dzień miesiąca, miesiąc, dzień tygodnia (0 i 7 = niedziela).
    $ranges = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
    foreach ($f as $i => $field) {
        if (!preg_match('~^(\*|\d{1,2}(-\d{1,2})?)(/\d{1,2})?(,(\*|\d{1,2}(-\d{1,2})?)(/\d{1,2})?)*$~', $field)) {
            return false;
        }
        preg_match_all('~(?<![/\d])\d{1,2}~', $field, $m);
        foreach ($m[0] as $n) {
            if ((int) $n < $ranges[$i][0] || (int) $n > $ranges[$i][1]) {
                return false;
            }
        }
    }
    return true;
}

/** Najbliższy czas (od następnej minuty) pasujący do wyrażenia cron; null = brak w ciągu roku. */
function flow_cron_next(string $expr, int $from): ?int
{
    if (!flow_cron_valid($expr)) {
        return null;
    }
    [$mi, $ho, $dom, $mon, $dow] = preg_split('/\s+/', trim($expr));
    $t = $from - $from % 60 + 60;
    $limit = $from + 366 * 86400;
    while ($t <= $limit) {
        $d = getdate($t);
        $domAny = $dom === '*';
        $dowAny = $dow === '*';
        $dayDom = flow_cron_field($dom, $d['mday'], 1, 31);
        $dayDow = flow_cron_field($dow, $d['wday'], 0, 7) || ($d['wday'] === 0 && flow_cron_field($dow, 7, 0, 7));
        $dayOk = $domAny && $dowAny ? true : ($domAny ? $dayDow : ($dowAny ? $dayDom : $dayDom || $dayDow));
        if (!flow_cron_field($mon, $d['mon'], 1, 12) || !$dayOk) {
            $t = mktime(0, 0, 0, $d['mon'], $d['mday'] + 1, $d['year']);
            continue;
        }
        if (!flow_cron_field($ho, $d['hours'], 0, 23)) {
            $t = mktime($d['hours'] + 1, 0, 0, $d['mon'], $d['mday'], $d['year']);
            continue;
        }
        if (flow_cron_field($mi, $d['minutes'], 0, 59)) {
            return $t;
        }
        $t += 60;
    }
    return null;
}

/** Wyrażenie cron z ustawień bloku harmonogramu (dzień, tydzień, własne); przy "co N minut" null. */
function flow_schedule_cron(array $cfg): ?string
{
    $mode = (string) ($cfg['mode'] ?? 'daily');
    [$h, $m] = array_map('intval', array_pad(explode(':', (string) ($cfg['time'] ?? '07:00')), 2, 0));
    $h = max(0, min(23, $h));
    $m = max(0, min(59, $m));
    return match ($mode) {
        'daily' => "{$m} {$h} * * *",
        'weekly' => "{$m} {$h} * * " . (implode(',', array_map('intval', array_filter((array) ($cfg['days'] ?? []), 'is_numeric'))) ?: '1'),
        'cron' => trim((string) ($cfg['cron'] ?? '')),
        default => null,
    };
}

function flow_schedule_next(array $cfg, int $from): ?int
{
    if (($cfg['mode'] ?? '') === 'interval') {
        $every = max(1, min(10080, (int) ($cfg['every'] ?? 60)));
        return $from - $from % 60 + $every * 60;
    }
    $cron = flow_schedule_cron($cfg);
    return $cron !== null ? flow_cron_next($cron, $from) : null;
}

/* ====================== Graf ====================== */

/** Bloki grafu Drawflow: id => blok (name = rodzaj, data = ustawienia, outputs = połączenia). */
function flow_graph_nodes(array $graph): array
{
    $data = $graph['drawflow']['Home']['data'] ?? [];
    $nodes = [];
    foreach ((array) $data as $node) {
        if (is_array($node) && isset($node['id'], $node['name'])) {
            $nodes[(int) $node['id']] = $node;
        }
    }
    return $nodes;
}

/** Cele wyjścia $port (1..n) bloku: lista id bloków w kolejności dodania. */
function flow_targets(array $node, int $port): array
{
    $out = [];
    foreach ((array) ($node['outputs']['output_' . $port]['connections'] ?? []) as $c) {
        if (isset($c['node'])) {
            $out[] = (int) $c['node'];
        }
    }
    return $out;
}

function flow_node_label(array $node): string
{
    $label = trim((string) ($node['data']['_label'] ?? ''));
    return $label !== '' ? $label : (string) (flow_catalog()[$node['name']]['label'] ?? $node['name']);
}

/**
 * Sprawdza i czyści graf z edytora: znane bloki, jeden wyzwalacz, pola tylko z katalogu, połączenia do istniejących
 * bloków. Zwraca [graf, blok wyzwalacza].
 */
function flow_graph_clean(array $graph): array
{
    $catalog = flow_catalog();
    $nodes = flow_graph_nodes($graph);
    if (count($nodes) > FLOW_MAX_NODES) {
        throw new RuntimeException(t('Za dużo bloków (limit {n}).', ['n' => FLOW_MAX_NODES]));
    }
    $clean = [];
    $trigger = null;
    foreach ($nodes as $id => $node) {
        $type = (string) $node['name'];
        $def = $catalog[$type] ?? null;
        if (!$def) {
            throw new RuntimeException(t('Nieznany blok: {type}', ['type' => mb_substr($type, 0, 40)]));
        }
        if ($def['cat'] === 'trigger') {
            if ($trigger) {
                throw new RuntimeException(t('Automatyzacja może mieć tylko jeden wyzwalacz.'));
            }
            $trigger = $id;
        }
        $data = ['_label' => mb_substr(trim((string) ($node['data']['_label'] ?? '')), 0, 120)];
        foreach ($def['fields'] as $field) {
            $data[$field['name']] = flow_field_clean($field, $node['data'][$field['name']] ?? ($field['default'] ?? null));
        }
        $outCount = flow_output_count($type, $data);
        $outputs = [];
        for ($p = 1; $p <= $outCount; $p++) {
            $conns = [];
            foreach ((array) ($node['outputs']['output_' . $p]['connections'] ?? []) as $c) {
                $target = (int) ($c['node'] ?? 0);
                if (isset($nodes[$target]) && $target !== $id && ($catalog[$nodes[$target]['name']]['inputs'] ?? 0) > 0) {
                    $conns[] = ['node' => (string) $target, 'output' => 'input_1'];
                }
            }
            $outputs['output_' . $p] = ['connections' => $conns];
        }
        $clean[$id] = ['id' => $id, 'name' => $type, 'data' => $data, 'class' => $type === '' ? '' : 'fe-' . str_replace('.', '-', $type), 'html' => '', 'typenode' => false,
            'inputs' => [], 'outputs' => $outputs, 'pos_x' => (float) ($node['pos_x'] ?? 0), 'pos_y' => (float) ($node['pos_y'] ?? 0)];
        if ($def['inputs'] > 0) {
            $clean[$id]['inputs'] = ['input_1' => ['connections' => []]];
        }
    }
    // Wejścia odtwarzamy z wyjść (jedno źródło prawdy).
    foreach ($clean as $id => $node) {
        foreach ($node['outputs'] as $out => $o) {
            foreach ($o['connections'] as $c) {
                $clean[(int) $c['node']]['inputs']['input_1']['connections'][] = ['node' => (string) $id, 'input' => $out];
            }
        }
    }
    return [['drawflow' => ['Home' => ['data' => (object) $clean]]], $trigger !== null ? $clean[$trigger] : null];
}

function flow_field_clean(array $field, mixed $value): mixed
{
    switch ($field['type']) {
        case 'checkbox':
            return !empty($value) && $value !== '0';
        case 'number':
            return is_numeric($value) ? $value + 0 : ($field['default'] ?? 0);
        case 'multiselect':
            return array_values(array_map(fn ($v) => mb_substr((string) $v, 0, 60), array_filter((array) $value, 'is_scalar')));
        case 'conditions':
            $rows = [];
            foreach (array_slice((array) $value, 0, 20) as $row) {
                if (is_array($row)) {
                    $rows[] = ['left' => mb_substr((string) ($row['left'] ?? ''), 0, 2000), 'op' => isset(flow_operators()[$row['op'] ?? '']) ? (string) $row['op'] : 'eq',
                        'right' => mb_substr((string) ($row['right'] ?? ''), 0, 2000)];
                }
            }
            return $rows;
        case 'pairs':
        case 'vars':
            $rows = [];
            foreach (array_slice((array) $value, 0, 30) as $row) {
                if (is_array($row) && trim((string) ($row['name'] ?? '')) !== '') {
                    $r = ['name' => mb_substr(trim((string) $row['name']), 0, 60), 'value' => mb_substr((string) ($row['value'] ?? ''), 0, 4000)];
                    if ($field['type'] === 'vars') {
                        $r['rule'] = isset(flow_var_rules()[$row['rule'] ?? '']) ? (string) $row['rule'] : 'word';
                    }
                    $rows[] = $r;
                }
            }
            return $rows;
        default:
            return is_scalar($value) ? mb_substr((string) $value, 0, 20000) : (string) ($field['default'] ?? '');
    }
}

/** Liczba wyjść bloku (stała z katalogu albo z ustawień: przypadki w "Wybór", kategorie AI). */
function flow_output_count(string $type, array $data): int
{
    $def = flow_catalog()[$type] ?? null;
    if (!$def) {
        return 0;
    }
    if (!empty($def['dynamic'])) {
        $lines = array_filter(array_map('trim', preg_split('/\r?\n/', (string) ($data[$def['dynamic']] ?? ''))), fn ($s) => $s !== '');
        return min(10, count($lines)) + 1;
    }
    return count($def['outputs']);
}

/* ====================== Przepływy ====================== */

function flow_get(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM flows WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Czy bieżąca osoba widzi i zmienia przepływ: administrator albo właściciel. */
function flow_visible(array $flow): bool
{
    // Narzędzia CLI bez zalogowanej osoby (przykłady, testy) działają jak konto administratorów.
    if (automation_is_system() || user_is_admin_role() || (PHP_SAPI === 'cli' && !current_user())) {
        return true;
    }
    return (int) ($flow['owner_user_id'] ?? 0) > 0 && (int) $flow['owner_user_id'] === (int) (current_user()['id'] ?? 0);
}

function flow_list(): array
{
    $rows = db()->query('SELECT * FROM flows ORDER BY name, id')->fetchAll(PDO::FETCH_ASSOC);
    return array_values(array_filter($rows, 'flow_visible'));
}

/** Zapis przepływu z edytora. Zwraca id. Właściciel nowego = bieżąca osoba (CLI: konto systemowe). */
function flow_save(?int $id, string $name, bool $enabled, array $graph, ?int $owner = null): int
{
    $name = mb_substr(trim($name), 0, 190);
    if ($name === '') {
        throw new RuntimeException(t('Podaj nazwę automatyzacji.'));
    }
    [$clean, $trigger] = flow_graph_clean($graph);
    if ($enabled && !$trigger) {
        throw new RuntimeException(t('Włączona automatyzacja musi mieć wyzwalacz.'));
    }
    $type = $trigger ? (string) $trigger['name'] : null;
    $cfg = $trigger ? $trigger['data'] : [];
    $next = null;
    if ($type === 'trigger.schedule') {
        if (($cfg['mode'] ?? '') === 'cron' && !flow_cron_valid((string) ($cfg['cron'] ?? ''))) {
            throw new RuntimeException(t('Wyrażenie cron musi mieć 5 pól: minuta godzina dzień miesiąc dzień-tygodnia, np. 0 7 * * 1-5.'));
        }
        $ts = flow_schedule_next($cfg, time());
        $next = $ts ? date('Y-m-d H:i:s', $ts) : null;
    }
    $pdo = db();
    $json = json_encode($clean, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $cfgJson = json_encode($cfg, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($id) {
        $flow = flow_get($id);
        if (!$flow || !flow_visible($flow)) {
            throw new RuntimeException(t('Nie ma takiej automatyzacji.'));
        }
        $pdo->prepare('UPDATE flows SET name = ?, enabled = ?, graph = ?, trigger_type = ?, trigger_config = ?, next_run_at = ?, updated_at = NOW() WHERE id = ?')
            ->execute([$name, $enabled ? 1 : 0, $json, $type, $cfgJson, $next, $id]);
        log_event('data', 'automation_save', 'Automatyzacja „' . $name . '” zapisana' . ($enabled ? ' (włączona)' : ' (wyłączona)'));
        return $id;
    }
    $user = current_user();
    $ownerId = $owner ?? (automation_is_system() ? null : ((int) ($user['id'] ?? 0) ?: null));
    $pdo->prepare('INSERT INTO flows (name, enabled, owner_user_id, graph, trigger_type, trigger_config, next_run_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())')
        ->execute([$name, $enabled ? 1 : 0, $ownerId, $json, $type, $cfgJson, $next, (string) ($user['name'] ?? 'Automatyzacja')]);
    $id = (int) $pdo->lastInsertId();
    log_event('data', 'automation_add', 'Dodano automatyzację „' . $name . '”');
    return $id;
}

function flow_toggle(int $id, bool $enabled): void
{
    $flow = flow_get($id);
    if (!$flow || !flow_visible($flow)) {
        throw new RuntimeException(t('Nie ma takiej automatyzacji.'));
    }
    if ($enabled && !$flow['trigger_type']) {
        throw new RuntimeException(t('Włączona automatyzacja musi mieć wyzwalacz.'));
    }
    $next = null;
    if ($enabled && $flow['trigger_type'] === 'trigger.schedule') {
        $ts = flow_schedule_next((array) json_decode((string) $flow['trigger_config'], true), time());
        $next = $ts ? date('Y-m-d H:i:s', $ts) : null;
    }
    db()->prepare('UPDATE flows SET enabled = ?, next_run_at = ? WHERE id = ?')->execute([$enabled ? 1 : 0, $next, $id]);
    log_event('data', 'automation_toggle', 'Automatyzacja „' . $flow['name'] . '” ' . ($enabled ? 'włączona' : 'wyłączona'));
}

function flow_delete(int $id): void
{
    $flow = flow_get($id);
    if (!$flow || !flow_visible($flow)) {
        throw new RuntimeException(t('Nie ma takiej automatyzacji.'));
    }
    $pdo = db();
    $pdo->prepare("UPDATE flow_runs SET status = 'cancelled', finished_at = NOW() WHERE flow_id = ? AND status IN ('queued', 'waiting')")->execute([$id]);
    $pdo->prepare('DELETE s FROM flow_run_steps s JOIN flow_runs r ON r.id = s.run_id WHERE r.flow_id = ? AND r.status NOT IN (\'running\')')->execute([$id]);
    $pdo->prepare("DELETE FROM flow_runs WHERE flow_id = ? AND status <> 'running'")->execute([$id]);
    $pdo->prepare('DELETE FROM flows WHERE id = ?')->execute([$id]);
    log_event('data', 'automation_delete', 'Usunięto automatyzację „' . $flow['name'] . '”');
}

function flow_duplicate(int $id): int
{
    $flow = flow_get($id);
    if (!$flow || !flow_visible($flow)) {
        throw new RuntimeException(t('Nie ma takiej automatyzacji.'));
    }
    return flow_save(null, mb_substr(t('{name} (kopia)', ['name' => $flow['name']]), 0, 190), false, (array) json_decode((string) $flow['graph'], true));
}

/* ====================== Uruchomienia ====================== */

/**
 * Przebiegi automatyzacji dotyczące incydentu (najnowsze pierwsze, tylko widoczne dla zalogowanej osoby): uruchomione
 * zdarzeniem tego incydentu albo takie, w których krok pracował na nim (pętla po incydentach, działanie na incydencie).
 */
function flow_runs_for_incident(int $incidentId, int $limit = 50): array
{
    $id = (int) $incidentId;
    $json = fn (string $column, string $path) => "JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID({$column}), {$column}, '{}'), '{$path}')) = '{$id}'";
    $rows = db()->query("SELECT r.id, r.flow_id, r.flow_name, r.trigger_label, r.test, r.status, r.steps, r.error, r.created_at FROM flow_runs r
        WHERE (r.trigger_type = 'trigger.incident' AND " . $json('r.context', '$.trigger.id') . ")
           OR r.id IN (SELECT s.run_id FROM flow_run_steps s WHERE (s.node_type LIKE '%incident%' AND (" . $json('s.output', '$.incident_id') . " OR " . $json('s.output', '$.incident.id') . "))
                OR (" . $json('s.output', '$.item.id') . " AND JSON_EXTRACT(IF(JSON_VALID(s.output), s.output, '{}'), '$.item.rule_id') IS NOT NULL)
                OR (JSON_EXTRACT(IF(JSON_VALID(s.output), s.output, '{}'), '$.items[0].rule_id') IS NOT NULL AND JSON_CONTAINS(JSON_EXTRACT(IF(JSON_VALID(s.output), s.output, '{}'), '$.items[*].id'), '{$id}')))
        ORDER BY r.id DESC LIMIT " . (int) $limit)->fetchAll(PDO::FETCH_ASSOC);
    $visible = array_column(flow_list(), null, 'id');
    return array_values(array_filter($rows, fn ($r) => isset($visible[(int) $r['flow_id']]) || user_is_admin_role()));
}

function flow_run_get(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM flow_runs WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Nowe uruchomienie w kolejce. Zwraca id (0 = pominięte z powodu zalewu). */
function flow_run_create(array $flow, string $triggerType, array $data, string $label, bool $test = false, int $depth = 0, string $by = ''): int
{
    $pdo = db();
    $fast = !$test && flow_is_fast($triggerType, (string) $flow['graph']);
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM flow_runs WHERE flow_id = ? AND status = 'queued'");
    $stmt->execute([(int) $flow['id']]);
    if ((int) $stmt->fetchColumn() >= ($fast ? FLOW_MAX_QUEUED_FAST : FLOW_MAX_QUEUED)) {
        log_event('system', 'automation_flood', 'Automatyzacja „' . $flow['name'] . '”: za dużo czekających uruchomień, pominięto ' . $label, 'warning');
        return 0;
    }
    $context = ['trigger' => $data, 'steps' => [], 'vars' => [], 'loops' => [], 'loop' => null, 'stack' => [], 'current' => null, 'state' => [], 'path' => []];
    $pdo->prepare('INSERT INTO flow_runs (flow_id, flow_name, trigger_type, trigger_label, test, depth, fast, graph, context, requested_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())')
        ->execute([(int) $flow['id'], (string) $flow['name'], $triggerType, mb_substr($label, 0, 255), $test ? 1 : 0, $depth, $fast ? 1 : 0, (string) $flow['graph'],
            json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR), mb_substr($by, 0, 190) ?: null]);
    return (int) $pdo->lastInsertId();
}

/**
 * Szybka reakcja: automatyzacja uruchamiana zdarzeniem i bez kroków AI (np. blokada adresu). Ma pierwszeństwo i własne
 * miejsca, więc nie czeka, aż skończą się długie analizy AI.
 */
function flow_is_fast(string $triggerType, string $graph): bool
{
    if (in_array($triggerType, ['trigger.schedule', 'trigger.manual', 'trigger.api'], true)) {
        return false;
    }
    foreach (flow_graph_nodes((array) json_decode($graph, true)) as $node) {
        if (str_starts_with((string) $node['name'], 'ai.')) {
            return false;
        }
    }
    return true;
}

function flow_running_count(): int
{
    return (int) db()->query("SELECT COUNT(*) FROM flow_runs WHERE status = 'running'")->fetchColumn();
}

/** Start uruchomienia w osobnym procesie (od razu, jeśli nie działa już za dużo naraz; inaczej podejmie je flow_tick). */
function flow_run_spawn(int $runId): void
{
    static $started = [];       // świeżo wystartowane procesy nie zdążyły się jeszcze zameldować jako „running”
    if ($runId <= 0) {
        return;
    }
    $fast = db()->prepare('SELECT fast FROM flow_runs WHERE id = ?');
    $fast->execute([$runId]);
    $limit = FLOW_MAX_PARALLEL + ((int) $fast->fetchColumn() === 1 ? FLOW_FAST_PARALLEL : 0);
    $started = array_filter($started, fn ($at) => $at > microtime(true) - 3);
    if (max(flow_running_count(), count($started)) >= $limit) {
        return;
    }
    $started[] = microtime(true);
    exec('php ' . escapeshellarg(dirname(__DIR__) . '/cli/flow-run.php') . ' ' . $runId . ' > /dev/null 2>&1 &');
}

/** Ręczny start (przycisk w portalu, uruchomienie testowe z edytora). */
function flow_run_manual(array $flow, array $data = [], bool $test = false): int
{
    $user = current_user();
    $id = flow_run_create($flow, 'trigger.manual', $data, $test ? t('Test z edytora') : t('Ręcznie'), $test, 0, (string) ($user['name'] ?? ''));
    flow_run_spawn($id);
    return $id;
}

/**
 * Jeszcze raz to samo uruchomienie: obecny schemat automatyzacji, wyzwalacz i dane wyzwalacza z tamtego uruchomienia
 * (np. ten sam incydent). Zwraca id nowego uruchomienia; 0, gdy kolejka tej automatyzacji jest pełna.
 */
function flow_run_again(int $runId): int
{
    $run = flow_run_get($runId);
    $flow = $run ? flow_get((int) $run['flow_id']) : null;
    if (!$run || !$flow || !flow_visible($flow)) {
        throw new RuntimeException(t('Nie ma takiego uruchomienia.'));
    }
    if (!empty($run['test'])) {
        throw new RuntimeException(t('Testu z edytora nie da się uruchomić ponownie - uruchom go w edytorze.'));
    }
    $ctx = (array) json_decode((string) $run['context'], true);
    $label = (string) $run['trigger_label'];
    $prefix = t('Ponownie') . ': ';
    $id = flow_run_create($flow, (string) $run['trigger_type'], (array) ($ctx['trigger'] ?? []), str_starts_with($label, $prefix) ? $label : $prefix . $label, false, 0, (string) (current_user()['name'] ?? ''));
    flow_run_spawn($id);
    return $id;
}

function flow_run_cancel(int $id): void
{
    $run = flow_run_get($id);
    $flow = $run ? flow_get((int) $run['flow_id']) : null;
    if (!$run || ($flow && !flow_visible($flow)) || (!$flow && !user_is_admin_role())) {
        throw new RuntimeException(t('Nie ma takiego uruchomienia.'));
    }
    db()->prepare("UPDATE flow_runs SET status = 'cancelled', finished_at = NOW(), error = ? WHERE id = ? AND status IN ('queued', 'waiting', 'running')")
        ->execute([t('Przerwane przez: {name}', ['name' => (string) (current_user()['name'] ?? '')]), $id]);
    db()->prepare("UPDATE automation_approvals SET status = 'expired' WHERE run_id = ? AND status = 'pending'")->execute([$id]);
}

/** Wynik kroku do historii: bez treści plików, przycięty. */
function flow_output_preview(mixed $out): string
{
    $json = flow_json($out);
    return mb_strlen($json) > 200000 ? mb_substr($json, 0, 200000) . "\n…" : $json;
}

/**
 * Wykonuje uruchomienie (cli/flow-run.php). Krok, który czeka (pauza, zgoda, wynik RCE), zapisuje stan i kończy proces;
 * flow_tick albo decyzja w portalu uruchamia go ponownie.
 */
function flow_run_process(int $runId): void
{
    $pdo = db();
    $claim = $pdo->prepare("UPDATE flow_runs SET status = 'running', started_at = COALESCE(started_at, NOW()), updated_at = NOW(), wait_until = NULL
        WHERE id = ? AND (status = 'queued' OR (status = 'waiting' AND (wait_until IS NULL OR wait_until <= NOW())))");
    $claim->execute([$runId]);
    if (!$claim->rowCount()) {
        return;
    }
    $run = flow_run_get($runId);
    $flow = flow_get((int) $run['flow_id']);
    $ctx = (array) json_decode((string) $run['context'], true);
    $nodes = flow_graph_nodes((array) json_decode((string) $run['graph'], true));
    $GLOBALS['flow_current'] = ['run_id' => $runId, 'flow_id' => (int) $run['flow_id'], 'depth' => (int) $run['depth'], 'name' => (string) $run['flow_name'],
        // Dla kroków AI (flow_ai.php): gdzie w automatyzacji jest krok i co robią następne.
        'nodes' => $nodes, 'node_id' => 0, 'goal' => (string) ($flow['ai_prompt'] ?? ''), 'trigger_type' => (string) $run['trigger_type'], 'trigger_label' => (string) $run['trigger_label'], 'test' => (bool) $run['test'],
        'source_ip' => is_scalar($ctx['trigger']['source_ip'] ?? null) ? (string) $ctx['trigger']['source_ip'] : ''];
    $save = function (string $status, ?string $error = null, ?string $waitUntil = null) use ($pdo, $runId, &$ctx, &$run): void {
        $final = in_array($status, ['ok', 'error', 'cancelled'], true);
        $pdo->prepare("UPDATE flow_runs SET status = IF(status = 'cancelled', 'cancelled', ?), context = ?, steps = ?, error = COALESCE(?, error), updated_at = NOW(), wait_until = ?, finished_at = IF(?, NOW(), finished_at) WHERE id = ?")
            ->execute([$status, json_encode($ctx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR),
                (int) $run['steps'], $error !== null ? mb_substr($error, 0, 1000) : null, $waitUntil, $final ? 1 : 0, $runId]);
    };
    $finish = function (string $status, ?string $error = null) use ($pdo, $run, $save): void {
        $save($status, $error);
        $pdo->prepare('UPDATE flows SET last_run_at = NOW(), last_status = ? WHERE id = ?')->execute([$status, (int) $run['flow_id']]);
        flow_prune((int) $run['flow_id']);
    };
    if (!$flow) {
        $finish('error', t('Automatyzacja została usunięta.'));
        return;
    }
    try {
        automation_as_user($flow['owner_user_id'] !== null ? (int) $flow['owner_user_id'] : null, fn () => null);
    } catch (Throwable $e) {
        $finish('error', $e->getMessage());
        return;
    }
    // Pierwszy przebieg: start od wyzwalacza.
    if (empty($ctx['started'])) {
        $ctx['started'] = true;
        foreach ($nodes as $id => $node) {
            if ((flow_catalog()[$node['name']]['cat'] ?? '') === 'trigger') {
                $ctx['stack'] = [[$id, null]];
                break;
            }
        }
        if (!$ctx['stack']) {
            $finish('error', t('Automatyzacja nie ma wyzwalacza.'));
            return;
        }
    }
    $cancelled = $pdo->prepare('SELECT status FROM flow_runs WHERE id = ?');
    while (true) {
        $cancelled->execute([$runId]);
        if ($cancelled->fetchColumn() === 'cancelled') {
            return;
        }
        $current = $ctx['current'] ?? null;
        if (!$current) {
            if (!$ctx['stack']) {
                $finish('ok');
                return;
            }
            $current = array_pop($ctx['stack']);
        }
        [$nodeId, $fromId] = [(int) $current[0], $current[1] !== null ? (int) $current[1] : null];
        $node = $nodes[$nodeId] ?? null;
        if (!$node) {
            $ctx['current'] = null;
            continue;
        }
        if ((int) $run['steps'] >= FLOW_MAX_STEPS) {
            $finish('error', t('Przekroczono limit {n} kroków w jednym uruchomieniu (pętla bez końca?).', ['n' => FLOW_MAX_STEPS]));
            return;
        }
        $state = $ctx['state'][$nodeId] ?? null;
        $stepId = (int) ($state['_step'] ?? 0);
        if (!$stepId) {
            $pdo->prepare("INSERT INTO flow_run_steps (run_id, node_id, node_type, node_label, status, started_at) VALUES (?, ?, ?, ?, 'running', NOW())")
                ->execute([$runId, $nodeId, (string) $node['name'], mb_substr(flow_node_label($node), 0, 190)]);
            $stepId = (int) $pdo->lastInsertId();
        }
        $startedAt = microtime(true);
        $ectx = [
            'trigger' => $ctx['trigger'] ?? [],
            'prev' => $fromId !== null ? ($ctx['steps'][$fromId] ?? null) : ($ctx['trigger'] ?? []),
            'steps' => $ctx['steps'] ?? [],
            'vars' => $ctx['vars'] ?? [],
            'loop' => $ctx['loop'] ?? null,
            'flow' => ['id' => (int) $flow['id'], 'name' => (string) $flow['name']],
            'run' => ['id' => $runId, 'test' => (bool) $run['test']],
        ];
        $cfg = (array) ($node['data'] ?? []);
        $GLOBALS['flow_current']['node_id'] = $nodeId;
        try {
            $res = flow_exec($node, $cfg, $ectx, $state, $ctx, $run);
        } catch (Throwable $e) {
            $message = $e instanceof ApiError ? $e->getMessage() : $e->getMessage();
            $pdo->prepare("UPDATE flow_run_steps SET status = 'error', error = ?, finished_at = NOW(), ms = ? WHERE id = ?")
                ->execute([mb_substr($message, 0, 1000), (int) ((microtime(true) - $startedAt) * 1000), $stepId]);
            unset($ctx['state'][$nodeId]);
            if (($cfg['on_error'] ?? 'stop') === 'continue') {
                $res = ['out' => ['error' => $message], 'port' => 1, 'failed' => true];
            } else {
                $ctx['current'] = null;
                $run['steps']++;
                $finish('error', flow_node_label($node) . ': ' . $message);
                return;
            }
        }
        if (isset($res['wait'])) {
            $ctx['current'] = [$nodeId, $fromId];
            $ctx['state'][$nodeId] = ((array) ($res['state'] ?? [])) + ['_step' => $stepId];
            $pdo->prepare("UPDATE flow_run_steps SET status = 'waiting', output = ? WHERE id = ?")->execute([isset($res['note']) ? flow_output_preview(['info' => $res['note']]) : null, $stepId]);
            $save('waiting', null, date('Y-m-d H:i:s', time() + max(1, (int) $res['wait'])));
            return;
        }
        unset($ctx['state'][$nodeId]);
        $ctx['current'] = null;
        $run['steps']++;
        $ctx['steps'][$nodeId] = $res['out'] ?? null;
        $ports = $res['port'] ?? null;
        if (empty($res['failed'])) {
            $pdo->prepare("UPDATE flow_run_steps SET status = 'ok', port = ?, output = ?, finished_at = NOW(), ms = ? WHERE id = ?")
                ->execute([is_int($ports) ? $ports : null, flow_output_preview($res['out'] ?? null), (int) ((microtime(true) - $startedAt) * 1000), $stepId]);
        }
        if (isset($res['end'])) {
            $finish($res['end']['status'] === 'error' ? 'error' : 'ok', $res['end']['status'] === 'error' ? ($res['end']['message'] ?: t('Zakończono z błędem.')) : null);
            return;
        }
        foreach (array_reverse(is_array($ports) ? $ports : ($ports !== null ? [(int) $ports] : [])) as $port) {
            foreach (array_reverse(flow_targets($node, (int) $port)) as $target) {
                $ctx['stack'][] = [$target, $nodeId];
                if (count($ctx['path']) < 3000) {
                    $ctx['path'][] = [$nodeId, (int) $port, $target];
                }
            }
        }
        $save('running');
    }
}

/** Zostawia FLOW_KEEP_RUNS ostatnich uruchomień przepływu (razem z krokami). */
function flow_prune(int $flowId): void
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT id FROM flow_runs WHERE flow_id = ? ORDER BY id DESC LIMIT 1 OFFSET ' . FLOW_KEEP_RUNS);
    $stmt->execute([$flowId]);
    $edge = (int) $stmt->fetchColumn();
    if ($edge > 0) {
        $pdo->prepare("DELETE s FROM flow_run_steps s JOIN flow_runs r ON r.id = s.run_id WHERE r.flow_id = ? AND r.id <= ? AND r.status IN ('ok', 'error', 'cancelled')")->execute([$flowId, $edge]);
        $pdo->prepare("DELETE FROM flow_runs WHERE flow_id = ? AND id <= ? AND status IN ('ok', 'error', 'cancelled')")->execute([$flowId, $edge]);
    }
}

/**
 * Co kilka sekund z cli/notify.php: harmonogramy (co minutę), start czekających uruchomień, porządki.
 */
function flow_tick(string $storage): int
{
    $pdo = db();
    $started = 0;
    $stamp = $storage . '/flow-schedule';
    clearstatcache(true, $stamp);
    if (!is_file($stamp) || time() - (int) filemtime($stamp) >= 55) {
        touch($stamp);
        $due = $pdo->query("SELECT * FROM flows WHERE enabled = 1 AND trigger_type = 'trigger.schedule' AND (next_run_at IS NULL OR next_run_at <= NOW())")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($due as $flow) {
            $cfg = (array) json_decode((string) $flow['trigger_config'], true);
            $next = flow_schedule_next($cfg, time());
            $pdo->prepare('UPDATE flows SET next_run_at = ? WHERE id = ?')->execute([$next ? date('Y-m-d H:i:s', $next) : null, (int) $flow['id']]);
            if ($flow['next_run_at'] === null) {
                continue;     // pierwsze wyliczenie terminu, bez uruchamiania
            }
            // Poprzedni przebieg jeszcze trwa: drugi obok niego dublowałby zadania i wiadomości. Czekanie na zgodę człowieka nie blokuje.
            $busy = $pdo->prepare("SELECT COUNT(*) FROM flow_runs r WHERE r.flow_id = ? AND (r.status IN ('queued', 'running') OR (r.status = 'waiting' AND r.updated_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)
                AND NOT EXISTS (SELECT 1 FROM automation_approvals a WHERE a.run_id = r.id AND a.status = 'pending')))");
            $busy->execute([(int) $flow['id']]);
            if ((int) $busy->fetchColumn() > 0) {
                log_event('system', 'automation_busy', 'Automatyzacja „' . $flow['name'] . '”: poprzedni przebieg jeszcze trwa, pominięto termin z harmonogramu');
                continue;
            }
            flow_run_create($flow, 'trigger.schedule', ['time' => date('Y-m-d H:i:s'), 'date' => date('Y-m-d'), 'scheduled_at' => (string) $flow['next_run_at']],
                t('Harmonogram: {time}', ['time' => substr((string) $flow['next_run_at'], 0, 16)]));
        }
        // Proces przerwany w trakcie (restart kontenera): bez znaku życia od 20 minut.
        $pdo->exec("UPDATE flow_runs SET status = 'error', error = 'Przerwane (proces zatrzymał się w trakcie kroku).', finished_at = NOW() WHERE status = 'running' AND updated_at < DATE_SUB(NOW(), INTERVAL 20 MINUTE)");
        $pdo->exec("UPDATE automation_approvals SET status = 'expired' WHERE status = 'pending' AND expires_at < NOW()");
    }
    // Szybkie reakcje przed resztą i z własnym zapasem miejsc; reszta tylko do zwykłego limitu.
    $running = flow_running_count();
    foreach ([1 => FLOW_MAX_PARALLEL + FLOW_FAST_PARALLEL, 0 => FLOW_MAX_PARALLEL] as $fast => $limit) {
        $free = $limit - $running;
        if ($free <= 0) {
            continue;
        }
        $ids = $pdo->query("SELECT id FROM flow_runs WHERE fast = {$fast} AND (status = 'queued' OR (status = 'waiting' AND wait_until <= NOW())) ORDER BY id LIMIT " . $free)->fetchAll(PDO::FETCH_COLUMN);
        foreach ($ids as $id) {
            exec('php ' . escapeshellarg(dirname(__DIR__) . '/cli/flow-run.php') . ' ' . (int) $id . ' > /dev/null 2>&1 &');
            $started++;
            $running++;
        }
    }
    return $started;
}

/* ====================== Zdarzenia portalu → wyzwalacze ====================== */

/** Czy zdarzenie pasuje do ustawień wyzwalacza. */
function flow_trigger_match(string $type, array $cfg, string $event, array $data, ?string $level): bool
{
    $text = function (array $fields) use ($data): string {
        return mb_strtolower(implode(' ', array_map(fn ($f) => flow_str($data[$f] ?? ''), $fields)));
    };
    $match = mb_strtolower(trim((string) ($cfg['match'] ?? '')));
    $suffix = substr($event, strpos($event, '.') + 1);
    switch ($type) {
        case 'trigger.incident':
            $events = (array) ($cfg['events'] ?? ['created']);
            $min = (string) ($cfg['min_level'] ?? '');
            // Incydent, który dopiero teraz osiągnął wymaganą ważność, jest dla tego wyzwalacza nowy (przedtem był pominięty).
            if ($suffix === 'escalated') {
                if (!in_array('created', $events, true) || $min === '' || (AUTOMATION_LEVELS[(string) ($data['previous_level'] ?? '')] ?? 0) >= (AUTOMATION_LEVELS[$min] ?? 0)) {
                    return false;
                }
            } elseif (!in_array($suffix, $events, true)) {
                return false;
            }
            if ($min !== '' && (AUTOMATION_LEVELS[$level ?? ''] ?? 0) < (AUTOMATION_LEVELS[$min] ?? 0)) {
                return false;
            }
            return $match === '' || str_contains($text(['title', 'rule_name', 'host_name', 'host_ip', 'source_ip', 'element', 'tags']), $match);
        case 'trigger.alert':
            if (!in_array($suffix, (array) ($cfg['events'] ?? ['raised']), true)) {
                return false;
            }
            if (($cfg['entity_type'] ?? '') !== '' && ($data['entity_type'] ?? '') !== $cfg['entity_type']) {
                return false;
            }
            return $match === '' || str_contains($text(['label', 'element', 'param', 'reason']), $match);
        case 'trigger.rce':
            if (($cfg['status'] ?? '') !== '' && ($data['status'] ?? '') !== $cfg['status']) {
                return false;
            }
            return (int) ($cfg['script_id'] ?? 0) === 0 || (int) ($data['script_id'] ?? 0) === (int) $cfg['script_id'];
        case 'trigger.scan':
            if (($cfg['status'] ?? '') !== '' && ($data['status'] ?? '') !== $cfg['status']) {
                return false;
            }
            return $match === '' || str_contains($text(['name', 'host', 'element']), $match);
        case 'trigger.health':
            if (($cfg['state'] ?? '') !== '' && ($data['state'] ?? '') !== $cfg['state']) {
                return false;
            }
            return $match === '' || str_contains($text(['name', 'host', 'element']), $match);
    }
    return false;
}

function flow_trigger_label(string $event, array $data): string
{
    return match (FLOW_TRIGGER_EVENTS[$event] ?? '') {
        'trigger.incident' => t('Incydent #{id}: {title}', ['id' => (int) ($data['id'] ?? 0), 'title' => (string) ($data['title'] ?? '')]),
        'trigger.alert' => t('Alarm: {label}', ['label' => trim(($data['element'] ?? '') . ' ' . ($data['label'] ?? ''))]),
        'trigger.rce' => t('RCE #{id}: {name}', ['id' => (int) ($data['id'] ?? 0), 'name' => (string) ($data['script_name'] ?? '')]),
        'trigger.scan' => t('Skan: {name} ({status})', ['name' => (string) ($data['name'] ?? ''), 'status' => (string) ($data['status'] ?? '')]),
        'trigger.health' => t('Dostępność: {name} ({state})', ['name' => (string) ($data['name'] ?? ''), 'state' => (string) ($data['state'] ?? '')]),
        default => $event,
    };
}

/** Zdarzenie portalu: uruchamia pasujące przepływy. Nigdy nie przerywa działania, które je wywołało. */
function flow_dispatch(string $event, array $data, ?string $level = null): void
{
    $type = FLOW_TRIGGER_EVENTS[$event] ?? null;
    if (!$type) {
        return;
    }
    try {
        $current = $GLOBALS['flow_current'] ?? null;
        $depth = $current ? (int) $current['depth'] + 1 : 0;
        if ($depth > FLOW_MAX_DEPTH) {
            return;
        }
        $stmt = db()->prepare('SELECT * FROM flows WHERE enabled = 1 AND trigger_type = ?');
        $stmt->execute([$type]);
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $flow) {
            if ($current && (int) $current['flow_id'] === (int) $flow['id']) {
                continue;     // przepływ nie uruchamia sam siebie
            }
            $cfg = (array) json_decode((string) $flow['trigger_config'], true);
            if (!flow_trigger_match($type, $cfg, $event, $data, $level)) {
                continue;
            }
            $runId = flow_run_create($flow, $type, $data + ['event' => $event], flow_trigger_label($event, $data), false, $depth);
            flow_run_spawn($runId);
        }
    } catch (Throwable $e) {
        error_log('SIEMDB flow_dispatch: ' . $e->getMessage());
    }
}

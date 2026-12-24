<?php

/**
 * API (v1) dla innych systemów, agentów i sond:
 *  - tokeny z zakresami (odczyt / zapis / wysyłanie skanów), odwoływane, z dziennikiem użycia;
 *    w bazie leży tylko skrót SHA-256 tokenu - sam token widać raz, przy utworzeniu,
 *  - odczyt i zapis elementów ewidencji (te same pola co w formularzach, bez haseł),
 *  - identyfikatory zewnętrzne: obcy system trafia w ten sam element zamiast tworzyć duplikat,
 *  - przyjmowanie wyników skanów hostów (ten sam format co agent).
 * Wejście: public/api.php → api_handle().
 */

final class ApiError extends RuntimeException
{
    public function __construct(public int $status, public string $errorCode, string $message, public array $details = [])
    {
        parent::__construct($message);
    }
}

function migrate_api(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS api_tokens (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        source VARCHAR(60) NOT NULL,
        token_hash CHAR(64) NOT NULL,
        token_prefix VARCHAR(16) NOT NULL,
        scopes VARCHAR(120) NOT NULL,
        notes VARCHAR(255) NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NOT NULL,
        expires_at DATETIME NULL,
        revoked_at DATETIME NULL,
        last_used_at DATETIME NULL,
        last_used_ip VARCHAR(60) NULL,
        use_count INT NOT NULL DEFAULT 0,
        UNIQUE KEY uq_api_token_hash (token_hash)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS api_log (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        token_id INT NULL,
        token_name VARCHAR(120) NULL,
        method VARCHAR(8) NOT NULL,
        path VARCHAR(255) NOT NULL,
        status SMALLINT NOT NULL,
        ip VARCHAR(60) NULL,
        summary VARCHAR(255) NULL,
        created_at DATETIME NOT NULL,
        KEY idx_api_log_at (created_at),
        KEY idx_api_log_token (token_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS external_refs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        source VARCHAR(60) NOT NULL,
        external_id VARCHAR(190) NOT NULL,
        created_at DATETIME NOT NULL,
        UNIQUE KEY uq_external_ref (entity_type, source, external_id),
        KEY idx_external_ref_entity (entity_type, entity_id)
    ) {$charset}");

    // "Zmienione od": kolumna updated_at, którą baza sama odświeża przy każdej zmianie wiersza (skan, formularz, API).
    // Jedno zapytanie wystarczy, żeby sprawdzić, którym tabelom jej brakuje.
    $have = array_flip($pdo->query("SELECT TABLE_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_NAME = 'updated_at'")->fetchAll(PDO::FETCH_COLUMN));
    $tables = array_filter(array_unique(array_map(fn ($def) => (string) $def['table'], api_types())), fn ($table) => !isset($have[$table]));
    foreach ($tables as $table) {
        try {
            $pdo->exec("ALTER TABLE {$table} ADD COLUMN updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP");
        } catch (Throwable $e) {
            // tabelę założy dopiero późniejsza migracja (ma tę kolumnę od razu)
        }
    }
}

/* ====================== Tokeny ====================== */

function api_scopes(): array
{
    return [
        'read' => t('Odczyt danych'),
        'write' => t('Dodawanie i zmiana elementów'),
        'ingest' => t('Wysyłanie wyników skanów (agenty)'),
        'probe' => t('Sonda: pobiera urządzenia do skanu (z danymi logowania) i odsyła wyniki'),
        'relay' => t('Łańcuch agentów: przyjmuje paczki wyników od innych agentów'),
        'automation' => t('Automatyzacja: bloki SIEMDB w n8n (działają z uprawnieniami przypisanej osoby)'),
    ];
}

function api_token_hash(string $token): string
{
    return hash('sha256', $token);
}

/** Etykieta źródła identyfikatorów zewnętrznych: małe litery, cyfry, myślniki. */
function api_source_slug(string $text): string
{
    $slug = strtolower((string) preg_replace('/[^a-zA-Z0-9]+/', '-', sysmon_ascii($text)));
    return substr(trim($slug, '-'), 0, 60);
}

/** Tworzy token. Zwraca [id, token] - token w jawnej postaci istnieje tylko w tej odpowiedzi. */
function api_token_create(string $name, array $scopes, string $source = '', ?string $expiresAt = null, ?string $notes = null, ?string $createdBy = null): array
{
    $name = mb_substr(trim($name), 0, 120);
    $scopes = array_values(array_intersect(array_keys(api_scopes()), $scopes));
    if ($name === '') {
        throw new InvalidArgumentException(t('Podaj nazwę tokenu (kto albo co będzie go używać).'));
    }
    if (!$scopes) {
        throw new InvalidArgumentException(t('Zaznacz przynajmniej jeden zakres.'));
    }
    $source = api_source_slug($source !== '' ? $source : $name);
    if ($source === '') {
        $source = 'api';
    }
    if ($expiresAt !== null && $expiresAt !== '') {
        $date = DateTime::createFromFormat('Y-m-d', $expiresAt);
        if (!$date || $date->format('Y-m-d') !== $expiresAt) {
            throw new InvalidArgumentException(t('Data ważności musi mieć postać RRRR-MM-DD.'));
        }
        $expiresAt .= ' 23:59:59';
    } else {
        $expiresAt = null;
    }
    $token = 'smk_' . bin2hex(random_bytes(24));
    db()->prepare('INSERT INTO api_tokens (name, source, token_hash, token_prefix, scopes, notes, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), ?)')
        ->execute([$name, $source, api_token_hash($token), substr($token, 0, 10), implode(',', $scopes), $notes !== null && trim($notes) !== '' ? mb_substr(trim($notes), 0, 255) : null, $createdBy, $expiresAt]);
    return [(int) db()->lastInsertId(), $token];
}

/** Ważny token (nieodwołany, nieprzeterminowany) albo null. */
function api_token_find(string $token): ?array
{
    $token = trim($token);
    if ($token === '' || strlen($token) > 200) {
        return null;
    }
    $stmt = db()->prepare('SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())');
    $stmt->execute([api_token_hash($token)]);
    $row = $stmt->fetch();
    if (!$row) {
        return null;
    }
    $row['scope_list'] = array_filter(explode(',', (string) $row['scopes']));
    return $row;
}

function api_token_revoke(int $id): void
{
    db()->prepare('UPDATE api_tokens SET revoked_at = NOW() WHERE id = ? AND revoked_at IS NULL')->execute([$id]);
}

function api_client_ip(): string
{
    return substr((string) ($_SERVER['REMOTE_ADDR'] ?? ''), 0, 60);
}

function api_token_touch(array $token): void
{
    db()->prepare('UPDATE api_tokens SET last_used_at = NOW(), last_used_ip = ?, use_count = use_count + 1 WHERE id = ?')->execute([api_client_ip(), (int) $token['id']]);
}

/** Token z nagłówka żądania: "Authorization: Bearer ..." albo "X-Api-Token: ...". Nigdy z adresu URL. */
function api_request_token(): string
{
    $headers = [];
    if (function_exists('getallheaders')) {
        foreach ((array) getallheaders() as $name => $value) {
            $headers[strtolower((string) $name)] = (string) $value;
        }
    }
    $auth = $headers['authorization'] ?? (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''));
    if (preg_match('/^Bearer\s+(\S+)\s*$/i', $auth, $m)) {
        return $m[1];
    }
    return trim($headers['x-api-token'] ?? (string) ($_SERVER['HTTP_X_API_TOKEN'] ?? ''));
}

/** Token zapisany w treści raportu agenta (atrybut token="..." w XML albo pole "token" w JSON) - dla agentów bez nagłówka. */
function api_token_from_body(string $raw): string
{
    $head = substr($raw, 0, 4000);
    if (preg_match('/<sysmon_scan\b[^>]*\stoken="([^"]*)"/', $head, $m)) {
        return html_entity_decode($m[1], ENT_QUOTES | ENT_XML1, 'UTF-8');
    }
    if (preg_match('/"token"\s*:\s*"([^"\\\\]*)"/', $raw, $m)) {
        return $m[1];
    }
    return '';
}

function api_log_write(?array $token, string $method, string $path, int $status, ?string $summary): void
{
    try {
        $pdo = db();
        $pdo->prepare('INSERT INTO api_log (token_id, token_name, method, path, status, ip, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())')
            ->execute([$token['id'] ?? null, $token['name'] ?? null, substr($method, 0, 8), mb_substr($path, 0, 255), $status, api_client_ip(), $summary !== null ? mb_substr($summary, 0, 255) : null]);
        if (random_int(1, 200) === 1) {
            $pdo->exec('DELETE FROM api_log WHERE created_at < NOW() - INTERVAL 90 DAY');
        }
    } catch (Throwable $e) {
        // dziennik nie może zepsuć odpowiedzi
    }
}

/* ====================== Typy i pola ====================== */

/** Typy elementów dostępne przez API: ewidencja bez kont, haseł i raportów agentów. */
function api_types(): array
{
    static $types = null;
    if ($types === null) {
        $types = [];
        foreach (entity_definitions() as $type => $def) {
            if (in_array($type, ['access_credentials', 'agent_hosts'], true) || str_ends_with($type, '_users')) {
                continue;
            }
            $types[$type] = $def;
        }
    }
    return $types;
}

/** Pola typu dostępne przez API - bez pól szyfrowanych i wszystkiego, co wygląda na sekret. */
function api_fields(array $def): array
{
    $out = [];
    foreach ($def['fields'] as $field => $meta) {
        if (($meta['type'] ?? 'text') === 'secret' || preg_match('/password|secret|token|license_key|passphrase/i', $field)) {
            continue;
        }
        $out[$field] = $meta;
    }
    return $out;
}

function api_has_updated_at(string $table): bool
{
    static $cache = [];
    if (!isset($cache[$table])) {
        $cache[$table] = (bool) db()->query("SHOW COLUMNS FROM {$table} LIKE 'updated_at'")->fetch();
    }
    return $cache[$table];
}

/** Identyfikatory zewnętrzne elementów: [id elementu => [źródło => identyfikator]]. */
function api_refs(string $type, array $ids): array
{
    $ids = array_values(array_unique(array_map('intval', $ids)));
    if (!$ids) {
        return [];
    }
    $stmt = db()->prepare('SELECT entity_id, source, external_id FROM external_refs WHERE entity_type = ? AND entity_id IN (' . implode(',', $ids) . ')');
    $stmt->execute([$type]);
    $out = [];
    foreach ($stmt as $row) {
        $out[(int) $row['entity_id']][$row['source']] = $row['external_id'];
    }
    return $out;
}

function api_record(string $type, array $def, array $row, array $refs): array
{
    $id = (int) $row['id'];
    $out = ['id' => $id];
    foreach (api_fields($def) as $field => $meta) {
        $value = $row[$field] ?? null;
        $kind = $meta['type'] ?? 'text';
        if ($value !== null && ($kind === 'select' || ($kind === 'number' && preg_match('/^-?\d+$/', (string) $value)))) {
            $value = (int) $value;
        } elseif ($value !== null && $kind === 'number' && is_numeric($value)) {
            $value = (float) $value;
        }
        $out[$field] = $value;
    }
    $out['updated_at'] = isset($row['_updated']) && $row['_updated'] !== null ? date('c', (int) $row['_updated']) : null;
    $out['external_ids'] = (object) ($refs[$id] ?? []);
    return $out;
}

function api_select_sql(array $def): string
{
    $table = (string) $def['table'];
    return 'SELECT t.*' . (api_has_updated_at($table) ? ', UNIX_TIMESTAMP(t.updated_at) AS _updated' : '') . " FROM {$table} t";
}

function api_fetch(string $type, array $def, int $id): ?array
{
    $stmt = db()->prepare(api_select_sql($def) . ' WHERE t.id = ?');
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    return $row ? api_record($type, $def, $row, api_refs($type, [$id])) : null;
}

function api_limits(array $query, int $default = 100, int $max = 1000): array
{
    $limit = isset($query['limit']) && is_numeric($query['limit']) ? max(1, min($max, (int) $query['limit'])) : $default;
    $offset = isset($query['offset']) && is_numeric($query['offset']) ? max(0, (int) $query['offset']) : 0;
    return [$limit, $offset];
}

function api_time(mixed $value, string $param): int
{
    $time = is_scalar($value) ? strtotime((string) $value) : false;
    if ($time === false) {
        throw new ApiError(400, 'bad_parameter', "Parametr {$param} musi być datą, np. 2026-12-01 albo 2026-12-01T10:30:00+01:00.");
    }
    return $time;
}

/* ====================== Odczyt ====================== */

function api_list(string $type, array $def, array $query): array
{
    $pdo = db();
    $table = (string) $def['table'];
    $fields = api_fields($def);
    $where = [];
    $params = [];
    $join = '';
    foreach ($fields as $field => $meta) {
        if (isset($query[$field]) && is_scalar($query[$field]) && !in_array($field, ['limit', 'offset', 'q', 'updated_since', 'external_id', 'source', 'match'], true)) {
            $where[] = "t.{$field} = ?";
            $params[] = (string) $query[$field];
        }
    }
    if (isset($query['q']) && is_scalar($query['q']) && trim((string) $query['q']) !== '') {
        $like = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], trim((string) $query['q'])) . '%';
        $parts = [];
        foreach ($fields as $field => $meta) {
            if (in_array($meta['type'] ?? 'text', ['text', 'textarea', 'email'], true)) {
                $parts[] = "t.{$field} LIKE ?";
                $params[] = $like;
            }
        }
        if ($parts) {
            $where[] = '(' . implode(' OR ', $parts) . ')';
        }
    }
    if (isset($query['updated_since'])) {
        if (!api_has_updated_at($table)) {
            throw new ApiError(400, 'bad_parameter', 'Ten typ nie ma znacznika czasu zmiany.');
        }
        $where[] = 'UNIX_TIMESTAMP(t.updated_at) >= ?';
        $params[] = api_time($query['updated_since'], 'updated_since');
    }
    if (isset($query['external_id']) && is_scalar($query['external_id'])) {
        $join = ' JOIN external_refs r ON r.entity_type = ' . $pdo->quote($type) . ' AND r.entity_id = t.id AND r.external_id = ' . $pdo->quote((string) $query['external_id']);
        if (isset($query['source']) && is_scalar($query['source'])) {
            $join .= ' AND r.source = ' . $pdo->quote((string) $query['source']);
        }
    }
    [$limit, $offset] = api_limits($query);
    $sqlWhere = $where ? ' WHERE ' . implode(' AND ', $where) : '';
    $count = $pdo->prepare("SELECT COUNT(DISTINCT t.id) FROM {$table} t{$join}{$sqlWhere}");
    $count->execute($params);
    $stmt = $pdo->prepare(api_select_sql($def) . $join . $sqlWhere . " GROUP BY t.id ORDER BY t.id LIMIT {$limit} OFFSET {$offset}");
    $stmt->execute($params);
    $rows = $stmt->fetchAll();
    $refs = api_refs($type, array_column($rows, 'id'));
    return [
        'type' => $type,
        'total' => (int) $count->fetchColumn(),
        'limit' => $limit,
        'offset' => $offset,
        'items' => array_map(fn ($row) => api_record($type, $def, $row, $refs), $rows),
    ];
}

/** Opis typów i pól - API opisuje samo siebie, żeby integracja nie musiała zgadywać nazw. */
function api_describe_types(): array
{
    $out = [];
    foreach (api_types() as $type => $def) {
        $fields = [];
        foreach (api_fields($def) as $field => $meta) {
            $item = ['name' => $field, 'label' => (string) $meta['label'], 'type' => (string) ($meta['type'] ?? 'text'), 'required' => !empty($meta['required'])];
            if (($meta['type'] ?? '') === 'select') {
                $item['references'] = (string) $meta['ref'];
            }
            if (($meta['type'] ?? '') === 'select_static') {
                $item['options'] = array_map('strval', array_keys($meta['options']));
            }
            $fields[] = $item;
        }
        $out[] = ['type' => $type, 'title' => (string) $def['title'], 'fields' => $fields];
    }
    return $out;
}

function api_contact(?array $contact): ?array
{
    return $contact ? ['id' => (int) $contact['id'], 'name' => (string) $contact['name'], 'email' => $contact['email'] ?: null, 'phone' => $contact['phone'] ?: null] : null;
}

function api_device(array $d, array $contacts): array
{
    $cve = cve_reports($d['type'])[$d['id']] ?? null;
    return [
        'type' => $d['type'],
        'id' => $d['id'],
        'name' => $d['alias'] ?? $d['name'],
        'vendor' => $d['vendor'] ?: null,
        'model' => $d['model'] ?: null,
        'serial_number' => $d['serial'] ?: null,
        'hardware_version' => $d['hardware'] ?: null,
        'os_name' => $d['os_name'] ?: null,
        'os_version' => $d['os_version'] ?: null,
        'os_source' => $d['os_source'] ?: null,
        'firmware_version' => $d['firmware'] ?: null,
        'maintainer' => api_contact($contacts[$d['maintainer']] ?? null),
        // Podatności: alert / warning / ok / pending (baza jeszcze nie pobrana) / none (nie ma czego sprawdzić)
        // end_of_support: system po końcu wsparcia producenta (state: ended) albo do pół roku przed nim (soon); null = wspierany lub nieznany
        'cve' => $cve ? ['status' => $cve['level'], 'alerts' => $cve['alerts'], 'warnings' => $cve['warnings'], 'reviewed' => $cve['reviewed'],
            'end_of_support' => !empty($cve['eol']) ? ['state' => $cve['eol']['state'], 'system' => $cve['eol']['label'], 'date' => $cve['eol']['date'], 'extended_support_until' => $cve['eol']['extended'], 'reviewed' => $cve['eol']['review'] ? $cve['eol']['review']['state'] : null] : null] : null,
        'projects' => array_values($d['projects']),
        'systems' => array_values($d['projects']),     // dawna nazwa pola - dla integracji sprzed scalenia systemów z projektami
        'last_scan_at' => $d['last_scan'] !== '' ? $d['last_scan'] : null,
    ];
}

/** Wszystkie urządzenia z systemem, firmware, sprzętem i osobą odpowiedzialną - do pytań "kto ma wersję X". */
function api_devices(array $query): array
{
    $contacts = versions_contacts();
    $filters = ['type' => 'type', 'vendor' => 'vendor', 'model' => 'model', 'os_name' => 'os_name', 'os_version' => 'os_version', 'firmware_version' => 'firmware', 'hardware_version' => 'hardware'];
    $items = [];
    foreach (versions_devices(true) as $d) {
        foreach ($filters as $param => $key) {
            if (isset($query[$param]) && is_scalar($query[$param]) && stripos((string) $d[$key], (string) $query[$param]) === false) {
                continue 2;
            }
        }
        if (isset($query['maintainer_contact_id']) && (int) $query['maintainer_contact_id'] !== $d['maintainer']) {
            continue;
        }
        $items[] = api_device($d, $contacts);
    }
    [$limit, $offset] = api_limits($query, 1000, 5000);
    return ['total' => count($items), 'limit' => $limit, 'offset' => $offset, 'items' => array_slice($items, $offset, $limit)];
}

/** Wykryte oprogramowanie z wersjami: filtr po produkcie (fragment nazwy) i wersji (początek albo fragment). */
function api_software(array $query): array
{
    $pdo = db();
    $where = [];
    $params = [];
    $like = fn (string $value) => '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value) . '%';
    foreach (['product' => 'product', 'version' => 'version', 'category' => 'category'] as $param => $column) {
        if (isset($query[$param]) && is_scalar($query[$param]) && trim((string) $query[$param]) !== '') {
            $where[] = "{$column} LIKE ?";
            $params[] = $like(trim((string) $query[$param]));
        }
    }
    if (isset($query['entity_type']) && isset(versions_types()[(string) $query['entity_type']])) {
        $where[] = 'entity_type = ?';
        $params[] = (string) $query['entity_type'];
    }
    [$limit, $offset] = api_limits($query, 500, 5000);
    $sqlWhere = $where ? ' WHERE ' . implode(' AND ', $where) : '';
    $count = $pdo->prepare('SELECT COUNT(*) FROM detected_software' . $sqlWhere);
    $count->execute($params);
    $stmt = $pdo->prepare('SELECT * FROM detected_software' . $sqlWhere . " ORDER BY product, version, entity_type, entity_id LIMIT {$limit} OFFSET {$offset}");
    $stmt->execute($params);
    $devices = versions_devices(true);
    $contacts = versions_contacts();
    $items = [];
    foreach ($stmt as $row) {
        $device = $devices[$row['entity_type'] . ':' . $row['entity_id']] ?? null;
        $items[] = [
            'product' => $row['product'],
            'version' => $row['version'],
            'category' => $row['category'],
            'detail' => $row['detail'],
            'source' => $row['source'],
            'running' => $row['running'] === null ? null : (bool) $row['running'],
            'first_seen_at' => $row['first_seen_at'],
            'last_seen_at' => $row['last_seen_at'],
            'device' => $device ? api_device($device, $contacts) : ['type' => $row['entity_type'], 'id' => (int) $row['entity_id']],
        ];
    }
    return ['total' => (int) $count->fetchColumn(), 'limit' => $limit, 'offset' => $offset, 'items' => $items];
}

/** Podatności (CVE) urządzeń: jeden wiersz na podatność w składniku urządzenia, bez rozpatrzonych przez człowieka. */
function api_vulnerabilities(array $query): array
{
    $devices = versions_devices(true);
    $contacts = versions_contacts();
    $items = [];
    $ids = [];
    foreach ($devices as $device) {
        if (isset($query['type']) && $query['type'] !== $device['type']) {
            continue;
        }
        $report = cve_reports($device['type'])[$device['id']] ?? null;
        foreach ($report['components'] ?? [] as $component) {
            foreach ($component['hits'] as $hit) {
                if ($hit['review'] && empty($query['include_reviewed'])) {
                    continue;
                }
                if ((isset($query['status']) && $query['status'] !== $hit['level']) || (isset($query['cve_id']) && strcasecmp((string) $query['cve_id'], $hit['cve_id']) !== 0)
                    || (isset($query['severity']) && strcasecmp((string) $query['severity'], (string) $hit['severity']) !== 0)) {
                    continue;
                }
                $ids[] = $hit['cve_id'];
                $items[] = ['cve_id' => $hit['cve_id'], 'status' => $hit['level'], 'severity' => $hit['severity'], 'score' => $hit['score'] !== null ? (float) $hit['score'] : null,
                    'actively_exploited' => (bool) $hit['kev'], 'certain' => $hit['certainty'] === 'confirmed', 'note' => $hit['note'] !== '' ? $hit['note'] : null,
                    'component' => $component['label'], 'source' => $hit['origin'] ?? 'nvd', 'fix' => $hit['fix'] ? 'aktualizacja ' . $hit['fix'] : null,
                    'packages' => isset($hit['packages']) ? array_map(fn ($p) => ['name' => $p[0], 'installed' => $p[1], 'fixed' => $p[2]], $hit['packages']) : null,
                    'advisory' => ($hit['advisory'] ?? '') !== '' ? $hit['advisory'] : null, 'paid_support_only' => !empty($hit['els']),
                    'reviewed' => $hit['review'] ? $hit['review']['state'] : null,
                    'device' => ['type' => $device['type'], 'id' => $device['id'], 'name' => $device['alias'] ?? $device['name'], 'maintainer' => api_contact($contacts[$device['maintainer']] ?? null)]];
            }
        }
    }
    $records = cve_records($ids);
    foreach ($items as &$item) {
        $record = $records[$item['cve_id']] ?? [];
        $item['description'] = $record['description'] ?? null;
        $item['published'] = $record['published'] ?? null;
        $item['url'] = 'https://nvd.nist.gov/vuln/detail/' . $item['cve_id'];
    }
    unset($item);
    usort($items, fn ($a, $b) => [$a['status'] === 'alert' ? 0 : 1, -(float) $a['score'], $a['cve_id']] <=> [$b['status'] === 'alert' ? 0 : 1, -(float) $b['score'], $b['cve_id']]);
    [$limit, $offset] = api_limits($query, 500, 5000);
    return ['total' => count($items), 'limit' => $limit, 'offset' => $offset, 'items' => array_slice($items, $offset, $limit)];
}

function api_version_changes(array $query): array
{
    $pdo = db();
    $where = '';
    $params = [];
    if (isset($query['since'])) {
        $where = ' WHERE UNIX_TIMESTAMP(changed_at) >= ?';
        $params[] = api_time($query['since'], 'since');
    }
    [$limit, $offset] = api_limits($query, 500, 5000);
    $stmt = $pdo->prepare('SELECT * FROM version_changes' . $where . " ORDER BY changed_at DESC, id DESC LIMIT {$limit} OFFSET {$offset}");
    $stmt->execute($params);
    $devices = versions_devices(true);
    $items = [];
    foreach ($stmt as $row) {
        $device = $devices[$row['entity_type'] . ':' . $row['entity_id']] ?? null;
        $items[] = ['changed_at' => $row['changed_at'], 'entity_type' => $row['entity_type'], 'entity_id' => (int) $row['entity_id'], 'entity_name' => $device ? ($device['alias'] ?? $device['name']) : null,
            'product' => $row['product'], 'old_version' => $row['old_version'], 'new_version' => $row['new_version']];
    }
    return ['limit' => $limit, 'offset' => $offset, 'items' => $items];
}

/* ====================== Zapis ====================== */

/** Sprawdza i normalizuje pola z żądania. Zwraca [dane do zapisu, błędy per pole]. */
function api_validate(array $def, array $input, bool $creating): array
{
    $fields = api_fields($def);
    $data = [];
    $errors = [];
    foreach ($input as $field => $value) {
        if (!isset($fields[$field])) {
            $errors[(string) $field] = isset($def['fields'][$field]) ? 'Tego pola nie ustawia się przez API.' : 'Nieznane pole.';
            continue;
        }
        if (is_array($value) || is_object($value)) {
            $errors[$field] = 'Wartość musi być tekstem, liczbą albo null.';
            continue;
        }
        $meta = $fields[$field];
        $kind = $meta['type'] ?? 'text';
        if (is_bool($value)) {
            $value = $value ? '1' : '0';
        }
        $value = $value === null ? '' : trim((string) $value);
        if ($value === '') {
            if (!empty($meta['required'])) {
                $errors[$field] = 'Pole wymagane - nie może być puste.';
            } else {
                $data[$field] = null;
            }
            continue;
        }
        if ($kind === 'select') {
            $ref = preg_replace('/[^a-z0-9_]/i', '', (string) $meta['ref']);
            $exists = ctype_digit($value) ? db()->prepare("SELECT 1 FROM {$ref} WHERE id = ?") : null;
            if ($exists) {
                $exists->execute([(int) $value]);
            }
            if (!$exists || !$exists->fetchColumn()) {
                $errors[$field] = "Nie ma elementu typu {$ref} o takim id.";
                continue;
            }
            $data[$field] = (int) $value;
        } elseif ($kind === 'select_static') {
            if (!array_key_exists($value, $meta['options'])) {
                $errors[$field] = 'Dozwolone wartości: ' . implode(', ', array_keys($meta['options'])) . '.';
                continue;
            }
            $data[$field] = $value;
        } elseif ($kind === 'number') {
            if (!is_numeric($value)) {
                $errors[$field] = 'To pole wymaga liczby.';
                continue;
            }
            $data[$field] = $value;
        } elseif ($kind === 'date') {
            $date = DateTime::createFromFormat('Y-m-d', $value);
            if (!$date || $date->format('Y-m-d') !== $value) {
                $errors[$field] = 'Data musi mieć postać RRRR-MM-DD.';
                continue;
            }
            $data[$field] = $value;
        } elseif ($kind === 'email') {
            if (!filter_var($value, FILTER_VALIDATE_EMAIL)) {
                $errors[$field] = 'Niepoprawny adres e-mail.';
                continue;
            }
            $data[$field] = $value;
        } else {
            $data[$field] = $value;
        }
    }
    if ($creating) {
        foreach ($fields as $field => $meta) {
            if (!empty($meta['required']) && !array_key_exists($field, $input)) {
                $errors[$field] = 'Pole wymagane przy tworzeniu.';
            }
        }
    }
    return [$data, $errors];
}

/**
 * Tworzy albo zmienia element. Kolejność szukania istniejącego elementu:
 *  1. id z adresu,  2. identyfikator zewnętrzny (external_id + źródło tokenu),  3. pola wskazane w "match".
 * Zwraca [kod HTTP, odpowiedź, opis do dziennika].
 */
function api_write(string $type, array $def, ?int $id, array $body, array $token, string $matchParam): array
{
    $pdo = db();
    $table = (string) $def['table'];
    $source = (string) $token['source'];
    $externalId = null;
    if (array_key_exists('external_id', $body)) {
        $externalId = is_scalar($body['external_id']) ? mb_substr(trim((string) $body['external_id']), 0, 190) : '';
        if ($externalId === '') {
            throw new ApiError(422, 'validation_failed', 'external_id nie może być puste.');
        }
        unset($body['external_id']);
    }
    $match = $body['match'] ?? ($matchParam !== '' ? explode(',', $matchParam) : []);
    unset($body['match']);
    $match = array_values(array_filter(array_map(fn ($field) => is_scalar($field) ? trim((string) $field) : '', (array) $match)));

    $exists = $pdo->prepare("SELECT id FROM {$table} WHERE id = ?");
    $how = 'utworzono';
    if ($id !== null) {
        $exists->execute([$id]);
        if (!$exists->fetchColumn()) {
            throw new ApiError(404, 'not_found', "Nie ma elementu {$type} o id {$id}.");
        }
        $how = 'zmieniono';
    } elseif ($externalId !== null) {
        $ref = $pdo->prepare('SELECT id, entity_id FROM external_refs WHERE entity_type = ? AND source = ? AND external_id = ?');
        $ref->execute([$type, $source, $externalId]);
        $found = $ref->fetch();
        if ($found) {
            $exists->execute([(int) $found['entity_id']]);
            if ($exists->fetchColumn()) {
                $id = (int) $found['entity_id'];
                $how = 'zmieniono (po identyfikatorze zewnętrznym)';
            } else {
                $pdo->prepare('DELETE FROM external_refs WHERE id = ?')->execute([(int) $found['id']]);     // element usunięto w panelu
            }
        }
    }
    if ($id === null && $match) {
        $fields = api_fields($def);
        $where = [];
        $params = [];
        foreach ($match as $field) {
            if (!isset($fields[$field]) || !isset($body[$field]) || !is_scalar($body[$field]) || trim((string) $body[$field]) === '') {
                throw new ApiError(422, 'validation_failed', "Pole „{$field}” wskazane w match musi być polem tego typu i mieć wartość w żądaniu.");
            }
            $where[] = "{$field} = ?";
            $params[] = trim((string) $body[$field]);
        }
        $stmt = $pdo->prepare("SELECT id FROM {$table} WHERE " . implode(' AND ', $where) . ' LIMIT 2');
        $stmt->execute($params);
        $ids = $stmt->fetchAll(PDO::FETCH_COLUMN);
        if (count($ids) > 1) {
            throw new ApiError(409, 'ambiguous_match', 'Do pól z match pasuje więcej niż jeden element - wskaż element przez id albo dodaj pole do match.');
        }
        if ($ids) {
            $id = (int) $ids[0];
            $how = 'zmieniono (dopasowano po: ' . implode(', ', $match) . ')';
        }
    }

    [$data, $errors] = api_validate($def, $body, $id === null);
    if ($type === 'documents' && isset($data['content_html'])) {
        $data['content_html'] = document_sanitize((string) $data['content_html']);
        $data['content_text'] = document_plain_text($data['content_html']);
    }
    if ($errors) {
        throw new ApiError(422, 'validation_failed', 'Żądanie zawiera błędne pola.', ['fields' => $errors]);
    }
    try {
        if ($id === null) {
            $columns = array_keys($data);
            $pdo->prepare("INSERT INTO {$table} (" . implode(', ', $columns) . ') VALUES (' . implode(', ', array_fill(0, count($columns), '?')) . ')')->execute(array_values($data));
            $id = (int) $pdo->lastInsertId();
            $status = 201;
        } else {
            if ($data) {
                $pdo->prepare("UPDATE {$table} SET " . implode(', ', array_map(fn ($column) => "{$column} = ?", array_keys($data))) . ' WHERE id = ?')->execute(array_merge(array_values($data), [$id]));
            }
            $status = 200;
        }
    } catch (PDOException $e) {
        throw new ApiError(422, 'not_saved', 'Baza odrzuciła zapis: ' . preg_replace('/^SQLSTATE\[\w+\](?: \[\d+\])?:?\s*/', '', $e->getMessage()));
    }
    if ($externalId !== null) {
        // Identyfikator zewnętrzny wskazuje od teraz na ten element (także gdy wcześniej wskazywał inny).
        $pdo->prepare('DELETE FROM external_refs WHERE entity_type = ? AND source = ? AND (external_id = ? OR entity_id = ?)')->execute([$type, $source, $externalId, $id]);
        $pdo->prepare('INSERT INTO external_refs (entity_type, entity_id, source, external_id, created_at) VALUES (?, ?, ?, ?, NOW())')->execute([$type, $id, $source, $externalId]);
    }
    versions_log_os($pdo, $type, $id);     // zmiana systemu / wersji przez API trafia do historii wersji
    return [$status, ['created' => $status === 201, 'item' => api_fetch($type, $def, $id)], "{$type} #{$id}: {$how}" . ($data ? ' [' . implode(', ', array_keys($data)) . ']' : '')];
}

/** Wynik skanu hosta w formacie agenta (XML albo JSON) - importowany tak samo jak raport agenta. */
function api_ingest_host(string $raw): array
{
    if (trim($raw) === '') {
        throw new ApiError(400, 'empty_body', 'Brak treści żądania - wyślij raport agenta (XML albo JSON).');
    }
    try {
        $payload = normalize_agent_payload($raw);
    } catch (RuntimeException $e) {
        throw new ApiError(400, 'bad_payload', $e->getMessage());
    }
    // Token uwierzytelnia nadawcę, ale nie identyfikuje hosta i nie trafia do bazy razem z raportem.
    $payload['token'] = 'manual-import';
    try {
        $result = import_agent_payload($payload);
    } catch (AgentBlockedException $e) {
        throw new ApiError(403, 'agent_blocked', $e->getMessage());
    } catch (RuntimeException $e) {
        throw new ApiError(400, 'bad_payload', $e->getMessage());
    }
    return [$result, 'skan hosta ' . (string) ($payload['hostname'] ?? '')];
}

/* ====================== Obsługa żądania ====================== */

/** Sprawdza token i zakres; rzuca 401 / 403. Zwraca wiersz tokenu. */
function api_authenticate(?string $scope, ?string $bodyToken = null): array
{
    $given = api_request_token();
    if ($given === '' && $bodyToken !== null) {
        $given = $bodyToken;
    }
    if ($given === '') {
        throw new ApiError(401, 'unauthorized', 'Brak tokenu. Wyślij nagłówek „Authorization: Bearer <token>”. Token tworzy administrator w „API i tokeny”.');
    }
    $token = api_token_find($given);
    if (!$token) {
        throw new ApiError(401, 'unauthorized', 'Token jest nieprawidłowy, odwołany albo wygasł.');
    }
    if ($scope !== null && !in_array($scope, $token['scope_list'], true)) {
        throw new ApiError(403, 'forbidden', 'Ten token nie ma zakresu „' . $scope . '” (' . api_scopes()[$scope] . ').');
    }
    return $token;
}

/** Treść żądania; sonda pakuje duże wyniki skanów (nagłówek X-Sysmon-Encoding: gzip). */
function api_raw_body(): string
{
    static $body = null;
    if ($body === null) {
        $body = (string) file_get_contents('php://input');
        if (strtolower((string) ($_SERVER['HTTP_X_SYSMON_ENCODING'] ?? '')) === 'gzip' && $body !== '') {
            $plain = @gzdecode($body, 128 * 1024 * 1024);
            if ($plain === false) {
                throw new ApiError(400, 'bad_encoding', 'Treść oznaczona jako gzip nie daje się rozpakować.');
            }
            $body = $plain;
        }
    }
    return $body;
}

function api_json_body(): array
{
    $raw = api_raw_body();
    if (trim($raw) === '') {
        return [];
    }
    $body = json_decode($raw, true);
    if (!is_array($body) || array_is_list($body) && $body !== []) {
        throw new ApiError(400, 'bad_json', 'Treść żądania musi być obiektem JSON, np. {"name": "sw-01"}.');
    }
    return $body;
}

function api_route(string $method, array $segments, array &$ctx): array
{
    $query = $_GET;
    unset($query['path']);
    $first = $segments[0] ?? 'ping';
    $only = function (string ...$allowed) use ($method): void {
        if (!in_array($method, $allowed, true)) {
            throw new ApiError(405, 'method_not_allowed', 'Ta ścieżka obsługuje: ' . implode(', ', $allowed) . '.');
        }
    };

    if ($first === 'ping' && count($segments) <= 1) {
        $only('GET');
        $ctx['token'] = api_authenticate(null);
        return [200, ['name' => $ctx['token']['name'], 'source' => $ctx['token']['source'], 'scopes' => array_values($ctx['token']['scope_list']), 'expires_at' => $ctx['token']['expires_at'], 'time' => date('c')]];
    }
    if ($first === 'openapi.json' && count($segments) === 1) {
        $only('GET');
        $ctx['token'] = api_authenticate(null);
        return [200, apidocs_openapi(apidocs_base_urls()[1]), true];
    }
    if ($first === 'scans') {
        $only('POST');
        $raw = api_raw_body();
        $ctx['token'] = api_authenticate('ingest', api_token_from_body($raw));
        if (($segments[1] ?? '') !== 'host' || count($segments) !== 2) {
            throw new ApiError(404, 'not_found', 'Dostępne: POST /v1/scans/host (raport agenta).');
        }
        [$result, $ctx['summary']] = api_ingest_host($raw);
        return [200, $result];
    }
    if ($first === 'probe') {
        return probe_api_route($method, $segments, $query, $ctx);
    }
    if ($first === 'relay') {
        return relay_api_route($method, $segments, $query, $ctx);
    }
    if ($first === 'automation') {
        return automation_api_route($method, $segments, $query, $ctx);
    }
    if (in_array($first, ['types', 'devices', 'software', 'version-changes', 'vulnerabilities'], true) && count($segments) === 1) {
        $only('GET');
        $ctx['token'] = api_authenticate('read');
        return [200, match ($first) {
            'types' => ['types' => api_describe_types()],
            'devices' => api_devices($query),
            'software' => api_software($query),
            'version-changes' => api_version_changes($query),
            'vulnerabilities' => api_vulnerabilities($query),
        }];
    }

    if ($first === 'business_systems') {
        $first = 'projects';     // dawna nazwa - integracje sprzed scalenia systemów z projektami
    }
    $def = api_types()[$first] ?? null;
    if (!$def || count($segments) > 2) {
        throw new ApiError(404, 'not_found', 'Nieznana ścieżka. Lista typów: GET /v1/types.');
    }
    if (count($segments) === 1) {
        $only('GET', 'POST');
        if ($method === 'GET') {
            $ctx['token'] = api_authenticate('read');
            return [200, api_list($first, $def, $query)];
        }
        $ctx['token'] = api_authenticate('write');
        [$status, $payload, $ctx['summary']] = api_write($first, $def, null, api_json_body(), $ctx['token'], is_scalar($query['match'] ?? null) ? (string) $query['match'] : '');
        return [$status, $payload];
    }
    if (!ctype_digit((string) $segments[1])) {
        throw new ApiError(404, 'not_found', 'Po nazwie typu podaj liczbowe id elementu.');
    }
    $id = (int) $segments[1];
    if ($method === 'DELETE') {
        throw new ApiError(405, 'method_not_allowed', 'Usuwanie przez API nie jest dostępne - elementy usuwa się w panelu (ze sprzątaniem powiązań).');
    }
    $only('GET', 'PUT', 'PATCH');
    if ($method === 'GET') {
        $ctx['token'] = api_authenticate('read');
        $item = api_fetch($first, $def, $id);
        if (!$item) {
            throw new ApiError(404, 'not_found', "Nie ma elementu {$first} o id {$id}.");
        }
        return [200, ['item' => $item]];
    }
    $ctx['token'] = api_authenticate('write');
    [$status, $payload, $ctx['summary']] = api_write($first, $def, $id, api_json_body(), $ctx['token'], '');
    return [$status, $payload];
}

function api_handle(): void
{
    // API nie używa sesji przeglądarki: klient bez ciasteczka nie dostaje nowego i nie zostawia pliku sesji.
    if (session_status() === PHP_SESSION_ACTIVE && empty($_COOKIE[session_name()])) {
        session_destroy();
    }
    header_remove('Set-Cookie');
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');

    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $path = trim((string) ($_SERVER['PATH_INFO'] ?? ($_GET['path'] ?? '')), '/');
    $segments = $path === '' ? [] : explode('/', $path);
    $ctx = ['token' => null, 'summary' => null, 'skip_log' => false];
    try {
        if ($segments && $segments[0] !== 'v1') {
            throw new ApiError(404, 'not_found', 'Nieznana wersja API. Adresy zaczynają się od /api.php/v1/ (np. /api.php/v1/ping).');
        }
        $routed = api_route($method, array_slice($segments, 1), $ctx);
        [$status, $payload] = $routed;
        $response = !empty($routed[2]) ? $payload : ['ok' => true] + $payload;     // trzeci element: odpowiedź bez koperty (np. specyfikacja OpenAPI)
    } catch (ApiError $e) {
        $status = $e->status;
        $response = ['ok' => false, 'error' => $e->errorCode, 'message' => $e->getMessage()] + $e->details;
        $ctx['summary'] = $e->errorCode . ': ' . $e->getMessage();
    } catch (Throwable $e) {
        error_log('SIEMDB API: ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
        $status = 500;
        $response = ['ok' => false, 'error' => 'server_error', 'message' => 'Błąd po stronie serwera - szczegóły w logu aplikacji.'];
        $ctx['summary'] = 'server_error';
    }
    if ($ctx['token']) {
        api_token_touch($ctx['token']);
    }
    if (empty($ctx['skip_log']) || $status >= 400) {
        api_log_write($ctx['token'], $method, '/' . $path, $status, $ctx['summary']);
    }
    http_response_code($status);
    echo json_encode($response, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
}

/** Czy wysyłka z agentów (agent.php) wymaga tokenu. Domyślnie tak; wyłączenie tylko na czas przepinania starych agentów. */
function api_agent_token_required(): bool
{
    return setting_get('agent_require_token', '1') !== '0';
}

<?php

/**
 * Jedno miejsce, przez które przechodzą zapisy w układzie 4.0 (pola wspólne w `devices`, reszta w `*_details`,
 * odczyt przez widoki pod dawnymi nazwami). Reszta portalu pisze zwykły SQL do "virtual_machines" itd.:
 * INSERT i DELETE są rozkładane na devices + tabela szczegółów, a UPDATE pól wspólnych trafia do devices.
 * UPDATE samych własnych kolumn i wszystkie odczyty idą do bazy bez zmian.
 */

const DEVICE_ROLES_RE = 'network_devices|physical_servers|hypervisors|virtual_machines|host_containers|discovered_hosts';

class DevicePDO extends PDO
{
    public function __construct(string $dsn, ?string $user = null, ?string $pass = null, ?array $options = null)
    {
        parent::__construct($dsn, $user, $pass, $options);
        $this->setAttribute(PDO::ATTR_STATEMENT_CLASS, [DeviceStatement::class, [$this]]);
    }

    public function exec(string $statement): int|false
    {
        if (device_router_matches($statement) && device_layout_active($this)) {
            $routed = device_route($this, $statement, []);
            if ($routed !== null) {
                return $routed;
            }
        }
        return parent::exec($statement);
    }
}

class DeviceStatement extends PDOStatement
{
    private ?int $routedCount = null;

    protected function __construct(private DevicePDO $pdo)
    {
    }

    public function execute(?array $params = null): bool
    {
        $this->routedCount = null;
        if (device_router_matches($this->queryString) && device_layout_active($this->pdo)) {
            $count = device_route($this->pdo, $this->queryString, $params ?? []);
            if ($count !== null) {
                $this->routedCount = $count;
                return true;
            }
        }
        return parent::execute($params);
    }

    public function rowCount(): int
    {
        return $this->routedCount ?? parent::rowCount();
    }
}

function device_router_matches(string $sql): bool
{
    return preg_match('/^\s*(INSERT(\s+IGNORE)?\s+INTO|UPDATE|DELETE\s+FROM)\s+`?(' . DEVICE_ROLES_RE . ')\b/i', $sql) === 1;
}

/** Czy tabele są już przebudowane (dawne nazwy to widoki). */
function device_layout_active(PDO $pdo, bool $refresh = false): bool
{
    static $active = null;
    if ($active === null || $refresh) {
        $active = $pdo->query("SELECT table_type FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'virtual_machines'")->fetchColumn() === 'VIEW';
    }
    return $active;
}

/** Skąd pochodzą zapisywane pola wspólne: 'manual' ustawiają formularze (człowiek), inaczej skan. */
function device_write_source(?string $set = null): string
{
    static $source = 'scan';
    if ($set !== null) {
        $source = $set;
    }
    return $source;
}

/** Zamienia :nazwy na ? i układa parametry po kolei. */
function device_sql_positional(string $sql, array $params): array
{
    if (!$params || array_is_list($params)) {
        return [$sql, array_values($params)];
    }
    $ordered = [];
    $sql = preg_replace_callback('/\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"|:(\w+)/', function ($m) use (&$ordered, $params) {
        if (!isset($m[1])) {
            return $m[0];
        }
        $ordered[] = array_key_exists($m[1], $params) ? $params[$m[1]] : ($params[':' . $m[1]] ?? null);
        return '?';
    }, $sql);
    return [$sql, $ordered];
}

/** Dzieli listę po przecinkach (albo tekst po słowie) na najwyższym poziomie, z pominięciem napisów i nawiasów. */
function device_sql_split(string $text, string $separator = ','): array
{
    $parts = [];
    $depth = 0;
    $quote = '';
    $start = 0;
    $length = strlen($text);
    $size = strlen($separator);
    for ($i = 0; $i < $length; $i++) {
        $c = $text[$i];
        if ($quote !== '') {
            if ($c === '\\') {
                $i++;
            } elseif ($c === $quote) {
                $quote = '';
            }
        } elseif ($c === "'" || $c === '"' || $c === '`') {
            $quote = $c;
        } elseif ($c === '(') {
            $depth++;
        } elseif ($c === ')') {
            $depth--;
        } elseif ($depth === 0 && strcasecmp(substr($text, $i, $size), $separator) === 0) {
            $parts[] = substr($text, $start, $i - $start);
            $start = $i + $size;
            $i += $size - 1;
        }
    }
    $parts[] = substr($text, $start);
    return array_map('trim', $parts);
}

function device_sql_marks(string $text): int
{
    return substr_count(preg_replace('/\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"/', '', $text), '?');
}

/** Zwraca liczbę zmienionych wierszy albo null, gdy zapis może iść do bazy bez zmian. */
function device_route(PDO $pdo, string $sql, array $params): ?int
{
    [$sql, $params] = device_sql_positional(trim($sql), $params);
    if (preg_match('/^INSERT(\s+IGNORE)?\s+INTO\s+`?(\w+)`?\s*\((.*?)\)\s*VALUES\s*\((.*)\)\s*(ON\s+DUPLICATE\s+KEY\s+UPDATE\s+(.*))?$/is', $sql, $m)) {
        return device_route_insert($pdo, $m[2], device_sql_split($m[3]), device_sql_split($m[4]), $params, $m[1] !== '', $m[6] ?? '');
    }
    if (preg_match('/^DELETE\s+FROM\s+`?(\w+)`?(\s+WHERE\s+.*)?$/is', $sql, $m)) {
        $q = $pdo->prepare("SELECT id FROM `{$m[1]}`" . ($m[2] ?? ''));
        $q->execute($params);
        $ids = $q->fetchAll(PDO::FETCH_COLUMN);
        foreach ($ids as $id) {
            device_store_delete($pdo, $m[1], (int) $id);
        }
        return count($ids);
    }
    if (preg_match('/^UPDATE\s+`?(' . DEVICE_ROLES_RE . ')`?\s+SET\s+(.*)$/is', $sql, $m)) {
        return device_route_update($pdo, $m[1], $m[2], $params);
    }
    if (preg_match('/^INSERT\b/i', $sql)) {
        throw new RuntimeException('Nieobsługiwany zapis do tabeli urządzeń: ' . mb_substr($sql, 0, 160));
    }
    return null;     // UPDATE z aliasem / złączeniem - tylko własne kolumny roli
}

function device_route_insert(PDO $pdo, string $role, array $columns, array $values, array $params, bool $ignore, string $duplicate): int
{
    $columns = array_map(fn ($c) => trim($c, '` '), $columns);
    $select = [];
    foreach ($values as $i => $value) {
        $select[] = "{$value} AS c{$i}";
    }
    $q = $pdo->prepare('SELECT ' . implode(', ', $select));
    $q->execute($params);
    $data = array_combine($columns, array_values($q->fetch(PDO::FETCH_ASSOC)));
    $device = 0;
    if ($role === 'discovered_hosts' && !empty($data['entity_type']) && preg_match('/^(' . DEVICE_ROLES_RE . ')$/', (string) $data['entity_type'])) {
        $device = device_of($pdo, (string) $data['entity_type'], (int) ($data['entity_id'] ?? 0));
    }
    try {
        device_store_insert($pdo, $role, $data, device_source_for($role, implode(' ', $values), $data), $device);
    } catch (PDOException $e) {
        if (($e->errorInfo[1] ?? 0) === 1062 && ($ignore || $duplicate !== '')) {
            if ($duplicate !== '') {
                throw new RuntimeException("ON DUPLICATE KEY w {$role} nie jest obsługiwane.");
            }
            return 0;
        }
        throw $e;
    }
    return 1;
}

function device_of(PDO $pdo, string $role, int $id): int
{
    $q = $pdo->prepare("SELECT device_id FROM `{$role}_details` WHERE id = ?");
    $q->execute([$id]);
    return (int) $q->fetchColumn();
}

/** Zgadywanie przy przeglądaniu sieci tylko uzupełnia puste pola; potwierdzone i ze skanu urządzenia - zmienia. */
function device_source_for(string $role, string $sql, array $data = []): string
{
    if (device_write_source() === 'manual') {
        return 'manual';
    }
    if ($role === 'discovered_hosts' && stripos($sql . ' ' . ($data['os_confidence'] ?? ''), 'confirmed') === false) {
        return 'guess';
    }
    return 'scan';
}

function device_route_update(PDO $pdo, string $role, string $rest, array $params): ?int
{
    $parts = device_sql_split($rest, ' WHERE ');
    $set = $parts[0];
    $where = count($parts) > 1 ? implode(' WHERE ', array_slice($parts, 1)) : '';
    $map = device_store_map()[$role];
    $own = [];
    $ownParams = [];
    $common = [];
    $commonParams = [];
    $at = 0;
    foreach (device_sql_split($set) as $assignment) {
        [$column, $expression] = array_map('trim', explode('=', $assignment, 2));
        $column = trim($column, '` ');
        $marks = device_sql_marks($expression);
        $slice = array_slice($params, $at, $marks);
        $at += $marks;
        if (isset($map[$column])) {
            $common[$column] = $expression;
            array_push($commonParams, ...$slice);
            if (isset(DEVICE_SOURCE_NAME[$role]) && $column === 'name' && device_write_source() !== 'manual') {
                $own[] = "source_name = {$expression}";
                array_push($ownParams, ...$slice);
            }
        } else {
            $own[] = "`{$column}` = {$expression}";
            array_push($ownParams, ...$slice);
        }
    }
    if (!$common) {
        return null;
    }
    $whereParams = array_slice($params, $at);
    $condition = $where !== '' ? " WHERE {$where}" : '';
    $q = $pdo->prepare("SELECT id FROM `{$role}`{$condition}");
    $q->execute($whereParams);
    $ids = array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
    if (!$ids) {
        return 0;
    }
    // wartości wspólne liczone przed zmianą własnych kolumn (wyrażenia mogą się do nich odwoływać)
    $select = [];
    foreach ($common as $column => $expression) {
        $select[] = "{$expression} AS `{$column}`";
    }
    $values = $pdo->prepare('SELECT device_id, ' . implode(', ', $select) . " FROM `{$role}` WHERE id = ?");
    $source = device_source_for($role, $rest);
    foreach ($ids as $id) {
        $values->execute([...$commonParams, $id]);
        $row = $values->fetch(PDO::FETCH_ASSOC);
        $device = (int) array_shift($row);
        $mapped = [];
        foreach ($row as $column => $value) {
            $mapped[$map[$column]] = $value;
        }
        device_store_common($pdo, $device, $mapped, $source);
    }
    if ($own) {
        $pdo->prepare("UPDATE `{$role}_details` SET " . implode(', ', $own) . ' WHERE id IN (' . implode(',', $ids) . ')')->execute($ownParams);
    }
    return count($ids);
}

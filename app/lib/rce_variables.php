<?php

/**
 * Variables dla RCE: zestawy wartości per urządzenie (IP, Serial, Model, OS version + do 10 par zmienna/wartość).
 *
 * Zestaw wgrywa się z CSV albo XLSX; kolumny przypisuje użytkownik (z podpowiedzią po nagłówkach).
 * Skrypt RCE może wskazać zestaw i pola, które MUSZĄ zgadzać się z urządzeniem (znak * to maska).
 * Przy wykonaniu [VALUEn] jest zamieniane na wartość n-tej pary z pasującego wiersza.
 * Wartości są szyfrowane (scan_encrypt) i nigdy nie trafiają do historii wykonań.
 */

const RCE_VAR_MAX_PAIRS = 10;
const RCE_VAR_MATCH_FIELDS = ['ip' => 'IP', 'serial' => 'Serial', 'model' => 'Model', 'os_version' => 'OS version'];
const RCE_VAR_PLACEHOLDER_RE = '/\[VALUE(\d{1,2})\]/i';

function migrate_rce_variables(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS rce_variable_sets (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        source_file VARCHAR(255) NULL,
        row_count INT NOT NULL DEFAULT 0,
        pair_count INT NOT NULL DEFAULT 0,
        uploaded_by VARCHAR(190) NULL,
        uploaded_at DATETIME NULL,
        INDEX idx_rce_var_sets_name (name)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS rce_variable_rows (
        id INT AUTO_INCREMENT PRIMARY KEY,
        set_id INT NOT NULL,
        row_no INT NOT NULL,
        ip VARCHAR(45) NOT NULL,
        serial VARCHAR(190) NULL,
        model VARCHAR(190) NULL,
        os_version VARCHAR(190) NULL,
        pairs_json MEDIUMTEXT NULL,
        INDEX idx_rce_var_rows_set (set_id),
        INDEX idx_rce_var_rows_ip (ip)
    ) {$charset}");

    // Skrypty: zestaw i pola zgodności. Zlecenia: który wiersz zestawu został użyty.
    $cols = [
        ['rce_scripts', 'variables_set_id', 'ADD COLUMN variables_set_id INT NULL'],
        ['rce_scripts', 'match_fields', 'ADD COLUMN match_fields VARCHAR(80) NULL'],
        ['rce_runs', 'variables_row_id', 'ADD COLUMN variables_row_id INT NULL'],
    ];
    foreach ($cols as [$table, $col, $ddl]) {
        $has = (int) $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{$table}' AND COLUMN_NAME = '{$col}'")->fetchColumn();
        if (!$has) {
            $pdo->exec("ALTER TABLE {$table} {$ddl}");
        }
    }
}

/* ====================== Odczyt pliku ====================== */

/** Czyta CSV (; albo ,, UTF-8 albo cp1250) albo XLSX. Zwraca listę wierszy (listy tekstów). */
function rce_var_read_file(string $path, string $name): array
{
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if ($ext === 'xlsx') {
        return rce_var_read_xlsx($path);
    }
    if ($ext !== 'csv') {
        throw new RuntimeException(t('Obsługiwane pliki: CSV albo XLSX.'));
    }
    $raw = (string) file_get_contents($path);
    if (str_starts_with($raw, "\xEF\xBB\xBF")) {
        $raw = substr($raw, 3);
    }
    if (!mb_check_encoding($raw, 'UTF-8')) {
        $raw = mb_convert_encoding($raw, 'UTF-8', 'Windows-1250');
    }
    $firstLine = strtok($raw, "\n") ?: '';
    $delim = substr_count($firstLine, ';') >= substr_count($firstLine, ',') ? ';' : ',';
    $stream = fopen('php://memory', 'r+');
    fwrite($stream, $raw);
    rewind($stream);
    $rows = [];
    while (($cells = fgetcsv($stream, 0, $delim)) !== false) {
        $rows[] = array_map(fn ($c) => trim((string) $c), $cells);
    }
    fclose($stream);
    return rce_var_drop_empty($rows);
}

/** XLSX to zip z XML: pierwszy arkusz, wartości współdzielone i tekst w komórkach. */
function rce_var_read_xlsx(string $path): array
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException(t('Brak rozszerzenia zip w PHP - przebuduj kontener app.'));
    }
    $zip = new ZipArchive();
    if ($zip->open($path) !== true) {
        throw new RuntimeException(t('Nie udało się otworzyć pliku XLSX.'));
    }
    $shared = [];
    if (($xml = $zip->getFromName('xl/sharedStrings.xml')) !== false) {
        $doc = new DOMDocument();
        $doc->loadXML($xml, LIBXML_NONET);
        foreach ($doc->getElementsByTagName('si') as $si) {
            $text = '';
            foreach ($si->getElementsByTagName('t') as $t) {
                $text .= $t->textContent;
            }
            $shared[] = $text;
        }
    }
    $sheet = $zip->getFromName('xl/worksheets/sheet1.xml');
    $zip->close();
    if ($sheet === false) {
        throw new RuntimeException(t('W pliku XLSX nie ma pierwszego arkusza.'));
    }
    $doc = new DOMDocument();
    $doc->loadXML($sheet, LIBXML_NONET);
    $rows = [];
    foreach ($doc->getElementsByTagName('row') as $rowNode) {
        $cells = [];
        foreach ($rowNode->getElementsByTagName('c') as $c) {
            $ref = (string) $c->getAttribute('r');
            preg_match('/^([A-Z]+)/', $ref, $m);
            $idx = $m ? rce_var_col_index($m[1]) : count($cells);
            $type = (string) $c->getAttribute('t');
            $value = '';
            if ($type === 'inlineStr') {
                $value = (string) $c->textContent;
            } else {
                $v = $c->getElementsByTagName('v')->item(0);
                $raw = $v ? (string) $v->textContent : '';
                $value = $type === 's' ? ($shared[(int) $raw] ?? '') : $raw;
            }
            $cells[$idx] = trim($value);
        }
        if ($cells) {
            $max = max(array_keys($cells));
            $line = [];
            for ($i = 0; $i <= $max; $i++) {
                $line[] = $cells[$i] ?? '';
            }
            $rows[] = $line;
        }
    }
    return rce_var_drop_empty($rows);
}

function rce_var_col_index(string $letters): int
{
    $n = 0;
    foreach (str_split($letters) as $ch) {
        $n = $n * 26 + (ord($ch) - 64);
    }
    return $n - 1;
}

function rce_var_drop_empty(array $rows): array
{
    return array_values(array_filter($rows, fn ($r) => array_filter($r, fn ($c) => $c !== '') !== []));
}

/* ====================== Mapowanie kolumn ====================== */

/** Opcje mapowania: klucz => etykieta. */
function rce_var_slot_options(): array
{
    $out = ['' => '— ' . t('pomiń') . ' —', 'ip' => 'IP', 'serial' => 'Serial', 'model' => t('Model'), 'os_version' => 'OS version'];
    for ($n = 1; $n <= RCE_VAR_MAX_PAIRS; $n++) {
        $out['variable' . $n] = t('variable{n} (nazwa)', ['n' => $n]);
        $out['value' . $n] = t('value{n} (wartość)', ['n' => $n]);
    }
    return $out;
}

/** Podpowiedź mapowania po nagłówkach (użytkownik może to zmienić). */
function rce_var_guess_mapping(array $headers): array
{
    $map = [];
    foreach ($headers as $i => $h) {
        $key = strtolower(preg_replace('/[\s_\-]+/', '', (string) $h));
        $slot = '';
        if (in_array($key, ['ip', 'ipaddress', 'adresip', 'managementip', 'address'], true)) {
            $slot = 'ip';
        } elseif (in_array($key, ['serial', 'serialnumber', 'sn', 'numerseryjny'], true)) {
            $slot = 'serial';
        } elseif (in_array($key, ['model'], true)) {
            $slot = 'model';
        } elseif (in_array($key, ['osversion', 'os', 'wersjaos', 'system'], true)) {
            $slot = 'os_version';
        } elseif (preg_match('/^variable(\d{1,2})$/', $key, $m) && (int) $m[1] >= 1 && (int) $m[1] <= RCE_VAR_MAX_PAIRS) {
            $slot = 'variable' . (int) $m[1];
        } elseif (preg_match('/^value(\d{1,2})$/', $key, $m) && (int) $m[1] >= 1 && (int) $m[1] <= RCE_VAR_MAX_PAIRS) {
            $slot = 'value' . (int) $m[1];
        }
        $map[$i] = $slot;
    }
    return $map;
}

/**
 * Sprawdza mapowanie i składa wiersze zestawu. Zwraca ['rows' => [...], 'pairs' => n, 'errors' => [...]].
 * $map: indeks kolumny => klucz slotu ('' = pomiń).
 */
function rce_var_build(array $raw, array $map): array
{
    $errors = [];
    $slotCols = [];
    foreach ($map as $col => $slot) {
        if ($slot === '') {
            continue;
        }
        if (isset($slotCols[$slot])) {
            $errors[] = t('Kolumna „{slot}” jest przypisana dwa razy.', ['slot' => rce_var_slot_options()[$slot]]);
        }
        $slotCols[$slot] = (int) $col;
    }
    if (!isset($slotCols['ip'])) {
        $errors[] = t('Wskaż kolumnę z adresem IP (dokładnie jedną).');
    }
    $pairs = [];
    for ($n = 1; $n <= RCE_VAR_MAX_PAIRS; $n++) {
        $hasName = isset($slotCols['variable' . $n]);
        $hasValue = isset($slotCols['value' . $n]);
        if ($hasName !== $hasValue) {
            $errors[] = t('Para {n}: wskaż zarówno variable{n}, jak i value{n} (albo żadnej z nich).', ['n' => $n]);
        } elseif ($hasName) {
            $pairs[$n] = ['name' => $slotCols['variable' . $n], 'value' => $slotCols['value' . $n]];
        }
    }
    if (!$pairs && !$errors) {
        $errors[] = t('Wskaż przynajmniej jedną parę variable / value.');
    }
    if ($errors) {
        return ['rows' => [], 'pairs' => 0, 'errors' => $errors];
    }

    $rows = [];
    $rowErrors = [];
    foreach ($raw as $i => $cells) {
        $rowNo = $i + 1;
        $cell = fn (?int $col): string => $col === null ? '' : trim((string) ($cells[$col] ?? ''));
        $ip = $cell($slotCols['ip']);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            $rowErrors[] = t('wiersz {row_no}: nieprawidłowy adres IP „{ip}”', ['row_no' => $rowNo, 'ip' => mb_substr($ip, 0, 40)]);
            continue;
        }
        $row = [
            'row_no' => $rowNo, 'ip' => $ip,
            'serial' => mb_substr($cell($slotCols['serial'] ?? null), 0, 190),
            'model' => mb_substr($cell($slotCols['model'] ?? null), 0, 190),
            'os_version' => mb_substr($cell($slotCols['os_version'] ?? null), 0, 190),
            'pairs' => [],
        ];
        foreach ($pairs as $n => $p) {
            $name = $cell($p['name']);
            $value = $cell($p['value']);
            if ($name === '' && $value === '') {
                continue;
            }
            if (!preg_match('/^[\p{L}\p{N}_]{1,60}$/u', $name)) {
                $rowErrors[] = t('wiersz {row_no}: nazwa zmiennej {n} (dozwolone litery, cyfry i _)', ['row_no' => $rowNo, 'n' => $n]);
                continue 2;
            }
            if (mb_strlen($value) > 1000) {
                $rowErrors[] = t('wiersz {row_no}: wartość {n} jest za długa (do 1000 znaków)', ['row_no' => $rowNo, 'n' => $n]);
                continue 2;
            }
            $row['pairs'][$n] = ['name' => $name, 'value' => $value];
        }
        $rows[] = $row;
    }
    if (count($rowErrors) > 0) {
        $shown = array_slice($rowErrors, 0, 8);
        return ['rows' => [], 'pairs' => 0, 'errors' => array_merge($shown, count($rowErrors) > 8 ? [t('… i {n} więcej', ['n' => (count($rowErrors) - 8)])] : [])];
    }
    if (!$rows) {
        return ['rows' => [], 'pairs' => 0, 'errors' => [t('Plik nie ma żadnego wiersza z danymi.')]];
    }
    return ['rows' => $rows, 'pairs' => count($pairs), 'errors' => []];
}

/** Zapisuje zestaw i jego wiersze. Wartości szyfrowane (scan_encrypt). */
function rce_var_save_set(string $name, string $sourceFile, array $built, string $user): int
{
    $pdo = db();
    $pdo->beginTransaction();
    try {
        $pdo->prepare('INSERT INTO rce_variable_sets (name, source_file, row_count, pair_count, uploaded_by, uploaded_at) VALUES (?, ?, ?, ?, ?, NOW())')
            ->execute([$name, mb_substr($sourceFile, 0, 255), count($built['rows']), $built['pairs'], $user]);
        $setId = (int) $pdo->lastInsertId();
        $ins = $pdo->prepare('INSERT INTO rce_variable_rows (set_id, row_no, ip, serial, model, os_version, pairs_json) VALUES (?, ?, ?, ?, ?, ?, ?)');
        foreach ($built['rows'] as $r) {
            $pairs = [];
            foreach ($r['pairs'] as $n => $p) {
                $pairs[] = ['n' => $n, 'name' => $p['name'], 'value_enc' => scan_encrypt($p['value'])];
            }
            $ins->execute([$setId, $r['row_no'], $r['ip'], $r['serial'] ?: null, $r['model'] ?: null, $r['os_version'] ?: null, json_encode($pairs, JSON_UNESCAPED_UNICODE)]);
        }
        $pdo->commit();
        return $setId;
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
}

function rce_var_delete_set(int $setId): void
{
    $pdo = db();
    $pdo->beginTransaction();
    $pdo->prepare('DELETE FROM rce_variable_rows WHERE set_id = ?')->execute([$setId]);
    $pdo->prepare('DELETE FROM rce_variable_sets WHERE id = ?')->execute([$setId]);
    $pdo->prepare('UPDATE rce_scripts SET variables_set_id = NULL WHERE variables_set_id = ?')->execute([$setId]);
    $pdo->commit();
}

/* ====================== Dopasowanie do urządzenia ====================== */

/** Wartości pól zgodności urządzenia (do porównania z wierszem zestawu). */
function rce_var_device_fields(string $ip, string $serial, string $model, string $version): array
{
    return ['ip' => $ip, 'serial' => $serial, 'model' => $model, 'os_version' => $version];
}

/** Dopasowanie: każde zaznaczone pole wiersza (maska * dozwolona) musi pasować do urządzenia. */
function rce_var_field_ok(string $pattern, string $value): bool
{
    $pattern = trim($pattern);
    if ($pattern === '' || $value === '') {
        return false;
    }
    return fnmatch($pattern, $value, FNM_CASEFOLD);
}

/**
 * Szuka wiersza zestawu dla urządzenia. Zwraca ['row' => id] albo ['reason' => tekst].
 * Brak zestawu w skrypcie = bez zmiennych (wtedy 'row' => null).
 */
function rce_var_match(array $script, array $device): array
{
    $setId = (int) ($script['variables_set_id'] ?? 0);
    if ($setId <= 0) {
        return ['row' => null];
    }
    $fields = array_values(array_intersect(array_keys(RCE_VAR_MATCH_FIELDS), array_filter(explode(',', (string) ($script['match_fields'] ?? '')))));
    $stmt = db()->prepare('SELECT id, ip, serial, model, os_version FROM rce_variable_rows WHERE set_id = ?');
    $stmt->execute([$setId]);
    $hits = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $ok = true;
        foreach ($fields as $f) {
            if (!rce_var_field_ok((string) ($row[$f] ?? ''), (string) ($device[$f] ?? ''))) {
                $ok = false;
                break;
            }
        }
        if ($ok) {
            $hits[] = (int) $row['id'];
        }
    }
    if (count($hits) === 0) {
        return ['reason' => t('w zestawie Variables nie ma wiersza pasującego do urządzenia') . ($fields ? ' (' . implode(', ', array_map(fn ($f) => RCE_VAR_MATCH_FIELDS[$f], $fields)) . ')' : '')];
    }
    if (count($hits) > 1) {
        return ['reason' => t('pasuje {n} wierszy zestawu Variables - zawęź pola zgodności', ['n' => count($hits)])];
    }
    return ['row' => $hits[0]];
}

/** Numery zmiennych użyte w treści skryptu (np. [VALUE2] → 2). */
function rce_var_placeholders(string $body): array
{
    preg_match_all(RCE_VAR_PLACEHOLDER_RE, $body, $m);
    return array_values(array_unique(array_map('intval', $m[1] ?? [])));
}

/** Wartości pary zmiennych wiersza: n => wartość (odszyfrowana). */
function rce_var_values(int $rowId): ?array
{
    $stmt = db()->prepare('SELECT pairs_json FROM rce_variable_rows WHERE id = ?');
    $stmt->execute([$rowId]);
    $json = $stmt->fetchColumn();
    if ($json === false) {
        return null;
    }
    $out = [];
    foreach (json_decode((string) $json, true) ?: [] as $p) {
        $out[(int) $p['n']] = scan_decrypt((string) $p['value_enc']);
    }
    return $out;
}

/**
 * Podstawia [VALUEn] wartością n-tej pary. Brak wartości = wyjątek (zlecenie nie pójdzie).
 */
function rce_var_render(string $body, ?int $rowId): string
{
    $needed = rce_var_placeholders($body);
    if (!$needed) {
        return $body;
    }
    $values = $rowId ? rce_var_values($rowId) : null;
    if ($values === null) {
        throw new RuntimeException(t('Skrypt używa zmiennych, ale nie ma wybranego wiersza zestawu Variables.'));
    }
    foreach ($needed as $n) {
        if (!isset($values[$n])) {
            throw new RuntimeException(t('Brak wartości zmiennej {n} w wierszu zestawu.', ['n' => $n]));
        }
    }
    return preg_replace_callback(RCE_VAR_PLACEHOLDER_RE, fn ($m) => $values[(int) $m[1]] ?? '', $body);
}

/** Zamazuje wartości zmiennych w wyniku (żeby hasło wypisane przez urządzenie nie trafiło do historii). */
function rce_var_mask_output(string $output, ?int $rowId): string
{
    if (!$rowId) {
        return $output;
    }
    $values = rce_var_values($rowId) ?? [];
    foreach ($values as $v) {
        if ($v !== '' && mb_strlen($v) >= 3) {
            $output = str_replace($v, '***', $output);
        }
    }
    return $output;
}

/** Lista zestawów do wyboru w skrypcie i na stronie Variables. */
function rce_var_sets(): array
{
    return db()->query('SELECT s.*, (SELECT COUNT(*) FROM rce_scripts sc WHERE sc.variables_set_id = s.id) AS scripts FROM rce_variable_sets s ORDER BY s.name, s.id')->fetchAll(PDO::FETCH_ASSOC);
}

/**
 * Dopasowanie skryptu do urządzenia (używa kolejka i podgląd wyboru). Zwraca ['row' => id|null] albo ['reason' => tekst].
 * Sprawdza też, czy wybrany wiersz ma wszystkie wartości, których wymaga treść skryptu.
 */
function rce_var_resolve(array $script, array $device): array
{
    $match = rce_var_match($script, $device);
    if (isset($match['reason'])) {
        return $match;
    }
    $rowId = $match['row'];
    if ($rowId === null && rce_var_placeholders((string) $script['body'])) {
        return ['reason' => t('skrypt używa zmiennych [VALUEn] - wybierz zestaw Variables w skrypcie')];
    }
    try {
        rce_var_render((string) $script['body'], $rowId);
    } catch (RuntimeException $e) {
        return ['reason' => td($e->getMessage())];
    }
    return ['row' => $rowId];
}

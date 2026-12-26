<?php

/**
 * Powiadomienia i harmonogramy (Ustawienia → Powiadomienia, Ustawienia → Harmonogramy).
 *
 * Powiadomienie = do kogo + jak (e-mail, SMS, POST, GET) + temat i treść albo parametry + harmonogram.
 * Harmonogram = nazwa + wiersze w zapisie crona (minuta godzina dzień miesiąc dzień-tygodnia); wysyłka jest dozwolona w każdej
 * minucie, która pasuje do dowolnego wiersza. Brak harmonogramu = zawsze.
 *
 * Adresy URL, nagłówki i parametry (bywają w nich tokeny) są w bazie zaszyfrowane.
 */

const NOTIFICATION_CHANNELS = ['email', 'sms', 'post', 'get'];

function migrate_notifications(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS notify_schedules (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        rules TEXT NOT NULL,
        notes VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_schedule_name (name)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS notifications (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        channel VARCHAR(10) NOT NULL,
        user_ids VARCHAR(1000) NULL,
        recipients TEXT NULL,
        subject VARCHAR(255) NULL,
        body TEXT NULL,
        http_enc MEDIUMTEXT NULL,
        schedule_id INT NULL,
        on_recovery TINYINT(1) NOT NULL DEFAULT 1,
        repeat_minutes INT NOT NULL DEFAULT 0,
        active TINYINT(1) NOT NULL DEFAULT 1,
        lang VARCHAR(10) NOT NULL DEFAULT 'pl',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_notification_name (name)
    ) {$charset}");
}

/* ====================== Harmonogramy (cron) ====================== */

/** Rozwija jedno pole crona do zbioru wartości; null = błędny zapis. */
function cron_field(string $field, int $min, int $max): ?array
{
    $set = [];
    foreach (explode(',', $field) as $part) {
        if (!preg_match('~^(\*|\d{1,2})(?:-(\d{1,2}))?(?:/(\d{1,2}))?$~', $part, $m)) {
            return null;
        }
        $step = isset($m[3]) && $m[3] !== '' ? (int) $m[3] : 1;
        $hasEnd = isset($m[2]) && $m[2] !== '';
        if ($m[1] === '*') {
            if ($hasEnd) {
                return null;
            }
            [$from, $to] = [$min, $max];
        } else {
            $from = (int) $m[1];
            $to = $hasEnd ? (int) $m[2] : (isset($m[3]) && $m[3] !== '' ? $max : $from);
        }
        if ($step < 1 || $from < $min || $to > $max || $from > $to) {
            return null;
        }
        for ($i = $from; $i <= $to; $i += $step) {
            $set[$i] = true;
        }
    }
    return $set;
}

/** Wiersz crona rozłożony na pola; null = błędny zapis. Dzień tygodnia: 0-7, niedziela to 0 albo 7. */
function cron_parse(string $line): ?array
{
    $fields = preg_split('/\s+/', trim($line)) ?: [];
    if (count($fields) !== 5) {
        return null;
    }
    $out = ['dom_any' => $fields[2] === '*', 'dow_any' => $fields[4] === '*'];
    foreach ([['min', 0, 59], ['hour', 0, 23], ['dom', 1, 31], ['mon', 1, 12], ['dow', 0, 7]] as $i => [$name, $min, $max]) {
        $set = cron_field($fields[$i], $min, $max);
        if ($set === null) {
            return null;
        }
        $out[$name] = $set;
    }
    if (isset($out['dow'][7])) {
        $out['dow'][0] = true;
    }
    return $out;
}

function cron_matches(array $cron, int $ts): bool
{
    if (!isset($cron['min'][(int) date('i', $ts)], $cron['hour'][(int) date('G', $ts)], $cron['mon'][(int) date('n', $ts)])) {
        return false;
    }
    $dom = isset($cron['dom'][(int) date('j', $ts)]);
    $dow = isset($cron['dow'][(int) date('w', $ts)]);
    // Jak w cronie: gdy podano i dzień miesiąca, i dzień tygodnia, wystarczy jeden z nich.
    return $cron['dom_any'] || $cron['dow_any'] ? $dom && $dow : $dom || $dow;
}

/** Niepuste wiersze harmonogramu (bez komentarzy #). */
function schedule_lines(string $rules): array
{
    return array_values(array_filter(array_map(fn ($l) => trim((string) preg_replace('/#.*$/', '', $l)), explode("\n", str_replace("\r", '', $rules))), fn ($l) => $l !== ''));
}

function schedules_all(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        foreach (db()->query('SELECT s.*, (SELECT COUNT(*) FROM notifications n WHERE n.schedule_id = s.id) AS used FROM notify_schedules s ORDER BY name') as $row) {
            $cache[(int) $row['id']] = $row;
        }
    }
    return $cache;
}

/** Czy w danej chwili wolno wysyłać. Harmonogram usunięty albo bez poprawnych wierszy = nie blokuje. */
function schedule_open(?int $scheduleId, ?int $ts = null): bool
{
    $schedule = $scheduleId ? (schedules_all()[$scheduleId] ?? null) : null;
    if (!$schedule) {
        return true;
    }
    $parsed = array_filter(array_map('cron_parse', schedule_lines((string) $schedule['rules'])));
    if (!$parsed) {
        return true;
    }
    foreach ($parsed as $cron) {
        if (cron_matches($cron, $ts ?? time())) {
            return true;
        }
    }
    return false;
}

function schedule_save(int $id, array $post): int
{
    $name = mb_substr(trim((string) ($post['name'] ?? '')), 0, 120);
    $rules = trim((string) ($post['rules'] ?? ''));
    $lines = schedule_lines($rules);
    if ($name === '' || !$lines) {
        throw new RuntimeException(t('Podaj nazwę i przynajmniej jeden wiersz harmonogramu.'));
    }
    foreach ($lines as $line) {
        if (cron_parse($line) === null) {
            throw new RuntimeException(t('Błędny wiersz harmonogramu: {line}', ['line' => mb_substr($line, 0, 80)]));
        }
    }
    $notes = mb_substr(trim((string) ($post['notes'] ?? '')), 0, 255) ?: null;
    try {
        if ($id) {
            db()->prepare('UPDATE notify_schedules SET name = ?, rules = ?, notes = ? WHERE id = ?')->execute([$name, $rules, $notes, $id]);
        } else {
            db()->prepare('INSERT INTO notify_schedules (name, rules, notes) VALUES (?, ?, ?)')->execute([$name, $rules, $notes]);
            $id = (int) db()->lastInsertId();
        }
    } catch (PDOException $e) {
        throw str_contains($e->getMessage(), 'Duplicate') ? new RuntimeException(t('Harmonogram o tej nazwie już istnieje.')) : $e;
    }
    schedules_all(true);
    return $id;
}

/** Skrócone nazwy dni tygodnia od poniedziałku: [1 => 'pn', ..., 7 => 'nd']. */
function schedule_day_labels(): array
{
    return [1 => t('pn'), 2 => t('wt'), 3 => t('śr'), 4 => t('cz'), 5 => t('pt'), 6 => t('sb'), 7 => t('nd')];
}

/** Siatka najbliższych 7 dni: w których godzinach harmonogram pozwala wysyłać (pełna / częściowa godzina). */
function render_schedule_week(string $rules): string
{
    $parsed = array_filter(array_map('cron_parse', schedule_lines($rules)));
    $labels = schedule_day_labels();
    $html = '<div class="table-responsive"><table class="schedule-week"><thead><tr><th></th>';
    for ($h = 0; $h < 24; $h++) {
        $html .= '<th scope="col">' . $h . '</th>';
    }
    $html .= '</tr></thead><tbody>';
    for ($d = 0; $d < 7; $d++) {
        $day = strtotime('today +' . $d . ' day');
        $html .= '<tr><th scope="row">' . e($labels[(int) date('N', $day)]) . ' ' . date('d.m', $day) . '</th>';
        for ($h = 0; $h < 24; $h++) {
            $open = 0;
            for ($m = 0; $m < 60; $m++) {
                $ts = mktime($h, $m, 0, (int) date('n', $day), (int) date('j', $day), (int) date('Y', $day));
                foreach ($parsed as $cron) {
                    if (cron_matches($cron, $ts)) {
                        $open++;
                        break;
                    }
                }
            }
            $html .= '<td class="' . ($open === 60 ? 'on' : ($open ? 'part' : '')) . '" title="' . e(sprintf('%02d:00–%02d:59: ', $h, $h) . ($open === 60 ? t('wysyła') : ($open ? t('wysyła przez {n} min', ['n' => $open]) : t('nie wysyła')))) . '"></td>';
        }
        $html .= '</tr>';
    }
    return $html . '</tbody></table></div>';
}

/* ====================== Powiadomienia ====================== */

/** [id => wiersz + 'http' => ['url', 'headers', 'format', 'params', 'raw']] */
function notifications_all(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        foreach (db()->query('SELECT * FROM notifications ORDER BY name') as $row) {
            $row['http'] = $row['http_enc'] ? (json_decode(scan_decrypt($row['http_enc']), true) ?: []) : [];
            $cache[(int) $row['id']] = $row;
        }
    }
    return $cache;
}

/** Pola do wstawiania w temat, treść i parametry: [pole => opis]. */
function notification_fields(): array
{
    return [
        'element' => t('nazwa elementu'), 'type' => t('rodzaj elementu'), 'param' => t('co jest monitorowane'), 'value' => t('bieżąca wartość'),
        'condition' => t('warunek, który się spełnił'), 'reference' => t('wartość wzorcowa'), 'state' => t('ALARM albo OK'), 'time' => t('data i godzina'),
        'ip' => t('adres IP elementu'), 'link' => t('link do elementu w portalu'),
    ];
}

/** Wstawia wartości w pola [element], [value]...; $encode dostosowuje je do miejsca (URL, JSON). */
function notification_fill(string $template, array $values, ?callable $encode = null): string
{
    $map = [];
    // Pola, których to zdarzenie nie zna (np. [param] w wiadomości z automatyzacji), znikają zamiast zostać dosłownie.
    foreach (array_keys(notification_fields()) as $key) {
        $map['[' . $key . ']'] = $map['{' . $key . '}'] = '';
    }
    foreach ($values as $key => $value) {
        $map['[' . $key . ']'] = $encode ? $encode((string) $value) : (string) $value;
        // Pole w klamrach {element} też działa - częsty zapis w szablonach (bez tego SMS przychodził z „{param}”).
        $map['{' . $key . '}'] = $map['[' . $key . ']'];
    }
    return strtr($template, $map);
}

function notification_default_subject(): string
{
    return '[state] [element]: [param]';
}

function notification_default_body(): string
{
    return t('Element') . ": [element] ([type], [ip])\n" . t('Parametr') . ": [param]\n" . t('Wartość') . ": [value]\n" . t('Warunek') . ": [condition]\n" . t('Czas') . ": [time]\n[link]";
}

/** Wartości przykładowe do wysyłki próbnej. */
function notification_sample_values(): array
{
    return ['element' => 'serwer-testowy', 'type' => t('Serwer fizyczny'), 'param' => 'CPU', 'value' => '95 %', 'condition' => '> 90 %', 'reference' => '20 %',
        'state' => 'TEST', 'time' => date('Y-m-d H:i'), 'ip' => '192.0.2.10', 'link' => portal_url() !== '' ? portal_url() . '/index.php' : ''];
}

function notification_targets(array $notification): array
{
    $sms = $notification['channel'] === 'sms';
    $targets = preg_split('/[\s,;]+/', (string) $notification['recipients'], -1, PREG_SPLIT_NO_EMPTY) ?: [];
    if ($sms) {
        $targets = preg_split('/[\n,;]+/', (string) $notification['recipients'], -1, PREG_SPLIT_NO_EMPTY) ?: [];
    }
    $ids = array_filter(array_map('intval', explode(',', (string) $notification['user_ids'])));
    if ($ids) {
        $stmt = db()->prepare('SELECT ' . ($sms ? 'phone' : 'email') . ' FROM users WHERE active = 1 AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')');
        $stmt->execute(array_values($ids));
        $targets = array_merge($targets, $stmt->fetchAll(PDO::FETCH_COLUMN));
    }
    $targets = array_map(fn ($v) => $sms ? (string) phone_normalize((string) $v) : mb_strtolower(trim((string) $v)), $targets);
    return array_values(array_unique(array_filter($targets)));
}

/** Składa wywołanie HTTP z konfiguracji powiadomienia: ['url', 'headers' => [...], 'body']. */
function notification_http(array $notification, array $values): array
{
    $http = $notification['http'];
    $url = notification_fill((string) ($http['url'] ?? ''), $values, 'rawurlencode');
    $headers = array_values(array_filter(array_map(fn ($h) => str_replace(["\r", "\n"], '', notification_fill(trim($h), $values)), explode("\n", (string) ($http['headers'] ?? '')))));
    $format = (string) ($http['format'] ?? 'form');
    if ($notification['channel'] === 'post' && $format === 'raw') {
        $json = fn (string $v) => substr((string) json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), 1, -1);
        return ['url' => $url, 'headers' => [...$headers, 'Content-Type: application/json'], 'body' => notification_fill((string) ($http['raw'] ?? ''), $values, $json)];
    }
    $params = [];
    foreach (explode("\n", str_replace("\r", '', (string) ($http['params'] ?? ''))) as $line) {
        if (str_contains($line, '=')) {
            [$key, $value] = explode('=', $line, 2);
            $params[trim($key)] = notification_fill(trim($value), $values);
        }
    }
    if ($notification['channel'] === 'get') {
        return ['url' => $url . ($params ? (str_contains($url, '?') ? '&' : '?') . http_build_query($params) : ''), 'headers' => $headers, 'body' => null];
    }
    return $format === 'json'
        ? ['url' => $url, 'headers' => [...$headers, 'Content-Type: application/json'], 'body' => json_encode((object) $params, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)]
        : ['url' => $url, 'headers' => [...$headers, 'Content-Type: application/x-www-form-urlencoded'], 'body' => http_build_query($params)];
}

/** Odkłada powiadomienie do wysłania. Zwraca id pozycji w kolejce. */
function notification_queue(array $notification, array $values, string $kind = 'alert', array $extra = []): array
{
    $opts = ['kind' => $kind, 'notification_id' => (int) $notification['id']] + $extra;
    $ids = [];
    if (in_array($notification['channel'], ['post', 'get'], true)) {
        $http = notification_http($notification, $values);
        $ids[] = outbox_add($notification['channel'], (string) parse_url($http['url'], PHP_URL_HOST), notification_fill(notification_default_subject(), $values), '', $opts + ['http' => $http]);
        return $ids;
    }
    $subject = notification_fill((string) $notification['subject'] ?: notification_default_subject(), $values);
    $body = notification_fill((string) $notification['body'], $values);
    foreach (notification_targets($notification) as $target) {
        $ids[] = outbox_add($notification['channel'], $target, $subject, $body, $opts);
    }
    return $ids;
}

function notification_save(int $id, array $post): int
{
    $name = mb_substr(trim((string) ($post['name'] ?? '')), 0, 120);
    $channel = (string) ($post['channel'] ?? '');
    if ($name === '' || !in_array($channel, NOTIFICATION_CHANNELS, true)) {
        throw new RuntimeException(t('Podaj nazwę i sposób wysyłki.'));
    }
    $userIds = array_values(array_filter(array_map('intval', (array) ($post['user_ids'] ?? []))));
    $recipients = trim((string) ($post['recipients'] ?? ''));
    $isHttp = in_array($channel, ['post', 'get'], true);
    $http = null;
    if ($isHttp) {
        $http = ['url' => trim((string) ($post['url'] ?? '')), 'headers' => trim((string) ($post['headers'] ?? '')), 'format' => in_array($post['format'] ?? '', ['form', 'json', 'raw'], true) ? $post['format'] : 'form',
            'params' => trim((string) ($post['params'] ?? '')), 'raw' => trim((string) ($post['raw'] ?? ''))];
        if (!preg_match('~^https?://[^\s/]+~i', $http['url'])) {
            throw new RuntimeException(t('Podaj pełny adres URL, zaczynający się od http:// albo https://.'));
        }
        if ($channel === 'post' && $http['format'] === 'raw' && json_decode(notification_fill($http['raw'], notification_sample_values(), fn ($v) => substr((string) json_encode($v), 1, -1))) === null) {
            throw new RuntimeException(t('Treść nie jest poprawnym JSON-em.'));
        }
        $userIds = [];
        $recipients = '';
    } else {
        foreach (preg_split($channel === 'sms' ? '/[\n,;]+/' : '/[\s,;]+/', $recipients, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $target) {
            if ($channel === 'sms' ? (trim($target) !== '' && phone_normalize($target) === null) : !filter_var($target, FILTER_VALIDATE_EMAIL)) {
                throw new RuntimeException(t('Niepoprawny odbiorca: {x}', ['x' => mb_substr(trim($target), 0, 80)]));
            }
        }
        if (!$userIds && $recipients === '') {
            throw new RuntimeException(t('Wybierz przynajmniej jednego odbiorcę.'));
        }
    }
    $scheduleId = (int) ($post['schedule_id'] ?? 0);
    $data = [
        'name' => $name, 'channel' => $channel, 'user_ids' => implode(',', $userIds) ?: null, 'recipients' => $recipients ?: null,
        'subject' => $channel === 'email' ? (mb_substr(trim((string) ($post['subject'] ?? '')), 0, 255) ?: null) : null,
        'body' => $isHttp ? null : (trim(str_replace("\r", '', (string) ($post['body'] ?? ''))) ?: notification_default_body()),
        'http_enc' => $http ? scan_encrypt(json_encode($http, JSON_UNESCAPED_UNICODE)) : null,
        'schedule_id' => isset(schedules_all()[$scheduleId]) ? $scheduleId : null,
        'on_recovery' => !empty($post['on_recovery']) ? 1 : 0,
        'repeat_minutes' => max(0, min(10080, (int) ($post['repeat_minutes'] ?? 0))),
        'active' => !empty($post['active']) ? 1 : 0,
        'lang' => i18n_lang(),
    ];
    $pdo = db();
    try {
        if ($id) {
            $pdo->prepare('UPDATE notifications SET ' . implode(', ', array_map(fn ($c) => "{$c} = :{$c}", array_keys($data))) . ' WHERE id = :id')->execute($data + ['id' => $id]);
        } else {
            $pdo->prepare('INSERT INTO notifications (' . implode(', ', array_keys($data)) . ') VALUES (:' . implode(', :', array_keys($data)) . ')')->execute($data);
            $id = (int) $pdo->lastInsertId();
        }
    } catch (PDOException $e) {
        throw str_contains($e->getMessage(), 'Duplicate') ? new RuntimeException(t('Powiadomienie o tej nazwie już istnieje.')) : $e;
    }
    notifications_all(true);
    return $id;
}

function notification_delete(int $id): void
{
    db()->prepare('DELETE FROM monitor_notifications WHERE notification_id = ?')->execute([$id]);
    db()->prepare('DELETE FROM notifications WHERE id = ?')->execute([$id]);
}

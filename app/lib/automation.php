<?php

/**
 * Automatyzacja: przepływy n8n jako część portalu.
 *
 *  - n8n działa w osobnym kontenerze (usługa "automation"), bez własnego portu na zewnątrz; portal udostępnia go pod /automation/.
 *  - Konta n8n zakłada portal: konto systemowe (właściciel n8n) dla administratorów portalu i osobne konto dla każdej
 *    innej osoby z dostępem do Automatyzacji. Hasła są losowe i zaszyfrowane w bazie; nikt ich nie wpisuje.
 *  - Po wejściu na stronę Automatyzacji portal loguje się do n8n w imieniu osoby i ustawia ciasteczko n8n-auth,
 *    więc edytor otwiera się w oknie portalu bez drugiego logowania. Wylogowanie z portalu kończy też sesję n8n.
 *  - Bloki SIEMDB w n8n (automation/nodes) wołają API portalu (/api.php/v1/automation/...) tokenem z zakresem
 *    "automation", przypisanym do osoby: blok może tylko to, co ta osoba może w portalu.
 *  - Zdarzenia portalu (nowy incydent, alarm, koniec skryptu RCE) trafiają do kolejki i są wysyłane do bloków
 *    "SIEMDB Trigger" (cli/notify.php). Działania z blokiem "Wymagaj potwierdzenia" czekają na decyzję w portalu.
 */

const AUTOMATION_SYSTEM_EMAIL = 'system@siemdb.local';       // konto systemowe n8n (właściciel) - nie jest adresem do wysyłki
const AUTOMATION_USER_DOMAIN = 'siemdb.local';
const AUTOMATION_EVENTS = ['incident.created', 'incident.updated', 'alert.raised', 'alert.resolved', 'rce.finished'];
const AUTOMATION_LEVELS = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];

function migrate_automation(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    // user_id 0 = konto systemowe n8n (właściciel), którego używają administratorzy portalu.
    $pdo->exec("CREATE TABLE IF NOT EXISTS automation_accounts (
        user_id INT NOT NULL PRIMARY KEY,
        n8n_id VARCHAR(64) NULL,
        email VARCHAR(190) NOT NULL,
        password_enc TEXT NOT NULL,
        token_id INT NULL,
        token_enc TEXT NULL,
        credential_id VARCHAR(64) NULL,
        created_at DATETIME NOT NULL,
        synced_at DATETIME NULL
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS automation_hooks (
        id INT AUTO_INCREMENT PRIMARY KEY,
        token_id INT NOT NULL,
        user_id INT NULL,
        workflow VARCHAR(190) NULL,
        path VARCHAR(400) NOT NULL,
        events VARCHAR(255) NOT NULL,
        min_level VARCHAR(10) NULL,
        secret_enc TEXT NOT NULL,
        created_at DATETIME NOT NULL,
        last_at DATETIME NULL,
        last_status VARCHAR(190) NULL,
        INDEX idx_automation_hooks_token (token_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS automation_events (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        hook_id INT NOT NULL,
        event VARCHAR(40) NOT NULL,
        payload MEDIUMTEXT NOT NULL,
        attempts INT NOT NULL DEFAULT 0,
        created_at DATETIME NOT NULL,
        next_at DATETIME NOT NULL,
        INDEX idx_automation_events_next (next_at)
    ) {$charset}");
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
    // Token API przypisany do osoby (bloki SIEMDB działają z jej uprawnieniami); NULL = token ogólny.
    if (!$pdo->query("SHOW COLUMNS FROM api_tokens LIKE 'user_id'")->fetch()) {
        try { $pdo->exec('ALTER TABLE api_tokens ADD COLUMN user_id INT NULL'); }
        catch (PDOException $e) { if ((int) ($e->errorInfo[1] ?? 0) !== 1060) { throw $e; } }
    }
}

/* ====================== Połączenie z n8n ====================== */

function automation_url(): string
{
    return rtrim((string) (getenv('SYSMON_N8N_URL') ?: 'http://automation:5678'), '/');
}

/** Adres portalu widziany z kontenera n8n (bloki SIEMDB wołają pod niego API). */
function automation_portal_url(): string
{
    return rtrim((string) (getenv('SYSMON_AUTOMATION_PORTAL_URL') ?: 'http://app'), '/');
}

/** Wywołanie REST n8n. Zwraca ['status', 'data', 'cookie' (nowe n8n-auth albo null), 'error']. */
function automation_request(string $method, string $path, ?array $body = null, ?string $cookie = null, int $timeout = 20): array
{
    $setCookie = null;
    $ch = curl_init(automation_url() . $path);
    $headers = ['Accept: application/json'];
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    if ($cookie !== null) {
        $headers[] = 'Cookie: n8n-auth=' . $cookie;
    }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $headers, CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$setCookie): int {
            if (preg_match('/^Set-Cookie:\s*n8n-auth=([^;]*)/i', $line, $m)) {
                $setCookie = $m[1];
            }
            return strlen($line);
        },
    ]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = curl_error($ch);
    curl_close($ch);
    if ($status === 401 && $cookie !== null) {
        automation_forget_cookie($cookie);
    }
    $json = is_string($raw) ? json_decode($raw, true) : null;
    return ['status' => $status, 'data' => is_array($json) && array_key_exists('data', $json) ? $json['data'] : $json, 'cookie' => $setCookie,
        'error' => $error !== '' ? $error : (is_array($json) && isset($json['message']) && $status >= 400 ? (string) $json['message'] : '')];
}

/** Rzuca czytelny błąd, gdy n8n odpowiedział inaczej niż 2xx. */
function automation_ok(array $res, string $what): mixed
{
    if ($res['status'] < 200 || $res['status'] >= 300) {
        throw new RuntimeException(t('Automatyzacja (n8n): {what} - {error}', ['what' => $what,
            'error' => $res['status'] === 0 ? t('usługa nie odpowiada') : 'HTTP ' . $res['status'] . ($res['error'] !== '' ? ': ' . mb_substr($res['error'], 0, 300) : '')]));
    }
    return $res['data'];
}

/** Czy kontener n8n działa (sprawdzane raz na żądanie). */
function automation_available(): bool
{
    static $up = null;
    if ($up === null) {
        $res = automation_request('GET', '/healthz', null, null, 4);
        $up = $res['status'] === 200;
    }
    return $up;
}

/** Losowe hasło spełniające wymagania n8n (wielka litera, cyfra, 8-64 znaki). */
function automation_password(): string
{
    return 'Sd' . bin2hex(random_bytes(16)) . 'A9';
}

/* ====================== Konta ====================== */

function automation_account(int $userId): ?array
{
    $stmt = db()->prepare('SELECT * FROM automation_accounts WHERE user_id = ?');
    $stmt->execute([$userId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        return null;
    }
    $row['password'] = scan_decrypt($row['password_enc']);
    $row['token'] = $row['token_enc'] ? scan_decrypt($row['token_enc']) : '';
    return $row;
}

/**
 * Konto systemowe (właściciel n8n). Zakładane przy pierwszym uruchomieniu n8n - zanim ktoś inny zdąży, dlatego
 * woła je też proces w tle co kilka sekund (automation_tick).
 */
function automation_owner_ensure(): array
{
    if ($row = automation_account(0)) {
        return $row;
    }
    $settings = automation_ok(automation_request('GET', '/rest/settings'), t('odczyt ustawień'));
    if (empty($settings['userManagement']['showSetupOnFirstLoad'])) {
        throw new RuntimeException(t('Automatyzacja (n8n) ma już właściciela, którego portal nie zna (dane n8n z innej instalacji?). Usuń wolumen automation i uruchom usługę ponownie.'));
    }
    $password = automation_password();
    $user = automation_ok(automation_request('POST', '/rest/owner/setup', [
        'email' => AUTOMATION_SYSTEM_EMAIL, 'firstName' => 'SIEMDB', 'lastName' => 'Admin', 'password' => $password,
    ]), t('zakładanie konta systemowego'));
    db()->prepare('INSERT INTO automation_accounts (user_id, n8n_id, email, password_enc, created_at, synced_at) VALUES (0, ?, ?, ?, NOW(), NOW())')
        ->execute([(string) ($user['id'] ?? ''), AUTOMATION_SYSTEM_EMAIL, scan_encrypt($password)]);
    log_event('system', 'automation_owner', 'Automatyzacja: założono konto systemowe n8n');
    return automation_account(0);
}

/**
 * Ciasteczko sesji n8n dla konta (logowanie serwerowe, bez przeglądarki - działa w każdej przeglądarce).
 * Sesja jest zapamiętana (zaszyfrowana) w ustawieniach i używana ponownie: n8n ogranicza liczbę logowań na minutę.
 */
function automation_login(array $account): string
{
    $key = 'automation_session_' . (int) $account['user_id'];
    $saved = json_decode(scan_decrypt(setting_get($key) ?: null) ?: 'null', true);
    if (is_array($saved) && ($saved['until'] ?? 0) > time() + 900 && ($saved['cookie'] ?? '') !== '') {
        return (string) $saved['cookie'];
    }
    $res = automation_request('POST', '/rest/login', ['emailOrLdapLoginId' => $account['email'], 'password' => $account['password']]);
    automation_ok($res, t('logowanie'));
    if (!$res['cookie']) {
        throw new RuntimeException(t('Automatyzacja (n8n): logowanie nie zwróciło sesji.'));
    }
    setting_set($key, scan_encrypt(json_encode(['cookie' => $res['cookie'], 'until' => time() + 11 * 3600])));
    return $res['cookie'];
}

/** Sesja n8n odrzucona (wygasła, konto zmienione) - przy następnym wywołaniu portal zaloguje się od nowa. */
function automation_forget_cookie(string $cookie): void
{
    foreach (db()->query("SELECT name FROM app_settings WHERE name LIKE 'automation_session_%'")->fetchAll(PDO::FETCH_COLUMN) as $name) {
        $saved = json_decode(scan_decrypt(setting_get((string) $name) ?: null) ?: 'null', true);
        if (is_array($saved) && hash_equals((string) ($saved['cookie'] ?? ''), $cookie)) {
            setting_set((string) $name, '');
        }
    }
    if (($_SESSION['automation']['cookie'] ?? '') === $cookie) {
        unset($_SESSION['automation']);
    }
}

function automation_owner_cookie(): string
{
    return automation_login(automation_owner_ensure());
}

/** Konto n8n, którego używa osoba: administratorzy portalu - konto systemowe, pozostali - własne. */
function automation_account_for(array $user): array
{
    if (!empty(profile_for_user($user)['is_admin'])) {
        return automation_owner_ensure();
    }
    $uid = (int) $user['id'];
    if ($row = automation_account($uid)) {
        return $row;
    }
    $owner = automation_owner_cookie();
    $email = 'user-' . $uid . '@' . AUTOMATION_USER_DOMAIN;
    $invite = automation_ok(automation_request('POST', '/rest/invitations', [['email' => $email, 'role' => 'global:member']], $owner), t('zakładanie konta'));
    $entry = $invite[0]['user'] ?? [];
    $token = '';
    if (preg_match('/[?&]token=([^&"]+)/', (string) ($entry['inviteAcceptUrl'] ?? ''), $m)) {
        $token = urldecode($m[1]);
    }
    if ($token === '') {
        throw new RuntimeException(t('Automatyzacja (n8n): zaproszenie nie zwróciło tokenu{x}.', ['x' => !empty($invite[0]['error']) ? ' (' . $invite[0]['error'] . ')' : '']));
    }
    [$first, $last] = automation_name_parts((string) $user['name']);
    $password = automation_password();
    $accepted = automation_ok(automation_request('POST', '/rest/invitations/accept', ['token' => $token, 'firstName' => $first, 'lastName' => $last, 'password' => $password]), t('aktywacja konta'));
    db()->prepare('INSERT INTO automation_accounts (user_id, n8n_id, email, password_enc, created_at, synced_at) VALUES (?, ?, ?, ?, NOW(), NOW())')
        ->execute([$uid, (string) ($accepted['id'] ?? $entry['id'] ?? ''), $email, scan_encrypt($password)]);
    log_event('system', 'automation_user', 'Automatyzacja: założono konto n8n dla ' . $user['name'], 'info', ['user_id' => $uid]);
    return automation_account($uid);
}

function automation_name_parts(string $name): array
{
    $parts = preg_split('/\s+/', trim($name), 2) ?: [];
    return [mb_substr($parts[0] ?? 'SIEMDB', 0, 32) ?: 'SIEMDB', mb_substr($parts[1] ?? '-', 0, 32) ?: '-'];
}

/**
 * Dane logowania "SIEMDB" w n8n dla konta: adres portalu i token API z zakresem "automation".
 * Token jest przypisany do osoby (konto systemowe: do nikogo - działa jak administrator).
 */
function automation_credential_ensure(array $account, string $cookie): void
{
    // Blokada: dwa równoczesne wejścia nie mogą założyć dwóch tokenów (n8n dostałby ten starszy).
    $pdo = db();
    $uid = (int) $account['user_id'];
    $lock = 'siemdb_automation_cred_' . $uid;
    $pdo->query('SELECT GET_LOCK(' . $pdo->quote($lock) . ', 30)');
    try {
        $account = automation_account($uid) ?? $account;
        if (!$account['token_id'] || api_token_find($account['token']) === null) {
            if ($account['token_id']) {
                api_token_revoke((int) $account['token_id']);
            }
            $label = $uid ? (string) (db_user_name($uid) ?: ('#' . $uid)) : t('administratorzy');
            [$tokenId, $token] = api_token_create('Automatyzacja: ' . $label, ['automation'], 'automation', null, t('Bloki SIEMDB w Automatyzacji (n8n). Tworzony i odnawiany automatycznie.'), 'Automatyzacja');
            $pdo->prepare('UPDATE api_tokens SET user_id = ? WHERE id = ?')->execute([$uid ?: null, $tokenId]);
            $pdo->prepare('UPDATE automation_accounts SET token_id = ?, token_enc = ? WHERE user_id = ?')->execute([$tokenId, scan_encrypt($token), $uid]);
            $account['token'] = $token;
        }
        $data = ['url' => automation_portal_url(), 'token' => $account['token']];
        // Dane logowania SIEMDB w projekcie tego konta. Konto administratorów ma też te przejęte po usuniętych osobach -
        // dostają jego token, żeby przejęte automatyzacje działały dalej.
        $all = array_values(array_filter((array) (automation_request('GET', '/rest/credentials', null, $cookie)['data'] ?? []), fn ($c) => ($c['type'] ?? '') === 'siemdbApi'));
        $own = null;
        foreach ($all as $cred) {
            if ((string) ($cred['id'] ?? '') === (string) $account['credential_id']) {
                $own = $cred;
            }
        }
        $update = [];
        if ($own) {
            $project = $own['homeProject']['id'] ?? null;
            foreach ($all as $cred) {
                // Administrator n8n widzi dane logowania wszystkich - ruszamy tylko te z projektu tego konta.
                if ($cred === $own || ($uid === 0 && $project !== null && ($cred['homeProject']['id'] ?? null) === $project)) {
                    $update[] = $cred;
                }
            }
        }
        foreach ($update as $cred) {
            $id = (string) $cred['id'];
            // n8n nie zwraca pól z hasłem (odczyt daje znacznik), więc nie da się porównać - token jest zapisywany przy każdym odnowieniu sesji.
            automation_ok(automation_request('PATCH', '/rest/credentials/' . rawurlencode($id), ['name' => (string) ($cred['name'] ?? 'SIEMDB'), 'type' => 'siemdbApi', 'data' => $data], $cookie), t('zapis danych logowania SIEMDB'));
        }
        if (!$own) {
            $created = automation_ok(automation_request('POST', '/rest/credentials', ['name' => 'SIEMDB', 'type' => 'siemdbApi', 'data' => $data], $cookie), t('zapis danych logowania SIEMDB'));
            $pdo->prepare('UPDATE automation_accounts SET credential_id = ? WHERE user_id = ?')->execute([(string) ($created['id'] ?? ''), $uid]);
        }
    } finally {
        $pdo->query('SELECT RELEASE_LOCK(' . $pdo->quote($lock) . ')');
    }
}

function db_user_name(int $id): ?string
{
    $stmt = db()->prepare('SELECT name FROM users WHERE id = ?');
    $stmt->execute([$id]);
    $name = $stmt->fetchColumn();
    return $name === false ? null : (string) $name;
}

/**
 * Wejście do Automatyzacji: konto, dane logowania SIEMDB i ciasteczko n8n-auth w przeglądarce.
 * Zwraca ciasteczko (do wywołań REST w imieniu osoby).
 */
function automation_session_start(): string
{
    $user = current_user_record();
    if (!$user) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    $account = automation_account_for($user);
    $kind = (int) $account['user_id'];
    $cookie = (string) ($_SESSION['automation']['cookie'] ?? '');
    $fresh = $cookie !== '' && (int) ($_SESSION['automation']['account'] ?? -1) === $kind && (int) ($_SESSION['automation']['until'] ?? 0) > time() + 1800
        && ($_COOKIE['n8n-auth'] ?? '') === $cookie;
    if (!$fresh) {
        $cookie = automation_login($account);
        $_SESSION['automation'] = ['cookie' => $cookie, 'account' => $kind, 'until' => time() + 3600];
        setcookie('n8n-auth', $cookie, ['expires' => 0, 'path' => '/automation/', 'secure' => !empty($_SERVER['HTTPS']), 'httponly' => true, 'samesite' => 'Lax']);
        $_COOKIE['n8n-auth'] = $cookie;
        automation_credential_ensure($account, $cookie);
    }
    return $cookie;
}

/** Wylogowanie z portalu: przeglądarka traci ciasteczko n8n (bez sesji portalu nie dostanie nowego). */
function automation_session_end(): void
{
    $cookie = (string) ($_SESSION['automation']['cookie'] ?? ($_COOKIE['n8n-auth'] ?? ''));
    if ($cookie !== '') {
        setcookie('n8n-auth', '', ['expires' => time() - 3600, 'path' => '/automation/', 'secure' => !empty($_SERVER['HTTPS']), 'httponly' => true, 'samesite' => 'Lax']);
    }
    unset($_SESSION['automation']);
}

/**
 * Porządki w tle: konto systemowe od razu po starcie n8n, a konta osób, które straciły dostęp
 * (wyłączone, usunięte), są usuwane z n8n - ich przepływy przejmuje konto systemowe.
 */
function automation_tick(): void
{
    if (!automation_available()) {
        return;
    }
    try {
        automation_owner_ensure();
    } catch (Throwable $e) {
        return;
    }
    $pdo = db();
    $stale = $pdo->query('SELECT a.user_id, a.n8n_id, a.token_id FROM automation_accounts a LEFT JOIN users u ON u.id = a.user_id AND u.active = 1
        WHERE a.user_id > 0 AND u.id IS NULL')->fetchAll(PDO::FETCH_ASSOC);
    if (!$stale) {
        return;
    }
    $owner = automation_owner_cookie();
    $project = automation_request('GET', '/rest/projects/personal', null, $owner);
    $ownerProject = (string) ($project['data']['id'] ?? '');
    foreach ($stale as $row) {
        $res = automation_request('DELETE', '/rest/users/' . rawurlencode((string) $row['n8n_id']) . ($ownerProject !== '' ? '?transferId=' . rawurlencode($ownerProject) : ''), null, $owner);
        if ($res['status'] >= 200 && $res['status'] < 300 || $res['status'] === 404) {
            if ($row['token_id']) {
                api_token_revoke((int) $row['token_id']);
            }
            $pdo->prepare('DELETE FROM automation_accounts WHERE user_id = ?')->execute([(int) $row['user_id']]);
            $pdo->prepare('DELETE FROM automation_hooks WHERE token_id = ?')->execute([(int) $row['token_id']]);
            log_event('system', 'automation_user_removed', 'Automatyzacja: usunięto konto n8n osoby #' . $row['user_id'] . ' (przepływy przejęło konto systemowe)');
        }
    }
}

/* ====================== Przepływy i wykonania ====================== */

function automation_workflows(string $cookie): array
{
    $data = automation_ok(automation_request('GET', '/rest/workflows?includeScopes=true&sortBy=updatedAt:desc', null, $cookie), t('lista automatyzacji'));
    $list = is_array($data) && array_is_list($data) ? $data : [];
    return array_values(array_filter($list, fn ($w) => empty($w['isArchived'])));
}

function automation_workflow(string $cookie, string $id): array
{
    return (array) automation_ok(automation_request('GET', '/rest/workflows/' . rawurlencode($id), null, $cookie), t('odczyt automatyzacji'));
}

function automation_workflow_toggle(string $cookie, string $id, bool $active): void
{
    $wf = automation_workflow($cookie, $id);
    $body = $active ? ['versionId' => $wf['versionId'] ?? null, 'expectedChecksum' => $wf['checksum'] ?? null] : ['expectedChecksum' => $wf['checksum'] ?? null];
    automation_ok(automation_request('POST', '/rest/workflows/' . rawurlencode($id) . ($active ? '/activate' : '/deactivate'), array_filter($body, fn ($v) => $v !== null), $cookie),
        $active ? t('włączenie automatyzacji') : t('wyłączenie automatyzacji'));
}

function automation_workflow_delete(string $cookie, string $id): void
{
    $wf = automation_workflow($cookie, $id);
    if (!empty($wf['active'])) {
        automation_workflow_toggle($cookie, $id, false);
    }
    // Po wyłączeniu n8n przez chwilę odpowiada 409 ("still being unpublished") - ponawiamy do ok. 15 s.
    $retry = function (callable $call) {
        for ($i = 0; ; $i++) {
            $res = $call();
            if ($res['status'] !== 409 || $i >= 15) {
                return $res;
            }
            sleep(1);
        }
    };
    $wf = automation_workflow($cookie, $id);
    if (empty($wf['isArchived'])) {
        automation_ok($retry(fn () => automation_request('POST', '/rest/workflows/' . rawurlencode($id) . '/archive', array_filter(['expectedChecksum' => automation_workflow($cookie, $id)['checksum'] ?? null]), $cookie)), t('usuwanie automatyzacji'));
    }
    automation_ok($retry(fn () => automation_request('DELETE', '/rest/workflows/' . rawurlencode($id), null, $cookie)), t('usuwanie automatyzacji'));
}

/** Ostatnie wykonania (całość albo jednego przepływu). */
function automation_executions(string $cookie, ?string $workflowId = null, int $limit = 100): array
{
    $filter = $workflowId !== null ? '&filter=' . rawurlencode(json_encode(['workflowId' => $workflowId])) : '';
    $data = automation_ok(automation_request('GET', '/rest/executions?limit=' . $limit . $filter, null, $cookie), t('historia wykonań'));
    return (array) ($data['results'] ?? []);
}

function automation_execution_badge(string $status): string
{
    [$class, $label] = match ($status) {
        'success' => ['success', t('udane')],
        'error', 'crashed' => ['danger', t('błąd')],
        'running', 'new' => ['info', t('trwa')],
        'waiting' => ['warning', t('czeka')],
        'canceled' => ['secondary', t('przerwane')],
        default => ['secondary', $status],
    };
    return '<span class="badge badge-' . $class . '">' . e($label) . '</span>';
}

/* ====================== Zdarzenia dla bloku "SIEMDB Trigger" ====================== */

/** Odkłada zdarzenie dla zarejestrowanych bloków. Nigdy nie przerywa działania, które je wywołało. */
function automation_emit(string $event, array $data, ?string $level = null): void
{
    try {
        $pdo = db();
        $hooks = $pdo->query('SELECT id, events, min_level FROM automation_hooks')->fetchAll(PDO::FETCH_ASSOC);
        if (!$hooks) {
            return;
        }
        $payload = json_encode(['event' => $event, 'time' => date('c'), 'data' => $data], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        $insert = $pdo->prepare('INSERT INTO automation_events (hook_id, event, payload, created_at, next_at) VALUES (?, ?, ?, NOW(), NOW())');
        foreach ($hooks as $hook) {
            if (!in_array($event, explode(',', (string) $hook['events']), true)) {
                continue;
            }
            if ($level !== null && $hook['min_level'] && (AUTOMATION_LEVELS[$level] ?? 0) < (AUTOMATION_LEVELS[$hook['min_level']] ?? 0)) {
                continue;
            }
            $insert->execute([(int) $hook['id'], $event, $payload]);
        }
    } catch (Throwable $e) {
        error_log('SIEMDB automation_emit: ' . $e->getMessage());
    }
}

/** Wysyła zaległe zdarzenia do n8n (cli/notify.php). Ponawia 5 razy, potem porzuca. Zwraca liczbę wysłanych. */
function automation_deliver(int $limit = 50): int
{
    $pdo = db();
    $rows = $pdo->query('SELECT e.*, h.path, h.secret_enc FROM automation_events e JOIN automation_hooks h ON h.id = e.hook_id WHERE e.next_at <= NOW() ORDER BY e.id LIMIT ' . $limit)->fetchAll(PDO::FETCH_ASSOC);
    $pdo->exec('DELETE e FROM automation_events e LEFT JOIN automation_hooks h ON h.id = e.hook_id WHERE h.id IS NULL');
    $sent = 0;
    foreach ($rows as $row) {
        [$status, , $error] = http_call('POST', automation_url() . '/' . ltrim((string) $row['path'], '/'), (string) $row['payload'],
            ['Content-Type: application/json', 'X-Siemdb-Secret: ' . scan_decrypt($row['secret_enc']), 'X-Siemdb-Event: ' . $row['event']], 15);
        $ok = $status >= 200 && $status < 300;
        $pdo->prepare('UPDATE automation_hooks SET last_at = NOW(), last_status = ? WHERE id = ?')
            ->execute([mb_substr($ok ? 'OK' : ($status ? 'HTTP ' . $status : $error), 0, 190), (int) $row['hook_id']]);
        if ($ok || (int) $row['attempts'] >= 4) {
            $pdo->prepare('DELETE FROM automation_events WHERE id = ?')->execute([(int) $row['id']]);
            $sent += $ok ? 1 : 0;
        } else {
            $pdo->prepare('UPDATE automation_events SET attempts = attempts + 1, next_at = DATE_ADD(NOW(), INTERVAL ? MINUTE) WHERE id = ?')->execute([2 ** (int) $row['attempts'], (int) $row['id']]);
        }
    }
    $pdo->exec("UPDATE automation_approvals SET status = 'expired' WHERE status = 'pending' AND expires_at < NOW()");
    return $sent;
}

/* ====================== Potwierdzenia ====================== */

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

/**
 * Decyzja w portalu. Zgoda uruchamia działanie w osobnym procesie (cli/automation-run.php) - z uprawnieniami osoby,
 * do której należy automatyzacja, a nie osoby zatwierdzającej.
 */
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
    if ($approve) {
        exec('php ' . escapeshellarg(dirname(__DIR__) . '/cli/automation-run.php') . ' ' . $id . ' > /dev/null 2>&1 &');
    }
    return ['status' => $approve ? 'approved' : 'rejected'];
}

/** Wykonuje zatwierdzone działanie (proces w tle - świeże uprawnienia osoby z tokenu). */
function automation_approval_execute(int $id): void
{
    $claim = db()->prepare("UPDATE automation_approvals SET status = 'running' WHERE id = ? AND status = 'approved'");
    $claim->execute([$id]);
    if (!$claim->rowCount()) {
        return;
    }
    $approval = automation_approval($id);
    try {
        $result = automation_as_user($approval['user_id'] !== null ? (int) $approval['user_id'] : null,
            fn () => automation_perform((string) $approval['operation'], (array) json_decode((string) $approval['params'], true)));
        $status = 'done';
    } catch (Throwable $e) {
        $result = ['error' => $e->getMessage()];
        $status = 'error';
    }
    db()->prepare('UPDATE automation_approvals SET status = ?, result = ? WHERE id = ?')
        ->execute([$status, json_encode($result, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR), $id]);
}

function automation_operation_labels(): array
{
    return [
        'incident.list' => t('Incydenty: lista'), 'incident.get' => t('Incydenty: szczegóły'), 'incident.create' => t('Incydenty: dodaj'),
        'incident.update' => t('Incydenty: zmień'), 'incident.analyze' => t('Incydenty: analiza AI'), 'incident.report' => t('Incydenty: raport NIS2 / DORA'),
        'element.list' => t('Elementy: lista'), 'element.get' => t('Elementy: szczegóły'), 'device.list' => t('Urządzenia: wyszukaj'),
        'vulnerability.list' => t('Podatności: lista'), 'vulnerability.report' => t('Podatności: raport PDF'), 'rce.run' => t('RCE: uruchom skrypt'), 'rce.result' => t('RCE: wynik'),
        'notify.send' => t('Powiadomienie: wyślij'), 'task.create' => t('Zadania: dodaj'), 'ai.prompt' => t('AI: zapytaj'), 'ai.filter' => t('AI: filtruj'),
        'alert.list' => t('Alarmy: aktywne'),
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
            $stmt = $pdo->prepare('SELECT * FROM siem_incidents' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id DESC LIMIT ' . $limit);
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
            return api_vulnerabilities(array_map('strval', array_filter((array) ($p['filters'] ?? []), 'is_scalar')));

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
            $summary = rce_queue([automation_param_int($p, 'script_id')], [[$type, $id]], automation_actor(), automation_param_int($p, 'credential_id'));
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
            $body = array_filter(['project_id' => $projectId, 'title' => $title, 'description' => automation_param_str($p, 'description') ?: null,
                'due_date' => automation_param_str($p, 'due_date', 10) ?: null, 'priority' => automation_param_str($p, 'priority', 20) ?: null], fn ($v) => $v !== null);
            $token = ['id' => 0, 'name' => automation_actor(), 'source' => 'automation'];
            [, $payload] = api_write('tasks', $def, null, $body, $token, '');
            return $payload;

        case 'ai.prompt':
        case 'ai.filter':
            automation_require(automation_is_system() || user_is_admin_role() || menu_allowed('ai'));
            return automation_ai($operation, $p);
    }
    throw new ApiError(404, 'not_found', 'Nieznane działanie: ' . $operation);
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
    $map = [];
    if (ai_mask_ips() && $json !== '') {
        [$json, $map] = ai_mask_text($json);
    }
    if ($operation === 'ai.filter') {
        $items = array_values(is_array($p['items'] ?? null) ? $p['items'] : []);
        $criteria = automation_param_str($p, 'criteria', 4000);
        if ($criteria === '') {
            throw new ApiError(422, 'validation_failed', 'Podaj kryterium filtrowania.');
        }
        if (!$items) {
            return ['items' => [], 'kept' => 0, 'total' => 0];
        }
        $request = "Below is a JSON array of " . count($items) . " items (index from 0). Keep only the items that match this criterion:\n" . $criteria
            . "\nReply with one JSON object only: {\"keep\":[indexes],\"reasons\":{\"index\":\"short reason\"}}\n\n" . $json;
        $system = 'You are a filter step inside an automation of SIEMDB (CMDB, monitoring and SIEM portal). Decide strictly by the criterion. Reply with the requested JSON only.';
    } else {
        $prompt = automation_param_str($p, 'prompt', 20000);
        if ($prompt === '') {
            throw new ApiError(422, 'validation_failed', 'Podaj polecenie dla AI.');
        }
        $request = $prompt . ($json !== '' ? "\n\nData (JSON):\n" . $json : '');
        $system = 'You are an assistant step inside an automation of SIEMDB (CMDB, monitoring and SIEM portal of a small IT team). Answer concisely and concretely in the language of the instruction. Do not invent facts.';
    }
    $model = ai_model();
    $message = ai_stream([
        'model' => $model,
        'maxTokens' => 16000,
        'system' => [['type' => 'text', 'text' => $system]],
        'messages' => [['role' => 'user', 'content' => $request]],
        'thinking' => ['type' => 'adaptive'],
        'outputConfig' => ['effort' => ai_effort()],
        'fallbacks' => 'default',
        'betas' => ['server-side-fallback-2026-07-01'],
    ]);
    $text = ai_unmask(ai_message_text($message), $map);
    [$in, $out, , , $cost] = ai_usage($message, $model);
    log_event('system', 'automation_ai', 'Automatyzacja: ' . $operation . ' (' . $in . '/' . $out . ' tokenów, ' . number_format($cost, 4) . ' USD) - ' . automation_actor());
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

/** Listy do pól wyboru w blokach (skrypty, powiadomienia, projekty, zestawy danych logowania, rodzaje elementów). */
function automation_options(string $what): array
{
    $pdo = db();
    $rows = match ($what) {
        'scripts' => $pdo->query('SELECT id, name, device_kind AS hint FROM rce_scripts WHERE enabled = 1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC),
        'notifications' => array_map(fn ($n) => ['id' => $n['id'], 'name' => $n['name'], 'hint' => $n['channel']], array_values(array_filter(notifications_all(true), fn ($n) => $n['active']))),
        'projects' => $pdo->query('SELECT id, name, NULL AS hint FROM projects ORDER BY name')->fetchAll(PDO::FETCH_ASSOC),
        'credentials' => $pdo->query('SELECT id, name, username AS hint FROM rce_credentials ORDER BY name')->fetchAll(PDO::FETCH_ASSOC),
        'types' => array_map(fn ($t) => ['id' => $t['type'], 'name' => $t['label'] ?? $t['type'], 'hint' => null], api_describe_types()),
        default => throw new ApiError(404, 'not_found', 'Nieznana lista.'),
    };
    return ['items' => array_map(fn ($r) => ['value' => (string) $r['id'], 'name' => (string) $r['name'] . ($r['hint'] ? ' (' . $r['hint'] . ')' : '')], $rows)];
}

/* ====================== API: /v1/automation/... ====================== */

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
    $ctx['skip_log'] = in_array($what, ['approvals', 'options', 'ping'], true) && $method === 'GET';
    return automation_as_user($userId, function () use ($what, $segments, $method, $only, $token, $userId, &$ctx): array {
        if ($what === 'ping' || $what === '') {
            return [200, ['user' => $userId ? (string) ($_SESSION['user']['name'] ?? '') : 'Automatyzacja', 'time' => date('c')]];
        }
        if ($what === 'options') {
            $only('GET');
            return [200, automation_options((string) ($segments[2] ?? ''))];
        }
        if ($what === 'run') {
            $only('POST');
            $body = api_json_body();
            $operation = (string) ($body['operation'] ?? '');
            $params = is_array($body['params'] ?? null) ? $body['params'] : [];
            $ctx['summary'] = $operation;
            if (!isset(automation_operation_labels()[$operation])) {
                throw new ApiError(404, 'not_found', 'Nieznane działanie: ' . $operation);
            }
            if (!empty($body['approval'])) {
                $minutes = max(1, min(7 * 24 * 60, (int) ($body['approval_minutes'] ?? 60)));
                db()->prepare('INSERT INTO automation_approvals (token_id, user_id, workflow, operation, params, summary, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, NOW(), DATE_ADD(NOW(), INTERVAL ? MINUTE))')
                    ->execute([(int) $token['id'], $userId, mb_substr((string) ($body['workflow'] ?? ''), 0, 190) ?: null, $operation,
                        json_encode($params, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), mb_substr((string) ($body['summary'] ?? ''), 0, 500) ?: null, $minutes]);
                $id = (int) db()->lastInsertId();
                log_event('data', 'automation_approval_wait', 'Automatyzacja czeka na zgodę #' . $id . ': ' . $operation);
                return [202, ['approval_id' => $id, 'status' => 'pending', 'link' => portal_url() !== '' ? portal_url() . '/index.php?page=automation&view=approvals' : '']];
            }
            return [200, automation_perform($operation, $params)];
        }
        if ($what === 'approvals' && ctype_digit((string) ($segments[2] ?? ''))) {
            $only('GET');
            $approval = automation_approval((int) $segments[2]);
            if (!$approval || (int) $approval['token_id'] !== (int) $token['id']) {
                throw new ApiError(404, 'not_found', 'Nie ma takiej prośby o zgodę.');
            }
            if ($approval['status'] === 'pending' && strtotime((string) $approval['expires_at']) < time()) {
                $approval['status'] = 'expired';
            }
            return [200, ['status' => $approval['status'], 'decided_by' => $approval['decided_by'], 'decided_at' => $approval['decided_at'],
                'result' => $approval['result'] !== null ? json_decode((string) $approval['result'], true) : null]];
        }
        if ($what === 'hooks') {
            $id = $segments[2] ?? '';
            if ($id === '') {
                $only('POST');
                $body = api_json_body();
                $path = ltrim((string) ($body['path'] ?? ''), '/');
                if (!preg_match('~^webhook(-test)?/[A-Za-z0-9._/-]{1,350}$~', $path) || str_contains($path, '..')) {
                    throw new ApiError(422, 'validation_failed', 'Adres zdarzeń musi być ścieżką webhooka n8n (webhook/...).');
                }
                $events = array_values(array_intersect(AUTOMATION_EVENTS, array_map('strval', (array) ($body['events'] ?? []))));
                $secret = (string) ($body['secret'] ?? '');
                if (!$events || strlen($secret) < 16) {
                    throw new ApiError(422, 'validation_failed', 'Podaj zdarzenia i sekret (min. 16 znaków).');
                }
                $min = isset(AUTOMATION_LEVELS[$body['min_level'] ?? '']) ? (string) $body['min_level'] : null;
                db()->prepare('DELETE FROM automation_hooks WHERE token_id = ? AND path = ?')->execute([(int) $token['id'], $path]);
                db()->prepare('INSERT INTO automation_hooks (token_id, user_id, workflow, path, events, min_level, secret_enc, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())')
                    ->execute([(int) $token['id'], $userId, mb_substr((string) ($body['workflow'] ?? ''), 0, 190) ?: null, $path, implode(',', $events), $min, scan_encrypt($secret)]);
                return [201, ['id' => (int) db()->lastInsertId(), 'events' => $events]];
            }
            if (!ctype_digit((string) $id)) {
                throw new ApiError(404, 'not_found', 'Nieznana ścieżka.');
            }
            $only('GET', 'DELETE');
            $stmt = db()->prepare('SELECT id, path, events, min_level, last_at, last_status FROM automation_hooks WHERE id = ? AND token_id = ?');
            $stmt->execute([(int) $id, (int) $token['id']]);
            $hook = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($method === 'DELETE') {
                db()->prepare('DELETE FROM automation_hooks WHERE id = ? AND token_id = ?')->execute([(int) $id, (int) $token['id']]);
                return [200, ['deleted' => (bool) $hook]];
            }
            if (!$hook) {
                throw new ApiError(404, 'not_found', 'Nie ma takiej rejestracji zdarzeń.');
            }
            return [200, ['hook' => $hook]];
        }
        throw new ApiError(404, 'not_found', 'Dostępne: /v1/automation/run, /approvals/{id}, /hooks, /options/{lista}.');
    });
}

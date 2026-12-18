<?php

// Konsola SSH/Telnet (diagTerm): akcje open | read | input | resize | close. Każda wymaga zalogowania,
// uprawnienia manage_inventory, tokenu CSRF i (przy open) dostępności urządzenia z portalu. Patrz app/lib/term.php.
require_once __DIR__ . '/../app/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function term_reply(int $code, array $body): void
{
    http_response_code($code);
    echo json_encode($body, JSON_UNESCAPED_UNICODE);
    exit;
}

if (!current_user()) {
    term_reply(401, ['ok' => false, 'error' => 'Zaloguj się ponownie.']);
}
if (!user_has('manage_inventory')) {
    term_reply(403, ['ok' => false, 'error' => 'Brak uprawnienia do konsoli.']);
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    term_reply(405, ['ok' => false, 'error' => 'Tylko POST.']);
}
$csrf = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf'] ?? null);
if (!sysmon_csrf_ok($csrf)) {
    term_reply(403, ['ok' => false, 'error' => 'Formularz wygasł - odśwież stronę.']);
}
if (!term_enabled()) {
    term_reply(503, ['ok' => false, 'error' => 'Konsola wyłączona: w .env brak SYSMON_TERM_KEY (uruchom ./run.sh).']);
}

$action = (string) ($_POST['action'] ?? '');
$owned = $_SESSION['term_sessions'] ?? [];
$termId = (string) ($_POST['id'] ?? '');
if ($action !== 'open' && !isset($owned[$termId])) {
    term_reply(404, ['ok' => false, 'error' => 'Sesja konsoli nie istnieje albo wygasła.']);
}
// Odczyt wyjścia trwa do 2 s (long-poll). Bez zwolnienia blokady sesji PHP wpisywanie znaków czekałoby na niego.
if (in_array($action, ['read', 'input', 'resize'], true)) {
    session_write_close();
}

try {
    switch ($action) {
        case 'open':
            $ip = trim((string) ($_POST['ip'] ?? ''));
            $proto = (string) ($_POST['proto'] ?? '');
            $port = (int) ($_POST['port'] ?? 0);
            $login = trim((string) ($_POST['login'] ?? ''));
            if (!filter_var($ip, FILTER_VALIDATE_IP) || !isset(TERM_PROTOCOLS[$proto]) || $port < 1 || $port > 65535) {
                term_reply(400, ['ok' => false, 'error' => 'Nieprawidłowy adres, protokół albo port.']);
            }
            if (!preg_match('/^[A-Za-z0-9._@-]{0,64}$/', $login)) {
                term_reply(400, ['ok' => false, 'error' => 'Login: litery, cyfry i . _ @ - (do 64 znaków).']);
            }
            if (!term_reachable($ip, $proto, $port)) {
                term_reply(403, ['ok' => false, 'error' => 'Portal nie ma bezpośredniego połączenia z tym urządzeniem (port ' . $port . ' nie jest otwarty z portalu). Konsola działa tylko dla hostów skanowanych przez portal.']);
            }
            $res = term_call('POST', '/sessions', ['proto' => $proto, 'host' => $ip, 'port' => $port, 'user' => $login]);
            $termId = (string) $res['id'];
            $_SESSION['term_sessions'][$termId] = time();
            term_log_open($termId, $ip, $proto, $port, $login);
            term_reply(200, ['ok' => true, 'id' => $termId]);
            break;

        case 'read':
            $since = max(0, (int) ($_POST['since'] ?? 0));
            $res = term_call('GET', '/sessions/' . rawurlencode($termId) . '/output?since=' . $since . '&wait=1.5', null, 2);
            if (!empty($res['closed'])) {
                term_log_close($termId);
                unset($_SESSION['term_sessions'][$termId]);
            }
            term_reply(200, ['ok' => true, 'data' => (string) ($res['data'] ?? ''), 'next' => (int) ($res['next'] ?? $since), 'closed' => !empty($res['closed'])]);
            break;

        case 'input':
            $data = (string) ($_POST['data'] ?? '');
            if ($data === '' || strlen($data) > 8192) {
                term_reply(400, ['ok' => false, 'error' => 'Nieprawidłowe dane wejścia.']);
            }
            term_call('POST', '/sessions/' . rawurlencode($termId) . '/input', ['data' => $data]);
            term_reply(200, ['ok' => true]);
            break;

        case 'resize':
            term_call('POST', '/sessions/' . rawurlencode($termId) . '/resize', [
                'cols' => (int) ($_POST['cols'] ?? 100),
                'rows' => (int) ($_POST['rows'] ?? 30),
            ]);
            term_reply(200, ['ok' => true]);
            break;

        case 'close':
            try {
                term_call('DELETE', '/sessions/' . rawurlencode($termId));
            } catch (RuntimeException $e) {
                // sesja mogła już się zakończyć - i tak zamykamy po swojej stronie
            }
            term_log_close($termId);
            unset($_SESSION['term_sessions'][$termId]);
            term_reply(200, ['ok' => true]);
            break;

        default:
            term_reply(400, ['ok' => false, 'error' => 'Nieznana akcja.']);
    }
} catch (RuntimeException $e) {
    term_reply(502, ['ok' => false, 'error' => $e->getMessage()]);
}

<?php

// Konsola SSH/Telnet (diagTerm): akcje open | read | input | resize | close. Każda wymaga zalogowania,
// uprawnienia manage_inventory, tokenu CSRF i (przy open) dostępności urządzenia z portalu albo przez agenta relay. Patrz app/lib/term.php i relay_tunnel.php.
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
    term_reply(401, ['ok' => false, 'error' => t('Zaloguj się ponownie.')]);
}
if (!user_has('manage_inventory')) {
    term_reply(403, ['ok' => false, 'error' => t('Brak uprawnienia do konsoli.')]);
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    term_reply(405, ['ok' => false, 'error' => t('Tylko POST.')]);
}
$csrf = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf'] ?? null);
if (!sysmon_csrf_ok($csrf)) {
    term_reply(403, ['ok' => false, 'error' => t('Formularz wygasł - odśwież stronę.')]);
}
if (!term_enabled()) {
    term_reply(503, ['ok' => false, 'error' => t('Konsola wyłączona: w .env brak SYSMON_TERM_KEY (uruchom ./run.sh).')]);
}

$action = (string) ($_POST['action'] ?? '');
$owned = $_SESSION['term_sessions'] ?? [];
$termId = (string) ($_POST['id'] ?? '');
if (!in_array($action, ['open', 'route'], true) && !isset($owned[$termId])) {
    term_reply(404, ['ok' => false, 'error' => t('Sesja konsoli nie istnieje albo wygasła.')]);
}
// Sesja przez agenta relay żyje w kontenerze tunelu, bezpośrednia - w kontenerze konsoli. API jest to samo.
$agent = is_array($owned[$termId] ?? null) ? (string) $owned[$termId]['agent'] : null;
$call = $agent !== null ? 'relay_tunnel_call' : 'term_call';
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
            $agent = trim((string) ($_POST['agent'] ?? '')) ?: null;
            $via = (int) ($_POST['via'] ?? 0) ?: null;
            if (!filter_var($ip, FILTER_VALIDATE_IP) || !isset(TERM_PROTOCOLS[$proto]) || $port < 1 || $port > 65535) {
                term_reply(400, ['ok' => false, 'error' => t('Nieprawidłowy adres, protokół albo port.')]);
            }
            if (!preg_match('/^[A-Za-z0-9._@-]{0,64}$/', $login)) {
                term_reply(400, ['ok' => false, 'error' => t('Login: litery, cyfry i . _ @ - (do 64 znaków).')]);
            }
            if (!term_reachable($ip, $proto, $port, $agent, (string) ($_POST['element'] ?? ''), $via)) {
                term_reply(403, ['ok' => false, 'error' => $agent === null
                    ? t('Portal nie ma bezpośredniego połączenia z tym urządzeniem (port {port} nie jest otwarty z portalu).', ['port' => $port])
                    : t('Agent „{agent}” nie widzi tego urządzenia na porcie {port} albo jest odcięty.', ['agent' => $agent, 'port' => $port])]);
            }
            // Hop: usługa konsoli łączy się najpierw z urządzeniem pośredniczącym (jego login i hasło z portalu), z niego dalej.
            $jump = null;
            if ($via !== null) {
                $jump = term_hop_payload($via);
                if ($jump === null) {
                    term_reply(409, ['ok' => false, 'error' => t('Urządzenie pośredniczące nie ma hasła zapisanego w portalu ani u agenta relay.')]);
                }
            }
            $request = ['proto' => $proto, 'host' => $ip, 'port' => $port, 'user' => $login] + ($jump ? ['jump' => array_diff_key($jump, ['name' => 1])] : []);
            if ($agent !== null) {
                $termId = (string) relay_tunnel_call('POST', '/sessions', ['agent' => $agent] + $request, 10)['id'];
                $_SESSION['term_sessions'][$termId] = ['agent' => $agent];
            } else {
                $termId = (string) term_call('POST', '/sessions', $request, $jump ? 15 : 0)['id'];
                $_SESSION['term_sessions'][$termId] = time();
            }
            if ($jump === null) {
                device_route_save($ip, (string) ($_POST['element'] ?? ''), $agent, 'used');
            }
            term_log_open($termId, $ip, $proto, $port, $login, $agent, $jump['name'] ?? null);
            term_reply(200, ['ok' => true, 'id' => $termId]);
            break;

        // Stała trasa do urządzenia: '' = automatycznie, '-' = wprost z portalu, inaczej ID agenta.
        case 'route':
            $ip = trim((string) ($_POST['ip'] ?? ''));
            $element = (string) ($_POST['element'] ?? '');
            $route = (string) ($_POST['route'] ?? '');
            if (!filter_var($ip, FILTER_VALIDATE_IP) || ($route !== '' && $route !== '-' && !relay_agent_row($route))) {
                term_reply(400, ['ok' => false, 'error' => t('Nieprawidłowy adres albo agent.')]);
            }
            $route === '' ? device_route_forget($ip, $element) : device_route_save($ip, $element, $route === '-' ? null : $route, 'manual');
            log_event('relay', 'route', 'Trasa do ' . ($element ?: $ip) . ': ' . ($route === '' ? 'automatyczna' : device_route_label($route === '-' ? null : $route)));
            term_reply(200, ['ok' => true]);
            break;

        case 'read':
            $since = max(0, (int) ($_POST['since'] ?? 0));
            $res = $call('GET', '/sessions/' . rawurlencode($termId) . '/output?since=' . $since . '&wait=1.5', null, 2);
            if (!empty($res['closed'])) {
                term_log_close($termId);
                unset($_SESSION['term_sessions'][$termId]);
            }
            term_reply(200, ['ok' => true, 'data' => (string) ($res['data'] ?? ''), 'next' => (int) ($res['next'] ?? $since), 'closed' => !empty($res['closed'])]);
            break;

        case 'input':
            $data = (string) ($_POST['data'] ?? '');
            if ($data === '' || strlen($data) > 8192) {
                term_reply(400, ['ok' => false, 'error' => t('Nieprawidłowe dane wejścia.')]);
            }
            $call('POST', '/sessions/' . rawurlencode($termId) . '/input', ['data' => $data]);
            term_reply(200, ['ok' => true]);
            break;

        case 'resize':
            $size = ['cols' => (int) ($_POST['cols'] ?? 100), 'rows' => (int) ($_POST['rows'] ?? 30)];
            $call('POST', '/sessions/' . rawurlencode($termId) . '/resize', $size);
            term_reply(200, ['ok' => true]);
            break;

        case 'close':
            try {
                $call('DELETE', '/sessions/' . rawurlencode($termId));
            } catch (RuntimeException $e) {
                // sesja mogła już się zakończyć - i tak zamykamy po swojej stronie
            }
            term_log_close($termId);
            unset($_SESSION['term_sessions'][$termId]);
            term_reply(200, ['ok' => true]);
            break;

        default:
            term_reply(400, ['ok' => false, 'error' => t('Nieznana akcja.')]);
    }
} catch (RuntimeException $e) {
    term_reply(502, ['ok' => false, 'error' => td($e->getMessage())]);
}

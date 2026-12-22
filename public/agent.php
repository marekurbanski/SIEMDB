<?php

require_once __DIR__ . '/../app/bootstrap.php';

// Pobranie skryptu agenta (bez logowania - skrypt nie zawiera żadnych danych ani haseł).
if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['download'])) {
    // ?download = agent dla Linuksa / ESXi / Proxmoksa (sh), ?download=windows = agent dla Windows (PowerShell)
    $windows = $_GET['download'] === 'windows';
    $script = $windows ? scan_windows_agent_path() : scan_agent_script_path();
    header('Content-Type: ' . ($windows ? 'text/plain' : 'text/x-shellscript') . '; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . ($windows ? 'sysmon-agent.ps1' : 'sysmon-agent.sh') . '"');
    header('Content-Length: ' . filesize($script));
    readfile($script);
    exit;
}

header('Content-Type: application/json; charset=utf-8');

// Agent z crona pyta przed zbieraniem danych, czy już jego kolej (Ustawienia → Skanowanie urządzeń → Agenty na hostach).
if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['due'])) {
    if (api_agent_token_required()) {
        try {
            api_authenticate('ingest', null);
        } catch (ApiError $e) {
            http_response_code($e->status);
            echo json_encode(['ok' => false, 'error' => $e->errorCode]);
            exit;
        }
    }
    $due = agent_report_due(mb_substr(trim((string) $_GET['due']), 0, 128), mb_substr(trim((string) ($_GET['host'] ?? '')), 0, 190));
    echo json_encode(['ok' => true, 'run' => $due['run'], 'wait' => $due['wait']]);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'method_not_allowed']);
    exit;
}

$raw = (string) file_get_contents('php://input');

// Dane przyjmujemy tylko od nadawcy z ważnym tokenem API (zakres "wysyłanie skanów"): nagłówek Authorization: Bearer
// albo - dla starszych agentów - token wpisany w raport (SYS_MON_TOKEN). Bez tego każdy, kto dosięgnie adresu, mógłby dopisać dane.
$security = isset($_GET['security']);     // tryb --security: logi i stan narzędzi bezpieczeństwa; tu token jest wymagany zawsze
$apiToken = null;
if ($security || api_agent_token_required()) {
    try {
        $apiToken = api_authenticate('ingest', api_token_from_body($raw));
    } catch (ApiError $e) {
        api_log_write(null, 'POST', '/agent.php', $e->status, $e->errorCode . ': ' . $e->getMessage());
        http_response_code($e->status);
        echo json_encode(['ok' => false, 'error' => $e->errorCode, 'message' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
        exit;
    }
    api_token_touch($apiToken);
}

if ($security) {
    try {
        echo json_encode(siem_tools_ingest($raw), JSON_UNESCAPED_UNICODE);
    } catch (AgentBlockedException $e) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'agent_blocked', 'message' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
    } catch (Throwable $e) {
        $known = in_array($e->getMessage(), ['unknown_host', 'too_large', 'syslog_unreachable'], true);
        http_response_code($e->getMessage() === 'syslog_unreachable' ? 503 : 400);
        if (!$known) {
            log_event('system', 'siem_ingest', 'Dane bezpieczeństwa od agenta: ' . $e->getMessage(), 'error');
        }
        echo json_encode(['ok' => false, 'error' => $known ? $e->getMessage() : 'bad_request']);
    }
    exit;
}

try {
    $payload = normalize_agent_payload($raw);
    if ($apiToken) {
        $payload['token'] = 'manual-import';     // token uwierzytelnia nadawcę; nie identyfikuje hosta i nie trafia do bazy z raportem
    }
    $result = import_agent_payload($payload);
    if ($apiToken) {
        api_log_write($apiToken, 'POST', '/agent.php', 200, t('raport agenta') . ' ' . (string) ($payload['hostname'] ?? ''));
    }
    echo json_encode(['ok' => true] + $result, JSON_UNESCAPED_UNICODE);
} catch (AgentBlockedException $e) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'agent_blocked', 'message' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
} catch (Throwable $e) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
}

<?php

/** Plan naprawczy: akceptacja szkicu (tworzy zadania), zlecenie propozycji AI i jej stan (JSON dla skryptu). */

$kind = (string) ($_REQUEST['kind'] ?? '');
$ref = mb_substr((string) ($_REQUEST['ref'] ?? ''), 0, 60);
$subject = in_array($kind, ['incident', 'risk', 'review'], true) ? remediation_subject($kind, $ref) : null;

if (($_GET['action'] ?? '') === 'ai_status') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if (!$subject) {
        http_response_code(403);
        echo json_encode(['status' => 'error', 'error' => t('Brak uprawnień.')]);
        exit;
    }
    $job = remediation_ai_latest($kind, $ref);
    $out = ['status' => $job['status'] ?? null, 'error' => $job && $job['status'] === 'error' ? (string) $job['error'] : ''];
    if ($job && $job['status'] === 'done' && ($result = json_decode((string) $job['result_json'], true))) {
        $out['rows'] = remediation_draft($subject, $result['steps']);
        $out['notes'] = (string) ($result['notes'] ?? '');
    }
    echo json_encode($out, JSON_UNESCAPED_UNICODE);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !$subject) {
    render_forbidden(t('Plan naprawczy'), t('tego planu'), 'incidents');
    return;
}

if (($_POST['action'] ?? '') === 'ai') {
    header('Content-Type: application/json; charset=utf-8');
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        http_response_code(400);
        echo json_encode(['error' => t('Formularz wygasł - odśwież stronę i spróbuj ponownie.')]);
        exit;
    }
    try {
        echo json_encode(['id' => remediation_ai_queue($kind, $ref)]);
    } catch (Throwable $e) {
        http_response_code(400);
        echo json_encode(['error' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
    }
    exit;
}

page_action($subject['url'], function (string $action) use ($kind, $ref, $subject): array {
    if ($action !== 'accept') {
        throw new RuntimeException(t('Nieznana akcja.'));
    }
    $rows = json_decode((string) ($_POST['rows'] ?? ''), true);
    if (!is_array($rows)) {
        throw new RuntimeException(t('Plan nie ma żadnego kroku.'));
    }
    remediation_accept($kind, $ref, (int) ($_POST['project_id'] ?? 0), $rows, (string) ($_POST['template'] ?? ''), !empty($_POST['ai_used']));
    return [tf('Utworzono zadania planu naprawczego: {n}.', ['n' => count(array_filter($rows, fn ($r) => trim((string) ($r['title'] ?? '')) !== ''))]), $subject['url']];
});

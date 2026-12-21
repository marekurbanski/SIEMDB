<?php
/**
 * Pobranie paczki agenta relay (POST, ZIP) albo jednorazowy link do niej (link=1). Każde pobranie tworzy agentowi nowy, własny klucz.
 */
require_once __DIR__ . '/../app/bootstrap.php';

function relay_download_fail(int $code, string $message): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'error' => $message], JSON_UNESCAPED_UNICODE);
    exit;
}

if (!current_user()) {
    relay_download_fail(401, t('Zaloguj się.'));
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    relay_download_fail(405, t('Tylko POST.'));
}
$csrf = $_POST['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? null);
if (!sysmon_csrf_ok($csrf)) {
    relay_download_fail(403, t('Formularz wygasł - odśwież stronę.'));
}
if (!user_has('manage_inventory')) {
    relay_download_fail(403, t('Brak uprawnienia do zarządzania agentami.'));
}

try {
    $agent = relay_prepare_agent($_POST, (string) (current_user()['name'] ?? ''));
    if (!empty($_POST['link'])) {
        // Jednorazowy link: paczka czeka w portalu, host pobiera ją sam poleceniem z ekranu.
        $link = relay_link_create($agent, (string) (current_user()['name'] ?? ''));
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['ok' => true, 'path' => 'relay_get.php?t=' . $link['token'], 'dir' => $link['dir'], 'expires' => date('H:i', $link['expires'])]);
        exit;
    }
    $zipPath = relay_build_zip($agent);
} catch (InvalidArgumentException $e) {
    relay_download_fail(400, td($e->getMessage()));
} catch (Throwable $e) {
    relay_download_fail(503, t('Nie udało się przygotować paczki') . ': ' . td($e->getMessage()));
}

$name = 'sysmon-relay-' . $agent['agent_id'] . '.zip';
header('Content-Type: application/zip');
header('Content-Disposition: attachment; filename="' . $name . '"');
header('Content-Length: ' . filesize($zipPath));
readfile($zipPath);
@unlink($zipPath);
exit;

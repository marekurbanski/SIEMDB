<?php

/**
 * Wersja konfiguracji urządzenia sieciowego z historii (przycisk „Pokaż” i „Porównaj” w zakładce Konfiguracja) - tylko AJAX.
 *   index.php?page=netconfig&id=N   →  {ok, id, created_at, until, content, original}
 * Hasła i klucze są zasłonięte już przy zapisie. Wymaga prawa podglądu urządzenia.
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$fail = function (string $message, int $code): void {
    http_response_code($code);
    echo json_encode(['ok' => false, 'error' => $message], JSON_UNESCAPED_UNICODE);
};

if (($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') !== 'XMLHttpRequest') {
    $fail(t('Brak uprawnień.'), 403);
    return;
}

$id = (int) ($_GET['id'] ?? 0);
$stmt = db()->prepare('SELECT id, network_device_id, content, raw, created_at, seen_at FROM netsec_configs WHERE id = ?');
$stmt->execute([$id]);
$row = $stmt->fetch();
if (!$row || !user_can('view', 'network_devices', (int) $row['network_device_id'])) {
    $fail(t('Brak uprawnień.'), 403);
    return;
}
$next = db()->prepare('SELECT MIN(created_at) FROM netsec_configs WHERE network_device_id = ? AND id > ?');
$next->execute([(int) $row['network_device_id'], $id]);
$until = $next->fetchColumn();

echo json_encode([
    'ok' => true,
    'id' => (int) $row['id'],
    'created_at' => substr((string) $row['created_at'], 0, 16),
    'until' => $until ? substr((string) $until, 0, 16) : null,
    'original' => $row['raw'] !== null,
    'content' => (string) ($row['raw'] ?? $row['content']),
], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);

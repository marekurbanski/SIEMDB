<?php

/**
 * Wydawanie plików z app/storage/uploads (poza katalogiem publicznym): tylko temu, kto widzi element, do którego plik należy.
 * Wprost otwierają się zdjęcia i PDF; wszystko inne (także SVG i HTML, które mogą zawierać skrypty) jest wyłącznie do pobrania.
 */

$stmt = db()->prepare('SELECT * FROM attachments WHERE id = ?');
$stmt->execute([(int) ($_GET['id'] ?? 0)]);
$file = $stmt->fetch();
$path = $file ? attachments_dir() . '/' . basename((string) $file['stored_name']) : '';
$allowed = $file && ($file['entity_type'] === 'documents_draft'
    ? (int) $file['entity_id'] === (int) (current_user()['id'] ?? 0)
    : user_can('view', (string) $file['entity_type'], (int) $file['entity_id']));

if (!$allowed || !is_file($path)) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo t('Brak pliku.');
    return;
}

$inline = empty($_GET['download']) && in_array($file['mime'], array_merge(document_image_mimes(), ['application/pdf']), true);
$ascii = (string) preg_replace('/[^A-Za-z0-9._ -]+/', '_', sysmon_ascii((string) $file['file_name'])) ?: 'plik';
header('Content-Type: ' . ($inline ? $file['mime'] : 'application/octet-stream'));
header('Content-Length: ' . filesize($path));
header('Content-Disposition: ' . ($inline ? 'inline' : 'attachment') . '; filename="' . $ascii . '"; filename*=UTF-8\'\'' . rawurlencode((string) $file['file_name']));
header('Cache-Control: private, max-age=86400');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; object-src 'self'; frame-ancestors 'self'");
while (ob_get_level() > 0) {
    ob_end_clean();      // duży plik nie może przechodzić przez bufor w pamięci
}
readfile($path);

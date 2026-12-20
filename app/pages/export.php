<?php

// Eksport wierszy listy do CSV albo XLSX. Dane przychodzą z przeglądarki (to, co użytkownik widzi w tabeli:
// wybrane kolumny w jego kolejności, zaznaczone wiersze) - serwer tylko składa z nich plik.
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    http_response_code(400);
    render_layout(t('Eksport'), '<div class="alert alert-danger">' . te('Nie udało się przygotować eksportu – odśwież stronę i spróbuj ponownie.') . '</div>');
    return;
}

$payload = json_decode((string) ($_POST['payload'] ?? ''), true);
$format = (string) ($_POST['format'] ?? 'csv');
$clean = fn (mixed $value): string => is_scalar($value) ? mb_substr(trim((string) preg_replace('/\s+/u', ' ', (string) $value)), 0, 4000) : '';

$headers = array_map($clean, array_slice(is_array($payload['headers'] ?? null) ? $payload['headers'] : [], 0, 100));
$rows = [];
foreach (array_slice(is_array($payload['rows'] ?? null) ? $payload['rows'] : [], 0, 20000) as $row) {
    if (is_array($row)) {
        $rows[] = array_map($clean, array_slice(array_values($row), 0, count($headers)));
    }
}
if (!$headers || !in_array($format, ['csv', 'xlsx'], true)) {
    http_response_code(400);
    render_layout(t('Eksport'), '<div class="alert alert-danger">' . te('Brak danych do eksportu.') . '</div>');
    return;
}

$title = $clean($payload['title'] ?? '') ?: t('Eksport');
if ($format === 'xlsx') {
    $body = export_xlsx($title, $headers, $rows);
    header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
} else {
    $body = export_csv($headers, $rows);
    header('Content-Type: text/csv; charset=utf-8');
}
header('Content-Disposition: attachment; filename="' . export_filename($title, $format) . '"');
header('Content-Length: ' . strlen($body));
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
echo $body;

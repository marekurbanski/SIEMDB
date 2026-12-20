<?php

// Zapis ustawień widoku listy (kolumny, kolejność, rozmiar strony) bieżącego użytkownika - wywoływane przez JS.
header('Content-Type: application/json; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => t('Sesja wygasła – odśwież stronę.')]);
    return;
}
$view = (string) ($_POST['view'] ?? '');
$prefs = !empty($_POST['reset']) ? null : json_decode((string) ($_POST['prefs'] ?? ''), true);
if (empty($_POST['reset']) && !is_array($prefs)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => t('Niepoprawne dane.')]);
    return;
}
$ok = view_prefs_save($view, $prefs);
if (!$ok) {
    http_response_code(400);
}
echo json_encode(['ok' => $ok]);

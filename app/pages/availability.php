<?php

// Fragment HTML panelu "Dostępność" dla wybranego zakresu (przełącznik 24 h / 7 dni / 30 dni bez przeładowania strony).
$type = (string) ($_GET['type'] ?? '');
$id = (int) ($_GET['id'] ?? 0);
$range = (string) ($_GET['range'] ?? '24h');

if ($id <= 0 || !availability_tracked($type) || !entity_definition($type)) {
    http_response_code(404);
    echo t('Nieznany element.');
    return;
}
if (!user_can('view', $type, $id)) {
    http_response_code(403);
    echo t('Brak uprawnień do tego elementu.');
    return;
}

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
echo render_availability_panel($type, $id, isset(availability_ranges()[$range]) ? $range : '24h');

<?php

/**
 * Treść szybkiego podglądu elementu (fragment HTML dla okna otwieranego ikoną przy linku).
 */

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');

$type = (string) ($_GET['type'] ?? '');
$id = (int) ($_GET['id'] ?? 0);

if (!entity_definition($type) || $id <= 0) {
    http_response_code(404);
    echo '<div class="peek-body text-muted">' . te('Nie znaleziono elementu.') . '</div>';
    return;
}
if (!user_can('view', $type, $id)) {
    http_response_code(403);
    echo '<div class="peek-body text-muted"><i class="fas fa-lock mr-1"></i>' . te('Nie masz uprawnień do podglądu tego elementu.') . '</div>';
    return;
}

try {
    echo render_entity_peek($type, $id);
} catch (Throwable $e) {
    http_response_code(500);
    echo '<div class="peek-body text-muted">' . te('Nie udało się wczytać podglądu.') . '</div>';
}

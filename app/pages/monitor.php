<?php

/** Okienko dzwonka (assets/monitor.js): GET zwraca formularz, POST zapisuje. Wymaga prawa edycji elementu. */

$type = (string) ($_REQUEST['type'] ?? '');
$id = (int) ($_REQUEST['id'] ?? 0);
$key = (string) ($_REQUEST['key'] ?? '');
if (!isset(MONITOR_TYPES[$type]) || !user_can('edit', $type, $id)) {
    http_response_code(403);
    exit(te('Nie masz uprawnień do zmiany tego elementu.'));
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Content-Type: text/html; charset=utf-8');
    exit(render_monitor_form($type, $id, $key));
}
header('Content-Type: application/json');
try {
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        throw new RuntimeException(t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
    }
    $action = (string) ($_POST['action'] ?? 'save');
    $monitor = monitors_for($type, $id)[$key] ?? null;
    if ($action === 'delete') {
        if ($monitor) {
            monitor_delete((int) $monitor['id']);
        }
    } elseif ($action === 'star') {
        // Gwiazdka: bieżąca wartość staje się wzorcem, reszta ustawień zostaje.
        monitor_save($type, $id, $key, ['set_ref' => 1, 'op' => array_map(fn () => 1, $monitor['conditions'] ?? []), 'value' => array_map(fn ($v) => (string) $v, $monitor['conditions'] ?? []),
            'notifications' => $monitor['notifications'] ?? [], 'confirm' => $monitor['confirm_count'] ?? 1]);
    } else {
        monitor_save($type, $id, $key, $_POST);
    }
    log_event('data', 'monitor_' . $action, 'Monitorowanie: ' . entity_display_name($type, $id) . ' – ' . $key);
    echo json_encode(['ok' => true]);
} catch (Throwable $e) {
    http_response_code(422);
    echo json_encode(['ok' => false, 'error' => $e instanceof PDOException ? t('Nie udało się zapisać.') : $e->getMessage()], JSON_UNESCAPED_UNICODE);
}

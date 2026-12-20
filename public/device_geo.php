<?php
/**
 * Ręczne położenie urządzenia na mapie (POST type, id, lat, lon, address | clear=1).
 * Wymaga zalogowania, uprawnienia manage_inventory i prawa edycji do elementu. Odpowiedź JSON.
 */
require_once __DIR__ . '/../app/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');

function geo_api_out(int $code, array $data): void
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

if (!current_user()) {
    geo_api_out(401, ['ok' => false, 'error' => t('Zaloguj się.')]);
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    geo_api_out(405, ['ok' => false, 'error' => t('Dozwolone tylko POST.')]);
}
$csrf = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf'] ?? null);
if (!sysmon_csrf_ok($csrf)) {
    geo_api_out(403, ['ok' => false, 'error' => t('Formularz wygasł - odśwież stronę.')]);
}
if (!user_has('manage_inventory')) {
    geo_api_out(403, ['ok' => false, 'error' => t('Brak uprawnienia do edycji ewidencji.')]);
}

$type = (string) ($_POST['type'] ?? '');
$id = (int) ($_POST['id'] ?? 0);
if (!in_array($type, GEO_TYPES, true) || $id <= 0) {
    geo_api_out(400, ['ok' => false, 'error' => t('Nieprawidłowy element.')]);
}
if (!in_array($type, GEO_EDITABLE_TYPES, true)) {
    geo_api_out(400, ['ok' => false, 'error' => t('Położenie maszyny wirtualnej wynika z wirtualizatora - zmień je na karcie wirtualizatora.')]);
}
if (!user_can('edit', $type, $id)) {
    geo_api_out(403, ['ok' => false, 'error' => t('Brak prawa edycji tego elementu.')]);
}

$clear = !empty($_POST['clear']);
$point = $clear ? null : geo_point($_POST['lat'] ?? null, $_POST['lon'] ?? null);
if (!$clear && !$point) {
    geo_api_out(400, ['ok' => false, 'error' => t('Podaj poprawną szerokość (−90…90) i długość (−180…180).')]);
}
$address = trim((string) ($_POST['address'] ?? ''));

geo_save_position($type, $id, $point, $address);
geo_api_out(200, ['ok' => true]);

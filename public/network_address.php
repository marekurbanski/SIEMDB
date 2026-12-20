<?php
/**
 * Adresy IPAM: rezerwacja / zwolnienie / ręczny wpis / usunięcie wpisu (POST, formularz, powrót na kartę sieci).
 * Wymaga zalogowania, uprawnienia manage_inventory i prawa edycji sieci.
 */
require_once __DIR__ . '/../app/bootstrap.php';

function ipam_back(string $return, string $fallback): never
{
    // Powrót tylko na kartę sieci w tej aplikacji.
    $target = str_starts_with($return, 'index.php?page=entity&type=networks&') ? $return : $fallback;
    redirect($target);
}

if (!current_user()) {
    redirect('index.php?page=login');
}
$return = (string) ($_POST['return'] ?? '');
$networkId = (int) ($_POST['network_id'] ?? 0);
$fallback = 'index.php?page=entity&type=networks&id=' . $networkId . '#network-members';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    $_SESSION['ipam_flash'] = ['class' => 'danger', 'text' => t('Formularz wygasł - odśwież stronę i spróbuj ponownie.')];
    ipam_back($return, $fallback);
}
if (!user_has('manage_inventory') || !user_can('edit', 'networks', $networkId)) {
    $_SESSION['ipam_flash'] = ['class' => 'danger', 'text' => t('Brak uprawnienia do edycji tej sieci.')];
    ipam_back($return, $fallback);
}
$stmt = db()->prepare('SELECT * FROM networks WHERE id = ?');
$stmt->execute([$networkId]);
$network = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$network) {
    redirect('index.php?page=entity&type=networks');
}

$action = (string) ($_POST['action'] ?? '');
$user = (string) (current_user()['name'] ?? '');
[$ok, $message] = ipam_apply_action($network, $action, (string) ($_POST['ip'] ?? ''), $_POST, $user);
$_SESSION['ipam_flash'] = ['class' => $ok ? 'success' : 'warning', 'text' => $message];
ipam_back($return, $fallback);

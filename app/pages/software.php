<?php

/**
 * Wersje i oprogramowanie: system, firmware i sprzęt każdego urządzenia, oprogramowanie wykryte przez skany,
 * zestawienie wersji, wyszukiwanie w pakietach, historia zmian wersji; hurtowe ustawianie osoby odpowiedzialnej.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}

$views = ['os', 'software', 'cve', 'summary', 'packages', 'changes'];
$view = in_array($_GET['view'] ?? 'os', $views, true) ? (string) ($_GET['view'] ?? 'os') : 'os';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $query = $_GET;
    unset($query['page']);
    $back = 'index.php?' . http_build_query(['page' => 'software'] + $query);
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['software_flash'] = ['danger', t('Sesja formularza wygasła – odśwież stronę i spróbuj ponownie.')];
        redirect($back);
    }
    if (($_POST['action'] ?? '') === 'set_maintainer') {
        $rawContact = (string) ($_POST['contact_id'] ?? '');
        if ($rawContact === '') {
            $_SESSION['software_flash'] = ['danger', t('Wybierz osobę odpowiedzialną.')];
            redirect($back);
        }
        $contactId = (int) $rawContact > 0 ? (int) $rawContact : null;
        $result = versions_set_maintainer(explode(',', (string) ($_POST['ids'] ?? '')), $contactId);
        if ($result['error'] !== null) {
            $_SESSION['software_flash'] = ['danger', $result['error']];
        } else {
            $_SESSION['software_flash'] = ['success', ($contactId ? t('Osoba odpowiedzialna') . ': ' . $result['name'] : t('Usunięto osobę odpowiedzialną')) . '. ' . t('Zmienione urządzenia') . ': ' . $result['changed']
                 . ($result['skipped'] > 0 ? ', ' . t('pominięte (brak prawa edycji albo element już nie istnieje)') . ': ' . $result['skipped'] : '') . '.'];
        }
    }
    redirect($back);
}

$message = '';
if (!empty($_SESSION['software_flash'])) {
    [$flashType, $flashText] = $_SESSION['software_flash'];
    unset($_SESSION['software_flash']);
    $message = '<div class="alert alert-' . e($flashType) . '">' . e($flashText) . '</div>';
}

$body = match ($view) {
    'software' => render_versions_software_page(),
    'cve' => render_cve_overview(),
    'summary' => render_versions_summary_page(),
    'packages' => render_versions_packages_page(),
    'changes' => render_versions_changes_page(),
    default => render_versions_os_page(),
};

render_layout(t('Wersje i oprogramowanie'), $message . render_versions_tabs($view) . $body, 'software');

<?php

// Podatności (CVE): szczegóły dla jednego urządzenia (pełna strona albo fragment do okna), decyzje, zlecenie pobrania bazy, ustawienia.
if (!current_user()) {
    redirect('index.php?page=login');
}

$overviewUrl = 'index.php?page=software&view=cve';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $entity = (string) ($_POST['entity'] ?? '');
    $back = $entity !== '' ? 'index.php?page=cve&entity=' . urlencode($entity) : $overviewUrl;
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['software_flash'] = ['danger', t('Sesja formularza wygasła – odśwież stronę i spróbuj ponownie.')];
        redirect($back);
    }
    if ($action === 'review' && preg_match('/^([a-z_]+):(\d+)$/', $entity, $m) && isset(versions_types()[$m[1]]) && preg_match('/^(CVE-[\dA-Za-z-]+|EOL)$/', (string) ($_POST['cve_id'] ?? ''))) {
        if (user_can('edit', $m[1], (int) $m[2])) {
            // "Dla wszystkich urządzeń" dotyczy całej ewidencji - wymaga uprawnienia do zarządzania skanami.
            // Koniec wsparcia systemu ("EOL") rozpatruje się zawsze dla jednego urządzenia.
            $isEol = (string) $_POST['cve_id'] === 'EOL';
            $forAll = !$isEol && !empty($_POST['for_all']) && user_has('manage_inventory');
            if (!$isEol && empty($_POST['for_all']) && (string) ($_POST['state'] ?? '') === '') {
                // Cofnięcie decyzji: także tej wspólnej, jeśli to ona obowiązywała.
                db()->prepare("DELETE FROM cve_reviews WHERE entity_type = '*' AND cve_id = ?")->execute([(string) $_POST['cve_id']]);
            }
            cve_review_save($m[1], (int) $m[2], (string) $_POST['cve_id'], (string) ($_POST['state'] ?? ''), (string) ($_POST['note'] ?? ''), (string) (current_user_record()['email'] ?? ''), $forAll);
            $_SESSION['software_flash'] = ['success', t('Zapisano decyzję') . ' ' . ($isEol ? t('w sprawie końca wsparcia systemu') : t('dla') . ' ' . $_POST['cve_id']) . '.'];
        } else {
            $_SESSION['software_flash'] = ['warning', t('Nie masz prawa edycji tego urządzenia.')];
        }
        redirect($back);
    }
    if ($action === 'sync' && user_has('manage_inventory')) {
        cve_request_sync();
        $_SESSION['software_flash'] = scan_scheduler_alive()
            ? ['success', t('Pobranie bazy podatności zlecone – harmonogram wykona je w tle (zwykle w ciągu minuty). Odśwież stronę za chwilę.')]
            : ['warning', t('Pobranie zlecone, ale harmonogram skanów nie działa – uruchom kontener sysmon_scheduler albo wykonaj: docker exec sysmon_scheduler php /var/www/app/cli/cve-sync.php')];
        redirect($overviewUrl);
    }
    if ($action === 'settings' && user_is_admin_role()) {
        setting_set('cve_enabled', !empty($_POST['enabled']) ? '1' : '0');
        setting_set('cve_interval_hours', (string) max(6, min(720, (int) ($_POST['interval_hours'] ?? 24))));
        $details = !empty($_POST['nvd_details']);
        if ($details && !cve_nvd_details()) {
            @touch(scan_storage_dir() . '/cve-sync.flag');     // brakujące oceny dociągnie najbliższy obieg harmonogramu
        }
        setting_set('cve_nvd_details', $details ? '1' : '0');
        setting_set('cve_paid_fixes', !empty($_POST['paid_fixes']) ? '1' : '0');
        vulns_badge_reset();
        if (trim((string) ($_POST['nvd_key'] ?? '')) !== '') {
            setting_set('cve_nvd_key_enc', scan_encrypt(trim((string) $_POST['nvd_key'])));
        }
        $_SESSION['software_flash'] = ['success', t('Zapisano ustawienia bazy podatności.')];
        redirect($overviewUrl);
    }
    redirect($back);
}

$view = cve_entity_view((string) ($_GET['entity'] ?? ''));
if ($view === null) {
    if (isset($_GET['fragment'])) {
        echo '<p class="text-muted mb-0">' . te('Nie znaleziono urządzenia albo nie masz do niego dostępu.') . '</p>';
        return;
    }
    redirect($overviewUrl);
}
$html = render_cve_report($view['type'], $view['id'], $view['name'], $view['report'], user_can('edit', $view['type'], $view['id']));

if (isset($_GET['fragment'])) {
    // Fragment do okna otwieranego z listy.
    header('Cache-Control: no-store');
    echo $html;
    return;
}

$message = '';
if (!empty($_SESSION['software_flash'])) {
    [$flashType, $flashText] = $_SESSION['software_flash'];
    unset($_SESSION['software_flash']);
    $message = '<div class="alert alert-' . e($flashType) . '">' . e($flashText) . '</div>';
}
layout_add_style('assets/cve.css?v=20261202-2');
render_layout(t('Podatności') . ': ' . $view['name'], $message
     . '<p><a class="btn btn-sm btn-default" href="' . e(entity_url($view['type'], $view['id'])) . '"><i class="fas fa-chevron-left mr-1"></i>' . te('Karta urządzenia') . '</a> '
     . '<a class="btn btn-sm btn-default" href="' . e($overviewUrl) . '"><i class="fas fa-shield-alt mr-1"></i>' . te('Wszystkie podatności') . '</a></p>'
     . '<div class="card"><div class="card-body">' . $html . '</div></div>', 'software');

<?php

require_once __DIR__ . '/../app/bootstrap.php';

$page = $_GET['page'] ?? 'dashboard';

tls_redirect_if_needed();
if ($page !== 'logout' && !current_user()) {
    remember_restore();
}

if ($page === 'login') {
    require __DIR__ . '/../app/pages/login.php';
    exit;
}

if ($page === 'login_2fa') {
    require __DIR__ . '/../app/pages/login_2fa.php';
    exit;
}

if ($page === 'login_reset') {
    require __DIR__ . '/../app/pages/login_reset.php';
    exit;
}

if ($page === 'lang') {
    // Zmiana języka działa też na stronie logowania.
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        i18n_set_lang((string) ($_POST['lang'] ?? ''));
    }
    $back = (string) ($_POST['back'] ?? '');
    redirect(str_starts_with($back, 'index.php') ? i18n_back_url((string) substr($back, 10)) : 'index.php');
}

if ($page === 'logout') {
    logout();
    redirect('index.php?page=login');
}

require_login();

// Dziennik: każde otwarcie strony i każda akcja formularza (tylko nazwy pól, bez wartości).
$isPost = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
$logCategory = match (true) {
    in_array($page, ['settings', 'messaging', 'https', 'profiles', 'notifications', 'schedules', 'backup'], true) => 'settings',
    str_starts_with($page, 'relay') => 'relay',
    $page === 'rce' => 'rce',
    default => $isPost ? 'data' : 'ui',
};
log_event($logCategory, $isPost ? 'post' : 'view', ($isPost ? 'Akcja' : 'Otwarcie strony') . ' „' . $page . '”' . (isset($_POST['action']) ? ' – ' . $_POST['action'] : ''), 'info', [
    'page' => $page,
    'fields' => $isPost ? array_values(array_filter(array_keys($_POST), fn ($k) => $k !== 'csrf')) : [],
    'id' => $_GET['id'] ?? $_POST['id'] ?? null,
]);

// Menu ukryte w profilu blokuje też wejście z paska adresu i akcje strony. Wyjątek: akcje wołane z karty urządzenia,
// które mają własne sprawdzenie praw (zapis elementu, zasilanie, skan).
$menuKey = menu_key_for_page((string) $page, $_GET);
if ($menuKey !== null && !menu_allowed($menuKey) && !($isPost && in_array($page, ['entity', 'power', 'discovery', 'containers'], true))) {
    if ($page === 'dashboard') {
        redirect(menu_first_url(menu_items()));
    }
    render_forbidden(t('Brak dostępu'));
    exit;
}

$routes = [
    'https' => __DIR__ . '/../app/pages/https.php',
    'feedback' => __DIR__ . '/../app/pages/feedback.php',
    'account' => __DIR__ . '/../app/pages/account.php',
    'incidents' => __DIR__ . '/../app/pages/incidents.php',
    'compliance' => __DIR__ . '/../app/pages/compliance.php',
    'risks' => __DIR__ . '/../app/pages/risks.php',
    'remediation' => __DIR__ . '/../app/pages/remediation.php',
    'remediation_templates' => __DIR__ . '/../app/pages/remediation_templates.php',
    'compliance_review' => __DIR__ . '/../app/pages/compliance_review.php',
    'ai' => __DIR__ . '/../app/pages/ai.php',
    'automation' => __DIR__ . '/../app/pages/automation.php',
    'reports' => __DIR__ . '/../app/pages/reports.php',
    'netsec' => __DIR__ . '/../app/pages/netsec.php',
    'containers' => __DIR__ . '/../app/pages/containers.php',
    'netconfig' => __DIR__ . '/../app/pages/netconfig.php',
    'zones' => __DIR__ . '/../app/pages/zones.php',
    'siem' => __DIR__ . '/../app/pages/siem.php',
    'alerts' => __DIR__ . '/../app/pages/alerts.php',
    'monitor' => __DIR__ . '/../app/pages/monitor.php',
    'notifications' => __DIR__ . '/../app/pages/notifications.php',
    'schedules' => __DIR__ . '/../app/pages/schedules.php',
    'messaging' => __DIR__ . '/../app/pages/messaging.php',
    'profiles' => __DIR__ . '/../app/pages/profiles.php',
    'backup' => __DIR__ . '/../app/pages/backup.php',
    'dashboard' => __DIR__ . '/../app/pages/dashboard.php',
    'entity' => __DIR__ . '/../app/pages/entity.php',
    'components' => __DIR__ . '/../app/pages/components.php',
    'noc' => __DIR__ . '/../app/pages/noc.php',
    'system' => __DIR__ . '/../app/pages/system.php',
    'project' => __DIR__ . '/../app/pages/project.php',
    'gantt' => __DIR__ . '/../app/pages/gantt.php',
    'document' => __DIR__ . '/../app/pages/document.php',
    'users' => __DIR__ . '/../app/pages/users.php',
    'agents' => __DIR__ . '/../app/pages/agents.php',
    'relay' => __DIR__ . '/../app/pages/relay.php',
    'relay_hosts' => __DIR__ . '/../app/pages/relay_hosts.php',
    'maps' => __DIR__ . '/../app/pages/maps.php',
    'access' => __DIR__ . '/../app/pages/access.php',
    'paths' => __DIR__ . '/../app/pages/paths.php',
    'topology' => __DIR__ . '/../app/pages/topology.php',
    'file' => __DIR__ . '/../app/pages/file.php',
    'secret' => __DIR__ . '/../app/pages/secret.php',
    'discovery' => __DIR__ . '/../app/pages/discovery.php',
    'rce' => __DIR__ . '/../app/pages/rce.php',
    'rce_variables' => __DIR__ . '/../app/pages/rce_variables.php',
    'hostmerge' => __DIR__ . '/../app/pages/hostmerge.php',
    'power' => __DIR__ . '/../app/pages/power.php',
    'logs' => __DIR__ . '/../app/pages/logs.php',
    'peek' => __DIR__ . '/../app/pages/peek.php',
    'search' => __DIR__ . '/../app/pages/search.php',
    'availability' => __DIR__ . '/../app/pages/availability.php',
    'vm_merge' => __DIR__ . '/../app/pages/vm_merge.php',
    'bulk' => __DIR__ . '/../app/pages/bulk.php',
    'export' => __DIR__ . '/../app/pages/export.php',
    'prefs' => __DIR__ . '/../app/pages/prefs.php',
    'scope' => __DIR__ . '/../app/pages/scope.php',
    'settings' => __DIR__ . '/../app/pages/settings.php',
    'software' => __DIR__ . '/../app/pages/software.php',
    'api' => __DIR__ . '/../app/pages/api.php',
    'apidocs' => __DIR__ . '/../app/pages/apidocs.php',
    'help' => __DIR__ . '/../app/pages/help.php',
    'translations' => __DIR__ . '/../app/pages/translations.php',
    'cve' => __DIR__ . '/../app/pages/cve.php',
    'vulns' => __DIR__ . '/../app/pages/vulns.php',
];

if (!isset($routes[$page])) {
    http_response_code(404);
    $content = '<div class="alert alert-danger">' . te('Nie znaleziono strony.') . '</div>';
    render_layout(t('Błąd 404'), $content);
    exit;
}

// Tryb poprawiania tekstów: zbieramy to, co strona pokazała, żeby dało się kliknąć i zmienić.
$GLOBALS['sysmon_i18n_collect'] = !$isPost && i18n_edit_mode();

require $routes[$page];


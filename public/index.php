<?php

require_once __DIR__ . '/../app/bootstrap.php';

$page = $_GET['page'] ?? 'dashboard';

if ($page === 'login') {
    require __DIR__ . '/../app/pages/login.php';
    exit;
}

if ($page === 'login_2fa') {
    require __DIR__ . '/../app/pages/login_2fa.php';
    exit;
}

if ($page === 'logout') {
    logout();
    redirect('index.php?page=login');
}

require_login();

// Dziennik: każde otwarcie strony i każda akcja formularza (tylko nazwy pól, bez wartości).
$isPost = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
$logCategory = match (true) {
    $page === 'settings' => 'settings',
    str_starts_with($page, 'relay') => 'relay',
    $page === 'rce' => 'rce',
    default => $isPost ? 'data' : 'ui',
};
log_event($logCategory, $isPost ? 'post' : 'view', ($isPost ? 'Akcja' : 'Otwarcie strony') . ' „' . $page . '”' . (isset($_POST['action']) ? ' – ' . $_POST['action'] : ''), 'info', [
    'page' => $page,
    'fields' => $isPost ? array_values(array_filter(array_keys($_POST), fn ($k) => $k !== 'csrf')) : [],
    'id' => $_GET['id'] ?? $_POST['id'] ?? null,
]);

$routes = [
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
    'bulk' => __DIR__ . '/../app/pages/bulk.php',
    'export' => __DIR__ . '/../app/pages/export.php',
    'prefs' => __DIR__ . '/../app/pages/prefs.php',
    'scope' => __DIR__ . '/../app/pages/scope.php',
    'settings' => __DIR__ . '/../app/pages/settings.php',
    'software' => __DIR__ . '/../app/pages/software.php',
    'api' => __DIR__ . '/../app/pages/api.php',
    'apidocs' => __DIR__ . '/../app/pages/apidocs.php',
    'help' => __DIR__ . '/../app/pages/help.php',
    'cve' => __DIR__ . '/../app/pages/cve.php',
];

if (!isset($routes[$page])) {
    http_response_code(404);
    $content = '<div class="alert alert-danger">Nie znaleziono strony.</div>';
    render_layout('Błąd 404', $content);
    exit;
}

require $routes[$page];


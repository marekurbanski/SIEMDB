<?php

function menu_items(): array
{
    $e = fn (string $type) => 'index.php?page=entity&type=' . $type;
    // [klucz, etykieta, ikona, adres] albo grupa: [null, etykieta, ikona, [pozycje]]
    $items = [
        ['dashboard', 'Dashboard', 'fas fa-tachometer-alt', 'index.php?page=dashboard'],
        ['noc', 'Monitor (ekran)', 'fas fa-desktop', 'index.php?page=noc'],
        [null, 'Projekty', 'fas fa-folder-open', [
            ['projects', 'Projekty', 'fas fa-folder-open', $e('projects')],
            ['tasks', 'Zadania', 'fas fa-tasks', $e('tasks')],
            ['gantt', 'Wykres Gantta', 'fas fa-stream', 'index.php?page=gantt'],
            ['documents', 'Dokumentacja', 'fas fa-book', $e('documents')],
            ['paths', 'Ścieżki dostępu', 'fas fa-shoe-prints', 'index.php?page=paths'],
        ]],
        [null, 'Organizacja', 'fas fa-building', [
            ['companies', 'Firmy', 'fas fa-building', $e('companies')],
            ['contacts', 'Osoby kontaktowe', 'fas fa-address-card', $e('contacts')],
            ['licenses', 'Licencje', 'fas fa-certificate', $e('licenses')],
        ]],
        [null, 'Lokalizacje', 'fas fa-map-marker-alt', [
            ['data_centers', 'Serwerownie', 'fas fa-map-marker-alt', $e('data_centers')],
            ['racks', 'Szafy rack', 'fas fa-server', $e('racks')],
        ]],
        [null, 'Serwery fizyczne', 'fas fa-microchip', [
            ['physical_servers', 'Serwery', 'fas fa-microchip', $e('physical_servers')],
            ['server_components', 'Komponenty urządzeń', 'fas fa-memory', 'index.php?page=components'],
            ['physical_server_networks', 'Interfejsy serwerów (IP)', 'fas fa-plug', $e('physical_server_networks')],
            ['physical_server_partitions', 'Partycje serwerów', 'fas fa-database', $e('physical_server_partitions')],
        ]],
        [null, 'Wirtualizacja', 'fas fa-layer-group', [
            ['hypervisors', 'Wirtualizatory', 'fas fa-layer-group', $e('hypervisors')],
            ['virtual_machines', 'Maszyny VM', 'fas fa-desktop', $e('virtual_machines')],
            ['virtual_machine_networks', 'Interfejsy VM (IP)', 'fas fa-ethernet', $e('virtual_machine_networks')],
            ['virtual_machine_partitions', 'Partycje VM', 'fas fa-hdd', $e('virtual_machine_partitions')],
        ]],
        [null, 'Sieć', 'fas fa-network-wired', [
            ['network_devices', 'Urządzenia sieciowe', 'fas fa-network-wired', $e('network_devices')],
            ['network_device_interfaces', 'Interfejsy urządzeń', 'fas fa-ethernet', $e('network_device_interfaces')],
            ['networks', 'Sieci (adresacja IP)', 'fas fa-globe-europe', $e('networks')],
            ['vlans', 'VLANy', 'fas fa-route', $e('vlans')],
            ['wifi_networks', 'Sieci WiFi', 'fas fa-wifi', $e('wifi_networks')],
            ['sim_cards', 'Karty SIM', 'fas fa-sim-card', $e('sim_cards')],
            ['network_links', 'Połączenia (kable)', 'fas fa-link', $e('network_links')],
            ['discovery', 'Wykryte hosty', 'fas fa-search-location', 'index.php?page=discovery'],
            ['hostmerge', 'Scalanie hostów', 'fas fa-object-group', 'index.php?page=hostmerge'],
            ['rce', 'RCE (skrypty)', 'fas fa-code', 'index.php?page=rce'],
            ['rce_variables', 'Variables', 'fas fa-table', 'index.php?page=rce_variables'],
        ]],
        [null, 'Aplikacje', 'fas fa-cubes', [
            ['applications', 'Aplikacje', 'fas fa-cubes', $e('applications')],
            ['software', 'Wersje i oprogramowanie', 'fas fa-code-branch', 'index.php?page=software'],
            ['discovered_ports', 'Wykryte porty i usługi', 'fas fa-door-open', $e('discovered_ports')],
        ]],
        [null, 'Mapy', 'fas fa-map', [
            ['topology', 'Mapa warstwowa', 'fas fa-layer-group', 'index.php?page=topology'],
            ['maps', 'Schematy klasyczne', 'fas fa-map', 'index.php?page=maps'],
        ]],
        [null, 'Słowniki', 'fas fa-list-ul', [
            ['job_functions', 'Funkcje osób', 'fas fa-user-tag', $e('job_functions')],
            ['document_types', 'Rodzaje dokumentów', 'fas fa-file-alt', $e('document_types')],
            ['tags', 'Tagi', 'fas fa-tags', $e('tags')],
        ]],
        ['access_matrix', 'Dostępy zasobów', 'fas fa-user-lock', 'index.php?page=access'],
        ['agent_hosts', 'Agenty skanujące', 'fas fa-satellite-dish', 'index.php?page=agents'],
        ['agent_relay', 'Agent relay', 'fas fa-project-diagram', 'index.php?page=relay'],
        [null, 'API', 'fas fa-plug', [
            ['apidocs', 'Dokumentacja API', 'fas fa-book-open', 'index.php?page=apidocs'],
            ['api', 'Tokeny i dziennik', 'fas fa-key', 'index.php?page=api'],
        ]],
        ['power', 'Dziennik akcji', 'fas fa-history', 'index.php?page=power'],
        ['logs', 'Logi', 'fas fa-scroll', 'index.php?page=logs'],
        ['users', 'Użytkownicy i uprawnienia', 'fas fa-users-cog', 'index.php?page=users'],
        ['settings', 'Ustawienia', 'fas fa-cog', 'index.php?page=settings'],
        ['help', 'Pomoc', 'far fa-question-circle', 'index.php?page=help'],
    ];

    // Pozycje, do których użytkownik nie ma dostępu, nie pokazują się w menu.
    $hidden = [];
    if (function_exists('user_has')) {
        if (!user_has('manage_users')) {
            $hidden[] = 'users';
        }
        if (!user_is_admin_role()) {
            $hidden[] = 'settings';
            $hidden[] = 'logs';
            $hidden[] = 'api';
        }
        if (user_is_restricted()) {
            array_push($hidden, 'topology', 'maps', 'paths', 'access_matrix', 'agent_hosts', 'discovery', 'hostmerge');
        }
    }
    $out = [];
    foreach ($items as $item) {
        if (is_array($item[3])) {
            $item[3] = array_values(array_filter($item[3], fn ($sub) => !in_array($sub[0], $hidden, true)));
            if ($item[3]) {
                $out[] = $item;
            }
        } elseif (!in_array($item[0], $hidden, true)) {
            $out[] = $item;
        }
    }
    return $out;
}

/** Dodatkowy skrypt strony - ładowany na końcu, po jQuery, Bootstrap, Chart.js i app.js. */
function layout_add_script(string $src): void
{
    $GLOBALS['sysmon_extra_scripts'][$src] = $src;
}

function layout_add_style(string $href): void
{
    $GLOBALS['sysmon_extra_styles'][$href] = $href;
}

function render_layout(string $title, string $content, ?string $active = null): void
{
    $user = current_user();
    $active = $active ?: ($_GET['type'] ?? $_GET['page'] ?? 'dashboard');
    ?>
    <!doctype html>
    <html lang="pl">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title><?= e(app_name()) ?> | <?= e($title) ?></title>
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css">
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
        <link rel="stylesheet" href="assets/app.css?v=20261217-projects1">
        <link rel="stylesheet" href="assets/faceplate.css?v=20261203-fp26">
        <link rel="stylesheet" href="assets/cve.css?v=20261202-2">
        <?php foreach ($GLOBALS['sysmon_extra_styles'] ?? [] as $href): ?><link rel="stylesheet" href="<?= e($href) ?>">
        <?php endforeach; ?>
        <script>
            (function () {
                var size = localStorage.getItem('sysmonFontSize') || '14';
                document.documentElement.style.setProperty('--sysmon-font-size', size + 'px');
            })();
        </script>
    </head>
    <body class="hold-transition sidebar-mini layout-fixed">
    <div class="wrapper">
        <nav class="main-header navbar navbar-expand navbar-white navbar-light">
            <ul class="navbar-nav">
                <li class="nav-item">
                    <a class="nav-link" data-widget="pushmenu" href="#" role="button"><i class="fas fa-bars"></i></a>
                </li>
            </ul>
            <form class="global-search" method="get" action="index.php" role="search" autocomplete="off">
                <input type="hidden" name="page" value="search">
                <div class="global-search-box">
                    <i class="fas fa-search global-search-icon"></i>
                    <input class="form-control" type="search" name="q" id="global-search-input" value="<?= e(($_GET['page'] ?? '') === 'search' ? (string) ($_GET['q'] ?? '') : '') ?>" placeholder="Szukaj w całej bazie…  ( / )" aria-label="Szukaj w całej bazie" aria-autocomplete="list" aria-controls="global-search-list" aria-expanded="false">
                    <div class="global-search-list" id="global-search-list" role="listbox" hidden></div>
                </div>
            </form>
            <?= render_scope_filter_bar() ?>
            <ul class="navbar-nav ml-auto">
                <li class="nav-item">
                    <?php $helpTopic = function_exists('help_topic_for_page') ? help_topic_for_page($active) : ''; ?>
                    <a class="nav-link" href="<?= e(help_url($helpTopic)) ?>" title="Pomoc<?= $helpTopic !== '' ? ': ' . e(help_topics()[$helpTopic]['title']) : '' ?>" aria-label="Pomoc do tej strony"><i class="far fa-question-circle"></i></a>
                </li>
                <li class="nav-item font-size-controls">
                    <button type="button" class="btn btn-xs btn-outline-secondary sysmon-font-btn" data-font-delta="-1" title="Zmniejsz czcionkę">A-</button>
                    <button type="button" class="btn btn-xs btn-outline-secondary sysmon-font-btn" data-font-delta="1" title="Zwiększ czcionkę">A+</button>
                    <button type="button" class="btn btn-xs btn-outline-secondary sysmon-fullscreen-btn ml-1" title="Pełny ekran (monitor)" aria-label="Pełny ekran"><i class="fas fa-expand"></i></button>
                </li>
                <li class="nav-item">
                    <span class="nav-link user-label"><?= e($user['name'] ?? '') ?></span>
                </li>
                <li class="nav-item">
                    <a class="nav-link" href="index.php?page=logout"><i class="fas fa-sign-out-alt"></i></a>
                </li>
            </ul>
        </nav>

        <aside class="main-sidebar sidebar-dark-primary elevation-4">
            <a href="index.php" class="brand-link">
                <i class="fas fa-sitemap brand-image ml-3 mt-2"></i>
                <span class="brand-text font-weight-light"><?= e(app_name()) ?></span>
            </a>
            <div class="sidebar">
                <nav class="mt-2">
                    <ul class="nav nav-pills nav-sidebar flex-column" data-widget="treeview" role="menu">
                        <?php foreach (menu_items() as $item): ?>
                            <?php if (is_array($item[3])): ?>
                                <?php $open = in_array($active, array_column($item[3], 0), true); ?>
                                <li class="nav-item has-treeview <?= $open ? 'menu-open' : '' ?>">
                                    <a href="#" class="nav-link <?= $open ? 'active' : '' ?>">
                                        <i class="nav-icon <?= e($item[2]) ?>"></i>
                                        <p><?= e($item[1]) ?><i class="right fas fa-angle-left"></i></p>
                                    </a>
                                    <ul class="nav nav-treeview">
                                        <?php foreach ($item[3] as $sub): ?>
                                            <li class="nav-item">
                                                <a href="<?= e($sub[3]) ?>" class="nav-link <?= $active === $sub[0] ? 'active' : '' ?>">
                                                    <i class="nav-icon <?= e($sub[2]) ?>"></i>
                                                    <p><?= e($sub[1]) ?></p>
                                                </a>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>
                                </li>
                            <?php else: ?>
                                <li class="nav-item">
                                    <a href="<?= e($item[3]) ?>" class="nav-link <?= $active === $item[0] ? 'active' : '' ?>">
                                        <i class="nav-icon <?= e($item[2]) ?>"></i>
                                        <p><?= e($item[1]) ?></p>
                                    </a>
                                </li>
                            <?php endif; ?>
                        <?php endforeach; ?>
                    </ul>
                </nav>
            </div>
        </aside>

        <div class="content-wrapper">
            <section class="content-header">
                <div class="container-fluid">
                    <div class="row mb-2">
                        <div class="col-sm-6"><h1><?= e($title) ?></h1></div>
                    </div>
                </div>
            </section>
            <section class="content">
                <div class="container-fluid pb-4">
                    <?= render_scope_filter_notice() ?>
                    <?= $content ?>
                </div>
            </section>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@4.6.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/js/adminlte.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <script>window.SYSMON = <?= json_encode(['csrf' => sysmon_csrf(), 'prefs' => (object) view_prefs_all()], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;</script>
    <script src="assets/app.js?v=20261217-projects1"></script>
    <script src="assets/records.js?v=3"></script>
    <script src="assets/tables.js?v=20261217-projects1"></script>
    <?php foreach ($GLOBALS['sysmon_extra_scripts'] ?? [] as $src): ?><script src="<?= e($src) ?>"></script>
    <?php endforeach; ?>
    </body>
    </html>
    <?php
}

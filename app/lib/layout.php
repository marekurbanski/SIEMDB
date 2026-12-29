<?php

function menu_items_all(): array
{
    $e = fn (string $type) => 'index.php?page=entity&type=' . $type;
    // [klucz, etykieta, ikona, adres] albo grupa: [null, etykieta, ikona, [pozycje]]
    $items = [
        ['dashboard', 'Dashboard', 'fas fa-tachometer-alt', 'index.php?page=dashboard'],
        ['noc', 'Monitor (ekran)', 'fas fa-desktop', 'index.php?page=noc'],
        ['alerts', 'Alarmy', 'fas fa-bell', 'index.php?page=alerts'],
        [null, 'Incydenty', 'fas fa-shield-alt', [
            ['incidents', 'Lista', 'fas fa-list', 'index.php?page=incidents'],
            ['incidents_new', 'Dodaj incydent', 'fas fa-plus-circle', 'index.php?page=incidents&action=new'],
            ['incidents_resolved', 'Zmitygowane / zaakceptowane', 'fas fa-check-double', 'index.php?page=incidents&view=resolved'],
            ['incidents_report', 'Do zgłoszenia (NIS2 / DORA)', 'fas fa-flag', 'index.php?page=incidents&view=report'],
        ]],
        [null, 'Podatności', 'fas fa-bug', [
            ['vulns', 'Nieobsłużone', 'fas fa-exclamation-circle', 'index.php?page=vulns'],
            ['vulns_handled', 'Obsłużone', 'fas fa-check-double', 'index.php?page=vulns&view=handled'],
        ]],
        ['ai', 'Asystent AI', 'fas fa-robot', 'index.php?page=ai'],
        [null, 'Raporty', 'fas fa-chart-bar', [
            ['reports_incidents', 'Raport incydentów', 'fas fa-shield-alt', 'index.php?page=reports&type=incidents'],
            ['reports_vulns', 'Raport podatności', 'fas fa-bug', 'index.php?page=reports&type=vulns'],
            ['reports_system', 'Raport systemu', 'fas fa-server', 'index.php?page=reports&type=system'],
            ['reports_tasks', 'Raport zadań', 'fas fa-tasks', 'index.php?page=reports&type=tasks'],
            ['reports_ai', 'Raport zużycia AI', 'fas fa-robot', 'index.php?page=reports&type=ai'],
            ['reports', 'Zapisane raporty', 'fas fa-bookmark', 'index.php?page=reports'],
        ]],
        [null, 'Automatyzacja', 'fas fa-project-diagram', [
            ['automation', 'Automatyzacje', 'fas fa-list', 'index.php?page=automation'],
            ['automation_runs', 'Historia uruchomień', 'fas fa-history', 'index.php?page=automation&view=runs'],
            ['automation_approvals', 'Do zatwierdzenia', 'fas fa-user-check', 'index.php?page=automation&view=approvals'],
            ['automation_exclusions', 'Wykluczenia', 'fas fa-ban', 'index.php?page=automation&view=exclusions'],
            ['automation_new', 'Nowa automatyzacja', 'fas fa-plus-circle', 'index.php?page=automation&view=editor&new=1'],
        ]],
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
        ]],
        [null, 'Licencje', 'fas fa-certificate', [
            ['licenses', 'Licencje', 'fas fa-certificate', $e('licenses')],
            ['licenses_expiring', 'Do odnowienia', 'fas fa-hourglass-half', $e('licenses') . '&expiring=1'],
        ]],
        [null, 'Zgodność (NIS2/DORA)', 'fas fa-balance-scale', [
            ['services', 'Usługi', 'fas fa-concierge-bell', $e('services')],
            ['risks', 'Rejestr ryzyk', 'fas fa-exclamation-triangle', $e('risks')],
            ['risks_matrix', 'Macierz i propozycje ryzyk', 'fas fa-th', 'index.php?page=risks'],
            ['compliance_review', 'Przegląd zgodności', 'fas fa-clipboard-check', 'index.php?page=compliance_review'],
            ['compliance_settings', 'Ustawienia zgodności', 'fas fa-sliders-h', 'index.php?page=compliance'],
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
            ['containers', 'Kontenery', 'fab fa-docker', 'index.php?page=containers'],
        ]],
        [null, 'Sieć', 'fas fa-network-wired', [
            ['network_devices', 'Urządzenia sieciowe', 'fas fa-network-wired', $e('network_devices')],
            ['network_device_interfaces', 'Interfejsy urządzeń', 'fas fa-ethernet', $e('network_device_interfaces')],
            ['networks', 'Sieci (adresacja IP)', 'fas fa-globe-europe', $e('networks')],
            ['vlans', 'VLANy', 'fas fa-route', $e('vlans')],
            ['wifi_networks', 'Sieci WiFi', 'fas fa-wifi', $e('wifi_networks')],
            ['sim_cards', 'Karty SIM', 'fas fa-sim-card', $e('sim_cards')],
            ['network_links', 'Połączenia (kable)', 'fas fa-link', $e('network_links')],
            ['netsec', 'Bezpieczeństwo sieci', 'fas fa-user-shield', 'index.php?page=netsec'],
            ['discovery', 'Wykryte hosty', 'fas fa-search-location', 'index.php?page=discovery'],
            ['hostmerge', 'Scalanie hostów', 'fas fa-object-group', 'index.php?page=hostmerge'],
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
        [null, 'RCE', 'fas fa-terminal', [
            ['rce', 'Skrypty', 'fas fa-code', 'index.php?page=rce'],
            ['rce_runs', 'Historia uruchomień', 'fas fa-history', 'index.php?page=rce&view=runs'],
            ['rce_add', 'Dodaj skrypt', 'fas fa-plus-circle', 'index.php?page=rce&view=edit'],
            ['rce_variables', 'Variables', 'fas fa-table', 'index.php?page=rce_variables'],
            ['rce_credentials', 'Credentials', 'fas fa-key', 'index.php?page=rce&view=credentials'],
        ]],
        ['access_matrix', 'Dostępy zasobów', 'fas fa-user-lock', 'index.php?page=access'],
        [null, 'Ustawienia', 'fas fa-cog', [
            ['settings', 'Ogólne', 'fas fa-sliders-h', 'index.php?page=settings'],
            ['users', 'Użytkownicy', 'fas fa-users-cog', 'index.php?page=users'],
            ['profiles', 'Profile uprawnień', 'fas fa-user-shield', 'index.php?page=profiles'],
            [null, 'Powiadomienia', 'fas fa-bell', [
                ['notifications', 'Powiadomienia', 'fas fa-paper-plane', 'index.php?page=notifications'],
                ['schedules', 'Harmonogramy', 'fas fa-calendar-alt', 'index.php?page=schedules'],
                ['messaging', 'E-mail i SMS', 'fas fa-envelope', 'index.php?page=messaging'],
            ]],
            ['siem', 'SIEM', 'fas fa-shield-alt', 'index.php?page=siem'],
            ['https', 'HTTPS i domena', 'fas fa-lock', 'index.php?page=https'],
            [null, 'Agenty', 'fas fa-satellite-dish', [
                ['agent_hosts', 'Agenty skanujące', 'fas fa-satellite-dish', 'index.php?page=agents'],
                ['agent_add', 'Dodaj urządzenie', 'fas fa-plus-circle', 'index.php?page=agents&add=1'],
                ['agent_relay', 'Agent relay', 'fas fa-project-diagram', 'index.php?page=relay'],
            ]],
            [null, 'Słowniki', 'fas fa-list-ul', [
                ['network_zones', 'Strefy sieciowe', 'fas fa-border-all', $e('network_zones')],
                ['job_functions', 'Funkcje osób', 'fas fa-user-tag', $e('job_functions')],
                ['document_types', 'Rodzaje dokumentów', 'fas fa-file-alt', $e('document_types')],
                ['company_types', 'Typy firm', 'fas fa-building', $e('company_types')],
                ['remediation_templates', 'Szablony planów naprawczych', 'fas fa-route', 'index.php?page=remediation_templates'],
                ['tags', 'Tagi', 'fas fa-tags', $e('tags')],
            ]],
            [null, 'API', 'fas fa-plug', [
                ['apidocs', 'Dokumentacja API', 'fas fa-book-open', 'index.php?page=apidocs'],
                ['api', 'Tokeny i dziennik', 'fas fa-key', 'index.php?page=api'],
            ]],
            [null, 'Dzienniki', 'fas fa-history', [
                ['power', 'Dziennik akcji', 'fas fa-power-off', 'index.php?page=power'],
                ['logs', 'Logi', 'fas fa-scroll', 'index.php?page=logs'],
            ]],
            ['translations', 'Tłumaczenia', 'fas fa-language', 'index.php?page=translations'],
            ['backup', 'Eksport i czyszczenie', 'fas fa-database', 'index.php?page=backup'],
        ]],
        ['help', 'Pomoc', 'far fa-question-circle', 'index.php?page=help'],
    ];

    return $items;
}

function menu_items(): array
{
    $items = menu_items_all();
    // Pozycje, których profil nie pokazuje albo do których brakuje prawa, znikają z menu.
    $hidden = array_values(array_filter(menu_keys($items), fn (string $key) => !menu_allowed($key)));
    return menu_filter($items, $hidden);
}

/** Usuwa ukryte pozycje i puste grupy (na każdym poziomie), a etykiety podaje w języku użytkownika. */
function menu_filter(array $items, array $hidden): array
{
    $out = [];
    foreach ($items as $item) {
        if (is_array($item[3])) {
            $item[3] = menu_filter($item[3], $hidden);
            if (!$item[3]) {
                continue;
            }
        } elseif (in_array($item[0], $hidden, true)) {
            continue;
        }
        $item[1] = t($item[1]);
        $out[] = $item;
    }
    return $out;
}

/** Czy grupa (także przez podgrupę) zawiera pozycję o tym kluczu. */
function menu_contains(array $items, string $key): bool
{
    foreach ($items as $item) {
        if (is_array($item[3]) ? menu_contains($item[3], $key) : $item[0] === $key) {
            return true;
        }
    }
    return false;
}

function render_menu_items(array $items, string $active): string
{
    $html = '';
    foreach ($items as $item) {
        $icon = '<i class="nav-icon ' . e($item[2]) . '"></i>';
        if (is_array($item[3])) {
            $open = menu_contains($item[3], $active);
            $html .= '<li class="nav-item has-treeview' . ($open ? ' menu-open' : '') . '"><a href="#" class="nav-link' . ($open ? ' active' : '') . '">' . $icon
                . '<p>' . e($item[1]) . '<i class="right fas fa-angle-left"></i></p></a><ul class="nav nav-treeview">' . render_menu_items($item[3], $active) . '</ul></li>';
        } else {
            $html .= '<li class="nav-item"><a href="' . e($item[3]) . '" class="nav-link' . ($active === $item[0] ? ' active' : '') . '">' . $icon . '<p>' . e($item[1]) . '</p></a></li>';
        }
    }
    return $html;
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
    <html lang="<?= e(i18n_lang()) ?>">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title><?= e(app_name()) ?> | <?= e($title) ?></title>
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css">
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
        <link rel="stylesheet" href="assets/app.css?v=20261229-reports">
        <link rel="stylesheet" href="assets/faceplate.css?v=20261203-fp26">
        <link rel="stylesheet" href="assets/cve.css?v=20261202-2">
        <link rel="stylesheet" href="assets/lang.css?v=2">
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
                    <input class="form-control" type="search" name="q" id="global-search-input" value="<?= e(($_GET['page'] ?? '') === 'search' ? (string) ($_GET['q'] ?? '') : '') ?>" placeholder="<?= te('Szukaj w całej bazie… ( / )') ?>" aria-label="<?= te('Szukaj w całej bazie') ?>" aria-autocomplete="list" aria-controls="global-search-list" aria-expanded="false">
                    <div class="global-search-list" id="global-search-list" role="listbox" hidden></div>
                </div>
            </form>
            <?= render_scope_filter_bar() ?>
            <ul class="navbar-nav ml-auto">
                <li class="nav-item">
                    <?php $helpTopic = function_exists('help_topic_for_page') ? help_topic_for_page($active) : ''; ?>
                    <a class="nav-link" href="<?= e(help_url($helpTopic)) ?>" title="<?= te('Pomoc') ?><?= $helpTopic !== '' ? ': ' . e(help_topics()[$helpTopic]['title']) : '' ?>" aria-label="<?= te('Pomoc do tej strony') ?>"><i class="far fa-question-circle"></i></a>
                </li>
                <?php if (menu_allowed('incidents') && ($incidentCount = siem_open_count()) > 0): ?>
                <li class="nav-item">
                    <a class="nav-link text-danger" href="index.php?page=incidents" title="<?= te('Nowe incydenty') ?>: <?= $incidentCount ?>" aria-label="<?= te('Nowe incydenty') ?>: <?= $incidentCount ?>"><i class="fas fa-shield-alt"></i><span class="badge badge-danger navbar-badge"><?= $incidentCount ?></span></a>
                </li>
                <?php endif; ?>
                <?php if (menu_allowed('vulns') && ($vulnCount = vulns_badge()) > 0): ?>
                <li class="nav-item">
                    <a class="nav-link text-danger" href="index.php?page=vulns" title="<?= te('Groźne nieobsłużone podatności') ?>: <?= $vulnCount ?>" aria-label="<?= te('Groźne nieobsłużone podatności') ?>: <?= $vulnCount ?>"><i class="fas fa-bug"></i><span class="badge badge-danger navbar-badge"><?= $vulnCount ?></span></a>
                </li>
                <?php endif; ?>
                <?php if (user_type_visible('risks') && ($reviewCount = compliance_counters()['reviews_due']) > 0): ?>
                <li class="nav-item">
                    <a class="nav-link text-warning" href="index.php?page=risks" title="<?= te('Zaległe przeglądy ryzyk') ?>: <?= $reviewCount ?>" aria-label="<?= te('Zaległe przeglądy ryzyk') ?>: <?= $reviewCount ?>"><i class="fas fa-exclamation-triangle"></i><span class="badge badge-warning navbar-badge"><?= $reviewCount ?></span></a>
                </li>
                <?php endif; ?>
                <?php if (menu_allowed('incidents') && ($dueCount = count(compliance_counters()['due'])) > 0): ?>
                <li class="nav-item">
                    <a class="nav-link text-danger" href="index.php?page=incidents&amp;view=report" title="<?= te('Terminy zgłoszeń NIS2 / DORA') ?>: <?= $dueCount ?>" aria-label="<?= te('Terminy zgłoszeń NIS2 / DORA') ?>: <?= $dueCount ?>"><i class="fas fa-flag"></i><span class="badge badge-warning navbar-badge"><?= $dueCount ?></span></a>
                </li>
                <?php endif; ?>
                <?php if (menu_allowed('automation') && ($approvalCount = count(automation_pending_approvals())) > 0): ?>
                <li class="nav-item">
                    <a class="nav-link text-warning" href="index.php?page=automation&amp;view=approvals" title="<?= te('Automatyzacje czekają na zgodę') ?>: <?= $approvalCount ?>" aria-label="<?= te('Automatyzacje czekają na zgodę') ?>: <?= $approvalCount ?>"><i class="fas fa-user-check"></i><span class="badge badge-warning navbar-badge"><?= $approvalCount ?></span></a>
                </li>
                <?php endif; ?>
                <?php if (menu_allowed('alerts') && ($alertCount = count(alerts_active())) > 0): ?>
                <li class="nav-item">
                    <a class="nav-link text-danger" href="index.php?page=alerts" title="<?= te('Aktywne alarmy') ?>: <?= $alertCount ?>" aria-label="<?= te('Aktywne alarmy') ?>: <?= $alertCount ?>"><i class="fas fa-bell"></i><span class="badge badge-danger navbar-badge"><?= $alertCount ?></span></a>
                </li>
                <?php endif; ?>
                <li class="nav-item font-size-controls">
                    <button type="button" class="btn btn-xs btn-outline-secondary sysmon-font-btn" data-font-delta="-1" title="<?= te('Zmniejsz czcionkę') ?>">A-</button>
                    <button type="button" class="btn btn-xs btn-outline-secondary sysmon-font-btn" data-font-delta="1" title="<?= te('Zwiększ czcionkę') ?>">A+</button>
                    <button type="button" class="btn btn-xs btn-outline-secondary sysmon-fullscreen-btn ml-1" title="<?= te('Pełny ekran (monitor)') ?>" aria-label="<?= te('Pełny ekran') ?>"><i class="fas fa-expand"></i></button>
                </li>
                <li class="nav-item sysmon-lang-item">
                    <?= render_language_switch('menu') ?>
                    <?php if (user_has('translate')): ?>
                        <form method="post" action="index.php?page=translations">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="mode"><input type="hidden" name="back" value="<?= e(i18n_back_url()) ?>">
                            <button type="submit" class="btn btn-xs <?= i18n_edit_mode() ? 'btn-warning' : 'btn-outline-secondary' ?>" title="<?= te('Poprawianie tekstów na stronie') ?>" aria-label="<?= te('Poprawianie tekstów na stronie') ?>" aria-pressed="<?= i18n_edit_mode() ? 'true' : 'false' ?>"><i class="fas fa-pen"></i></button>
                        </form>
                    <?php endif; ?>
                </li>
                <li class="nav-item">
                    <a class="nav-link user-label" href="index.php?page=account" title="<?= te('Moje konto') ?>"><?= e($user['name'] ?? '') ?></a>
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
                        <?= render_menu_items(menu_items(), (string) $active) ?>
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
        <?= render_footer_author($user ?? []) ?>
    </div>
    <?= render_about_modal(current_user_record() ?? $user ?? []) ?>

    <script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@4.6.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/js/adminlte.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <script>window.SYSMON = <?= json_encode(['csrf' => sysmon_csrf(), 'prefs' => (object) view_prefs_all(), 'i18n' => (object) i18n_js_phrases()], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;</script>
    <script>
        window.T = function (source, params) {
            var text = window.SYSMON.i18n[source] || source;
            return params ? text.replace(/\{([a-z_]+)\}/g, function (all, name) { return name in params ? params[name] : all; }) : text;
        };
        window.TE = function (source, params) {      // do sklejania HTML
            return window.T(source, params).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
        };
    </script>
    <script src="assets/app.js?v=20261226-confirm"></script>
    <script src="assets/records.js?v=20261220-foot2"></script>
    <script src="assets/tables.js?v=20261226-taskdel"></script>
    <?php foreach ($GLOBALS['sysmon_extra_scripts'] ?? [] as $src): ?><script src="<?= e($src) ?>"></script>
    <?php endforeach; ?>
    <?php if (!empty($GLOBALS['sysmon_i18n_collect'])): ?>
        <?php
        // Własne teksty okienka bierzemy przed zebraniem listy, żeby też dało się je poprawić na stronie „Tłumaczenia”.
        $ui = ['hint' => t('Tryb poprawiania: kliknij tekst, żeby go zmienić. Alt + klik działa normalnie.'), 'end' => t('Zakończ'), 'title' => t('Popraw tekst'), 'original' => t('Tekst w kodzie'), 'factory' => t('Fabrycznie'), 'missing' => t('brak tłumaczenia'),
            'save' => t('Zapisz'), 'restore' => t('Przywróć fabryczny'), 'cancel' => t('Anuluj'), 'none' => t('Tego tekstu nie da się tu zmienić – to dane z ewidencji albo tekst jeszcze nieprzygotowany do tłumaczenia.'), 'everyone' => t('Zmianę zobaczą wszyscy, którzy używają tego języka, w każdym miejscu z tym tekstem.'), 'error' => t('Nie udało się zapisać.')];
        ?>
        <script>window.SYSMON_I18N = <?= json_encode(i18n_edit_payload() + ['ui' => $ui, 'back' => i18n_back_url()], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;</script>
        <script src="assets/translate.js?v=1"></script>
    <?php endif; ?>
    </body>
    </html>
    <?php
}

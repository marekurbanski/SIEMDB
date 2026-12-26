<?php

if (!current_user()) {
    redirect('index.php?page=login');
}
if (permission_block_restricted(t('Agenty skanujące'), 'agent_hosts')) {
    return;
}

$message = '';
$types = scan_device_types();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}
$csrf = $_SESSION['csrf'];

function agents_flash(string $class, string $text): void
{
    $_SESSION['agents_flash'] = ['class' => $class, 'text' => $text];
}

// Stan skanów dla odświeżania w tle (JS odpytuje, dopóki coś czeka w kolejce albo się skanuje).
if (isset($_GET['poll'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if ($_GET['poll'] === 'portal') {
        echo json_encode(['status' => portal_scan_state()['status'] ?? '']);
        return;
    }
    echo json_encode(['targets' => scan_queue_state(), 'scheduler' => scan_scheduler_alive()]);
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? 'import');
    if (!user_has('manage_inventory')) {
        agents_flash('warning', t('Do zmiany agentów i uruchamiania skanów potrzebne jest uprawnienie „Zarządza skanami”.'));
        redirect('index.php?page=agents');
    }
    if ($action !== 'import' && !hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        agents_flash('danger', t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
        redirect('index.php?page=agents');
    }

    try {
        if (in_array($action, ['probe_create', 'probe_rotate', 'probe_delete'], true)) {
            // Token sondy pozwala pobierać dane logowania do urządzeń - sondami zarządza tylko administrator.
            if (!user_is_admin_role()) {
                agents_flash('warning', t('Sondami zarządza administrator.'));
                redirect('index.php?page=agents#probes');
            }
            $who = (string) (current_user_record()['email'] ?? '');
            if ($action === 'probe_create') {
                [$probeId, $probeToken] = probe_create((string) ($_POST['name'] ?? ''), (string) ($_POST['notes'] ?? ''), $who);
                $_SESSION['agents_probe_token'] = ['id' => $probeId, 'token' => $probeToken];
            } elseif ($action === 'probe_rotate') {
                $probeToken = probe_rotate_token((int) ($_POST['probe_id'] ?? 0), $who);
                if ($probeToken !== null) {
                    $_SESSION['agents_probe_token'] = ['id' => (int) $_POST['probe_id'], 'token' => $probeToken];
                }
            } else {
                $left = probe_delete((int) ($_POST['probe_id'] ?? 0));
                agents_flash('warning', t('Sonda usunięta, jej token odwołany.') . ($left ? ' ' . t('Urządzenia, które skanowała ({left}), zostały wyłączone – przypisz im inną sondę albo włącz skan z portalu.', ['left' => $left]) : ''));
            }
            redirect('index.php?page=agents#probes');
        }

        if ($action === 'portal_scan_save' || $action === 'portal_scan_now') {
            $on = !empty($_POST['portal_scan']);
            $nets = portal_scan_parse((string) ($_POST['networks'] ?? ''));
            if ($on && !$nets) {
                throw new RuntimeException(t('Podaj co najmniej jedną sieć do skanowania.'));
            }
            $start = $on && ($action === 'portal_scan_now' || !portal_scan_enabled() || $nets !== portal_scan_networks());
            setting_set('portal_scan_enabled', $on ? '1' : '0');
            setting_set('portal_scan_networks', implode("\n", $nets));
            log_event('settings', 'portal_scan', 'Skan sieci z portalu: ' . ($on ? implode(', ', $nets) : 'wyłączony'));
            if ($start) {
                portal_scan_start();
            }
            agents_flash('success', $start ? t('Zapisano. Skan sieci działa w tle – wynik pojawi się sam.') : t('Zapisano.'));
            redirect('index.php?page=agents#portal-scan');
        }

        if ($action === 'toggle_target') {
            $id = (int) ($_POST['target_id'] ?? 0);
            $on = !empty($_POST['enabled']);
            // Wyłączenie zdejmuje też zlecony skan w kolejce, żeby nie wykonał się mimo wyłączenia.
            db()->prepare('UPDATE scan_targets SET enabled = ?' . ($on ? '' : ', scan_requested_at = NULL') . ' WHERE id = ?')->execute([$on ? 1 : 0, $id]);
            agents_flash('success', $on
                ? t('Urządzenie włączone – wróci do skanów według harmonogramu.')
                : t('Urządzenie wyłączone – harmonogram i sondy go pomijają. Przycisk „Aktualizuj” jest ukryty, dopóki go nie włączysz.'));
            redirect('index.php?page=agents#scan-targets');
        }

        if ($action === 'save_target') {
            $id = agents_save_target($_POST, $types);
            // Narzędzia bezpieczeństwa z tego samego formularza (tylko administrator, tylko gdy formularz je pokazał).
            if (!empty($_POST['tools_form']) && user_is_admin_role() && ($toolHost = siem_agent_host_for_target(scan_target_load($id) ?: []))) {
                $apply = (string) ($_POST['apply'] ?? '');
                siem_tools_save((int) $toolHost['id'], array_map('strval', (array) ($_POST['tools'] ?? [])), isset(SIEM_TOOLS[$apply]) ? $apply : null);
            }
            // Nieaktywne urządzenie nie dostaje skanu od ręki po zapisie.
            $scanNow = !empty($_POST['scan_now']) && !empty(scan_target_load($id)['enabled']);
            if (scan_target_relay_agent(scan_target_load($id) ?: []) !== null) {
                agents_flash('success', t('Zapisano urządzenie. Agent relay pobierze dane logowania przy najbliższym kontakcie z portalem i przeskanuje je w swoim cyklu – wynik pojawi się sam w kolumnie „Status”.'));
            } elseif ($scanNow && !empty($_POST['probe_id']) && scan_queue_request($id)) {
                agents_flash('success', t('Zapisano urządzenie. Skan wykona sonda przy najbliższym połączeniu z portalem – wynik pojawi się sam w kolumnie „Status”.'));
            } elseif ($scanNow && scan_scheduler_alive() && scan_queue_request($id)) {
                agents_flash('success', t('Zapisano urządzenie. Skan uruchomi się w tle w ciągu kilku sekund – wynik pojawi się sam w kolumnie „Status”.'));
            } elseif ($scanNow) {
                // Harmonogram nie działa - skan od ręki, jak dawniej (strona poczeka na wynik).
                $result = scan_run_target($id);
                agents_flash($result['status'] === 'error' ? 'danger' : ($result['status'] === 'warning' ? 'warning' : 'success'), t('Zapisano urządzenie i uruchomiono skan') . ': ' . $result['message']);
            } else {
                agents_flash('success', t('Zapisano urządzenie. Kliknij „Aktualizuj”, aby je przeskanować.'));
            }
            redirect('index.php?page=agents#scan-targets');
        }

        if ($action === 'scan_target') {
            $id = (int) ($_POST['target_id'] ?? 0);
            $target = scan_target_load($id);
            if ($target && empty($target['enabled'])) {
                agents_flash('warning', t('Urządzenie jest nieaktywne – najpierw je włącz, potem je przeskanujesz.'));
                redirect('index.php?page=agents#scan-targets');
            }
            if ($target && scan_target_relay_agent($target) !== null) {
                agents_flash('info', t('To urządzenie skanuje agent relay – robi to sam w swoim cyklu, a wynik pojawi się w kolumnie „Status”.'));
                redirect('index.php?page=agents#scan-targets');
            }
            if (!empty($target['probe_id']) && scan_queue_request($id)) {
                agents_flash('success', t('Skan zlecony sondzie – wykona go przy najbliższym połączeniu z portalem (zwykle w ciągu minuty), a wynik pojawi się sam w kolumnie „Status”.'));
                redirect('index.php?page=agents#scan-targets');
            }
            if (scan_scheduler_alive() && scan_queue_request($id)) {
                agents_flash('success', t('Skan zlecony – wykona się w tle w ciągu kilku sekund, a wynik pojawi się sam w kolumnie „Status”.'));
                redirect('index.php?page=agents#scan-targets');
            }
            $result = scan_run_target($id);
            agents_flash($result['status'] === 'error' ? 'danger' : ($result['status'] === 'warning' ? 'warning' : 'success'), td($result['message']));
            redirect('index.php?page=agents&log=' . $id . '#scan-log');
        }

        if ($action === 'delete_target') {
            $id = (int) ($_POST['target_id'] ?? 0);
            // Cel agenta relay: znikają też jego dane logowania na agencie, inaczej agent skanowałby go dalej.
            if (($old = scan_target_load($id)) && ($relayId = scan_target_relay_agent($old)) !== null) {
                db()->prepare('DELETE FROM relay_credentials WHERE agent_id = ? AND ip = ? AND port = ?')->execute([$relayId, (string) $old['host'], (int) $old['port']]);
            }
            $removedReports = agent_cleanup_scan_target(db(), $id);
            db()->prepare('DELETE FROM scan_targets WHERE id = ?')->execute([$id]);
            agents_flash('warning', t('Usunięto urządzenie z listy skanowania razem z historią skanów{removed_reports}. Elementy w ewidencji zostają – usuń je osobno, jeśli też mają zniknąć.', ['removed_reports' => ($removedReports ? ' ' . t('i raportem agenta ({n})', ['n' => $removedReports]) : '')]));
            redirect('index.php?page=agents#scan-targets');
        }

        if ($action === 'agent_interval') {
            $value = scan_limit_post($_POST, 'report_interval_minutes', 0, INTERVAL_MAX_MINUTES);
            db()->prepare('UPDATE agent_hosts SET report_interval_minutes = ? WHERE id = ?')->execute([$value, (int) ($_POST['agent_id'] ?? 0)]);
            log_event('agents', 'update', 'Agent #' . (int) ($_POST['agent_id'] ?? 0) . ': raport najczęściej co ' . ($value === null ? 'domyślnie' : $value . ' min'));
            agents_flash('success', t('Zapisano odstęp raportów. Agent zastosuje go przy najbliższym uruchomieniu z crona.'));
            redirect('index.php?page=agents#agent-reports');
        }
        if ($action === 'delete_agent') {
            $notes = agent_remove(db(), (int) ($_POST['agent_id'] ?? 0), 'usunięto ręcznie');
            agents_flash($notes ? 'warning' : 'danger', $notes ? implode(' ', $notes) : t('Nie znaleziono takiego agenta.'));
            redirect('index.php?page=agents#agent-reports');
        }
        if ($action === 'unblock_agent') {
            agent_unblock(db(), (int) ($_POST['block_id'] ?? 0));
            agents_flash('success', t('Agent odblokowany – jego następne dane zostaną przyjęte.'));
            redirect('index.php?page=agents#agent-blocked');
        }

        // Import pliku XML/JSON z agenta (dotychczasowa funkcja)
        $raw = trim((string) ($_POST['agent_text'] ?? ''));
        if (!$raw && isset($_FILES['agent_file']) && is_uploaded_file($_FILES['agent_file']['tmp_name'])) {
            $raw = (string) file_get_contents($_FILES['agent_file']['tmp_name']);
        }
        $payload = normalize_agent_payload($raw);
        $result = import_agent_payload($payload);
        $message = '<div class="alert alert-success">' . tf('Zaimportowano skan hosta {hostname}. Porty: {n}, sieci VM: {n_b}, partycje: {n_c}, usługi: {n_d}, pakiety: {n_e}, konta lokalne: {n_f}, VLANy', ['hostname' => e($result['hostname']), 'n' => (int) $result['ports'], 'n_b' => (int) ($result['network_links'] ?? 0), 'n_c' => (int) ($result['partitions'] ?? 0), 'n_d' => (int) ($result['services'] ?? 0), 'n_e' => (int) ($result['packages'] ?? 0), 'n_f' => (int) ($result['local_users'] ?? 0)]) . ': ' . (int) ($result['vlans'] ?? 0) . '.</div>';
    } catch (Throwable $e) {
        if (in_array($action, ['delete_agent', 'unblock_agent'], true)) {
            agents_flash('danger', td($e->getMessage()));
            redirect('index.php?page=agents#agent-reports');
        }
        if (in_array($action, ['probe_create', 'probe_rotate', 'probe_delete'], true)) {
            agents_flash('danger', td($e->getMessage()));
            redirect('index.php?page=agents#probes');
        }
        if (str_starts_with($action, 'portal_scan_')) {
            agents_flash('danger', td($e->getMessage()));
            redirect('index.php?page=agents#portal-scan');
        }
        if (in_array($action, ['save_target', 'scan_target', 'delete_target'], true)) {
            agents_flash('danger', td($e->getMessage()));
            $_SESSION['agents_form'] = $action === 'save_target' ? array_diff_key($_POST, ['password' => 1, 'csrf' => 1]) : null;
            redirect('index.php?page=agents' . ($action !== 'save_target' ? '#scan-targets' : (!empty($_POST['target_id']) ? '&edit=' . (int) $_POST['target_id'] : '&add=1')));
        }
        $message = '<div class="alert alert-danger">Import nieudany: ' . e(td($e->getMessage())) . '</div>';
    }
}

if (!empty($_SESSION['agents_flash'])) {
    $flash = $_SESSION['agents_flash'];
    unset($_SESSION['agents_flash']);
    $message .= '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>';
}

$probes = probe_all();
$relayAgents = db()->query("SELECT agent_id FROM relay_agents ORDER BY COALESCE(NULLIF(display_name, ''), agent_id)")->fetchAll(PDO::FETCH_COLUMN);
$relayByProbe = array_column(array_filter($probes, fn ($p) => !empty($p['relay_agent_id'])), 'relay_agent_id', 'id');
$plainProbes = array_filter($probes, fn ($p) => empty($p['relay_agent_id']));
// Urządzenia, przez które można łączyć się z innymi (hop): Linux / Proxmox przez SSH, same nie za hopem.
$hopJumps = db()->query("SELECT id, name, host, probe_id FROM scan_targets WHERE device_type IN ('linux', 'proxmox') AND connection_type = 'ssh' AND via_target_id IS NULL ORDER BY name, host")->fetchAll();
$hopNames = array_column($hopJumps, 'name', 'id');
$probeNames = array_column($probes, 'name', 'id');
$newProbeToken = $_SESSION['agents_probe_token'] ?? null;
unset($_SESSION['agents_probe_token']);
$targets = db()->query('SELECT * FROM scan_targets ORDER BY name')->fetchAll();
$targets = array_values(array_filter($targets, 'scope_filter_target'));     // filtr globalny z górnego paska

$editTarget = null;
if (isset($_GET['edit'])) {
    $editTarget = scan_target_load((int) $_GET['edit']);
}
// Dodawanie i edycja to osobna strona z samym formularzem; zapis i "Anuluj" wracają do listy.
$formPage = isset($_GET['edit']) || isset($_GET['add']);
if ($formPage && (!user_has('manage_inventory') || (isset($_GET['edit']) && !$editTarget))) {
    agents_flash('warning', user_has('manage_inventory') ? t('Nie ma takiego urządzenia na liście skanowania.') : t('Do zmiany agentów i uruchamiania skanów potrzebne jest uprawnienie „Zarządza skanami”.'));
    redirect('index.php?page=agents#scan-targets');
}
$form = $_SESSION['agents_form'] ?? null;
unset($_SESSION['agents_form']);
$form = $form ?: ($editTarget ?: []);
$formType = $form['device_type'] ?? 'linux';
$formConnection = $form['connection_type'] ?? array_key_first($types[$formType]['connections'] ?? ['ssh' => 22]);

$logRun = null;
if (isset($_GET['log'])) {
    $stmt = db()->prepare('SELECT r.*, t.name AS target_name FROM scan_runs r JOIN scan_targets t ON t.id = r.scan_target_id WHERE r.scan_target_id = ? ORDER BY r.id DESC LIMIT 1');
    $stmt->execute([(int) $_GET['log']]);
    $logRun = $stmt->fetch() ?: null;
}

$agents = db()->query('
    SELECT ah.*, vm.name AS vm_name, ps.hostname AS physical_hostname
    FROM agent_hosts ah
    LEFT JOIN virtual_machines vm ON vm.id = ah.virtual_machine_id
    LEFT JOIN physical_servers ps ON ps.id = ah.physical_server_id
    ORDER BY ah.last_seen_at DESC, ah.hostname
')->fetchAll();
$agents = scope_filter_rows('agent_hosts', $agents);

$endpoint = apidocs_base_urls()[0] . '/agent.php';     // adres portalu taki, jak widzi go przeglądarka
$token = 'WKLEJ_TOKEN_API';     // jawnego tokenu nie da się odczytać z bazy - tworzy się go w "API i tokeny"

$statusBadge = [
    'never' => ['secondary', t('nie skanowano')],
    'running' => ['info', t('w toku')],
    'ok' => ['success', 'OK'],
    'warning' => ['warning', t('OK z uwagami')],
    'error' => ['danger', t('błąd')],
];
$linkedLabels = [
    'network_devices' => ['network_devices', 'name', 'fas fa-network-wired'],
    'hypervisors' => ['hypervisors', 'name', 'fas fa-layer-group'],
    'virtual_machines' => ['virtual_machines', 'name', 'fas fa-desktop'],
    'physical_servers' => ['physical_servers', 'hostname', 'fas fa-microchip'],
];
$typeConfigJs = [];
foreach ($types as $key => $type) {
    $typeConfigJs[$key] = ['connections' => $type['connections'], 'hints' => array_map(fn ($c) => scan_connection_hint($key, $c), array_combine(array_keys($type['connections']), array_keys($type['connections'])))];
}

if ($formPage) {
    ob_start();
    ?>
<?= $message ?>
<div class="row"><div class="col-xl-9">
<div class="card card-primary card-outline" id="scan-form">
    <div class="card-header">
        <h3 class="card-title"><?= $editTarget ? e($editTarget['name']) : te('Nowe urządzenie') ?></h3>
    </div>
    <form method="post" action="index.php?page=agents" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="save_target">
        <input type="hidden" name="target_id" value="<?= (int) ($form['target_id'] ?? ($form['id'] ?? 0)) ?>">
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-6">
                    <label><?= te('Urządzenie') ?></label>
                    <select class="form-control" name="device_type" id="scan-device-type">
                        <?php foreach ($types as $key => $type): ?>
                            <option value="<?= e($key) ?>" <?= $formType === $key ? 'selected' : '' ?>><?= e($type['label']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="form-group col-md-6">
                    <label><?= te('Typ połączenia') ?></label>
                    <select class="form-control" name="connection_type" id="scan-connection-type" data-selected="<?= e($formConnection) ?>">
                        <option value="ssh">SSH</option>
                        <option value="api">API</option>
                    </select>
                </div>
            </div>
            <div class="form-row">
                <div class="form-group col-md-8">
                    <label><?= te('IP / hostname') ?></label>
                    <input class="form-control" name="host" required value="<?= e($form['host'] ?? '') ?>" placeholder="10.0.0.10">
                </div>
                <div class="form-group col-md-4">
                    <label><?= te('Port') ?></label>
                    <input class="form-control" type="number" min="1" max="65535" name="port" id="scan-port" value="<?= e((string) ($form['port'] ?? '')) ?>">
                </div>
            </div>
            <div class="form-row">
                <div class="form-group col-md-6">
                    <label><?= te('Login') ?></label>
                    <input class="form-control" name="username" value="<?= e($form['username'] ?? '') ?>" autocomplete="off">
                </div>
                <div class="form-group col-md-6">
                    <label><?= te('Hasło / token') ?></label>
                    <input class="form-control" type="password" name="password" autocomplete="new-password" placeholder="<?= $editTarget ? te('zostaw puste = bez zmian') : '' ?>">
                </div>
            </div>
            <div id="scan-snmp-fields" style="display:none">
                <div class="form-row">
                    <div class="form-group col-md-3">
                        <label><?= te('Wersja SNMP') ?></label>
                        <select class="form-control" name="snmp_version" id="scan-snmp-version">
                            <?php foreach (['2c' => 'v2c (community)', '1' => 'v1 (community)', '3' => t('v3 (użytkownik)')] as $key => $label): ?>
                                <option value="<?= e($key) ?>" <?= (string) ($form['snmp_version'] ?? '2c') === $key ? 'selected' : '' ?>><?= e($label) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group col-md-3 scan-snmp-v3">
                        <label><?= te('Uwierzytelnianie') ?></label>
                        <select class="form-control" name="snmp_auth_proto">
                            <option value=""><?= te('brak (noAuth)') ?></option>
                            <?php foreach (array_keys(snmp_auth_protocols()) as $proto): ?>
                                <option value="<?= e($proto) ?>" <?= (string) ($form['snmp_auth_proto'] ?? '') === $proto ? 'selected' : '' ?>><?= e($proto) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group col-md-3 scan-snmp-v3">
                        <label><?= te('Szyfrowanie') ?></label>
                        <select class="form-control" name="snmp_priv_proto">
                            <option value=""><?= te('brak (noPriv)') ?></option>
                            <?php foreach (['DES' => 'DES', 'AES' => 'AES-128', 'AES-192' => 'AES-192', 'AES-256' => 'AES-256', 'AES-192-C' => 'AES-192 (Cisco)', 'AES-256-C' => 'AES-256 (Cisco)'] as $proto => $label): ?>
                                <option value="<?= e($proto) ?>" <?= (string) ($form['snmp_priv_proto'] ?? '') === $proto ? 'selected' : '' ?>><?= e($label) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group col-md-3 scan-snmp-v3">
                        <label><?= te('Hasło szyfrowania') ?></label>
                        <input class="form-control" type="password" name="snmp_priv_password" autocomplete="new-password" placeholder="<?= !empty($form['snmp_priv_enc']) ? te('zapisane – puste = bez zmian') : te('puste = takie jak hasło') ?>">
                    </div>
                </div>
            </div>
            <p class="form-help mb-3" id="scan-hint"></p>
            <?php if ($plainProbes || $relayAgents): ?>
                <?php $who = (string) ($form['probe_id'] ?? '0'); $who = isset($relayByProbe[(int) $who]) && !str_starts_with($who, 'relay:') ? 'relay:' . $relayByProbe[(int) $who] : $who; ?>
                <div class="form-group">
                    <label for="scan-probe"><?= te('Kto skanuje') ?></label>
                    <select class="form-control" name="probe_id" id="scan-probe">
                        <option value="0"><?= te('Portal (urządzenie jest osiągalne z serwera)') ?></option>
                        <?php foreach ($plainProbes as $probe): ?>
                            <option value="<?= (int) $probe['id'] ?>" <?= $who === (string) (int) $probe['id'] ? 'selected' : '' ?>><?= te('Sonda:') ?> <?= e($probe['name']) ?></option>
                        <?php endforeach; ?>
                        <?php foreach ($relayAgents as $relayId): ?>
                            <option value="relay:<?= e($relayId) ?>" <?= $who === 'relay:' . $relayId ? 'selected' : '' ?>><?= te('Agent relay:') ?> <?= e(relay_agent_label($relayId)) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <?php if ($relayAgents): ?><div class="form-help"><?= te('Agent relay skanuje urządzenie ze swojej sieci (adres IP; ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate przez SSH albo API). Dane logowania trafiają do agenta przy jego najbliższym kontakcie z portalem, a skan wykonuje on w swoim cyklu.') ?></div><?php endif; ?>
                    <div class="custom-control custom-checkbox mt-2">
                        <input class="custom-control-input" type="checkbox" id="scan-secret-on-probe" name="secret_on_probe" value="1" <?= !empty($form['secret_on_probe']) ? 'checked' : '' ?>>
                        <label class="custom-control-label" for="scan-secret-on-probe"><?= te('Hasło trzymane tylko na sondzie (portal go nie zapisuje)') ?></label>
                        <div class="form-help"><?= te('Dotyczy urządzeń skanowanych przez sondę. Hasło wpisuje się wtedy w pliku haseł sondy pod nazwą albo adresem urządzenia; pole „Hasło” powyżej zostaje puste, a hasło zapisane wcześniej w portalu jest usuwane.') ?></div>
                    </div>
                </div>
            <?php endif; ?>
            <?php $viaNow = (int) ($form['via_target_id'] ?? 0); $jumpChoices = array_filter($hopJumps, fn ($j) => (int) $j['id'] !== (int) ($form['id'] ?? 0)); ?>
            <?php if ($jumpChoices || $viaNow): ?>
                <div class="form-group" id="scan-via-wrap">
                    <label for="scan-via"><?= te('Połączenie przez urządzenie (hop)') ?></label>
                    <select class="form-control" name="via_target_id" id="scan-via">
                        <option value="0"><?= te('Wprost (bez pośrednika)') ?></option>
                        <?php foreach ($jumpChoices as $jump): ?>
                            <option value="<?= (int) $jump['id'] ?>" <?= $viaNow === (int) $jump['id'] ? 'selected' : '' ?>><?= e($jump['name'] ?: $jump['host']) ?> (<?= e($jump['host']) ?>)<?= !empty($jump['probe_id']) && isset($relayByProbe[$jump['probe_id']]) ? ' · ' . te('agent relay:') . ' ' . e(relay_agent_label($relayByProbe[$jump['probe_id']])) : (!empty($jump['probe_id']) ? ' · ' . te('sonda:') . ' ' . e($probeNames[$jump['probe_id']] ?? '') : '') ?></option>
                        <?php endforeach; ?>
                    </select>
                    <div class="form-help"><?= te('Dla urządzeń w sieci, do której prowadzi tylko inne urządzenie (np. sieć za routerem). Skaner łączy się najpierw z wybranym Linuksem / Proxmoxem, a z niego dalej: SSH i Telnet przez tunel SSH, SNMP przez krótki skrypt w Pythonie na tym urządzeniu. Skanuje ten sam skaner co urządzenie pośredniczące („Kto skanuje” jest wtedy pomijane). Przez ten sam hop otwiera się też konsola SSH / Telnet.') ?></div>
                </div>
            <?php endif; ?>
            <div class="form-group">
                <label><?= te('Nazwa (opcjonalnie)') ?></label>
                <input class="form-control" name="name" value="<?= e($form['name'] ?? '') ?>" placeholder="<?= te('np. ESXi DC Warszawa') ?>">
            </div>
            <div class="form-group">
                <label><?= te('Notatki') ?></label>
                <textarea class="form-control" name="notes" rows="2"><?= e($form['notes'] ?? '') ?></textarea>
            </div>
            <?= render_scan_assign_fields($form) ?>
            <div class="custom-control custom-checkbox mb-2">
                <input type="hidden" name="enabled_form" value="1">
                <input class="custom-control-input" type="checkbox" id="scan-enabled" name="enabled" value="1" <?= (!$form || !isset($form['device_type']) || !empty($form['enabled'])) ? 'checked' : '' ?>>
                <label class="custom-control-label" for="scan-enabled"><?= te('Aktywny') ?></label>
                <div class="form-help"><?= te('Nieaktywne urządzenie nie jest skanowane według harmonogramu ani przez sondy, a przycisk „Aktualizuj” jest ukryty. Dane z ostatnich skanów zostają.') ?></div>
            </div>
            <div class="custom-control custom-checkbox mb-2">
                <input class="custom-control-input" type="checkbox" id="scan-discover" name="discover_enabled" value="1" <?= (!$form || !isset($form['device_type']) || !empty($form['discover_enabled'])) ? 'checked' : '' ?>>
                <label class="custom-control-label" for="scan-discover"><?= te('Użyj tego urządzenia do skanowania otoczenia') ?></label>
                <div class="form-help"><?= te('Po każdym skanie urządzenie pinguje hosty, które samo widzi (ARP, DHCP), a portal sprawdza na nich typowe porty TCP (najwyżej raz na 12 h). Wyniki:') ?> <a href="index.php?page=discovery"><?= te('Wykryte hosty') ?></a>. <?= te('Nie przegląda całych podsieci ani adresów publicznych.') ?></div>
            </div>
            <div class="form-group mb-2" id="scan-extra-networks-wrap">
                <label class="mb-1" for="scan-extra-networks"><?= te('Sieci dodatkowe do przeszukania z tego urządzenia') ?></label>
                <textarea class="form-control form-control-sm text-monospace" id="scan-extra-networks" name="extra_networks" rows="<?= max(2, min(10, substr_count((string) ($form['extra_networks'] ?? ''), "\n") + 2)) ?>" style="max-width:320px" placeholder="192.168.10.0/24&#10;10.20.0.0/16"><?= e((string) ($form['extra_networks'] ?? '')) ?></textarea>
                <div class="form-help"><?= te('Sieci, do których to urządzenie ma trasę, a portal i agent relay jej nie mają – np. sieć za routerem z NAT. Jedna w wierszu, IPv4 (także publiczne adresy używane wewnątrz sieci), od /{a} do /32, razem do {n} adresów. Przy każdym skanie urządzenie samo pinguje każdy adres i sprawdza typowe porty TCP hostów, które odpowiedziały. Tylko Linux i Proxmox przez SSH. Z fping na urządzeniu sieć /16 zajmuje około minuty, bez niego kilka minut. Adresów MAC nie będzie, a hosty, które nie odpowiadają na ping, zostaną pominięte.', ['a' => DISCOVERY_SWEEP_MIN_PREFIX, 'n' => DISCOVERY_SWEEP_MAX_ADDRESSES]) ?></div>
                <div class="d-flex flex-wrap mt-2">
                    <div class="mr-2">
                        <label class="small mb-0" for="scan-sweep-workers"><?= te('Procesów naraz') ?></label>
                        <input type="number" class="form-control form-control-sm" style="width:130px" id="scan-sweep-workers" name="sweep_workers" min="1" max="<?= SWEEP_WORKERS_MAX ?>" value="<?= e((string) ($form['sweep_workers'] ?? '')) ?>" placeholder="<?= te('domyślnie {n}', ['n' => sweep_default_workers()]) ?>">
                    </div>
                    <div class="mr-2">
                        <label class="small mb-0" for="scan-sweep-interval"><?= te('Najczęściej co (min)') ?></label>
                        <input type="number" class="form-control form-control-sm" style="width:130px" id="scan-sweep-interval" name="sweep_interval_minutes" min="0" max="<?= INTERVAL_MAX_MINUTES ?>" value="<?= e((string) ($form['sweep_interval_minutes'] ?? '')) ?>" placeholder="<?= te('domyślnie {n}', ['n' => sweep_default_interval()]) ?>">
                    </div>
                </div>
                <div class="form-help"><?= te('Kilka procesów naraz: każdy pinguje i sprawdza porty na innych adresach, w jednym połączeniu SSH – szybciej na mocnym urządzeniu. Najczęściej co: przy krótszym odstępie od ostatniego przeszukania skan urządzenia je pomija (0 = przy każdym skanie). Puste pole = wartość domyślna z Ustawień.') ?><?= !empty($form['sweep_last_at']) ? ' ' . te('Ostatnie przeszukanie: {at}.', ['at' => (string) $form['sweep_last_at']]) : '' ?></div>
            </div>
            <div class="custom-control custom-checkbox" id="scan-verify-tls-wrap">
                <input class="custom-control-input" type="checkbox" id="scan-verify-tls" name="verify_tls" value="1" <?= !empty($form['verify_tls']) ? 'checked' : '' ?>>
                <label class="custom-control-label" for="scan-verify-tls"><?= te('Weryfikuj certyfikat TLS (API)') ?></label>
            </div>
            <p class="form-help mt-3 mb-0"><i class="fas fa-lock mr-1"></i><?= th('Hasło jest szyfrowane w bazie kluczem z <code>app/storage/scan_secret.key</code>.') ?></p>
        </div>
        <?= render_target_security($editTarget) ?>
        <div class="card-footer">
            <button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
            <button class="btn btn-success scan-now-btn" name="scan_now" value="1"><i class="fas fa-sync-alt mr-1"></i><?= te('Zapisz i skanuj') ?></button>
            <a class="btn btn-default" href="index.php?page=agents#scan-targets"><?= te('Anuluj') ?></a>
        </div>
    </form>
</div>
</div></div>
<script>
window.SYSMON_SCAN_TYPES = <?= json_encode($typeConfigJs, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>;
</script>
    <?php
    render_layout($editTarget ? t('Edycja urządzenia') : t('Dodaj urządzenie do skanowania'), (string) ob_get_clean(), $editTarget ? 'agent_hosts' : 'agent_add');
    return;
}

ob_start();
?>
<?= $message ?>

<?php
$scheduler = json_decode((string) @file_get_contents(dirname(__DIR__) . '/storage/scheduler.json'), true) ?: null;
$schedulerFresh = $scheduler && !empty($scheduler['interval_seconds']) && (time() - strtotime((string) $scheduler['last_run'])) < 2 * (int) $scheduler['interval_seconds'] + 120;
?>
<?php if ($newProbeToken): ?>
    <div class="alert alert-success" id="probe-token">
        <h5><i class="fas fa-key mr-1"></i><?= te('Token sondy') ?> <?= te('„') ?><?= e($probeNames[$newProbeToken['id']] ?? '') ?><?= te('”') ?> – <?= te('skopiuj go teraz') ?></h5>
        <p class="mb-2"><?= th('Widać go tylko ten jeden raz. Wpisz go do zmiennej <code>SYSMON_PROBE_TOKEN</code> na maszynie sondy (plik <code>docker-compose.probe.yml</code>).') ?></p>
        <pre class="code-box mb-0 api-new-token"><?= e($newProbeToken['token']) ?></pre>
    </div>
<?php endif; ?>
<?= render_portal_scan_card($csrf) ?>
<div class="card" id="scan-targets">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-satellite-dish mr-1"></i><?= te('Urządzenia skanowane zdalnie (SSH / API)') ?></h3>
        <span class="ml-3 small text-muted">
            <?php if ($schedulerFresh): ?>
                <span class="badge badge-success"><i class="fas fa-clock mr-1"></i><?= te('skan automatyczny co') ?> <?= (int) round($scheduler['interval_seconds'] / 60) ?> <?= te('min') ?></span>
                <?= te('ostatnio') ?> <?= e($scheduler['last_run']) ?> (<?= (int) $scheduler['targets'] ?> <?= te('urządz.') ?><?= $scheduler['failed'] ? ', ' . te('błędy') . ': ' . (int) $scheduler['failed'] : '' ?>)
            <?php elseif ($scheduler): ?>
                <span class="badge badge-warning"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('skan automatyczny nie działa') ?></span> <?= te('ostatni przebieg') ?> <?= e($scheduler['last_run']) ?> - <?= th('sprawdź kontener <code>sysmon_scheduler</code>') ?>

            <?php else: ?>
                <span class="badge badge-light border"><i class="fas fa-clock mr-1"></i><?= te('skan automatyczny: czeka na pierwszy przebieg') ?></span>
            <?php endif; ?>
        </span>
        <?php if (user_has('manage_inventory')): ?>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=agents&amp;add=1"><i class="fas fa-plus mr-1"></i><?= te('Dodaj urządzenie') ?></a>
            </div>
        <?php endif; ?>
    </div>
    <p class="px-3 pt-3 mb-2 text-muted"><?= te('Ustawienia: z czym portal ma się łączyć, jakim loginem i czy skanować.') ?></p>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="scan-targets" data-title="<?= te('Urządzenia skanowane zdalnie') ?>">
            <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Typ') ?></th><th><?= te('Adres') ?></th><th><?= te('Połączenie') ?></th><th><?= te('Login') ?></th><th><?= te('Powiązanie') ?></th><th><?= te('Ostatni skan') ?></th><th><?= te('Status') ?> <small class="text-muted font-weight-normal">· <?= te('skany z 24 h') ?></small></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php availability_preload('scan_targets', array_column($targets, 'id')); ?>
            <?php foreach ($targets as $t): ?>
                <?php
                $type = $types[$t['device_type']] ?? ['label' => $t['device_type'], 'icon' => 'fas fa-question'];
                [$badgeClass, $badgeText] = $statusBadge[$t['last_status']] ?? ['secondary', $t['last_status']];
                $linked = null;
                if ($t['linked_type'] && $t['linked_id'] && isset($linkedLabels[$t['linked_type']])) {
                    [$table, $field, $icon] = $linkedLabels[$t['linked_type']];
                    $label = row_label((int) $t['linked_id'], $table, $field);
                    if ($label !== '') {
                        $linked = ['url' => "index.php?page=entity&type={$table}&action=edit&id=" . (int) $t['linked_id'], 'label' => $label, 'icon' => $icon];
                    }
                }
                ?>
                <tr>
                    <td><strong><?= e($t['name']) ?></strong><?php if (!empty($t['probe_id']) && isset($relayByProbe[$t['probe_id']])): ?> <span class="badge badge-light border font-weight-normal" title="<?= te('Skanuje agent relay – portal nie łączy się z tym urządzeniem') ?>"><i class="fas fa-project-diagram mr-1"></i><?= te('agent relay:') ?> <?= e(relay_agent_label($relayByProbe[$t['probe_id']])) ?></span><?php elseif (!empty($t['probe_id'])): ?> <span class="badge badge-light border font-weight-normal" title="<?= te('Skanuje sonda – portal nie łączy się z tym urządzeniem') ?><?= !empty($t['secret_on_probe']) ? '; ' . te('hasło trzymane tylko na sondzie') : '' ?>"><i class="fas fa-broadcast-tower mr-1"></i><?= te('sonda:') ?> <?= e($probeNames[$t['probe_id']] ?? t('usunięta')) ?></span><?php endif; ?><?php if (!empty($t['via_target_id'])): ?> <span class="badge badge-light border font-weight-normal" title="<?= te('Połączenie przez urządzenie pośredniczące (hop)') ?>"><i class="fas fa-route mr-1"></i><?= te('przez:') ?> <?= e($hopNames[$t['via_target_id']] ?? t('brak urządzenia pośredniczącego')) ?></span><?php endif; ?><?= render_scan_assign_summary($t) ?></td>
                    <td><i class="<?= e($type['icon']) ?> mr-1 text-muted"></i><?= e($type['label']) ?></td>
                    <td><code><?= e($t['host']) ?>:<?= (int) $t['port'] ?></code></td>
                    <td>
                        <?= badge(strtoupper($t['connection_type']), $t['connection_type'] === 'api' ? 'info' : 'dark') ?>
                        <?php if (!empty($t['discover_enabled'])): ?>
                            <a class="badge badge-light border font-weight-normal" href="index.php?page=discovery&source=<?= (int) $t['id'] ?>" data-toggle="tooltip" title="<?= e(t('Skanuje otoczenie') . (!empty($t['discover_summary']) ? ' - ' . td($t['discover_summary']) : ' (' . t('po najbliższym skanie') . ')')) ?>"><i class="fas fa-broadcast-tower mr-1"></i><?= te('otoczenie') ?></a>
                        <?php endif; ?>
                    </td>
                    <td><?= e($t['username']) ?></td>
                    <td>
                        <?php if ($linked): ?>
                            <?= clip_text($linked['label'], 20, '<a href="' . e($linked['url']) . '"><i class="' . e($linked['icon']) . ' mr-1"></i>', '</a>') ?>
                        <?php else: ?><span class="text-muted">-</span><?php endif; ?>
                    </td>
                    <td>
                        <?= e($t['last_scan_at'] ?? '') ?>
                        <?php if ($t['last_duration_ms']): ?><br><small class="text-muted"><?= round((int) $t['last_duration_ms'] / 1000, 1) ?> s</small><?php endif; ?>
                    </td>
                    <td>
                        <?php if (empty($t['enabled'])): ?>
                            <span class="badge badge-secondary"><i class="fas fa-ban mr-1"></i><?= te('Nieaktywny') ?></span>
                        <?php elseif (!empty($t['scan_requested_at'])): ?>
                            <span class="badge badge-info js-scan-pending"><i class="fas fa-hourglass-half mr-1"></i><?= te('w kolejce') ?></span>
                        <?php elseif ($t['last_status'] === 'running'): ?>
                            <span class="badge badge-info js-scan-pending"><i class="fas fa-spinner fa-spin mr-1"></i><?= te('skanuje…') ?></span>
                        <?php else: ?>
                            <?= badge($badgeText, $badgeClass) ?>
                        <?php endif; ?>
                        <span class="ml-1 align-middle"><?= render_availability_strip('scan_targets', (int) $t['id'], 96, 12) ?></span>
                        <?php if (!empty($t['enabled']) && ($hb = render_health_badge($t)) !== ''): ?><br><?= $hb ?><?php endif; ?>
                        <?php if ($t['last_message']): ?><br><small class="text-muted"><?= clip_text(td((string) $t['last_message'])) ?></small><?php endif; ?>
                    </td>
                    <td class="text-right">
                        <?php if (user_has('manage_inventory')): ?>
                            <form method="post" class="d-inline scan-now-form">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="scan_target">
                                <input type="hidden" name="target_id" value="<?= (int) $t['id'] ?>">
                                <?php if (!empty($t['enabled'])): ?>
                                    <button class="btn btn-xs btn-success"><i class="fas fa-sync-alt mr-1"></i><?= te('Aktualizuj') ?></button>
                                <?php endif; ?>
                            </form>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="toggle_target">
                                <input type="hidden" name="target_id" value="<?= (int) $t['id'] ?>">
                                <input type="hidden" name="enabled" value="<?= empty($t['enabled']) ? 1 : 0 ?>">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="<?= empty($t['enabled']) ? te('Włącz skanowanie tego urządzenia') : te('Wyłącz skanowanie tego urządzenia') ?>"><i class="fas <?= empty($t['enabled']) ? 'fa-play' : 'fa-pause' ?>"></i></button>
                            </form>
                            <a class="btn btn-xs btn-default" href="index.php?page=agents&edit=<?= (int) $t['id'] ?>" data-toggle="tooltip" title="<?= te('Edytuj') ?>"><i class="fas fa-edit"></i></a>
                        <?php endif; ?>
                        <a class="btn btn-xs btn-default" href="index.php?page=agents&log=<?= (int) $t['id'] ?>#scan-log" data-toggle="tooltip" title="<?= te('Log ostatniego skanu') ?>"><i class="fas fa-file-alt"></i></a>
                        <?php if (user_has('manage_inventory')): ?>
                            <form method="post" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć urządzenie z listy skanowania? Dane w ewidencji zostaną.') ?>)">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="delete_target">
                                <input type="hidden" name="target_id" value="<?= (int) $t['id'] ?>">
                                <button class="btn btn-xs btn-danger"><i class="fas fa-trash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$targets): ?><tr><td colspan="9" class="text-muted"><?= te('Brak urządzeń. Dodaj pierwsze przyciskiem „Dodaj urządzenie”.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php if ($logRun): ?>
<div class="card" id="scan-log">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-file-alt mr-1"></i><?= te('Log skanu:') ?> <?= e($logRun['target_name']) ?> (<?= e($logRun['started_at']) ?>)</h3>
        <div class="card-tools"><a class="btn btn-tool" href="index.php?page=agents"><i class="fas fa-times"></i></a></div>
    </div>
    <div class="card-body">
        <p class="mb-2"><?= badge($statusBadge[$logRun['status']][1] ?? $logRun['status'], $statusBadge[$logRun['status']][0] ?? 'secondary') ?> <?= e(td($logRun['message'])) ?></p>
        <pre class="code-box mb-0" style="max-height: 420px; overflow: auto"><?= e((string) $logRun['log_text']) ?></pre>
    </div>
</div>
<?php endif; ?>

<div class="card" id="agent-reports">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-file-medical-alt mr-1"></i><?= te('Raporty z hostów') ?></h3></div>
    <p class="px-3 pt-3 mb-2 text-muted"><?= te('Wynik, nie ustawienia: który host przysłał dane i kiedy – ze skanu z listy powyżej albo od agenta uruchomionego na hoście. Routery i przełączniki nie mają tu wpisu.') ?></p>
    <div class="card-body p-0 table-responsive">
        <table class="table table-hover sysmon-data-table" data-view="agent-reports" data-title="<?= te('Agenty') ?>">
            <thead><tr><th><?= te('Host') ?></th><th>IP</th><th><?= te('Powiązanie') ?></th><th>OS</th><th>RAM</th><th><?= te('Usługi') ?></th><th><?= te('Pakiety') ?></th><th><?= te('Ostatnio') ?></th><th><?= te('Źródło') ?></th><th title="<?= te('Najmniejszy odstęp między raportami agenta z crona – puste: wartość domyślna z Ustawień') ?>"><?= te('Raport co') ?></th><th title="<?= te('Stały identyfikator agenta – po nim panel rozpoznaje host i blokuje usuniętych agentów') ?>"><?= te('ID agenta') ?></th><th class="text-right" data-col="actions"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach ($agents as $agent): ?>
                <tr>
                    <td><?= e($agent['hostname']) ?></td>
                    <td><?= e($agent['ip_address']) ?></td>
                    <td><?= e($agent['vm_name'] ?: $agent['physical_hostname']) ?></td>
                    <td><?= e(trim($agent['os_name'] . ' ' . $agent['os_version'])) ?></td>
                    <td><?= $agent['ram_mb'] ? round((int) $agent['ram_mb'] / 1024, 1) . ' GB' : '' ?></td>
                    <td><?= $agent['services_summary'] ? substr_count((string) $agent['services_summary'], "\n") + 1 : 0 ?></td>
                    <td><?= $agent['packages_summary'] ? substr_count((string) $agent['packages_summary'], "\n") + 1 : 0 ?></td>
                    <td><?= e($agent['last_seen_at']) ?></td>
                    <td><?= $agent['scan_target_id'] ? te('skan z portalu') : te('agent na hoście') ?><?= !empty($agent['security_at']) ? ' <span class="badge badge-success" title="' . e((string) $agent['security_at']) . '"><i class="fas fa-shield-alt"></i> ' . te('bezpieczeństwo') . '</span>' : '' ?></td>
                    <td class="text-nowrap">
                        <?php if (!$agent['scan_target_id'] && user_has('manage_inventory')): ?>
                            <form method="post" action="index.php?page=agents" class="form-inline flex-nowrap">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="agent_interval">
                                <input type="hidden" name="agent_id" value="<?= (int) $agent['id'] ?>">
                                <input type="number" class="form-control form-control-sm" style="width:90px" name="report_interval_minutes" min="0" max="<?= INTERVAL_MAX_MINUTES ?>" value="<?= e((string) ($agent['report_interval_minutes'] ?? '')) ?>" placeholder="<?= e((string) agent_default_report_interval()) ?>" aria-label="<?= te('Raport co (min)') ?>">
                                <span class="small text-muted ml-1">min</span>
                                <button class="btn btn-xs btn-outline-primary ml-1" title="<?= te('Zapisz') ?>"><i class="fas fa-check"></i></button>
                            </form>
                        <?php elseif ($agent['scan_target_id']): ?>
                            <span class="text-muted small" title="<?= te('Skan z portalu – rytm ustawia portal') ?>">–</span>
                        <?php endif; ?>
                    </td>
                    <td><?= !empty($agent['agent_uid']) ? '<code title="' . e((string) $agent['agent_uid']) . '">' . e(agent_uid_short($agent['agent_uid'])) . '</code>' : '<span class="text-muted small" title="' . te('Starsza wersja agenta albo skan bez identyfikatora – rozpoznawany po nazwie hosta') . '">' . te('brak') . '</span>' ?></td>
                    <td class="text-right">
                        <?php if (user_has('manage_inventory')): ?>
                            <form method="post" action="index.php?page=agents" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć raport agenta „{hostname}”? Dane z tego agenta będą odtąd odrzucane (blokada). Jeśli raport pochodzi ze skanu z panelu, skanowanie tego urządzenia zostanie wyłączone.', ['hostname' => $agent['hostname']]) ?>)">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="delete_agent">
                                <input type="hidden" name="agent_id" value="<?= (int) $agent['id'] ?>">
                                <button type="submit" class="btn btn-xs btn-danger" title="<?= te('Usuń i zablokuj agenta') ?>" aria-label="<?= te('Usuń i zablokuj agenta') ?>"><i class="fas fa-trash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$agents): ?><tr><td colspan="12" class="text-muted"><?= te('Brak agentów.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php $blockedAgents = agent_blocked_list(db()); ?>
<?php if ($blockedAgents): ?>
<div class="card card-outline card-secondary" id="agent-blocked">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-ban mr-1"></i><?= te('Zablokowane agenty') ?> (<?= count($blockedAgents) ?>)</h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0">
            <thead><tr><th><?= te('Host') ?></th><th>IP</th><th><?= te('ID agenta') ?></th><th><?= te('Powód') ?></th><th><?= te('Zablokowany') ?></th><th><?= te('Odrzucone próby') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach ($blockedAgents as $blocked): ?>
                <tr>
                    <td><?= e((string) $blocked['hostname']) ?></td>
                    <td><?= e((string) $blocked['ip_address']) ?></td>
                    <td><?= $blocked['agent_uid'] ? '<code title="' . e((string) $blocked['agent_uid']) . '">' . e(agent_uid_short($blocked['agent_uid'])) . '</code>' : '<span class="text-muted small">' . te('po nazwie hosta') . '</span>' ?></td>
                    <td><?= e(td((string) $blocked['reason'])) ?><?= $blocked['blocked_by'] ? ' <span class="text-muted small">(' . e((string) $blocked['blocked_by']) . ')</span>' : '' ?></td>
                    <td><?= e(substr((string) $blocked['blocked_at'], 0, 16)) ?></td>
                    <td><?= (int) $blocked['rejected_count'] ?><?= $blocked['last_rejected_at'] ? ' <span class="text-muted small">' . te('ostatnio') . ' ' . e(substr((string) $blocked['last_rejected_at'], 0, 16)) . '</span>' : '' ?></td>
                    <td class="text-right">
                        <?php if (user_has('manage_inventory')): ?>
                            <form method="post" action="index.php?page=agents" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="unblock_agent">
                                <input type="hidden" name="block_id" value="<?= (int) $blocked['id'] ?>">
                                <button type="submit" class="btn btn-xs btn-default"><i class="fas fa-unlock mr-1"></i><?= te('Odblokuj') ?></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <div class="card-footer text-muted small"><?= te('Dane z tych agentów są odrzucane. Blokadę zdejmuje „Odblokuj”, ręczne „Aktualizuj” przy urządzeniu albo ponowne dodanie urządzenia do skanowania – wtedy stary wpis jest nadpisywany.') ?></div>
</div>
<?php endif; ?>
<div class="card" id="probes">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-broadcast-tower mr-1"></i><?= te('Sondy (skan sieci, których portal nie widzi)') ?></h3>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover text-nowrap mb-0">
            <thead><tr><th><?= te('Sonda') ?></th><th><?= te('Stan') ?></th><th><?= te('Urządzeń') ?></th><th><?= te('Maszyna') ?></th><th><?= te('Ostatnie połączenie') ?></th><th><?= te('Token') ?></th><th><?= te('Uwagi') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach ($probes as $probe): ?>
                <?php [$probeStateText, $probeStateClass] = probe_state($probe); ?>
                <tr>
                    <td><strong><?= e($probe['name']) ?></strong></td>
                    <td><span class="badge badge-<?= e($probeStateClass) ?> font-weight-normal"><?= e($probeStateText) ?></span></td>
                    <td><?= (int) $probe['target_count'] ?></td>
                    <td class="text-muted small"><?= e(trim((string) $probe['hostname'] . ($probe['version'] ? ' · ' . t('wersja') . ' ' . $probe['version'] : ''))) ?></td>
                    <td class="text-muted small"><?= $probe['last_seen_at'] ? e(substr((string) $probe['last_seen_at'], 0, 16)) . ' · ' . e((string) $probe['last_ip']) : te('nigdy') ?></td>
                    <td><?= $probe['token_prefix'] && $probe['token_revoked_at'] === null ? '<code>' . e($probe['token_prefix']) . '…</code>' : '<span class="text-danger">' . te('brak ważnego tokenu') . '</span>' ?></td>
                    <td class="text-muted small text-wrap"><?= e((string) $probe['notes']) ?></td>
                    <td class="text-right">
                        <?php if (user_is_admin_role()): ?>
                            <form method="post" class="d-inline" onsubmit="return confirm(<?= tj('Wydać nowy token sondzie „{name}”? Dotychczasowy przestanie działać – sonda będzie odrzucana, dopóki nie dostanie nowego.', ['name' => $probe['name']]) ?>)">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="probe_rotate"><input type="hidden" name="probe_id" value="<?= (int) $probe['id'] ?>">
                                <button class="btn btn-xs btn-default"><i class="fas fa-sync mr-1"></i><?= te('Nowy token') ?></button>
                            </form>
                            <form method="post" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć sondę „{name}”? Jej token zostanie odwołany, a urządzenia, które skanuje ({n}), wyłączone.', ['name' => $probe['name'], 'n' => (int) $probe['target_count']]) ?>)">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="probe_delete"><input type="hidden" name="probe_id" value="<?= (int) $probe['id'] ?>">
                                <button class="btn btn-xs btn-danger"><i class="fas fa-trash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$probes): ?><tr><td colspan="8" class="text-muted"><?= te('Brak sond – wszystkie urządzenia skanuje portal. Sonda przydaje się, gdy urządzenia są w sieci, do której serwer nie ma dostępu, a jest tam maszyna widząca obie sieci.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php if (user_is_admin_role()): ?>
        <div class="card-footer">
            <form method="post" class="form-row align-items-end">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="probe_create">
                <div class="col-md-4 form-group mb-2"><label for="probe-name" class="small mb-1"><?= te('Nowa sonda – nazwa') ?></label><input class="form-control form-control-sm" id="probe-name" name="name" maxlength="100" required placeholder="<?= te('np. Biuro Kraków, LAB') ?>"></div>
                <div class="col-md-5 form-group mb-2"><label for="probe-notes" class="small mb-1"><?= te('Uwagi (opcjonalnie)') ?></label><input class="form-control form-control-sm" id="probe-notes" name="notes" maxlength="255" placeholder="<?= te('gdzie stoi, jakie sieci widzi') ?>"></div>
                <div class="col-md-3 form-group mb-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-plus mr-1"></i><?= te('Dodaj sondę i pokaż token') ?></button></div>
            </form>
            <details class="small text-muted">
                <summary><?= te('Jak uruchomić sondę') ?></summary>
                <ol class="pl-3 mb-1 mt-2">
                    <li><?= th('Na maszynie widzącej obie sieci (Linux z Dockerem) skopiuj katalog projektu i wpisz w <code>docker-compose.probe.yml</code> adres portalu oraz token sondy.') ?></li>
                    <li><?= th('Uruchom: <code>docker compose -f docker-compose.probe.yml up -d --build</code>. Bez Dockera: <code>SYSMON_URL=… SYSMON_PROBE_TOKEN=… php app/cli/probe.php</code> (potrzebne: PHP z curl, <code>ssh</code>, <code>sshpass</code>).') ?></li>
                    <li><?= te('Przy urządzeniach z tamtej sieci wybierz w formularzu „Kto skanuje: Sonda …”. „Aktualizuj” i skan co 15 minut działają jak zwykle – wykonuje je sonda.') ?></li>
                </ol>
                <?= te('Sonda łączy się tylko wychodząco z portalem (HTTPS); portal nie musi widzieć tamtej sieci. Hasła do urządzeń sonda dostaje z portalu przy każdym zleceniu, chyba że zaznaczysz „Hasło trzymane tylko na sondzie”.') ?>

            </details>
        </div>
    <?php endif; ?>
</div>

<div class="row">
<div class="col-lg-6"><div class="card" id="agent-linux">
    <div class="card-header"><h3 class="card-title"><?= te('Agent Linux') ?></h3></div>
    <div class="card-body">
        <p class="text-muted"><?= te('Agent generuje plik XML, zapisuje go lokalnie i próbuje wysłać do portalu po HTTPS z ignorowaniem certyfikatu.') ?></p>
        <pre class="code-box">SYS_MON_URL="<?= e($endpoint) ?>" SYS_MON_TOKEN="<?= e($token) ?>" bash agent/sysmon-agent.sh</pre>
        <p class="text-muted small"><?= api_agent_token_required() ? th('Portal przyjmuje dane tylko z ważnym tokenem: utwórz token z zakresem <code>ingest</code> w „') . '<a href="index.php?page=api">' . te('API i tokeny') . '</a>' . th('” i wstaw go w miejsce <code>WKLEJ_TOKEN_API</code>.') : '<span class="text-danger">' . te('Wysyłka bez tokenu jest teraz dozwolona') . '</span> – ' . te('włącz wymaganie tokenu w „') . '<a href="index.php?page=api">' . te('API i tokeny') . '</a>”.' ?></p>
        <a class="btn btn-sm btn-default" href="index.php?page=entity&type=agent_hosts"><i class="fas fa-list mr-1"></i><?= te('CRUD agentów') ?></a>
        <a class="btn btn-sm btn-default" href="index.php?page=entity&type=discovered_ports"><i class="fas fa-door-open mr-1"></i><?= te('Porty') ?></a>
        <?php if (user_has('manage_inventory')): ?>
            <hr>
            <p class="text-muted mb-0"><?= te('Przy ręcznym uruchomieniu agent może sam dopisać się do crona lokalnej maszyny. Wynik skanu nadpisuje zawsze ten sam plik XML.') ?></p>
        <?php endif; ?>
    </div>
</div></div>
<?php if (user_has('manage_inventory')): ?>
<div class="col-lg-6"><div class="card" id="agent-windows">
    <div class="card-header"><h3 class="card-title"><?= te('Agent Windows') ?></h3></div>
    <div class="card-body">
        <p class="text-muted"><?= te('Skrypt PowerShell zbiera te same dane co skan Windows przez SSH i sam wysyła raport do portalu. Przydaje się, gdy portal nie może połączyć się z hostem, a host widzi portal.') ?></p>
        <p class="mb-1"><a class="btn btn-sm btn-default" href="agent.php?download=windows"><i class="fas fa-download mr-1"></i><?= te('Pobierz sysmon-agent.ps1') ?></a></p>
        <p class="mb-1 small text-muted"><?= te('Jednorazowe uruchomienie:') ?></p>
        <pre class="code-box">powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "<?= e($endpoint) ?>" -Token "<?= e($token) ?>"</pre>
        <p class="mb-1 small text-muted"><?= te('Instalacja z zadaniem w Harmonogramie zadań (co 12 godzin, jako SYSTEM) – w PowerShellu uruchomionym jako administrator:') ?></p>
        <pre class="code-box">powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "<?= e($endpoint) ?>" -Token "<?= e($token) ?>" -Install</pre>
        <p class="text-muted small mb-0"><?= th('Token: zakres <code>ingest</code> z') ?> <?= te('„') ?><a href="index.php?page=api"><?= te('Ustawienia → API → Tokeny i dziennik') ?></a><?= te('”') ?>. <?= th('Po instalacji adres i token leżą w <code>%ProgramData%\\SysMon\\agent.config.json</code> (dostęp tylko SYSTEM i administratorzy). Portal z certyfikatem samopodpisanym: dopisz <code>-SkipCertificateCheck</code>. Odinstalowanie: <code>-Uninstall</code>. Więcej:') ?> <a href="index.php?page=help&amp;topic=agent#agent-windows"><?= te('Pomoc → Agent na hoście') ?></a>.</p>
    </div>
</div></div>
<div class="col-lg-6"><div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Import pliku agenta') ?></h3></div>
    <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="action" value="import">
        <div class="card-body">
            <div class="form-group">
                <label><?= te('Plik XML/JSON') ?></label>
                <input class="form-control" type="file" name="agent_file" accept=".xml,.json,.txt">
            </div>
            <div class="form-group">
                <label><?= te('Albo wklej zawartość') ?></label>
                <textarea class="form-control" name="agent_text" rows="8" placeholder="<?= te('Wklej XML wygenerowany przez sysmon-agent.sh') ?>"></textarea>
            </div>
        </div>
        <div class="card-footer">
            <button class="btn btn-primary"><i class="fas fa-file-import mr-1"></i><?= te('Importuj') ?></button>
        </div>
    </form>
</div></div>
<?php endif; ?>
</div>

<?php
render_layout(t('Agenty skanujące'), ob_get_clean(), 'agent_hosts');

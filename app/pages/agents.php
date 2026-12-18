<?php

if (!current_user()) {
    redirect('index.php?page=login');
}
if (permission_block_restricted('Agenty skanujące', 'agent_hosts')) {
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
    echo json_encode(['targets' => scan_queue_state(), 'scheduler' => scan_scheduler_alive()]);
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? 'import');
    if (!user_has('manage_inventory')) {
        agents_flash('warning', 'Do zmiany agentów i uruchamiania skanów potrzebne jest uprawnienie „Zarządza skanami”.');
        redirect('index.php?page=agents');
    }
    if ($action !== 'import' && !hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        agents_flash('danger', 'Formularz wygasł - odśwież stronę i spróbuj ponownie.');
        redirect('index.php?page=agents');
    }

    try {
        if (in_array($action, ['probe_create', 'probe_rotate', 'probe_delete'], true)) {
            // Token sondy pozwala pobierać dane logowania do urządzeń - sondami zarządza tylko administrator.
            if (!user_is_admin_role()) {
                agents_flash('warning', 'Sondami zarządza administrator.');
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
                agents_flash('warning', 'Sonda usunięta, jej token odwołany.' . ($left ? ' Urządzenia, które skanowała (' . $left . '), zostały wyłączone – przypisz im inną sondę albo włącz skan z portalu.' : ''));
            }
            redirect('index.php?page=agents#probes');
        }

        if ($action === 'toggle_target') {
            $id = (int) ($_POST['target_id'] ?? 0);
            $on = !empty($_POST['enabled']);
            // Wyłączenie zdejmuje też zlecony skan w kolejce, żeby nie wykonał się mimo wyłączenia.
            db()->prepare('UPDATE scan_targets SET enabled = ?' . ($on ? '' : ', scan_requested_at = NULL') . ' WHERE id = ?')->execute([$on ? 1 : 0, $id]);
            agents_flash('success', $on
                ? 'Urządzenie włączone – wróci do skanów według harmonogramu.'
                : 'Urządzenie wyłączone – harmonogram i sondy go pomijają. Przycisk „Aktualizuj” jest ukryty, dopóki go nie włączysz.');
            redirect('index.php?page=agents#scan-targets');
        }

        if ($action === 'save_target') {
            $id = agents_save_target($_POST, $types);
            // Nieaktywne urządzenie nie dostaje skanu od ręki po zapisie.
            $scanNow = !empty($_POST['scan_now']) && !empty(scan_target_load($id)['enabled']);
            if ($scanNow && !empty($_POST['probe_id']) && scan_queue_request($id)) {
                agents_flash('success', 'Zapisano urządzenie. Skan wykona sonda przy najbliższym połączeniu z portalem – wynik pojawi się sam w kolumnie „Status”.');
            } elseif ($scanNow && scan_scheduler_alive() && scan_queue_request($id)) {
                agents_flash('success', 'Zapisano urządzenie. Skan uruchomi się w tle w ciągu kilku sekund – wynik pojawi się sam w kolumnie „Status”.');
            } elseif ($scanNow) {
                // Harmonogram nie działa - skan od ręki, jak dawniej (strona poczeka na wynik).
                $result = scan_run_target($id);
                agents_flash($result['status'] === 'error' ? 'danger' : ($result['status'] === 'warning' ? 'warning' : 'success'), 'Zapisano urządzenie i uruchomiono skan: ' . $result['message']);
            } else {
                agents_flash('success', 'Zapisano urządzenie. Kliknij „Aktualizuj”, aby je przeskanować.');
            }
            redirect('index.php?page=agents#scan-targets');
        }

        if ($action === 'scan_target') {
            $id = (int) ($_POST['target_id'] ?? 0);
            $target = scan_target_load($id);
            if ($target && empty($target['enabled'])) {
                agents_flash('warning', 'Urządzenie jest nieaktywne – najpierw je włącz, potem je przeskanujesz.');
                redirect('index.php?page=agents#scan-targets');
            }
            if (!empty($target['probe_id']) && scan_queue_request($id)) {
                agents_flash('success', 'Skan zlecony sondzie – wykona go przy najbliższym połączeniu z portalem (zwykle w ciągu minuty), a wynik pojawi się sam w kolumnie „Status”.');
                redirect('index.php?page=agents#scan-targets');
            }
            if (scan_scheduler_alive() && scan_queue_request($id)) {
                agents_flash('success', 'Skan zlecony – wykona się w tle w ciągu kilku sekund, a wynik pojawi się sam w kolumnie „Status”.');
                redirect('index.php?page=agents#scan-targets');
            }
            $result = scan_run_target($id);
            agents_flash($result['status'] === 'error' ? 'danger' : ($result['status'] === 'warning' ? 'warning' : 'success'), $result['message']);
            redirect('index.php?page=agents&log=' . $id . '#scan-log');
        }

        if ($action === 'delete_target') {
            $id = (int) ($_POST['target_id'] ?? 0);
            $removedReports = agent_cleanup_scan_target(db(), $id);
            db()->prepare('DELETE FROM scan_targets WHERE id = ?')->execute([$id]);
            agents_flash('warning', 'Usunięto urządzenie z listy skanowania razem z historią skanów' . ($removedReports ? ' i raportem agenta (' . $removedReports . ')' : '') . '. Elementy w ewidencji zostają – usuń je osobno, jeśli też mają zniknąć.');
            redirect('index.php?page=agents#scan-targets');
        }

        if ($action === 'delete_agent') {
            $notes = agent_remove(db(), (int) ($_POST['agent_id'] ?? 0), 'usunięto ręcznie');
            agents_flash($notes ? 'warning' : 'danger', $notes ? implode(' ', $notes) : 'Nie znaleziono takiego agenta.');
            redirect('index.php?page=agents#agent-reports');
        }
        if ($action === 'unblock_agent') {
            agent_unblock(db(), (int) ($_POST['block_id'] ?? 0));
            agents_flash('success', 'Agent odblokowany – jego następne dane zostaną przyjęte.');
            redirect('index.php?page=agents#agent-blocked');
        }

        // Import pliku XML/JSON z agenta (dotychczasowa funkcja)
        $raw = trim((string) ($_POST['agent_text'] ?? ''));
        if (!$raw && isset($_FILES['agent_file']) && is_uploaded_file($_FILES['agent_file']['tmp_name'])) {
            $raw = (string) file_get_contents($_FILES['agent_file']['tmp_name']);
        }
        $payload = normalize_agent_payload($raw);
        $result = import_agent_payload($payload);
        $message = '<div class="alert alert-success">Zaimportowano skan hosta ' . e($result['hostname']) . '. Porty: ' . (int) $result['ports'] . ', sieci VM: ' . (int) ($result['network_links'] ?? 0) . ', partycje: ' . (int) ($result['partitions'] ?? 0) . ', usługi: ' . (int) ($result['services'] ?? 0) . ', pakiety: ' . (int) ($result['packages'] ?? 0) . ', konta lokalne: ' . (int) ($result['local_users'] ?? 0) . ', VLANy: ' . (int) ($result['vlans'] ?? 0) . '.</div>';
    } catch (Throwable $e) {
        if (in_array($action, ['delete_agent', 'unblock_agent'], true)) {
            agents_flash('danger', $e->getMessage());
            redirect('index.php?page=agents#agent-reports');
        }
        if (in_array($action, ['probe_create', 'probe_rotate', 'probe_delete'], true)) {
            agents_flash('danger', $e->getMessage());
            redirect('index.php?page=agents#probes');
        }
        if (in_array($action, ['save_target', 'scan_target', 'delete_target'], true)) {
            agents_flash('danger', $e->getMessage());
            $_SESSION['agents_form'] = $action === 'save_target' ? array_diff_key($_POST, ['password' => 1, 'csrf' => 1]) : null;
            redirect('index.php?page=agents' . ($action === 'save_target' && !empty($_POST['target_id']) ? '&edit=' . (int) $_POST['target_id'] : '') . '#scan-form');
        }
        $message = '<div class="alert alert-danger">Import nieudany: ' . e($e->getMessage()) . '</div>';
    }
}

if (!empty($_SESSION['agents_flash'])) {
    $flash = $_SESSION['agents_flash'];
    unset($_SESSION['agents_flash']);
    $message .= '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>';
}

$probes = probe_all();
$probeNames = array_column($probes, 'name', 'id');
$newProbeToken = $_SESSION['agents_probe_token'] ?? null;
unset($_SESSION['agents_probe_token']);
$targets = db()->query('SELECT * FROM scan_targets ORDER BY name')->fetchAll();
$targets = array_values(array_filter($targets, 'scope_filter_target'));     // filtr globalny z górnego paska

$editTarget = null;
if (isset($_GET['edit'])) {
    $editTarget = scan_target_load((int) $_GET['edit']);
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
    'never' => ['secondary', 'nie skanowano'],
    'running' => ['info', 'w toku'],
    'ok' => ['success', 'OK'],
    'warning' => ['warning', 'OK z uwagami'],
    'error' => ['danger', 'błąd'],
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

ob_start();
?>
<?= $message ?>

<?php
$scheduler = json_decode((string) @file_get_contents(dirname(__DIR__) . '/storage/scheduler.json'), true) ?: null;
$schedulerFresh = $scheduler && !empty($scheduler['interval_seconds']) && (time() - strtotime((string) $scheduler['last_run'])) < 2 * (int) $scheduler['interval_seconds'] + 120;
?>
<?php if ($newProbeToken): ?>
    <div class="alert alert-success" id="probe-token">
        <h5><i class="fas fa-key mr-1"></i>Token sondy „<?= e($probeNames[$newProbeToken['id']] ?? '') ?>” – skopiuj go teraz</h5>
        <p class="mb-2">Widać go tylko ten jeden raz. Wpisz go do zmiennej <code>SYSMON_PROBE_TOKEN</code> na maszynie sondy (plik <code>docker-compose.probe.yml</code>).</p>
        <pre class="code-box mb-0 api-new-token"><?= e($newProbeToken['token']) ?></pre>
    </div>
<?php endif; ?>
<div class="card" id="probes">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-broadcast-tower mr-1"></i>Sondy (skan sieci, których portal nie widzi)</h3>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover text-nowrap mb-0">
            <thead><tr><th>Sonda</th><th>Stan</th><th>Urządzeń</th><th>Maszyna</th><th>Ostatnie połączenie</th><th>Token</th><th>Uwagi</th><th class="text-right">Akcje</th></tr></thead>
            <tbody>
            <?php foreach ($probes as $probe): ?>
                <?php [$probeStateText, $probeStateClass] = probe_state($probe); ?>
                <tr>
                    <td><strong><?= e($probe['name']) ?></strong></td>
                    <td><span class="badge badge-<?= e($probeStateClass) ?> font-weight-normal"><?= e($probeStateText) ?></span></td>
                    <td><?= (int) $probe['target_count'] ?></td>
                    <td class="text-muted small"><?= e(trim((string) $probe['hostname'] . ($probe['version'] ? ' · wersja ' . $probe['version'] : ''))) ?></td>
                    <td class="text-muted small"><?= $probe['last_seen_at'] ? e(substr((string) $probe['last_seen_at'], 0, 16)) . ' · ' . e((string) $probe['last_ip']) : 'nigdy' ?></td>
                    <td><?= $probe['token_prefix'] && $probe['token_revoked_at'] === null ? '<code>' . e($probe['token_prefix']) . '…</code>' : '<span class="text-danger">brak ważnego tokenu</span>' ?></td>
                    <td class="text-muted small text-wrap"><?= e((string) $probe['notes']) ?></td>
                    <td class="text-right">
                        <?php if (user_is_admin_role()): ?>
                            <form method="post" class="d-inline" onsubmit="return confirm('Wydać nowy token sondzie „<?= e($probe['name']) ?>”? Dotychczasowy przestanie działać – sonda będzie odrzucana, dopóki nie dostanie nowego.')">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="probe_rotate"><input type="hidden" name="probe_id" value="<?= (int) $probe['id'] ?>">
                                <button class="btn btn-xs btn-default"><i class="fas fa-sync mr-1"></i>Nowy token</button>
                            </form>
                            <form method="post" class="d-inline" onsubmit="return confirm('Usunąć sondę „<?= e($probe['name']) ?>”? Jej token zostanie odwołany, a urządzenia, które skanuje (<?= (int) $probe['target_count'] ?>), wyłączone.')">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="probe_delete"><input type="hidden" name="probe_id" value="<?= (int) $probe['id'] ?>">
                                <button class="btn btn-xs btn-danger"><i class="fas fa-trash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$probes): ?><tr><td colspan="8" class="text-muted">Brak sond – wszystkie urządzenia skanuje portal. Sonda przydaje się, gdy urządzenia są w sieci, do której serwer nie ma dostępu, a jest tam maszyna widząca obie sieci.</td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php if (user_is_admin_role()): ?>
        <div class="card-footer">
            <form method="post" class="form-row align-items-end">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="probe_create">
                <div class="col-md-4 form-group mb-2"><label for="probe-name" class="small mb-1">Nowa sonda – nazwa</label><input class="form-control form-control-sm" id="probe-name" name="name" maxlength="100" required placeholder="np. Biuro Kraków, LAB"></div>
                <div class="col-md-5 form-group mb-2"><label for="probe-notes" class="small mb-1">Uwagi (opcjonalnie)</label><input class="form-control form-control-sm" id="probe-notes" name="notes" maxlength="255" placeholder="gdzie stoi, jakie sieci widzi"></div>
                <div class="col-md-3 form-group mb-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-plus mr-1"></i>Dodaj sondę i pokaż token</button></div>
            </form>
            <details class="small text-muted">
                <summary>Jak uruchomić sondę</summary>
                <ol class="pl-3 mb-1 mt-2">
                    <li>Na maszynie widzącej obie sieci (Linux z Dockerem) skopiuj katalog projektu i wpisz w <code>docker-compose.probe.yml</code> adres portalu oraz token sondy.</li>
                    <li>Uruchom: <code>docker compose -f docker-compose.probe.yml up -d --build</code>. Bez Dockera: <code>SYSMON_URL=… SYSMON_PROBE_TOKEN=… php app/cli/probe.php</code> (potrzebne: PHP z curl, <code>ssh</code>, <code>sshpass</code>).</li>
                    <li>Przy urządzeniach z tamtej sieci wybierz w formularzu „Kto skanuje: Sonda …”. „Aktualizuj” i skan co 15 minut działają jak zwykle – wykonuje je sonda.</li>
                </ol>
                Sonda łączy się tylko wychodząco z portalem (HTTPS); portal nie musi widzieć tamtej sieci. Hasła do urządzeń sonda dostaje z portalu przy każdym zleceniu, chyba że zaznaczysz „Hasło trzymane tylko na sondzie”.
            </details>
        </div>
    <?php endif; ?>
</div>

<div class="card" id="scan-targets">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-satellite-dish mr-1"></i>Urządzenia skanowane zdalnie (SSH / API)</h3>
        <span class="ml-3 small text-muted">
            <?php if ($schedulerFresh): ?>
                <span class="badge badge-success"><i class="fas fa-clock mr-1"></i>skan automatyczny co <?= (int) round($scheduler['interval_seconds'] / 60) ?> min</span>
                ostatnio <?= e($scheduler['last_run']) ?> (<?= (int) $scheduler['targets'] ?> urządz.<?= $scheduler['failed'] ? ', błędy: ' . (int) $scheduler['failed'] : '' ?>)
            <?php elseif ($scheduler): ?>
                <span class="badge badge-warning"><i class="fas fa-exclamation-triangle mr-1"></i>skan automatyczny nie działa</span> ostatni przebieg <?= e($scheduler['last_run']) ?> - sprawdź kontener <code>sysmon_scheduler</code>
            <?php else: ?>
                <span class="badge badge-light border"><i class="fas fa-clock mr-1"></i>skan automatyczny: czeka na pierwszy przebieg</span>
            <?php endif; ?>
        </span>
        <?php if (user_has('manage_inventory')): ?>
            <div class="card-tools">
                <a class="btn btn-sm btn-primary" href="index.php?page=agents#scan-form"><i class="fas fa-plus mr-1"></i>Dodaj urządzenie</a>
            </div>
        <?php endif; ?>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover text-nowrap mb-0 sysmon-data-table" data-view="scan-targets" data-title="Urządzenia skanowane zdalnie">
            <thead><tr><th>Nazwa</th><th>Typ</th><th>Adres</th><th>Połączenie</th><th>Login</th><th>Powiązanie</th><th>Ostatni skan</th><th>Status <small class="text-muted font-weight-normal">· skany z 24 h</small></th><th class="text-right">Akcje</th></tr></thead>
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
                    <td><strong><?= e($t['name']) ?></strong><?php if (!empty($t['probe_id'])): ?> <span class="badge badge-light border font-weight-normal" title="Skanuje sonda – portal nie łączy się z tym urządzeniem<?= !empty($t['secret_on_probe']) ? '; hasło trzymane tylko na sondzie' : '' ?>"><i class="fas fa-broadcast-tower mr-1"></i>sonda: <?= e($probeNames[$t['probe_id']] ?? 'usunięta') ?></span><?php endif; ?><?= render_scan_assign_summary($t) ?></td>
                    <td><i class="<?= e($type['icon']) ?> mr-1 text-muted"></i><?= e($type['label']) ?></td>
                    <td><code><?= e($t['host']) ?>:<?= (int) $t['port'] ?></code></td>
                    <td>
                        <?= badge(strtoupper($t['connection_type']), $t['connection_type'] === 'api' ? 'info' : 'dark') ?>
                        <?php if (!empty($t['discover_enabled'])): ?>
                            <a class="badge badge-light border font-weight-normal" href="index.php?page=discovery&source=<?= (int) $t['id'] ?>" data-toggle="tooltip" title="<?= e('Skanuje otoczenie' . (!empty($t['discover_summary']) ? ' - ' . $t['discover_summary'] : ' (po najbliższym skanie)')) ?>"><i class="fas fa-broadcast-tower mr-1"></i>otoczenie</a>
                        <?php endif; ?>
                    </td>
                    <td><?= e($t['username']) ?></td>
                    <td>
                        <?php if ($linked): ?>
                            <a href="<?= e($linked['url']) ?>"><i class="<?= e($linked['icon']) ?> mr-1"></i><?= e($linked['label']) ?></a>
                        <?php else: ?><span class="text-muted">-</span><?php endif; ?>
                    </td>
                    <td>
                        <?= e($t['last_scan_at'] ?? '') ?>
                        <?php if ($t['last_duration_ms']): ?><br><small class="text-muted"><?= round((int) $t['last_duration_ms'] / 1000, 1) ?> s</small><?php endif; ?>
                    </td>
                    <td class="text-wrap" style="max-width: 360px">
                        <?php if (empty($t['enabled'])): ?>
                            <span class="badge badge-secondary"><i class="fas fa-ban mr-1"></i>Nieaktywny</span>
                        <?php elseif (!empty($t['scan_requested_at'])): ?>
                            <span class="badge badge-info js-scan-pending"><i class="fas fa-hourglass-half mr-1"></i>w kolejce</span>
                        <?php elseif ($t['last_status'] === 'running'): ?>
                            <span class="badge badge-info js-scan-pending"><i class="fas fa-spinner fa-spin mr-1"></i>skanuje…</span>
                        <?php else: ?>
                            <?= badge($badgeText, $badgeClass) ?>
                        <?php endif; ?>
                        <span class="ml-1 align-middle"><?= render_availability_strip('scan_targets', (int) $t['id'], 96, 12) ?></span>
                        <?php if ($t['last_message']): ?><br><small class="text-muted"><?= e(mb_strimwidth((string) $t['last_message'], 0, 220, '…')) ?></small><?php endif; ?>
                    </td>
                    <td class="text-right">
                        <?php if (user_has('manage_inventory')): ?>
                            <form method="post" class="d-inline scan-now-form">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="scan_target">
                                <input type="hidden" name="target_id" value="<?= (int) $t['id'] ?>">
                                <?php if (!empty($t['enabled'])): ?>
                                    <button class="btn btn-xs btn-success"><i class="fas fa-sync-alt mr-1"></i>Aktualizuj</button>
                                <?php endif; ?>
                            </form>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="toggle_target">
                                <input type="hidden" name="target_id" value="<?= (int) $t['id'] ?>">
                                <input type="hidden" name="enabled" value="<?= empty($t['enabled']) ? 1 : 0 ?>">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="<?= empty($t['enabled']) ? 'Włącz skanowanie tego urządzenia' : 'Wyłącz skanowanie tego urządzenia' ?>"><i class="fas <?= empty($t['enabled']) ? 'fa-play' : 'fa-pause' ?>"></i></button>
                            </form>
                            <a class="btn btn-xs btn-default" href="index.php?page=agents&edit=<?= (int) $t['id'] ?>#scan-form" data-toggle="tooltip" title="Edytuj"><i class="fas fa-edit"></i></a>
                        <?php endif; ?>
                        <a class="btn btn-xs btn-default" href="index.php?page=agents&log=<?= (int) $t['id'] ?>#scan-log" data-toggle="tooltip" title="Log ostatniego skanu"><i class="fas fa-file-alt"></i></a>
                        <?php if (user_has('manage_inventory')): ?>
                            <form method="post" class="d-inline" onsubmit="return confirm('Usunąć urządzenie z listy skanowania? Dane w ewidencji zostaną.')">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="delete_target">
                                <input type="hidden" name="target_id" value="<?= (int) $t['id'] ?>">
                                <button class="btn btn-xs btn-danger"><i class="fas fa-trash"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$targets): ?><tr><td colspan="9" class="text-muted">Brak urządzeń. Dodaj pierwsze w formularzu poniżej.</td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php if ($logRun): ?>
<div class="card" id="scan-log">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-file-alt mr-1"></i>Log skanu: <?= e($logRun['target_name']) ?> (<?= e($logRun['started_at']) ?>)</h3>
        <div class="card-tools"><a class="btn btn-tool" href="index.php?page=agents"><i class="fas fa-times"></i></a></div>
    </div>
    <div class="card-body">
        <p class="mb-2"><?= badge($statusBadge[$logRun['status']][1] ?? $logRun['status'], $statusBadge[$logRun['status']][0] ?? 'secondary') ?> <?= e($logRun['message']) ?></p>
        <pre class="code-box mb-0" style="max-height: 420px; overflow: auto"><?= e((string) $logRun['log_text']) ?></pre>
    </div>
</div>
<?php endif; ?>

<div class="row">
    <?php if (user_has('manage_inventory')): ?>
    <div class="col-lg-5">
        <div class="card card-primary card-outline" id="scan-form">
            <div class="card-header">
                <h3 class="card-title"><?= $editTarget ? 'Edycja: ' . e($editTarget['name']) : 'Dodaj urządzenie do skanowania' ?></h3>
            </div>
            <form method="post" autocomplete="off">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="save_target">
                <input type="hidden" name="target_id" value="<?= (int) ($form['target_id'] ?? ($form['id'] ?? 0)) ?>">
                <div class="card-body">
                    <div class="form-row">
                        <div class="form-group col-md-6">
                            <label>Urządzenie</label>
                            <select class="form-control" name="device_type" id="scan-device-type">
                                <?php foreach ($types as $key => $type): ?>
                                    <option value="<?= e($key) ?>" <?= $formType === $key ? 'selected' : '' ?>><?= e($type['label']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="form-group col-md-6">
                            <label>Typ połączenia</label>
                            <select class="form-control" name="connection_type" id="scan-connection-type" data-selected="<?= e($formConnection) ?>">
                                <option value="ssh">SSH</option>
                                <option value="api">API</option>
                            </select>
                        </div>
                    </div>
                    <div class="form-row">
                        <div class="form-group col-md-8">
                            <label>IP / hostname</label>
                            <input class="form-control" name="host" required value="<?= e($form['host'] ?? '') ?>" placeholder="10.0.0.10">
                        </div>
                        <div class="form-group col-md-4">
                            <label>Port</label>
                            <input class="form-control" type="number" min="1" max="65535" name="port" id="scan-port" value="<?= e((string) ($form['port'] ?? '')) ?>">
                        </div>
                    </div>
                    <div class="form-row">
                        <div class="form-group col-md-6">
                            <label>Login</label>
                            <input class="form-control" name="username" value="<?= e($form['username'] ?? '') ?>" autocomplete="off">
                        </div>
                        <div class="form-group col-md-6">
                            <label>Hasło / token</label>
                            <input class="form-control" type="password" name="password" autocomplete="new-password" placeholder="<?= $editTarget ? 'zostaw puste = bez zmian' : '' ?>">
                        </div>
                    </div>
                    <div id="scan-snmp-fields" style="display:none">
                        <div class="form-row">
                            <div class="form-group col-md-3">
                                <label>Wersja SNMP</label>
                                <select class="form-control" name="snmp_version" id="scan-snmp-version">
                                    <?php foreach (['2c' => 'v2c (community)', '1' => 'v1 (community)', '3' => 'v3 (użytkownik)'] as $key => $label): ?>
                                        <option value="<?= e($key) ?>" <?= (string) ($form['snmp_version'] ?? '2c') === $key ? 'selected' : '' ?>><?= e($label) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group col-md-3 scan-snmp-v3">
                                <label>Uwierzytelnianie</label>
                                <select class="form-control" name="snmp_auth_proto">
                                    <option value="">brak (noAuth)</option>
                                    <?php foreach (array_keys(snmp_auth_protocols()) as $proto): ?>
                                        <option value="<?= e($proto) ?>" <?= (string) ($form['snmp_auth_proto'] ?? '') === $proto ? 'selected' : '' ?>><?= e($proto) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group col-md-3 scan-snmp-v3">
                                <label>Szyfrowanie</label>
                                <select class="form-control" name="snmp_priv_proto">
                                    <option value="">brak (noPriv)</option>
                                    <?php foreach (['DES' => 'DES', 'AES' => 'AES-128', 'AES-192' => 'AES-192', 'AES-256' => 'AES-256', 'AES-192-C' => 'AES-192 (Cisco)', 'AES-256-C' => 'AES-256 (Cisco)'] as $proto => $label): ?>
                                        <option value="<?= e($proto) ?>" <?= (string) ($form['snmp_priv_proto'] ?? '') === $proto ? 'selected' : '' ?>><?= e($label) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group col-md-3 scan-snmp-v3">
                                <label>Hasło szyfrowania</label>
                                <input class="form-control" type="password" name="snmp_priv_password" autocomplete="new-password" placeholder="<?= !empty($form['snmp_priv_enc']) ? 'zapisane – puste = bez zmian' : 'puste = takie jak hasło' ?>">
                            </div>
                        </div>
                    </div>
                    <p class="form-help mb-3" id="scan-hint"></p>
                    <?php if ($probes): ?>
                        <div class="form-group">
                            <label for="scan-probe">Kto skanuje</label>
                            <select class="form-control" name="probe_id" id="scan-probe">
                                <option value="0">Portal (urządzenie jest osiągalne z serwera)</option>
                                <?php foreach ($probes as $probe): ?>
                                    <option value="<?= (int) $probe['id'] ?>" <?= (int) ($form['probe_id'] ?? 0) === (int) $probe['id'] ? 'selected' : '' ?>>Sonda: <?= e($probe['name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                            <div class="custom-control custom-checkbox mt-2">
                                <input class="custom-control-input" type="checkbox" id="scan-secret-on-probe" name="secret_on_probe" value="1" <?= !empty($form['secret_on_probe']) ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="scan-secret-on-probe">Hasło trzymane tylko na sondzie (portal go nie zapisuje)</label>
                                <div class="form-help">Dotyczy urządzeń skanowanych przez sondę. Hasło wpisuje się wtedy w pliku haseł sondy pod nazwą albo adresem urządzenia; pole „Hasło” powyżej zostaje puste, a hasło zapisane wcześniej w portalu jest usuwane.</div>
                            </div>
                        </div>
                    <?php endif; ?>
                    <div class="form-group">
                        <label>Nazwa (opcjonalnie)</label>
                        <input class="form-control" name="name" value="<?= e($form['name'] ?? '') ?>" placeholder="np. ESXi DC Warszawa">
                    </div>
                    <div class="form-group">
                        <label>Notatki</label>
                        <textarea class="form-control" name="notes" rows="2"><?= e($form['notes'] ?? '') ?></textarea>
                    </div>
                    <?= render_scan_assign_fields($form) ?>
                    <div class="custom-control custom-checkbox mb-2">
                        <input type="hidden" name="enabled_form" value="1">
                        <input class="custom-control-input" type="checkbox" id="scan-enabled" name="enabled" value="1" <?= (!$form || !isset($form['device_type']) || !empty($form['enabled'])) ? 'checked' : '' ?>>
                        <label class="custom-control-label" for="scan-enabled">Aktywny</label>
                        <div class="form-help">Nieaktywne urządzenie nie jest skanowane według harmonogramu ani przez sondy, a przycisk „Aktualizuj” jest ukryty. Dane z ostatnich skanów zostają.</div>
                    </div>
                    <div class="custom-control custom-checkbox mb-2">
                        <input class="custom-control-input" type="checkbox" id="scan-discover" name="discover_enabled" value="1" <?= (!$form || !isset($form['device_type']) || !empty($form['discover_enabled'])) ? 'checked' : '' ?>>
                        <label class="custom-control-label" for="scan-discover">Użyj tego urządzenia do skanowania otoczenia</label>
                        <div class="form-help">Po każdym skanie urządzenie pinguje hosty, które samo widzi (ARP, DHCP), a portal sprawdza na nich typowe porty TCP (najwyżej raz na 12 h). Wyniki: <a href="index.php?page=discovery">Wykryte hosty</a>. Nie przegląda całych podsieci ani adresów publicznych.</div>
                    </div>
                    <div class="custom-control custom-checkbox" id="scan-verify-tls-wrap">
                        <input class="custom-control-input" type="checkbox" id="scan-verify-tls" name="verify_tls" value="1" <?= !empty($form['verify_tls']) ? 'checked' : '' ?>>
                        <label class="custom-control-label" for="scan-verify-tls">Weryfikuj certyfikat TLS (API)</label>
                    </div>
                    <p class="form-help mt-3 mb-0"><i class="fas fa-lock mr-1"></i>Hasło jest szyfrowane w bazie kluczem z <code>app/storage/scan_secret.key</code>.</p>
                </div>
                <div class="card-footer">
                    <button class="btn btn-primary"><i class="fas fa-save mr-1"></i>Zapisz</button>
                    <button class="btn btn-success scan-now-btn" name="scan_now" value="1"><i class="fas fa-sync-alt mr-1"></i>Zapisz i skanuj</button>
                    <?php if ($editTarget): ?><a class="btn btn-default" href="index.php?page=agents">Anuluj</a><?php endif; ?>
                </div>
            </form>
        </div>
    </div>
    <?php endif; ?>
    <div class="<?= user_has('manage_inventory') ? 'col-lg-7' : 'col-lg-12' ?>">
        <div class="card">
            <div class="card-header"><h3 class="card-title">Agenty (raporty z sysmon-agent.sh i skanów)</h3></div>
            <div class="card-body p-0 table-responsive">
                <table class="table table-hover sysmon-data-table" data-view="agent-reports" data-title="Agenty">
                    <thead><tr><th>Host</th><th>IP</th><th>Powiązanie</th><th>OS</th><th>RAM</th><th>Usługi</th><th>Pakiety</th><th>Ostatnio</th><th title="Stały identyfikator agenta – po nim panel rozpoznaje host i blokuje usuniętych agentów">ID agenta</th><th class="text-right" data-col="actions">Akcje</th></tr></thead>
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
                            <td><?= !empty($agent['agent_uid']) ? '<code title="' . e((string) $agent['agent_uid']) . '">' . e(agent_uid_short($agent['agent_uid'])) . '</code>' : '<span class="text-muted small" title="Starsza wersja agenta albo skan bez identyfikatora – rozpoznawany po nazwie hosta">brak</span>' ?></td>
                            <td class="text-right">
                                <?php if (user_has('manage_inventory')): ?>
                                    <form method="post" action="index.php?page=agents" class="d-inline" onsubmit="return confirm('Usunąć raport agenta „<?= e($agent['hostname']) ?>”?\n\nDane z tego agenta będą odtąd odrzucane (blokada). Jeśli raport pochodzi ze skanu z panelu, skanowanie tego urządzenia zostanie wyłączone.')">
                                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                        <input type="hidden" name="action" value="delete_agent">
                                        <input type="hidden" name="agent_id" value="<?= (int) $agent['id'] ?>">
                                        <button type="submit" class="btn btn-xs btn-danger" title="Usuń i zablokuj agenta" aria-label="Usuń i zablokuj agenta"><i class="fas fa-trash"></i></button>
                                    </form>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (!$agents): ?><tr><td colspan="10" class="text-muted">Brak agentów.</td></tr><?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
        <?php $blockedAgents = agent_blocked_list(db()); ?>
        <?php if ($blockedAgents): ?>
        <div class="card card-outline card-secondary" id="agent-blocked">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-ban mr-1"></i>Zablokowane agenty (<?= count($blockedAgents) ?>)</h3></div>
            <div class="card-body table-responsive p-0">
                <table class="table table-sm table-hover mb-0">
                    <thead><tr><th>Host</th><th>IP</th><th>ID agenta</th><th>Powód</th><th>Zablokowany</th><th>Odrzucone próby</th><th class="text-right">Akcje</th></tr></thead>
                    <tbody>
                    <?php foreach ($blockedAgents as $blocked): ?>
                        <tr>
                            <td><?= e((string) $blocked['hostname']) ?></td>
                            <td><?= e((string) $blocked['ip_address']) ?></td>
                            <td><?= $blocked['agent_uid'] ? '<code title="' . e((string) $blocked['agent_uid']) . '">' . e(agent_uid_short($blocked['agent_uid'])) . '</code>' : '<span class="text-muted small">po nazwie hosta</span>' ?></td>
                            <td><?= e((string) $blocked['reason']) ?><?= $blocked['blocked_by'] ? ' <span class="text-muted small">(' . e((string) $blocked['blocked_by']) . ')</span>' : '' ?></td>
                            <td><?= e(substr((string) $blocked['blocked_at'], 0, 16)) ?></td>
                            <td><?= (int) $blocked['rejected_count'] ?><?= $blocked['last_rejected_at'] ? ' <span class="text-muted small">ostatnio ' . e(substr((string) $blocked['last_rejected_at'], 0, 16)) . '</span>' : '' ?></td>
                            <td class="text-right">
                                <?php if (user_has('manage_inventory')): ?>
                                    <form method="post" action="index.php?page=agents" class="d-inline">
                                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                        <input type="hidden" name="action" value="unblock_agent">
                                        <input type="hidden" name="block_id" value="<?= (int) $blocked['id'] ?>">
                                        <button type="submit" class="btn btn-xs btn-default"><i class="fas fa-unlock mr-1"></i>Odblokuj</button>
                                    </form>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="card-footer text-muted small">Dane z tych agentów są odrzucane. Blokadę zdejmuje „Odblokuj”, ręczne „Aktualizuj” przy urządzeniu albo ponowne dodanie urządzenia do skanowania – wtedy stary wpis jest nadpisywany.</div>
        </div>
        <?php endif; ?>
        <div class="card">
            <div class="card-header"><h3 class="card-title">Agent Linux</h3></div>
            <div class="card-body">
                <p class="text-muted">Agent generuje plik XML, zapisuje go lokalnie i próbuje wysłać do portalu po HTTPS z ignorowaniem certyfikatu.</p>
                <pre class="code-box">SYS_MON_URL="<?= e($endpoint) ?>" SYS_MON_TOKEN="<?= e($token) ?>" bash agent/sysmon-agent.sh</pre>
                <p class="text-muted small"><?= api_agent_token_required() ? 'Portal przyjmuje dane tylko z ważnym tokenem: utwórz token z zakresem <code>ingest</code> w „<a href="index.php?page=api">API i tokeny</a>” i wstaw go w miejsce <code>WKLEJ_TOKEN_API</code>.' : '<span class="text-danger">Wysyłka bez tokenu jest teraz dozwolona</span> – włącz wymaganie tokenu w „<a href="index.php?page=api">API i tokeny</a>”.' ?></p>
                <a class="btn btn-sm btn-default" href="index.php?page=entity&type=agent_hosts"><i class="fas fa-list mr-1"></i>CRUD agentów</a>
                <a class="btn btn-sm btn-default" href="index.php?page=entity&type=discovered_ports"><i class="fas fa-door-open mr-1"></i>Porty</a>
                <?php if (user_has('manage_inventory')): ?>
                    <hr>
                    <p class="text-muted mb-0">Przy ręcznym uruchomieniu agent może sam dopisać się do crona lokalnej maszyny. Wynik skanu nadpisuje zawsze ten sam plik XML.</p>
                <?php endif; ?>
            </div>
        </div>
        <?php if (user_has('manage_inventory')): ?>
        <div class="card" id="agent-windows">
            <div class="card-header"><h3 class="card-title">Agent Windows</h3></div>
            <div class="card-body">
                <p class="text-muted">Skrypt PowerShell zbiera te same dane co skan Windows przez SSH i sam wysyła raport do portalu. Przydaje się, gdy portal nie może połączyć się z hostem, a host widzi portal.</p>
                <p class="mb-1"><a class="btn btn-sm btn-default" href="agent.php?download=windows"><i class="fas fa-download mr-1"></i>Pobierz sysmon-agent.ps1</a></p>
                <p class="mb-1 small text-muted">Jednorazowe uruchomienie:</p>
                <pre class="code-box">powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "<?= e($endpoint) ?>" -Token "<?= e($token) ?>"</pre>
                <p class="mb-1 small text-muted">Instalacja z zadaniem w Harmonogramie zadań (co 12 godzin, jako SYSTEM) – w PowerShellu uruchomionym jako administrator:</p>
                <pre class="code-box">powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "<?= e($endpoint) ?>" -Token "<?= e($token) ?>" -Install</pre>
                <p class="text-muted small mb-0">Token: zakres <code>ingest</code> z „<a href="index.php?page=api">API → Tokeny i dziennik</a>”. Po instalacji adres i token leżą w <code>%ProgramData%\SysMon\agent.config.json</code> (dostęp tylko SYSTEM i administratorzy). Portal z certyfikatem samopodpisanym: dopisz <code>-SkipCertificateCheck</code>. Odinstalowanie: <code>-Uninstall</code>. Więcej: <a href="index.php?page=help&amp;topic=agent#agent-windows">Pomoc → Agent na hoście</a>.</p>
            </div>
        </div>
        <div class="card">
            <div class="card-header"><h3 class="card-title">Import pliku agenta</h3></div>
            <form method="post" enctype="multipart/form-data">
                <input type="hidden" name="action" value="import">
                <div class="card-body">
                    <div class="form-group">
                        <label>Plik XML/JSON</label>
                        <input class="form-control" type="file" name="agent_file" accept=".xml,.json,.txt">
                    </div>
                    <div class="form-group">
                        <label>Albo wklej zawartość</label>
                        <textarea class="form-control" name="agent_text" rows="8" placeholder="Wklej XML wygenerowany przez sysmon-agent.sh"></textarea>
                    </div>
                </div>
                <div class="card-footer">
                    <button class="btn btn-primary"><i class="fas fa-file-import mr-1"></i>Importuj</button>
                </div>
            </form>
        </div>
        <?php endif; ?>
    </div>
</div>

<script>
window.SYSMON_SCAN_TYPES = <?= json_encode($typeConfigJs, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>;
</script>
<?php
render_layout('Agenty skanujące', ob_get_clean(), 'agent_hosts');

<?php

// Agent relay: zarządzanie agentami (pobieranie paczek, odcięcie, usunięcie). Hosty i dane dostępowe są na „Wykryte hosty przez agenty”.
if (!current_user()) {
    redirect('index.php?page=login');
}

$canManage = user_has('manage_inventory');
$csrf = sysmon_csrf();

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $back = 'index.php?page=relay';
    if (!$canManage || !sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => 'Brak uprawnienia albo formularz wygasł.'];
        redirect($back);
    }
    $action = (string) ($_POST['action'] ?? '');
    $agentId = (string) ($_POST['agent_id'] ?? '');
    $exists = db()->prepare('SELECT agent_id FROM relay_agents WHERE agent_id = ?');
    $exists->execute([$agentId]);
    if ($exists->fetchColumn() === false) {
        $_SESSION['relay_flash'] = ['class' => 'warning', 'text' => 'Nie ma takiego agenta.'];
        redirect($back);
    }
    if ($action === 'set_active') {
        $active = !empty($_POST['active']) ? 1 : 0;
        db()->prepare('UPDATE relay_agents SET active = ? WHERE agent_id = ?')->execute([$active, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => $active
            ? 'Agent „' . $agentId . '” włączony - przyjmuje dane i zlecenia.'
            : 'Agent „' . $agentId . '” odcięty - portal nie przyjmuje od niego danych i nie wysyła zleceń.'];
    } elseif ($action === 'set_address') {
        $address = trim((string) ($_POST['address'] ?? ''));
        if ($address !== '') {
            $parts = parse_url($address);
            if (!$parts || !in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true) || empty($parts['host']) || !isset($parts['port'])
                || (!empty($parts['path']) && $parts['path'] !== '/')) {
                $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => 'Adres agenta: https://IP:port (np. https://192.168.0.50:9443).'];
                redirect($back);
            }
            $address = strtolower($parts['scheme']) . '://' . $parts['host'] . ':' . (int) $parts['port'];
        }
        db()->prepare('UPDATE relay_agents SET address = ? WHERE agent_id = ? AND mode = \'listen\'')->execute([$address ?: null, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => 'Zapisano adres agenta „' . $agentId . '”.'];
    } elseif ($action === 'set_auto_update') {
        $auto = !empty($_POST['auto_update']) ? 1 : 0;
        db()->prepare('UPDATE relay_agents SET auto_update = ? WHERE agent_id = ?')->execute([$auto, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => 'Agent „' . $agentId . '”: ' . ($auto ? 'nowe wersje instaluje sam.' : 'nowe wersje tylko po kliknięciu „Aktualizuj”.')];
    } elseif ($action === 'update_agent') {
        db()->prepare('UPDATE relay_agents SET update_requested = 1, update_sent_at = NULL WHERE agent_id = ?')->execute([$agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => 'Agent „' . $agentId . '” dostanie nową wersję przy najbliższym kontakcie (do około minuty).'];
    } elseif ($action === 'delete_agent') {
        db()->prepare('DELETE FROM relay_credentials WHERE agent_id = ?')->execute([$agentId]);
        db()->prepare('DELETE FROM relay_agents WHERE agent_id = ?')->execute([$agentId]);
        $_SESSION['relay_flash'] = ['class' => 'warning', 'text' => 'Usunięto agenta „' . $agentId . '” wraz z kluczem i danymi dostępowymi. Jego wykryte hosty zostają w ewidencji.'];
    }
    redirect($back);
}

$flash = $_SESSION['relay_flash'] ?? null;
unset($_SESSION['relay_flash']);
$lastDownload = $_SESSION['relay_last_download'] ?? null;
unset($_SESSION['relay_last_download']);

$agents = db()->query('SELECT a.*, (SELECT COUNT(*) FROM discovered_host_observations o
        WHERE o.source_label = CONCAT(\'agent \', a.agent_id) COLLATE utf8mb4_unicode_ci) AS hosts
    FROM relay_agents a WHERE a.secret_enc IS NOT NULL OR a.mode = \'listen\' ORDER BY a.mode, a.agent_id')->fetchAll(PDO::FETCH_ASSOC);

try {
    $latest = relay_package_info();
    $latestVersion = $latest['version'] . ' (' . substr($latest['build'], 0, 6) . ')';
} catch (RuntimeException $e) {
    // Najczęściej kontenery sprzed tej wersji (brak podłączonego katalogu term) - strona ma działać mimo to.
    $agents = array_map(fn ($a) => ['build' => null] + $a, $agents);
    $latestVersion = 'niedostępna';
    $flash ??= ['class' => 'warning', 'text' => $e->getMessage()];
}

$portalUrl = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost');
$suggestedId = 'relay-' . bin2hex(random_bytes(2));
$guideTopic = help_topics()['relay'] ?? null;
[$guideHtml] = help_render((string) ($guideTopic['markdown'] ?? ''));

layout_add_style('assets/help.css?v=20261201-1');
layout_add_script('assets/relay.js?v=1');
ob_start();
?>
<?php if ($flash): ?>
<div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div>
<?php endif; ?>
<?php if ($lastDownload): ?>
<div class="alert alert-info">Pobrano paczkę: <?= e($lastDownload) ?>. Wypakuj ZIP i uruchom <code>start.sh</code>. Stary klucz tego agenta przestał działać.</div>
<?php endif; ?>

<div class="card">
    <div class="card-header font-weight-bold"><i class="fas fa-project-diagram mr-1"></i>Agenty relay (<?= count($agents) ?>)<span class="float-right small text-muted font-weight-normal">Wersja agenta w tym portalu: <?= e($latestVersion) ?></span></div>
    <div class="card-body p-0">
        <?php if (!$agents): ?>
            <div class="p-3 text-muted">Brak agentów. Pobierz pierwszego poniżej.</div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th>Agent</th><th>Wersja</th><th>Tryb</th><th>Adres / port</th><th>Stan</th><th>Ostatni kontakt</th><th>Wymiana z portalem</th><th>Hosty</th><th></th></tr></thead>
                <tbody>
                <?php foreach ($agents as $a): ?>
                    <tr<?= empty($a['active']) ? ' class="text-muted"' : '' ?>>
                        <td><strong><?= e($a['agent_id']) ?></strong></td>
                        <td>
                            <?= relay_version_html($a) ?>
                            <?php if ($canManage && !empty($a['build'])): ?><br>
                            <?php if (!empty($a['active']) && in_array(relay_version_state($a), ['outdated', 'failed'], true) && empty($a['update_requested']) && (empty($a['auto_update']) || relay_version_state($a) === 'failed')): ?>
                            <form method="post" action="index.php?page=relay" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="update_agent">
                                <button class="btn btn-xs btn-outline-primary" type="submit"><?= relay_version_state($a) === 'failed' ? 'Spróbuj ponownie' : 'Aktualizuj' ?></button>
                            </form>
                            <?php endif; ?>
                            <form method="post" action="index.php?page=relay" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="set_auto_update">
                                <input type="hidden" name="auto_update" value="<?= empty($a['auto_update']) ? 1 : 0 ?>">
                                <button class="btn btn-xs btn-link p-0 small" type="submit" title="Czy agent sam instaluje nowe wersje - kliknij, żeby zmienić">auto: <?= empty($a['auto_update']) ? 'wyłączone' : 'włączone' ?></button>
                            </form>
                            <?php endif; ?>
                        </td>
                        <td><?= $a['mode'] === 'listen' ? 'serwer (portal pobiera)' : 'klient (wysyła do portalu)' ?></td>
                        <td>
                            <?php if ($a['mode'] === 'listen'): ?>
                                <?php if ($canManage): ?>
                                <form method="post" action="index.php?page=relay" class="form-inline">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="action" value="set_address">
                                    <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                    <input class="form-control form-control-sm mr-1" name="address" style="width:220px" placeholder="https://IP:port" value="<?= e((string) ($a['address'] ?? '')) ?>">
                                    <button class="btn btn-xs btn-default" type="submit">Zapisz</button>
                                </form>
                                <?php else: ?><?= e((string) ($a['address'] ?? '-')) ?><?php endif; ?>
                            <?php else: ?><span class="text-muted">wysyła do portalu</span><?php endif; ?>
                        </td>
                        <td><?= empty($a['active']) ? '<span class="badge badge-secondary">odcięty</span>' : '<span class="badge badge-success">aktywny</span>' ?></td>
                        <td class="small"><?= $a['last_seen_at'] ? e((string) $a['last_seen_at']) : '<span class="text-muted">jeszcze nie</span>' ?></td>
                        <td class="small"><?php if ($a['mode'] === 'listen'): ?>
                            <?= $a['last_pull_at'] ? e((string) $a['last_pull_at']) : '-' ?>
                            <?php if (!empty($a['last_pull_error'])): ?><div class="text-danger"><?= e((string) $a['last_pull_error']) ?></div><?php endif; ?>
                        <?php else: ?>-<?php endif; ?></td>
                        <td><?= (int) $a['hosts'] ?></td>
                        <td class="text-nowrap">
                            <?php if ($canManage): ?>
                            <form method="post" action="index.php?page=relay" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="set_active">
                                <input type="hidden" name="active" value="<?= empty($a['active']) ? 1 : 0 ?>">
                                <button class="btn btn-xs btn-outline-warning" type="submit"><?= empty($a['active']) ? 'Włącz' : 'Odetnij' ?></button>
                            </form>
                            <form method="post" action="index.php?page=relay" class="d-inline" onsubmit="return confirm('Usunąć agenta? Jego klucz i dane dostępowe znikną, wykryte hosty zostaną.');">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="delete_agent">
                                <button class="btn btn-xs btn-outline-danger" type="submit">Usuń</button>
                            </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>
</div>

<?php if ($canManage): ?>
<div class="card" id="download">
    <div class="card-header font-weight-bold"><i class="fas fa-download mr-1"></i>Pobierz agenta</div>
    <div class="card-body">
        <form id="relay-download" method="post" action="relay_download.php">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <div class="form-row">
                <div class="form-group col-md-3">
                    <label class="small mb-0">Nazwa agenta</label>
                    <input class="form-control" name="agent_id" required maxlength="63" pattern="[A-Za-z0-9][A-Za-z0-9._-]{1,62}" value="<?= e($suggestedId) ?>">
                </div>
                <div class="form-group col-md-3">
                    <label class="small mb-0">Tryb</label>
                    <select class="form-control js-relay-mode" name="mode">
                        <option value="listen">Serwer - portal pobiera dane (podaj port)</option>
                        <option value="uplink">Klient - agent wysyła do portalu</option>
                    </select>
                </div>
                <div class="form-group col-md-2 js-relay-listen">
                    <label class="small mb-0">Port nasłuchu agenta</label>
                    <input class="form-control" type="number" name="port" min="1" max="65535" value="9443">
                </div>
                <div class="form-group col-md-4 js-relay-uplink" hidden>
                    <label class="small mb-0">Adres portalu, do którego agent się połączy</label>
                    <input class="form-control" name="upstream" value="<?= e($portalUrl) ?>">
                </div>
            </div>
            <p class="small text-muted mb-2">Każda paczka ma własny klucz agenta. Pobranie ponownie tego samego agenta wymienia klucz i unieważnia starą paczkę.</p>
            <button class="btn btn-primary js-relay-submit" type="submit">
                <span class="spinner-border spinner-border-sm mr-1 d-none js-relay-spin" role="status" aria-hidden="true"></span>
                <i class="fas fa-file-archive mr-1 js-relay-icon"></i><span class="js-relay-label">Pobierz ZIP</span>
            </button>
            <span class="small text-danger ml-2 js-relay-error"></span>
        </form>
    </div>
</div>
<?php endif; ?>

<div class="card">
    <div class="card-body d-flex flex-wrap align-items-center">
        <div class="mr-auto small text-muted">Dane dostępowe do hostów i wykryte hosty przez agenty są na osobnej stronie.</div>
        <a class="btn btn-sm btn-outline-secondary" href="index.php?page=relay_hosts">Wykryte hosty przez agenty →</a>
    </div>
</div>
<div class="card">
    <div class="card-body help-page">
        <?= $guideHtml ?>
    </div>
</div>
<?php
render_layout('Agent relay', (string) ob_get_clean(), 'relay');

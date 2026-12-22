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
        $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => t('Brak uprawnienia albo formularz wygasł.')];
        redirect($back);
    }
    $action = (string) ($_POST['action'] ?? '');
    $agentId = (string) ($_POST['agent_id'] ?? '');
    $exists = db()->prepare('SELECT agent_id FROM relay_agents WHERE agent_id = ?');
    $exists->execute([$agentId]);
    if ($exists->fetchColumn() === false) {
        $_SESSION['relay_flash'] = ['class' => 'warning', 'text' => t('Nie ma takiego agenta.')];
        redirect($back);
    }
    if ($action === 'set_active') {
        $active = !empty($_POST['active']) ? 1 : 0;
        db()->prepare('UPDATE relay_agents SET active = ? WHERE agent_id = ?')->execute([$active, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => $active
            ? t('Agent „{agent_id}” włączony - przyjmuje dane i zlecenia.', ['agent_id' => $agentId])
            : t('Agent „{agent_id}” odcięty - tunel zerwany, portal nie przyjmuje od niego danych i nie wysyła zleceń.', ['agent_id' => $agentId])];
        $_SESSION['relay_flash']['text'] .= relay_tunnel_push_soft();
    } elseif ($action === 'set_name') {
        $name = relay_clean_display_name($_POST['display_name'] ?? '');
        db()->prepare('UPDATE relay_agents SET display_name = ? WHERE agent_id = ?')->execute([$name, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => $name === null
            ? t('Agent „{id}”', ['id' => $agentId]) . ': ' . t('nazwa własna usunięta.')
            : t('Agent „{id}”', ['id' => $agentId]) . ': ' . t('nazwa własna „{name}”.', ['name' => $name])];
    } elseif ($action === 'set_address') {
        $address = trim((string) ($_POST['address'] ?? ''));
        if ($address !== '') {
            if (relay_parse_address($address) === null) {
                $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => t('Adres agenta: IP:port albo nazwa:port (np. 192.168.0.50:9443).')];
                redirect($back);
            }
        }
        db()->prepare('UPDATE relay_agents SET address = ? WHERE agent_id = ? AND mode = \'listen\'')->execute([$address ?: null, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Zapisano adres agenta „{agent_id}”. Portal zestawia tunel.', ['agent_id' => $agentId]) . relay_tunnel_push_soft()];
    } elseif ($action === 'set_net') {
        try {
            $choice = (string) ($_POST['net'] ?? '');
            $label = host_net_shared_options($agentId)[$choice] ?? '';
            [$moved, $merged, $skipped] = host_net_set_shared(db(), $agentId, $choice);
            $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Sieć agenta „{agent_id}”', ['agent_id' => $agentId]) . ': ' . $label . '.'
                 . ($moved || $merged ? ' ' . t('Przeniesiono hostów: {moved}, scalono', ['moved' => $moved]) . ': ' . $merged . '.' : '')
                 . ($skipped ? ' ' . t('Osobno zostało {skipped} - należą do różnych elementów ewidencji.', ['skipped' => $skipped]) : '')
                 . ($choice === 'own' ? ' ' . t('Wspólne wpisy rozdzieli najbliższy skan agenta.') : '')];
        } catch (Throwable $e) {
            $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
        }
    } elseif ($action === 'set_auto_update') {
        $auto = !empty($_POST['auto_update']) ? 1 : 0;
        db()->prepare('UPDATE relay_agents SET auto_update = ? WHERE agent_id = ?')->execute([$auto, $agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Agent „{id}”', ['id' => $agentId]) . ': ' . ($auto ? t('portal sam wysyła mu nowe skrypty.') : t('nowe skrypty tylko po kliknięciu „Aktualizuj”.'))];
    } elseif ($action === 'update_agent') {
        db()->prepare('UPDATE relay_agents SET update_requested = 1, update_sent_at = NULL WHERE agent_id = ?')->execute([$agentId]);
        $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Agent „{agent_id}” dostanie nowe skrypty w ciągu minuty (gdy tunel stoi).', ['agent_id' => $agentId])];
    } elseif ($action === 'set_net_rule') {
        $cidr = (string) ($_POST['cidr'] ?? '');
        $back = 'index.php?page=relay&nets=' . rawurlencode($agentId) . '#relay-nets';
        try {
            $done = relay_net_save($agentId, $cidr, $_POST, (string) (current_user()['name'] ?? ''));
            $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Zapisano ustawienia sieci {cidr}.', ['cidr' => $cidr]) . ($done !== '' ? ' ' . $done : '')];
        } catch (Throwable $e) {
            $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
        }
    } elseif ($action === 'set_extra_nets') {
        $back = 'index.php?page=relay&nets=' . rawurlencode($agentId) . '#relay-extra-nets';
        try {
            $list = relay_extra_networks_save($agentId, (string) ($_POST['extra_networks'] ?? ''));
            $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Agent „{id}”', ['id' => $agentId]) . ': '
                . ($list ? t('sieci dodatkowe: {list}. Agent przeszuka je przy najbliższym wykrywaniu.', ['list' => implode(', ', $list)]) : t('bez sieci dodatkowych.'))];
        } catch (Throwable $e) {
            $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
            $_SESSION['relay_extra_draft'] = [$agentId, (string) ($_POST['extra_networks'] ?? '')];
        }
    } elseif ($action === 'set_scan_limits') {
        $back = 'index.php?page=relay&nets=' . rawurlencode($agentId) . '#relay-scan-limits';
        try {
            relay_settings_save($agentId, $_POST);
            $eff = relay_effective_settings($agentId);
            $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Agent „{id}”', ['id' => $agentId]) . ': '
                . t('{n} urządzeń naraz, pełny skan co {m} min. Agent przyjmie to przy najbliższym kontakcie z portalem.', ['n' => $eff['scan_workers'], 'm' => intdiv($eff['scan_interval'], 60)])
                . ' ' . ($eff['health_interval'] > 0 ? t('Szybkie sprawdzanie co {n} min.', ['n' => intdiv($eff['health_interval'], 60)]) : t('Szybkie sprawdzanie wyłączone.'))];
        } catch (Throwable $e) {
            $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
        }
    } elseif ($action === 'delete_agent') {
        db()->prepare('DELETE FROM relay_credentials WHERE agent_id = ?')->execute([$agentId]);
        db()->prepare('DELETE FROM device_routes WHERE agent_id = ?')->execute([$agentId]);
        db()->prepare('DELETE FROM relay_agents WHERE agent_id = ?')->execute([$agentId]);
        $_SESSION['relay_flash'] = ['class' => 'warning', 'text' => t('Usunięto agenta „{agent_id}” wraz z kluczem i danymi dostępowymi. Jego wykryte hosty zostają w ewidencji.', ['agent_id' => $agentId]) . relay_tunnel_push_soft()];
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
    $latestVersion = t('niedostępna');
    $flash ??= ['class' => 'warning', 'text' => td($e->getMessage())];
}

// Ustawienia sieci jednego agenta (index.php?page=relay&nets=ID).
$netsAgent = null;
foreach ($agents as $a) {
    if ((string) $a['agent_id'] === (string) ($_GET['nets'] ?? '')) {
        $netsAgent = $a;
    }
}

$portalHost = preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? 'localhost'));
$tunnelPort = (int) (getenv('SYSMON_TUNNEL_PORT') ?: 2222);
$suggestedId = 'relay-' . bin2hex(random_bytes(2));
$guideTopic = help_topics()['relay'] ?? null;
[$guideHtml] = help_render((string) ($guideTopic['markdown'] ?? ''), $guideTopic['ids'] ?? []);

layout_add_style('assets/help.css?v=20261201-1');
layout_add_script('assets/relay.js?v=20261221-link');
ob_start();
?>
<?php if ($flash): ?>
<div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div>
<?php endif; ?>
<?php if ($lastDownload): ?>
<div class="alert alert-info"><?= te('Pobrano paczkę:') ?> <?= e($lastDownload) ?>. <?= th('Wypakuj ZIP i uruchom <code>start.sh</code>. Stare klucze tego agenta przestały działać.') ?></div>
<?php endif; ?>

<div class="card">
    <div class="card-header font-weight-bold"><i class="fas fa-project-diagram mr-1"></i><?= te('Agenty relay') ?> (<?= count($agents) ?>)<span class="float-right small text-muted font-weight-normal"><?= te('Wersja skryptów w tym portalu:') ?> <?= e($latestVersion) ?></span></div>
    <div class="card-body p-0">
        <?php if (!$agents): ?>
            <div class="p-3 text-muted"><?= te('Brak agentów. Pobierz pierwszego poniżej.') ?></div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th><?= te('Agent') ?></th><th><?= te('Wersja') ?></th><th><?= te('Tryb') ?></th><th><?= te('Adres agenta') ?></th><th title="<?= te('Adresy IPv4 komputera agenta zgłoszone przez agenta') ?>"><?= te('Adresy IP') ?></th><th title="<?= te('Ten sam adres IP w osobnych sieciach to dwa różne hosty') ?>"><?= te('Sieć') ?></th><th><?= te('Tunel') ?></th><th><?= te('Logi (syslog)') ?></th><th><?= te('Ostatni kontakt') ?></th><th title="<?= te('Wyniki czekające u agenta na wysłanie') ?>"><?= te('W kolejce') ?></th><th><?= te('Hosty') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($agents as $a): ?>
                    <tr<?= empty($a['active']) ? ' class="text-muted"' : '' ?>>
                        <td>
                            <?php if ($canManage): ?>
                            <form method="post" action="index.php?page=relay" class="form-inline flex-nowrap">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="set_name">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input class="form-control form-control-sm mr-1" name="display_name" maxlength="120" style="width:150px" placeholder="<?= te('nazwa własna') ?>" aria-label="<?= te('Nazwa własna agenta') ?>" title="<?= te('Nazwa widoczna przy wyborze agenta, np. „Biuro Warszawa – serwer 2”') ?>" value="<?= e((string) ($a['display_name'] ?? '')) ?>">
                                <button class="btn btn-xs btn-default" type="submit"><?= te('Zapisz') ?></button>
                            </form>
                            <?php elseif (!empty($a['display_name'])): ?><strong><?= e((string) $a['display_name']) ?></strong><br><?php endif; ?>
                            <span class="small text-muted"><?= e($a['agent_id']) ?></span>
                        </td>
                        <td>
                            <?= relay_version_html($a) ?>
                            <?php if ($canManage && !empty($a['build'])): ?><br>
                            <?php if (!empty($a['active']) && in_array(relay_version_state($a), ['outdated', 'failed'], true) && empty($a['update_requested']) && (empty($a['auto_update']) || relay_version_state($a) === 'failed')): ?>
                            <form method="post" action="index.php?page=relay" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="update_agent">
                                <button class="btn btn-xs btn-outline-primary" type="submit"><?= relay_version_state($a) === 'failed' ? te('Spróbuj ponownie') : te('Aktualizuj') ?></button>
                            </form>
                            <?php endif; ?>
                            <form method="post" action="index.php?page=relay" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="set_auto_update">
                                <input type="hidden" name="auto_update" value="<?= empty($a['auto_update']) ? 1 : 0 ?>">
                                <button class="btn btn-xs btn-link p-0 small" type="submit" title="<?= te('Czy portal sam wysyła nowe skrypty - kliknij, żeby zmienić') ?>"><?= te('auto:') ?> <?= empty($a['auto_update']) ? te('wyłączone') : te('włączone') ?></button>
                            </form>
                            <?php endif; ?>
                        </td>
                        <td><?= $a['mode'] === 'listen' ? te('serwer (portal → agent)') : te('klient (agent → portal)') ?></td>
                        <td>
                            <?php if ($a['mode'] === 'listen'): ?>
                                <?php if ($canManage): ?>
                                <form method="post" action="index.php?page=relay" class="form-inline">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="action" value="set_address">
                                    <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                    <input class="form-control form-control-sm mr-1" name="address" style="width:220px" placeholder="<?= te('IP:port') ?>" value="<?= e((string) ($a['address'] ?? '')) ?>">
                                    <button class="btn btn-xs btn-default" type="submit"><?= te('Zapisz') ?></button>
                                </form>
                                <?php else: ?><?= e((string) ($a['address'] ?? '-')) ?><?php endif; ?>
                            <?php else: ?><span class="text-muted"><?= te('łączy się sam') ?></span><?php endif; ?>
                        </td>
                        <td class="small"><?= relay_addresses_html($a) ?></td>
                        <td>
                            <?php $netNow = $a['net_shared'] === null ? 'own' : ($a['net_shared'] === '' ? 'portal' : (string) $a['net_shared']); ?>
                            <?php $netOptions = host_net_shared_options((string) $a['agent_id']) + [$netNow => host_net_label((string) $a['net_shared'])]; ?>
                            <?php if ($canManage): ?>
                            <form method="post" action="index.php?page=relay">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="set_net">
                                <select class="custom-select custom-select-sm w-auto" name="net" aria-label="<?= te('Sieć agenta') ?>" title="<?= te('Wybierz wspólną, gdy agent stoi w tej samej sieci co portal albo inny agent') ?>" onchange="this.form.submit()">
                                    <?php foreach ($netOptions as $value => $text): ?>
                                    <option value="<?= e((string) $value) ?>"<?= (string) $value === $netNow ? ' selected' : '' ?>><?= e($text) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </form>
                            <?php else: ?><?= e($netOptions[$netNow]) ?><?php endif; ?>
                        </td>
                        <td><?= relay_tunnel_html($a) ?></td>
                        <td class="small"><?= relay_syslog_html($a) ?></td>
                        <td class="small"><?= $a['last_seen_at'] ? e((string) $a['last_seen_at']) : '<span class="text-muted">' . te('jeszcze nie') . '</span>' ?></td>
                        <td><?= $a['queue_size'] === null ? '-' : (int) $a['queue_size'] ?></td>
                        <td><?= (int) $a['hosts'] ?></td>
                        <td class="text-nowrap">
                            <a class="btn btn-xs btn-outline-primary" href="index.php?page=relay&amp;nets=<?= e(rawurlencode((string) $a['agent_id'])) ?>#relay-nets" title="<?= te('Sieci dodatkowe do przeszukania oraz strefa, firma, projekt i opis dla urządzeń z sieci tego agenta') ?>"><i class="fas fa-sitemap mr-1"></i><?= te('Sieci') ?><?php $extraCount = count(relay_extra_networks((string) $a['agent_id'])); ?><?php if ($extraCount): ?> <span class="badge badge-info" title="<?= te('Sieci dodatkowe (routowane)') ?>">+<?= $extraCount ?></span><?php endif; ?></a>
                            <?php if ($canManage): ?>
                            <form method="post" action="index.php?page=relay" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="set_active">
                                <input type="hidden" name="active" value="<?= empty($a['active']) ? 1 : 0 ?>">
                                <button class="btn btn-xs btn-outline-warning" type="submit"><?= empty($a['active']) ? te('Włącz agenta') : te('Odetnij') ?></button>
                            </form>
                            <form method="post" action="index.php?page=relay" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć agenta? Jego klucze i dane dostępowe znikną, wykryte hosty zostaną.') ?>);">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="agent_id" value="<?= e($a['agent_id']) ?>">
                                <input type="hidden" name="action" value="delete_agent">
                                <button class="btn btn-xs btn-outline-danger" type="submit"><?= te('Usuń') ?></button>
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

<?php if ($netsAgent): ?>
<?php
    $netsId = (string) $netsAgent['agent_id'];
    $netsRules = relay_net_rules($netsId);
    $netsZones = zones_all();
    $netsCompanies = discovery_assign_options('companies');
    $netsProjects = discovery_assign_options('projects');
    $netsCidrs = relay_net_cidrs($netsId);
    $extraDraft = $_SESSION['relay_extra_draft'] ?? null;
    unset($_SESSION['relay_extra_draft']);
    $extraText = $extraDraft && $extraDraft[0] === $netsId ? (string) $extraDraft[1] : implode("\n", relay_extra_networks($netsId));
?>
<div class="card" id="relay-nets">
    <div class="card-header font-weight-bold"><i class="fas fa-sitemap mr-1"></i><?= te('Sieci agenta') ?> <?= e(relay_agent_label($netsId)) ?>
        <a class="float-right small font-weight-normal" href="index.php?page=relay"><?= te('Zamknij') ?></a></div>
    <div class="card-body pb-0">
        <p class="small text-muted mb-2"><?= te('Strefa jest ustawiana na sieci w ewidencji – dostaje ją wszystko z tej adresacji. Firma, projekt i opis trafiają na hosty wykryte przez tego agenta w tej sieci (i ich elementy w ewidencji) oraz na urządzenia, które agent skanuje. Nadawane raz: to, co potem zmienisz ręcznie, nie wraca. Puste pola niczego nie zmieniają.') ?></p>
    </div>
    <?php
    $limRow = db()->prepare('SELECT scan_workers_set, scan_interval_set, health_interval_set, scans_running, jobs_running, scan_workers, running_at, version FROM relay_agents WHERE agent_id = ?');
    $limRow->execute([$netsId]);
    $limRow = $limRow->fetch() ?: [];
    // Szybkie sprawdzanie przez tego agenta: wynik ostatniego przebiegu na jego urządzeniach.
    $hRow = db()->prepare("SELECT COUNT(*) n, SUM(t.health_state = 'down') down, MAX(t.health_at) at FROM scan_targets t JOIN scan_probes p ON p.id = t.probe_id
        WHERE p.relay_agent_id = ? AND t.enabled = 1 AND t.health_at IS NOT NULL");
    $hRow->execute([$netsId]);
    $hRow = $hRow->fetch() ?: [];
    ?>
    <div class="card-body pt-0" id="relay-scan-limits">
        <form method="post" action="index.php?page=relay" class="mb-0">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="set_scan_limits">
            <input type="hidden" name="agent_id" value="<?= e($netsId) ?>">
            <div class="font-weight-bold mb-1"><?= te('Skanowanie przez tego agenta') ?></div>
            <div class="d-flex flex-wrap align-items-end">
                <div class="mr-2 mb-1">
                    <label class="small mb-0" for="relay-lim-workers"><?= te('Urządzeń naraz') ?></label>
                    <input type="number" class="form-control form-control-sm" style="width:130px" id="relay-lim-workers" name="scan_workers_set" min="1" max="<?= RELAY_WORKERS_MAX ?>" value="<?= e((string) ($limRow['scan_workers_set'] ?? '')) ?>" placeholder="<?= te('domyślnie {n}', ['n' => relay_default_workers()]) ?>"<?= $canManage ? '' : ' readonly' ?>>
                </div>
                <div class="mr-2 mb-1">
                    <label class="small mb-0" for="relay-lim-interval"><?= te('Pełny skan co (min)') ?></label>
                    <input type="number" class="form-control form-control-sm" style="width:130px" id="relay-lim-interval" name="scan_interval_set" min="5" max="1440" value="<?= e((string) ($limRow['scan_interval_set'] ?? '')) ?>" placeholder="<?= te('domyślnie {n}', ['n' => relay_default_interval()]) ?>"<?= $canManage ? '' : ' readonly' ?>>
                </div>
                <div class="mr-2 mb-1">
                    <label class="small mb-0" for="relay-lim-health"><?= te('Szybkie sprawdzanie co (min)') ?></label>
                    <input type="number" class="form-control form-control-sm" style="width:130px" id="relay-lim-health" name="health_interval_set" min="0" max="<?= HEALTH_INTERVAL_MAX ?>" value="<?= e((string) ($limRow['health_interval_set'] ?? '')) ?>" placeholder="<?= te('domyślnie {n}', ['n' => relay_default_health_interval()]) ?>"<?= $canManage ? '' : ' readonly' ?>>
                </div>
                <?php if ($canManage): ?><button class="btn btn-sm btn-primary mb-1" type="submit"><?= te('Zapisz') ?></button><?php endif; ?>
            </div>
            <small class="form-text text-muted"><?= te('Puste pole = wartość domyślna z Ustawień → Skanowanie urządzeń.') ?>
                <?php if (!empty($hRow['at'])): ?>
                    <?= te('Szybkie sprawdzenie {at}: {n} urządzeń, nie odpowiada {d}.', ['at' => substr((string) $hRow['at'], 0, 16), 'n' => (int) $hRow['n'], 'd' => (int) $hRow['down']]) ?>
                <?php else: ?>
                    <?= te('Agent jeszcze nie przysłał szybkiego sprawdzenia (wymaga wersji 2.1.9).') ?>
                <?php endif; ?>
                <?php if (!empty($limRow['running_at'])): ?>
                    <?= te('Teraz (zgłoszone {at}): skanów w toku {s} z {w}, zleceń {j}.', ['at' => (string) $limRow['running_at'], 's' => (int) $limRow['scans_running'], 'w' => (int) $limRow['scan_workers'], 'j' => (int) $limRow['jobs_running']]) ?>
                <?php else: ?>
                    <?= te('Agent jeszcze nie zgłosił skanów w toku (wymaga wersji 2.1.8).') ?>
                <?php endif; ?></small>
        </form>
    </div>
    <div class="card-body pt-0" id="relay-extra-nets">
        <form method="post" action="index.php?page=relay">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="set_extra_nets">
            <input type="hidden" name="agent_id" value="<?= e($netsId) ?>">
            <label class="font-weight-bold mb-1" for="relay-extra-networks"><?= te('Sieci dodatkowe (routowane)') ?></label>
            <div class="d-flex align-items-start">
                <textarea class="form-control form-control-sm text-monospace mr-2" id="relay-extra-networks" name="extra_networks" rows="<?= max(3, min(12, substr_count($extraText, "\n") + 2)) ?>" style="max-width:320px" placeholder="10.20.0.0/16&#10;192.168.10.0/24"<?= $canManage ? '' : ' readonly' ?>><?= e($extraText) ?></textarea>
                <?php if ($canManage): ?><button class="btn btn-sm btn-primary" type="submit"><?= te('Zapisz') ?></button><?php endif; ?>
            </div>
            <small class="form-text text-muted"><?= te('Sieci, w których agent nie ma adresu, ale ma do nich trasę przez router. Jedna w wierszu, IPv4 (także publiczne adresy używane wewnątrz sieci), od /{a} do /32, razem do {n} adresów. Agent pinguje każdy adres i sprawdza porty hostów, które odpowiedziały. Adresów MAC nie będzie – nie przechodzą przez router – a hosty, które nie odpowiadają na ping, zostaną pominięte.', ['a' => RELAY_EXTRA_MIN_PREFIX, 'n' => RELAY_EXTRA_MAX_ADDRESSES]) ?></small>
        </form>
    </div>
    <div class="card-body p-0">
        <?php if (!$netsCidrs): ?>
            <div class="p-3 text-muted"><?= te('Agent jeszcze nie zgłosił swoich sieci – pojawią się po jego pierwszym wykrywaniu.') ?></div>
        <?php else: ?>
        <div class="table-responsive">
        <table class="table table-sm mb-0">
            <thead><tr><th><?= te('Sieć') ?></th><th><?= te('Hosty') ?></th><th><?= te('Strefa sieciowa') ?></th><th><?= te('Firma') ?></th><th><?= te('Projekt') ?></th><th><?= te('Opis') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($netsCidrs as $i => $cidr): ?>
                <?php $rule = $netsRules[$cidr] ?? []; $network = relay_net_network($cidr); $formId = 'relay-net-' . $i; ?>
                <tr>
                    <td class="text-nowrap"><code><?= e($cidr) ?></code>
                        <?php if ($network): ?><br><a class="small" href="index.php?page=entity&amp;type=networks&amp;action=edit&amp;id=<?= (int) $network['id'] ?>"><?= e((string) $network['name']) ?></a><?php endif; ?>
                        <form method="post" action="index.php?page=relay" id="<?= e($formId) ?>">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="action" value="set_net_rule">
                            <input type="hidden" name="agent_id" value="<?= e($netsId) ?>">
                            <input type="hidden" name="cidr" value="<?= e($cidr) ?>">
                        </form>
                    </td>
                    <td><?= count(relay_net_hosts($netsId, $cidr)) ?></td>
                    <td>
                        <select class="custom-select custom-select-sm" style="min-width:140px" name="zone_id" form="<?= e($formId) ?>" aria-label="<?= te('Strefa sieciowa') ?>"<?= $canManage ? '' : ' disabled' ?>>
                            <option value=""><?= $network && $network['zone_id'] ? te('bez zmian') : '–' ?></option>
                            <?php if ($network && $network['zone_id']): ?><option value="none"><?= te('bez strefy') ?></option><?php endif; ?>
                            <?php foreach ($netsZones as $zid => $zone): ?>
                                <option value="<?= (int) $zid ?>"<?= $network && (int) $network['zone_id'] === (int) $zid ? ' selected' : '' ?>><?= e((string) $zone['name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </td>
                    <td>
                        <select class="custom-select custom-select-sm" style="min-width:140px" name="company_id" form="<?= e($formId) ?>" aria-label="<?= te('Firma') ?>"<?= $canManage ? '' : ' disabled' ?>>
                            <option value="">–</option>
                            <?php foreach ($netsCompanies as $cid => $label): ?>
                                <option value="<?= (int) $cid ?>"<?= (int) ($rule['company_id'] ?? 0) === (int) $cid ? ' selected' : '' ?>><?= e((string) $label) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </td>
                    <td>
                        <select class="custom-select custom-select-sm" style="min-width:140px" name="project_id" form="<?= e($formId) ?>" aria-label="<?= te('Projekt') ?>"<?= $canManage ? '' : ' disabled' ?>>
                            <option value="">–</option>
                            <?php foreach ($netsProjects as $pid => $label): ?>
                                <option value="<?= (int) $pid ?>"<?= (int) ($rule['project_id'] ?? 0) === (int) $pid ? ' selected' : '' ?>><?= e((string) $label) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </td>
                    <td><input class="form-control form-control-sm" name="description" form="<?= e($formId) ?>" maxlength="500" style="min-width:200px" aria-label="<?= te('Opis') ?>" value="<?= e((string) ($rule['description'] ?? '')) ?>"<?= $canManage ? '' : ' disabled' ?>></td>
                    <td class="text-nowrap">
                        <?php if ($canManage): ?><button class="btn btn-xs btn-primary" type="submit" form="<?= e($formId) ?>"><?= te('Zapisz') ?></button><?php endif; ?>
                        <?php if (!empty($rule['updated_by'])): ?><div class="small text-muted"><?= e((string) $rule['updated_by']) ?>, <?= e(substr((string) $rule['updated_at'], 0, 16)) ?></div><?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        </div>
        <?php endif; ?>
    </div>
</div>
<?php endif; ?>

<?php if ($canManage): ?>
<div class="card" id="download">
    <div class="card-header font-weight-bold"><i class="fas fa-download mr-1"></i><?= te('Pobierz agenta') ?></div>
    <div class="card-body">
        <form id="relay-download" method="post" action="relay_download.php">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <div class="form-row">
                <div class="form-group col-md-3">
                    <label class="small mb-0" for="relay-display-name"><?= te('Nazwa własna (opcjonalnie)') ?></label>
                    <input class="form-control" id="relay-display-name" name="display_name" maxlength="120" placeholder="<?= te('np. Biuro Warszawa – serwer 2') ?>">
                </div>
                <div class="form-group col-md-3">
                    <label class="small mb-0"><?= te('Nazwa agenta') ?></label>
                    <input class="form-control" name="agent_id" required maxlength="63" pattern="[A-Za-z0-9][A-Za-z0-9._-]{1,62}" value="<?= e($suggestedId) ?>">
                </div>
                <div class="form-group col-md-3">
                    <label class="small mb-0"><?= te('Tryb') ?></label>
                    <select class="form-control js-relay-mode" name="mode">
                        <option value="uplink" selected><?= te('Klient - agent łączy się z portalem') ?></option>
                        <option value="listen"><?= te('Serwer - portal łączy się z agentem') ?></option>
                    </select>
                </div>
                <div class="form-group col-md-3 js-relay-listen" hidden>
                    <label class="small mb-0"><?= te('Adres IP agenta (można wpisać później)') ?></label>
                    <input class="form-control" name="host" maxlength="253" placeholder="<?= te('np. 192.168.0.50') ?>">
                </div>
                <div class="form-group col-md-2 js-relay-listen" hidden>
                    <label class="small mb-0"><?= te('Port SSH agenta') ?></label>
                    <input class="form-control" type="number" name="port" min="1" max="65535" value="9443">
                </div>
                <div class="form-group col-md-3 js-relay-uplink">
                    <label class="small mb-0"><?= te('Adres portalu widziany przez agenta') ?></label>
                    <input class="form-control" name="portal_host" maxlength="253" value="<?= e($portalHost) ?>">
                </div>
                <div class="form-group col-md-2 js-relay-uplink">
                    <label class="small mb-0"><?= te('Port tunelu portalu') ?></label>
                    <input class="form-control" type="number" name="portal_port" min="1" max="65535" value="<?= $tunnelPort ?>">
                </div>
                <div class="form-group col-md-3">
                    <label class="small mb-0" for="relay-syslog"><?= te('Port na logi urządzeń (0 = nie odbiera)') ?></label>
                    <input class="form-control" type="number" id="relay-syslog" name="syslog_port" min="0" max="65535" value="514">
                </div>
                <div class="form-group col-md-6">
                    <label class="small mb-0"><?= te('Sieci, do których można przez agenta otwierać konsolę (puste = wszystkie)') ?></label>
                    <input class="form-control" name="allow_nets" maxlength="500" placeholder="<?= te('np. 192.168.1.0/24, 10.0.0.0/8') ?>">
                </div>
            </div>
            <p class="small text-muted mb-2"><?= te('Każda paczka ma własne klucze agenta. Ponowne pobranie tego samego agenta wymienia klucze i unieważnia starą paczkę.') ?></p>
            <button class="btn btn-primary js-relay-submit" type="submit">
                <span class="spinner-border spinner-border-sm mr-1 d-none js-relay-spin" role="status" aria-hidden="true"></span>
                <i class="fas fa-file-archive mr-1 js-relay-icon"></i><span class="js-relay-label"><?= te('Pobierz ZIP') ?></span>
            </button>
            <button class="btn btn-outline-primary js-relay-link" type="button" title="<?= te('Paczka czeka w portalu godzinę i da się ją pobrać tylko raz') ?>">
                <span class="spinner-border spinner-border-sm mr-1 d-none js-relay-link-spin" role="status" aria-hidden="true"></span>
                <i class="fas fa-link mr-1"></i><?= te('Link do instalacji z sieci') ?>
            </button>
            <span class="small text-danger ml-2 js-relay-error"></span>
        </form>
        <div class="border rounded p-3 mt-3 bg-light js-relay-linkbox" hidden data-base="<?= e(portal_url()) ?>">
            <p class="mb-2"><i class="fas fa-terminal mr-1"></i><?= te('Uruchom na hoście, na którym ma działać agent (Linux, host musi widzieć portal). Polecenie pobierze paczkę, w razie potrzeby zainstaluje Dockera i uruchomi agenta.') ?></p>
            <div class="form-group mb-2">
                <label class="small mb-0"><?= te('Adres portalu widziany z tego hosta') ?></label>
                <input class="form-control form-control-sm js-relay-linkbase" maxlength="300">
                <small class="text-warning d-none js-relay-linklocal"><?= te('To adres lokalny - zdalny host go nie zobaczy. Wpisz adres IP albo nazwę portalu.') ?></small>
            </div>
            <label class="small mb-0">curl</label>
            <div class="input-group input-group-sm mb-2">
                <input class="form-control text-monospace js-relay-cmd-curl" readonly>
                <div class="input-group-append"><button class="btn btn-outline-secondary js-relay-copy" type="button" title="<?= te('Kopiuj') ?>"><i class="fas fa-copy"></i></button></div>
            </div>
            <label class="small mb-0">wget</label>
            <div class="input-group input-group-sm mb-2">
                <input class="form-control text-monospace js-relay-cmd-wget" readonly>
                <div class="input-group-append"><button class="btn btn-outline-secondary js-relay-copy" type="button" title="<?= te('Kopiuj') ?>"><i class="fas fa-copy"></i></button></div>
            </div>
            <p class="small text-muted mb-0"><?= te('Link jest jednorazowy i ważny do') ?> <strong class="js-relay-linkexp"></strong>. <?= te('Paczka zawiera klucze agenta - nie wklejaj polecenia tam, gdzie zobaczą je inni. Nowy link (albo ZIP) dla tego samego agenta wymienia klucze.') ?></p>
        </div>
    </div>
</div>
<?php endif; ?>

<div class="card">
    <div class="card-body d-flex flex-wrap align-items-center">
        <div class="mr-auto small text-muted"><?= te('Dane dostępowe do hostów i wykryte hosty przez agenty są na osobnej stronie.') ?></div>
        <a class="btn btn-sm btn-outline-secondary" href="index.php?page=relay_hosts"><?= te('Wykryte hosty przez agenty') ?> →</a>
    </div>
</div>
<div class="card">
    <div class="card-body help-page">
        <?= $guideHtml ?>
    </div>
</div>
<?php
render_layout('Agent relay', (string) ob_get_clean(), 'relay');

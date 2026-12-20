<?php

// Wykryte hosty przez agenty relay i dane dostępowe do nich (osobno od zarządzania agentami).
if (!current_user()) {
    redirect('index.php?page=login');
}

$canManage = user_has('manage_inventory');
$csrf = sysmon_csrf();
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && (string) ($_POST['action'] ?? '') === 'save_cred') {
    if (!$canManage) {
        $_SESSION['relay_flash'] = ['class' => 'warning', 'text' => t('Nie masz uprawnienia do zmiany danych dostępowych.')];
    } elseif (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => t('Formularz wygasł - odśwież stronę i spróbuj ponownie.')];
    } else {
        try {
            relay_save_credential($_POST);
            $_SESSION['relay_flash'] = ['class' => 'success', 'text' => t('Zapisano dane dostępowe. Agent pobierze je przy następnym kontakcie z portalem.')];
        } catch (Throwable $e) {
            $_SESSION['relay_flash'] = ['class' => 'danger', 'text' => td($e->getMessage())];
        }
    }
    redirect('index.php?page=relay_hosts#hosts');
}
$flash = $_SESSION['relay_flash'] ?? null;
unset($_SESSION['relay_flash']);

$hostRows = db()->query('SELECT o.source_label, o.seen_via, o.ping_ok, o.ttl, o.checked_at,
        d.id, d.ip, d.mac, d.vendor, d.hostname, d.os_guess, d.device_kind, d.status, d.entity_type, d.entity_id, d.net
    FROM discovered_host_observations o
    JOIN discovered_hosts d ON d.id = o.discovered_host_id
    WHERE o.source_label LIKE \'agent %\'
    ORDER BY o.source_label, INET_ATON(d.ip) LIMIT 500')->fetchAll(PDO::FETCH_ASSOC);
foreach ($hostRows as &$hostRow) {
    $hostRow['agent_id'] = substr((string) $hostRow['source_label'], 6);
}
unset($hostRow);
$credByHost = [];
foreach (db()->query('SELECT * FROM relay_credentials')->fetchAll(PDO::FETCH_ASSOC) as $cred) {
    $credByHost[$cred['agent_id'] . '|' . $cred['ip']] = $cred;
}
// Konsola: tylko hosty z otwartym SSH/Telnet widzianym przez agenta albo z zapisanym loginem SSH.
$consoleHosts = [];
foreach (db()->query('SELECT ip_address, seen_from FROM discovered_ports WHERE state = "open" AND port IN (22, 23) AND seen_from LIKE "agent %"')->fetchAll(PDO::FETCH_ASSOC) as $p) {
    $consoleHosts[substr((string) $p['seen_from'], 6) . '|' . $p['ip_address']] = true;
}
layout_add_style('assets/vendor/xterm/xterm.css');
layout_add_script('assets/vendor/xterm/xterm.js');
layout_add_script('assets/term.js?v=20261219-lang3');
ob_start();
?>
<?php if ($flash): ?>
<div class="alert alert-<?= e($flash['class']) ?>"><?= e($flash['text']) ?></div>
<?php endif; ?>
<div class="card" id="hosts">
    <div class="card-header font-weight-bold"><i class="fas fa-network-wired mr-1"></i><?= te('Wykryte hosty') ?> (<?= count($hostRows) ?>)</div>
    <div class="card-body p-0">
        <?php if (!$hostRows): ?>
            <div class="p-3 text-muted"><?= te('Brak wykrytych hostów.') ?></div>
        <?php else: ?>
            <div class="table-responsive">
                <table class="table table-sm mb-0">
                    <thead><tr><th><?= te('Agent') ?></th><th><?= te('Adres IP') ?></th><th>MAC</th><th><?= te('Nazwa / system') ?></th><th><?= te('Ping') ?></th><th><?= te('Ostatnio widziany') ?></th><th><?= te('Konsola') ?></th><th><?= te('Dane dostępowe') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($hostRows as $n => $row):
                        $cred = $credByHost[$row['agent_id'] . '|' . $row['ip']] ?? null;
                        $collapseId = 'cred-' . $n;
                        $pingText = $row['ping_ok'] === null ? '-' : ((int) $row['ping_ok'] === 1 ? t('tak') . ($row['ttl'] ? ', TTL ' . (int) $row['ttl'] : '') : t('nie (tylko ARP)'));
                        $nameText = trim(implode(' / ', array_filter([(string) $row['hostname'], td((string) $row['os_guess'])])));
                    ?>
                        <tr>
                            <td>
                                <?= e($row['agent_id']) ?>
                                <div class="text-muted small"><?= e((string) $row['seen_via']) ?></div>
                            </td>
                            <td><?= e($row['ip']) ?></td>
                            <td><?= e($row['mac'] ?: '-') ?></td>
                            <td><?= e($nameText !== '' ? $nameText : '-') ?></td>
                            <td><?= e($pingText) ?></td>
                            <td><?= e((string) $row['checked_at']) ?></td>
                            <td class="text-nowrap"><?= isset($consoleHosts[$row['agent_id'] . '|' . $row['ip']]) || ($cred['connection_type'] ?? '') === 'ssh' ? term_console_html((string) $row['ip'], $csrf, 'sysmonTermOpen', (string) $row['agent_id'], $row['entity_type'] ? $row['entity_type'] . ':' . (int) $row['entity_id'] : 'discovered_hosts:' . (int) $row['id']) : '<span class="text-muted small">-</span>' ?></td>
                            <td>
                                <?php if ($cred): ?>
                                    <span class="badge badge-success"><?= e($cred['device_type']) ?> / <?= e($cred['connection_type']) ?>:<?= (int) $cred['port'] ?></span>
                                    <span class="text-muted small"><?= e($cred['username']) ?></span>
                                <?php else: ?>
                                    <span class="text-muted small"><?= te('brak') ?></span>
                                <?php endif; ?>
                                <?php if ($canManage): ?>
                                    <button class="btn btn-sm btn-outline-secondary ml-1" type="button" data-toggle="collapse" data-target="#<?= e($collapseId) ?>"><?= te('Edytuj') ?></button>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <?php if ($canManage): ?>
                        <tr class="collapse" id="<?= e($collapseId) ?>">
                            <td colspan="8">
                                <form method="post" action="index.php?page=relay_hosts" class="form-row align-items-end">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                    <input type="hidden" name="action" value="save_cred">
                                    <input type="hidden" name="agent_id" value="<?= e($row['agent_id']) ?>">
                                    <input type="hidden" name="ip" value="<?= e($row['ip']) ?>">
                                    <div class="col-md-2 mb-2">
                                        <label class="small mb-0"><?= te('Typ') ?></label>
                                        <select class="form-control form-control-sm" name="device_type">
                                            <?php foreach (['linux', 'esxi', 'proxmox', 'windows', 'cisco', 'mikrotik', 'fortigate'] as $t): ?>
                                                <option value="<?= e($t) ?>" <?= ($cred['device_type'] ?? '') === $t ? 'selected' : '' ?>><?= e($t) ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <div class="col-md-2 mb-2">
                                        <label class="small mb-0"><?= te('Połączenie') ?></label>
                                        <select class="form-control form-control-sm" name="connection_type">
                                            <option value="ssh" <?= ($cred['connection_type'] ?? 'ssh') === 'ssh' ? 'selected' : '' ?>>SSH</option>
                                            <option value="api" <?= ($cred['connection_type'] ?? '') === 'api' ? 'selected' : '' ?>>API (HTTPS)</option>
                                        </select>
                                    </div>
                                    <div class="col-md-1 mb-2">
                                        <label class="small mb-0"><?= te('Port') ?></label>
                                        <input class="form-control form-control-sm" name="port" type="number" min="1" max="65535" value="<?= (int) ($cred['port'] ?? 22) ?>">
                                    </div>
                                    <div class="col-md-2 mb-2">
                                        <label class="small mb-0"><?= te('Login') ?></label>
                                        <input class="form-control form-control-sm" name="username" value="<?= e($cred['username'] ?? '') ?>" autocomplete="off">
                                    </div>
                                    <div class="col-md-2 mb-2">
                                        <label class="small mb-0"><?= te('Hasło') ?></label>
                                        <input class="form-control form-control-sm" name="password" type="password" value="" autocomplete="new-password" placeholder="<?= $cred ? te('bez zmian, jeśli puste') : '' ?>">
                                    </div>
                                    <div class="col-md-2 mb-2">
                                        <div class="custom-control custom-checkbox">
                                            <input class="custom-control-input" type="checkbox" id="vt-<?= $n ?>" name="verify_tls" value="1" <?= !empty($cred['verify_tls']) ? 'checked' : '' ?>>
                                            <label class="custom-control-label small" for="vt-<?= $n ?>"><?= te('Sprawdzaj certyfikat') ?></label>
                                        </div>
                                        <button class="btn btn-sm btn-primary mt-1" type="submit"><?= te('Zapisz') ?></button>
                                    </div>
                                </form>
                            </td>
                        </tr>
                        <?php endif; ?>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>
</div>
<?php
render_layout(t('Wykryte hosty przez agenty'), (string) ob_get_clean(), 'relay');

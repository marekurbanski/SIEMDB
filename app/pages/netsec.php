<?php

/** Bezpieczeństwo sieci: wszystkie routery, przełączniki i zapory - ustawienia, zmiany konfiguracji i logi. */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $device = (int) ($_POST['device'] ?? 0);
    page_action(entity_url('network_devices', $device, 'tab-nd-security'), function (string $action) use ($device): array {
        if (!in_array($action, ['accept', 'unaccept'], true)) {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        if (!user_can('view', 'network_devices', $device) || !user_can('edit', 'network_devices', $device)) {
            throw new RuntimeException(t('Brak uprawnień.'));
        }
        $pdo = db();
        $risk = (string) ($_POST['risk'] ?? '');
        $accept = $action === 'accept';
        $stmt = $pdo->prepare('UPDATE netsec_risks SET accepted_at = ' . ($accept ? 'NOW()' : 'NULL') . ', accepted_by = ?, accepted_note = ? WHERE network_device_id = ? AND risk = ?');
        $stmt->execute([$accept ? (string) (current_user()['name'] ?? '') : null, $accept ? (mb_substr(trim((string) ($_POST['note'] ?? '')), 0, 500) ?: null) : null, $device, $risk]);
        if ($stmt->rowCount() < 1) {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        log_event('data', 'netsec_' . $action, 'Urządzenie sieciowe #' . $device . ': ' . $risk);
        $min = SIEM_LEVELS[(string) setting_get('siem_min_level', 'medium')] ?? 2;
        $left = $pdo->prepare('SELECT level FROM netsec_risks WHERE network_device_id = ? AND accepted_at IS NULL');
        $left->execute([$device]);
        if ($accept && !array_filter($left->fetchAll(PDO::FETCH_COLUMN), fn ($level) => SIEM_LEVELS[$level] >= $min)) {
            netsec_risk_incident_close($pdo, $device);
        }
        return [t('Zapisano.')];
    });
}

$rows = array_filter(db()->query("SELECT d.id, d.name, d.vendor, d.model, d.management_ip, s.checked_at, s.log_at,
        (SELECT GROUP_CONCAT(r.level) FROM netsec_risks r WHERE r.network_device_id = d.id AND r.accepted_at IS NULL) AS levels,
        (SELECT MAX(c.created_at) FROM netsec_configs c WHERE c.network_device_id = d.id AND c.diff IS NOT NULL) AS changed_at
    FROM network_devices d LEFT JOIN netsec_state s ON s.network_device_id = d.id ORDER BY d.name")->fetchAll(), fn ($r) => user_can('view', 'network_devices', (int) $r['id']));
ob_start();
?>
<?= flash_render() ?>
<p class="text-muted"><?= te('Portal przy każdym skanie pobiera konfigurację, porównuje ją z poprzednią i ocenia ustawienia. Na urządzeniach nic się nie instaluje.') ?></p>
<div class="card"><div class="card-body table-responsive p-0">
    <?php if (!$rows): ?><p class="p-3 mb-0 text-muted"><?= te('Brak urządzeń sieciowych.') ?></p><?php else: ?>
    <table class="table table-hover mb-0 sysmon-data-table" data-page-size="50">
        <thead><tr><th><?= te('Urządzenie') ?></th><th><?= te('Producent') ?></th><th><?= te('Niebezpieczne ustawienia') ?></th><th><?= te('Ostatnia zmiana konfiguracji') ?></th><th><?= te('Ostatni log') ?></th><th><?= te('Dokąd ma wysyłać logi') ?></th><th><?= te('Sprawdzono') ?></th></tr></thead>
        <tbody>
        <?php foreach ($rows as $r): $levels = array_count_values(array_filter(explode(',', (string) $r['levels']))); ?>
            <tr>
                <td class="text-wrap"><a href="<?= e(entity_url('network_devices', (int) $r['id'], 'tab-nd-security')) ?>"><strong><?= e($r['name']) ?></strong></a></td>
                <td><?= e(trim($r['vendor'] . ' ' . $r['model'])) ?></td>
                <td><?php if (!$r['checked_at']): ?><span class="text-muted"><?= te('brak konfiguracji') ?></span><?php elseif (!$levels): ?><?= badge(t('nie znaleziono'), 'success') ?><?php else: foreach (array_reverse(array_keys(SIEM_LEVELS)) as $level): if (isset($levels[$level])): ?><?= $levels[$level] ?>× <?= siem_level_badge($level) ?> <?php endif; endforeach; endif; ?></td>
                <td class="text-nowrap"><?= e($r['changed_at'] ?? '–') ?></td>
                <td class="text-nowrap"><?= $r['log_at'] ? e($r['log_at']) : '<span class="text-muted">' . te('nie przychodzą') . '</span>' ?></td>
                <td class="text-wrap"><a href="<?= e(entity_url('network_devices', (int) $r['id'], 'tab-nd-security')) ?>"><?= e(syslog_endpoint_text(syslog_endpoint_for_device($r))) ?></a></td>
                <td class="text-nowrap"><?= e($r['checked_at'] ?? '–') ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php endif; ?>
</div></div>
<?php
render_layout(t('Bezpieczeństwo sieci'), (string) ob_get_clean(), 'netsec');

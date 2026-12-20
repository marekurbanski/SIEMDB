<?php

/** Alarmy: co jest teraz poza normą, wszystkie monitorowane wartości i historia. */

$visible = fn (array $rows) => array_values(array_filter($rows, fn ($r) => isset(MONITOR_TYPES[$r['entity_type']]) && user_can('view', (string) $r['entity_type'], (int) $r['entity_id'])));
$monitors = $visible(db()->query("SELECT m.*, (SELECT GROUP_CONCAT(n.name ORDER BY n.name SEPARATOR ', ') FROM monitor_notifications mn JOIN notifications n ON n.id = mn.notification_id WHERE mn.monitor_id = m.id) AS notification_names
    FROM monitors m ORDER BY m.state = 'alert' DESC, m.state_since DESC, m.label")->fetchAll());
$events = $visible(db()->query('SELECT * FROM alert_events ORDER BY id DESC LIMIT 500')->fetchAll());
$units = array_column($monitors, null, 'id');
$link = fn (array $r) => '<a href="' . e(entity_url((string) $r['entity_type'], (int) $r['entity_id'])) . '"><strong>' . e(entity_display_name((string) $r['entity_type'], (int) $r['entity_id'])) . '</strong></a>';
$types = power_entity_types();
$stateBadge = fn (string $s) => badge(...(['alert' => [t('alarm'), 'danger'], 'ok' => [t('w normie'), 'success']][$s] ?? [t('czeka na odczyt'), 'secondary']));
$valueText = function (array $m): string {
    return $m['cur_value'] === null ? t('brak w skanie') : monitor_show($m, $m['cur_value'], 80);
};
ob_start();
?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Monitorowane wartości') ?></h3></div>
    <div class="card-body table-responsive p-0">
        <?php if (!$monitors): ?><p class="p-3 mb-0 text-muted"><?= te('Nic jeszcze nie jest monitorowane. Otwórz urządzenie i kliknij dzwonek przy wartości albo zakładkę „Monitorowanie”.') ?></p><?php else: ?>
        <table class="table table-hover mb-0 sysmon-data-table" data-page-size="50">
            <thead><tr><th><?= te('Stan') ?></th><th><?= te('Element') ?></th><th><?= te('Wartość') ?></th><th><?= te('Teraz') ?></th><th><?= te('Warunki') ?></th><th><?= te('Wzorzec') ?></th><th><?= te('Od kiedy') ?></th><th><?= te('Powiadomienia') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($monitors as $m): ?>
                <?php $m['conditions'] = json_decode((string) $m['conditions'], true) ?: []; ?>
                <tr class="<?= $m['state'] === 'alert' ? 'table-danger' : '' ?>">
                    <td><?= $stateBadge((string) $m['state']) ?></td>
                    <td><?= $link($m) ?><br><small class="text-muted"><?= e($types[$m['entity_type']][1] ?? '') ?></small></td>
                    <td class="text-wrap"><?= e(monitor_label((string) $m['param'], $m['label'])) ?></td>
                    <td class="text-wrap"><?= e($valueText($m)) ?></td>
                    <td><?= e(monitor_conditions_text($m)) ?></td>
                    <td class="text-wrap"><?= e(monitor_show($m, $m['ref_value'])) ?></td>
                    <td class="text-nowrap"><?= e((string) $m['state_since']) ?></td>
                    <td class="text-wrap"><?= $m['notification_names'] ? e($m['notification_names']) : '<span class="text-muted">' . te('tylko w portalu') . '</span>' ?></td>
                    <td><?= monitor_bell((string) $m['entity_type'], (int) $m['entity_id'], (string) $m['param']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <?php endif; ?>
    </div>
</div>
<?php if ($events): ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Historia alarmów') ?></h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="25">
            <thead><tr><th><?= te('Czas') ?></th><th><?= te('Stan') ?></th><th><?= te('Element') ?></th><th><?= te('Wartość') ?></th><th><?= te('Odczyt') ?></th><th><?= te('Warunek') ?></th></tr></thead>
            <tbody>
            <?php foreach ($events as $event): ?>
                <?php $m = $units[$event['monitor_id']] ?? null; ?>
                <tr>
                    <td class="text-nowrap"><?= e($event['created_at']) ?></td>
                    <td><?= $stateBadge((string) $event['state']) ?></td>
                    <td><?= $link($event) ?></td>
                    <td class="text-wrap"><?= e(monitor_label((string) ($m['param'] ?? ''), $event['label'])) ?></td>
                    <td class="text-wrap"><?= e($m ? $valueText(['cur_value' => $event['value']] + $m) : mb_strimwidth((string) $event['value'], 0, 80, '…')) ?></td>
                    <td class="text-wrap"><?= e(mb_strimwidth((string) $event['reason'], 0, 80, '…')) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif;
render_layout(t('Alarmy'), (string) ob_get_clean(), 'alerts');

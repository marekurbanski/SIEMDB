<?php

// Połącz - to ten sam host: porównanie zaznaczonych maszyn wirtualnych i wybór wpisu, który zostaje.
$back = 'index.php?page=entity&type=virtual_machines';
$ids = array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_POST['ids'] ?? $_GET['ids'] ?? ''))), fn ($id) => $id > 0)));
$fail = function (string $text) use ($back): never {
    $_SESSION['entity_error'] = $text;
    redirect($back);
};
if (count($ids) < 2 || count($ids) > 10) {
    $fail(t('Zaznacz od 2 do 10 wpisów tego samego hosta.'));
}
foreach ($ids as $id) {
    if (!user_can('view', 'virtual_machines', $id) || !user_can('edit', 'virtual_machines', $id) || !user_can('delete', 'virtual_machines', $id)) {
        $fail(t('Do połączenia wpisów potrzebne jest prawo edycji i usuwania każdego z nich.'));
    }
}
$pdo = db();
$stmt = $pdo->prepare('SELECT v.*, h.name AS hypervisor_name FROM virtual_machines v JOIN hypervisors h ON h.id = v.hypervisor_id WHERE v.id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') ORDER BY v.id');
$stmt->execute($ids);
$rows = array_column($stmt->fetchAll(PDO::FETCH_ASSOC), null, 'id');
if (count($rows) < 2) {
    $fail(t('Jeden z wpisów już nie istnieje.'));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $mainId = (int) ($_POST['main'] ?? 0);
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $fail(t('Sesja formularza wygasła – odśwież listę i spróbuj ponownie.'));
    }
    if (!isset($rows[$mainId])) {
        $fail(t('Wybierz wpis, który ma zostać.'));
    }
    $choice = [];
    foreach ((array) ($_POST['field'] ?? []) as $field => $fromId) {
        if (isset($rows[(int) $fromId])) {
            $choice[(string) $field] = (int) $fromId;
        }
    }
    // Odrzucamy tylko to, co formularz pokazał jako zaznaczone, a użytkownik odznaczył.
    $drop = [];
    foreach ((array) ($_POST['offered'] ?? []) as $item) {
        [$code, $fromId] = array_pad(explode(':', (string) $item, 2), 2, '');
        if (isset(vm_merge_groups_data()[$code], $rows[(int) $fromId]) && !in_array($item, (array) ($_POST['keep'] ?? []), true)) {
            $drop[] = [$code, (int) $fromId];
        }
    }
    try {
        vm_merge_all($pdo, $mainId, $rows, $choice, $drop);
    } catch (Throwable $e) {
        error_log('sysmon: łączenie maszyn: ' . $e->getMessage());
        $fail(t('Nie udało się połączyć wpisów') . ': ' . $e->getMessage());
    }
    $_SESSION['entity_notice'] = t('Wpisy połączone. Zostaje: {name}.', ['name' => row_label($mainId, 'virtual_machines', 'name')]);
    redirect($back . '&action=edit&id=' . $mainId);
}

$macs = array_intersect_key(vm_merge_macs($pdo), $rows);
$common = count($macs) === count($rows) ? array_keys(array_intersect_key(...array_values($macs))) : [];
$main = vm_merge_default_main(array_values($rows));
$fields = [
    t('Wirtualizator') => fn ($r) => $r['hypervisor_name'] === 'agent-discovered' ? t('nieznany (wpis z agenta)') : $r['hypervisor_name'],
    t('Adresy MAC') => fn ($r) => implode(', ', array_keys($macs[$r['id']] ?? [])),
    t('Ostatni skan agenta') => fn ($r) => $r['last_agent_scan_at'],
    t('Ostatni skan wirtualizatora') => fn ($r) => $r['last_hypervisor_scan_at'],
    t('Dodano') => fn ($r) => $r['created_at'],
];
$show = fn (string $field, array $meta, $value) => match (true) {
    $value === null || $value === '' => '',
    ($meta['type'] ?? '') === 'select' => row_label((int) $value, $meta['ref'], $meta['label_field'] ?? 'name'),
    ($meta['type'] ?? '') === 'select_static' => td((string) ($meta['options'][$value] ?? $value)),
    default => (string) $value,
};
ob_start(); ?>
<form method="post" action="index.php?page=vm_merge" class="card">
    <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="ids" value="<?= e(implode(',', array_keys($rows))) ?>">
    <div class="card-body">
        <?php if ($common): ?>
            <div class="alert alert-success"><i class="fas fa-check mr-1"></i><?= te('Wpisy mają wspólny adres MAC, więc to najpewniej ten sam host') ?>: <?= e(implode(', ', $common)) ?></div>
        <?php else: ?>
            <div class="alert alert-danger"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('Wpisy nie mają wspólnego adresu MAC. Sprawdź, czy to na pewno ten sam host.') ?></div>
        <?php endif; ?>
        <p><?= te('U góry wybierz wpis, który zostaje: od niego zależy wirtualizator, numer i historia dostępności. Niżej wskaż, z którego wpisu wziąć każdą wartość i które dane zachować. Agent, skanowanie i aplikacje przechodzą zawsze.') ?></p>
        <div class="table-responsive"><table class="table table-bordered">
            <thead><tr><th></th><?php foreach ($rows as $row): ?><th><div class="custom-control custom-radio"><input class="custom-control-input" type="radio" id="m<?= (int) $row['id'] ?>" name="main" data-merge-main="<?= (int) $row['id'] ?>" value="<?= (int) $row['id'] ?>"<?= (int) $row['id'] === $main ? ' checked' : '' ?>><label class="custom-control-label" for="m<?= (int) $row['id'] ?>"><?= e($row['name']) ?> <small class="text-muted">#<?= (int) $row['id'] ?></small></label></div></th><?php endforeach; ?></tr></thead>
            <tbody><?php foreach ($fields as $label => $value): ?><tr><th class="text-nowrap"><?= e($label) ?></th><?php foreach ($rows as $row): ?><td class="text-wrap"><?= e((string) ($value($row) ?: '–')) ?></td><?php endforeach; ?></tr><?php endforeach; ?></tbody>
            <tbody><tr class="bg-light"><th colspan="<?= count($rows) + 1 ?>"><?= te('Wartości – weź z') ?></th></tr>
            <?php foreach (vm_merge_fields() as $field => $meta): ?>
                <?php $values = array_map(fn ($r) => $show($field, $meta, $r[$field] ?? null), $rows); ?>
                <?php if (count(array_unique($values)) < 2) { continue; } ?>
                <?php $from = $values[$main] !== '' ? $main : array_key_first(array_filter($values, fn ($v) => $v !== '')); ?>
                <tr><th class="text-nowrap"><?= e($meta['label']) ?></th><?php foreach ($values as $id => $value): ?><td class="text-wrap"><div class="custom-control custom-radio"><input class="custom-control-input" type="radio" id="f-<?= e($field) ?>-<?= $id ?>" name="field[<?= e($field) ?>]" value="<?= $id ?>" data-merge-from="<?= $id ?>"<?= $value === '' ? ' data-empty="1"' : '' ?><?= $id === $from ? ' checked' : '' ?>><label class="custom-control-label font-weight-normal" for="f-<?= e($field) ?>-<?= $id ?>"><?= $value === '' ? '<span class="text-muted">' . te('puste') . '</span>' : e(mb_strimwidth($value, 0, 160, '…')) ?></label></div></td><?php endforeach; ?></tr>
            <?php endforeach; ?></tbody>
            <tbody><tr class="bg-light"><th colspan="<?= count($rows) + 1 ?>"><?= te('Dane do zachowania (odznaczone zostaną usunięte)') ?></th></tr>
            <?php foreach (vm_merge_groups_data() as $code => $group): ?>
                <?php $content = array_map(fn ($r) => vm_merge_group_content($pdo, $group, (int) $r['id']), $rows); ?>
                <?php if (!array_sum(array_column($content, 0))) { continue; } ?>
                <tr><th class="text-nowrap"><?= e($group[0]) ?></th><?php foreach ($content as $id => [$count, $names]): ?><td class="text-wrap"><?php if ($count): ?><input type="hidden" name="offered[]" value="<?= $code ?>:<?= $id ?>"><div class="custom-control custom-checkbox"><input class="custom-control-input" type="checkbox" id="k-<?= $code ?>-<?= $id ?>" name="keep[]" value="<?= $code ?>:<?= $id ?>" checked><label class="custom-control-label font-weight-normal" for="k-<?= $code ?>-<?= $id ?>"><?= $count ?><?= $names ? ': ' . e(implode(', ', $names)) . ($count > count($names) ? '…' : '') : '' ?></label></div><?php else: ?><span class="text-muted">–</span><?php endif; ?></td><?php endforeach; ?></tr>
            <?php endforeach; ?></tbody>
        </table></div>
        <p class="text-muted mb-0"><?= te('Pozostałe wpisy znikną razem ze swoją historią dostępności. Tego nie da się cofnąć.') ?> <?= te('To, co uzupełnia skan (IP, system, CPU, RAM, porty, konta), następny skan ustawi od nowa.') ?></p>
    </div>
    <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-compress-arrows-alt mr-1"></i><?= te('Połącz wpisy') ?></button> <a class="btn btn-default" href="<?= e($back) ?>"><?= te('Anuluj') ?></a></div>
</form>
<?php
render_layout(t('Połącz – to ten sam host'), (string) ob_get_clean());

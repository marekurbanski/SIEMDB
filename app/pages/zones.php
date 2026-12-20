<?php

/** Zapis sieci należących do strefy (formularz na karcie strefy). */

$zone = (int) ($_POST['zone'] ?? 0);
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset(zones_all()[$zone])) {
    redirect('index.php?page=entity&type=network_zones');
}
page_action(entity_url('network_zones', $zone, 'tab-networks'), function (string $action) use ($zone): array {
    if ($action !== 'networks') {
        throw new RuntimeException(t('Nieznana akcja.'));
    }
    $checked = array_fill_keys(array_map('intval', (array) ($_POST['networks'] ?? [])), true);
    $set = db()->prepare('UPDATE networks SET zone_id = ? WHERE id = ? AND NOT (zone_id <=> ?)');
    $clear = db()->prepare('UPDATE networks SET zone_id = NULL WHERE id = ? AND zone_id = ?');
    $changed = 0;
    // Tylko sieci, które były na formularzu: sieć dodana w międzyczasie zostaje bez zmian.
    foreach (array_unique(array_map('intval', (array) ($_POST['shown'] ?? []))) as $id) {
        if (!user_can('view', 'networks', $id) || !user_can('edit', 'networks', $id)) {
            continue;
        }
        $stmt = isset($checked[$id]) ? $set : $clear;
        $stmt->execute(isset($checked[$id]) ? [$zone, $id, $zone] : [$id, $zone]);
        $changed += $stmt->rowCount();
    }
    log_event('data', 'zone_networks', 'Strefa sieciowa „' . zones_all()[$zone]['name'] . '”: zmieniono sieci (' . $changed . ')');
    return [$changed ? t('Zapisano. Zmienionych sieci: {count}.', ['count' => $changed]) : t('Nic się nie zmieniło.')];
});

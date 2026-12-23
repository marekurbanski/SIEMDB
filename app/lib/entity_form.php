<?php

/**
 * Formularz danych elementu (pola z app/config/entities.php) - na karcie elementu i w karcie wykrytego hosta
 * powiązanego z elementem. Zapis idzie zawsze na stronę elementu.
 */
function entity_edit_form_html(string $type, int $id, array $row): string
{
    $def = entity_definition($type);
    if (!$def) {
        return '';
    }
    $handler = (string) ($def['handler'] ?? '');
    ob_start();
    ?>
    <div class="card <?= $id ? 'card-outline card-secondary mb-0' : '' ?>">
        <div class="card-header">
            <h3 class="card-title"><?= $id ? te('Edycja') : te('Nowy wpis') ?>: <?= e($def['singular']) ?></h3>
        </div>
        <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=<?= $id ? 'edit&id=' . (int) $id : 'new' ?>"<?= $handler !== '' ? ' enctype="multipart/form-data"' : '' ?>>
            <?php if ($handler !== ''): ?><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><?php endif; ?>
            <div class="card-body">
                <div class="row">
                    <?php foreach ($def['fields'] as $field => $meta): ?>
                        <?php if (!empty($meta['hidden'])) { continue; } ?>
                        <div class="<?= in_array($meta['type'] ?? '', ['textarea', 'html'], true) ? 'col-md-12' : 'col-md-6' ?>">
                            <div class="form-group">
                                <label for="<?= e($field) ?>"><?= e($meta['label']) ?></label>
                                <?= render_field($field, $meta, $row[$field] ?? null) ?>
                                <?php if (!empty($meta['help'])): ?><small class="form-text text-muted"><?= e($meta['help']) ?></small><?php endif; ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
                <?= $handler !== '' ? ($handler . '_form_extra')((int) $id, $row) : '' ?>
            </div>
            <div class="card-footer">
                <?php if (!$id || user_can('edit', $type, (int) $id)): ?>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
                    <a href="index.php?page=entity&type=<?= e($type) ?>" class="btn btn-default"><?= te('Anuluj') ?></a>
                <?php else: ?>
                    <span class="text-muted"><i class="fas fa-lock mr-1"></i><?= te('Tylko podgląd - nie masz prawa edycji tego elementu.') ?></span>
                <?php endif; ?>
            </div>
        </form>
    </div>
    <?php
    return (string) ob_get_clean();
}

/**
 * Karta wykrytego hosta jako osobna strona z zakładkami: najpierw „Host” (dane z wykrywania), potem - gdy host jest
 * powiązany z elementem ewidencji - zakładki tego elementu (dane i edycja, projekty, zadania, dokumentacja, dostępność,
 * bezpieczeństwo, konsola, RCE, położenie, osoby i licencje, zdjęcia, monitorowanie). Host bez elementu dostaje
 * zakładkę „Ewidencja” z utworzeniem albo powiązaniem elementu - wtedy pojawią się te zakładki.
 */
function render_discovery_host_page(array $host, string $hostHtml, string $inventoryForms, string $baseUrl): string
{
    $type = (string) ($host['entity_type'] ?? '');
    $id = (int) ($host['entity_id'] ?? 0);
    $tabs = [['key' => 'host', 'label' => t('Host'), 'icon' => 'fas fa-search-plus', 'html' => $hostHtml, 'count' => null]];
    $row = [];
    if ($type !== '' && $id > 0 && entity_definition($type)) {
        $stmt = db()->prepare('SELECT * FROM ' . entity_definition($type)['table'] . ' WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch() ?: [];
    }
    $element = '';
    if ($row && user_can('view', $type, $id)) {
        $element = entity_link($type, $id);
        foreach (entity_detail_tabs($type, $id, entity_edit_form_html($type, $id, $row), $row) as $tab) {
            $tabs[] = $tab;
        }
    } elseif ($row) {
        $element = entity_link($type, $id);
    } else {
        $html = '<p>' . te('Projekty, zadania, dokumentacja, dostępność, monitorowanie, położenie, osoby i licencje, zdjęcia, bezpieczeństwo i RCE prowadzi się dla elementów ewidencji. Element nie wymaga dostępu do urządzenia – wystarczy go utworzyć z tego hosta albo powiązać z istniejącym. Wtedy te zakładki pojawią się tutaj, obok danych hosta.') . '</p>';
        $html .= $inventoryForms !== '' ? $inventoryForms : '<p class="text-muted">' . te('Element w ewidencji może utworzyć osoba z prawem zarządzania ewidencją.') . '</p>';
        $tabs[] = ['key' => 'inventory', 'label' => t('Ewidencja'), 'icon' => 'fas fa-database', 'html' => $html, 'count' => null];
    }
    $title = e((string) $host['ip']) . ($host['hostname'] ? ' · ' . e((string) $host['hostname']) : '');
    $zones = zones_badges('discovered_hosts', (int) $host['id']);
    return '<div id="host-form"><div class="d-flex flex-wrap align-items-center mb-3">'
        . '<a class="btn btn-sm btn-default mr-3" href="' . e($baseUrl) . '"><i class="fas fa-chevron-left mr-1"></i>' . te('Wykryte hosty') . '</a>'
        . '<h4 class="mb-0"><i class="fas fa-search-plus mr-1 text-muted"></i>' . $title . '</h4>'
        . '<span class="text-muted ml-2">' . te('Wykryty host') . '</span>'
        . ($element !== '' ? '<span class="ml-3"><span class="text-muted small mr-1">' . te('Element w ewidencji') . ':</span>' . $element . '</span>' : '')
        . ($zones !== '' ? '<span class="ml-3"><span class="text-muted small mr-1">' . te('Strefy sieciowe') . ':</span>' . $zones . '</span>' : '')
        . found_by_header('discovered_hosts', $host)
        . '</div>' . render_detail_tabs($tabs) . '</div>';
}

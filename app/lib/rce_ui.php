<?php

/** RCE - widoki: historia zleceń na karcie elementu i odnośniki do wyboru skryptów. */

/** Adres ekranu wyboru skryptów dla zaznaczonych elementów (z listy tabelarycznej). */
function rce_pick_url(string $type, array $ids): string
{
    $ids = array_values(array_unique(array_filter(array_map('intval', $ids), fn ($v) => $v > 0)));
    return 'index.php?page=rce&action=pick&type=' . rawurlencode($type) . '&ids=' . rawurlencode(implode(',', $ids));
}

/** Link do elementu (ewidencja albo wykryty host). */
function rce_element_link(string $type, int $id, string $name): string
{
    $label = e($name !== '' ? $name : $type . ' #' . $id);
    if ($type === 'discovered_hosts') {
        return '<a href="index.php?page=discovery&host=' . $id . '#host-form">' . $label . '</a>';
    }
    return '<a href="index.php?page=entity&type=' . e($type) . '&id=' . $id . '">' . $label . '</a>';
}

/** Tabela zleceń: czas, skrypt, element, droga, status, wynik (rozwijany), kto. */
function render_rce_runs_table(array $runs, bool $showElement = true): string
{
    if (!$runs) {
        return '<div class="p-3 text-muted">' . te('Brak zleceń.') . '</div>';
    }
    static $credNames = null;
    $credNames ??= db()->query('SELECT id, name FROM rce_credentials')->fetchAll(PDO::FETCH_KEY_PAIR);
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-striped mb-0 sysmon-data-table" data-page-size="50" data-view="rce:runs<?= $showElement ? '' : ':element' ?>">
            <thead><tr>
                <th><?= te('Kiedy') ?></th><th><?= te('Skrypt') ?></th>
                <?php if ($showElement): ?><th><?= te('Element') ?></th><?php endif; ?>
                <th><?= te('Droga') ?></th><th><?= te('Status') ?></th><th><?= te('Wynik') ?></th><th><?= te('Kto zlecił') ?></th>
            </tr></thead>
            <tbody>
            <?php foreach ($runs as $run): ?>
                <tr>
                    <td class="text-nowrap small"><?= e((string) $run['requested_at']) ?>
                        <?php if (!empty($run['finished_at'])): ?><div class="text-muted"><?= te('koniec') ?> <?= e((string) $run['finished_at']) ?></div><?php endif; ?></td>
                    <td>
                        <a href="index.php?page=rce&view=runs&script=<?= (int) $run['script_id'] ?>"><?= e((string) $run['script_name']) ?></a>
                        <div class="small text-muted"><?= e(RCE_KINDS[$run['device_kind']] ?? (string) $run['device_kind']) ?> · <?= e(RCE_CONNECTIONS[$run['script_connection']] ?? (string) $run['script_connection']) ?></div>
                    </td>
                    <?php if ($showElement): ?>
                    <td><?= rce_element_link((string) $run['element_type'], (int) $run['element_id'], (string) $run['element_name']) ?>
                        <div class="small text-muted"><?= e((string) $run['ip']) ?><?= $run['device_version'] ? ' · ' . e((string) $run['device_version']) : '' ?></div></td>
                    <?php endif; ?>
                    <td class="small"><?= rce_route_label($run) ?><?= $run['port'] ? '<div class="text-muted">port ' . (int) $run['port'] . '</div>' : '' ?>
                        <?php if (!empty($run['credential_id'])): ?><div class="text-muted"><i class="fas fa-key mr-1"></i><?= e((string) ($credNames[(int) $run['credential_id']] ?? t('usunięty zestaw'))) ?></div><?php endif; ?></td>
                    <td><?= rce_status_badge((string) $run['status']) ?>
                        <?php if (!empty($run['message'])): ?><div class="small text-muted"><?= e(td((string) $run['message'])) ?></div><?php endif; ?></td>
                    <td style="min-width:220px">
                        <?php if ((string) $run['output'] !== ''): ?>
                            <details><summary class="small"><?= te('pokaż wynik') ?></summary>
                                <pre class="small bg-light p-2 mb-0" style="max-height:320px;overflow:auto;white-space:pre-wrap"><?= e((string) $run['output']) ?></pre>
                            </details>
                        <?php else: ?><span class="small text-muted">-</span><?php endif; ?>
                    </td>
                    <td class="small"><?= e((string) $run['requested_by']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Zakładka „RCE” na karcie urządzenia: historia zleceń dla tego elementu i przycisk nowego zlecenia. */
function render_rce_device_panel(string $type, int $id): string
{
    if (!user_has('manage_inventory')) {
        return '<div class="p-3 text-muted">' . te('Brak uprawnienia do RCE.') . '</div>';
    }
    $runs = rce_history_for($type, $id);
    $button = '<div class="p-3 border-bottom"><a class="btn btn-sm btn-warning" href="' . e(rce_pick_url($type, [$id])) . '">'
         . '<i class="fas fa-code mr-1"></i>' . te('Uruchom skrypt RCE na tym elemencie') . '</a></div>';
    return $button . render_rce_runs_table($runs, false);
}

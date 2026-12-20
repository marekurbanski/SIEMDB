<?php

/**
 * Wyszukiwarka: podpowiedzi (format=json) i pełna strona wyników.
 */

$q = trim((string) ($_GET['q'] ?? ''));

if (($_GET['format'] ?? '') === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    $items = [];
    foreach (search_run($q, 10, 5) as $r) {
        $items[] = [
            'title' => $r['title'],
            'kind' => $r['kind'],
            'path' => $r['path'],
            'hint' => trim(($r['field'] !== '' ? $r['field'] . ': ' : '') . $r['snippet']),
            'url' => $r['url'],
        ];
    }
    echo json_encode(['q' => $q, 'items' => $items], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    return;
}

$results = search_run($q, 200, 25);
$tabsByType = search_type_tabs();
$groups = [];
foreach ($results as $r) {
    $groups[$r['kind']][] = $r;
}

ob_start();
?>
<div class="card">
    <div class="card-body">
        <form method="get" action="index.php" class="form-inline" role="search">
            <input type="hidden" name="page" value="search">
            <input class="form-control mr-2 flex-fill" type="search" name="q" value="<?= e($q) ?>" placeholder="<?= te('Szukaj: nazwa, adres IP, MAC, VLAN, numer seryjny, login…') ?>" autofocus aria-label="<?= te('Szukana fraza') ?>">
            <button class="btn btn-primary"><i class="fas fa-search mr-1"></i><?= te('Szukaj') ?></button>
        </form>
    </div>
</div>

<?php if (mb_strlen($q) < 2): ?>
    <div class="alert alert-info"><?= te('Wpisz co najmniej 2 znaki. Wyszukiwarka przeszukuje wszystkie listy, własne nazwy, wykryte hosty, ścieżki dostępu i dane ze skanów (vSwitche, portgrupy, datastore\'y, trasy, tunele, dzierżawy DHCP).') ?></div>
<?php elseif (!$results): ?>
    <div class="alert alert-warning"><?= te('Brak wyników dla') ?> <?= te('„') ?><?= e($q) ?><?= te('”') ?><?= user_is_restricted() ? ' ' . te('w Twoim zakresie uprawnień') : '' ?>.</div>
<?php else: ?>
    <p class="text-muted"><?= tf('Znaleziono {n} wyników dla „{q}” w {kinds} rodzajach.', ['n' => count($results) . (count($results) >= 200 ? '+' : ''), 'q' => '<strong>' . e($q) . '</strong>', 'kinds' => count($groups)]) ?></p>
    <?php foreach ($groups as $kind => $rows): ?>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= e($kind) ?> <span class="badge badge-light border"><?= count($rows) ?></span></h3></div>
            <div class="card-body table-responsive p-0">
                <table class="table table-hover mb-0 search-results">
                    <thead><tr><th><?= te('Element') ?></th><th><?= te('Gdzie w menu') ?></th><th><?= te('Dopasowanie') ?></th><th><?= te('Zakładki') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($rows as $r): ?>
                        <tr>
                            <td>
                                <a href="<?= e($r['url']) ?>"><strong><?= search_highlight($r['title'], $q) ?></strong></a><?= $r['type'] !== '' ? peek_button($r['type'], (int) $r['id'], $r['title']) : '' ?>
                                <?php if ($r['tab_label'] !== ''): ?><div class="small text-muted"><?= te('otwiera zakładkę') ?> <?= te('„') ?><?= e($r['tab_label']) ?><?= te('”') ?></div><?php endif; ?>
                            </td>
                            <td class="small"><?= e($r['path']) ?></td>
                            <td class="small"><?php if ($r['field'] !== '' || $r['snippet'] !== ''): ?><span class="text-muted"><?= e($r['field']) ?><?= $r['field'] !== '' && $r['snippet'] !== '' ? ': ' : '' ?></span><?= search_highlight($r['snippet'], $q) ?><?php else: ?><span class="text-muted"><?= te('nazwa') ?></span><?php endif; ?></td>
                            <td class="small">
                                <?php foreach ($tabsByType[$r['type']] ?? [] as $tabKey => $tabLabel): ?>
                                    <a class="badge badge-light border font-weight-normal mr-1 <?= $tabKey === $r['tab'] ? 'search-tab-hit' : '' ?>" href="<?= e(entity_url($r['type'], (int) $r['id'], 'tab-' . $tabKey)) ?>"><?= e($tabLabel) ?></a>
                                <?php endforeach; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endforeach; ?>
<?php endif; ?>
<?php
render_layout(t('Wyszukiwanie'), ob_get_clean(), 'search');

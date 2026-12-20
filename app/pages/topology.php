<?php

if (permission_block_restricted(t('Mapa warstwowa'), 'topology')) {
    return;
}

require_once __DIR__ . '/../lib/topology.php';

$graph = topology_build();

if (($_GET['format'] ?? '') === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($graph, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    return;
}

layout_add_style('assets/topology.css?v=4');
layout_add_script('https://cdn.jsdelivr.net/npm/vis-network@9.1.9/standalone/umd/vis-network.min.js');
layout_add_script('assets/topology.js?v=20261220-zones');

$layers = $graph['layers'];
$kindsByLayer = [];
foreach ($graph['kinds'] as $kind => $meta) {
    $kindsByLayer[$meta['layer']][$kind] = $meta;
}
$countByLayer = [];
foreach ($graph['nodes'] as $node) {
    $countByLayer[$node['layer']] = ($countByLayer[$node['layer']] ?? 0) + 1;
}
foreach ($graph['edges'] as $edge) {
    if (in_array($edge['layer'], ['cables', 'paths'], true)) {
        $countByLayer['edge:' . $edge['layer']] = ($countByLayer['edge:' . $edge['layer']] ?? 0) + 1;
    }
}
$large = count($graph['nodes']) > 60;
$defaultOn = $large ? ['locations', 'servers', 'netdev', 'networks', 'cables'] : ['locations', 'servers', 'netdev', 'networks', 'cables', 'vms', 'vlans', 'systems'];
$edgeLegend = [
    'cables' => t('gruba linia: kabel / połączenie urządzeń (porty, VLANy)'),
    'paths' => t('strzałki przerywane: kolejne hopy ścieżki dostępu'),
    'discovered' => t('linia kropkowana: host widziany po MAC przez urządzenie (VLAN albo segment bez tagu)'),
];
$dataCenters = array_values(array_filter($graph['columns'], fn ($c) => $c['id'] > 0));

ob_start();
?>
<div class="card topo-card">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-layer-group mr-1"></i><?= te('Mapa warstwowa infrastruktury') ?></h3>
        <div class="card-tools">
            <a class="btn btn-sm btn-default" href="index.php?page=maps"><i class="fas fa-map mr-1"></i><?= te('Schematy klasyczne') ?></a>
            <a class="btn btn-sm btn-default" href="index.php?page=paths"><i class="fas fa-shoe-prints mr-1"></i><?= te('Ścieżki dostępu') ?></a>
        </div>
    </div>
    <div class="card-body">
        <div class="topo-filters form-row align-items-end">
            <div class="col-auto">
                <label class="small mb-1" for="topo-company"><?= te('Firma') ?></label>
                <select class="form-control form-control-sm" id="topo-company">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($graph['companies'] as $company): ?><option value="<?= (int) $company['id'] ?>"><?= e($company['name']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1" for="topo-dc"><?= te('Serwerownia') ?></label>
                <select class="form-control form-control-sm" id="topo-dc">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($dataCenters as $dc): ?><option value="<?= (int) $dc['id'] ?>" data-company="<?= (int) $dc['company'] ?>"><?= e($dc['label']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <?php if ($graph['projects']): ?>
            <div class="col-auto">
                <label class="small mb-1" for="topo-project"><?= te('Projekt') ?></label>
                <select class="form-control form-control-sm" id="topo-project">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($graph['projects'] as $project): ?><option value="<?= (int) $project['id'] ?>"><?= e($project['name']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <?php endif; ?>
            <div class="col-auto">
                <label class="small mb-1" for="topo-zone"><?= te('Strefa sieciowa') ?></label>
                <select class="form-control form-control-sm" id="topo-zone">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach (zones_all() as $zoneId => $zone): ?><option value="<?= $zoneId ?>"><?= e($zone['name']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1" for="topo-group"><?= te('Kolumny') ?></label>
                <select class="form-control form-control-sm" id="topo-group">
                    <option value="dc"><?= te('Serwerownie') ?></option>
                    <option value="zone"<?= ($_GET['group'] ?? '') === 'zone' ? ' selected' : '' ?>><?= te('Strefy sieciowe') ?></option>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1" for="topo-path"><?= te('Ścieżka') ?></label>
                <select class="form-control form-control-sm" id="topo-path" <?= $graph['paths'] ? '' : 'disabled' ?>>
                    <option value=""><?= $graph['paths'] ? te('nie podświetlaj') : te('brak zdefiniowanych ścieżek') ?></option>
                    <?php foreach ($graph['paths'] as $path): ?><option value="<?= e($path['id']) ?>"><?= e($path['name']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1" for="topo-search"><?= te('Szukaj elementu') ?></label>
                <input class="form-control form-control-sm" id="topo-search" type="search" list="topo-search-list" placeholder="<?= te('nazwa, IP, CIDR…') ?>" autocomplete="off">
                <datalist id="topo-search-list"></datalist>
            </div>
            <div class="col-auto">
                <div class="btn-group btn-group-sm">
                    <button type="button" class="btn btn-default" id="topo-fit" title="<?= te('Pokaż całą mapę') ?>"><i class="fas fa-expand mr-1"></i><?= te('Dopasuj') ?></button>
                    <button type="button" class="btn btn-default" id="topo-relayout" title="<?= te('Przywróć układ po ręcznym przesuwaniu') ?>"><i class="fas fa-th mr-1"></i><?= te('Ułóż') ?></button>
                </div>
            </div>
            <div class="col text-right small text-muted align-self-center" id="topo-counter"></div>
        </div>

        <div class="topo-layers" id="topo-layers" role="group" aria-label="<?= te('Warstwy mapy') ?>">
            <?php foreach ($layers as $key => $layer): ?>
                <?php $isEdgeLayer = in_array($key, ['cables', 'paths'], true); ?>
                <label class="topo-layer" data-layer="<?= e($key) ?>">
                    <input type="checkbox" value="<?= e($key) ?>" <?= in_array($key, $defaultOn, true) ? 'checked' : '' ?>>
                    <span class="topo-swatch <?= $key === 'paths' ? 'topo-swatch-dashed' : ($key === 'cables' ? 'topo-swatch-line' : '') ?>" style="--c: <?= e($layer['color']) ?>"></span>
                    <span class="topo-layer-name"><?= e($layer['label']) ?></span>
                    <span class="topo-layer-count"><?= (int) ($isEdgeLayer ? ($countByLayer['edge:' . $key] ?? 0) : ($countByLayer[$key] ?? 0)) ?></span>
                    <span class="topo-layer-kinds">
                        <?php foreach ($kindsByLayer[$key] ?? [] as $kind => $meta): ?>
                            <span class="topo-kind" title="<?= e($meta['label']) ?>"><i class="topo-glyph" style="color: <?= e($layer['color']) ?>">&#x<?= e($meta['icon']) ?>;</i><?= e($meta['label']) ?></span>
                        <?php endforeach; ?>
                        <?php if (isset($edgeLegend[$key])): ?><span class="topo-kind"><?= e($edgeLegend[$key]) ?></span><?php endif; ?>
                    </span>
                </label>
            <?php endforeach; ?>
        </div>

        <div class="row no-gutters topo-main">
            <div class="col-lg-9">
                <div id="topo-canvas" class="topo-canvas" aria-label="<?= te('Mapa infrastruktury') ?>"></div>
                <div class="small text-muted mt-1"><?= te('Kolumny to serwerownie albo strefy sieciowe, wiersze to rodzaje elementów. Przeciągnij tło, żeby przesunąć; kółko myszy przybliża; kliknij element po szczegóły; najechanie podświetla sąsiadów.') ?></div>
            </div>
            <div class="col-lg-3">
                <div class="topo-panel" id="topo-panel">
                    <div class="text-muted" id="topo-panel-empty">
                        <p><i class="fas fa-mouse-pointer mr-1"></i><?= te('Kliknij element na mapie, żeby zobaczyć jego dane i połączenia.') ?></p>
                        <p class="small mb-0"><?= te('Stan na') ?> <?= e($graph['generated_at']) ?>: <?= count($graph['nodes']) ?> <?= te('elementów,') ?> <?= count($graph['edges']) ?> <?= te('powiązań') ?><?= $large ? '. ' . te('Przy tej liczbie elementów VM, VLANy, systemy i ścieżki są domyślnie wyłączone - włącz je przełącznikami warstw.') : '.' ?></p>
                    </div>
                    <div id="topo-panel-body" hidden></div>
                </div>
            </div>
        </div>
    </div>
</div>
<script type="application/json" id="topology-data"><?= json_encode($graph, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
<?php
render_layout(t('Mapa warstwowa'), ob_get_clean(), 'topology');

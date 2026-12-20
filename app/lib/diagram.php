<?php

/**
 * Interaktywny schemat (vis-network): elementy można przeciągać, widok przesuwać i powiększać,
 * najechanie podświetla połączenia, kliknięcie otwiera szybki podgląd elementu.
 * Używany przez widok systemu i schematy klasyczne - z tych samych danych, z których wcześniej rysowany był statyczny SVG.
 *
 * $nodes: [id => ['title', 'subtitle', 'x', 'y', 'w', 'h', 'kind', 'ref' => [typ, id] (opcjonalnie)]]
 * $edges: [[from, to, kind], ...]
 * $style: ['node' => [kind => [obwódka, wypełnienie, skrót]], 'edge' => [kind => [kolor, przerywana?]], 'frames' => [[x, y, w, h, etykieta]], 'legend' => [kind => etykieta]]
 */
function render_diagram(string $domId, array $nodes, array $edges, array $style, string $ariaLabel, int $height = 520): string
{
    layout_add_script('https://cdn.jsdelivr.net/npm/vis-network@9.1.9/standalone/umd/vis-network.min.js');
    layout_add_script('assets/diagram.js?v=20261219-lang3');

    // Układ liczony był pod wąskie etykiety statycznego SVG; tu elementy są szersze (czytelne nazwy),
    // więc rozstaw w poziomie jest rozciągany tak, żeby sąsiedzi w jednym wierszu się nie stykali - razem z ramkami grup.
    $rows = [];
    foreach ($nodes as $node) {
        $rows[(int) $node['y']][] = (int) $node['x'] + (int) (($node['w'] ?? 0) / 2);
    }
    $minPitch = 0;
    foreach ($rows as $centers) {
        sort($centers);
        for ($i = 1, $count = count($centers); $i < $count; $i++) {
            $gap = $centers[$i] - $centers[$i - 1];
            if ($gap > 20 && ($minPitch === 0 || $gap < $minPitch)) {
                $minPitch = $gap;
            }
        }
    }
    $spreadX = $minPitch > 0 ? max(1.0, min(1.8, 214 / $minPitch)) : 1.0;

    $outNodes = [];
    foreach ($nodes as $id => $node) {
        $kind = (string) ($node['kind'] ?? '');
        [$border, $fill, $short] = $style['node'][$kind] ?? ['#adb5bd', '#f1f3f5', ''];
        $ref = $node['ref'] ?? null;
        $outNodes[] = [
            'id' => (string) $id,
            'title' => (string) ($node['title'] ?? ''),
            'subtitle' => trim((string) ($node['subtitle'] ?? '')),
            'x' => (int) round(((int) $node['x'] + ($node['w'] ?? 0) / 2) * $spreadX),
            'y' => (int) $node['y'] + (int) (($node['h'] ?? 0) / 2),
            'border' => $border,
            'fill' => $fill,
            'short' => $short,
            'kindLabel' => (string) ($style['legend'][$kind] ?? ''),
            'peekType' => $ref ? (string) $ref[0] : '',
            'peekId' => $ref ? (int) $ref[1] : 0,
            'url' => $ref && (int) $ref[1] > 0 ? entity_url((string) $ref[0], (int) $ref[1]) : '',
        ];
    }
    $outEdges = [];
    foreach ($edges as $edge) {
        [$from, $to, $kind] = $edge;
        if (!isset($nodes[$from], $nodes[$to])) {
            continue;
        }
        [$color, $dashed] = ($style['edge'][$kind] ?? ['#6c757d', false]) + [1 => false];
        $outEdges[] = ['from' => (string) $from, 'to' => (string) $to, 'color' => $color, 'dashed' => (bool) $dashed, 'label' => (string) ($edge[3] ?? '')];
    }
    $frames = [];
    foreach ($style['frames'] ?? [] as $frame) {
        $frames[] = [(int) round($frame[0] * $spreadX), (int) $frame[1], (int) round($frame[2] * $spreadX), (int) $frame[3], (string) ($frame[4] ?? '')];
    }
    $config = ['nodes' => $outNodes, 'edges' => $outEdges, 'frames' => $frames];

    ob_start();
    ?>
    <div class="sysmon-diagram-wrap" id="<?= e($domId) ?>-wrap">
        <div class="sysmon-diagram-toolbar">
            <div class="btn-group btn-group-sm" role="group" aria-label="<?= te('Sterowanie schematem') ?>">
                <button type="button" class="btn btn-default js-diagram-zoom-in" title="<?= te('Powiększ') ?>"><i class="fas fa-search-plus"></i></button>
                <button type="button" class="btn btn-default js-diagram-zoom-out" title="<?= te('Pomniejsz') ?>"><i class="fas fa-search-minus"></i></button>
                <button type="button" class="btn btn-default js-diagram-fit" title="<?= te('Pokaż cały schemat') ?>"><i class="fas fa-expand mr-1"></i><?= te('Dopasuj') ?></button>
                <button type="button" class="btn btn-default js-diagram-reset" title="<?= te('Przywróć pierwotny układ po przesuwaniu elementów') ?>"><i class="fas fa-undo mr-1"></i><?= te('Układ') ?></button>
                <button type="button" class="btn btn-default js-diagram-full" title="<?= te('Pełny ekran') ?>"><i class="fas fa-expand-arrows-alt mr-1"></i><?= te('Pełny ekran') ?></button>
            </div>
            <span class="sysmon-diagram-hint"><?= te('przeciągnij tło, żeby przesunąć · kółko myszy powiększa · elementy można przestawiać · klik = podgląd, dwuklik = szczegóły') ?></span>
        </div>
        <?php if (!empty($style['legend'])): ?>
            <div class="sysmon-diagram-legend">
                <?php foreach ($style['legend'] as $kind => $label): ?>
                    <?php if (!isset($style['node'][$kind])) { continue; } ?>
                    <span class="sysmon-diagram-legend-item"><span class="sysmon-diagram-swatch" style="border-color: <?= e($style['node'][$kind][0]) ?>; background: <?= e($style['node'][$kind][1]) ?>"><?= e($style['node'][$kind][2]) ?></span><?= e($label) ?></span>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
        <div class="sysmon-diagram" id="<?= e($domId) ?>" style="height: <?= $height >= 600 ? 'max(' . (int) $height . 'px, calc(100vh - 290px))' : (int) $height . 'px' ?>" role="img" aria-label="<?= e($ariaLabel) ?>" data-diagram="<?= e(json_encode($config, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)) ?>"></div>
        <?php if (!$outNodes): ?><div class="text-muted small"><?= te('Brak elementów do narysowania.') ?></div><?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

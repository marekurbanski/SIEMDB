<?php
declare(strict_types=1);

/* Wygląd raportu (reports.php): strona portalu, PDF, CSV i zwykły tekst. Wszystko z tej samej struktury, więc liczby są wszędzie te same. */

const REPORT_TONES = ['danger' => [163, 24, 45], 'warning' => [176, 112, 0], 'success' => [30, 126, 52], 'info' => [42, 120, 214], 'secondary' => [108, 117, 125]];

/** Komórka tabeli jako tekst; $sub dołącza drugi wiersz. */
function report_cell_text(mixed $cell, bool $sub = true): string
{
    if (!is_array($cell)) {
        return (string) $cell;
    }
    return (string) $cell['t'] . ($sub && ($cell['sub'] ?? '') !== '' ? ' (' . $cell['sub'] . ')' : '');
}

function report_kpi_value(mixed $value): string
{
    if (is_int($value)) {
        return report_num($value);
    }
    return is_numeric($value) ? str_replace('.', i18n_dec(), (string) $value) : (string) $value;
}

function report_axis_value(float $v, string $unit): string
{
    return $unit === 'USD' ? report_usd($v) : (floor($v) === $v ? report_num($v) : number_format($v, 1, i18n_dec(), ' '));
}

/* ====================== Strona ====================== */

function report_html(array $report): string
{
    $html = '';
    if ($report['show_kpis']) {
        $html .= '<div class="rep-kpis">';
        foreach ($report['kpis'] as [, $label, $value, $tone]) {
            $html .= '<div class="rep-kpi rep-tone-' . e($tone ?: 'none') . '"><div class="rep-kpi-value">' . e(report_kpi_value($value)) . '</div><div class="rep-kpi-label">' . e($label) . '</div></div>';
        }
        $html .= '</div><p class="rep-lead">' . e($report['lead']) . '</p>';
    }
    foreach ($report['sections'] as $s) {
        $html .= '<section class="card rep-section" id="rep-' . e($s['key']) . '"><div class="card-header"><h3 class="card-title">' . e($s['title']) . '</h3>'
            . (isset($s['total']) && $s['total'] > 0 ? '<div class="card-tools text-muted small">' . te('pozycji:') . ' <strong>' . (int) $s['total'] . '</strong></div>' : '') . '</div><div class="card-body' . (!empty($s['table']['rows']) && empty($s['intro']) ? ' p-0' : '') . '">';
        if (!empty($s['intro'])) {
            $html .= '<p class="' . ($s['key'] === 'ai' ? '' : 'text-muted small mb-2') . '">' . nl2br(e($s['intro'])) . '</p>';
        }
        $html .= !empty($s['chart']) ? report_chart_html($s['chart']) : '';
        if (!empty($s['map'])) {
            // Żywa mapa tylko w przeglądarce; PDF rysuje własną, uproszczoną (report_pdf_map), CSV i tekst niosą tabelę krajów.
            $html .= '<div class="rep-map" data-points="' . e(json_encode($s['map'], JSON_UNESCAPED_UNICODE)) . '" data-l-incidents="' . te('incydenty') . '" data-l-ips="' . te('adresy') . '" data-l-hits="' . te('trafienia')
                . '" role="img" aria-label="' . te('Mapa świata z liczbą ataków według kraju. Te same dane są w tabeli poniżej.') . '"></div>';
        }
        if (isset($s['bullets'])) {
            $icons = ['danger' => 'fa-exclamation-circle', 'warning' => 'fa-exclamation-triangle', 'info' => 'fa-info-circle', 'success' => 'fa-check-circle'];
            $html .= '<ul class="rep-bullets">' . implode('', array_map(fn ($b) => '<li><i class="fas ' . ($icons[$b[0]] ?? 'fa-info-circle') . ' text-' . e($b[0]) . '" aria-hidden="true"></i><span>' . e($b[1]) . '</span></li>', $s['bullets'])) . '</ul>';
        }
        $shown = 0;
        if (isset($s['items'])) {
            $shown = count($s['items']);
            foreach ($s['items'] as $item) {
                $html .= '<div class="rep-item rep-tone-' . e($item['tone']) . '"><div class="rep-item-title">' . (!empty($item['href']) ? '<a href="' . e($item['href']) . '">' . e($item['title']) . '</a>' : e($item['title']))
                    . ($item['badge'] !== '' ? ' <span class="badge badge-' . e($item['tone']) . '">' . e($item['badge']) . '</span>' : '') . '</div>'
                    . ($item['meta'] ? '<div class="rep-item-meta">' . e(implode(' · ', $item['meta'])) . '</div>' : '');
                foreach ($item['body'] as [$label, $text]) {
                    $html .= '<div class="rep-item-row"><span class="rep-item-label">' . e($label) . '</span><span>' . nl2br(e($text)) . '</span></div>';
                }
                $html .= '</div>';
            }
        }
        if (!empty($s['table']['rows'])) {
            $shown = count($s['table']['rows']);
            $html .= '<div class="table-responsive"><table class="table table-sm table-hover mb-0 rep-table"><thead><tr>'
                . implode('', array_map(fn ($c) => '<th style="width:' . (int) $c[1] . '%"' . (($c[2] ?? '') === 'r' ? ' class="text-right"' : '') . '>' . e($c[0]) . '</th>', $s['table']['cols'])) . '</tr></thead><tbody>';
            foreach ($s['table']['rows'] as $row) {
                $html .= '<tr>';
                foreach (array_values($row) as $i => $cell) {
                    $c = is_array($cell) ? $cell : ['t' => (string) $cell];
                    $text = nl2br(e((string) $c['t']));
                    if (!empty($c['href'])) {
                        $text = '<a href="' . e($c['href']) . '"' . (str_starts_with($c['href'], 'http') ? ' target="_blank" rel="noopener"' : '') . '>' . $text . '</a>';
                    } elseif (!empty($c['tone'])) {
                        $text = '<span class="rep-text-' . e($c['tone']) . '">' . $text . '</span>';
                    }
                    // Data i krótki status nie łamią się w środku słowa.
                    $nowrap = preg_match('/^\d{4}-\d\d-\d\d( \d\d:\d\d)?$/', (string) $c['t']) || (!empty($c['tone']) && mb_strlen((string) $c['t']) <= 24);
                    $html .= '<td class="' . (($s['table']['cols'][$i][2] ?? '') === 'r' ? 'text-right' : '') . ($nowrap ? ' text-nowrap' : '') . '">' . $text . (($c['sub'] ?? '') !== '' ? '<div class="small text-muted">' . e($c['sub']) . '</div>' : '') . '</td>';
                }
                $html .= '</tr>';
            }
            $html .= '</tbody></table></div>';
        }
        if (isset($s['total']) && $s['total'] === 0) {
            $html .= '<p class="text-muted mb-0' . (empty($s['intro']) && !isset($s['items']) ? '' : '') . '">' . e($s['empty'] ?? '') . '</p>';
        } elseif (($s['total'] ?? 0) > $shown) {
            $html .= '<p class="text-muted small mb-0 mt-2' . (!empty($s['table']['rows']) && empty($s['intro']) ? ' px-3 pb-2' : '') . '">' . te('… i {n} więcej. Szczegółowość „pełna” pokaże wszystkie.', ['n' => (int) $s['total'] - $shown]) . '</p>';
        }
        $html .= !empty($s['note']) ? '<p class="text-muted small mb-0 mt-2">' . e($s['note']) . '</p>' : '';
        $html .= '</div></section>';
    }
    return $html;
}

function report_chart_html(array $chart): string
{
    if ($chart['kind'] === 'bars') {
        $max = max(1, ...array_map(fn ($r) => (float) $r[1], $chart['rows']));
        $html = '<div class="rep-bars">';
        foreach ($chart['rows'] as [$label, $value, $color]) {
            $html .= '<div class="rep-bar-label">' . e($label) . '</div><div class="rep-bar-track"><span style="width:' . round($value * 100 / $max, 2) . '%;background:' . e($color) . '"></span></div><div class="rep-bar-value">' . e(report_axis_value((float) $value, $chart['unit'])) . '</div>';
        }
        return $html . '</div>';
    }
    if (!$chart['series']) {
        return '<p class="text-muted mb-0">' . te('Brak danych w tym okresie.') . '</p>';
    }
    $n = count($chart['labels']);
    $totals = array_map(fn ($i) => array_sum(array_map(fn ($s) => $s['data'][$i], $chart['series'])), range(0, $n - 1));
    $max = max($totals) ?: 1;
    $every = max(1, (int) ceil($n / 10));
    $html = '<div class="rep-chart"><div class="rep-chart-max small text-muted">' . e(report_axis_value((float) $max, $chart['unit'])) . '</div><div class="rep-cols" role="img" aria-label="' . te('Wykres; te same liczby są w tabeli pod nim.') . '">';
    foreach ($chart['labels'] as $i => $label) {
        $stack = $tip = '';
        foreach (array_reverse($chart['series']) as $s) {
            if ($s['data'][$i] > 0) {
                $stack .= '<span style="height:' . round($s['data'][$i] * 100 / $max, 3) . '%;background:' . e($s['color']) . '"></span>';
                $tip .= '<div><i style="background:' . e($s['color']) . '"></i>' . e($s['label']) . ': <strong>' . e(report_axis_value((float) $s['data'][$i], $chart['unit'])) . '</strong></div>';
            }
        }
        $html .= '<div class="rep-col' . ($i > $n / 2 ? ' rep-col-right' : '') . '"><div class="rep-stack">' . $stack . '</div><div class="rep-col-label">' . ($i % $every === 0 ? e($label) : '') . '</div>'
            . ($tip !== '' ? '<div class="rep-tip"><div class="text-muted">' . e($label) . '</div>' . $tip . '</div>' : '') . '</div>';
    }
    $html .= '</div>';
    if (count($chart['series']) > 1) {
        $html .= '<div class="rep-legend">' . implode('', array_map(fn ($s) => '<span><i style="background:' . e($s['color']) . '"></i>' . e($s['label']) . '</span>', $chart['series'])) . '</div>';
    }
    $html .= '<details class="small mt-1"><summary class="text-muted">' . te('Tabela') . '</summary><div class="table-responsive"><table class="table table-sm mb-0"><thead><tr><th>' . te('Kiedy') . '</th>'
        . implode('', array_map(fn ($s) => '<th class="text-right">' . e($s['label']) . '</th>', $chart['series'])) . '</tr></thead><tbody>';
    foreach ($chart['labels'] as $i => $label) {
        if ($totals[$i] > 0) {
            $html .= '<tr><td>' . e($label) . '</td>' . implode('', array_map(fn ($s) => '<td class="text-right">' . e(report_axis_value((float) $s['data'][$i], $chart['unit'])) . '</td>', $chart['series'])) . '</tr>';
        }
    }
    return $html . '</tbody></table></div></details></div>';
}

/* ====================== Tekst ====================== */

/** Jedno-dwa zdania: do SMS i tematu wiadomości. */
function report_summary_text(array $report): string
{
    $numbers = array_map(fn ($k) => $k[1] . ': ' . report_kpi_value($k[2]), $report['kpis']);
    return $report['title'] . ' (' . $report['period'] . '). ' . implode(', ', $numbers) . '.';
}

/** Raport jako tekst (Markdown bez tabel): treść e-maila i dane dla AI. $max = pozycji na sekcję. */
function report_text(array $report, int $max = 30): string
{
    $out = ['# ' . $report['title'], t('Okres') . ': ' . $report['period'] . ' · ' . t('Wygenerowano: {t}', ['t' => $report['generated']]), ''];
    if ($report['show_kpis']) {
        foreach ($report['kpis'] as [, $label, $value]) {
            $out[] = '- ' . $label . ': ' . report_kpi_value($value);
        }
        array_push($out, '', $report['lead'], '');
    }
    foreach ($report['sections'] as $s) {
        $out[] = '## ' . $s['title'];
        if (!empty($s['intro'])) {
            $out[] = $s['intro'];
        }
        if (!empty($s['chart'])) {
            if ($s['chart']['kind'] === 'bars') {
                foreach ($s['chart']['rows'] as [$label, $value]) {
                    $out[] = '- ' . $label . ': ' . report_axis_value((float) $value, $s['chart']['unit']);
                }
            } else {
                foreach ($s['chart']['labels'] as $i => $label) {
                    $parts = array_filter(array_map(fn ($x) => $x['data'][$i] > 0 ? $x['label'] . ' ' . report_axis_value((float) $x['data'][$i], $s['chart']['unit']) : '', $s['chart']['series']));
                    if ($parts) {
                        $out[] = '- ' . $label . ': ' . implode(', ', $parts);
                    }
                }
            }
        }
        foreach ($s['bullets'] ?? [] as [, $text]) {
            $out[] = '- ' . $text;
        }
        $shown = 0;
        foreach (array_slice($s['items'] ?? [], 0, $max) as $item) {
            $shown++;
            $out[] = '- ' . $item['title'] . ($item['badge'] !== '' ? ' [' . $item['badge'] . ']' : '') . ($item['meta'] ? ' - ' . implode(', ', $item['meta']) : '');
            foreach ($item['body'] as [$label, $text]) {
                $out[] = '  ' . $label . ': ' . preg_replace('/\s*\R\s*/u', ' ', $text);
            }
        }
        foreach (array_slice($s['table']['rows'] ?? [], 0, $max) as $row) {
            $shown++;
            $cells = [];
            foreach (array_values($row) as $i => $cell) {
                $text = trim((string) preg_replace('/\s*\R\s*/u', ' ', report_cell_text($cell)));
                if ($text !== '') {
                    $cells[] = $i === 0 ? $text : $s['table']['cols'][$i][0] . ': ' . $text;
                }
            }
            $out[] = '- ' . implode(' | ', $cells);
        }
        if (($s['total'] ?? null) === 0) {
            $out[] = $s['empty'] ?? '';
        } elseif (($s['total'] ?? 0) > $shown) {
            $out[] = t('… i {n} więcej.', ['n' => (int) $s['total'] - $shown]);
        }
        if (!empty($s['note'])) {
            $out[] = $s['note'];
        }
        $out[] = '';
    }
    return implode("\n", $out);
}

/** Sekcje jako dane dla automatyzacji i API: tabela = lista obiektów z nazwami kolumn. */
function report_plain_sections(array $report): array
{
    $out = [];
    foreach ($report['sections'] as $s) {
        $row = ['title' => $s['title'], 'total' => $s['total'] ?? null];
        if (isset($s['table'])) {
            $row['items'] = array_map(fn ($r) => array_combine(array_map(fn ($c) => $c[0], $s['table']['cols']), array_map('report_cell_text', array_values($r))), $s['table']['rows']);
        } elseif (isset($s['items'])) {
            $row['items'] = array_map(fn ($i) => ['title' => $i['title'], 'level' => $i['badge'], 'info' => implode(', ', $i['meta'])] + array_column($i['body'], 1, 0), $s['items']);
        } elseif (isset($s['bullets'])) {
            $row['items'] = array_map(fn ($b) => ['level' => $b[0], 'text' => $b[1]], $s['bullets']);
        } elseif (!empty($s['chart'])) {
            $row['items'] = $s['chart']['kind'] === 'bars' ? array_map(fn ($r) => ['label' => $r[0], 'value' => $r[1]], $s['chart']['rows'])
                : array_map(fn ($i) => ['label' => $s['chart']['labels'][$i]] + array_combine(array_column($s['chart']['series'], 'label'), array_map(fn ($x) => $x['data'][$i], $s['chart']['series'])), array_keys($s['chart']['labels']));
        }
        $out[$s['key']] = $row;
    }
    return $out;
}

/** CSV: sekcje jedna pod drugą, każda z nagłówkiem - jeden plik otwiera się w arkuszu bez łączenia. */
function report_csv(array $report): string
{
    $rows = [[t('Okres'), $report['period']], [t('Wygenerowano'), $report['generated']], []];
    foreach ($report['show_kpis'] ? $report['kpis'] : [] as [, $label, $value]) {
        $rows[] = [$label, is_numeric($value) ? str_replace('.', i18n_dec(), (string) $value) : (string) $value];
    }
    foreach ($report['sections'] as $s) {
        array_push($rows, [], [$s['title']]);
        if (isset($s['table'])) {
            $rows[] = array_map(fn ($c) => $c[0], $s['table']['cols']);
            foreach ($s['table']['rows'] as $r) {
                $rows[] = array_map('report_cell_text', array_values($r));
            }
        }
        foreach ($s['items'] ?? [] as $item) {
            $rows[] = [$item['title'], $item['badge'], implode(', ', $item['meta']), implode("\n", array_map(fn ($b) => $b[0] . ': ' . $b[1], $item['body']))];
        }
        foreach ($s['bullets'] ?? [] as $b) {
            $rows[] = [$b[1]];
        }
        if (!empty($s['chart'])) {
            if ($s['chart']['kind'] === 'bars') {
                foreach ($s['chart']['rows'] as $r) {
                    $rows[] = [$r[0], (string) $r[1]];
                }
            } else {
                $rows[] = [t('Kiedy'), ...array_column($s['chart']['series'], 'label')];
                foreach ($s['chart']['labels'] as $i => $label) {
                    $rows[] = [$label, ...array_map(fn ($x) => str_replace('.', i18n_dec(), (string) round($x['data'][$i], 6)), $s['chart']['series'])];
                }
            }
        }
    }
    return export_csv([$report['title']], $rows);
}

/* ====================== PDF ====================== */

function report_hex(string $hex): array
{
    return array_map('hexdec', str_split(ltrim($hex, '#'), 2));
}

function report_pdf(array $report): string
{
    $doc = pdf_new(true);
    pdf_page($doc);
    $left = 36.0;
    $width = $doc['w'] - 72;
    $bottom = $doc['h'] - 44;
    $y = 34.0;
    $grey = [108, 117, 125];
    $ink = [33, 37, 41];
    $room = function (float $need) use (&$doc, &$y, $bottom): bool {
        if ($y + $need <= $bottom) {
            return false;
        }
        pdf_page($doc);
        $y = 34.0;
        return true;
    };
    $para = function (string $text, float $size = 9, array $rgb = [33, 37, 41], bool $bold = false, float $indent = 0) use (&$doc, &$y, $left, $width, $room): void {
        foreach (pdf_wrap($text, $width - $indent, $size, $bold) as $line) {
            $room($size + 4);
            pdf_text($doc, $left + $indent, $y, $line, $size, $bold, $rgb);
            $y += $size + 3.5;
        }
    };

    pdf_text($doc, $left, $y, pdf_fit('SIEMDB - ' . $report['title'], $width, 17, true), 17, true);
    $y += 23;
    $para(t('Okres') . ': ' . $report['period'] . ' · ' . t('Wygenerowano: {t}', ['t' => $report['generated']]) . (portal_url() !== '' ? ' · ' . portal_url() : ''), 8.5, $grey);
    $y += 8;
    if ($report['show_kpis'] && $report['kpis']) {
        $n = count($report['kpis']);
        $w = ($width - ($n - 1) * 8) / $n;
        foreach ($report['kpis'] as $i => [, $label, $value, $tone]) {
            $x = $left + $i * ($w + 8);
            pdf_rect($doc, $x, $y, $w, 46, [248, 249, 250]);
            pdf_rect($doc, $x, $y, 3, 46, REPORT_TONES[$tone] ?? REPORT_TONES['secondary']);
            pdf_text($doc, $x + 10, $y + 6, pdf_fit(report_kpi_value($value), $w - 14, 15, true), 15, true);
            foreach (array_slice(pdf_wrap($label, $w - 14, 7), 0, 2) as $k => $line) {
                pdf_text($doc, $x + 10, $y + 25 + $k * 8.5, $line, 7, false, $grey);
            }
        }
        $y += 56;
        $para($report['lead'], 9.5);
    }

    foreach ($report['sections'] as $s) {
        $y += 10;
        $room(70);
        pdf_text($doc, $left, $y, $s['title'], 12.5, true);
        $y += 17;
        pdf_line($doc, $left, $y - 1, $left + $width, $y - 1);
        $y += 4;
        if (!empty($s['intro'])) {
            $para($s['intro'], $s['key'] === 'ai' ? 9.5 : 8.5, $s['key'] === 'ai' ? $ink : $grey);
            $y += 3;
        }
        if (!empty($s['chart'])) {
            report_pdf_chart($doc, $y, $left, $width, $s['chart'], $room);
        }
        if (!empty($s['map'])) {
            report_pdf_map($doc, $y, $left, $width, $s['map'], $room);
        }
        foreach ($s['bullets'] ?? [] as [$tone, $text]) {
            $lines = pdf_wrap($text, $width - 14, 9);
            $room(count($lines) * 12.5 + 3);
            pdf_rect($doc, $left, $y + 1.5, 6, 6, REPORT_TONES[$tone] ?? REPORT_TONES['info']);
            foreach ($lines as $line) {
                pdf_text($doc, $left + 14, $y, $line, 9);
                $y += 12.5;
            }
            $y += 3;
        }
        $shown = 0;
        foreach ($s['items'] ?? [] as $item) {
            $shown++;
            $room(46);
            $color = REPORT_TONES[$item['tone']] ?? REPORT_TONES['secondary'];
            $badge = $item['badge'] !== '' ? '[' . $item['badge'] . ']' : '';
            $bw = $badge !== '' ? pdf_text_width($badge, 8, true) + 8 : 0;
            pdf_rect($doc, $left, $y, 3, 11, $color);
            pdf_text($doc, $left + 9, $y, pdf_fit($item['title'], $width - 12 - $bw, 9.5, true), 9.5, true);
            if ($badge !== '') {
                pdf_text($doc, $left + $width - $bw + 3, $y + 1, $badge, 8, true, $color);
            }
            $y += 13.5;
            if ($item['meta']) {
                $para(implode(' · ', $item['meta']), 8, $grey, false, 9);
            }
            foreach ($item['body'] as [$label, $text]) {
                $room(24);
                pdf_text($doc, $left + 9, $y, pdf_fit($label, 100, 8, true), 8, true, $grey);
                foreach (pdf_wrap($text, $width - 120, 8.5) as $line) {
                    $room(12);
                    pdf_text($doc, $left + 116, $y, $line, 8.5);
                    $y += 11.5;
                }
            }
            $y += 6;
        }
        if (!empty($s['table']['rows'])) {
            $shown = count($s['table']['rows']);
            report_pdf_table($doc, $y, $left, $width, $s['table'], $room, $report['options']['detail'] === 'full' ? 40 : ($report['options']['detail'] === 'short' ? 3 : 8));
        }
        if (($s['total'] ?? null) === 0) {
            $para((string) ($s['empty'] ?? ''), 9, $grey);
        } elseif (($s['total'] ?? 0) > $shown) {
            $y += 3;
            $para(t('… i {n} więcej.', ['n' => (int) $s['total'] - $shown]), 8.5, $grey);
        }
        if (!empty($s['note'])) {
            $para($s['note'], 7.5, $grey);
        }
    }
    return pdf_output($doc, 'SIEMDB - ' . $report['title'], fn ($p, $n) => 'SIEMDB · ' . $report['title'] . ' · ' . $report['generated'] . ' · ' . t('strona {p} z {n}', ['p' => $p, 'n' => $n]));
}

/** Tabela z zawijaniem komórek i nagłówkiem na każdej stronie. $maxLines = wierszy tekstu w komórce. */
function report_pdf_table(array &$doc, float &$y, float $left, float $width, array $table, callable $room, int $maxLines): void
{
    $sum = array_sum(array_column($table['cols'], 1)) ?: 1;
    $widths = array_map(fn ($c) => $c[1] * $width / $sum, $table['cols']);
    $size = 7.8;
    $head = function () use (&$doc, &$y, $left, $width, $table, $widths): void {
        $lines = array_map(fn ($c, $w) => array_slice(pdf_wrap($c[0], $w - 8, 7.5, true), 0, 2), $table['cols'], $widths);
        $h = max(array_map('count', $lines)) * 9 + 7;
        pdf_rect($doc, $left, $y, $width, $h, [52, 58, 64]);
        $x = $left;
        foreach ($lines as $i => $list) {
            foreach ($list as $k => $line) {
                $off = ($table['cols'][$i][2] ?? '') === 'r' ? $widths[$i] - 4 - pdf_text_width($line, 7.5, true) : 4;
                pdf_text($doc, $x + $off, $y + 4 + $k * 9, $line, 7.5, true, [255, 255, 255]);
            }
            $x += $widths[$i];
        }
        $y += $h;
    };
    $room(40);
    $head();
    foreach ($table['rows'] as $n => $row) {
        $cells = [];
        foreach (array_values($row) as $i => $cell) {
            $text = report_cell_text($cell, false);
            $lines = pdf_wrap($text, $widths[$i] - 8, $size);
            if (count($lines) > $maxLines) {
                $lines = array_slice($lines, 0, $maxLines);
                $lines[$maxLines - 1] = pdf_fit($lines[$maxLines - 1] . ' …', $widths[$i] - 8, $size);
            }
            $sub = is_array($cell) && ($cell['sub'] ?? '') !== '' ? array_slice(pdf_wrap((string) $cell['sub'], $widths[$i] - 8, 7), 0, 3) : [];
            $cells[] = [$lines, $sub, is_array($cell) ? (REPORT_TONES[$cell['tone'] ?? ''] ?? null) : null];
        }
        $h = max(array_map(fn ($c) => count($c[0]) * 10 + count($c[1]) * 9, $cells)) + 6;
        if ($room(min($h, 400))) {
            $head();
        }
        if ($n % 2) {
            pdf_rect($doc, $left, $y, $width, $h, [248, 249, 250]);
        }
        $x = $left;
        foreach ($cells as $i => [$lines, $sub, $tone]) {
            $right = ($table['cols'][$i][2] ?? '') === 'r';
            $cy = $y + 3;
            foreach ($lines as $line) {
                pdf_text($doc, $x + ($right ? $widths[$i] - 4 - pdf_text_width($line, $size, (bool) $tone) : 4), $cy, $line, $size, (bool) $tone, $tone ?? [33, 37, 41]);
                $cy += 10;
            }
            foreach ($sub as $line) {
                pdf_text($doc, $x + ($right ? $widths[$i] - 4 - pdf_text_width($line, 7) : 4), $cy, $line, 7, false, [108, 117, 125]);
                $cy += 9;
            }
            $x += $widths[$i];
        }
        $y += $h;
        pdf_line($doc, $left, $y, $left + $width, $y, [233, 236, 239], 0.4);
    }
}

/** Mapa ataków w PDF: uproszczony zarys lądów i czerwony punkt na kraj (wielkość według liczby incydentów). */
function report_pdf_map(array &$doc, float &$y, float $left, float $width, array $points, callable $room): void
{
    [$w0, $e0, $n0, $s0] = [-170.0, 180.0, 80.0, -56.0];
    $height = round($width * ($n0 - $s0) / ($e0 - $w0) * 1.15, 1);
    $room($height + 8);
    $px = fn (float $lng): string => pdf_num($left + ($lng - $w0) * $width / ($e0 - $w0));
    $py = fn (float $lat): string => pdf_num($doc['h'] - $y - ($n0 - $lat) * $height / ($n0 - $s0));
    pdf_rect($doc, $left, $y, $width, $height, [38, 50, 64]);
    $out = pdf_color([92, 107, 122]) . " rg\n";
    foreach (require __DIR__ . '/../config/world_outline.php' as $poly) {
        foreach ($poly as $i => [$lng, $lat]) {
            $out .= $px((float) $lng) . ' ' . $py(max($s0, min($n0, (float) $lat))) . ($i ? ' l ' : ' m ');
        }
        $out .= "h f\n";
    }
    $circle = function (float $cx, float $cy, float $r, array $rgb): string {
        $k = $r * 0.5523;
        $n = fn (float $v) => pdf_num($v);
        return pdf_color($rgb) . ' rg ' . $n($cx + $r) . ' ' . $n($cy) . ' m '
            . $n($cx + $r) . ' ' . $n($cy + $k) . ' ' . $n($cx + $k) . ' ' . $n($cy + $r) . ' ' . $n($cx) . ' ' . $n($cy + $r) . ' c '
            . $n($cx - $k) . ' ' . $n($cy + $r) . ' ' . $n($cx - $r) . ' ' . $n($cy + $k) . ' ' . $n($cx - $r) . ' ' . $n($cy) . ' c '
            . $n($cx - $r) . ' ' . $n($cy - $k) . ' ' . $n($cx - $k) . ' ' . $n($cy - $r) . ' ' . $n($cx) . ' ' . $n($cy - $r) . ' c '
            . $n($cx + $k) . ' ' . $n($cy - $r) . ' ' . $n($cx + $r) . ' ' . $n($cy - $k) . ' ' . $n($cx + $r) . ' ' . $n($cy) . " c f\n";
    };
    $doc['pages'][$doc['cur']] .= $out;
    $max = max(1, ...array_map(fn ($p) => (int) $p['n'], $points));
    usort($points, fn ($a, $b) => $b['n'] <=> $a['n']);     // największe pod spodem
    foreach ($points as $p) {
        $lat = max($s0 + 2, min($n0 - 2, (float) $p['lat']));
        $lng = max($w0 + 2, min($e0 - 2, (float) $p['lng']));
        $r = round(2.5 + 8.5 * sqrt($p['n'] / $max), 1);
        $cx = (float) $px($lng);
        $cy = (float) $py($lat);
        $doc['pages'][$doc['cur']] .= $circle($cx, $cy, $r + 0.9, [255, 255, 255]) . $circle($cx, $cy, $r, [220, 53, 47]);
        if ($r >= 6.5) {
            $label = (string) $p['n'];
            $size = $r >= 9 ? 7.0 : 6.0;
            pdf_text($doc, $cx - pdf_text_width($label, $size, true) / 2, $doc['h'] - $cy - $size / 2 - 0.8, $label, $size, true, [255, 255, 255]);
        }
    }
    $y += $height + 8;
}

function report_pdf_chart(array &$doc, float &$y, float $left, float $width, array $chart, callable $room): void
{
    $grey = [108, 117, 125];
    if ($chart['kind'] === 'bars') {
        $max = max(1, ...array_map(fn ($r) => (float) $r[1], $chart['rows']));
        foreach ($chart['rows'] as [$label, $value, $color]) {
            $room(16);
            pdf_text($doc, $left, $y + 1, pdf_fit($label, 110, 8.5), 8.5);
            if ($value > 0) {
                pdf_rect($doc, $left + 120, $y, max(1.5, $value * ($width - 200) / $max), 10, report_hex($color));
            }
            pdf_text($doc, $left + 126 + max(0, $value * ($width - 200) / $max), $y + 1, report_axis_value((float) $value, $chart['unit']), 8.5, true);
            $y += 15;
        }
        return;
    }
    if (!$chart['series']) {
        pdf_text($doc, $left, $y, t('Brak danych w tym okresie.'), 9, false, $grey);
        $y += 13;
        return;
    }
    $h = 110.0;
    $room($h + 45);
    $n = count($chart['labels']);
    $totals = array_map(fn ($i) => array_sum(array_map(fn ($s) => $s['data'][$i], $chart['series'])), range(0, $n - 1));
    $max = max($totals) ?: 1;
    pdf_text($doc, $left, $y, report_axis_value((float) $max, $chart['unit']), 7.5, false, $grey);
    $y += 11;
    pdf_line($doc, $left, $y, $left + $width, $y, [233, 236, 239]);
    $step = $width / $n;
    $bar = min(26.0, $step * 0.72);
    $every = max(1, (int) ceil($n / 12));
    foreach ($chart['labels'] as $i => $label) {
        $base = $y + $h;
        foreach ($chart['series'] as $s) {
            $part = $s['data'][$i] * $h / $max;
            if ($part > 0) {
                pdf_rect($doc, $left + $i * $step + ($step - $bar) / 2, $base - $part, $bar, max(0.8, $part - 0.8), report_hex($s['color']));
                $base -= $part;
            }
        }
        if ($i % $every === 0) {
            pdf_text($doc, min($left + $i * $step, $left + $width - pdf_text_width($label, 7)), $y + $h + 4, $label, 7, false, $grey);
        }
    }
    pdf_line($doc, $left, $y + $h, $left + $width, $y + $h, [173, 181, 189]);
    $y += $h + 16;
    if (count($chart['series']) > 1) {
        $x = $left;
        foreach ($chart['series'] as $s) {
            $w = pdf_text_width($s['label'], 8) + 26;
            if ($x + $w > $left + $width) {
                $x = $left;
                $y += 12;
            }
            pdf_rect($doc, $x, $y + 1, 8, 8, report_hex($s['color']));
            pdf_text($doc, $x + 12, $y + 1, $s['label'], 8);
            $x += $w;
        }
        $y += 15;
    }
}

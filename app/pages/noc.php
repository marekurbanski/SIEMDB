<?php
/**
 * Monitor (ekran NOC): szybki wgląd w stan infrastruktury, do wyświetlenia na pełnym ekranie.
 * Dane odświeżają się w tle co minutę (bez przeładowania strony, więc pełny ekran zostaje).
 * ?partial=1 zwraca tylko treść i dane w JSON - tego używa odświeżanie.
 */
$d = noc_collect();
$s = $d['states'];
// Procent działających liczony bez wyłączonych i wstrzymanych VM (to nie awarie).
$expected = max(0, $d['devices_total'] - $s['off'] - $s['paused']);
$pct = $expected > 0 ? round($s['up'] * 100 / $expected) : 0;
$sev = $d['cve_severity'];
$critHigh = $sev['CRITICAL'] + $sev['HIGH'];

$tile = function (string $label, string $value, string $sub, string $tone): string {
    return '<div class="noc-tile noc-' . $tone . '"><div class="noc-tile-label">' . e($label) . '</div>'
        . '<div class="noc-tile-value">' . e($value) . '</div><div class="noc-tile-sub">' . e($sub) . '</div></div>';
};

$downRows = '';
foreach ($d['down'] as $row) {
    $downRows .= '<li><span class="badge badge-danger mr-2">' . e($row['type']) . '</span>' . e($row['name']) . '</li>';
}
$cveRows = '';
foreach ($d['cve_top'] as $row) {
    $cveRows .= '<tr><td>' . e($row['name']) . '</td><td class="text-muted small">' . e($row['type']) . '</td><td class="text-right"><strong>' . (int) $row['alerts'] . '</strong></td></tr>';
}
$freqRows = '';
$sevTone = ['CRITICAL' => 'badge-dark', 'HIGH' => 'badge-danger', 'MEDIUM' => 'badge-warning', 'LOW' => 'badge-info'];
foreach ($d['cve_frequent'] as $row) {
    $freqRows .= '<tr><td><code>' . e($row['cve']) . '</code>' . ($row['kev'] ? ' <span class="badge badge-dark">KEV</span>' : '') . '</td>'
        . '<td><span class="badge ' . ($sevTone[$row['severity']] ?? 'badge-secondary') . '">' . e(strtolower($row['severity'])) . '</span></td>'
        . '<td class="text-right"><strong>' . (int) $row['devices'] . '</strong></td></tr>';
}
$netRows = '';
foreach ($d['networks_top'] as $row) {
    $netRows .= '<tr><td>' . e($row['name']) . '</td><td><code>' . e($row['cidr']) . '</code></td><td class="text-right">' . (int) $row['addrs'] . '</td></tr>';
}

// Otwarte incydenty z parametrami urządzenia (zamiast wykresu „Stan wg rodzaju”).
$inc = noc_incidents(8);
$scanners = noc_scanners();
$pctText = fn (?float $v) => $v === null ? '–' : round($v) . '%';
$incRows = '';
foreach ($inc['rows'] as $row) {
    $r = $row['incident'];
    $device = $r['entity_id'] ? '<a href="' . e(entity_url((string) $r['entity_type'], (int) $r['entity_id'])) . '">' . e(entity_display_name((string) $r['entity_type'], (int) $r['entity_id'])) . '</a>'
        : e((string) ($r['host_name'] ?: ($r['host_ip'] ?: '–')));
    $params = $r['entity_id']
        ? 'CPU ' . $pctText($row['cpu']) . ' · RAM ' . $pctText($row['ram']) . ' · ' . te('dysk') . ' ' . $pctText($row['disk'])
          . ' · ' . te('skanują: lokalnie {a}, zdalnie {b}', ['a' => $row['local'], 'b' => $row['remote']])
        : te('urządzenie spoza ewidencji');
    $incRows .= '<li class="noc-inc"><div>' . siem_level_badge((string) $r['level']) . ' <a href="index.php?page=incidents&amp;id=' . (int) $r['id'] . '">' . e(mb_strimwidth(siem_rule_label($r), 0, 70, '…')) . '</a>'
        . ' <span class="text-muted small">× ' . (int) $r['hits'] . '</span></div>'
        . '<div class="small"><strong>' . $device . '</strong> <span class="text-muted">· ' . $params . ' · ' . e(substr((string) $r['last_seen'], 0, 16)) . '</span></div></li>';
}

$typeLabels = [];
$typeUp = $typeDown = $typePaused = $typeOff = $typeNone = [];
foreach ($d['by_type'] as $t) {
    $typeLabels[] = $t['label'];
    $typeUp[] = $t['up'];
    $typeDown[] = $t['down'];
    $typePaused[] = $t['paused'];
    $typeOff[] = $t['off'];
    $typeNone[] = $t['none'];
}

$payload = [
    'states' => [$s['up'], $s['down'], $s['paused'], $s['off'], $s['none']],
    'typeLabels' => $typeLabels,
    'typeUp' => $typeUp, 'typeDown' => $typeDown, 'typePaused' => $typePaused, 'typeOff' => $typeOff, 'typeNone' => $typeNone,
    'sevLabels' => array_map('t', array_keys($sev)),
    'sevValues' => array_values($sev),
    'portal' => array_diff_key($pm = portal_metrics_series(24, 5), ['last' => 1]),
    'scans' => portal_metrics_scan_series(6),
];
// Obciążenie portalu: ostatnia próbka w nagłówku karty.
$pl = $pm['last'];
$fmt = fn ($v, int $dec = 0) => $v === null ? '–' : number_format((float) $v, $dec, ',', ' ');
$portalHead = $pl
    ? 'CPU ' . $fmt($pl['cpu_pct']) . '%' . ($pl['cpus'] ? ' (' . (int) $pl['cpus'] . ' ' . t('rdzeni') . ')' : '') . ' · load ' . $fmt($pl['load1'], 2)
      . ' · RAM ' . $fmt($pl['mem_pct']) . '% (' . $fmt($pl['mem_used_mb'] / 1024, 1) . ' / ' . $fmt($pl['mem_total_mb'] / 1024, 1) . ' GB)'
      . ' · ' . t('dysk') . ' ' . $fmt($pl['disk_pct']) . '% (' . $fmt($pl['disk_used_gb']) . ' / ' . $fmt($pl['disk_total_gb']) . ' GB)'
      . ' · ' . t('sieć') . ' ↓' . $fmt($pl['net_rx_kbps']) . ' ↑' . $fmt($pl['net_tx_kbps']) . ' kB/s'
      . ' · ' . t('połączenia z bazą') . ' ' . $fmt($pl['db_conn'])
      . ' · ' . t('agenty: lokalnie {a}, zdalnie {b}', ['a' => $fmt($pl['agents_local'] ?? null), 'b' => $fmt($pl['agents_remote'] ?? null)])
      . ' · ' . t('skany w toku: portal {a}, głęboki {b}, relay {c}', ['a' => $fmt($pl['scans_portal'] ?? null), 'b' => $fmt($pl['scans_deep'] ?? null),
          'c' => $fmt(isset($pl['scans_relay']) || isset($pl['jobs_relay']) ? (int) ($pl['scans_relay'] ?? 0) + (int) ($pl['jobs_relay'] ?? 0) : null)])
      . ' · ' . substr((string) $pl['ts'], 11, 5)
    : t('Brak próbek – pierwsza pojawi się w ciągu minuty od uruchomienia harmonogramu.');

// Szybkie sprawdzanie (portal i agenty relay): urządzenia sprawdzone w ostatnich 30 minutach.
$health = db()->query("SELECT COUNT(*) n, SUM(health_state = 'down') down, MAX(health_at) at FROM scan_targets WHERE enabled = 1 AND health_at >= NOW() - INTERVAL 30 MINUTE")->fetch() ?: [];
$healthText = !empty($health['at']) ? ' · <i class="fas fa-heartbeat mr-1"></i>' . te('Szybkie sprawdzenie {at}: {n} urządzeń, nie odpowiada {d}.', ['at' => substr((string) $health['at'], 11, 5), 'n' => (int) $health['n'], 'd' => (int) $health['down']]) : '';

// Licencje po terminie albo w oknie powiadomienia (jak Licencje → Do odnowienia).
$licExpiring = user_type_visible('licenses') ? licenses_expiring() : [];
$licExpired = count(array_filter($licExpiring, fn ($r) => $r['days'] < 0));
$licTile = user_type_visible('licenses') ? $tile(t('Licencje do odnowienia'), (string) count($licExpiring), $licExpired . ' ' . t('po terminie') . ' · ' . (count($licExpiring) - $licExpired) . ' ' . t('wkrótce wygasa'), $licExpired > 0 ? 'down' : (count($licExpiring) > 0 ? 'warn' : 'up')) : '';
$cc = compliance_counters();
$complianceTile = $cc['visible'] ? $tile(t('Zgodność NIS2 / DORA'), (string) ($cc['reports_late'] + $cc['reports_soon'] + $cc['reviews_due']),
    $cc['reports_late'] . ' ' . t('zgłoszeń po terminie') . ' · ' . $cc['reports_soon'] . ' ' . t('termin zgłoszenia wkrótce') . ' · ' . $cc['reviews_due'] . ' ' . t('zaległych przeglądów ryzyk'),
    $cc['reports_late'] > 0 ? 'down' : ($cc['reports_soon'] + $cc['reviews_due'] > 0 ? 'warn' : 'up')) : '';

$wrap = '<div class="noc-wrap">
  <div class="d-flex justify-content-between align-items-center mb-2">
    <div class="small text-muted">' . te('Stan na') . ': ' . e($d['generated']) . ' · ' . te('odświeżanie co 30 sekund w tle') . $healthText . '</div>
    <div class="small text-muted"><i class="fas fa-sync-alt mr-1"></i>' . te('automatycznie') . '</div>
  </div>
  <div class="noc-tiles">'
     . $tile(t('Urządzenia razem'), (string) $d['devices_total'], $s['up'] . ' ' . t('działa') . ' · ' . $s['down'] . ' ' . t('nie odpowiada') . ' · ' . $s['off'] . ' ' . t('VM wyłączonych'), 'info')
     . $tile(t('Działa'), $pct . '%', $s['up'] . ' ' . t('z {expected} (bez wyłączonych VM)', ['expected' => $expected]), 'up')
     . $tile(t('Nie odpowiadają'), (string) $d['down_count'], t('urządzeń w tym momencie'), $d['down_count'] > 0 ? 'down' : 'up')
     . $tile(t('CVE krytyczne i wysokie'), (string) $critHigh, $sev['CRITICAL'] . ' ' . t('krytycznych') . ' · ' . $sev['HIGH'] . ' ' . t('wysokich'), $critHigh > 0 ? 'down' : 'up')
     . $tile(t('CVE w KEV (aktywnie wykorzystywane)'), (string) $d['cve_kev'], t('wpisy na liście CISA KEV'), $d['cve_kev'] > 0 ? 'warn' : 'up')
     . $tile(t('Skanowanie'), (string) ($scanners['local'] + $scanners['targets']), $scanners['local'] . ' ' . t('agentów na hostach (lokalnie)') . ' · ' . $scanners['targets'] . ' ' . t('urządzeń skanowanych zdalnie') . ' · ' . $scanners['relays'] . ' ' . t('agentów relay') . ($scanners['probes'] ? ' · ' . $scanners['probes'] . ' ' . t('sond') : ''), 'info')
     . $licTile
     . $complianceTile
     . $tile(t('Sieci'), (string) $d['networks_total'], $d['addresses_total'] . ' ' . t('adresów') . ' · ' . $d['vlans_total'] . ' ' . t('VLANów'), 'info')
     . '</div>
  <div class="noc-grid">
    <div class="noc-card noc-span-3"><h3>' . te('Stan urządzeń') . '</h3><div class="noc-chart"><canvas id="noc-state"></canvas></div></div>
    <div class="noc-card noc-span-5"><h3><a class="text-reset" href="index.php?page=incidents">' . te('Incydenty otwarte') . ' (' . (int) $inc['total'] . ')</a></h3>'
     . ($incRows !== '' ? '<ul class="noc-list noc-incidents">' . $incRows . '</ul>' : '<div class="text-muted">' . te('Brak otwartych incydentów.') . '</div>') . '</div>
    <div class="noc-card noc-span-4"><h3>' . te('Zagrożenia CVE wg wagi') . '</h3><div class="noc-chart"><canvas id="noc-cve"></canvas></div></div>
    <div class="noc-card noc-span-4"><h3>' . te('Nie odpowiadają') . ' (' . (int) $d['down_count'] . ')</h3>'
     . ($downRows !== '' ? '<ul class="noc-list">' . $downRows . '</ul>' : '<div class="text-muted">' . te('Wszystko odpowiada.') . '</div>') . '</div>
    <div class="noc-card noc-span-4"><h3>' . te('Najwięcej alertów CVE (urządzenia)') . '</h3>'
     . ($cveRows !== '' ? '<table class="table table-sm mb-0"><tbody>' . $cveRows . '</tbody></table>' : '<div class="text-muted">' . te('Brak alertów.') . '</div>') . '</div>
    <div class="noc-card noc-span-4"><h3>' . te('Najczęściej występujące CVE') . '</h3>'
     . ($freqRows !== '' ? '<table class="table table-sm mb-0"><thead><tr><th>CVE</th><th>Waga</th><th class="text-right">' . te('Urządzeń') . '</th></tr></thead><tbody>' . $freqRows . '</tbody></table>' : '<div class="text-muted">' . te('Brak trafień CVE.') . '</div>') . '</div>
    <div class="noc-card noc-span-8"><h3>' . te('Obciążenie portalu (24 h)') . '</h3><div class="small text-muted mb-1">' . e($portalHead) . '</div>
      <div class="noc-portal"><div class="noc-chart noc-chart-sm"><canvas id="noc-portal-pct"></canvas></div><div class="noc-chart noc-chart-sm"><canvas id="noc-portal-net"></canvas></div><div class="noc-chart noc-chart-sm"><canvas id="noc-portal-agents"></canvas></div><div class="noc-chart noc-chart-sm"><canvas id="noc-portal-scans"></canvas></div></div></div>
    <div class="noc-card noc-span-4"><h3>' . te('Sieci') . '</h3>'
     . ($netRows !== '' ? '<table class="table table-sm mb-0"><thead><tr><th>' . te('Nazwa') . '</th><th>CIDR</th><th class="text-right">' . te('Adresy') . '</th></tr></thead><tbody>' . $netRows . '</tbody></table>' : '<div class="text-muted">' . te('Brak sieci.') . '</div>') . '</div>
  </div>
</div>';

// Tryb odświeżania w tle: sama treść i dane.
if (($_GET['partial'] ?? '') === '1') {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['html' => $wrap, 'data' => $payload], JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP);
    exit;
}

$html = '
<style>
.noc-wrap { font-size: 1rem; }
.noc-tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 12px; }
.noc-tile { background: #fff; border-radius: 8px; padding: 14px 16px; border-left: 6px solid #6c757d; box-shadow: 0 1px 2px rgba(0,0,0,.08); }
.noc-tile-label { color: #6c757d; text-transform: uppercase; font-size: .78em; letter-spacing: .04em; }
.noc-tile-value { font-size: 2.4em; font-weight: 700; line-height: 1.1; }
.noc-tile-sub { color: #6c757d; font-size: .9em; }
.noc-up { border-left-color: #28a745; } .noc-down { border-left-color: #dc3545; }
.noc-warn { border-left-color: #fd7e14; } .noc-info { border-left-color: #17a2b8; }
.noc-grid { display: grid; grid-template-columns: repeat(12, 1fr); gap: 12px; }
.noc-card { background: #fff; border-radius: 8px; padding: 12px 14px; box-shadow: 0 1px 2px rgba(0,0,0,.08); }
.noc-card h3 { font-size: 1em; font-weight: 600; margin: 0 0 8px; color: #343a40; }
.noc-span-3 { grid-column: span 3; } .noc-span-4 { grid-column: span 4; } .noc-span-5 { grid-column: span 5; }
.noc-span-8 { grid-column: span 8; }
.noc-chart { position: relative; height: 240px; }
.noc-portal { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; } .noc-portal > div { min-width: 0; overflow: hidden; } .noc-chart-sm { height: 220px; }
@media (max-width: 991px) { .noc-portal { grid-template-columns: 1fr; } }
.noc-list { max-height: 260px; overflow: auto; margin: 0; padding-left: 0; list-style: none; }
.noc-list li { padding: 3px 0; border-bottom: 1px solid #eef0f2; }
.noc-incidents { max-height: 240px; } .noc-inc { padding: 5px 0 !important; }
.noc-fs .main-header, .noc-fs .main-sidebar, .noc-fs .main-footer { display: none !important; }
.noc-fs .content-wrapper { margin-left: 0 !important; min-height: 0 !important; }
.noc-fs .content-header { display: none !important; }
.noc-fs .content > .container-fluid { padding-top: 8px; padding-bottom: 0 !important; }
@media (max-width: 991px) { .noc-span-3, .noc-span-4, .noc-span-5, .noc-span-8 { grid-column: span 12; } }
</style>
' . $wrap . '
<script>
window.NOC = ' . json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ';
(function () {
  var grid = { color: "rgba(0,0,0,.06)" };
  var charts = ["noc-state", "noc-type", "noc-cve", "noc-portal-pct", "noc-portal-net", "noc-portal-agents", "noc-portal-scans"];
  function draw() {
    if (!window.Chart) { return; }
    charts.forEach(function (id) { var c = Chart.getChart(document.getElementById(id)); if (c) { c.destroy(); } });
    var N = window.NOC;
    function bar(id, cfg) { var el = document.getElementById(id); if (el) { new Chart(el, cfg); } }
    bar("noc-state", { type: "doughnut", data: { labels: [' . json_encode(t('działa'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', ' . json_encode(t('nie odpowiada'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', ' . json_encode(t('wstrzymana'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', ' . json_encode(t('wyłączona (VM)'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', ' . json_encode(t('brak danych'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . '],
      datasets: [{ data: N.states, backgroundColor: ["#28a745", "#dc3545", "#ffc107", "#6c8ebf", "#adb5bd"] }] },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { position: "bottom" } } } });
    bar("noc-type", { type: "bar", data: { labels: N.typeLabels, datasets: [
        { label: ' . json_encode(t('działa'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', data: N.typeUp, backgroundColor: "#28a745" },
        { label: ' . json_encode(t('nie odpowiada'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', data: N.typeDown, backgroundColor: "#dc3545" },
        { label: ' . json_encode(t('wstrzymana'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', data: N.typePaused, backgroundColor: "#ffc107" },
        { label: ' . json_encode(t('wyłączona (VM)'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', data: N.typeOff, backgroundColor: "#6c8ebf" },
        { label: ' . json_encode(t('brak danych'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', data: N.typeNone, backgroundColor: "#adb5bd" }] },
      options: { maintainAspectRatio: false, animation: false, scales: { x: { stacked: true, grid: grid }, y: { stacked: true, grid: grid } }, plugins: { legend: { position: "bottom" } } } });
    bar("noc-cve", { type: "bar", data: { labels: N.sevLabels, datasets: [{ label: ' . json_encode(t('trafienia'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', data: N.sevValues,
        backgroundColor: ["#7b1fa2", "#dc3545", "#fd7e14", "#ffc107", "#adb5bd"] }] },
      options: { maintainAspectRatio: false, animation: false, indexAxis: "y", scales: { x: { grid: grid } }, plugins: { legend: { display: false } } } });
    var P = N.portal || {}, line = function (label, data, color) { return { label: label, data: data, borderColor: color, backgroundColor: color, borderWidth: 2, pointRadius: (data || []).length < 4 ? 3 : 0, tension: 0.2, spanGaps: true }; };
    var legend = { position: "bottom", labels: { boxWidth: 12, font: { size: 11 } } };
    bar("noc-portal-pct", { type: "line", data: { labels: P.labels || [], datasets: [
        line("CPU %", P.cpu || [], "#0d6efd"), line("RAM %", P.mem || [], "#7b1fa2"), line(' . json_encode(t('dysk') . ' %', JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', P.disk || [], "#fd7e14")] },
      options: { maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
        scales: { y: { min: 0, max: 100, grid: grid, ticks: { callback: function (v) { return v + "%"; } } }, x: { grid: { display: false }, ticks: { maxTicksLimit: 8, autoSkip: true } } },
        plugins: { legend: legend } } });
    bar("noc-portal-net", { type: "line", data: { labels: P.labels || [], datasets: [
        line(' . json_encode(t('odbiór kB/s'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', P.rx || [], "#17a2b8"), line(' . json_encode(t('wysyłka kB/s'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', P.tx || [], "#28a745")] },
      options: { maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
        scales: { y: { min: 0, grid: grid }, x: { grid: { display: false }, ticks: { maxTicksLimit: 6, autoSkip: true } } },
        plugins: { legend: legend, title: { display: true, text: ' . json_encode(t('Sieć portalu'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', font: { size: 11 } } } } });
    bar("noc-portal-agents", { type: "line", data: { labels: P.labels || [], datasets: [
        Object.assign(line(' . json_encode(t('lokalnie (na hostach)'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', P.agl || [], "#6f42c1"), { stepped: true, tension: 0 }),
        Object.assign(line(' . json_encode(t('zdalnie (relay, sondy)'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', P.agr || [], "#20c997"), { stepped: true, tension: 0 })] },
      options: { maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
        scales: { y: { min: 0, grid: grid, ticks: { precision: 0 } }, x: { grid: { display: false }, ticks: { maxTicksLimit: 6, autoSkip: true } } },
        plugins: { legend: legend, title: { display: true, text: ' . json_encode(t('Działające agenty'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', font: { size: 11 } } } } });
    var SC = N.scans || {}, saw = function (label, data, color, fill) {
      return { label: label, data: data, borderColor: color, backgroundColor: color + "33", fill: fill ? "origin" : false, borderWidth: 1.5, pointRadius: 0, tension: 0, spanGaps: false };
    };
    bar("noc-portal-scans", { type: "line", data: { labels: SC.labels || [], datasets: [
        saw(' . json_encode(t('portal – urządzenia'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', SC.scp || [], "#0d6efd", true),
        saw(' . json_encode(t('portal – skan głęboki'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', SC.scd || [], "#fd7e14", false),
        saw(' . json_encode(t('agenty relay'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', SC.scr || [], "#20c997", true)] },
      options: { maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
        scales: { y: { min: 0, grid: grid, ticks: { precision: 0 } }, x: { grid: { display: false }, ticks: { maxTicksLimit: 7, autoSkip: true, maxRotation: 0 } } },
        plugins: { legend: legend, title: { display: true, text: ' . json_encode(t('Skany w toku (ostatnie 6 h, co minutę)'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ', font: { size: 11 } } } } });
  }
  function refresh() {
    fetch("index.php?page=noc&partial=1", { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { if (!r.ok) { throw new Error(r.status); } return r.json(); })
      .then(function (j) {
        var wrap = document.querySelector(".noc-wrap");
        if (!wrap) { return; }
        wrap.outerHTML = j.html;
        window.NOC = j.data;
        draw();
      })
      .catch(function () { /* zostaje poprzedni stan; następna próba za minutę */ });
  }
  // Pełny ekran: całość ma się zmieścić na wysokość ekranu (bez przewijania), więc w razie potrzeby zmniejszamy widok.
  function fit() {
    var wrap = document.querySelector(".noc-wrap");
    if (!wrap) { return; }
    wrap.style.zoom = "";
    if (!document.body.classList.contains("noc-fs")) { return; }
    var top = wrap.getBoundingClientRect().top + window.scrollY;
    var h = wrap.scrollHeight, avail = window.innerHeight - top - 8;
    if (h > avail && h > 0) { wrap.style.zoom = String(Math.max(0.5, avail / h)); }
  }
  var fitTimer = null;
  function fitSoon() { clearTimeout(fitTimer); fitTimer = setTimeout(fit, 150); }
  var draw0 = draw;
  draw = function () { draw0(); fitSoon(); };
  window.addEventListener("resize", fitSoon);
  document.addEventListener("fullscreenchange", fitSoon);
  document.addEventListener("webkitfullscreenchange", fitSoon);
  window.addEventListener("load", draw);
  setInterval(refresh, 30 * 1000);
})();
</script>';

render_layout(t('Monitor'), $html, 'noc');

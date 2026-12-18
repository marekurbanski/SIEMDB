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
    'sevLabels' => array_keys($sev),
    'sevValues' => array_values($sev),
    'netLabels' => array_map(fn ($n) => $n['name'], $d['networks_top']),
    'netValues' => array_map(fn ($n) => $n['addrs'], $d['networks_top']),
];

$wrap = '<div class="noc-wrap">
  <div class="d-flex justify-content-between align-items-center mb-2">
    <div class="small text-muted">Stan na: ' . e($d['generated']) . ' · odświeżanie co minutę w tle</div>
    <div class="small text-muted"><i class="fas fa-sync-alt mr-1"></i>automatycznie</div>
  </div>
  <div class="noc-tiles">'
    . $tile('Urządzenia razem', (string) $d['devices_total'], $s['up'] . ' działa · ' . $s['down'] . ' nie odpowiada · ' . $s['off'] . ' VM wyłączonych', 'info')
    . $tile('Działa', $pct . '%', $s['up'] . ' z ' . $expected . ' (bez wyłączonych VM)', 'up')
    . $tile('Nie odpowiadają', (string) $d['down_count'], 'urządzeń w tym momencie', $d['down_count'] > 0 ? 'down' : 'up')
    . $tile('CVE krytyczne i wysokie', (string) $critHigh, $sev['CRITICAL'] . ' krytycznych · ' . $sev['HIGH'] . ' wysokich', $critHigh > 0 ? 'down' : 'up')
    . $tile('CVE w KEV (aktywnie wykorzystywane)', (string) $d['cve_kev'], 'wpisy na liście CISA KEV', $d['cve_kev'] > 0 ? 'warn' : 'up')
    . $tile('Sieci', (string) $d['networks_total'], $d['addresses_total'] . ' adresów · ' . $d['vlans_total'] . ' VLANów', 'info')
    . '</div>
  <div class="noc-grid">
    <div class="noc-card noc-span-3"><h3>Stan urządzeń</h3><div class="noc-chart"><canvas id="noc-state"></canvas></div></div>
    <div class="noc-card noc-span-5"><h3>Stan wg rodzaju</h3><div class="noc-chart"><canvas id="noc-type"></canvas></div></div>
    <div class="noc-card noc-span-4"><h3>Zagrożenia CVE wg wagi</h3><div class="noc-chart"><canvas id="noc-cve"></canvas></div></div>
    <div class="noc-card noc-span-4"><h3>Nie odpowiadają (' . (int) $d['down_count'] . ')</h3>'
    . ($downRows !== '' ? '<ul class="noc-list">' . $downRows . '</ul>' : '<div class="text-muted">Wszystko odpowiada.</div>') . '</div>
    <div class="noc-card noc-span-4"><h3>Najwięcej alertów CVE (urządzenia)</h3>'
    . ($cveRows !== '' ? '<table class="table table-sm mb-0"><tbody>' . $cveRows . '</tbody></table>' : '<div class="text-muted">Brak alertów.</div>') . '</div>
    <div class="noc-card noc-span-4"><h3>Najczęściej występujące CVE</h3>'
    . ($freqRows !== '' ? '<table class="table table-sm mb-0"><thead><tr><th>CVE</th><th>Waga</th><th class="text-right">Urządzeń</th></tr></thead><tbody>' . $freqRows . '</tbody></table>' : '<div class="text-muted">Brak trafień CVE.</div>') . '</div>
    <div class="noc-card noc-span-8"><h3>Adresy w sieciach (największe)</h3><div class="noc-chart"><canvas id="noc-net"></canvas></div></div>
    <div class="noc-card noc-span-4"><h3>Sieci</h3>'
    . ($netRows !== '' ? '<table class="table table-sm mb-0"><thead><tr><th>Nazwa</th><th>CIDR</th><th class="text-right">Adresy</th></tr></thead><tbody>' . $netRows . '</tbody></table>' : '<div class="text-muted">Brak sieci.</div>') . '</div>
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
.noc-list { max-height: 260px; overflow: auto; margin: 0; padding-left: 0; list-style: none; }
.noc-list li { padding: 3px 0; border-bottom: 1px solid #eef0f2; }
.noc-fs .main-header, .noc-fs .main-sidebar, .noc-fs .main-footer { display: none !important; }
.noc-fs .content-wrapper { margin-left: 0 !important; }
@media (max-width: 991px) { .noc-span-3, .noc-span-4, .noc-span-5, .noc-span-8 { grid-column: span 12; } }
</style>
' . $wrap . '
<script>
window.NOC = ' . json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) . ';
(function () {
  var grid = { color: "rgba(0,0,0,.06)" };
  var charts = ["noc-state", "noc-type", "noc-cve", "noc-net"];
  function draw() {
    if (!window.Chart) { return; }
    charts.forEach(function (id) { var c = Chart.getChart(document.getElementById(id)); if (c) { c.destroy(); } });
    var N = window.NOC;
    function bar(id, cfg) { var el = document.getElementById(id); if (el) { new Chart(el, cfg); } }
    bar("noc-state", { type: "doughnut", data: { labels: ["działa", "nie odpowiada", "wstrzymana", "wyłączona (VM)", "brak danych"],
      datasets: [{ data: N.states, backgroundColor: ["#28a745", "#dc3545", "#ffc107", "#6c8ebf", "#adb5bd"] }] },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { position: "bottom" } } } });
    bar("noc-type", { type: "bar", data: { labels: N.typeLabels, datasets: [
        { label: "działa", data: N.typeUp, backgroundColor: "#28a745" },
        { label: "nie odpowiada", data: N.typeDown, backgroundColor: "#dc3545" },
        { label: "wstrzymana", data: N.typePaused, backgroundColor: "#ffc107" },
        { label: "wyłączona (VM)", data: N.typeOff, backgroundColor: "#6c8ebf" },
        { label: "brak danych", data: N.typeNone, backgroundColor: "#adb5bd" }] },
      options: { maintainAspectRatio: false, animation: false, scales: { x: { stacked: true, grid: grid }, y: { stacked: true, grid: grid } }, plugins: { legend: { position: "bottom" } } } });
    bar("noc-cve", { type: "bar", data: { labels: N.sevLabels, datasets: [{ label: "trafienia", data: N.sevValues,
        backgroundColor: ["#7b1fa2", "#dc3545", "#fd7e14", "#ffc107", "#adb5bd"] }] },
      options: { maintainAspectRatio: false, animation: false, indexAxis: "y", scales: { x: { grid: grid } }, plugins: { legend: { display: false } } } });
    bar("noc-net", { type: "bar", data: { labels: N.netLabels, datasets: [{ label: "adresy", data: N.netValues, backgroundColor: "#17a2b8" }] },
      options: { maintainAspectRatio: false, animation: false, indexAxis: "y", scales: { x: { grid: grid } }, plugins: { legend: { display: false } } } });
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
  window.addEventListener("load", draw);
  setInterval(refresh, 60 * 1000);
})();
</script>';

render_layout('Monitor', $html, 'noc');

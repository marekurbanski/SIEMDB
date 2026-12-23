<?php

/** Przegląd zgodności NIS2 / DORA: punkty z dowodami z systemu, ocena, dokumenty, plan naprawczy, wydruk i CSV. Tylko administrator. */

if (!user_is_admin_role()) {
    render_forbidden(t('Przegląd zgodności'), t('przeglądu zgodności'), 'compliance_review');
    return;
}

$regime = (string) ($_GET['regime'] ?? '');
if (!in_array($regime, ['nis2', 'dora'], true)) {
    $regime = compliance_regime() === 'dora' ? 'dora' : 'nis2';
}
$pointKey = (string) ($_GET['point'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $key = (string) ($_POST['point'] ?? '');
    page_action('index.php?page=compliance_review&regime=' . $regime . '#point-' . rawurlencode($key), function (string $action) use ($key): array {
        if ($action !== 'save') {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        compliance_review_save($key, $_POST);
        return [t('Zapisano.')];
    });
}

$points = array_filter(array_map(fn ($key) => compliance_review_point($key), array_keys(compliance_review_points())), fn ($p) => $p['regime'] === $regime);
$evidence = compliance_evidence();
$levelBadge = fn (string $level) => ['bad' => '<i class="fas fa-times-circle text-danger"></i>', 'warn' => '<i class="fas fa-exclamation-triangle text-warning"></i>', 'ok' => '<i class="fas fa-check-circle text-success"></i>', 'info' => '<i class="fas fa-info-circle text-info"></i>'][$level];
$documents = db()->query('SELECT id, title FROM documents ORDER BY title')->fetchAll();
$documentTitles = array_column($documents, 'title', 'id');
$settings = compliance_settings();

/* ---------- CSV ---------- */
if (($_GET['export'] ?? '') === 'csv') {
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="przeglad-zgodnosci-' . $regime . '-' . date('Ymd') . '.csv"');
    $out = fopen('php://output', 'w');
    fwrite($out, "\xEF\xBB\xBF");
    fputcsv($out, [t('Punkt'), t('Wymaganie'), t('Ocena'), t('Uzasadnienie'), t('Dowody z systemu'), t('Dokumenty'), t('Ocenił'), t('Data oceny'), t('Zadania planu naprawczego')], ';');
    foreach ($points as $point) {
        $facts = [];
        foreach ($point['evidence'] as $key) {
            foreach ($evidence[$key] ?? [] as [$level, $text]) {
                $facts[] = '[' . $level . '] ' . $text;
            }
        }
        $tasks = remediation_plan_tasks('review', $point['key']);
        fputcsv($out, [$point['ref'] . ' – ' . $point['title'], $point['requirement'], compliance_review_statuses()[$point['status']] ?? t('nie oceniono'), $point['note'], implode("\n", $facts),
            implode("\n", array_map(fn ($id) => $documentTitles[$id] ?? ('#' . $id), $point['document_ids'])), $point['reviewed_by'], $point['reviewed_at'],
            $tasks ? tf('{a} z {b} ukończonych', ['a' => count(array_filter($tasks, fn ($t) => $t['status'] === 'done')), 'b' => count($tasks)]) : ''], ';');
    }
    fclose($out);
    log_event('data', 'compliance_export', 'Eksport przeglądu zgodności ' . $regime . ' (CSV)');
    exit;
}

/* ---------- Plan naprawczy jednego punktu ---------- */
if ($pointKey !== '' && ($point = compliance_review_point($pointKey))) {
    ob_start();
    echo flash_render();
    ?>
    <p><a href="index.php?page=compliance_review&amp;regime=<?= e($point['regime']) ?>#point-<?= e($point['key']) ?>"><i class="fas fa-arrow-left mr-1"></i><?= te('Przegląd zgodności') ?></a></p>
    <div class="card"><div class="card-header"><h3 class="card-title"><?= e($point['ref']) ?> – <?= e($point['title']) ?> <?= compliance_review_status_badge($point['status']) ?></h3></div>
        <div class="card-body"><p class="text-muted small"><?= e($point['requirement']) ?></p><?= $point['note'] !== '' ? '<p>' . nl2br(e($point['note'])) . '</p>' : '' ?><?= render_remediation_panel('review', $point['key']) ?></div></div>
    <?php
    render_layout(t('Plan naprawczy: {ref}', ['ref' => $point['ref']]), (string) ob_get_clean(), 'compliance_review');
    return;
}

$print = ($_GET['print'] ?? '') === '1';
$counts = array_count_values(array_map(fn ($p) => $p['status'] ?? 'none', $points));
ob_start();
if (!$print) {
    echo flash_render();
}
?>
<div class="<?= $print ? 'compliance-print' : '' ?>">
<?php if ($print): ?>
    <h2><?= te('Przegląd zgodności') ?> – <?= $regime === 'dora' ? 'DORA' : 'NIS2' ?></h2>
    <p><?= te('Podmiot') ?>: <strong><?= e($settings['entity_name'] ?: '—') ?></strong> · <?= te('Stan na') ?>: <?= e(date('Y-m-d H:i')) ?> · <?= te('Wydrukował') ?>: <?= e((string) (current_user()['name'] ?? '')) ?></p>
<?php else: ?>
<div class="d-flex flex-wrap align-items-center mb-3">
    <ul class="nav nav-pills mr-auto">
        <li class="nav-item"><a class="nav-link<?= $regime === 'nis2' ? ' active' : '' ?>" href="index.php?page=compliance_review&amp;regime=nis2">NIS2</a></li>
        <li class="nav-item"><a class="nav-link<?= $regime === 'dora' ? ' active' : '' ?>" href="index.php?page=compliance_review&amp;regime=dora">DORA</a></li>
    </ul>
    <a class="btn btn-sm btn-default mr-2" href="index.php?page=compliance_review&amp;regime=<?= $regime ?>&amp;print=1" target="_blank" rel="noopener"><i class="fas fa-print mr-1"></i><?= te('Wydruk / PDF') ?></a>
    <a class="btn btn-sm btn-default" href="index.php?page=compliance_review&amp;regime=<?= $regime ?>&amp;export=csv"><i class="fas fa-file-csv mr-1"></i>CSV</a>
</div>
<div class="alert alert-light border small"><i class="fas fa-info-circle mr-1"></i><?= te('Przy każdym punkcie są fakty z SIEMDB (stan na teraz) i Twoja ocena. System nie ocenia zgodności sam: ocenia człowiek, a uzasadnienie, dokumenty i historia ocen zostają jako materiał dla audytora. Przy luce utwórz plan naprawczy.') ?></div>
<?php endif; ?>
<p class="mb-2">
    <?php foreach (compliance_review_statuses() + ['none' => t('nie oceniono')] as $status => $label): ?>
        <span class="mr-3"><?= compliance_review_status_badge($status === 'none' ? null : $status) ?> <?= (int) ($counts[$status] ?? 0) ?></span>
    <?php endforeach; ?>
</p>
<?php foreach ($points as $point): $level = compliance_point_level($point); $tasks = remediation_plan_tasks('review', $point['key']); ?>
    <div class="card card-outline <?= ['met' => 'card-success', 'partial' => 'card-warning', 'not_met' => 'card-danger'][$point['status']] ?? 'card-secondary' ?> compliance-point" id="point-<?= e($point['key']) ?>">
        <div class="card-header"><h3 class="card-title text-wrap"><?= $levelBadge($level) ?> <strong><?= e($point['ref']) ?></strong> – <?= e($point['title']) ?> <?= compliance_review_status_badge($point['status']) ?></h3></div>
        <div class="card-body">
            <p class="small text-muted mb-2"><?= e($point['requirement']) ?></p>
            <div class="row">
                <div class="col-lg-6">
                    <h6 class="small text-uppercase text-muted"><?= te('Dowody z systemu') ?></h6>
                    <ul class="list-unstyled small mb-2">
                    <?php foreach ($point['evidence'] as $key): foreach ($evidence[$key] ?? [] as [$lvl, $text, $url]): ?>
                        <li class="mb-1"><?= $levelBadge($lvl) ?> <?= $url && !$print ? '<a href="' . e($url) . '">' . e($text) . '</a>' : e($text) ?></li>
                    <?php endforeach; endforeach; ?>
                    </ul>
                    <?php if ($tasks): ?><h6 class="small text-uppercase text-muted"><?= te('Plan naprawczy') ?></h6><?= render_tasks_progress($tasks) ?><?php endif; ?>
                    <?php if ($print && $point['document_ids']): ?><p class="small"><?= te('Dokumenty') ?>: <?= e(implode(', ', array_map(fn ($id) => $documentTitles[$id] ?? ('#' . $id), $point['document_ids']))) ?></p><?php endif; ?>
                </div>
                <div class="col-lg-6">
                    <?php if ($print): ?>
                        <p class="small mb-1"><strong><?= te('Ocena') ?>:</strong> <?= e(compliance_review_statuses()[$point['status']] ?? t('nie oceniono')) ?><?= $point['reviewed_at'] ? ' · ' . e((string) $point['reviewed_by']) . ', ' . e(substr((string) $point['reviewed_at'], 0, 16)) : '' ?></p>
                        <p class="small"><?= nl2br(e($point['note'])) ?></p>
                    <?php else: ?>
                    <form method="post" action="index.php?page=compliance_review&amp;regime=<?= $regime ?>">
                        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="point" value="<?= e($point['key']) ?>">
                        <div class="form-group mb-2"><label class="small mb-1" for="st-<?= e($point['key']) ?>"><?= te('Ocena') ?></label>
                            <select class="form-control form-control-sm" id="st-<?= e($point['key']) ?>" name="status"><option value=""><?= te('nie oceniono') ?></option><?php foreach (compliance_review_statuses() as $value => $label): ?><option value="<?= $value ?>"<?= $point['status'] === $value ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
                        <div class="form-group mb-2"><label class="small mb-1" for="nt-<?= e($point['key']) ?>"><?= te('Uzasadnienie, jak punkt jest spełniony') ?></label><textarea class="form-control form-control-sm" id="nt-<?= e($point['key']) ?>" name="note" rows="3"><?= e($point['note']) ?></textarea></div>
                        <div class="form-group mb-2"><label class="small mb-1" for="dc-<?= e($point['key']) ?>"><?= te('Dokumenty (polityki, procedury, protokoły)') ?></label>
                            <select class="form-control form-control-sm js-picker" id="dc-<?= e($point['key']) ?>" name="documents[]" multiple data-placeholder="<?= te('Wybierz dokument…') ?>"><?php foreach ($documents as $doc): ?><option value="<?= (int) $doc['id'] ?>"<?= in_array((int) $doc['id'], $point['document_ids'], true) ? ' selected' : '' ?>><?= e((string) $doc['title']) ?></option><?php endforeach; ?></select></div>
                        <button class="btn btn-sm btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz ocenę') ?></button>
                        <a class="btn btn-sm btn-default" href="index.php?page=compliance_review&amp;point=<?= e($point['key']) ?>"><i class="fas fa-route mr-1"></i><?= te('Plan naprawczy') ?></a>
                        <?php if ($point['reviewed_at']): ?><span class="small text-muted ml-2"><?= e((string) $point['reviewed_by']) ?>, <?= e(substr((string) $point['reviewed_at'], 0, 16)) ?></span><?php endif; ?>
                    </form>
                    <?php $log = compliance_review_log($point['key']); if (count($log) > 1): ?>
                        <details class="small mt-2"><summary><?= te('Historia ocen') ?> (<?= count($log) ?>)</summary><ul class="mb-0">
                        <?php foreach ($log as $entry): ?><li><?= e(substr((string) $entry['reviewed_at'], 0, 16)) ?> · <?= e((string) $entry['reviewed_by']) ?> · <?= e(compliance_review_statuses()[$entry['status']] ?? t('nie oceniono')) ?><?= $entry['note'] ? ' – ' . e(mb_strimwidth((string) $entry['note'], 0, 120, '…')) : '' ?></li><?php endforeach; ?>
                        </ul></details>
                    <?php endif; ?>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
<?php endforeach; ?>
<?php if ($print): ?><p class="small text-muted"><?= te('Dokument przygotowany w SIEMDB. Dowody z systemu przedstawiają stan na chwilę wydruku; ocenę wystawił człowiek.') ?></p><?php endif; ?>
</div>
<?php
$content = (string) ob_get_clean();
if ($print) {
    ?><!DOCTYPE html>
<html lang="<?= e(i18n_lang()) ?>"><head><meta charset="utf-8"><title><?= te('Przegląd zgodności') ?></title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/admin-lte@3.2/dist/css/adminlte.min.css"><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@5.15.4/css/all.min.css">
<style>body{background:#fff;padding:24px}.card{break-inside:avoid;box-shadow:none;border:1px solid #ddd}@media print{a{color:inherit;text-decoration:none}}</style></head>
<body onload="window.print()"><?= $content ?></body></html><?php
    exit;
}
render_layout(t('Przegląd zgodności (NIS2 / DORA)'), $content, 'compliance_review');

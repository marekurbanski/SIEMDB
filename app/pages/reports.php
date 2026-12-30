<?php

/**
 * Raporty: lista definicji (bez type) i jeden raport z opcjami (type). Opcje są w adresie, więc link odtwarza ten sam raport;
 * zapisana definicja to te same opcje pod nazwą. Dane: reports_data.php, wygląd: reports_render.php.
 */

$types = report_types();
$type = isset($types[$_GET['type'] ?? '']) ? (string) $_GET['type'] : '';
$defId = is_scalar($_GET['def'] ?? null) ? (string) $_GET['def'] : '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'ai') {
    // Podpowiedzi AI na żądanie: wynik zapamiętany, strona otwiera go po numerze.
    $out = [];
    try {
        if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
            throw new RuntimeException(t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
        }
        set_time_limit(300);
        session_write_close();
        $report = report_build($type, (array) json_decode((string) ($_POST['options'] ?? ''), true));
        $id = report_ai_store($report, report_ai_generate($report));
        $out['url'] = 'index.php?page=reports&type=' . $type . '&hint=' . $id . ($defId !== '' ? '&def=' . rawurlencode($defId) : '');
    } catch (Throwable $e) {
        $out['error'] = $e instanceof PDOException ? t('Nie udało się zapisać.') : td($e->getMessage());
    }
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($out, JSON_UNESCAPED_UNICODE);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=reports' . ($type !== '' ? '&type=' . $type : ''), function (string $action) use ($type): array {
        if ($action === 'save') {
            $id = report_def_save((int) ($_POST['id'] ?? 0), $type, (string) ($_POST['name'] ?? ''), (string) ($_POST['description'] ?? ''),
                ['ai' => !empty($_POST['with_ai'])] + (array) json_decode((string) ($_POST['options'] ?? ''), true), !empty($_POST['shared']));
            return [t('Zapisano raport.'), 'index.php?page=reports&type=' . $type . '&def=' . $id];
        }
        if ($action === 'delete') {
            report_def_delete((int) ($_POST['id'] ?? 0));
            return [t('Usunięto raport.'), 'index.php?page=reports'];
        }
        return [''];
    });
}

/* ---------- Lista definicji ---------- */
if ($type === '') {
    $defs = report_defs();
    $periods = report_periods();
    ob_start();
    ?>
    <?= flash_render() ?>
    <p class="text-muted"><?= te('Raport to rodzaj, okres, wybrane sekcje i filtry. Otwórz gotowy, zmień go przyciskiem „Dostosuj” i zapisz pod własną nazwą. Zapisany raport wyślesz też sam z Automatyzacji, blokiem „Raport z menu Raporty”.') ?></p>
    <div class="card">
        <div class="card-body p-0 table-responsive">
            <table class="table table-hover mb-0">
                <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Okres') ?></th><th><?= te('Kto dodał') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
                <tbody>
                <?php foreach ($defs as $d): $url = 'index.php?page=reports&type=' . $d['type'] . '&def=' . $d['id']; $o = report_options((string) $d['type'], $d['options']); ?>
                    <tr>
                        <td><a href="<?= e($url) ?>"><strong><?= e($d['name']) ?></strong></a><?php if (!empty($d['description'])): ?><div class="small text-muted"><?= e($d['description']) ?></div><?php endif; ?></td>
                        <td><i class="<?= e($types[$d['type']]['icon']) ?> mr-1 text-muted"></i><?= e($types[$d['type']]['label']) ?></td>
                        <td><?= e($o['period'] === 'custom' ? trim($o['from'] . ' – ' . $o['to']) : ($periods[$o['period']] ?? $o['period'])) ?></td>
                        <td><?= $d['builtin'] ? '<span class="text-muted">' . te('gotowy') . '</span>' : e($d['created_by']) . ($d['shared'] ? '' : ' <span class="badge badge-secondary">' . te('prywatny') . '</span>') ?></td>
                        <td class="text-right text-nowrap">
                            <a class="btn btn-sm btn-outline-secondary" href="<?= e($url) ?>&amp;format=pdf"><i class="fas fa-file-pdf mr-1"></i>PDF</a>
                            <?php if (report_def_can_edit($d)): ?>
                                <form method="post" action="index.php?page=reports" class="d-inline"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= (int) $d['id'] ?>">
                                    <button class="btn btn-sm btn-outline-danger" title="<?= te('Usuń') ?>" aria-label="<?= te('Usuń') ?>" data-confirm="<?= te('Usunąć raport „{name}”?', ['name' => $d['name']]) ?>"><i class="fas fa-trash"></i></button></form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
    <?php
    render_layout(t('Zapisane raporty'), (string) ob_get_clean(), 'reports');
    return;
}

/* ---------- Raport ---------- */
$defs = report_defs($type);
$def = $defs[$defId] ?? null;
$stored = isset($_GET['hint']) ? report_ai_get((int) $_GET['hint']) : null;
if ($stored && $stored['type'] !== $type) {
    $stored = null;
}
// Formularz i przyciski wysyłają komplet opcji (zawsze z „detail”); krótki adres, np. def=attacks&period=2d, zmienia tylko to, co podano.
$input = $stored ? $stored['options'] : (isset($_GET['detail']) ? array_diff_key($_GET, ['ai' => 1])
    : array_diff_key($_GET, ['ai' => 1]) + ($def['options'] ?? ['period' => $types[$type]['period']]));
$report = report_build($type, $input, $stored['ai'] ?? null);
$options = $report['options'];
$defExtra = $def ? ['def' => $def['id']] : [];

$format = (string) ($_GET['format'] ?? '');
if (in_array($format, ['pdf', 'csv'], true)) {
    $body = $format === 'pdf' ? report_pdf($report) : report_csv($report);
    header('Content-Type: ' . ($format === 'pdf' ? 'application/pdf' : 'text/csv; charset=utf-8'));
    header('Content-Disposition: attachment; filename="' . export_filename($report['title'], $format) . '"');
    header('Content-Length: ' . strlen($body));
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo $body;
    exit;
}

// Pobranie z zapamiętanymi podpowiedziami AI idzie po ich numerze: te same dane i ten sam tekst.
$fileUrl = fn (string $f): string => $stored ? 'index.php?page=reports&type=' . $type . '&hint=' . $stored['id'] . '&format=' . $f : report_url($type, $options, $defExtra + ['format' => $f]);
$quick = ['24h' => t('24 godziny'), '2d' => t('2 dni'), '3d' => t('3 dni'), '7d' => t('7 dni'), '30d' => t('30 dni')];
$canEdit = $def && report_def_can_edit($def);
ob_start();
?>
<?= flash_render() ?>
<div class="rep-bar">
    <?php if (count($defs) > 1): ?>
        <select class="form-control form-control-sm rep-def" aria-label="<?= te('Zapisane raporty') ?>" onchange="location.href=this.value">
            <?php foreach ($defs as $d): $on = $def ? (string) $def['id'] === (string) $d['id'] : (string) $d['id'] === $type; ?>
                <option value="<?= e('index.php?page=reports&type=' . $type . '&def=' . $d['id']) ?>"<?= $on ? ' selected' : '' ?>><?= e($d['name']) ?></option>
            <?php endforeach; ?>
        </select>
    <?php endif; ?>
    <div class="btn-group btn-group-sm" role="group" aria-label="<?= te('Okres') ?>">
        <?php foreach ($quick as $key => $label): ?>
            <a class="btn <?= $options['period'] === $key ? 'btn-primary' : 'btn-outline-primary' ?>" href="<?= e(report_url($type, ['period' => $key, 'from' => '', 'to' => ''] + $options, $defExtra)) ?>"><?= e($label) ?></a>
        <?php endforeach; ?>
    </div>
    <button type="button" class="btn btn-sm btn-outline-secondary" data-toggle="collapse" data-target="#rep-options" aria-expanded="false" aria-controls="rep-options"><i class="fas fa-sliders-h mr-1"></i><?= te('Dostosuj') ?></button>
    <div class="ml-auto d-flex flex-wrap" style="gap:.35rem">
        <?= ai_button('<button type="button" class="btn btn-sm btn-outline-info" id="rep-ai" title="' . te('AI przeczyta ten raport i napisze, co jest najważniejsze i co zrobić. Zapytanie jest płatne.') . '"><i class="fas fa-robot mr-1"></i>' . ($stored ? te('Podpowiedzi AI od nowa') : te('Podpowiedzi AI')) . '</button>') ?>
        <button type="button" class="btn btn-sm btn-outline-secondary" data-toggle="modal" data-target="#rep-save"><i class="fas fa-bookmark mr-1"></i><?= te('Zapisz raport') ?></button>
        <a class="btn btn-sm btn-outline-secondary" href="<?= e($fileUrl('csv')) ?>"><i class="fas fa-file-csv mr-1"></i>CSV</a>
        <a class="btn btn-sm btn-success" href="<?= e($fileUrl('pdf')) ?>"><i class="fas fa-file-pdf mr-1"></i>PDF</a>
    </div>
</div>
<div class="alert alert-info py-2" id="rep-ai-wait" hidden><i class="fas fa-spinner fa-spin mr-2"></i><?= te('AI czyta raport. To trwa zwykle do minuty.') ?></div>
<div class="alert alert-danger py-2" id="rep-ai-error" hidden></div>

<div class="collapse" id="rep-options">
    <form method="get" class="card card-body">
        <input type="hidden" name="page" value="reports"><input type="hidden" name="type" value="<?= e($type) ?>">
        <?php if ($def): ?><input type="hidden" name="def" value="<?= e((string) $def['id']) ?>"><?php endif; ?>
        <div class="form-row">
            <div class="form-group col-md-3"><label for="rep-title"><?= te('Tytuł') ?></label><input class="form-control form-control-sm" id="rep-title" name="title" maxlength="150" value="<?= e($options['title']) ?>" placeholder="<?= e($types[$type]['label']) ?>"></div>
            <div class="form-group col-md-3"><label for="rep-period"><?= te('Okres') ?></label><select class="form-control form-control-sm" id="rep-period" name="period">
                <?php foreach (report_periods() + [$options['period'] => $options['period']] as $key => $label): ?><option value="<?= e($key) ?>"<?= $options['period'] === (string) $key ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
            <div class="form-group col-md-4 rep-custom"><label for="rep-from"><?= te('Od – do') ?></label><div class="d-flex" style="gap:.25rem">
                <input type="date" class="form-control form-control-sm" id="rep-from" name="from" value="<?= e(substr($report['from'], 0, 10)) ?>"><input type="date" class="form-control form-control-sm" name="to" aria-label="<?= te('Do') ?>" value="<?= e(substr($report['to'], 0, 10)) ?>"></div></div>
            <div class="form-group col-md-2"><label for="rep-detail"><?= te('Szczegółowość') ?></label><select class="form-control form-control-sm" id="rep-detail" name="detail">
                <?php foreach (['short' => t('krótka'), 'normal' => t('zwykła'), 'full' => t('pełna')] as $key => $label): ?><option value="<?= $key ?>"<?= $options['detail'] === $key ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
        </div>
        <div class="row">
            <fieldset class="col-md-7"><legend class="h6"><?= te('Sekcje') ?></legend><div class="rep-checks">
                <?php foreach ($types[$type]['sections'] as $key => [$label]): ?>
                    <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="rep-s-<?= e($key) ?>" name="sections[]" value="<?= e($key) ?>"<?= in_array($key, $options['sections'], true) ? ' checked' : '' ?>><label class="custom-control-label font-weight-normal" for="rep-s-<?= e($key) ?>"><?= e($label) ?></label></div>
                <?php endforeach; ?></div></fieldset>
            <fieldset class="col-md-5"><legend class="h6"><?= te('Filtry') ?></legend>
                <?php foreach ($types[$type]['filters'] as $key => [$kind, $label, $list]): $value = $options['filters'][$key]; $fid = 'rep-f-' . $key; ?>
                    <?php if ($kind === 'checkbox'): ?>
                        <div class="custom-control custom-checkbox mb-2"><input type="checkbox" class="custom-control-input" id="<?= e($fid) ?>" name="filters[<?= e($key) ?>]" value="1"<?= $value === '1' ? ' checked' : '' ?>><label class="custom-control-label font-weight-normal" for="<?= e($fid) ?>"><?= e($label) ?></label></div>
                    <?php else: ?>
                        <div class="form-group mb-2"><label class="small mb-0" for="<?= e($fid) ?>"><?= e($label) ?></label>
                            <?php if ($kind === 'select'): ?><select class="form-control form-control-sm" id="<?= e($fid) ?>" name="filters[<?= e($key) ?>]"><?php foreach ($list as $k => $v): ?><option value="<?= e((string) $k) ?>"<?= $value === (string) $k ? ' selected' : '' ?>><?= e($v) ?></option><?php endforeach; ?></select>
                            <?php else: ?><input type="<?= $kind === 'number' ? 'number' : 'text' ?>" min="0" class="form-control form-control-sm" id="<?= e($fid) ?>" name="filters[<?= e($key) ?>]" value="<?= e($value) ?>"><?php endif; ?></div>
                    <?php endif; ?>
                <?php endforeach; ?>
            </fieldset>
        </div>
        <div class="mt-2"><button class="btn btn-sm btn-primary"><i class="fas fa-check mr-1"></i><?= te('Pokaż raport') ?></button></div>
    </form>
</div>

<div class="rep-head"><?php if ($report['title'] !== $types[$type]['label']): ?><h2><?= e($report['title']) ?></h2><?php endif; ?><div class="text-muted small"><?= te('Okres') ?>: <strong><?= e($report['period']) ?></strong> · <?= te('Wygenerowano: {t}', ['t' => $report['generated']]) ?></div></div>
<?= report_html($report) ?>

<div class="modal fade" id="rep-save" tabindex="-1" role="dialog" aria-labelledby="rep-save-title" aria-hidden="true">
    <div class="modal-dialog" role="document"><form method="post" action="index.php?page=reports&amp;type=<?= e($type) ?>" class="modal-content">
        <div class="modal-header"><h5 class="modal-title" id="rep-save-title"><?= te('Zapisz raport') ?></h5><button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button></div>
        <div class="modal-body">
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="save">
            <input type="hidden" name="options" value="<?= e(json_encode($options, JSON_UNESCAPED_UNICODE)) ?>">
            <p class="text-muted small"><?= te('Zapisuje opcje raportu (okres, sekcje, szczegółowość, filtry), nie jego treść. Raport z okresem „ostatnie 3 dni” pokaże zawsze trzy ostatnie dni.') ?></p>
            <div class="form-group"><label for="rep-name"><?= te('Nazwa') ?></label><input class="form-control" id="rep-name" name="name" maxlength="150" required value="<?= e($canEdit ? $def['name'] : ($options['title'] !== '' && !$def ? $options['title'] : '')) ?>"></div>
            <div class="form-group"><label for="rep-desc"><?= te('Opis') ?></label><input class="form-control" id="rep-desc" name="description" maxlength="500" value="<?= e($canEdit ? (string) $def['description'] : '') ?>"></div>
            <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="rep-shared" name="shared" value="1"<?= !$canEdit || $def['shared'] ? ' checked' : '' ?>><label class="custom-control-label font-weight-normal" for="rep-shared"><?= te('Widoczny dla innych osób z prawem do tego rodzaju raportu') ?></label></div>
            <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="rep-withai" name="with_ai" value="1"<?= $canEdit && !empty($def['options']['ai']) ? ' checked' : '' ?>><label class="custom-control-label font-weight-normal" for="rep-withai"><?= te('Dodawaj podpowiedzi AI, gdy raport robi Automatyzacja albo API (płatne)') ?></label></div>
        </div>
        <div class="modal-footer">
            <?php if ($canEdit): ?><button class="btn btn-outline-primary" name="id" value="0"><?= te('Zapisz jako nowy') ?></button><button class="btn btn-primary" name="id" value="<?= (int) $def['id'] ?>"><?= te('Zapisz zmiany') ?></button>
            <?php else: ?><button class="btn btn-primary"><?= te('Zapisz') ?></button><?php endif; ?>
        </div>
    </form></div>
</div>
<script>
(function () {
    var period = document.getElementById('rep-period'), custom = document.querySelector('.rep-custom');
    function sync() {
        custom.hidden = period.value !== 'custom';
        custom.querySelectorAll('input').forEach(function (i) { i.disabled = custom.hidden; });
    }
    period.addEventListener('change', sync);
    sync();
    var button = document.getElementById('rep-ai'), wait = document.getElementById('rep-ai-wait'), error = document.getElementById('rep-ai-error');
    button.addEventListener('click', function () {
        button.disabled = true;
        wait.hidden = false;
        error.hidden = true;
        var body = new FormData();
        body.append('csrf', <?= json_encode(sysmon_csrf()) ?>);
        body.append('action', 'ai');
        body.append('options', <?= json_encode(json_encode($options, JSON_UNESCAPED_UNICODE), JSON_HEX_TAG | JSON_HEX_AMP) ?>);
        fetch(<?= json_encode('index.php?page=reports&type=' . $type . ($def ? '&def=' . $def['id'] : '')) ?>, { method: 'POST', body: body, credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (d) {
                if (d.url) { location.href = d.url + '#rep-ai'; return; }
                throw new Error(d.error || <?= tj('Nie udało się połączyć z portalem.') ?>);
            })
            .catch(function (e) {
                error.textContent = e.message;
                error.hidden = false;
                wait.hidden = true;
                button.disabled = false;
            });
    });
})();
</script>
<?php
if (array_filter($report['sections'], fn ($s) => !empty($s['map']))) {
    layout_add_style('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css');
    layout_add_script('https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js');
    layout_add_script('assets/reports-map.js?v=20261230b');
}
render_layout($types[$type]['label'], (string) ob_get_clean(), 'reports_' . $type);

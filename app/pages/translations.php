<?php

/**
 * Tłumaczenia: wyszukiwarka i poprawianie wszystkich tekstów portalu, także polskich (własne nazwy).
 * POST action=save (JSON) - zapis jednego tekstu; action=mode - włącza / wyłącza poprawianie na stronie.
 */

if (!user_has('translate')) {
    render_forbidden(t('Tłumaczenia'), t('poprawiania tekstów portalu'), 'translations');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $ok = sysmon_csrf_ok($_POST['csrf'] ?? null);
    $action = (string) ($_POST['action'] ?? '');
    if ($action === 'save') {
        header('Content-Type: application/json; charset=UTF-8');
        try {
            if (!$ok) {
                throw new RuntimeException(t('Sesja wygasła – odśwież stronę.'));
            }
            $lang = (string) ($_POST['lang'] ?? '');
            $source = (string) ($_POST['source'] ?? '');
            $text = i18n_save($lang, $source, (string) ($_POST['text'] ?? ''));
            echo json_encode(['ok' => true, 'text' => $text, 'changed' => isset(i18n_overrides($lang)[$source])], JSON_UNESCAPED_UNICODE);
        } catch (RuntimeException $e) {
            http_response_code(422);
            echo json_encode(['ok' => false, 'error' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
        }
        return;
    }
    if ($action === 'mode' && $ok) {
        $_SESSION['i18n_edit'] = empty($_SESSION['i18n_edit']);
    }
    $back = (string) ($_POST['back'] ?? '');
    redirect(str_starts_with($back, 'index.php') ? i18n_back_url((string) substr($back, 10)) : 'index.php?page=translations');
}

$languages = i18n_languages();
$lang = isset($languages[$_GET['lang'] ?? '']) ? (string) $_GET['lang'] : i18n_lang();
$q = trim((string) ($_GET['q'] ?? ''));
$show = in_array($_GET['show'] ?? '', ['changed', 'missing'], true) ? $_GET['show'] : 'all';
$perPage = 50;

$overrides = i18n_overrides($lang);
$rows = [];
$counts = ['all' => 0, 'changed' => 0, 'missing' => 0];
foreach (i18n_sources() as $source => $files) {
    $source = (string) $source;
    $factory = i18n_factory($source, $lang);
    $own = $overrides[$source] ?? null;
    $haystack = $source . "\n" . $factory . "\n" . $own;
    if ($q !== '' && mb_stripos($haystack, $q) === false) {
        continue;
    }
    $is = ['all' => true, 'changed' => $own !== null, 'missing' => $own === null && $factory === ''];
    foreach ($is as $key => $yes) {
        $counts[$key] += $yes ? 1 : 0;
    }
    if ($is[$show]) {
        // Dokładne trafienie na górę, potem krótsze teksty.
        $exact = $q !== '' && in_array(mb_strtolower($q), [mb_strtolower($source), mb_strtolower($factory), mb_strtolower((string) $own)], true);
        $rows[] = ['source' => $source, 'factory' => $factory, 'own' => $own, 'files' => $files, 'sort' => [$exact ? 0 : 1, $q !== '' ? mb_strlen($source) : 0]];
    }
}
if ($q !== '') {
    usort($rows, fn ($a, $b) => $a['sort'] <=> $b['sort']);
}
$pages = max(1, (int) ceil(count($rows) / $perPage));
$pageNo = min($pages, max(1, (int) ($_GET['p'] ?? 1)));
$rowsShown = array_slice($rows, ($pageNo - 1) * $perPage, $perPage);

$authors = [];
$stmt = db()->prepare('SELECT t.source, t.updated_at, u.name FROM translations t LEFT JOIN users u ON u.id = t.updated_by WHERE t.lang = ?');
$stmt->execute([$lang]);
foreach ($stmt as $row) {
    $authors[$row['source']] = trim(($row['name'] ?? '') . ' ' . substr((string) $row['updated_at'], 0, 16));
}
$url = fn (array $change) => 'index.php?' . http_build_query(array_filter(array_merge(['page' => 'translations', 'lang' => $lang, 'q' => $q, 'show' => $show, 'p' => 1], $change), fn ($v) => $v !== ''));

ob_start();
?>
<div class="card">
    <div class="card-body">
        <p class="text-muted mb-3"><?= te('Tu zmienisz każdy tekst portalu: poprawisz tłumaczenie albo nadasz własną nazwę, także po polsku. Zmianę widzą od razu wszyscy, a aktualizacja portalu jej nie nadpisze.') ?>
            <?= th('Szybciej: przycisk z ołówkiem na górnym pasku, potem klik w tekst na stronie.') ?></p>
        <form method="get" action="index.php" class="form-row align-items-end">
            <input type="hidden" name="page" value="translations">
            <input type="hidden" name="show" value="<?= e($show) ?>">
            <div class="form-group col-md-3 mb-2">
                <label for="i18n-lang"><?= te('Język') ?></label>
                <select name="lang" id="i18n-lang" class="form-control form-control-sm" onchange="this.form.submit()">
                    <?php foreach ($languages as $code => $meta): ?><option value="<?= e($code) ?>" <?= $code === $lang ? 'selected' : '' ?>><?= e($meta['name']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="form-group col-md-6 mb-2">
                <label for="i18n-q"><?= te('Szukaj tekstu (polskiego, przetłumaczonego albo własnego)') ?></label>
                <input type="search" name="q" id="i18n-q" class="form-control form-control-sm" value="<?= e($q) ?>">
            </div>
            <div class="form-group col-md-3 mb-2"><button class="btn btn-sm btn-primary"><i class="fas fa-search mr-1"></i><?= te('Szukaj') ?></button></div>
        </form>
        <ul class="nav nav-pills mt-2">
            <?php foreach (['all' => t('Wszystkie'), 'changed' => t('Zmienione przez nas'), 'missing' => t('Bez tłumaczenia')] as $key => $label): ?>
                <?php if ($key === 'missing' && $lang === I18N_DEFAULT) { continue; } ?>
                <li class="nav-item"><a class="nav-link py-1 <?= $show === $key ? 'active' : '' ?>" href="<?= e($url(['show' => $key])) ?>"><?= e($label) ?> <span class="badge badge-light"><?= $counts[$key] ?></span></a></li>
            <?php endforeach; ?>
        </ul>
    </div>
    <div class="table-responsive">
        <table class="table table-sm i18n-table mb-0" id="i18n-table" data-lang="<?= e($lang) ?>">
            <thead><tr>
                <?php if ($lang !== I18N_DEFAULT): ?><th><?= te('Tekst polski') ?></th><?php endif; ?>
                <th><?= te('Tekst fabryczny') ?></th><th><?= te('Wasza wersja') ?></th><th></th>
            </tr></thead>
            <tbody>
            <?php foreach ($rowsShown as $row): ?>
                <tr class="<?= $row['own'] !== null ? 'i18n-changed' : '' ?>" data-source="<?= e($row['source']) ?>">
                    <?php if ($lang !== I18N_DEFAULT): ?><td class="i18n-source"><?= e($row['source']) ?></td><?php endif; ?>
                    <td class="i18n-source" title="<?= e(implode(', ', $row['files'])) ?>"><?= $row['factory'] !== '' ? e($row['factory']) : '<span class="badge badge-warning">' . te('brak tłumaczenia') . '</span>' ?></td>
                    <td><textarea class="form-control form-control-sm" rows="<?= mb_strlen($row['source']) > 90 ? 3 : 1 ?>" aria-label="<?= e($row['source']) ?>"><?= e((string) $row['own']) ?></textarea>
                        <div class="small text-muted i18n-status"><?= e($authors[$row['source']] ?? '') ?></div></td>
                    <td class="text-nowrap">
                        <button type="button" class="btn btn-sm btn-primary" data-i18n="save"><?= te('Zapisz') ?></button>
                        <button type="button" class="btn btn-sm btn-default" data-i18n="restore" <?= $row['own'] === null ? 'hidden' : '' ?>><?= te('Przywróć fabryczny') ?></button>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rowsShown): ?><tr><td colspan="4" class="text-muted"><?= te('Nic nie znaleziono.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php if ($pages > 1): ?>
        <div class="card-footer d-flex align-items-center">
            <a class="btn btn-sm btn-default <?= $pageNo <= 1 ? 'disabled' : '' ?>" href="<?= e($url(['p' => $pageNo - 1])) ?>"><?= te('Poprzednia') ?></a>
            <span class="mx-3"><?= te('Strona {n} z {all}', ['n' => $pageNo, 'all' => $pages]) ?></span>
            <a class="btn btn-sm btn-default <?= $pageNo >= $pages ? 'disabled' : '' ?>" href="<?= e($url(['p' => $pageNo + 1])) ?>"><?= te('Następna') ?></a>
        </div>
    <?php endif; ?>
</div>
<script>
document.getElementById('i18n-table').addEventListener('click', function (e) {
    var button = e.target.closest('[data-i18n]');
    if (!button) { return; }
    var row = button.closest('tr'), area = row.querySelector('textarea'), status = row.querySelector('.i18n-status'), restore = row.querySelector('[data-i18n="restore"]');
    button.disabled = true;
    fetch('index.php?page=translations', {
        method: 'POST', credentials: 'same-origin',
        body: new URLSearchParams({ csrf: window.SYSMON.csrf, action: 'save', lang: this.dataset.lang, source: row.dataset.source, text: button.dataset.i18n === 'save' ? area.value : '' })
    }).then(function (r) { return r.json(); }).then(function (r) {
        if (!r.ok) { throw new Error(r.error); }
        if (!r.changed) { area.value = ''; }
        row.classList.toggle('i18n-changed', r.changed);
        restore.hidden = !r.changed;
        status.className = 'small text-success i18n-status';
        status.textContent = <?= json_encode(t('Zapisano'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;
    }).catch(function (err) {
        status.className = 'small text-danger i18n-status';
        status.textContent = err.message;
    }).then(function () { button.disabled = false; });
});
</script>
<?php
render_layout(t('Tłumaczenia'), (string) ob_get_clean(), 'translations');

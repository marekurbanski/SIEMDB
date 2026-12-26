<?php

// Podatności: zestawienie wszystkich urządzeń (nieobsłużone / obsłużone), zmiany hurtowe i zadania naprawcze.
if (!current_user()) {
    redirect('index.php?page=login');
}

$view = in_array($_GET['view'] ?? '', VULNS_VIEWS, true) ? (string) $_GET['view'] : 'open';
$filters = [];
foreach (['q', 'severity', 'type', 'device', 'kev'] as $name) {
    $filters[$name] = trim((string) ($_GET[$name] ?? ''));
}
$back = 'index.php?' . http_build_query(['page' => 'vulns', 'view' => $view] + array_filter($filters, fn ($v) => $v !== ''));
$states = cve_review_states();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action($back, function (string $action) use ($view, $filters, $states): array {
        $ids = array_flip(array_filter(explode(',', (string) ($_POST['ids'] ?? ''))));
        $rows = array_intersect_key(vulns_rows($view, $filters), $ids);
        if (!$rows) {
            throw new RuntimeException(t('Zaznacz pozycje na liście.'));
        }
        $who = (string) (current_user_record()['email'] ?? '');
        if ($action === 'vulns_task') {
            $taskId = vulns_create_task($rows, $_POST);
            if (!empty($_POST['mark']) && $view === 'open') {
                vulns_set_state($rows, 'in_progress', t('Zadanie') . ' #' . $taskId, $who);
            }
            return [t('Utworzono zadanie nr {n}.', ['n' => $taskId])];
        }
        $state = $action === 'vulns_reopen' ? '' : (string) ($_POST['state'] ?? '');
        $note = trim((string) ($_POST['note'] ?? ''));
        if ($action !== 'vulns_reopen') {
            if ($action !== 'vulns_state' || !isset($states[$state])) {
                throw new RuntimeException(t('Nieznana akcja.'));
            }
            if ($state !== 'in_progress' && $note === '') {
                throw new RuntimeException(t('Wpisz komentarz: co zrobiono albo dlaczego pozycja jest obsłużona.'));
            }
        }
        $result = vulns_set_state($rows, $state, $note, $who);
        log_event('data', 'vulns_state', 'Podatności: status „' . ($state ?: 'nieobsłużone') . '” dla ' . $result['changed'] . ' wpisów (' . mb_substr(implode(', ', array_unique(array_column($rows, 'cve_id'))), 0, 300) . ')');
        return [t('Zmieniono wpisy (podatność na urządzeniu): {n}.', ['n' => $result['changed']]) . ($result['skipped'] ? ' ' . t('Pominięte (brak uprawnień albo status nie pasuje): {n}.', ['n' => $result['skipped']]) : '')];
    });
}

$all = vulns_rows($view, $filters);
$total = count($all);
$rows = array_slice($all, 0, 500, true);
$records = cve_records(array_column($rows, 'cve_id'));
$meta = cve_level_meta();
$types = versions_types();
$devices = versions_devices();
$canTask = user_is_admin_role() || user_can('create', 'tasks', 0);
$tab = fn (string $key, string $label) => '<li class="nav-item"><a class="nav-link' . ($view === $key ? ' active' : '') . '" href="index.php?page=vulns&amp;view=' . $key . '">' . e($label) . '</a></li>';
$option = fn (string $value, string $label, string $current) => '<option value="' . e($value) . '"' . ($value === $current ? ' selected' : '') . '>' . e($label) . '</option>';

ob_start();
?>
<?= flash_render() ?>
<ul class="nav nav-pills mb-3">
    <?= $tab('open', t('Nieobsłużone')) ?>
    <?= $tab('handled', t('Obsłużone')) ?>
    <li class="nav-item ml-auto align-self-center small"><a href="index.php?page=software&amp;view=cve"><?= te('Pobrane bazy i ustawienia') ?></a></li>
</ul>
<form class="card card-body py-2 mb-3" method="get" action="index.php">
    <input type="hidden" name="page" value="vulns"><input type="hidden" name="view" value="<?= e($view) ?>">
    <div class="form-row align-items-center">
        <div class="col-md-3 my-1"><input class="form-control form-control-sm" name="q" value="<?= e($filters['q']) ?>" placeholder="<?= te('CVE, produkt albo urządzenie') ?>" aria-label="<?= te('Szukaj') ?>"></div>
        <div class="col-md-2 my-1"><select class="form-control form-control-sm" name="severity" aria-label="<?= te('Ważność') ?>">
            <?= $option('', t('każda ważność'), $filters['severity']) . $option('alert', t('tylko groźne (Alert)'), $filters['severity']) ?>
            <?php foreach (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as $level): ?><?= $option($level, cve_severity_meta($level)[0], $filters['severity']) ?><?php endforeach; ?>
        </select></div>
        <div class="col-md-2 my-1"><select class="form-control form-control-sm" name="type" aria-label="<?= te('Rodzaj urządzenia') ?>">
            <?= $option('', t('każdy rodzaj'), $filters['type']) ?>
            <?php foreach ($types as $key => $label): ?><?= $option($key, $label, $filters['type']) ?><?php endforeach; ?>
        </select></div>
        <div class="col-md-2 my-1"><select class="form-control form-control-sm" name="device" aria-label="<?= te('Urządzenie') ?>">
            <?= $option('', t('każde urządzenie'), $filters['device']) ?>
            <?php foreach ($devices as $key => $device): ?><?= $option($key, (string) ($device['alias'] ?? $device['name']), $filters['device']) ?><?php endforeach; ?>
        </select></div>
        <div class="col-md-2 my-1"><label class="mb-0 small" title="<?= te('Wykorzystywana w prawdziwych atakach (CISA KEV)') ?>"><input type="checkbox" name="kev" value="1" <?= $filters['kev'] ? 'checked' : '' ?>> <?= te('tylko KEV') ?></label></div>
        <div class="col-md-1 my-1 text-right"><button class="btn btn-sm btn-default"><?= te('Filtruj') ?></button></div>
    </div>
</form>
<?php if (!cve_paid_fixes()): ?>
    <p class="small text-muted"><i class="fas fa-eye-slash mr-1"></i><?= te('Podatności z poprawką tylko w płatnym wsparciu (Ubuntu Pro, ELS) są ukryte.') ?> <a href="index.php?page=cve"><?= te('Ustawienia') ?></a></p>
<?php endif; ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= $view === 'open' ? te('Nieobsłużone podatności') : te('Obsłużone podatności') ?></h3>
        <div class="card-tools text-muted small"><?= te('pozycji:') ?> <strong><?= (int) $total ?></strong><?= $total > count($rows) ? ' · ' . tf('pokazano {n} najważniejszych – zawęź filtrami', ['n' => count($rows)]) : '' ?></div></div>
    <div class="card-body table-responsive p-0">
    <?php if (!$rows): ?>
        <p class="p-3 mb-0 text-muted"><?= $view === 'open' ? te('Brak nieobsłużonych podatności dla tych filtrów.') : te('Nie ma jeszcze obsłużonych pozycji.') ?></p>
    <?php else: ?>
        <table class="table table-hover mb-0 sysmon-data-table" data-page-size="50" data-bulk="#vulns-bulk">
            <thead><tr><th><?= te('Status') ?></th><th>CVE</th><th><?= te('Ważność') ?></th><th><?= te('Składnik') ?></th><th><?= te('Urządzenia') ?></th><th><?= $view === 'open' ? te('Jak usunąć') : te('Decyzja i komentarz') ?></th><th><?= te('Opis') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $hash => $row): ?>
                <?php [$severityLabel, $severityClass] = cve_severity_meta($row['severity']); ?>
                <tr data-id="<?= e($hash) ?>">
                    <td><span class="badge badge-<?= e($meta[$row['level']][1]) ?> font-weight-normal"><?= e($meta[$row['level']][0]) ?></span><?= $row['uncertain'] ? ' <span class="badge badge-light border font-weight-normal">' . te('do weryfikacji') . '</span>' : '' ?></td>
                    <td class="text-nowrap"><?php if ($row['cve_id'] === 'EOL'): ?><?= te('koniec wsparcia') ?><?php else: ?><a href="https://nvd.nist.gov/vuln/detail/<?= e($row['cve_id']) ?>" target="_blank" rel="noopener"><?= e($row['cve_id']) ?></a><?php endif; ?><?= $row['kev'] ? ' <span class="badge badge-dark font-weight-normal">KEV</span>' : '' ?></td>
                    <td class="text-nowrap"><span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $row['score'] !== null ? ' ' . e(number_format((float) $row['score'], 1)) : '' ?></span></td>
                    <td><?= e(td($row['component'])) ?></td>
                    <td>
                        <?php foreach ($row['devices'] as $key => $item): ?>
                            <div class="text-nowrap"><a href="<?= e(entity_url($item['device']['type'], (int) $item['device']['id'])) ?>"><?= e($item['device']['alias'] ?? $item['device']['name']) ?></a>
                                <a class="js-cve-open ml-1 small" href="index.php?page=cve&amp;entity=<?= e(urlencode($key)) ?>" title="<?= te('Szczegóły podatności tego urządzenia') ?>" aria-label="<?= te('Szczegóły podatności tego urządzenia') ?>"><i class="fas fa-bug"></i></a>
                                <?php if ($item['progress']): ?><?php $still = $item['progress']['state'] === 'fixed'; ?><span class="badge badge-<?= $still ? 'warning' : 'info' ?> font-weight-normal" title="<?= e(trim($item['progress']['note'] . ' (' . $item['progress']['reviewed_by'] . ', ' . substr((string) $item['progress']['reviewed_at'], 0, 16) . ')')) ?>"><?= $still ? te('nadal wykrywana po naprawie') : e($states['in_progress']) ?></span><?php endif; ?></div>
                        <?php endforeach; ?>
                    </td>
                    <td>
                        <?php if ($view === 'open'): ?>
                            <?= $row['fix'] !== '' ? ($row['cve_id'] === 'EOL' ? e(td($row['fix'])) : te('Aktualizacja') . ' ' . e(td($row['fix']))) : '<span class="text-muted">' . te('sprawdź biuletyn producenta') . '</span>' ?>
                        <?php else: ?>
                            <?php
                            // Te same decyzje na kilku urządzeniach pokazujemy raz.
                            $decisions = [];
                            foreach ($row['devices'] as $item) {
                                $review = $item['review'];
                                $decisions[$review['state'] . '|' . $review['note'] . '|' . $review['reviewed_by'] . '|' . substr((string) $review['reviewed_at'], 0, 16)] = $review;
                            }
                            ?>
                            <?php foreach ($decisions as $review): ?>
                                <div class="mb-1"><strong><?= e($states[$review['state']] ?? $review['state']) ?></strong><?= $review['note'] ? ' – ' . e((string) $review['note']) : '' ?>
                                    <div class="small text-muted"><?= e((string) $review['reviewed_by']) ?>, <?= e(substr((string) $review['reviewed_at'], 0, 16)) ?><?= !empty($review['global']) ? ', ' . te('dla wszystkich urządzeń') : '' ?></div>
                                    <?php if ($review['state'] === 'fixed'): ?><div class="small text-muted"><i class="fas fa-hourglass-half mr-1"></i><?= te('potwierdzi następny skan') ?></div><?php endif; ?></div>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </td>
                    <td class="small text-muted"><?= e(mb_strimwidth((string) ($records[$row['cve_id']]['description'] ?? ''), 0, 180, '…')) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>
    </div>
</div>
<?php if ($rows): ?>
<div class="modal fade" id="vulns-bulk" tabindex="-1" role="dialog" aria-labelledby="vulns-bulk-title" aria-hidden="true">
    <div class="modal-dialog" role="document">
        <form class="modal-content" method="post" action="<?= e($back) ?>">
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
            <input type="hidden" name="ids" value="">
            <div class="modal-header">
                <h5 class="modal-title" id="vulns-bulk-title"><i class="fas fa-layer-group mr-2"></i><?= te('Obsługa podatności') ?></h5>
                <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
            </div>
            <div class="modal-body">
                <p><?= te('Zaznaczone wiersze:') ?> <strong class="js-bulk-count">0</strong>. <?= te('Zmiana obejmie wszystkie urządzenia widoczne w zaznaczonych wierszach, do których masz prawo edycji.') ?></p>
                <div class="form-group"><label for="vulns-op"><?= te('Co zrobić') ?></label>
                    <select class="form-control" id="vulns-op" name="action">
                        <option value="vulns_state"><?= te('Ustaw status') ?></option>
                        <?php if ($canTask): ?><option value="vulns_task"><?= te('Utwórz zadanie naprawcze') ?></option><?php endif; ?>
                        <option value="vulns_reopen"><?= te('Przywróć do nieobsłużonych') ?></option>
                    </select></div>
                <div data-op="vulns_state">
                    <div class="form-group"><label for="vulns-state"><?= te('Status') ?></label>
                        <select class="form-control" id="vulns-state" name="state"><?php foreach ($states as $key => $label): ?><option value="<?= e($key) ?>"><?= e($label) ?></option><?php endforeach; ?></select></div>
                    <div class="form-group mb-0"><label for="vulns-note"><?= te('Komentarz') ?></label>
                        <textarea class="form-control" id="vulns-note" name="note" rows="3" maxlength="255"></textarea>
                        <small class="form-text text-muted"><?= te('„W trakcie naprawy” zostawia pozycję na liście nieobsłużonych. Pozostałe statusy przenoszą ją do obsłużonych i wymagają komentarza.') ?> <?= te('„Naprawione ręcznie” sprawdza następny skan: jeśli nadal wykryje podatność, pozycja wróci.') ?></small></div>
                </div>
                <?php if ($canTask): ?><div data-op="vulns_task" hidden>
                    <div class="form-group"><label for="vulns-title"><?= te('Tytuł zadania') ?></label><input class="form-control" id="vulns-title" name="title" maxlength="255" value="<?= te('Usunięcie podatności') ?>"></div>
                    <div class="form-group"><label for="vulns-project"><?= te('Projekt') ?></label>
                        <select class="form-control" id="vulns-project" name="project_id"><option value="">- <?= te('wybierz') ?> -</option>
                            <?php foreach (option_rows('projects') as $project): ?><?php if (user_can('view', 'projects', (int) $project['id'])): ?><option value="<?= (int) $project['id'] ?>"><?= e((string) $project['label']) ?></option><?php endif; ?><?php endforeach; ?>
                        </select></div>
                    <div class="form-row">
                        <div class="col form-group"><label for="vulns-assignee"><?= te('Osoba odpowiedzialna') ?></label>
                            <select class="form-control" id="vulns-assignee" name="assignee"><option value="">-</option>
                                <?php foreach (db()->query('SELECT id, name, email FROM users WHERE active = 1 ORDER BY name') as $person): ?><option value="<?= (int) $person['id'] ?>"><?= e($person['name'] ?: $person['email']) ?></option><?php endforeach; ?>
                            </select></div>
                        <div class="col form-group"><label for="vulns-due"><?= te('Termin') ?></label><input class="form-control" type="date" id="vulns-due" name="due_date"></div>
                    </div>
                    <label class="mb-0"><input type="checkbox" name="mark" value="1" checked> <?= te('oznacz pozycje jako „w trakcie naprawy”') ?></label>
                </div><?php endif; ?>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                <button class="btn btn-primary"><i class="fas fa-check mr-1"></i><?= te('Zapisz') ?></button>
            </div>
        </form>
    </div>
</div>
<script>
(function () {
    var modal = document.getElementById('vulns-bulk');
    var op = document.getElementById('vulns-op');
    function sync() {
        modal.querySelectorAll('[data-op]').forEach(function (el) { el.hidden = el.getAttribute('data-op') !== op.value; });
    }
    op.addEventListener('change', sync);
    sync();
})();
</script>
<?php endif; ?>
<?php
render_layout(t('Podatności'), (string) ob_get_clean(), $view === 'handled' ? 'vulns_handled' : 'vulns');

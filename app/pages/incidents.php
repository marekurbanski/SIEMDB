<?php

/** Incydenty bezpieczeństwa: lista, szczegóły, zmiana stanu i zadanie. */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $id = (int) ($_POST['id'] ?? 0);
    page_action('index.php?page=incidents&id=' . $id, function (string $action) use ($id): array {
        $incident = siem_incident($id);
        if (!$incident || !siem_can_view($incident) || !siem_can_edit($incident)) {
            throw new RuntimeException(t('Brak uprawnień.'));
        }
        if ($action === 'status') {
            $status = (string) ($_POST['status'] ?? '');
            if (!in_array($status, ['open', 'ack', 'closed'], true)) {
                throw new RuntimeException(t('Nieznana akcja.'));
            }
            $closed = $status === 'closed';
            db()->prepare('UPDATE siem_incidents SET status = ?, note = ?, closed_by = ?, closed_at = ' . ($closed ? 'NOW()' : 'NULL') . ' WHERE id = ?')
                ->execute([$status, mb_substr(trim((string) ($_POST['note'] ?? '')), 0, 4000) ?: null, $closed ? (string) (current_user()['name'] ?? '') : null, $id]);
            log_event('data', 'siem_status', 'Incydent #' . $id . ': ' . $status);
            return [t('Zapisano.')];
        }
        if ($action === 'task') {
            $project = (int) ($_POST['project_id'] ?? 0);
            if ($incident['task_id'] && entity_exists_task((int) $incident['task_id'])) {
                throw new RuntimeException(t('Ten incydent ma już zadanie.'));
            }
            if (!user_can('edit', 'projects', $project)) {
                throw new RuntimeException(t('Brak uprawnień.'));
            }
            return [t('Utworzono zadanie.'), entity_url('tasks', siem_create_task($incident, $project))];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

function entity_exists_task(int $id): bool
{
    $stmt = db()->prepare('SELECT 1 FROM tasks WHERE id = ?');
    $stmt->execute([$id]);
    return (bool) $stmt->fetchColumn();
}

$elementLink = function (array $r): string {
    return $r['entity_id'] ? '<a href="' . e(entity_url((string) $r['entity_type'], (int) $r['entity_id'])) . '"><strong>' . e(entity_display_name((string) $r['entity_type'], (int) $r['entity_id'])) . '</strong></a>'
        : e((string) ($r['host_name'] ?: '–')) . ($r['host_ip'] ? ' <small class="text-muted">' . e($r['host_ip']) . '</small>' : '');
};

$id = (int) ($_GET['id'] ?? 0);
if ($id > 0) {
    $incident = siem_incident($id);
    if (!$incident || !siem_can_view($incident)) {
        render_forbidden(t('Incydenty'), t('tego incydentu'), 'incidents');
        return;
    }
    $canEdit = siem_can_edit($incident);
    $hasTask = $incident['task_id'] && entity_exists_task((int) $incident['task_id']);
    $projects = $canEdit && !$hasTask ? array_filter(db()->query('SELECT id, name FROM projects ORDER BY name')->fetchAll(), fn ($p) => user_can('edit', 'projects', (int) $p['id'])) : [];
    ob_start();
    ?>
    <?= flash_render() ?>
    <p><a href="index.php?page=incidents"><i class="fas fa-arrow-left mr-1"></i><?= te('Wszystkie incydenty') ?></a></p>
    <div class="row">
        <div class="col-xl-7"><div class="card">
            <div class="card-header"><h3 class="card-title text-wrap"><?= siem_level_badge($incident['level']) ?> <?= e(siem_rule_label($incident)) ?></h3></div>
            <div class="card-body">
                <dl class="row mb-0">
                    <dt class="col-sm-4"><?= te('Stan') ?></dt><dd class="col-sm-8"><?= siem_status_badge($incident['status']) ?><?= $incident['closed_by'] ? ' ' . e($incident['closed_by']) . ', ' . e($incident['closed_at']) : '' ?></dd>
                    <dt class="col-sm-4"><?= te('Urządzenie') ?></dt><dd class="col-sm-8"><?= $elementLink($incident) ?></dd>
                    <?php if ($incident['source_ip']): ?><dt class="col-sm-4"><?= te('Adres źródłowy') ?></dt><dd class="col-sm-8"><?= e($incident['source_ip']) ?></dd><?php endif; ?>
                    <dt class="col-sm-4"><?= te('Ile razy') ?></dt><dd class="col-sm-8"><?= (int) $incident['hits'] ?></dd>
                    <dt class="col-sm-4"><?= te('Pierwszy raz') ?></dt><dd class="col-sm-8"><?= e($incident['first_seen']) ?></dd>
                    <dt class="col-sm-4"><?= te('Ostatni raz') ?></dt><dd class="col-sm-8"><?= e($incident['last_seen']) ?></dd>
                    <?php if ($incident['tags']): ?><dt class="col-sm-4">MITRE ATT&amp;CK</dt><dd class="col-sm-8"><?= e(str_replace('attack.', '', $incident['tags'])) ?></dd><?php endif; ?>
                    <dt class="col-sm-4"><?= te('Zadanie') ?></dt><dd class="col-sm-8"><?= $hasTask ? '<a href="' . e(entity_url('tasks', (int) $incident['task_id'])) . '">#' . (int) $incident['task_id'] . '</a>' : '–' ?></dd>
                </dl>
            </div>
        </div></div>
        <?php if ($canEdit): ?>
        <div class="col-xl-5"><div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Obsługa') ?></h3></div>
            <form method="post" action="index.php?page=incidents" class="card-body">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="status"><input type="hidden" name="id" value="<?= $id ?>">
                <div class="form-group"><label for="i-status"><?= te('Stan') ?></label><select class="form-control" id="i-status" name="status"><?php foreach (['open' => t('nowy'), 'ack' => t('w toku'), 'closed' => t('zamknięty')] as $value => $label): ?><option value="<?= $value ?>"<?= $value === $incident['status'] ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
                <div class="form-group"><label for="i-note"><?= te('Notatka') ?></label><textarea class="form-control" id="i-note" name="note" rows="3"><?= e((string) $incident['note']) ?></textarea></div>
                <button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
            </form>
            <?php if ($projects): ?>
            <form method="post" action="index.php?page=incidents" class="card-footer">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="task"><input type="hidden" name="id" value="<?= $id ?>">
                <label for="i-project"><?= te('Utwórz zadanie w projekcie') ?></label>
                <div class="input-group"><select class="form-control" id="i-project" name="project_id"><?php foreach ($projects as $p): ?><option value="<?= (int) $p['id'] ?>"<?= (int) $p['id'] === setting_int('siem_task_project', 0) ? ' selected' : '' ?>><?= e($p['name']) ?></option><?php endforeach; ?></select>
                <div class="input-group-append"><button class="btn btn-default"><i class="fas fa-tasks mr-1"></i><?= te('Utwórz zadanie') ?></button></div></div>
            </form>
            <?php endif; ?>
        </div></div>
        <?php endif; ?>
    </div>
    <div class="card"><div class="card-header"><h3 class="card-title"><?= te('Ostatnie zdarzenie') ?></h3><?php if ($incident['entity_type'] === 'network_devices' && $incident['entity_id']): ?><div class="card-tools"><a class="btn btn-sm btn-default" href="<?= e(entity_url('network_devices', (int) $incident['entity_id'], 'tab-nd-security')) ?>"><?= te('Bezpieczeństwo urządzenia') ?></a></div><?php endif; ?></div><div class="card-body p-0"><pre class="code-box mb-0"><?= e((string) $incident['sample']) ?></pre></div></div>
    <?php
    render_layout(t('Incydent bezpieczeństwa nr {id}', ['id' => $id]), (string) ob_get_clean(), 'incidents');
    return;
}

$all = ($_GET['show'] ?? '') === 'all';
$rows = array_values(array_filter(db()->query('SELECT * FROM siem_incidents' . ($all ? '' : " WHERE status <> 'closed'") . " ORDER BY status = 'closed', FIELD(level, 'critical', 'high', 'medium', 'low'), last_seen DESC LIMIT 2000")->fetchAll(), 'siem_can_view'));
// Lista incydentów (także odświeżana w tle co 30 s - ?partial=1 zwraca samą listę).
ob_start();
?>
    <?php if (!$rows): ?><p class="p-3 mb-0 text-muted"><?= $all || siem_configured() ? te('Brak incydentów.') : te('SIEM nie jest jeszcze połączony. Administrator ustawia go w Ustawienia → SIEM.') ?></p><?php else: ?>
    <table class="table table-hover mb-0 sysmon-data-table" data-page-size="50">
        <thead><tr><th><?= te('Poziom') ?></th><th><?= te('Stan') ?></th><th><?= te('Co się stało') ?></th><th><?= te('Urządzenie') ?></th><th><?= te('Ile razy') ?></th><th><?= te('Ostatni raz') ?></th><th><?= te('Zadanie') ?></th></tr></thead>
        <tbody>
        <?php foreach ($rows as $r): ?>
            <tr>
                <td><?= siem_level_badge($r['level']) ?></td>
                <td><?= siem_status_badge($r['status']) ?></td>
                <td class="text-wrap"><a href="index.php?page=incidents&amp;id=<?= (int) $r['id'] ?>"><?= e(siem_rule_label($r)) ?></a></td>
                <td class="text-wrap"><?= $elementLink($r) ?></td>
                <td><?= (int) $r['hits'] ?></td>
                <td class="text-nowrap"><?= e($r['last_seen']) ?></td>
                <td><?= $r['task_id'] ? '<a href="' . e(entity_url('tasks', (int) $r['task_id'])) . '">#' . (int) $r['task_id'] . '</a>' : '' ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php endif; ?>
<?php
$list = (string) ob_get_clean();
if (($_GET['partial'] ?? '') === '1') {
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    echo $list;
    exit;
}
$partialUrl = 'index.php?page=incidents' . ($all ? '&show=all' : '') . '&partial=1';
ob_start();
?>
<?= flash_render() ?>
<ul class="nav nav-pills mb-3">
    <li class="nav-item"><a class="nav-link<?= $all ? '' : ' active' ?>" href="index.php?page=incidents"><?= te('Otwarte') ?></a></li>
    <li class="nav-item"><a class="nav-link<?= $all ? ' active' : '' ?>" href="index.php?page=incidents&amp;show=all"><?= te('Wszystkie') ?></a></li>
    <li class="nav-item ml-auto small text-muted align-self-center"><i class="fas fa-sync-alt mr-1"></i><?= te('odświeżane co 30 sekund') ?></li>
</ul>
<div class="card" id="incidents-live" data-url="<?= e($partialUrl) ?>"><div class="card-body table-responsive p-0"><?= $list ?></div></div>
<script>
(function () {
    // Odświeżanie w tle; pomijane, gdy ktoś właśnie pisze w filtrze tabeli albo karta jest ukryta.
    var box = document.getElementById('incidents-live');
    setInterval(function () {
        if (document.hidden || (document.activeElement && box.contains(document.activeElement) && document.activeElement.tagName === 'INPUT')) {
            return;
        }
        fetch(box.getAttribute('data-url'), { credentials: 'same-origin', cache: 'no-store' })
            .then(function (r) { if (!r.ok || r.redirected) { throw new Error(r.status); } return r.text(); })
            .then(function (html) {
                // Pasek narzędzi i stronicowanie tabeli leżą obok niej, w tej samej karcie - całość budowana od nowa.
                box.innerHTML = '<div class="card-body table-responsive p-0">' + html + '</div>';
                if (window.sysmonEnhanceTables) { window.sysmonEnhanceTables(box); }
            })
            .catch(function () { /* zostaje poprzedni stan */ });
    }, 30000);
})();
</script>
<?php
render_layout(t('Incydenty'), (string) ob_get_clean(), 'incidents');

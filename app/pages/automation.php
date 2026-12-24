<?php

/**
 * Automatyzacja: lista przepływów n8n (włącz / wyłącz / edytuj / usuń), historia uruchomień, prośby o zgodę
 * i edytor n8n w oknie portalu (ramka pod /automation/, logowanie przez portal - patrz app/lib/automation.php).
 */

$view = (string) ($_GET['view'] ?? 'list');
$back = 'index.php?page=automation' . ($view !== 'list' ? '&view=' . rawurlencode($view) : '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action($back, function (string $action): array {
        if (in_array($action, ['approve', 'reject'], true)) {
            automation_approval_decide((int) ($_POST['id'] ?? 0), $action === 'approve');
            if ($action === 'reject') {
                return [t('Odrzucono - automatyzacja dostanie odmowę.'), 'index.php?page=automation&view=approvals'];
            }
            return [t('Zatwierdzono - działanie wykonuje się w tle, automatyzacja pójdzie dalej za kilka sekund.'), 'index.php?page=automation&view=approvals'];
        }
        $cookie = automation_session_start();
        $id = (string) ($_POST['id'] ?? '');
        if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/', $id)) {
            throw new RuntimeException(t('Nieznana automatyzacja.'));
        }
        if ($action === 'toggle') {
            $on = !empty($_POST['active']);
            automation_workflow_toggle($cookie, $id, $on);
            log_event('data', 'automation_toggle', 'Automatyzacja ' . $id . ($on ? ' włączona' : ' wyłączona'));
            return [$on ? t('Automatyzacja włączona.') : t('Automatyzacja wyłączona.')];
        }
        if ($action === 'delete') {
            $name = (string) (automation_workflow($cookie, $id)['name'] ?? $id);
            automation_workflow_delete($cookie, $id);
            log_event('data', 'automation_delete', 'Usunięto automatyzację „' . $name . '”');
            return [t('Usunięto automatyzację „{name}”.', ['name' => $name])];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

if (isset($_GET['relogin'])) {
    unset($_SESSION['automation']);      // edytor trafił na ekran logowania n8n - nowa sesja
}
ob_start();
echo flash_render();

$error = null;
$cookie = '';
if (!automation_available()) {
    $error = t('Usługa Automatyzacji (kontener n8n) nie odpowiada. Na serwerze portalu uruchom: ./run.sh start - albo poczekaj chwilę, jeśli właśnie startuje.');
} else {
    try {
        $cookie = automation_session_start();
    } catch (Throwable $e) {
        $error = td($e->getMessage());
    }
}

$pending = automation_pending_approvals();
$tabs = [
    'list' => [t('Automatyzacje'), 'fa-list'],
    'runs' => [t('Historia uruchomień'), 'fa-history'],
    'approvals' => [t('Do zatwierdzenia'), 'fa-user-check'],
];
$editorPath = '';
if ($view === 'editor') {
    $path = (string) ($_GET['path'] ?? '');
    if (!empty($_GET['new'])) {
        $editorPath = 'workflow/new';
    } elseif (preg_match('~^(workflow/[A-Za-z0-9_-]{1,64}(/executions/[0-9]{1,20})?|home/(workflows|credentials|executions))$~', $path)) {
        $editorPath = $path;
    } else {
        $editorPath = 'home/workflows';
    }
}
?>
<ul class="nav nav-tabs sysmon-tabs mb-3">
    <?php foreach ($tabs as $key => [$label, $icon]): ?>
    <li class="nav-item"><a class="nav-link <?= $view === $key ? 'active' : '' ?>" href="index.php?page=automation<?= $key !== 'list' ? '&view=' . $key : '' ?>"><i class="fas <?= $icon ?> mr-1"></i><?= e($label) ?><?php if ($key === 'approvals' && $pending): ?> <span class="badge badge-warning"><?= count($pending) ?></span><?php endif; ?></a></li>
    <?php endforeach; ?>
    <li class="nav-item"><a class="nav-link <?= $view === 'editor' ? 'active' : '' ?>" href="index.php?page=automation&amp;view=editor&amp;path=home/workflows"><i class="fas fa-project-diagram mr-1"></i><?= te('Edytor') ?></a></li>
    <li class="nav-item ml-auto"><a class="btn btn-primary btn-sm" href="index.php?page=automation&amp;view=editor&amp;new=1"><i class="fas fa-plus mr-1"></i><?= te('Nowa automatyzacja') ?></a></li>
</ul>
<?php if ($error && $view !== 'approvals'): ?>
<div class="alert alert-warning"><i class="fas fa-exclamation-triangle mr-1"></i><?= e($error) ?></div>
<?php elseif ($view === 'editor'): ?>
<div class="automation-frame-wrap">
    <iframe class="automation-frame" src="/automation/<?= e($editorPath) ?>" title="<?= te('Edytor automatyzacji') ?>"></iframe>
</div>
<?php elseif ($view === 'runs'): ?>
<?php
    $workflowFilter = preg_match('/^[A-Za-z0-9_-]{1,64}$/', (string) ($_GET['workflow'] ?? '')) ? (string) $_GET['workflow'] : null;
    try {
        $runs = automation_executions($cookie, $workflowFilter, 100);
        $names = array_column(automation_workflows($cookie), 'name', 'id');
    } catch (Throwable $e) {
        $runs = [];
        $names = [];
        echo '<div class="alert alert-warning">' . e(td($e->getMessage())) . '</div>';
    }
?>
<div class="card">
    <div class="card-body">
        <?php if ($workflowFilter): ?>
        <p><?= te('Tylko automatyzacja') ?> <strong><?= e($names[$workflowFilter] ?? $workflowFilter) ?></strong> · <a href="index.php?page=automation&amp;view=runs"><?= te('pokaż wszystkie') ?></a></p>
        <?php endif; ?>
        <?php if (!$runs): ?>
        <p class="text-muted mb-0"><?= te('Nie ma jeszcze uruchomień. Pojawią się tu po pierwszym starcie automatyzacji (ręcznym, z harmonogramu albo ze zdarzenia SIEMDB).') ?></p>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-striped sysmon-data-table" data-page-size="50" data-view="automation:runs">
                <thead><tr><th>#</th><th><?= te('Automatyzacja') ?></th><th><?= te('Wynik') ?></th><th><?= te('Start') ?></th><th><?= te('Czas') ?></th><th><?= te('Wywołanie') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($runs as $run):
                    $wfId = (string) ($run['workflowId'] ?? '');
                    $start = !empty($run['startedAt']) ? strtotime((string) $run['startedAt']) : null;
                    $stop = !empty($run['stoppedAt']) ? strtotime((string) $run['stoppedAt']) : null;
                ?>
                    <tr>
                        <td><?= e((string) ($run['id'] ?? '')) ?></td>
                        <td><?= e((string) ($run['workflowName'] ?? ($names[$wfId] ?? $wfId))) ?></td>
                        <td><?= automation_execution_badge((string) ($run['status'] ?? '')) ?></td>
                        <td data-order="<?= (int) $start ?>"><?= $start ? e(date('Y-m-d H:i:s', $start)) : '' ?></td>
                        <td><?= $start && $stop ? e(number_format(max(0, $stop - $start), 0, ',', ' ') . ' s') : '' ?></td>
                        <td><?= e((string) ($run['mode'] ?? '')) ?></td>
                        <td class="text-right"><?php if ($wfId !== ''): ?><a class="btn btn-xs btn-outline-secondary" href="index.php?page=automation&amp;view=editor&amp;path=<?= e(rawurlencode('workflow/' . $wfId . '/executions/' . $run['id'])) ?>"><i class="fas fa-search mr-1"></i><?= te('Szczegóły') ?></a><?php endif; ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>
</div>
<?php elseif ($view === 'approvals'): ?>
<?php
    $labels = automation_operation_labels();
    $recent = array_values(array_filter(db()->query("SELECT * FROM automation_approvals WHERE status <> 'pending' OR expires_at < NOW() ORDER BY id DESC LIMIT 100")->fetchAll(PDO::FETCH_ASSOC), 'automation_can_decide'));
    $statusBadge = fn (string $s, string $expires) => match (true) {
        $s === 'pending' && strtotime($expires) < time(), $s === 'expired' => '<span class="badge badge-secondary">' . te('wygasła') . '</span>',
        $s === 'done' => '<span class="badge badge-success">' . te('zatwierdzone i wykonane') . '</span>',
        $s === 'running', $s === 'approved' => '<span class="badge badge-info">' . te('wykonuje się') . '</span>',
        $s === 'rejected' => '<span class="badge badge-danger">' . te('odrzucone') . '</span>',
        $s === 'error' => '<span class="badge badge-danger">' . te('błąd po zgodzie') . '</span>',
        default => '<span class="badge badge-warning">' . te('czeka') . '</span>',
    };
    $params = function (string $json): string {
        $data = json_decode($json, true);
        return e(mb_strimwidth((string) json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), 0, 1500, '…'));
    };
?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-user-check mr-1"></i><?= te('Czekają na zgodę') ?></h3></div>
    <div class="card-body">
        <p class="form-help"><?= te('Kroki z zaznaczonym „Require approval” zatrzymują automatyzację do decyzji. Zgoda od razu wykonuje działanie z uprawnieniami osoby, do której należy automatyzacja; odmowa kończy ten krok błędem.') ?></p>
        <?php if (!$pending): ?>
        <p class="text-muted mb-0"><?= te('Nic nie czeka na zgodę.') ?></p>
        <?php endif; ?>
        <?php foreach ($pending as $a): ?>
        <div class="border rounded p-3 mb-2">
            <div class="d-flex flex-wrap justify-content-between">
                <div>
                    <strong><?= e($labels[$a['operation']] ?? $a['operation']) ?></strong>
                    <?php if ($a['workflow']): ?><span class="text-muted"> · <?= e($a['workflow']) ?></span><?php endif; ?>
                    <div class="small text-muted"><?= te('Prośba') ?> #<?= (int) $a['id'] ?> · <?= e($a['created_at']) ?> · <?= te('wygasa') ?> <?= e($a['expires_at']) ?> · <?= e($a['user_id'] ? (db_user_name((int) $a['user_id']) ?? '#' . $a['user_id']) : t('konto administratorów')) ?></div>
                </div>
                <div class="mt-2 mt-md-0">
                    <form method="post" class="d-inline">
                        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="id" value="<?= (int) $a['id'] ?>">
                        <button class="btn btn-success btn-sm" name="action" value="approve"><i class="fas fa-check mr-1"></i><?= te('Zatwierdź i wykonaj') ?></button>
                        <button class="btn btn-outline-danger btn-sm" name="action" value="reject"><i class="fas fa-times mr-1"></i><?= te('Odrzuć') ?></button>
                    </form>
                </div>
            </div>
            <?php if ($a['summary']): ?><p class="mb-1 mt-2"><?= e($a['summary']) ?></p><?php endif; ?>
            <details class="mt-1"><summary class="small"><?= te('Parametry') ?></summary><pre class="small mb-0 mt-1"><?= $params((string) $a['params']) ?></pre></details>
        </div>
        <?php endforeach; ?>
    </div>
</div>
<?php if ($recent): ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Ostatnie decyzje') ?></h3></div>
    <div class="card-body">
        <div class="table-responsive">
            <table class="table table-sm table-striped sysmon-data-table" data-page-size="25" data-view="automation:approvals">
                <thead><tr><th>#</th><th><?= te('Działanie') ?></th><th><?= te('Automatyzacja') ?></th><th><?= te('Stan') ?></th><th><?= te('Kto') ?></th><th><?= te('Kiedy') ?></th></tr></thead>
                <tbody>
                <?php foreach ($recent as $a): ?>
                    <tr>
                        <td><?= (int) $a['id'] ?></td>
                        <td><?= e($labels[$a['operation']] ?? $a['operation']) ?><?php if ($a['summary']): ?><div class="small text-muted"><?= e(mb_strimwidth((string) $a['summary'], 0, 160, '…')) ?></div><?php endif; ?></td>
                        <td><?= e((string) $a['workflow']) ?></td>
                        <td><?= $statusBadge((string) $a['status'], (string) $a['expires_at']) ?></td>
                        <td><?= e((string) $a['decided_by']) ?></td>
                        <td><?= e((string) ($a['decided_at'] ?: $a['expires_at'])) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>
<?php endif; ?>
<?php else: ?>
<?php
    try {
        $workflows = automation_workflows($cookie);
        $lastRuns = [];
        foreach (automation_executions($cookie, null, 100) as $run) {
            $lastRuns[(string) ($run['workflowId'] ?? '')] ??= $run;
        }
    } catch (Throwable $e) {
        $workflows = [];
        $lastRuns = [];
        echo '<div class="alert alert-warning">' . e(td($e->getMessage())) . '</div>';
    }
    $admin = user_is_admin_role();
?>
<div class="card">
    <div class="card-body">
        <?php if (!$workflows): ?>
        <div class="text-center py-4">
            <p class="text-muted"><?= te('Nie ma jeszcze automatyzacji.') ?></p>
            <a class="btn btn-primary" href="index.php?page=automation&amp;view=editor&amp;new=1"><i class="fas fa-plus mr-1"></i><?= te('Utwórz pierwszą automatyzację') ?></a>
            <p class="form-help mt-3 mb-0"><?= te('W edytorze dodaj blok „SIEMDB Trigger” (start po nowym incydencie, alarmie albo końcu skryptu RCE) albo harmonogram, a dalej bloki „SIEMDB”: incydenty, filtr AI, dane urządzeń, RCE, powiadomienia, zadania, raporty NIS2 / DORA.') ?></p>
        </div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-striped sysmon-data-table" data-page-size="50" data-view="automation:list">
                <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Włączona') ?></th><?php if ($admin): ?><th><?= te('Właściciel') ?></th><?php endif; ?><th><?= te('Ostatnie uruchomienie') ?></th><th><?= te('Zmieniona') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($workflows as $wf):
                    $id = (string) $wf['id'];
                    $last = $lastRuns[$id] ?? null;
                    $owner = (string) ($wf['homeProject']['name'] ?? '');
                    $owner = preg_replace('/\s*<[^>]*>$/', '', $owner);
                ?>
                    <tr>
                        <td><a href="index.php?page=automation&amp;view=editor&amp;path=<?= e(rawurlencode('workflow/' . $id)) ?>"><strong><?= e((string) $wf['name']) ?></strong></a>
                            <?php foreach ((array) ($wf['tags'] ?? []) as $tag): ?><span class="badge badge-light ml-1"><?= e((string) ($tag['name'] ?? '')) ?></span><?php endforeach; ?></td>
                        <td>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="toggle"><input type="hidden" name="id" value="<?= e($id) ?>">
                                <input type="hidden" name="active" value="<?= !empty($wf['active']) ? '' : '1' ?>">
                                <button class="btn btn-xs <?= !empty($wf['active']) ? 'btn-success' : 'btn-outline-secondary' ?>" title="<?= !empty($wf['active']) ? te('Wyłącz') : te('Włącz') ?>">
                                    <i class="fas <?= !empty($wf['active']) ? 'fa-toggle-on' : 'fa-toggle-off' ?> mr-1"></i><?= !empty($wf['active']) ? te('tak') : te('nie') ?></button>
                            </form>
                        </td>
                        <?php if ($admin): ?><td><?= e($owner === 'SIEMDB Admin' ? t('administratorzy') : $owner) ?></td><?php endif; ?>
                        <td><?php if ($last): ?><?= automation_execution_badge((string) ($last['status'] ?? '')) ?> <span class="small text-muted"><?= e(date('Y-m-d H:i', strtotime((string) $last['startedAt']))) ?></span><?php else: ?><span class="text-muted">-</span><?php endif; ?></td>
                        <td data-order="<?= (int) strtotime((string) ($wf['updatedAt'] ?? '')) ?>"><?= e(date('Y-m-d H:i', strtotime((string) ($wf['updatedAt'] ?? 'now')))) ?></td>
                        <td class="text-right text-nowrap">
                            <a class="btn btn-xs btn-outline-primary" href="index.php?page=automation&amp;view=editor&amp;path=<?= e(rawurlencode('workflow/' . $id)) ?>"><i class="fas fa-pen mr-1"></i><?= te('Edytuj') ?></a>
                            <a class="btn btn-xs btn-outline-secondary" href="index.php?page=automation&amp;view=runs&amp;workflow=<?= e(rawurlencode($id)) ?>"><i class="fas fa-history mr-1"></i><?= te('Historia') ?></a>
                            <form method="post" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć automatyzację? Jej historia uruchomień też zniknie.') ?>);">
                                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= e($id) ?>">
                                <button class="btn btn-xs btn-outline-danger"><i class="fas fa-trash mr-1"></i><?= te('Usuń') ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>
</div>
<?php endif; ?>
<?php
render_layout(t('Automatyzacja'), (string) ob_get_clean(), $view === 'runs' ? 'automation_runs' : ($view === 'approvals' ? 'automation_approvals' : ($view === 'editor' && !empty($_GET['new']) ? 'automation_new' : 'automation')));

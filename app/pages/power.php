<?php

/**
 * Akcje zasilania: wykonanie (POST z okna potwierdzenia) i dziennik akcji (GET).
 */

if (!current_user()) {
    redirect('index.php?page=login');
}

$csrf = power_csrf();

function power_flash(string $class, string $text): void
{
    $_SESSION['power_flash'] = ['class' => $class, 'text' => $text];
}

/** Powrót tylko na adres wewnątrz aplikacji (bez przekierowań na obce strony). */
function power_safe_return(string $url): string
{
    $url = trim($url);
    if ($url === '' || !preg_match('#^/?(index\.php)?\?page=[a-z_]+#', $url) || str_contains($url, "\n") || str_contains($url, "\r")) {
        return '';
    }
    return 'index.php' . substr($url, strpos($url, '?'));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $type = (string) ($_POST['entity_type'] ?? '');
    $id = (int) ($_POST['entity_id'] ?? 0);
    $action = (string) ($_POST['action'] ?? '');
    $return = power_safe_return((string) ($_POST['return'] ?? ''));
    $back = $return !== '' ? $return : 'index.php?page=power';

    if (!hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        power_flash('danger', t('Formularz wygasł - odśwież stronę elementu i spróbuj ponownie. Nic nie wykonano.'));
        redirect($back);
    }
    if (!isset(power_entity_types()[$type]) || $id <= 0 || !isset(power_action_catalog()[$action])) {
        power_flash('danger', t('Nieprawidłowe żądanie akcji. Nic nie wykonano.'));
        redirect($back);
    }

    $result = power_execute($type, $id, $action, $_POST['confirm_name'] ?? null, !empty($_POST['dry_run']));
    $class = ['ok' => 'success', 'dry_run' => 'info', 'denied' => 'warning', 'error' => 'danger'][$result['status']] ?? 'danger';
    $prefix = ['ok' => t('Wykonano'), 'dry_run' => t('Tryb próbny'), 'denied' => t('Odmowa'), 'error' => t('Błąd')][$result['status']] ?? t('Błąd');
    power_flash($class, $prefix . ' - ' . power_action_label($action) . ': ' . td($result['message']));

    // Po prawdziwej albo próbnej akcji pokazujemy wpis w dzienniku; po błędzie formularza wracamy do elementu.
    redirect($result['log_id'] ? 'index.php?page=power&entry=' . (int) $result['log_id'] . ($return !== '' ? '&return=' . rawurlencode($return) : '') : $back);
}

/* ---------- Dziennik ---------- */

$message = '';
if (!empty($_SESSION['power_flash'])) {
    $flash = $_SESSION['power_flash'];
    unset($_SESSION['power_flash']);
    $message = '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>';
}

$types = power_entity_types();
$statuses = ['ok' => ['success', t('wykonano')], 'error' => ['danger', t('błąd')], 'dry_run' => ['info', t('tryb próbny')], 'denied' => ['warning', t('odmowa')]];
$seeAll = user_has('power') || user_has('manage_users');

$where = [];
$params = [];
if (!$seeAll) {
    // Bez uprawnienia globalnego użytkownik widzi tylko własne akcje.
    $where[] = 'user_id = ?';
    $params[] = (int) (current_user()['id'] ?? 0);
}
$fStatus = (string) ($_GET['status'] ?? '');
if (isset($statuses[$fStatus])) {
    $where[] = 'status = ?';
    $params[] = $fStatus;
}
$fType = (string) ($_GET['entity_type'] ?? '');
if (isset($types[$fType])) {
    $where[] = 'entity_type = ?';
    $params[] = $fType;
    $fId = (int) ($_GET['entity_id'] ?? 0);
    if ($fId > 0) {
        $where[] = 'entity_id = ?';
        $params[] = $fId;
    }
}
$fAction = (string) ($_GET['action_key'] ?? '');
if (isset(power_action_catalog()[$fAction])) {
    $where[] = 'action = ?';
    $params[] = $fAction;
}
$fText = trim((string) ($_GET['q'] ?? ''));
if ($fText !== '') {
    $where[] = '(entity_label LIKE ? OR user_name LIKE ? OR message LIKE ? OR command_summary LIKE ?)';
    $like = '%' . addcslashes($fText, '%_\\') . '%';
    array_push($params, $like, $like, $like, $like);
}
$stmt = db()->prepare('SELECT * FROM action_log' . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY id DESC LIMIT 300');
$stmt->execute($params);
$rows = $stmt->fetchAll();

$entryId = (int) ($_GET['entry'] ?? 0);
$return = power_safe_return((string) ($_GET['return'] ?? ''));

ob_start();
?>
<?= $message ?>
<?php if ($return !== ''): ?>
    <p><a class="btn btn-sm btn-default" href="<?= e($return) ?>"><i class="fas fa-chevron-left mr-1"></i><?= te('Wróć do elementu') ?></a></p>
<?php endif; ?>

<?php if (!power_enabled()): ?>
    <div class="callout callout-warning">
        <h6><i class="fas fa-flask mr-1"></i><?= te('Akcje zasilania działają w trybie próbnym') ?></h6>
        <p class="mb-0"><?= th('Przyciski pokazują i zapisują w dzienniku polecenie, które zostałoby wysłane, ale <strong>niczego nie wykonują</strong> na urządzeniach. Żeby włączyć prawdziwe wykonanie, dopisz w pliku <code>.env</code> na serwerze <code>SYSMON_POWER_ENABLED=1</code> i uruchom <code>./run.sh</code>.') ?></p>
    </div>
<?php endif; ?>

<div class="card">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-history mr-1"></i><?= te('Dziennik akcji zasilania') ?><?= $seeAll ? '' : ' (' . te('Twoje akcje') . ')' ?></h3>
    </div>
    <div class="card-body">
        <form method="get" class="form-row align-items-end mb-3">
            <input type="hidden" name="page" value="power">
            <div class="col-auto">
                <label class="small mb-1"><?= te('Wynik') ?></label>
                <select class="form-control form-control-sm" name="status">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($statuses as $key => [, $label]): ?><option value="<?= e($key) ?>" <?= $fStatus === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1"><?= te('Rodzaj elementu') ?></label>
                <select class="form-control form-control-sm" name="entity_type">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($types as $key => [, $label]): ?><option value="<?= e($key) ?>" <?= $fType === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1"><?= te('Akcja') ?></label>
                <select class="form-control form-control-sm" name="action_key">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach (power_action_catalog() as $key => $def): ?><option value="<?= e($key) ?>" <?= $fAction === $key ? 'selected' : '' ?>><?= e($def['label']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="col-auto">
                <label class="small mb-1"><?= te('Szukaj') ?></label>
                <input class="form-control form-control-sm" type="search" name="q" value="<?= e($fText) ?>" placeholder="<?= te('element, użytkownik, komunikat') ?>">
            </div>
            <?php if (isset($types[$fType]) && !empty($_GET['entity_id'])): ?><input type="hidden" name="entity_id" value="<?= (int) $_GET['entity_id'] ?>"><?php endif; ?>
            <div class="col-auto">
                <button class="btn btn-sm btn-primary"><i class="fas fa-filter mr-1"></i><?= te('Filtruj') ?></button>
                <a class="btn btn-sm btn-default" href="index.php?page=power"><?= te('Wyczyść') ?></a>
            </div>
        </form>

        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0 power-log sysmon-data-table" data-view="action-log" data-title="<?= te('Dziennik akcji') ?>">
                <thead><tr><th><?= te('Czas') ?></th><th><?= te('Użytkownik') ?></th><th><?= te('Element') ?></th><th><?= te('Akcja') ?></th><th><?= te('Wynik') ?></th><th><?= te('Polecenie') ?></th><th><?= te('Komunikat') ?></th><th>IP</th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <?php [$badgeClass, $badgeLabel] = $statuses[$row['status']] ?? ['secondary', $row['status']]; ?>
                    <tr class="<?= (int) $row['id'] === $entryId ? 'power-log-current' : '' ?>" id="entry-<?= (int) $row['id'] ?>">
                        <td class="text-nowrap"><?= e((string) $row['created_at']) ?></td>
                        <td><?= e((string) $row['user_name']) ?></td>
                        <td>
                            <a href="index.php?page=entity&amp;type=<?= e($row['entity_type']) ?>&amp;action=edit&amp;id=<?= (int) $row['entity_id'] ?>"><?= e((string) $row['entity_label']) ?></a>
                            <div class="small text-muted"><?= e($types[$row['entity_type']][1] ?? $row['entity_type']) ?></div>
                        </td>
                        <td class="text-nowrap"><?= e(power_action_label((string) $row['action'])) ?></td>
                        <td><span class="badge badge-<?= e($badgeClass) ?>"><?= e($badgeLabel) ?></span></td>
                        <td><code class="text-wrap"><?= e((string) $row['command_summary']) ?></code></td>
                        <td class="text-wrap"><?= e(td((string) $row['message'])) ?></td>
                        <td class="text-nowrap text-muted small"><?= e((string) $row['ip']) ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$rows): ?><tr><td colspan="8" class="text-muted"><?= te('Brak wpisów. Akcje zasilania uruchamia się przyciskami w nagłówku strony wirtualizatora, maszyny VM, serwera albo urządzenia sieciowego.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>
<?php
layout_add_style('assets/power.css?v=1');
render_layout(t('Dziennik akcji'), ob_get_clean(), 'power');

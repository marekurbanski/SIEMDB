<?php

// Menu Logi: pełna lista zdarzeń systemu z filtrami. Dostęp tylko dla administratora.
if (!user_is_admin_role()) {
    render_forbidden('Logi', t('dziennika zdarzeń'), 'logs');
    return;
}

$categories = array_map('t', LOG_CATEGORIES);
$levels = array_map('t', LOG_LEVELS);
$cat = (string) ($_GET['cat'] ?? '');
$lvl = (string) ($_GET['lvl'] ?? '');
$who = trim((string) ($_GET['who'] ?? ''));
$q = trim((string) ($_GET['q'] ?? ''));
$from = (string) ($_GET['from'] ?? '');
$to = (string) ($_GET['to'] ?? '');
$pageNo = max(1, (int) ($_GET['p'] ?? 1));
$perPage = 100;

$where = [];
$params = [];
if (isset($categories[$cat])) {
    $where[] = 'category = ?';
    $params[] = $cat;
}
if (isset($levels[$lvl])) {
    $where[] = 'level = ?';
    $params[] = $lvl;
}
if ($who !== '') {
    $where[] = 'actor LIKE ?';
    $params[] = '%' . $who . '%';
}
if ($q !== '') {
    $where[] = '(message LIKE ? OR action LIKE ? OR context LIKE ?)';
    array_push($params, '%' . $q . '%', '%' . $q . '%', '%' . $q . '%');
}
if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $from)) {
    $where[] = 'created_at >= ?';
    $params[] = $from . ' 00:00:00';
}
if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $to)) {
    $where[] = 'created_at < DATE_ADD(?, INTERVAL 1 DAY)';
    $params[] = $to . ' 00:00:00';
}
$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$countStmt = db()->prepare("SELECT COUNT(*) FROM app_log $whereSql");
$countStmt->execute($params);
$total = (int) $countStmt->fetchColumn();
$pages = max(1, (int) ceil($total / $perPage));
$pageNo = min($pageNo, $pages);
$stmt = db()->prepare("SELECT * FROM app_log $whereSql ORDER BY id DESC LIMIT $perPage OFFSET " . (($pageNo - 1) * $perPage));
$stmt->execute($params);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

$retention = setting_int('log_retention_days', 30);
$query = function (array $override = []) use ($cat, $lvl, $who, $q, $from, $to): string {
    $base = array_filter(['page' => 'logs', 'cat' => $cat, 'lvl' => $lvl, 'who' => $who, 'q' => $q, 'from' => $from, 'to' => $to], fn ($v) => $v !== '');
    return 'index.php?' . http_build_query(array_merge($base, $override));
};

ob_start();
?>
<div class="card">
    <div class="card-header d-flex flex-wrap align-items-center">
        <h3 class="card-title mr-3 mb-0"><i class="fas fa-scroll mr-2"></i><?= te('Logi systemu') ?></h3>
        <span class="small text-muted"><?= e(logs_destination_text()) ?></span>
    </div>
    <div class="card-body">
        <form method="get" action="index.php" class="form-row align-items-end">
            <input type="hidden" name="page" value="logs">
            <div class="form-group col-md-2 mb-2">
                <label class="small mb-0"><?= te('Kategoria') ?></label>
                <select name="cat" class="form-control form-control-sm">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($categories as $key => $label): ?>
                        <option value="<?= e($key) ?>"<?= $cat === $key ? ' selected' : '' ?>><?= e($label) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="form-group col-md-2 mb-2">
                <label class="small mb-0"><?= te('Poziom') ?></label>
                <select name="lvl" class="form-control form-control-sm">
                    <option value=""><?= te('wszystkie') ?></option>
                    <?php foreach ($levels as $key => $label): ?>
                        <option value="<?= e($key) ?>"<?= $lvl === $key ? ' selected' : '' ?>><?= e($label) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="form-group col-md-2 mb-2">
                <label class="small mb-0"><?= te('Kto (użytkownik / agent)') ?></label>
                <input name="who" class="form-control form-control-sm" value="<?= e($who) ?>">
            </div>
            <div class="form-group col-md-2 mb-2">
                <label class="small mb-0"><?= te('Szukaj w treści') ?></label>
                <input name="q" class="form-control form-control-sm" value="<?= e($q) ?>">
            </div>
            <div class="form-group col-md-1 mb-2">
                <label class="small mb-0"><?= te('Od') ?></label>
                <input type="date" name="from" class="form-control form-control-sm" value="<?= e($from) ?>">
            </div>
            <div class="form-group col-md-1 mb-2">
                <label class="small mb-0"><?= te('Do') ?></label>
                <input type="date" name="to" class="form-control form-control-sm" value="<?= e($to) ?>">
            </div>
            <div class="form-group col-md-2 mb-2">
                <button class="btn btn-sm btn-primary" type="submit"><i class="fas fa-filter mr-1"></i><?= te('Filtruj') ?></button>
                <a class="btn btn-sm btn-outline-secondary" href="index.php?page=logs"><?= te('Wyczyść') ?></a>
            </div>
        </form>
        <div class="small text-muted">
            <?= te('Znaleziono:') ?> <strong><?= $total ?></strong>. <?= te('Archiwum lokalne:') ?> <?= $retention > 0 ? tf('ostatnie {retention} dni', ['retention' => $retention]) : te('bez limitu czasu') ?> (<?= te('zmiana w Ustawieniach → Logi i syslog).') ?>

        </div>
    </div>
    <div class="card-body table-responsive p-0 border-top">
        <table class="table table-sm table-hover mb-0 small">
            <thead><tr><th style="width:9.5em"><?= te('Czas') ?></th><th><?= te('Kategoria') ?></th><th><?= te('Poziom') ?></th><th><?= te('Kto') ?></th><th>IP</th><th><?= te('Zdarzenie') ?></th><th><?= te('Szczegóły') ?></th></tr></thead>
            <tbody>
            <?php if (!$rows): ?>
                <tr><td colspan="7" class="text-muted p-3"><?= te('Brak zdarzeń dla tych filtrów.') ?></td></tr>
            <?php endif; ?>
            <?php foreach ($rows as $r): ?>
                <tr>
                    <td class="text-nowrap"><?= e(substr((string) $r['created_at'], 0, 19)) ?></td>
                    <td><?= e($categories[$r['category']] ?? $r['category']) ?></td>
                    <td><span class="badge badge-<?= $r['level'] === 'error' ? 'danger' : ($r['level'] === 'warning' ? 'warning' : 'light') ?>"><?= e($levels[$r['level']] ?? $r['level']) ?></span></td>
                    <td><?= e((string) $r['actor']) ?></td>
                    <td class="text-nowrap"><?= e((string) $r['ip']) ?></td>
                    <td class="text-nowrap"><code><?= e((string) $r['action']) ?></code></td>
                    <td>
                        <?= e((string) $r['message']) ?>
                        <?php if (!empty($r['context']) && $r['context'] !== '[]' && $r['context'] !== '{}'): ?>
                            <details class="mt-1"><summary class="text-muted"><?= te('dane') ?></summary><pre class="small mb-0"><?= e((string) $r['context']) ?></pre></details>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php if ($pages > 1): ?>
    <div class="card-footer d-flex justify-content-between">
        <?php if ($pageNo > 1): ?><a class="btn btn-sm btn-outline-secondary" href="<?= e($query(['p' => $pageNo - 1])) ?>"><?= te('← nowsze') ?></a><?php else: ?><span></span><?php endif; ?>
        <span class="small text-muted"><?= te('Strona {n} z {all}', ['n' => $pageNo, 'all' => $pages]) ?></span>
        <?php if ($pageNo < $pages): ?><a class="btn btn-sm btn-outline-secondary" href="<?= e($query(['p' => $pageNo + 1])) ?>"><?= te('starsze') ?> →</a><?php else: ?><span></span><?php endif; ?>
    </div>
    <?php endif; ?>
</div>
<?php
render_layout('Logi', (string) ob_get_clean(), 'logs');

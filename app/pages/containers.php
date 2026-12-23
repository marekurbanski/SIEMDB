<?php

/**
 * Kontenery: lista wszystkich kontenerów z hostami, na których działają, oraz zapis ustawień z zakładki hosta
 * (aplikacja, logi do SIEM) i z karty wykrytego hosta (przypisanie jako kontener).
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
$pdo = db();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $back = 'index.php?page=containers';
    $flash = function (string $class, string $text): void {
        $_SESSION['containers_flash'] = ['class' => $class, 'text' => $text];
    };
    try {
        if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
            throw new RuntimeException(t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
        }
        if ($action === 'save') {
            $hostType = (string) ($_POST['host_type'] ?? '');
            $hostId = (int) ($_POST['host_id'] ?? 0);
            if (!in_array($hostType, CONTAINER_HOST_TYPES, true) || !user_can('edit', $hostType, $hostId)) {
                throw new RuntimeException(t('Nie masz prawa edycji tego hosta.'));
            }
            $back = 'index.php?page=entity&type=' . $hostType . '&action=edit&id=' . $hostId . '#tab-containers';
            $apps = array_map('intval', (array) ($_POST['app'] ?? []));
            if (isset($_POST['suggest'])) {
                [$rowId, $appId] = array_map('intval', array_pad(explode(':', (string) $_POST['suggest'], 2), 2, '0'));
                $apps[$rowId] = $appId;
            }
            $logs = array_map('intval', (array) ($_POST['logs'] ?? []));
            $validApps = array_flip(array_map('intval', $pdo->query('SELECT id FROM applications')->fetchAll(PDO::FETCH_COLUMN)));
            $changed = 0;
            foreach (containers_of_host($hostType, $hostId) as $c) {
                $id = (int) $c['id'];
                $app = $apps[$id] ?? (int) $c['application_id'];
                $app = isset($validApps[$app]) ? $app : null;
                $log = $c['source'] === 'agent' && !$c['gone_at'] && !empty($logs[$id]) ? 1 : 0;
                if ($app !== ($c['application_id'] !== null ? (int) $c['application_id'] : null) || $log !== (int) $c['logs_wanted']) {
                    $pdo->prepare('UPDATE host_containers SET application_id = ?, logs_wanted = ? WHERE id = ?')->execute([$app, $log, $id]);
                    $changed++;
                }
            }
            log_event('inventory', 'containers', 'Kontenery hosta ' . $hostType . ':' . $hostId . ': zmienione ' . $changed);
            $flash('success', t('Zapisano kontenery: zmienione {n}.', ['n' => $changed]));
        } elseif (in_array($action, ['assign', 'reassign', 'unassign'], true)) {
            if (!user_has('manage_inventory')) {
                throw new RuntimeException(t('Nie masz uprawnienia do zarządzania wykrytymi hostami.'));
            }
            $host = discovery_load_host((int) ($_POST['discovered_host_id'] ?? 0));
            if (!$host) {
                throw new RuntimeException(t('Tego hosta już nie ma na liście.'));
            }
            $back = 'index.php?page=discovery&status=all&host=' . (int) $host['id'] . '#host-form';
            if ($action === 'unassign') {
                $ids = $pdo->prepare('SELECT id FROM host_containers WHERE source = "manual" AND discovered_host_id = ?');
                $ids->execute([(int) $host['id']]);
                foreach ($ids->fetchAll(PDO::FETCH_COLUMN) as $id) {
                    $pdo->prepare('DELETE FROM host_container_events WHERE container_row_id = ?')->execute([(int) $id]);
                    $pdo->prepare('DELETE FROM host_containers WHERE id = ?')->execute([(int) $id]);
                }
                if (!$host['entity_type']) {
                    $pdo->prepare('UPDATE discovered_hosts SET status = "new" WHERE id = ?')->execute([(int) $host['id']]);
                }
                $flash('info', t('Odpięto host {ip} – nie jest już kontenerem.', ['ip' => $host['ip']]));
            } else {
                [$type, $id] = array_pad(explode(':', (string) ($_POST['host'] ?? ''), 2), 2, '0');
                if (!in_array($type, CONTAINER_HOST_TYPES, true) || !user_can('edit', $type, (int) $id)) {
                    throw new RuntimeException(t('Nie masz prawa edycji wybranego hosta.'));
                }
                containers_assign_discovered($pdo, $host, $type, (int) $id, (string) ($_POST['name'] ?? ''));
                log_event('inventory', 'containers', 'Wykryty host ' . $host['ip'] . ' przypisany jako kontener na ' . $type . ':' . (int) $id);
                $flash('success', t('Host {ip} jest teraz kontenerem na', ['ip' => $host['ip']]) . ' ' . strip_tags(entity_link($type, (int) $id)) . '.');
            }
        } else {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
    } catch (Throwable $e) {
        $flash('danger', td($e->getMessage()));
    }
    // Komunikat pokaże strona docelowa: karta wykrytego hosta albo karta elementu.
    $msg = $_SESSION['containers_flash'];
    if (str_starts_with($back, 'index.php?page=discovery')) {
        $_SESSION['discovery_flash'] = $msg;
        unset($_SESSION['containers_flash']);
    } elseif (str_starts_with($back, 'index.php?page=entity')) {
        $_SESSION[$msg['class'] === 'danger' ? 'entity_error' : 'entity_notice'] = $msg['text'];
        unset($_SESSION['containers_flash']);
    }
    redirect($back);
}

if (permission_block_restricted(t('Kontenery'), 'containers')) {
    return;
}

$filter = (string) ($_GET['state'] ?? 'active');
$q = trim((string) ($_GET['q'] ?? ''));
$where = $filter === 'all' ? '1' : ($filter === 'gone' ? 'gone_at IS NOT NULL' : 'gone_at IS NULL');
$params = [];
if ($q !== '') {
    $where .= ' AND (name LIKE ? OR image LIKE ? OR project LIKE ? OR networks LIKE ?)';
    $like = '%' . addcslashes($q, '%_\\') . '%';
    $params = [$like, $like, $like, $like];
}
$stmt = $pdo->prepare('SELECT * FROM host_containers WHERE ' . $where . ' ORDER BY host_type, host_id, COALESCE(project, ""), name LIMIT 3000');
$stmt->execute($params);
$rows = array_values(array_filter($stmt->fetchAll(), fn ($r) => user_can('view', (string) $r['host_type'], (int) $r['host_id'])));
$counts = $pdo->query('SELECT SUM(gone_at IS NULL) AS active, SUM(gone_at IS NOT NULL) AS gone, SUM(gone_at IS NULL AND state = "running") AS running, COUNT(DISTINCT CONCAT(host_type, host_id)) AS hosts FROM host_containers')->fetch();
$apps = $pdo->query('SELECT id, name FROM applications')->fetchAll(PDO::FETCH_KEY_PAIR);

ob_start();
?>
<?php if (!empty($_SESSION['containers_flash'])): ?>
    <div class="alert alert-<?= e($_SESSION['containers_flash']['class']) ?>"><?= e($_SESSION['containers_flash']['text']) ?></div>
    <?php unset($_SESSION['containers_flash']); ?>
<?php endif; ?>
<div class="callout callout-info py-2">
    <p class="mb-0 small"><?= te('Kontenery zgłasza agent i skan SSH hosta (Docker, także Podman zgodny z poleceniem docker). Każdy kontener jest przypięty do hosta, na którym działa; tam, w zakładce „Kontenery”, wybierzesz aplikację i logi do SIEM. Kontener z własnym adresem w sieci (macvlan) wiąże się z wykrytym hostem po MAC, a bez agenta przypiszesz go ręcznie na karcie wykrytego hosta.') ?></p>
</div>
<div class="row">
    <?= render_stat_tile(t('Kontenery'), (string) (int) $counts['active'], t('działa') . ': ' . (int) $counts['running']) ?>
    <?= render_stat_tile(t('Hosty z kontenerami'), (string) (int) $counts['hosts']) ?>
    <?= render_stat_tile(t('Usunięte (30 dni)'), (string) (int) $counts['gone']) ?>
</div>
<div class="card">
    <div class="card-header">
        <ul class="nav nav-pills">
            <?php foreach (['active' => t('Obecne'), 'gone' => t('Usunięte'), 'all' => t('Wszystkie')] as $key => $label): ?>
                <li class="nav-item"><a class="nav-link py-1 <?= $filter === $key ? 'active' : '' ?>" href="index.php?page=containers&state=<?= e($key) ?><?= $q !== '' ? '&q=' . rawurlencode($q) : '' ?>"><?= e($label) ?></a></li>
            <?php endforeach; ?>
        </ul>
        <div class="card-tools">
            <form method="get" class="form-inline">
                <input type="hidden" name="page" value="containers"><input type="hidden" name="state" value="<?= e($filter) ?>">
                <input class="form-control form-control-sm" name="q" value="<?= e($q) ?>" placeholder="<?= te('nazwa, obraz, projekt, IP') ?>" aria-label="<?= te('nazwa, obraz, projekt, IP') ?>">
            </form>
        </div>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="containers" data-title="<?= te('Kontenery') ?>">
            <thead><tr><th><?= te('Host') ?></th><th><?= te('Projekt') ?></th><th><?= te('Kontener') ?></th><th><?= te('Obraz') ?></th><th><?= te('Stan') ?></th><th><?= te('Porty hosta') ?></th><th><?= te('Uwagi') ?></th><th><?= te('Aplikacja') ?></th><th><?= te('Ostatnio') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $c): $findings = containers_findings($c); ?>
                <tr>
                    <td><a href="index.php?page=entity&type=<?= e($c['host_type']) ?>&action=edit&id=<?= (int) $c['host_id'] ?>#tab-containers"><?= e(strip_tags(entity_link((string) $c['host_type'], (int) $c['host_id']))) ?></a></td>
                    <td><?= e((string) $c['project']) ?></td>
                    <td><strong><?= e($c['name']) ?></strong><?= $c['discovered_host_id'] ? ' <a href="index.php?page=discovery&status=all&host=' . (int) $c['discovered_host_id'] . '#host-form" title="' . te('wykryty host') . '"><i class="fas fa-search-plus"></i></a>' : '' ?></td>
                    <td class="small text-wrap" title="<?= e((string) $c['image']) ?>"><?= e(containers_image_short((string) $c['image'])) ?></td>
                    <td class="text-nowrap"><?= containers_state_badge($c) ?></td>
                    <td class="small"><?= containers_ports_text($c) ?></td>
                    <td class="small text-wrap"><?php foreach ($findings as [$level, $text]): ?><div class="text-<?= e($level) ?>"><?= e($text) ?></div><?php endforeach; ?></td>
                    <td><?= $c['application_id'] && isset($apps[$c['application_id']]) ? entity_link('applications', (int) $c['application_id']) : '' ?></td>
                    <td class="small text-muted text-nowrap"><?= e(substr((string) ($c['gone_at'] ?: $c['last_seen_at']), 0, 16)) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr><td colspan="9" class="text-muted"><?= te('Brak kontenerów. Pojawią się po raporcie agenta albo skanie SSH hosta z Dockerem.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout(t('Kontenery'), ob_get_clean(), 'containers');

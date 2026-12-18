<?php

/**
 * Scalanie hostów: wpisy wykrytych hostów, które są tym samym urządzeniem (ten sam MAC, element albo nazwa),
 * łączy się tu w jeden - z uzupełnieniem danych i zamianą pozostałych adresów w adresy dodatkowe.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (permission_block_restricted('Scalanie hostów', 'hostmerge')) {
    return;
}

$pdo = db();
$csrf = sysmon_csrf();
$canManage = user_has('manage_inventory');
$kinds = discovery_kinds();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $flash = function (string $class, string $text): void {
        $_SESSION['hostmerge_flash'] = ['class' => $class, 'text' => $text];
    };
    if (!$canManage) {
        $flash('warning', 'Nie masz uprawnienia do zarządzania wykrytymi hostami.');
    } elseif (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $flash('danger', 'Formularz wygasł - odśwież stronę i spróbuj ponownie.');
    } else {
        try {
            if ($action === 'merge') {
                $ids = array_map('intval', (array) ($_POST['ids'] ?? []));
                $primary = (int) ($_POST['primary'] ?? 0);
                if (!in_array($primary, $ids, true) || count($ids) < 2) {
                    throw new RuntimeException('Zaznacz przynajmniej dwa wpisy i wskaż główny spośród zaznaczonych.');
                }
                $result = hostmerge_merge($pdo, $primary, $ids);
                $flash('success', 'Scalono ' . ($result['merged'] + 1) . ' wpisy w jeden: ' . $result['ip'] . '. Adresy dodatkowe: ' . implode(', ', $result['aliases'])
                    . ($result['notes'] ? '. Uzupełniono: ' . implode('; ', $result['notes']) : '') . '.');
            } elseif ($action === 'merge_certain') {
                $done = 0;
                $removed = 0;
                foreach (hostmerge_groups($pdo) as $group) {
                    if (!$group['certain']) {
                        continue;
                    }
                    $ids = array_map(fn ($r) => (int) $r['id'], $group['rows']);
                    $result = hostmerge_merge($pdo, (int) $group['primary'], $ids);
                    $done++;
                    $removed += $result['merged'];
                }
                $flash($done ? 'success' : 'info', $done ? 'Scalono pewne grupy: ' . $done . ', usunięte duble: ' . $removed . '.' : 'Nie ma pewnych grup do scalenia.');
            } elseif ($action === 'split') {
                $ip = hostmerge_split($pdo, (int) ($_POST['alias_id'] ?? 0));
                $flash('info', $ip !== null ? 'Odłączono adres ' . $ip . '. Pojawi się jako osobny wpis, gdy któreś urządzenie znów go zobaczy.' : 'Tego adresu już nie ma na liście.');
            } else {
                throw new RuntimeException('Nieznana akcja.');
            }
        } catch (Throwable $e) {
            $flash('danger', $e->getMessage());
        }
    }
    redirect('index.php?page=hostmerge');
}

$groups = hostmerge_groups($pdo);
$certain = count(array_filter($groups, fn ($g) => $g['certain']));
$aliases = $pdo->query('SELECT a.*, h.ip AS main_ip, h.hostname AS main_hostname FROM discovered_host_aliases a JOIN discovered_hosts h ON h.id = a.discovered_host_id ORDER BY INET_ATON(h.ip), INET_ATON(a.ip)')->fetchAll();

ob_start();
?>
<?php if (!empty($_SESSION['hostmerge_flash'])): ?>
    <div class="alert alert-<?= e($_SESSION['hostmerge_flash']['class']) ?>"><?= e($_SESSION['hostmerge_flash']['text']) ?></div>
    <?php unset($_SESSION['hostmerge_flash']); ?>
<?php endif; ?>

<div class="callout callout-info">
    <p class="mb-1">To samo urządzenie bywa na liście <a href="index.php?page=discovery">wykrytych hostów</a> kilka razy – pod każdym swoim adresem IP.
        Tutaj łączysz takie wpisy w jeden: zostaje <strong>wpis główny</strong>, a pozostałe adresy stają się jego adresami dodatkowymi i nie wracają przy kolejnych skanach.</p>
    <p class="mb-0">Dane są łączone, nie gubione: puste pola uzupełniają się z pozostałych wpisów, a gdy wpisy mówią co innego, wygrywa informacja ze skanu i ta pełniejsza
        (pewna ze skanu elementu → skan głęboki → potwierdzona ręcznie → przypuszczenie). Porty, obserwacje, przypisania i notatki przechodzą na wpis główny.</p>
</div>

<div class="card">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-object-group mr-1"></i>Wpisy do scalenia <span class="badge badge-light border ml-1"><?= count($groups) ?></span></h3>
        <?php if ($canManage && $certain > 0): ?>
            <div class="card-tools">
                <form method="post" onsubmit="return confirm('Scalić wszystkie pewne grupy (<?= (int) $certain ?>)? Duble zostaną usunięte, a ich adresy staną się adresami dodatkowymi.')">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="merge_certain">
                    <button class="btn btn-sm btn-primary"><i class="fas fa-compress-arrows-alt mr-1"></i>Scal wszystkie pewne (<?= (int) $certain ?>)</button>
                </form>
            </div>
        <?php endif; ?>
    </div>
    <div class="card-body">
        <?php if (!$groups): ?>
            <p class="text-muted mb-0">Nie ma wpisów wyglądających na ten sam host. Lista odświeża się po każdym skanie otoczenia.</p>
        <?php endif; ?>
        <?php foreach ($groups as $index => $group): ?>
            <?php
            $ids = array_map(fn ($r) => (int) $r['id'], $group['rows']);
            $primaryRow = $group['rows'][0];
            [, $planNotes] = hostmerge_plan($primaryRow, array_slice($group['rows'], 1));
            ?>
            <form method="post" class="border rounded mb-3 hostmerge-group">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="merge">
                <div class="px-3 pt-2 pb-1 d-flex flex-wrap align-items-center">
                    <?php if ($group['conflict']): ?>
                        <span class="badge badge-danger mr-2">konflikt</span>
                    <?php elseif ($group['certain']): ?>
                        <span class="badge badge-success mr-2">pewne</span>
                    <?php else: ?>
                        <span class="badge badge-warning mr-2">do sprawdzenia</span>
                    <?php endif; ?>
                    <strong class="mr-2"><?= e(implode(' · ', $group['reasons'])) ?></strong>
                    <?php if (!$group['certain'] && !$group['conflict']): ?><span class="text-muted small">sama nazwa to za mało, żeby mieć pewność – porównaj wpisy przed scaleniem</span><?php endif; ?>
                    <?php if ($group['conflict']): ?><span class="text-danger small"><?= e($group['conflict']) ?></span><?php endif; ?>
                </div>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead><tr><th>Scal</th><th>Główny</th><th>Adres IP</th><th>Nazwa hosta</th><th>MAC</th><th>Rodzaj / system</th><th>Skąd wiadomo</th><th>Porty</th><th>Element</th><th>Ping</th><th>Ostatnio</th></tr></thead>
                        <tbody>
                        <?php foreach ($group['rows'] as $row): ?>
                            <?php $hw = trim((string) ($row['device_vendor'] ?? '') . ' ' . (string) ($row['device_model'] ?? '')); ?>
                            <tr>
                                <td><input type="checkbox" name="ids[]" value="<?= (int) $row['id'] ?>" checked aria-label="Scal wpis <?= e($row['ip']) ?>" <?= $canManage && !$group['conflict'] ? '' : 'disabled' ?>></td>
                                <td><input type="radio" name="primary" value="<?= (int) $row['id'] ?>" <?= (int) $row['id'] === (int) $group['primary'] ? 'checked' : '' ?> aria-label="Wpis główny <?= e($row['ip']) ?>" <?= $canManage && !$group['conflict'] ? '' : 'disabled' ?>></td>
                                <td class="text-nowrap"><a href="index.php?page=discovery&status=all&host=<?= (int) $row['id'] ?>#host-form"><?= e($row['ip']) ?></a></td>
                                <td class="text-wrap"><?= $row['hostname'] ? e((string) $row['hostname']) . ' <span class="badge badge-light border font-weight-normal">' . e((string) $row['hostname_source']) . '</span>' : '<span class="text-muted">brak nazwy</span>' ?></td>
                                <td><code><?= e((string) $row['mac']) ?></code><?= $row['vendor'] ? '<br><span class="small text-muted">' . e((string) $row['vendor']) . '</span>' : '' ?></td>
                                <td class="text-wrap"><?= e(trim(($kinds[(string) $row['device_kind']] ?? '') . ($row['os_guess'] ? ' · ' . $row['os_guess'] : ''), ' ·')) ?> <?= discovery_confidence_badge($row) ?><?= $hw !== '' ? '<br><span class="small text-muted">' . e($hw) . '</span>' : '' ?></td>
                                <td class="text-wrap small text-muted"><?= e((string) $row['guess_reason']) ?></td>
                                <td><?= (int) $group['ports'][(int) $row['id']] ?></td>
                                <td><?= $row['entity_type'] ? entity_link($row['entity_type'], (int) $row['entity_id']) : '<span class="badge badge-light border">nieznany</span>' ?></td>
                                <td class="text-nowrap"><?= discovery_ping_badge($row) ?></td>
                                <td class="small text-muted text-nowrap"><?= e(substr((string) $row['last_seen_at'], 0, 16)) ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <?php if (!$group['conflict']): ?>
                    <div class="px-3 py-2 d-flex flex-wrap align-items-center border-top">
                        <?php if ($canManage): ?>
                            <button class="btn btn-sm <?= $group['certain'] ? 'btn-primary' : 'btn-default' ?> mr-3" onclick="return confirm('Scalić zaznaczone wpisy w jeden? Duble zostaną usunięte.')"><i class="fas fa-compress-arrows-alt mr-1"></i>Scal zaznaczone</button>
                        <?php endif; ?>
                        <span class="small text-muted">Przy proponowanym wpisie głównym (<?= e($primaryRow['ip']) ?>): <?= $planNotes ? e(implode('; ', $planNotes)) : 'nic nie trzeba uzupełniać – pozostałe wpisy nie wnoszą nowych danych' ?>.</span>
                    </div>
                <?php endif; ?>
            </form>
        <?php endforeach; ?>
    </div>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-layer-group mr-1"></i>Już scalone – adresy dodatkowe <span class="badge badge-light border ml-1"><?= count($aliases) ?></span></h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="hostmerge-aliases" data-title="Scalone adresy">
            <thead><tr><th>Adres dodatkowy</th><th>Dawna nazwa</th><th>MAC</th><th>Wpis główny</th><th>Scalono</th><th class="text-right">Akcje</th></tr></thead>
            <tbody>
            <?php foreach ($aliases as $alias): ?>
                <tr>
                    <td><?= ip_link((string) $alias['ip'], false) ?></td>
                    <td><?= e((string) $alias['hostname']) ?></td>
                    <td><code><?= e((string) $alias['mac']) ?></code></td>
                    <td><a href="index.php?page=discovery&status=all&host=<?= (int) $alias['discovered_host_id'] ?>#host-form"><?= e($alias['main_ip'] . ($alias['main_hostname'] ? ' · ' . $alias['main_hostname'] : '')) ?></a></td>
                    <td class="small text-muted text-nowrap"><?= e(substr((string) $alias['merged_at'], 0, 16)) ?></td>
                    <td class="text-right">
                        <?php if ($canManage): ?>
                            <form method="post" class="d-inline" onsubmit="return confirm('Odłączyć adres <?= e((string) $alias['ip']) ?>? Wróci jako osobny wpis przy kolejnym skanie.')">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="split">
                                <input type="hidden" name="alias_id" value="<?= (int) $alias['id'] ?>">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="Odłącz adres"><i class="fas fa-unlink"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$aliases): ?><tr><td colspan="6" class="text-muted">Jeszcze nic nie scalono.</td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout('Scalanie hostów', ob_get_clean(), 'hostmerge');

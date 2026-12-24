<?php

/**
 * Scalanie hostów: wpisy wykrytych hostów, które są tym samym urządzeniem (ten sam MAC, element albo nazwa),
 * łączy się tu w jeden - z uzupełnieniem danych i zamianą pozostałych adresów w adresy dodatkowe.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}
if (permission_block_restricted(t('Scalanie hostów'), 'hostmerge')) {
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
        $flash('warning', t('Nie masz uprawnienia do zarządzania wykrytymi hostami.'));
    } elseif (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $flash('danger', t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
    } else {
        try {
            if ($action === 'merge') {
                $ids = array_map('intval', (array) ($_POST['ids'] ?? []));
                $primary = (int) ($_POST['primary'] ?? 0);
                if (!in_array($primary, $ids, true) || count($ids) < 2) {
                    throw new RuntimeException(t('Zaznacz przynajmniej dwa wpisy i wskaż główny spośród zaznaczonych.'));
                }
                $result = hostmerge_merge($pdo, $primary, $ids);
                $flash('success', t('Scalono {merged} wpisy w jeden: {ip}. Adresy dodatkowe', ['merged' => ($result['merged'] + 1), 'ip' => $result['ip']]) . ': ' . implode(', ', $result['aliases'])
                     . ($result['notes'] ? '. ' . t('Uzupełniono') . ': ' . implode('; ', $result['notes']) : '') . '.');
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
                $flash($done ? 'success' : 'info', $done ? t('Scalono pewne grupy: {done}, usunięte duble', ['done' => $done]) . ': ' . $removed . '.' : t('Nie ma pewnych grup do scalenia.'));
            } elseif ($action === 'merge_manual') {
                [$elType, $elId] = array_pad(explode(':', (string) ($_POST['element'] ?? ''), 2), 2, '0');
                $result = hostmerge_manual($pdo, (int) ($_POST['primary'] ?? 0), (array) ($_POST['ids'] ?? []), $elType, (int) $elId, (array) ($_POST['dup_elements'] ?? []));
                $text = $result['ip'] === '' ? '' : ($result['merged'] ? t('Scalono {merged} wpisy w jeden: {ip}. Adresy dodatkowe', ['merged' => ($result['merged'] + 1), 'ip' => $result['ip']]) . ': ' . implode(', ', $result['aliases']) . '.' : t('Host {ip}', ['ip' => $result['ip']]) . '.');
                if ($result['elements']) {
                    $text .= ' ' . t('Scalono elementy ewidencji (duble usunięte)') . ': ' . implode(', ', $result['elements']) . '.';
                }
                if ($elType !== '' && (int) $elId > 0 && $result['ip'] !== '') {
                    $text .= ' ' . t('Powiązano z elementem ewidencji') . ': ' . trim(strip_tags(entity_link($elType, (int) $elId))) . '.';
                }
                if ($result['released']) {
                    $text .= ' ' . t('Odpięto od poprzednich elementów') . ': ' . implode(', ', $result['released']) . '.';
                }
                $flash('success', trim($text));
            } elseif ($action === 'split') {
                $ip = hostmerge_split($pdo, (int) ($_POST['alias_id'] ?? 0));
                $flash('info', $ip !== null ? t('Odłączono adres {ip} – jest znów osobnym wpisem na liście wykrytych hostów.', ['ip' => $ip]) : t('Tego adresu już nie ma na liście.'));
            } else {
                throw new RuntimeException(t('Nieznana akcja.'));
            }
        } catch (Throwable $e) {
            $flash('danger', td($e->getMessage()));
        }
    }
    redirect('index.php?page=hostmerge' . (isset($_POST['q']) && $action !== 'merge_manual' ? '&q=' . rawurlencode((string) $_POST['q']) . '#manual' : ''));
}

$q = trim((string) ($_GET['q'] ?? ''));
// Zaznaczone na liście wykrytych hostów („Zmiany hurtowe” → „Scal”): od razu zaznaczone, główny = powiązany z ewidencją.
$picked = array_filter(array_map('intval', explode(',', (string) ($_GET['ids'] ?? ''))));
// Zaznaczone na liście ewidencji („Zmiany hurtowe” → „Scal – to to samo urządzenie”): pierwszy zostaje, pozostałe to duble.
$pickedEls = array_values(array_filter(explode(',', (string) ($_GET['elements'] ?? ''))));
[$foundHosts, $foundElements] = $pickedEls ? entitymerge_selected($pdo, $pickedEls)
    : ($picked ? hostmerge_selected($pdo, $picked) : ($q !== '' && mb_strlen($q) >= 2 ? hostmerge_search($pdo, $q) : [[], []]));
$pickedDups = array_map(fn ($el) => $el['type'] . ':' . $el['id'], array_slice($foundElements, 1));
$linkedKeys = array_values(array_unique(array_map(fn ($r) => $r['entity_type'] . ':' . $r['entity_id'], array_filter($foundHosts, fn ($r) => $r['entity_type']))));
// Podejrzane duble w ewidencji (adres elementu jest adresem hosta powiązanego z innym elementem tego samego rodzaju).
$suspects = $canManage ? entitymerge_suspects($pdo) : [];
$foundKeys = array_map(fn ($el) => $el['type'] . ':' . $el['id'], $foundElements);
$suspectHere = array_values(array_filter($suspects, fn ($sp) => in_array($sp['type'] . ':' . $sp['keep'], $foundKeys, true) && in_array($sp['type'] . ':' . $sp['dup'], $foundKeys, true)));
$suspectDups = array_map(fn ($sp) => $sp['type'] . ':' . $sp['dup'], $suspectHere);
$linkedEl = $pickedEls && $foundElements ? ['entity_type' => $foundElements[0]['type'], 'entity_id' => $foundElements[0]['id']]
    : ($picked ? (array_values(array_filter($foundHosts, fn ($r) => $r['entity_type']))[0] ?? null)
    : ($suspectHere ? ['entity_type' => $suspectHere[0]['type'], 'entity_id' => $suspectHere[0]['keep']] : null));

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
    <p class="mb-1"><?= te('To samo urządzenie bywa na liście') ?> <a href="index.php?page=discovery"><?= te('wykrytych hostów') ?></a> <?= th('kilka razy – pod każdym swoim adresem IP. Tutaj łączysz takie wpisy w jeden: zostaje <strong>wpis główny</strong>, a pozostałe adresy stają się jego adresami dodatkowymi i nie wracają przy kolejnych skanach.') ?></p>
    <p class="mb-0"><?= te('Dane są łączone, nie gubione: puste pola uzupełniają się z pozostałych wpisów, a gdy wpisy mówią co innego, wygrywa informacja ze skanu i ta pełniejsza (pewna ze skanu elementu → skan głęboki → potwierdzona ręcznie → przypuszczenie). Porty, obserwacje, przypisania i notatki przechodzą na wpis główny.') ?></p>
</div>

<?php if ($suspects): ?>
<div class="card card-outline card-warning">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-clone mr-1"></i><?= te('Duble w ewidencji') ?> <span class="badge badge-warning ml-1"><?= count($suspects) ?></span></h3></div>
    <div class="card-body p-0">
        <p class="small text-muted px-3 pt-2 mb-1"><?= te('Adres tych elementów należy już do wykrytego hosta powiązanego z innym elementem tego samego rodzaju – zwykle po scaleniu hostów, z których każdy miał swój element. Sprawdź i scal, żeby urządzenie było w ewidencji tylko raz.') ?></p>
        <table class="table table-sm mb-0">
            <thead><tr><th><?= te('Rodzaj') ?></th><th><?= te('Zostaje') ?></th><th><?= te('Dubel') ?></th><th><?= te('Wspólny adres') ?></th><th></th></tr></thead>
            <tbody>
            <?php foreach ($suspects as $sp): ?>
                <tr>
                    <td><span class="badge badge-light border"><?= e(t(entity_definition($sp['type'])['singular'] ?? $sp['type'])) ?></span></td>
                    <td><?= entity_link($sp['type'], $sp['keep']) ?></td>
                    <td><?= entity_link($sp['type'], $sp['dup']) ?></td>
                    <td class="text-nowrap"><?= e($sp['ip']) ?></td>
                    <td class="text-right"><a class="btn btn-xs btn-warning" href="index.php?page=hostmerge&q=<?= rawurlencode($sp['ip']) ?>#manual"><i class="fas fa-compress-arrows-alt mr-1"></i><?= te('Sprawdź i scal') ?></a></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>

<?php if ($canManage): ?>
<div class="card" id="manual">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-hand-pointer mr-1"></i><?= te('Scal ręcznie') ?></h3></div>
    <div class="card-body">
        <p class="small text-muted"><?= te('Wyszukaj po adresie IP, nazwie albo MAC, zaznacz wykryte hosty, które są tym samym urządzeniem, i – jeśli trzeba – element ewidencji (urządzenie, maszynę wirtualną, serwer, wirtualizator), z którym mają zostać powiązane.') ?></p>
        <form method="get" class="form-inline mb-3">
            <input type="hidden" name="page" value="hostmerge">
            <input class="form-control form-control-sm mr-2" name="q" value="<?= e($q) ?>" minlength="2" placeholder="<?= te('IP, nazwa albo MAC') ?>" aria-label="<?= te('IP, nazwa albo MAC') ?>" style="min-width: 260px">
            <button class="btn btn-sm btn-default"><i class="fas fa-search mr-1"></i><?= te('Szukaj') ?></button>
        </form>
        <?php if ($picked): ?><p class="mb-2"><?= te('Zaznaczone na liście wykrytych hostów') ?>: <strong><?= count($foundHosts) ?></strong>. <a href="index.php?page=discovery"><?= te('wróć do listy') ?></a></p><?php endif; ?>
        <?php if ($pickedEls && $foundElements): ?><p class="mb-2"><?= te('Zaznaczone na liście ewidencji') ?>: <strong><?= count($foundElements) ?></strong>. <?= te('Pierwszy zostaje, pozostałe są zaznaczone jako duble – możesz to zmienić.') ?> <a href="index.php?page=entity&type=<?= e($foundElements[0]['type']) ?>"><?= te('wróć do listy') ?></a></p><?php endif; ?>
        <?php if ($q !== '' || $picked || $pickedEls): ?>
        <form method="post" onsubmit="return confirm(<?= tj('Scalić zaznaczone wpisy? Duble zostaną usunięte, a wpis główny zostanie powiązany z wybranym elementem ewidencji. Elementy ewidencji zaznaczone jako dubel zostaną usunięte, a ich dane przejdą na element, który zostaje.') ?>)">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="merge_manual">
            <div class="row">
                <div class="col-12">
                    <h6><?= te('Wykryte hosty') ?> <span class="badge badge-light border"><?= count($foundHosts) ?></span></h6>
                    <div class="table-responsive"><table class="table table-sm mb-2">
                        <thead><tr><th><?= te('Scal') ?></th><th><?= te('Główny') ?></th><th><?= te('Adres IP') ?></th><th><?= te('Nazwa hosta') ?></th><th>MAC</th><th><?= te('Rodzaj / system') ?></th><th><?= te('Element') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($foundHosts as $i => $row): ?>
                            <tr>
                                <td><input type="checkbox" name="ids[]" value="<?= (int) $row['id'] ?>"<?= $picked || $pickedEls ? ' checked' : '' ?> aria-label="<?= te('Scal wpis') ?> <?= e($row['ip']) ?>"></td>
                                <td><input type="radio" name="primary" value="<?= (int) $row['id'] ?>" <?= $i === 0 ? 'checked' : '' ?> aria-label="<?= te('Wpis główny') ?> <?= e($row['ip']) ?>"></td>
                                <td class="text-nowrap"><a href="index.php?page=discovery&status=all&host=<?= (int) $row['id'] ?>#host-form"><?= e($row['ip']) ?></a></td>
                                <td><?= e((string) $row['hostname']) ?></td>
                                <td class="text-nowrap"><code><?= e((string) $row['mac']) ?></code></td>
                                <td class="text-wrap"><?= e(trim(($kinds[(string) $row['device_kind']] ?? '') . ($row['os_guess'] ? ' · ' . td($row['os_guess']) : ''), ' ·')) ?></td>
                                <td><?= $row['entity_type'] ? entity_link($row['entity_type'], (int) $row['entity_id']) : '<span class="text-muted">–</span>' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$foundHosts): ?><tr><td colspan="7" class="text-muted"><?= te('Nic nie znaleziono.') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table></div>
                </div>
                <div class="col-12 mb-2">
                    <h6><?= te('Element ewidencji') ?> <span class="badge badge-light border"><?= count($foundElements) ?></span></h6>
                    <p class="small text-muted mb-1"><?= te('„Zostaje” – element, z którym wpis główny ma być powiązany. „Dubel” – ten sam sprzęt zapisany w ewidencji drugi raz: zostanie usunięty, a jego powiązania, historia, dostępy i wykryte hosty przejdą na element, który zostaje (puste pola uzupełnią się z dubla). Dzięki temu urządzenie jest wszędzie tylko raz.') ?></p>
                    <div class="table-responsive"><table class="table table-sm mb-0">
                        <thead><tr><th><?= te('Zostaje') ?></th><th><?= te('Dubel') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Element') ?></th><th><?= te('Adres IP') ?></th><th><?= te('Wpisy, które przejdą') ?></th></tr></thead>
                        <tbody>
                        <tr><td><input type="radio" name="element" value="" id="el-none"<?= $linkedEl ? '' : ' checked' ?>></td><td></td><td colspan="4"><label class="mb-0 font-weight-normal" for="el-none"><?= te('bez zmiany powiązania') ?></label></td></tr>
                        <?php foreach ($foundElements as $el): $key = $el['type'] . ':' . $el['id']; $isKeep = $linkedEl && $key === $linkedEl['entity_type'] . ':' . $linkedEl['entity_id']; $isDup = !$isKeep && $linkedEl && $el['type'] === $linkedEl['entity_type'] && (($picked && in_array($key, $linkedKeys, true)) || in_array($key, $suspectDups, true) || ($pickedEls && in_array($key, $pickedDups, true))); ?>
                            <tr>
                                <td><input type="radio" name="element" value="<?= e($key) ?>" id="el-<?= e(str_replace(':', '-', $key)) ?>"<?= $isKeep ? ' checked' : '' ?> aria-label="<?= te('Zostaje') ?> <?= e($el['label']) ?>"></td>
                                <td><input type="checkbox" name="dup_elements[]" value="<?= e($key) ?>"<?= $isDup ? ' checked' : '' ?> aria-label="<?= te('Dubel') ?> <?= e($el['label']) ?>"></td>
                                <td><span class="badge badge-light border"><?= e(t(entity_definition($el['type'])['singular'] ?? $el['type'])) ?></span></td>
                                <td><label class="mb-0 font-weight-normal" for="el-<?= e(str_replace(':', '-', $key)) ?>"><?= entity_link($el['type'], $el['id']) ?></label></td>
                                <td class="text-nowrap small"><?= e($el['ip']) ?></td>
                                <td class="small text-muted"><?php if ($linkedEl && !$isKeep && $el['type'] === $linkedEl['entity_type']): $pv = entitymerge_preview($pdo, $el['type'], (int) $linkedEl['entity_id'], $el['id']); ?><?= array_sum($pv['moves']) ?><?= $pv['fill'] ? ' · ' . te('uzupełni pola') . ': ' . e(implode(', ', array_keys($pv['fill']))) : '' ?><?php endif; ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table></div>
                </div>
            </div>
            <button class="btn btn-sm btn-primary"><i class="fas fa-compress-arrows-alt mr-1"></i><?= te('Scal zaznaczone') ?></button>
            <span class="small text-muted ml-2"><?= te('Hosty powiązane wcześniej z innym elementem zostaną od niego odpięte; sam element zostaje w ewidencji, chyba że zaznaczysz go jako dubel.') ?></span>
        </form>
        <?php endif; ?>
    </div>
</div>
<?php endif; ?>

<div class="card">
    <div class="card-header">
        <h3 class="card-title"><i class="fas fa-object-group mr-1"></i><?= te('Wpisy do scalenia') ?> <span class="badge badge-light border ml-1"><?= count($groups) ?></span></h3>
        <?php if ($canManage && $certain > 0): ?>
            <div class="card-tools">
                <form method="post" onsubmit="return confirm(<?= tj('Scalić wszystkie pewne grupy ({n})? Duble zostaną usunięte, a ich adresy staną się adresami dodatkowymi.', ['n' => (int) $certain]) ?>)">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="merge_certain">
                    <button class="btn btn-sm btn-primary"><i class="fas fa-compress-arrows-alt mr-1"></i><?= te('Scal wszystkie pewne') ?> (<?= (int) $certain ?>)</button>
                </form>
            </div>
        <?php endif; ?>
    </div>
    <div class="card-body">
        <?php if (!$groups): ?>
            <p class="text-muted mb-0"><?= te('Nie ma wpisów wyglądających na ten sam host. Lista odświeża się po każdym skanie otoczenia.') ?></p>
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
                        <span class="badge badge-danger mr-2"><?= te('konflikt') ?></span>
                    <?php elseif ($group['certain']): ?>
                        <span class="badge badge-success mr-2"><?= te('pewne') ?></span>
                    <?php else: ?>
                        <span class="badge badge-warning mr-2"><?= te('do sprawdzenia') ?></span>
                    <?php endif; ?>
                    <strong class="mr-2"><?= e(implode(' · ', $group['reasons'])) ?></strong>
                    <?php if (!$group['certain'] && !$group['conflict']): ?><span class="text-muted small"><?= te('sama nazwa to za mało, żeby mieć pewność – porównaj wpisy przed scaleniem') ?></span><?php endif; ?>
                    <?php if ($group['conflict']): ?><span class="text-danger small"><?= e($group['conflict']) ?></span><?php endif; ?>
                </div>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead><tr><th><?= te('Scal') ?></th><th><?= te('Główny') ?></th><th><?= te('Adres IP') ?></th><th><?= te('Nazwa hosta') ?></th><th>MAC</th><th><?= te('Rodzaj / system') ?></th><th><?= te('Skąd wiadomo') ?></th><th><?= te('Porty') ?></th><th><?= te('Element') ?></th><th><?= te('Ping') ?></th><th><?= te('Ostatnio') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($group['rows'] as $row): ?>
                            <?php $hw = trim((string) ($row['device_vendor'] ?? '') . ' ' . (string) ($row['device_model'] ?? '')); ?>
                            <tr>
                                <td><input type="checkbox" name="ids[]" value="<?= (int) $row['id'] ?>" checked aria-label="<?= te('Scal wpis') ?> <?= e($row['ip']) ?>" <?= $canManage && !$group['conflict'] ? '' : 'disabled' ?>></td>
                                <td><input type="radio" name="primary" value="<?= (int) $row['id'] ?>" <?= (int) $row['id'] === (int) $group['primary'] ? 'checked' : '' ?> aria-label="<?= te('Wpis główny') ?> <?= e($row['ip']) ?>" <?= $canManage && !$group['conflict'] ? '' : 'disabled' ?>></td>
                                <td class="text-nowrap"><a href="index.php?page=discovery&status=all&host=<?= (int) $row['id'] ?>#host-form"><?= e($row['ip']) ?></a></td>
                                <td class="text-wrap"><?= $row['hostname'] ? e((string) $row['hostname']) . ' <span class="badge badge-light border font-weight-normal">' . e(td((string) $row['hostname_source'])) . '</span>' : '<span class="text-muted">' . te('brak nazwy') . '</span>' ?></td>
                                <td><code><?= e((string) $row['mac']) ?></code><?= $row['vendor'] ? '<br><span class="small text-muted">' . e(td((string) $row['vendor'])) . '</span>' : '' ?></td>
                                <td class="text-wrap"><?= e(trim(($kinds[(string) $row['device_kind']] ?? '') . ($row['os_guess'] ? ' · ' . td($row['os_guess']) : ''), ' ·')) ?> <?= discovery_confidence_badge($row) ?><?= $hw !== '' ? '<br><span class="small text-muted">' . e($hw) . '</span>' : '' ?></td>
                                <td class="text-wrap small text-muted"><?= e(td((string) $row['guess_reason'])) ?></td>
                                <td><?= (int) $group['ports'][(int) $row['id']] ?></td>
                                <td><?= $row['entity_type'] ? entity_link($row['entity_type'], (int) $row['entity_id']) : '<span class="badge badge-light border">' . te('nieznany') . '</span>' ?></td>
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
                            <button class="btn btn-sm <?= $group['certain'] ? 'btn-primary' : 'btn-default' ?> mr-3" onclick="return confirm(<?= tj('Scalić zaznaczone wpisy w jeden? Duble zostaną usunięte.') ?>)"><i class="fas fa-compress-arrows-alt mr-1"></i><?= te('Scal zaznaczone') ?></button>
                        <?php endif; ?>
                        <span class="small text-muted"><?= te('Przy proponowanym wpisie głównym') ?> (<?= e($primaryRow['ip']) ?>): <?= $planNotes ? e(implode('; ', $planNotes)) : te('nic nie trzeba uzupełniać – pozostałe wpisy nie wnoszą nowych danych') ?>.</span>
                    </div>
                <?php endif; ?>
            </form>
        <?php endforeach; ?>
    </div>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-layer-group mr-1"></i><?= te('Już scalone – adresy dodatkowe') ?> <span class="badge badge-light border ml-1"><?= count($aliases) ?></span></h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="hostmerge-aliases" data-title="<?= te('Scalone adresy') ?>">
            <thead><tr><th><?= te('Adres dodatkowy') ?></th><th><?= te('Dawna nazwa') ?></th><th>MAC</th><th><?= te('Wpis główny') ?></th><th><?= te('Scalono') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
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
                            <form method="post" class="d-inline" onsubmit="return confirm(<?= tj('Odłączyć adres {ip}? Wróci jako osobny wpis przy kolejnym skanie.', ['ip' => (string) $alias['ip']]) ?>)">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="split">
                                <input type="hidden" name="alias_id" value="<?= (int) $alias['id'] ?>">
                                <button class="btn btn-xs btn-default" data-toggle="tooltip" title="<?= te('Odłącz adres') ?>"><i class="fas fa-unlink"></i></button>
                            </form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$aliases): ?><tr><td colspan="6" class="text-muted"><?= te('Jeszcze nic nie scalono.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout(t('Scalanie hostów'), ob_get_clean(), 'hostmerge');

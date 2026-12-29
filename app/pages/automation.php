<?php

/**
 * Automatyzacja: lista przepływów, edytor (Drawflow - public/assets/flow-editor.js), historia uruchomień ze szczegółami
 * kroków i prośby o zgodę. Silnik: app/lib/flow.php, bloki: app/lib/flow_nodes.php.
 */

$view = (string) ($_GET['view'] ?? 'list');
$back = 'index.php?page=automation' . ($view !== 'list' ? '&view=' . rawurlencode($view) : '');

/* ---------- Edytor: zapis, test i stan uruchomienia (JSON) ---------- */
$json = function (array $data, int $code = 200): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
    exit;
};
if (isset($_GET['run_state'])) {
    $run = flow_run_get((int) $_GET['run_state']);
    $flow = $run ? flow_get((int) $run['flow_id']) : null;
    if (!$run || !$flow || !flow_visible($flow)) {
        $json(['error' => t('Nie ma takiego uruchomienia.')], 404);
    }
    $stmt = db()->prepare('SELECT node_id, node_label, status, port, error, ms, output, started_at, finished_at FROM flow_run_steps WHERE run_id = ? ORDER BY id');
    $stmt->execute([(int) $run['id']]);
    $steps = [];
    $ctx = (array) json_decode((string) $run['context'], true);
    // Na co czeka krok: zgoda (z terminem i prawem decyzji) albo wynik skryptu RCE (do kiedy).
    $approvals = db()->prepare("SELECT * FROM automation_approvals WHERE run_id = ? AND node_id = ? ORDER BY id DESC LIMIT 1");
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $s) {
        $s['output'] = $s['output'] !== null ? mb_substr((string) $s['output'], 0, 20000) : null;
        $s['error'] = $s['error'] !== null ? td((string) $s['error']) : null;
        if ($s['status'] === 'waiting') {
            $state = (array) ($ctx['state'][$s['node_id']] ?? []);
            if (!empty($state['approval'])) {
                $approvals->execute([(int) $run['id'], (int) $s['node_id']]);
                $a = $approvals->fetch(PDO::FETCH_ASSOC);
                if ($a) {
                    $s['approval'] = ['id' => (int) $a['id'], 'status' => $a['status'], 'summary' => (string) $a['summary'], 'expires_at' => (string) $a['expires_at'],
                        'can_decide' => $a['status'] === 'pending' && automation_can_decide($a)];
                }
            } elseif (!empty($state['until'])) {
                $s['until'] = date('Y-m-d H:i:s', (int) $state['until']);
            }
        }
        $steps[] = $s;
    }
    $json(['id' => (int) $run['id'], 'status' => $run['status'], 'error' => $run['error'] !== null ? td((string) $run['error']) : null, 'steps' => $steps,
        'created_at' => (string) $run['created_at'], 'finished_at' => (string) ($run['finished_at'] ?? ''), 'label' => (string) $run['trigger_label'],
        'path' => $ctx['path'] ?? [], 'trigger' => mb_substr(flow_json($ctx['trigger'] ?? []), 0, 20000)]);
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['ajax'])) {
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $json(['error' => t('Formularz wygasł - odśwież stronę i spróbuj ponownie.')], 400);
    }
    try {
        $action = (string) ($_POST['action'] ?? '');
        $id = (int) ($_POST['id'] ?? 0) ?: null;
        if ($action === 'cancel_run') {
        flow_run_cancel((int) ($_POST['run'] ?? 0));
        $json(['ok' => true]);
    }
    if ($action === 'decide') {
            // Zgoda albo odmowa prosto z edytora (te same zasady co w „Do zatwierdzenia”).
            $json(automation_approval_decide((int) ($_POST['approval'] ?? 0), ($_POST['decision'] ?? '') === 'approve'));
        }
        if ($action === 'ai_build') {
            // Agent AI: szkic schematu z opisu. Nic nie zapisuje - wynik trafia do edytora do przejrzenia.
            set_time_limit(300);
            $built = flow_agent_build((string) ($_POST['prompt'] ?? ''));
            if ($id) {
                flow_store_prompt($id, (string) $_POST['prompt']);
            }
            $json($built);
        }
        if ($action === 'save' || $action === 'test') {
            $graph = json_decode((string) ($_POST['graph'] ?? ''), true);
            if (!is_array($graph)) {
                throw new RuntimeException(t('Uszkodzony zapis schematu.'));
            }
            $id = flow_save($id, (string) ($_POST['name'] ?? ''), !empty($_POST['enabled']), $graph);
            // Nowa automatyzacja ze szkicu agenta: opis zapisuje się razem z pierwszym zapisem schematu.
            flow_store_prompt($id, (string) ($_POST['ai_prompt'] ?? ''));
            $out = ['id' => $id, 'message' => t('Zapisano.')];
            if ($action === 'test') {
                // Wyzwalacz zdarzenia (incydent, alarm, skan, dostępność, RCE): test dostaje wybrane albo najnowsze prawdziwe zdarzenie.
                $flow = flow_get($id);
                $trigger = flow_test_trigger_node($graph);
                if ($trigger && isset(flow_test_triggers()[$trigger['name']])) {
                    $sampleData = flow_test_trigger((string) $trigger['name'], (string) ($trigger['data']['test_id'] ?? ''));
                    if (!$sampleData) {
                        throw new RuntimeException(t('Zapisano, ale nie ma zdarzenia do testu: {what}.', ['what' => flow_test_triggers()[$trigger['name']]]));
                    }
                    $user = current_user();
                    $out['run_id'] = flow_run_create($flow, (string) $trigger['name'], $sampleData[0], t('Test z edytora') . ': ' . $sampleData[1], true, 0, (string) ($user['name'] ?? ''));
                    flow_run_spawn($out['run_id']);
                } else {
                    $sample = json_decode((string) ($_POST['sample'] ?? '{}'), true);
                    $out['run_id'] = flow_run_manual($flow, is_array($sample) ? $sample : [], true);
                }
                $out['message'] = t('Zapisano i uruchomiono test.');
            }
            $json($out);
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    } catch (Throwable $e) {
        $json(['error' => td($e->getMessage())], 422);
    }
}

/* ---------- Wykluczenia (grupy adresów dla bloku „Wykluczenia”) ---------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && str_starts_with((string) ($_POST['action'] ?? ''), 'excl_')) {
    page_action('index.php?page=automation&view=exclusions', function (string $action): array {
        $group = (int) ($_POST['group_id'] ?? 0);
        switch ($action) {
            case 'excl_group_add':
                siem_exclusion_group_add((string) ($_POST['name'] ?? ''), (string) ($_POST['comment'] ?? ''));
                return [t('Dodano grupę.')];
            case 'excl_group_delete':
                siem_exclusion_group_delete($group);
                return [t('Usunięto grupę.')];
            case 'excl_add':
                return [t('Dodano wykluczenia: {n}.', ['n' => siem_exclusion_add($group, (string) ($_POST['values'] ?? ''), (string) ($_POST['comment'] ?? ''))])];
        }
        $op = ['excl_enable' => 'enable', 'excl_disable' => 'disable', 'excl_delete' => 'delete'][$action] ?? null;
        if ($op === null) {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        siem_exclusion_set((int) ($_POST['excl_id'] ?? 0), $op);
        return [t('Zapisano.')];
    });
}

/* ---------- Formularze ---------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action($back, function (string $action): array {
        $id = (int) ($_POST['id'] ?? 0);
        switch ($action) {
            case 'approve':
            case 'reject':
                automation_approval_decide($id, $action === 'approve');
                return [$action === 'approve' ? t('Zatwierdzono - automatyzacja idzie dalej.') : t('Odrzucono - krok kończy się odmową.'), 'index.php?page=automation&view=approvals'];
            case 'toggle':
                flow_toggle($id, !empty($_POST['enabled']));
                return [!empty($_POST['enabled']) ? t('Automatyzacja włączona.') : t('Automatyzacja wyłączona.')];
            case 'delete':
                flow_delete($id);
                return [t('Usunięto automatyzację.')];
            case 'duplicate':
                $new = flow_duplicate($id);
                return [t('Utworzono kopię (wyłączoną).'), 'index.php?page=automation&view=editor&id=' . $new];
            case 'run':
                $flow = flow_get($id);
                if (!$flow || !flow_visible($flow)) {
                    throw new RuntimeException(t('Nie ma takiej automatyzacji.'));
                }
                $runId = flow_run_manual($flow);
                return [t('Uruchomiono.'), 'index.php?page=automation&view=run&id=' . $runId];
            case 'run_again':
                // Hurtem z historii: zaznaczone uruchomienia, od najstarszego, żeby zachować kolejność zdarzeń.
                $ids = array_slice(array_unique(array_filter(array_map('intval', explode(',', (string) ($_POST['runs'] ?? ''))))), 0, 100);
                sort($ids);
                $back = 'index.php?page=automation&view=runs' . (!empty($_POST['flow']) ? '&flow=' . (int) $_POST['flow'] : '');
                if (!$ids) {
                    throw new RuntimeException(t('Zaznacz uruchomienia.'));
                }
                $started = 0;
                $skipped = [];
                foreach ($ids as $runId) {
                    try {
                        flow_run_again($runId) ? $started++ : $skipped[$runId] = t('kolejka pełna');
                    } catch (RuntimeException $e) {
                        $skipped[$runId] = $e->getMessage();
                    }
                }
                log_event('system', 'automation_again', 'Automatyzacja: ponowne uruchomienie ' . $started . ' z ' . count($ids) . ' (' . implode(', ', $ids) . ')');
                if (!$started) {
                    throw new RuntimeException(t('Nic nie uruchomiono.') . ' #' . array_key_first($skipped) . ': ' . reset($skipped));
                }
                return [t('Uruchomiono ponownie: {n}.', ['n' => $started]) . ($skipped ? ' ' . t('Pominięto: {n}.', ['n' => count($skipped)]) . ' #' . array_key_first($skipped) . ': ' . reset($skipped) : ''), $back];
            case 'cancel':
                flow_run_cancel($id);
                return [t('Przerwano uruchomienie.'), 'index.php?page=automation&view=run&id=' . $id];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$statusBadge = function (?string $status): string {
    [$class, $label] = match ((string) $status) {
        'ok' => ['success', t('udane')],
        'error' => ['danger', t('błąd')],
        'running' => ['info', t('trwa')],
        'queued' => ['secondary', t('w kolejce')],
        'waiting' => ['warning', t('czeka')],
        'cancelled' => ['secondary', t('przerwane')],
        '' => ['light', '-'],
        default => ['secondary', (string) $status],
    };
    return '<span class="badge badge-' . $class . '">' . e($label) . '</span>';
};
$catalog = flow_catalog();
$triggerText = function (array $flow) use ($catalog): string {
    $type = (string) $flow['trigger_type'];
    if ($type === '') {
        return '<span class="text-muted">' . te('brak wyzwalacza') . '</span>';
    }
    $cfg = (array) json_decode((string) $flow['trigger_config'], true);
    $label = (string) ($catalog[$type]['label'] ?? $type);
    $extra = '';
    if ($type === 'trigger.schedule') {
        $extra = match ($cfg['mode'] ?? '') {
            'interval' => t('co {n} min', ['n' => (int) ($cfg['every'] ?? 60)]),
            'daily' => t('codziennie {time}', ['time' => (string) ($cfg['time'] ?? '')]),
            'weekly' => t('w wybrane dni {time}', ['time' => (string) ($cfg['time'] ?? '')]),
            default => (string) ($cfg['cron'] ?? ''),
        };
        if ($flow['enabled'] && $flow['next_run_at']) {
            $extra .= ' · ' . t('następnie {time}', ['time' => substr((string) $flow['next_run_at'], 0, 16)]);
        }
    } elseif ($type === 'trigger.incident' && ($cfg['min_level'] ?? '') !== '') {
        $extra = t('ważność od: {level}', ['level' => (string) $cfg['min_level']]);
    }
    return '<i class="fas ' . e((string) ($catalog[$type]['icon'] ?? 'fa-bolt')) . ' mr-1 text-muted"></i>' . e($label) . ($extra !== '' ? '<div class="small text-muted">' . e($extra) . '</div>' : '');
};

ob_start();
echo flash_render();
$pending = automation_pending_approvals();
$tabs = [
    'list' => [t('Automatyzacje'), 'fa-list'],
    'runs' => [t('Historia uruchomień'), 'fa-history'],
    'approvals' => [t('Do zatwierdzenia'), 'fa-user-check'],
    'exclusions' => [t('Wykluczenia'), 'fa-ban'],
];
$activeTab = $view === 'run' ? 'runs' : $view;
?>
<ul class="nav nav-tabs sysmon-tabs mb-3">
    <?php foreach ($tabs as $key => [$label, $icon]): ?>
    <li class="nav-item"><a class="nav-link <?= $activeTab === $key ? 'active' : '' ?>" href="index.php?page=automation<?= $key !== 'list' ? '&view=' . $key : '' ?>"><i class="fas <?= $icon ?> mr-1"></i><?= e($label) ?><?php if ($key === 'approvals' && $pending): ?> <span class="badge badge-warning"><?= count($pending) ?></span><?php endif; ?></a></li>
    <?php endforeach; ?>
    <?php if ($view === 'editor'): ?><li class="nav-item"><a class="nav-link active" href="#"><i class="fas fa-project-diagram mr-1"></i><?= te('Edytor') ?></a></li><?php endif; ?>
    <li class="nav-item ml-auto"><a class="btn btn-primary btn-sm" href="index.php?page=automation&amp;view=editor&amp;new=1"><i class="fas fa-plus mr-1"></i><?= te('Nowa automatyzacja') ?></a></li>
</ul>
<?php if ($view === 'editor'):
    $flow = null;
    if (!empty($_GET['id'])) {
        $flow = flow_get((int) $_GET['id']);
        if (!$flow || !flow_visible($flow)) {
            echo '<div class="alert alert-warning">' . te('Nie ma takiej automatyzacji.') . '</div>';
            $flow = false;
        }
    }
    if ($flow !== false):
        $runs = [];
        if ($flow) {
            $stmt = db()->prepare('SELECT id, status, trigger_label, created_at FROM flow_runs WHERE flow_id = ? ORDER BY id DESC LIMIT 15');
            $stmt->execute([(int) $flow['id']]);
            $runs = $stmt->fetchAll(PDO::FETCH_ASSOC);
        }
        $config = [
            'csrf' => sysmon_csrf(),
            'flow' => $flow ? ['id' => (int) $flow['id'], 'name' => (string) $flow['name'], 'enabled' => (bool) $flow['enabled'], 'graph' => json_decode((string) $flow['graph'], true),
                'ai_prompt' => (string) ($flow['ai_prompt'] ?? ''), 'ai_prompt_at' => substr((string) ($flow['ai_prompt_at'] ?? ''), 0, 16)] : null,
            'catalog' => $catalog,
            'categories' => flow_categories(),
            'options' => flow_options(),
            'operators' => flow_operators(),
            'varRules' => array_map(fn ($r) => $r[0], flow_var_rules()),
            'runs' => array_map(fn ($r) => ['id' => (int) $r['id'], 'status' => $r['status'], 'label' => substr((string) $r['created_at'], 0, 16) . ' · ' . $r['trigger_label']], $runs),
            'openRun' => (int) ($_GET['run'] ?? 0),
            'aiReady' => ai_configured() && (user_is_admin_role() || menu_allowed('ai')),
            'apiUrl' => (portal_url() !== '' ? portal_url() : '') . '/api.php/v1/automation/flows/' . ($flow ? (int) $flow['id'] : '{id}') . '/run',
            't' => [
                'log' => t('Log uruchomienia'), 'testLabel' => t('Test z edytora'), 'stepStatus' => t('Status kroku'), 'notReached' => t('W tym uruchomieniu krok nie został wykonany.'),
                'started' => t('start'), 'finished' => t('koniec'), 'waitApproval' => t('Czeka na zgodę #{id}.'), 'expires' => t('Bez decyzji do {time} krok skończy się błędem.'),
                'waitRce' => t('Czeka na wynik skryptu RCE, najdłużej do {time}.'), 'approve' => t('Zatwierdź'), 'reject' => t('Odrzuć'), 'toApprovals' => t('Przejdź do „Do zatwierdzenia”'),
                'agentBusy' => t('Agent AI układa schemat… (zwykle 20-90 s)'), 'agentDone' => t('Gotowe - szkic jest na schemacie. Sprawdź bloki i zapisz.'),
                'agentReplace' => t('Zastąpić obecny schemat szkicem od agenta? Niezapisane zmiany przepadną.'), 'agentNotes' => t('Do sprawdzenia'),
                'agentCost' => t('koszt AI: {cost} USD'), 'agentLast' => t('Ostatni opis dla agenta ({time}) - możesz go poprawić i zbudować schemat od nowa.'),
                'newName' => t('Nowa automatyzacja'), 'saved' => t('Zapisano.'), 'search' => t('Szukaj bloku…'),
                'empty' => t('Kliknij wyzwalacz po lewej stronie, potem kolejne bloki - każdy staje za zaznaczonym i dostaje od niego strzałkę. Bloki można też przeciągać. Strzałkę dodasz, ciągnąc od kropki wyjścia (prawa strona bloku) do wejścia innego bloku; kliknięta strzałka znika klawiszem Delete.'),
                'settings' => t('Ustawienia kroku'), 'noSelection' => t('Kliknij blok, żeby zobaczyć jego ustawienia. Blok usuniesz klawiszem Delete albo krzyżykiem.'),
                'label' => t('Nazwa kroku'), 'insertVar' => t('Wstaw dane'), 'addRow' => t('Dodaj'), 'remove' => t('Usuń'), 'stepId' => t('Krok'),
                'noRun' => t('Uruchomienia: wybierz, żeby pokazać przebieg'), 'output' => t('Wynik w wybranym uruchomieniu'), 'cancelAsk' => t('Przerwać uruchomienie #{id}? Krok, który właśnie trwa, dokończy się, ale następne już się nie wykonają.'), 'error' => t('Błąd'),
                'running' => t('Test trwa…'), 'runDone' => t('Uruchomienie zakończone'), 'unsaved' => t('Masz niezapisane zmiany.'),
                'oneTrigger' => t('Automatyzacja może mieć tylko jeden wyzwalacz.'), 'details' => t('Szczegóły uruchomienia'),
                'name_' => t('nazwa'), 'value_' => t('wartość'), 'apiHint' => t('Adres wywołania (POST, nagłówek Authorization: Bearer TOKEN)'),
                'prevStep' => t('wynik poprzedniego kroku'), 'loopItem' => t('bieżąca pozycja pętli'), 'loopIndex' => t('numer powtórzenia (od 0)'), 'now' => t('teraz (data i godzina)'),
                'today' => t('dzisiejsza data'), 'variables' => t('zmienne'), 'triggerData' => t('dane wyzwalacza'), 'item' => t('pozycja listy (w filtrze)'),
                'statusLabels' => ['ok' => t('udane'), 'error' => t('błąd'), 'running' => t('trwa'), 'queued' => t('w kolejce'), 'waiting' => t('czeka'), 'cancelled' => t('przerwane')],
            ],
        ];
        layout_add_style('https://cdn.jsdelivr.net/npm/drawflow@0.0.60/dist/drawflow.min.css');
        layout_add_style('assets/flow-editor.css?v=8');
        layout_add_script('https://cdn.jsdelivr.net/npm/drawflow@0.0.60/dist/drawflow.min.js');
        layout_add_script('assets/flow-editor.js?v=12');
?>
<div id="flow-editor" class="fe">
    <div class="fe-toolbar">
        <input type="text" class="form-control form-control-sm fe-name" id="fe-name" maxlength="190" aria-label="<?= te('Nazwa automatyzacji') ?>">
        <div class="custom-control custom-switch ml-2">
            <input type="checkbox" class="custom-control-input" id="fe-enabled"><label class="custom-control-label" for="fe-enabled"><?= te('Włączona') ?></label>
        </div>
        <button type="button" class="btn btn-primary btn-sm ml-2" id="fe-save"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
        <button type="button" class="btn btn-outline-success btn-sm ml-1" id="fe-test"><i class="fas fa-play mr-1"></i><?= te('Zapisz i testuj') ?></button>
        <span class="fe-status small ml-2" id="fe-status" role="status"></span>
        <div class="ml-auto d-flex align-items-center">
            <select class="custom-select custom-select-sm fe-runs" id="fe-runs" aria-label="<?= te('Uruchomienia') ?>"></select>
            <a class="btn btn-outline-secondary btn-sm ml-1 d-none" id="fe-run-link" href="#" title="<?= te('Szczegóły uruchomienia') ?>"><i class="fas fa-list-ol"></i></a>
            <button type="button" class="btn btn-outline-danger btn-sm ml-1 d-none" id="fe-run-cancel" title="<?= te('Przerwij uruchomienie: kroki, które jeszcze się nie zaczęły, już się nie wykonają.') ?>"><i class="fas fa-stop mr-1"></i><?= te('Przerwij') ?></button>
            <div class="btn-group btn-group-sm ml-2">
                <button type="button" class="btn btn-outline-secondary" id="fe-zoom-out" title="<?= te('Pomniejsz') ?>"><i class="fas fa-search-minus"></i></button>
                <button type="button" class="btn btn-outline-secondary" id="fe-zoom-reset" title="100%">100%</button>
                <button type="button" class="btn btn-outline-secondary" id="fe-zoom-in" title="<?= te('Powiększ') ?>"><i class="fas fa-search-plus"></i></button>
                <button type="button" class="btn btn-outline-secondary" id="fe-zoom-fit" title="<?= te('Dopasuj do okna') ?>"><i class="fas fa-expand"></i></button>
                <button type="button" class="btn btn-outline-secondary" id="fe-layout" title="<?= te('Ułóż schemat z góry na dół') ?>"><i class="fas fa-sitemap"></i></button>
            </div>
            <a class="btn btn-outline-secondary btn-sm ml-2" href="index.php?page=help&amp;topic=automatyzacja" title="<?= te('Pomoc') ?>"><i class="fas fa-question-circle"></i></a>
        </div>
    </div>
    <div class="fe-body">
        <aside class="fe-palette" id="fe-palette"></aside>
        <div class="fe-canvas-wrap">
            <div id="fe-canvas" class="parent-drawflow fe-canvas"></div>
            <div class="fe-empty" id="fe-empty"></div>
        </div>
        <aside class="fe-panel">
            <details class="fe-agent" id="fe-agent">
                <summary><i class="fas fa-magic mr-1"></i><?= te('Agent AI') ?></summary>
                <?php if (ai_configured() && !user_is_admin_role() && !menu_allowed('ai')): ?>
                <p class="small text-muted mb-0 mt-2"><?= te('Twój profil nie ma dostępu do Asystenta AI.') ?></p>
                <?php else: ?>
                <p class="small text-muted mt-2 mb-1"><?= te('Opisz zwykłymi słowami, co ma się dziać - agent sam dobierze bloki, połączenia i dane między krokami. Szkic trafia na schemat; nic się nie zapisuje ani nie uruchamia.') ?></p>
                <textarea class="form-control form-control-sm" id="fe-agent-prompt" rows="5" maxlength="4000"<?= ai_configured() ? '' : ' disabled' ?> aria-label="<?= te('Opis automatyzacji dla agenta AI') ?>"
                    placeholder="<?= te('Np. Gdy pojawi się nowy incydent o wysokiej ważności: niech AI go przeanalizuje, wyślij mi raport PDF e-mailem i zrób ping 8.8.8.8 na urządzeniu z incydentu.') ?>"></textarea>
                <div class="mt-2"><?= ai_button('<button type="button" class="btn btn-primary btn-sm btn-block" id="fe-agent-go"><i class="fas fa-magic mr-1"></i>' . te('Zbuduj schemat') . '</button>') ?></div>
                <div class="small text-muted mt-1" id="fe-agent-last"></div>
                <div class="small mt-2" id="fe-agent-status" role="status"></div>
                <?php endif; ?>
            </details>
            <div id="fe-panel"></div>
        </aside>
    </div>
    <details class="fe-log" id="fe-log" open>
        <summary id="fe-log-head"><?= te('Log uruchomienia') ?></summary>
        <div class="fe-log-body" id="fe-log-body"></div>
    </details>
    <svg class="fe-defs" width="0" height="0" aria-hidden="true" focusable="false">
        <defs>
            <?php foreach (['' => '#6c757d', '-yes' => '#28a745', '-no' => '#dc3545', '-loop' => '#6f42c1', '-walked' => '#007bff'] as $suffix => $color): ?>
            <marker id="fe-arrow<?= $suffix ?>" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="strokeWidth" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="<?= $color ?>"></path></marker>
            <?php endforeach; ?>
        </defs>
    </svg>
</div>
<script type="application/json" id="fe-config"><?= str_replace('</', '<\/', (string) json_encode($config, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)) ?></script>
<?php endif; ?>
<?php elseif ($view === 'run'):
    $run = flow_run_get((int) ($_GET['id'] ?? 0));
    $flow = $run ? flow_get((int) $run['flow_id']) : null;
    if (!$run || ($flow && !flow_visible($flow)) || (!$flow && !user_is_admin_role())):
        echo '<div class="alert alert-warning">' . te('Nie ma takiego uruchomienia.') . '</div>';
    else:
        $stmt = db()->prepare('SELECT * FROM flow_run_steps WHERE run_id = ? ORDER BY id');
        $stmt->execute([(int) $run['id']]);
        $steps = $stmt->fetchAll(PDO::FETCH_ASSOC);
        $ctx = (array) json_decode((string) $run['context'], true);
        $live = in_array($run['status'], ['queued', 'running', 'waiting'], true);
?>
<div class="card">
    <div class="card-header d-flex flex-wrap align-items-center">
        <h3 class="card-title mr-3"><?= te('Uruchomienie') ?> #<?= (int) $run['id'] ?> · <?= e((string) $run['flow_name']) ?></h3>
        <?= $statusBadge($run['status']) ?>
        <?php if ($run['test']): ?><span class="badge badge-light ml-1"><?= te('test') ?></span><?php endif; ?>
        <div class="ml-auto">
            <?php if ($flow): ?><a class="btn btn-sm btn-outline-primary" href="index.php?page=automation&amp;view=editor&amp;id=<?= (int) $flow['id'] ?>&amp;run=<?= (int) $run['id'] ?>"><i class="fas fa-project-diagram mr-1"></i><?= te('Pokaż w edytorze') ?></a><?php endif; ?>
            <?php if ($live): ?>
            <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="id" value="<?= (int) $run['id'] ?>">
                <button class="btn btn-sm btn-outline-danger" name="action" value="cancel"><i class="fas fa-stop mr-1"></i><?= te('Przerwij') ?></button></form>
            <?php endif; ?>
        </div>
    </div>
    <div class="card-body">
        <dl class="row mb-2">
            <dt class="col-sm-2"><?= te('Wyzwalacz') ?></dt><dd class="col-sm-10"><?= e((string) ($catalog[$run['trigger_type']]['label'] ?? $run['trigger_type'])) ?> · <?= e((string) $run['trigger_label']) ?></dd>
            <dt class="col-sm-2"><?= te('Start') ?></dt><dd class="col-sm-10"><?= e((string) ($run['started_at'] ?? $run['created_at'])) ?><?php if ($run['finished_at']): ?> → <?= e((string) $run['finished_at']) ?><?php endif; ?></dd>
            <?php if ($run['requested_by']): ?><dt class="col-sm-2"><?= te('Kto') ?></dt><dd class="col-sm-10"><?= e((string) $run['requested_by']) ?></dd><?php endif; ?>
            <?php if ($run['status'] === 'waiting' && $run['wait_until']): ?><dt class="col-sm-2"><?= te('Wznowienie') ?></dt><dd class="col-sm-10"><?= e((string) $run['wait_until']) ?></dd><?php endif; ?>
        </dl>
        <?php if ($run['error']): ?><div class="alert alert-danger"><i class="fas fa-exclamation-circle mr-1"></i><?= e(td((string) $run['error'])) ?></div><?php endif; ?>
        <details class="mb-3"><summary><?= te('Dane wyzwalacza') ?></summary><pre class="fe-pre mt-2"><?= e(mb_strimwidth(flow_json($ctx['trigger'] ?? []), 0, 50000, '…')) ?></pre></details>
        <div class="table-responsive">
            <table class="table table-sm">
                <thead><tr><th>#</th><th><?= te('Krok') ?></th><th><?= te('Wynik') ?></th><th><?= te('Wyjście') ?></th><th><?= te('Czas') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($steps as $i => $s):
                    $def = $catalog[$s['node_type']] ?? [];
                    $outs = $def && empty($def['dynamic']) ? array_column($def['outputs'], 'label') : [];
                    $hasDetail = $s['output'] !== null || $s['error'];
                ?>
                    <tr>
                        <td class="text-muted"><?= $i + 1 ?></td>
                        <td><i class="fas <?= e((string) ($def['icon'] ?? 'fa-square')) ?> mr-1 text-muted"></i><?= e((string) $s['node_label']) ?> <span class="text-muted small">#<?= (int) $s['node_id'] ?></span></td>
                        <td><?= $statusBadge($s['status']) ?></td>
                        <td><?= $s['port'] !== null ? e((string) (($outs[(int) $s['port'] - 1] ?? '') ?: (string) $s['port'])) : '' ?></td>
                        <td><?= $s['ms'] !== null ? e(number_format((int) $s['ms'] / 1000, 1, ',', ' ') . ' s') : '' ?></td>
                        <td class="text-right"><?php if ($hasDetail): ?><button type="button" class="btn btn-xs btn-outline-secondary" data-toggle="collapse" data-target="#step-<?= (int) $s['id'] ?>"><?= te('Szczegóły') ?></button><?php endif; ?></td>
                    </tr>
                    <?php if ($hasDetail): ?>
                    <tr class="collapse <?= $s['status'] === 'error' ? 'show' : '' ?>" id="step-<?= (int) $s['id'] ?>"><td></td><td colspan="5">
                        <?php if ($s['error']): ?><div class="text-danger mb-1"><?= e(td((string) $s['error'])) ?></div><?php endif; ?>
                        <?php if ($s['output'] !== null): ?><pre class="fe-pre"><?= e(mb_strimwidth((string) $s['output'], 0, 100000, '…')) ?></pre><?php endif; ?>
                    </td></tr>
                    <?php endif; ?>
                <?php endforeach; ?>
                <?php if (!$steps): ?><tr><td colspan="6" class="text-muted"><?= te('Jeszcze bez kroków.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>
<?php if ($live): ?><script>setTimeout(function () { location.reload(); }, 4000);</script><?php endif; ?>
<?php endif; ?>
<?php elseif ($view === 'runs'):
    $flowFilter = (int) ($_GET['flow'] ?? 0);
    $visible = array_column(flow_list(), null, 'id');
    $stmt = db()->prepare('SELECT id, flow_id, flow_name, trigger_type, trigger_label, test, status, steps, error, created_at, started_at, finished_at FROM flow_runs'
        . ($flowFilter ? ' WHERE flow_id = ?' : '') . ' ORDER BY id DESC LIMIT 300');
    $stmt->execute($flowFilter ? [$flowFilter] : []);
    $runs = array_values(array_filter($stmt->fetchAll(PDO::FETCH_ASSOC), fn ($r) => isset($visible[(int) $r['flow_id']]) || user_is_admin_role()));
?>
<div class="card">
    <div class="card-body">
        <?php if ($flowFilter): ?>
        <p><?= te('Tylko automatyzacja') ?> <strong><?= e((string) ($visible[$flowFilter]['name'] ?? '#' . $flowFilter)) ?></strong> · <a href="index.php?page=automation&amp;view=runs"><?= te('pokaż wszystkie') ?></a></p>
        <?php endif; ?>
        <?php if (!$runs): ?>
        <p class="text-muted mb-0"><?= te('Nie ma jeszcze uruchomień. Pojawią się tu po pierwszym starcie automatyzacji (ręcznym, z harmonogramu albo ze zdarzenia).') ?></p>
        <?php else: ?>
        <form method="post" action="index.php?page=automation&amp;view=runs" id="runs-again" class="mb-2 d-flex align-items-center flex-wrap" style="gap:.5rem">
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="run_again">
            <input type="hidden" name="flow" value="<?= $flowFilter ?>"><input type="hidden" name="runs" value="">
            <button type="submit" class="btn btn-sm btn-primary" disabled><i class="fas fa-redo mr-1"></i><?= te('Uruchom ponownie zaznaczone') ?> (<span class="js-count">0</span>)</button>
            <button type="button" class="btn btn-sm btn-outline-secondary js-pick-errors"><?= te('Zaznacz zakończone błędem') ?></button>
            <small class="text-muted"><?= te('Zaznacz wiersze w tabeli. Nowe uruchomienie dostaje te same dane wyzwalacza (np. ten sam incydent) i obecny schemat automatyzacji. Kroki wykonają się naprawdę. Najwyżej 100 naraz.') ?></small>
        </form>
        <div class="table-responsive">
            <table class="table table-sm table-striped sysmon-data-table" id="runs-table" data-page-size="50" data-view="automation:runs3">
                <thead><tr><th>#</th><th><?= te('Automatyzacja') ?></th><th><?= te('Wynik') ?></th><th><?= te('Wyzwalacz') ?></th><th><?= te('Start') ?></th><th><?= te('Czas') ?></th><th><?= te('Kroki') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($runs as $r):
                    $start = $r['started_at'] ? strtotime((string) $r['started_at']) : null;
                    $stop = $r['finished_at'] ? strtotime((string) $r['finished_at']) : null;
                ?>
                    <tr<?= !$r['test'] && isset($visible[(int) $r['flow_id']]) ? ' data-id="' . (int) $r['id'] . '" data-status="' . e((string) $r['status']) . '"' : '' ?>>
                        <td><?= (int) $r['id'] ?></td>
                        <td><?= e((string) $r['flow_name']) ?><?php if ($r['test']): ?> <span class="badge badge-light"><?= te('test') ?></span><?php endif; ?></td>
                        <td><?= $statusBadge($r['status']) ?><?php if ($r['error']): ?><div class="small text-danger"><?= e(mb_strimwidth(td((string) $r['error']), 0, 140, '…')) ?></div><?php endif; ?></td>
                        <td><?= e((string) $r['trigger_label']) ?></td>
                        <td data-order="<?= (int) strtotime((string) $r['created_at']) ?>"><?= e(substr((string) ($r['started_at'] ?? $r['created_at']), 0, 19)) ?></td>
                        <td><?= $start && $stop ? e(number_format(max(0, $stop - $start), 0, ',', ' ') . ' s') : '' ?></td>
                        <td><?= (int) $r['steps'] ?></td>
                        <td class="text-right"><a class="btn btn-xs btn-outline-secondary" href="index.php?page=automation&amp;view=run&amp;id=<?= (int) $r['id'] ?>"><i class="fas fa-search mr-1"></i><?= te('Szczegóły') ?></a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <script>
        (function () {
            var form = document.getElementById('runs-again'), table = document.getElementById('runs-table');
            // Wiersze łapiemy od razu: tabela stronicuje je potem (znikają z dokumentu), a pola wyboru dodaje sama (tables.js).
            var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr[data-id]'));
            function box(row) { return row.querySelector('.js-select-row'); }
            function sync() {
                var ids = rows.filter(function (r) { return box(r) && box(r).checked; }).map(function (r) { return r.getAttribute('data-id'); });
                form.querySelector('[name=runs]').value = ids.join(',');
                form.querySelector('.js-count').textContent = ids.length;
                form.querySelector('[type=submit]').disabled = !ids.length;
            }
            ['click', 'change'].forEach(function (type) {
                document.addEventListener(type, function () { window.setTimeout(sync, 0); });
            });
            form.querySelector('.js-pick-errors').addEventListener('click', function () {
                rows.forEach(function (r) {
                    if (r.getAttribute('data-status') === 'error' && box(r)) { box(r).checked = true; r.classList.add('sysmon-row-selected'); }
                });
                sync();
            });
            form.addEventListener('submit', function (e) {
                if (!window.confirm(<?= json_encode(t('Uruchomić ponownie zaznaczone automatyzacje? Ich kroki (skrypty, wiadomości, AI) wykonają się naprawdę.'), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>)) { e.preventDefault(); }
            });
        })();
        </script>
        <?php endif; ?>
    </div>
</div>
<?php elseif ($view === 'exclusions'): ?>
<?= render_siem_exclusions_page() ?>
<?php elseif ($view === 'approvals'):
    $labels = automation_operation_labels();
    $recent = array_values(array_filter(db()->query("SELECT * FROM automation_approvals WHERE status <> 'pending' OR expires_at < NOW() ORDER BY id DESC LIMIT 100")->fetchAll(PDO::FETCH_ASSOC), 'automation_can_decide'));
    $approvalBadge = fn (string $s, string $expires) => match (true) {
        $s === 'pending' && strtotime($expires) < time(), $s === 'expired' => '<span class="badge badge-secondary">' . te('wygasła') . '</span>',
        $s === 'done' => '<span class="badge badge-success">' . te('zatwierdzone i wykonane') . '</span>',
        $s === 'approved' => '<span class="badge badge-info">' . te('zatwierdzone') . '</span>',
        $s === 'rejected' => '<span class="badge badge-danger">' . te('odrzucone') . '</span>',
        $s === 'error' => '<span class="badge badge-danger">' . te('błąd po zgodzie') . '</span>',
        default => '<span class="badge badge-warning">' . te('czeka') . '</span>',
    };
    $params = fn (string $j) => e(mb_strimwidth((string) json_encode(json_decode($j, true), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), 0, 3000, '…'));
?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-user-check mr-1"></i><?= te('Czekają na zgodę') ?></h3></div>
    <div class="card-body">
        <p class="form-help"><?= te('Kroki z zaznaczonym „Wymagaj zgody” i bloki „Zgoda człowieka” zatrzymują automatyzację do decyzji. Zgoda od razu wznawia automatyzację (działanie wykonuje się z uprawnieniami właściciela automatyzacji); odmowa kończy krok odmową.') ?></p>
        <?php if (!$pending): ?>
        <p class="text-muted mb-0"><?= te('Nic nie czeka na zgodę.') ?></p>
        <?php endif; ?>
        <?php foreach ($pending as $a): ?>
        <div class="border rounded p-3 mb-2">
            <div class="d-flex flex-wrap justify-content-between">
                <div>
                    <strong><?= e($labels[$a['operation']] ?? $a['operation']) ?></strong>
                    <?php if ($a['workflow']): ?><span class="text-muted"> · <?= e($a['workflow']) ?></span><?php endif; ?>
                    <div class="small text-muted"><?= te('Prośba') ?> #<?= (int) $a['id'] ?> · <?= e($a['created_at']) ?> · <?= te('wygasa') ?> <?= e($a['expires_at']) ?> · <?= e($a['user_id'] ? (db_user_name((int) $a['user_id']) ?? '#' . $a['user_id']) : t('konto administratorów')) ?>
                        <?php if ($a['run_id']): ?> · <a href="index.php?page=automation&amp;view=run&amp;id=<?= (int) $a['run_id'] ?>"><?= te('uruchomienie') ?> #<?= (int) $a['run_id'] ?></a><?php endif; ?></div>
                </div>
                <div class="mt-2 mt-md-0">
                    <form method="post" class="d-inline">
                        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="id" value="<?= (int) $a['id'] ?>">
                        <button class="btn btn-success btn-sm" name="action" value="approve"><i class="fas fa-check mr-1"></i><?= te('Zatwierdź') ?></button>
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
                        <td><?= e((string) $a['workflow']) ?><?php if ($a['run_id']): ?> <a class="small" href="index.php?page=automation&amp;view=run&amp;id=<?= (int) $a['run_id'] ?>">#<?= (int) $a['run_id'] ?></a><?php endif; ?></td>
                        <td><?= $approvalBadge((string) $a['status'], (string) $a['expires_at']) ?></td>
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
<?php else:
    $flows = flow_list();
    $admin = user_is_admin_role();
?>
<div class="card">
    <div class="card-body">
        <?php if (!$flows): ?>
        <div class="text-center py-4">
            <p class="text-muted"><?= te('Nie ma jeszcze automatyzacji.') ?></p>
            <a class="btn btn-primary" href="index.php?page=automation&amp;view=editor&amp;new=1"><i class="fas fa-plus mr-1"></i><?= te('Utwórz pierwszą automatyzację') ?></a>
            <p class="form-help mt-3 mb-0"><?= te('Automatyzacja zaczyna się od wyzwalacza (harmonogram, incydent, alarm, wynik skanu, dostępność, koniec skryptu RCE, API), a dalej łączysz strzałkami kroki: warunki, pętle, parsowanie danych, AI, skrypty RCE, e-mail i SMS.') ?></p>
        </div>
        <?php else: ?>
        <div class="table-responsive">
            <table class="table table-sm table-striped sysmon-data-table" data-page-size="50" data-view="automation:flows">
                <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Wyzwalacz') ?></th><th><?= te('Włączona') ?></th><?php if ($admin): ?><th><?= te('Właściciel') ?></th><?php endif; ?><th><?= te('Ostatnie uruchomienie') ?></th><th><?= te('Zmieniona') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($flows as $f): $id = (int) $f['id']; ?>
                    <tr>
                        <td><a href="index.php?page=automation&amp;view=editor&amp;id=<?= $id ?>"><strong><?= e((string) $f['name']) ?></strong></a></td>
                        <td><?= $triggerText($f) ?></td>
                        <td>
                            <form method="post" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="toggle"><input type="hidden" name="id" value="<?= $id ?>">
                                <input type="hidden" name="enabled" value="<?= $f['enabled'] ? '' : '1' ?>">
                                <button class="btn btn-xs <?= $f['enabled'] ? 'btn-success' : 'btn-outline-secondary' ?>" title="<?= $f['enabled'] ? te('Wyłącz') : te('Włącz') ?>">
                                    <i class="fas <?= $f['enabled'] ? 'fa-toggle-on' : 'fa-toggle-off' ?> mr-1"></i><?= $f['enabled'] ? te('tak') : te('nie') ?></button>
                            </form>
                        </td>
                        <?php if ($admin): ?><td><?= e($f['owner_user_id'] ? (db_user_name((int) $f['owner_user_id']) ?? '#' . $f['owner_user_id']) : t('administratorzy')) ?></td><?php endif; ?>
                        <td><?= $statusBadge($f['last_status']) ?><?php if ($f['last_run_at']): ?> <span class="small text-muted"><?= e(substr((string) $f['last_run_at'], 0, 16)) ?></span><?php endif; ?></td>
                        <td data-order="<?= (int) strtotime((string) $f['updated_at']) ?>"><?= e(substr((string) $f['updated_at'], 0, 16)) ?></td>
                        <td class="text-right text-nowrap">
                            <a class="btn btn-xs btn-outline-primary" href="index.php?page=automation&amp;view=editor&amp;id=<?= $id ?>"><i class="fas fa-pen mr-1"></i><?= te('Edytuj') ?></a>
                            <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="id" value="<?= $id ?>">
                                <button class="btn btn-xs btn-outline-success" name="action" value="run" title="<?= te('Uruchom teraz (jak ręcznie)') ?>"><i class="fas fa-play mr-1"></i><?= te('Uruchom') ?></button>
                                <button class="btn btn-xs btn-outline-secondary" name="action" value="duplicate"><i class="fas fa-copy mr-1"></i><?= te('Kopiuj') ?></button></form>
                            <a class="btn btn-xs btn-outline-secondary" href="index.php?page=automation&amp;view=runs&amp;flow=<?= $id ?>"><i class="fas fa-history mr-1"></i><?= te('Historia') ?></a>
                            <form method="post" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć automatyzację? Jej historia uruchomień też zniknie.') ?>);">
                                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= $id ?>">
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
render_layout(t('Automatyzacja'), (string) ob_get_clean(), $activeTab === 'runs' ? 'automation_runs' : ($view === 'approvals' ? 'automation_approvals' : ($view === 'exclusions' ? 'automation_exclusions' : ($view === 'editor' && !empty($_GET['new']) ? 'automation_new' : 'automation'))));

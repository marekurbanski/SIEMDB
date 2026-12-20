<?php

// API i tokeny: kto może czytać / zapisywać dane przez API i wysyłać skany, dziennik użycia, opis adresów.
if (!user_is_admin_role()) {
    render_forbidden(t('API i tokeny'), t('tokenów API'), 'api');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['api_flash'] = ['danger', t('Sesja formularza wygasła – spróbuj ponownie.')];
        redirect('index.php?page=api');
    }
    try {
        if ($action === 'create') {
            [$newId, $newToken] = api_token_create(
                (string) ($_POST['name'] ?? ''),
                array_diff(array_map('strval', (array) ($_POST['scopes'] ?? [])), ['probe']),
                (string) ($_POST['source'] ?? ''),
                trim((string) ($_POST['expires_at'] ?? '')) ?: null,
                (string) ($_POST['notes'] ?? ''),
                (string) (current_user_record()['email'] ?? '')
            );
            // Jawny token pokazujemy raz, na następnej stronie - w bazie zostaje tylko jego skrót.
            $_SESSION['api_new_token'] = ['id' => $newId, 'token' => $newToken];
        } elseif ($action === 'revoke') {
            api_token_revoke((int) ($_POST['token_id'] ?? 0));
            $_SESSION['api_flash'] = ['success', t('Token odwołany – od tej chwili żądania z nim są odrzucane.')];
        } elseif ($action === 'agent_token') {
            setting_set('agent_require_token', !empty($_POST['required']) ? '1' : '0');
            $_SESSION['api_flash'] = !empty($_POST['required'])
                ? ['success', t('Agenty muszą wysyłać dane z ważnym tokenem.')]
                : ['warning', t('Wysyłka z agentów bez tokenu jest dozwolona – każdy, kto dosięgnie adresu agent.php, może dopisać dane. Włącz wymaganie z powrotem po przepięciu agentów.')];
        }
    } catch (InvalidArgumentException $e) {
        $_SESSION['api_flash'] = ['danger', td($e->getMessage())];
    }
    redirect('index.php?page=api');
}

$message = '';
if (!empty($_SESSION['api_flash'])) {
    [$flashType, $flashText] = $_SESSION['api_flash'];
    unset($_SESSION['api_flash']);
    $message = '<div class="alert alert-' . e($flashType) . '">' . e($flashText) . '</div>';
}
$newToken = $_SESSION['api_new_token'] ?? null;
unset($_SESSION['api_new_token']);

$pdo = db();
$tokens = $pdo->query('SELECT * FROM api_tokens ORDER BY revoked_at IS NOT NULL, created_at DESC')->fetchAll();
$log = $pdo->query('SELECT * FROM api_log ORDER BY id DESC LIMIT 300')->fetchAll();
$scopes = api_scopes();
$manualScopes = array_diff_key($scopes, ['probe' => 1]);     // token sondy powstaje razem z sondą w "Agenty skanujące"
$csrf = sysmon_csrf();
$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$base = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . rtrim(str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/index.php'))), '/');
$apiBase = $base . '/api.php/v1';
$tokenState = function (array $token): array {
    if ($token['revoked_at'] !== null) {
        return [t('odwołany'), 'secondary'];
    }
    if ($token['expires_at'] !== null && strtotime((string) $token['expires_at']) < time()) {
        return [t('wygasł'), 'warning'];
    }
    return [t('aktywny'), 'success'];
};

ob_start();
?>
<?= $message ?>
<?php if ($newToken): ?>
    <div class="alert alert-success">
        <h5><i class="fas fa-key mr-1"></i><?= te('Token utworzony – skopiuj go teraz') ?></h5>
        <p class="mb-2"><?= te('To jedyny moment, w którym widać cały token. W bazie zostaje tylko jego skrót, więc nie da się go później odczytać – w razie zgubienia odwołaj go i utwórz nowy.') ?></p>
        <pre class="code-box mb-0 api-new-token" id="api-new-token"><?= e($newToken['token']) ?></pre>
    </div>
<?php endif; ?>

<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Tokeny') ?></h3></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover text-nowrap sysmon-data-table" data-view="api-tokens" data-title="<?= te('Tokeny API') ?>" data-page-size="25">
            <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Stan') ?></th><th><?= te('Zakresy') ?></th><th><?= te('Początek tokenu') ?></th><th title="<?= te('Etykieta identyfikatorów zewnętrznych zapisywanych tym tokenem') ?>"><?= te('Źródło') ?></th><th><?= te('Utworzony') ?></th><th><?= te('Ważny do') ?></th><th><?= te('Ostatnie użycie') ?></th><th><?= te('Użyć') ?></th><th><?= te('Uwagi') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach ($tokens as $token): ?>
                <?php [$stateText, $stateClass] = $tokenState($token); ?>
                <tr data-id="<?= (int) $token['id'] ?>">
                    <td><strong><?= e($token['name']) ?></strong></td>
                    <td><span class="badge badge-<?= e($stateClass) ?> font-weight-normal"><?= e($stateText) ?></span></td>
                    <td><?php foreach (array_filter(explode(',', (string) $token['scopes'])) as $scope): ?><span class="badge badge-light border font-weight-normal mr-1" title="<?= e($scopes[$scope] ?? $scope) ?>"><?= e($scope) ?></span><?php endforeach; ?></td>
                    <td><code><?= e($token['token_prefix']) ?>…</code></td>
                    <td><?= e($token['source']) ?></td>
                    <td class="text-muted small"><?= e(substr((string) $token['created_at'], 0, 16)) ?><?= $token['created_by'] ? ' · ' . e($token['created_by']) : '' ?></td>
                    <td><?= $token['expires_at'] ? e(substr((string) $token['expires_at'], 0, 10)) : '<span class="text-muted">' . te('bez terminu') . '</span>' ?></td>
                    <td class="text-muted small"><?= $token['last_used_at'] ? e(substr((string) $token['last_used_at'], 0, 16)) . ' · ' . e((string) $token['last_used_ip']) : te('nigdy') ?></td>
                    <td><?= (int) $token['use_count'] ?></td>
                    <td class="text-muted small text-wrap"><?= e(td((string) $token['notes'])) ?></td>
                    <td class="text-right">
                        <?php if ($token['revoked_at'] === null): ?>
                            <form method="post" action="index.php?page=api" class="d-inline" onsubmit="return confirm(<?= tj('Odwołać token „{name}”? Korzystające z niego systemy i agenty przestaną być wpuszczane.', ['name' => $token['name']]) ?>)">
                                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                                <input type="hidden" name="action" value="revoke">
                                <input type="hidden" name="token_id" value="<?= (int) $token['id'] ?>">
                                <button class="btn btn-xs btn-danger"><i class="fas fa-ban mr-1"></i><?= te('Odwołaj') ?></button>
                            </form>
                        <?php else: ?>
                            <span class="text-muted small"><?= e(substr((string) $token['revoked_at'], 0, 16)) ?></span>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$tokens): ?><tr class="sysmon-note-row"><td colspan="11" class="text-muted"><?= te('Nie ma jeszcze żadnego tokenu – API i wysyłka z agentów są zamknięte dla wszystkich.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="row">
    <div class="col-lg-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Nowy token') ?></h3></div>
            <form method="post" action="index.php?page=api">
                <div class="card-body">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="create">
                    <div class="form-group">
                        <label for="api-name"><?= te('Nazwa (kto albo co będzie go używać)') ?></label>
                        <input class="form-control" id="api-name" name="name" maxlength="120" required placeholder="<?= te('np. Zespół NOC – synchronizacja, Sonda biuro Kraków') ?>">
                    </div>
                    <div class="form-group">
                        <label><?= te('Zakresy') ?></label>
                        <?php foreach ($manualScopes as $scope => $label): ?>
                            <div class="custom-control custom-checkbox">
                                <input type="checkbox" class="custom-control-input" id="api-scope-<?= e($scope) ?>" name="scopes[]" value="<?= e($scope) ?>">
                                <label class="custom-control-label" for="api-scope-<?= e($scope) ?>"><code><?= e($scope) ?></code> – <?= e($label) ?></label>
                            </div>
                        <?php endforeach; ?>
                        <small class="form-text text-muted"><?= th('Dawaj tylko to, co potrzebne: agentowi wystarczy <code>ingest</code>, systemowi tylko czytającemu – <code>read</code>. Token sondy powstaje razem z sondą w') ?> <?= te('„') ?><a href="index.php?page=agents#probes"><?= te('Agenty skanujące') ?></a><?= te('”') ?>.</small>
                    </div>
                    <div class="form-row">
                        <div class="col-md-6 form-group">
                            <label for="api-source"><?= te('Źródło (opcjonalnie)') ?></label>
                            <input class="form-control" id="api-source" name="source" maxlength="60" placeholder="<?= te('domyślnie z nazwy') ?>">
                            <small class="form-text text-muted"><?= te('Etykieta identyfikatorów zewnętrznych tego klienta (np.') ?> <code><?= te('noc') ?></code>).</small>
                        </div>
                        <div class="col-md-6 form-group">
                            <label for="api-expires"><?= te('Ważny do (opcjonalnie)') ?></label>
                            <input class="form-control" type="date" id="api-expires" name="expires_at">
                        </div>
                    </div>
                    <div class="form-group mb-0">
                        <label for="api-notes"><?= te('Uwagi (opcjonalnie)') ?></label>
                        <input class="form-control" id="api-notes" name="notes" maxlength="255">
                    </div>
                </div>
                <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-plus mr-1"></i><?= te('Utwórz token') ?></button></div>
            </form>
        </div>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Wysyłka z agentów (agent.php)') ?></h3></div>
            <form method="post" action="index.php?page=api">
                <div class="card-body">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="agent_token">
                    <div class="custom-control custom-switch">
                        <input type="checkbox" class="custom-control-input" id="api-agent-required" name="required" value="1" <?= api_agent_token_required() ? 'checked' : '' ?>>
                        <label class="custom-control-label" for="api-agent-required"><?= th('Wymagaj ważnego tokenu (zakres <code>ingest</code>) przy wysyłce z agentów') ?></label>
                    </div>
                    <p class="text-muted small mt-2 mb-0"><?= th('Agent wysyła token ze zmiennej <code>SYS_MON_TOKEN</code> – starszym agentom wystarczy podmienić jej wartość w cronie, bez wymiany skryptu. Skany uruchamiane z panelu przez SSH nie korzystają z tego adresu i tokenu nie potrzebują.') ?></p>
                </div>
                <div class="card-footer"><button class="btn btn-default"><?= te('Zapisz') ?></button></div>
            </form>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><?= te('Jak korzystać') ?></h3></div>
            <div class="card-body">
                <p><?= te('Adres bazowy:') ?> <code><?= e($apiBase) ?></code>. <?= th('Każde żądanie niesie nagłówek <code>Authorization: Bearer <token></code>; odpowiedzi są w JSON (<code>"ok": true</code> albo <code>"ok": false</code> z polami <code>error</code> i <code>message</code>).') ?></p>
                <table class="table table-sm api-doc-table">
                    <thead><tr><th><?= te('Żądanie') ?></th><th><?= te('Zakres') ?></th><th><?= te('Co robi') ?></th></tr></thead>
                    <tbody>
                    <tr><td><code>GET /ping</code></td><td><?= te('dowolny') ?></td><td><?= te('sprawdza token: nazwa, zakresy, termin') ?></td></tr>
                    <tr><td><code>GET /types</code></td><td><?= te('read') ?></td><td><?= te('lista typów elementów i ich pól (nazwy, typy, dozwolone wartości)') ?></td></tr>
                    <tr><td><code>GET /{typ}</code></td><td><?= te('read') ?></td><td><?= th('lista elementów; filtry: <code>pole=wartość</code>, <code>q</code>, <code>updated_since</code>, <code>external_id</code> (+ <code>source</code>), <code>limit</code>, <code>offset</code>') ?></td></tr>
                    <tr><td><code>GET /{typ}/{id}</code></td><td><?= te('read') ?></td><td><?= te('jeden element') ?></td></tr>
                    <tr><td><code>POST /{typ}</code></td><td><?= te('write') ?></td><td><?= th('tworzy element; z <code>external_id</code> albo <code>match</code> aktualizuje istniejący zamiast tworzyć duplikat') ?></td></tr>
                    <tr><td><code>PATCH /{typ}/{id}</code></td><td><?= te('write') ?></td><td><?= th('zmienia podane pola (<code>PUT</code> działa tak samo)') ?></td></tr>
                    <tr><td><code>GET /devices</code></td><td><?= te('read') ?></td><td><?= te('wszystkie urządzenia z systemem, wersją, firmware, sprzętem i osobą odpowiedzialną') ?></td></tr>
                    <tr><td><code>GET /software</code></td><td><?= te('read') ?></td><td><?= th('wykryte oprogramowanie; filtry: <code>product</code>, <code>version</code>, <code>category</code>, <code>entity_type</code>') ?></td></tr>
                    <tr><td><code>GET /version-changes</code></td><td><?= te('read') ?></td><td><?= th('zmiany wersji; filtr <code>since</code>') ?></td></tr>
                    <tr><td><code>POST /scans/host</code></td><td><?= te('ingest') ?></td><td><?= te('wynik skanu hosta w formacie agenta (XML albo JSON)') ?></td></tr>
                    </tbody>
                </table>
                <p class="mb-1"><strong><?= te('Przykłady') ?></strong></p>
<pre class="code-box"># <?= te('kto ma OpenSSL 3.0.x i do kogo to zgłosić') ?>

curl -H "Authorization: Bearer $TOKEN" "<?= e($apiBase) ?>/software?product=openssl&amp;version=3.0."

# <?= te('co się zmieniło od wczoraj (synchronizacja przyrostowa)') ?>

curl -H "Authorization: Bearer $TOKEN" "<?= e($apiBase) ?>/network_devices?updated_since=<?= e(date('Y-m-d', time() - 86400)) ?>"

# <?= te('dopisz albo zaktualizuj przełącznik znany w Twoim systemie jako 4711') ?>

curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"external_id": "4711", "match": ["name"], "name": "sw-biuro-01", "type": "switch", "vendor": "Cisco", "os_name": "Cisco IOS", "os_version": "15.2(7)E9"}' \
  "<?= e($apiBase) ?>/network_devices"

# <?= te('agent Linux wysyłający dane z crona') ?>

SYS_MON_URL="<?= e($base) ?>/agent.php" SYS_MON_TOKEN="$TOKEN" sh sysmon-agent.sh</pre>
                <ul class="text-muted small pl-3 mb-0">
                    <li><?= th('<code>external_id</code> jest zapisywany razem ze źródłem tokenu, więc dwa zespoły mogą używać tych samych numerów bez kolizji. Każdy element zwraca swoje identyfikatory w polu <code>external_ids</code>.') ?></li>
                    <li><?= th('<code>match</code> (np. <code>["name"]</code> albo <code>["management_ip"]</code>) wskazuje pola, po których szukać elementu już istniejącego w ewidencji, np. utworzonego przez skan.') ?></li>
                    <li><?= te('Pola uzupełniane przez skany (system, wersja, zużycie) zostaną nadpisane przy następnym skanie urządzenia.') ?></li>
                    <li><?= te('Hasła, klucze i konta nie są dostępne przez API. Usuwanie elementów odbywa się tylko w panelu.') ?></li>
                </ul>
            </div>
        </div>
    </div>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Dziennik użycia (ostatnie') ?> <?= count($log) ?>)</h3><div class="card-tools text-muted small"><?= te('wpisy starsze niż 90 dni są usuwane') ?></div></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-sm table-hover text-nowrap sysmon-data-table" data-view="api-log" data-title="<?= te('Dziennik API') ?>" data-page-size="25">
            <thead><tr><th><?= te('Kiedy') ?></th><th><?= te('Token') ?></th><th><?= te('Żądanie') ?></th><th><?= te('Wynik') ?></th><th><?= te('Adres') ?></th><th><?= te('Opis') ?></th></tr></thead>
            <tbody>
            <?php foreach ($log as $row): ?>
                <tr>
                    <td class="text-muted"><?= e(substr((string) $row['created_at'], 0, 19)) ?></td>
                    <td><?= $row['token_name'] !== null ? e($row['token_name']) : '<span class="text-muted">' . te('brak / nieprawidłowy') . '</span>' ?></td>
                    <td><code><?= e($row['method'] . ' ' . $row['path']) ?></code></td>
                    <td><span class="badge badge-<?= (int) $row['status'] < 300 ? 'success' : ((int) $row['status'] < 500 ? 'warning' : 'danger') ?> font-weight-normal"><?= (int) $row['status'] ?></span></td>
                    <td class="text-muted"><?= e((string) $row['ip']) ?></td>
                    <td class="text-muted small text-wrap"><?= e(td((string) $row['summary'])) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$log): ?><tr class="sysmon-note-row"><td colspan="6" class="text-muted"><?= te('Brak żądań.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout(t('API i tokeny'), (string) ob_get_clean(), 'api');

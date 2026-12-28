<?php

/** Ustawienia SIEM: połączenie z OpenSearch, detekcja, zadania i powiadomienia z incydentów. Tylko administrator. */

if (!user_is_admin_role()) {
    render_forbidden(t('SIEM'), t('ustawień aplikacji'), 'siem');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=siem', function (string $action): array {
        if ($action === 'host_tools') {
            $type = (string) ($_POST['entity_type'] ?? '');
            $id = (int) ($_POST['entity_id'] ?? 0);
            $host = siem_agent_host($type, $id);
            if (!$host) {
                throw new RuntimeException(t('To urządzenie nie ma agenta.'));
            }
            $apply = (string) ($_POST['apply'] ?? '');
            $count = siem_tools_save((int) $host['id'], array_map('strval', (array) ($_POST['tools'] ?? [])), isset(SIEM_TOOLS[$apply]) ? $apply : null);
            if ($count && siem_tools_request_scan($host)) {
                return [t('Zapisano. Zleciłem skan SSH tego hosta - przy nim agent wprowadzi zmiany (instalacja idzie w tle, wynik pokaże następny skan).'), entity_url($type, $id, 'tab-security')];
            }
            return [$count ? t('Zapisano. Agent wprowadzi zmiany przy najbliższym połączeniu (do 5 minut).') : t('Nic się nie zmieniło.'), entity_url($type, $id, 'tab-security')];
        }
        if ($action === 'save') {
            $url = rtrim(trim((string) ($_POST['url'] ?? '')), '/');
            $user = trim((string) ($_POST['user'] ?? ''));
            $password = (string) ($_POST['password'] ?? '');
            $ca = trim((string) ($_POST['ca'] ?? ''));
            if ($url !== '' && !preg_match('~^https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9._\-]+)(:\d{1,5})?$~', $url)) {
                throw new RuntimeException(t('Adres OpenSearch: np. https://192.168.0.10:9200, bez ścieżki.'));
            }
            if ($ca !== '' && !openssl_x509_read($ca)) {
                throw new RuntimeException(t('To nie jest certyfikat w formacie PEM.'));
            }
            // Zmiana adresu albo loginu bez podania hasła wysłałaby stare hasło pod nowy adres.
            $changed = $url !== (string) setting_get('siem_url', '') || $user !== (string) setting_get('siem_user', 'siemdb_portal');
            if ($password !== '') {
                setting_set('siem_password_enc', scan_encrypt($password));
            } elseif ($changed) {
                setting_set('siem_password_enc', null);
            }
            foreach (['siem_url' => $url ?: null, 'siem_user' => $user ?: null, 'siem_ca' => $ca ?: null, 'siem_verify' => !empty($_POST['verify']) ? '1' : '0'] as $name => $value) {
                setting_set($name, $value);
            }
            log_event('settings', 'siem_save', 'Zmieniono połączenie z OpenSearch');
            return [t('Zapisano.') . ($changed && $password === '' && $url !== '' ? ' ' . t('Adres albo login się zmienił, więc wpisz hasło ponownie.') : '')];
        }
        if ($action === 'test') {
            $info = siem_request('GET', '');
            siem_request('POST', '_plugins/_security_analytics/detectors/_search', ['size' => 1, 'query' => ['match_all' => (object) []]]);
            return [t('Połączenie działa: OpenSearch {version}, Security Analytics dostępne.', ['version' => (string) ($info['version']['number'] ?? '?')])];
        }
        if ($action === 'detection') {
            $level = (string) ($_POST['min_level'] ?? '');
            $days = (int) ($_POST['retention'] ?? 30);
            if (!isset(SIEM_LEVELS[$level]) || $days < 1 || $days > 3650) {
                throw new RuntimeException(t('Podaj liczbę dni od 1 do 3650.'));
            }
            setting_set('siem_min_level', $level);
            setting_set('siem_retention_days', (string) $days);
            $rules = siem_setup_detection();
            log_event('settings', 'siem_detection', 'Uruchomiono detekcję w OpenSearch');
            return [t('Detekcja działa. Aktywnych reguł: {count}.', ['count' => array_sum($rules)])];
        }
        if ($action === 'reactions') {
            $taskLevel = (string) ($_POST['task_level'] ?? '');
            $project = (int) ($_POST['task_project'] ?? 0);
            $notifications = array_values(array_unique(array_filter(array_map('intval', (array) ($_POST['notifications'] ?? [])))));
            $notifyLevel = (string) ($_POST['notify_level'] ?? 'high');
            if ($taskLevel !== '' && (!isset(SIEM_LEVELS[$taskLevel]) || $project <= 0)) {
                throw new RuntimeException(t('Wybierz projekt, w którym mają powstawać zadania.'));
            }
            foreach ($notifications as $notification) {
                if (!isset(notifications_all(true)[$notification])) {
                    throw new RuntimeException(t('Wybrane powiadomienie nie istnieje.'));
                }
            }
            setting_set('siem_task_level', $taskLevel ?: null);
            setting_set('siem_task_project', $project > 0 ? (string) $project : null);
            setting_set('siem_notification', $notifications ? implode(',', $notifications) : null);
            setting_set('siem_notify_level', isset(SIEM_LEVELS[$notifyLevel]) ? $notifyLevel : 'high');
            $packagesLevel = (string) ($_POST['packages_level'] ?? 'low');
            setting_set('packages_incident_level', isset(SIEM_LEVELS[$packagesLevel]) ? $packagesLevel : 'none');
            foreach (['web_exploit_hits' => 1, 'web_probe_hits' => 5, 'web_login_hits' => 20, 'web_notfound_hits' => 30, 'web_minutes' => 10] as $field => $default) {
                setting_set('siem_' . $field, (string) max(1, min(1000, (int) ($_POST[$field] ?? $default))));
            }
            // Starsze incydenty nie mają nagle wyjść hurtem po wybraniu powiadomienia.
            db()->exec('UPDATE siem_incidents SET notified_at = NOW() WHERE notified_at IS NULL');
            return [t('Zapisano.')];
        }
        if ($action === 'scanners') {
            $bad = [];
            $keep = [];
            foreach (preg_split('/\R/', (string) ($_POST['scanner_ips'] ?? '')) as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $first = (string) preg_split('/\s+/', $line, 2)[0];
                siem_scanner_valid($first) ? $keep[] = mb_substr($line, 0, 200) : $bad[] = $first;
            }
            if ($bad) {
                throw new RuntimeException(t('To nie są adresy IP ani sieci CIDR: {list}', ['list' => implode(', ', array_slice($bad, 0, 5))]));
            }
            setting_set('siem_scanner_ips', $keep ? implode("\n", array_slice($keep, 0, 100)) : null);
            if (!empty($_POST['forget_learned'])) {
                setting_set('siem_scanner_learned', null);
            }
            log_event('settings', 'siem_scanners', 'Zaufane adresy logowań portalu: ' . count($keep));
            return [t('Zapisano.')];
        }
        if ($action === 'devices') {
            $host = trim((string) ($_POST['device_syslog'] ?? ''));
            if ($host !== '' && !scan_valid_host($host)) {
                throw new RuntimeException(t('Nieprawidłowy adres IP / hostname.'));
            }
            $port = filter_var($_POST['device_syslog_port'] ?? 514, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]);
            if ($port === false) {
                throw new RuntimeException(t('Nieprawidłowy port.'));
            }
            $agents = array_map(fn ($v) => trim((string) $v), (array) ($_POST['agent_host'] ?? []));
            foreach ($agents as $agentHost) {
                if ($agentHost !== '' && !scan_valid_host($agentHost)) {
                    throw new RuntimeException(t('Nieprawidłowy adres IP / hostname.'));
                }
            }
            setting_set('siem_device_syslog', $host ?: null);
            setting_set('siem_device_syslog_port', $port === 514 ? null : (string) $port);
            $save = db()->prepare('UPDATE relay_agents SET syslog_host = ? WHERE agent_id = ?');
            foreach ($agents as $agentId => $agentHost) {
                $save->execute([$agentHost ?: null, (string) $agentId]);
            }
            log_event('settings', 'siem_devices', 'Zmieniono adresy odbioru logów');
            return [t('Zapisano.')];
        }
        if ($action === 'sync') {
            return [t('Pobrano nowych wykryć: {count}.', ['count' => siem_sync()])];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$cfg = siem_config();
$hidden = '<input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '">';
$projects = db()->query('SELECT id, name FROM projects ORDER BY name')->fetchAll();
$error = (string) setting_get('siem_sync_error', '');
$syslog = logs_syslog_config();
$levels = function (string $selected, ?string $empty = null): string {
    $html = $empty !== null ? '<option value="">' . e($empty) . '</option>' : '';
    foreach (array_keys(SIEM_LEVELS) as $level) {
        $html .= '<option value="' . $level . '"' . ($level === $selected ? ' selected' : '') . '>' . e(siem_level_label($level)) . '</option>';
    }
    return $html;
};
$detection = (string) setting_get('siem_detection_at', '');
ob_start();
?>
<?= flash_render() ?>
<?php if ($error !== ''): ?><div class="alert alert-danger"><i class="fas fa-exclamation-circle mr-1"></i><?= te('Ostatnie pobieranie wykryć nie powiodło się') ?>: <?= e(td($error)) ?></div><?php endif; ?>
<div class="card"><div class="card-body">
    <p class="mb-2"><?= te('Droga zdarzeń: agent na hoście → portal → rsyslog → Logstash → OpenSearch (Security Analytics) → incydenty w portalu.') ?></p>
    <ul class="list-unstyled mb-0">
        <li><?= $syslog ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary') ?> <?= te('Portal wysyła zdarzenia do rsysloga') ?><?= $syslog ? ' (' . e($syslog['host'] . ':' . $syslog['port'] . ' ' . strtoupper($syslog['proto'])) . ')' : '' ?> · <a href="index.php?page=settings"><?= te('Ustawienia') ?></a><?= $syslog && $syslog['proto'] === 'udp' ? ' <span class="text-warning">' . te('Wybierz TCP: po UDP zdarzenia mogą ginąć.') . '</span>' : '' ?></li>
        <li><?= siem_configured() ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary') ?> <?= te('Połączenie z OpenSearch jest ustawione') ?></li>
        <li><?= $detection !== '' ? badge(t('tak'), 'success') : badge(t('nie'), 'secondary') ?> <?= te('Detekcja jest uruchomiona') ?><?= $detection !== '' ? ' (' . e($detection) . ')' : '' ?></li>
    </ul>
</div></div>
<div class="card" id="endpoints">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-network-wired mr-1"></i><?= te('Dokąd wysyłać logi') ?></h3></div>
    <form method="post" action="index.php?page=siem#endpoints">
        <?= $hidden ?><input type="hidden" name="action" value="devices">
        <div class="card-body">
            <p class="text-muted"><?= te('Urządzenie widoczne z portalu wysyła logi na adres portalu. Urządzenie za agentem relay wysyła do agenta, a ten oddaje je portalowi tunelem. Gotowe polecenia są w zakładce „Bezpieczeństwo” każdego urządzenia sieciowego.') ?> <a href="index.php?page=netsec"><?= te('Bezpieczeństwo sieci') ?></a></p>
            <div class="table-responsive"><table class="table table-sm mb-2">
                <thead><tr><th><?= te('Odbiera') ?></th><th><?= te('Adres w sieci urządzeń') ?></th><th><?= te('Port') ?></th><th><?= te('Protokół') ?></th><th><?= te('Linux (rsyslog)') ?></th><th><?= te('Stan') ?></th></tr></thead>
                <tbody>
                <?php foreach (syslog_endpoints() as $ep): $isPortal = $ep['agent'] === null; ?>
                    <tr>
                        <td class="text-nowrap"><strong><?= $isPortal ? te('Portal') : te('Agent') . ' ' . e(relay_agent_label((string) $ep['agent'])) ?></strong></td>
                        <td style="min-width: 170px"><input class="form-control form-control-sm" name="<?= $isPortal ? 'device_syslog' : 'agent_host[' . e($ep['agent']) . ']' ?>" value="<?= e($isPortal ? (string) setting_get('siem_device_syslog', '') : $ep['manual']) ?>" placeholder="<?= e($ep['host'] !== '' ? $ep['host'] : t('wpisz adres IP')) ?>" aria-label="<?= te('Adres w sieci urządzeń') ?>"></td>
                        <td style="width: 100px"><?php if ($isPortal): ?><input class="form-control form-control-sm" type="number" min="1" max="65535" name="device_syslog_port" value="<?= $ep['port'] ?>" aria-label="<?= te('Port') ?>"><?php else: ?><?= $ep['port'] ?><?php endif; ?></td>
                        <td class="text-nowrap">UDP / TCP</td>
                        <td><?php if ($ep['host'] !== ''): ?><code class="js-copy" title="<?= te('Kliknij, aby skopiować') ?>">*.* @@<?= e($ep['host'] . ':' . $ep['port']) ?></code><?php else: ?>–<?php endif; ?></td>
                        <td><?= $ep['ready'] ? ($ep['host'] !== '' ? badge(t('gotowe'), 'success') : badge(t('brak adresu'), 'warning')) : badge(t('nie odbiera'), 'secondary') ?><?= $ep['note'] !== '' ? ' <small class="text-muted">' . e($ep['note']) . '</small>' : '' ?><?= $ep['last'] ? ' <small class="text-muted">' . te('ostatni') . ': ' . e(date('Y-m-d H:i', $ep['last'])) . '</small>' : '' ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table></div>
            <p class="small text-muted mb-0"><?= te('Puste pole = adres, który portal zna sam (widać go na szaro). Wpis dla Linuksa dodaj do pliku w /etc/rsyslog.d/ i uruchom rsyslog ponownie.') ?></p>
        </div>
        <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
    </form>
</div>
<div class="row">
    <div class="col-xl-6"><div class="card">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-database mr-1"></i><?= te('Połączenie z OpenSearch') ?></h3></div>
        <form method="post" action="index.php?page=siem" autocomplete="off">
            <?= $hidden ?><input type="hidden" name="action" value="save">
            <div class="card-body">
                <div class="form-group"><label for="o-url"><?= te('Adres') ?></label><input class="form-control" id="o-url" name="url" value="<?= e($cfg['url']) ?>" placeholder="https://192.168.0.10:9200"></div>
                <div class="form-row">
                    <div class="form-group col-md-6"><label for="o-user"><?= te('Login') ?></label><input class="form-control" id="o-user" name="user" value="<?= e($cfg['user']) ?>" autocomplete="off"></div>
                    <div class="form-group col-md-6"><label for="o-pass"><?= te('Hasło') ?></label><input class="form-control" type="password" id="o-pass" name="password" autocomplete="new-password" placeholder="<?= siem_configured() ? te('zapisane – wpisz, żeby zmienić') : '' ?>"></div>
                </div>
                <div class="form-group"><label for="o-ca"><?= te('Certyfikat urzędu (CA) w formacie PEM') ?></label><textarea class="form-control text-monospace" id="o-ca" name="ca" rows="4" placeholder="-----BEGIN CERTIFICATE-----"><?= e($cfg['ca']) ?></textarea></div>
                <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="o-verify" name="verify" value="1"<?= $cfg['verify'] ? ' checked' : '' ?>><label class="custom-control-label" for="o-verify"><?= te('Sprawdzaj certyfikat serwera') ?></label></div>
            </div>
            <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
        </form>
        <form method="post" action="index.php?page=siem" class="card-footer border-top"><?= $hidden ?>
            <button class="btn btn-sm btn-default" name="action" value="test"<?= siem_configured() ? '' : ' disabled' ?>><i class="fas fa-plug mr-1"></i><?= te('Sprawdź połączenie') ?></button>
            <button class="btn btn-sm btn-default" name="action" value="sync"<?= $detection !== '' ? '' : ' disabled' ?>><i class="fas fa-sync mr-1"></i><?= te('Pobierz wykrycia teraz') ?></button>
            <small class="text-muted ml-2"><?= te('Ostatnie pobranie') ?>: <?= e((string) setting_get('siem_sync_at', '–')) ?></small>
        </form>
    </div></div>
    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-search mr-1"></i><?= te('Detekcja') ?></h3></div>
            <form method="post" action="index.php?page=siem">
                <?= $hidden ?><input type="hidden" name="action" value="detection">
                <div class="card-body">
                    <p class="text-muted"><?= te('Portal zakłada w OpenSearch indeksy, reguły i detektory. Po zmianie poziomu lub liczby dni uruchom detekcję ponownie.') ?></p>
                    <div class="form-row">
                        <div class="form-group col-md-6"><label for="d-level"><?= te('Reguły od poziomu') ?></label><select class="form-control" id="d-level" name="min_level"><?= $levels((string) setting_get('siem_min_level', 'medium')) ?></select></div>
                        <div class="form-group col-md-6"><label for="d-days"><?= te('Ile dni trzymać logi w OpenSearch') ?></label><input class="form-control" type="number" id="d-days" name="retention" min="1" max="3650" value="<?= setting_int('siem_retention_days', 30) ?>"></div>
                    </div>
                </div>
                <div class="card-footer"><button class="btn btn-primary"<?= siem_configured() ? '' : ' disabled' ?>><i class="fas fa-play mr-1"></i><?= $detection !== '' ? te('Uruchom ponownie') : te('Uruchom detekcję') ?></button></div>
            </form>
        </div>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-bolt mr-1"></i><?= te('Reakcja na incydent') ?></h3></div>
            <form method="post" action="index.php?page=siem">
                <?= $hidden ?><input type="hidden" name="action" value="reactions">
                <div class="card-body">
                    <div class="form-row">
                        <div class="form-group col-md-6"><label for="r-task"><?= te('Utwórz zadanie od poziomu') ?></label><select class="form-control" id="r-task" name="task_level"><?= $levels((string) setting_get('siem_task_level', ''), t('nie twórz')) ?></select></div>
                        <div class="form-group col-md-6"><label for="r-project"><?= te('W projekcie') ?></label><select class="form-control" id="r-project" name="task_project"><option value=""><?= te('wybierz') ?></option><?php foreach ($projects as $p): ?><option value="<?= (int) $p['id'] ?>"<?= (int) $p['id'] === setting_int('siem_task_project', 0) ? ' selected' : '' ?>><?= e($p['name']) ?></option><?php endforeach; ?></select></div>
                    </div>
                    <p class="text-muted"><?= te('Zadanie ma przypisane urządzenie, ale nie ma przypisanej osoby.') ?></p>
                    <div class="form-row">
                        <div class="form-group col-md-6"><label><?= te('Wyślij powiadomienia') ?></label>
                            <?php $chosen = siem_notifications(); ?>
                            <?php foreach (notifications_all() as $n): ?>
                                <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="r-notify-<?= (int) $n['id'] ?>" name="notifications[]" value="<?= (int) $n['id'] ?>"<?= isset($chosen[(int) $n['id']]) ? ' checked' : '' ?>>
                                    <label class="custom-control-label" for="r-notify-<?= (int) $n['id'] ?>"><?= e($n['name']) ?> <small class="text-muted">(<?= e(strtoupper((string) $n['channel'])) ?><?= $n['active'] ? '' : ', ' . te('wyłączone') ?>)</small></label></div>
                            <?php endforeach; ?>
                            <?php if (!notifications_all()): ?><div class="text-muted"><?= te('Brak powiadomień.') ?></div><?php endif; ?>
                            <small class="form-text text-muted"><?= te('Każdy nowy incydent od wybranego poziomu wychodzi przez wszystkie zaznaczone (np. e-mail i SMS). Tych samych powiadomień może użyć blok „E-mail / SMS” w automatyzacjach. Odbiorców i treść ustawia się w Ustawienia → Powiadomienia.') ?></small></div>
                        <div class="form-group col-md-6"><label for="r-nlevel"><?= te('Od poziomu') ?></label><select class="form-control" id="r-nlevel" name="notify_level"><?= $levels((string) setting_get('siem_notify_level', 'high')) ?></select></div>
                    </div>
                    <div class="form-row">
                        <div class="form-group col-md-6 mb-0"><label for="r-packages"><?= te('Zmiana zainstalowanych pakietów na hoście') ?></label><select class="form-control" id="r-packages" name="packages_level"><?= str_replace('value=""', 'value="none"', $levels(packages_incident_level() !== '' ? packages_incident_level() : 'none', t('nie zgłaszaj'))) ?></select>
                            <small class="form-text text-muted"><?= te('Agent porównuje listę pakietów z poprzednią (suma kontrolna). Zmiana – dodane, usunięte albo nowe wersje – zgłasza incydent z tym poziomem; jeden otwarty incydent na host zbiera kolejne zmiany.') ?></small></div>
                    </div>
                    <h5 class="mt-3"><?= te('Ataki na serwery WWW (access.log)') ?></h5>
                    <div class="form-row">
                        <div class="form-group col-md-4"><label for="r-exploit"><?= te('Żądania z ładunkiem ataku z jednego adresu') ?></label><input class="form-control" type="number" id="r-exploit" name="web_exploit_hits" min="1" max="1000" value="<?= setting_int('siem_web_exploit_hits', 1) ?>"></div>
                        <div class="form-group col-md-4"><label for="r-probe"><?= te('Podejrzane żądania z jednego adresu') ?></label><input class="form-control" type="number" id="r-probe" name="web_probe_hits" min="1" max="1000" value="<?= setting_int('siem_web_probe_hits', 5) ?>"></div>
                        <div class="form-group col-md-4"><label for="r-login"><?= te('Próby logowania z jednego adresu') ?></label><input class="form-control" type="number" id="r-login" name="web_login_hits" min="1" max="1000" value="<?= setting_int('siem_web_login_hits', 20) ?>"></div>
                    </div>
                    <div class="form-row">
                        <div class="form-group col-md-4 mb-0"><label for="r-notfound"><?= te('Błędy 404 / 403 z jednego adresu') ?></label><input class="form-control" type="number" id="r-notfound" name="web_notfound_hits" min="1" max="1000" value="<?= setting_int('siem_web_notfound_hits', 30) ?>"></div>
                        <div class="form-group col-md-4 mb-0"><label for="r-window"><?= te('W ciągu ilu minut') ?></label><input class="form-control" type="number" id="r-window" name="web_minutes" min="1" max="1000" value="<?= setting_int('siem_web_minutes', 10) ?>"></div>
                    </div>
                    <small class="form-text text-muted"><?= te('Od tylu żądań powstaje incydent dla adresu atakującego. Ładunek ataku to SQL injection, XSS, wyjście z katalogu, wykonanie poleceń. Pobranie wrażliwego pliku (.env, .git, .inc, kopie, klucze) i seria 60 różnych adresów w minutę zgłaszane są od razu.') ?></small>
                </div>
                <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
            </form>
        </div>
        <div class="card" id="scanners">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-user-shield mr-1"></i><?= te('Logowania samego portalu') ?></h3></div>
            <form method="post" action="index.php?page=siem#scanners">
                <?= $hidden ?><input type="hidden" name="action" value="scanners">
                <div class="card-body">
                    <p class="text-muted"><?= te('Udane logowanie z tych adresów użytkownikiem, którym portal albo agent skanuje dane urządzenie, to zwykły skan: nie zakłada incydentu, a AI nie zgłasza go jako zagrożenia. Nieudane logowania i logowania innymi użytkownikami są zgłaszane dalej.') ?></p>
                    <div class="form-group"><label for="s-ips"><?= te('Adresy portalu i agentów') ?></label>
                        <textarea class="form-control text-monospace" id="s-ips" name="scanner_ips" rows="3" placeholder="203.0.113.10 portal&#10;198.51.100.0/28 agenci"><?= e((string) setting_get('siem_scanner_ips', '')) ?></textarea>
                        <small class="form-text text-muted"><?= te('Jeden adres IP albo sieć CIDR w wierszu, po spacji opcjonalny opis.') ?></small></div>
                    <?php $learned = siem_scanner_learned(); ?>
                    <div class="small"><strong><?= te('Poznane same') ?>:</strong>
                        <?php if (!$learned): ?><span class="text-muted"><?= te('jeszcze żadne – portal uczy się adresu z udanego logowania użytkownikiem skanu w trakcie skanu portalu na to urządzenie.') ?></span>
                        <?php else: ?><ul class="mb-1 pl-3"><?php foreach ($learned as $lip => $info): ?><li><code><?= e((string) $lip) ?></code> – <?= e(t('logowanie {user} na {host}, ostatnio {time}', ['user' => (string) ($info['user'] ?? ''), 'host' => (string) ($info['host'] ?? ''), 'time' => (string) ($info['at'] ?? '')])) ?></li><?php endforeach; ?></ul>
                        <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="s-forget" name="forget_learned" value="1"><label class="custom-control-label" for="s-forget"><?= te('Zapomnij poznane adresy') ?></label></div><?php endif; ?>
                    </div>
                </div>
                <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
            </form>
        </div>
    </div>
</div>
<?php
render_layout(t('SIEM'), (string) ob_get_clean(), 'siem');

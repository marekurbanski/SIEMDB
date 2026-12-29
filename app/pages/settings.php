<?php

// Ustawienia: jak długo przechowywać historię (domyślnie oraz wyjątki dla projektów i tagów), zajętość bazy.
if (!user_is_admin_role()) {
    render_forbidden(t('Ustawienia'), t('ustawień aplikacji'), 'settings');
    return;
}

$kinds = retention_kinds();
$daysInput = function (mixed $raw, bool $allowEmpty): int|null|false {
    $raw = trim((string) $raw);
    if ($raw === '') {
        return $allowEmpty ? null : false;
    }
    return ctype_digit($raw) && (int) $raw <= 36500 ? (int) $raw : false;
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $_SESSION['settings_error'] = t('Sesja formularza wygasła – spróbuj ponownie.');
        redirect('index.php?page=settings');
    }
    try {
        if ($action === 'save_defaults') {
            $values = [];
            foreach ($kinds as $kind => $def) {
                $days = $daysInput($_POST['days'][$kind] ?? '', false);
                if ($days === false) {
                    throw new RuntimeException($def['label'] . ': ' . t('podaj liczbę dni (0 = bez limitu).'));
                }
                $values[$def['setting']] = $days;
            }
            $thin = $daysInput($_POST['metrics_thin_after_days'] ?? '0', false);
            $keep = (int) ($_POST['scan_runs_keep'] ?? 20);
            if ($thin === false || $keep < 5 || $keep > 1000) {
                throw new RuntimeException(t('Przerzedzanie: liczba dni (0 = wyłączone); przebiegi skanów: od 5 do 1000.'));
            }
            foreach ($values as $name => $days) {
                setting_set($name, (string) $days);
            }
            if ($thin !== setting_int('metrics_thin_after_days', 0)) {
                setting_set('metrics_thinned_until', null);     // zmiana progu: policz od nowa
            }
            setting_set('metrics_thin_after_days', (string) $thin);
            setting_set('scan_runs_keep', (string) $keep);
            $_SESSION['settings_notice'] = t('Zapisano ustawienia. Zaczną działać przy najbliższym porządkowaniu (raz na dobę albo przyciskiem „Uporządkuj teraz”).');
        } elseif ($action === 'save_logs') {
            $host = trim((string) ($_POST['syslog_host'] ?? ''));
            $port = (int) ($_POST['syslog_port'] ?? 514);
            $proto = ($_POST['syslog_proto'] ?? 'udp') === 'tcp' ? 'tcp' : 'udp';
            $logDays = $daysInput($_POST['log_retention_days'] ?? '', false);
            if ($host !== '' && !preg_match('/^[A-Za-z0-9._-]+$/', $host)) {
                throw new RuntimeException(t('Serwer syslog: sam adres lub nazwa hosta, bez schematu i portu.'));
            }
            if ($port < 1 || $port > 65535) {
                throw new RuntimeException('Port syslog: liczba 1-65535.');
            }
            if ($logDays === false) {
                throw new RuntimeException(t('Archiwum logów: liczba dni (0 = bez limitu).'));
            }
            setting_set('syslog_host', $host === '' ? null : $host);
            setting_set('syslog_port', (string) $port);
            setting_set('syslog_proto', $proto);
            setting_set('log_retention_days', (string) $logDays);
            setting_set('weblog_forward', !empty($_POST['weblog_forward']) ? '1' : '0');
            log_event('settings', 'logs_save', 'Zmieniono ustawienia logów: syslog ' . ($host === '' ? 'wyłączony' : $proto . '://' . $host . ':' . $port) . ', archiwum ' . $logDays . ' dni');
            $_SESSION['settings_notice'] = t('Zapisano ustawienia logów.');
        } elseif ($action === 'save_passwords') {
            $min = (int) ($_POST['password_min_length'] ?? 12);
            if ($min < 8 || $min > 64) {
                throw new RuntimeException(t('Najmniejsza długość hasła: od 8 do 64 znaków.'));
            }
            setting_set('password_min_length', (string) $min);
            foreach (['upper', 'lower', 'digit', 'special'] as $rule) {
                setting_set('password_' . $rule, !empty($_POST['password_' . $rule]) ? '1' : '0');
            }
            log_event('settings', 'passwords_save', 'Zmieniono wymagania dla haseł', 'warning');
            $_SESSION['settings_notice'] = t('Zapisano wymagania dla haseł. Obowiązują przy każdym nowym haśle; obecne hasła działają dalej.');
        } elseif ($action === 'rule_save') {
            [$scopeType, $scopeId] = array_pad(explode(':', (string) ($_POST['scope'] ?? ''), 2), 2, '0');
            $scopeId = (int) $scopeId;
            if (!in_array($scopeType, ['project', 'tag'], true) || retention_scope_label($scopeType, $scopeId) === null) {
                throw new RuntimeException(t('Wybierz projekt albo tag.'));
            }
            $metrics = $daysInput($_POST['metrics_days'] ?? '', true);
            $availability = $daysInput($_POST['availability_days'] ?? '', true);
            if ($metrics === false || $availability === false) {
                throw new RuntimeException(t('Okres podaj w dniach (0 = bez limitu, puste = jak domyślnie).'));
            }
            if ($metrics === null && $availability === null) {
                throw new RuntimeException(t('Podaj okres przynajmniej dla jednego rodzaju historii.'));
            }
            db()->prepare('INSERT INTO retention_rules (scope_type, scope_id, metrics_days, availability_days, note) VALUES (?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE metrics_days = VALUES(metrics_days), availability_days = VALUES(availability_days), note = VALUES(note)')
                ->execute([$scopeType, $scopeId, $metrics, $availability, mb_substr(trim((string) ($_POST['note'] ?? '')), 0, 255) ?: null]);
            $_SESSION['settings_notice'] = t('Zapisano wyjątek dla') . ': ' . retention_scope_label($scopeType, $scopeId) . '.';
        } elseif ($action === 'rule_delete') {
            db()->prepare('DELETE FROM retention_rules WHERE id = ?')->execute([(int) ($_POST['rule_id'] ?? 0)]);
            $_SESSION['settings_notice'] = t('Usunięto wyjątek – elementy wracają do wartości domyślnych.');
        } elseif ($action === 'orphans_check' || $action === 'orphans_clean') {
            $done = cleanup_orphans(db(), $action === 'orphans_check');
            $_SESSION['settings_notice'] = ($action === 'orphans_check' ? t('Sprawdzenie (nic nie usunięto)') . ': ' : t('Usunięto osierocone wpisy') . ': ') . cleanup_orphans_text($done) . '.';
        } elseif ($action === 'save_scan_parallel') {
            $workers = (int) ($_POST['scan_parallel_workers'] ?? 4);
            $minInterval = (int) ($_POST['scan_min_interval_minutes'] ?? 10);
            if ($workers < 1 || $workers > SCAN_PARALLEL_MAX) {
                throw new RuntimeException(t('Skanów naraz: od 1 do {n}.', ['n' => SCAN_PARALLEL_MAX]));
            }
            if ($minInterval < 0 || $minInterval > SCAN_MIN_INTERVAL_MAX) {
                throw new RuntimeException(t('Minimalny odstęp między skanami: od 0 do {n} minut.', ['n' => SCAN_MIN_INTERVAL_MAX]));
            }
            $limits = [];
            foreach ([['scan_full_interval_minutes', 5, 1440], ['relay_scan_workers', 1, RELAY_WORKERS_MAX], ['relay_scan_interval_minutes', 5, 1440],
                      ['sweep_workers', 1, SWEEP_WORKERS_MAX], ['health_interval_minutes', 0, HEALTH_INTERVAL_MAX], ['relay_health_interval_minutes', 0, HEALTH_INTERVAL_MAX], ['sweep_interval_minutes', 0, INTERVAL_MAX_MINUTES], ['agent_report_interval_minutes', 0, INTERVAL_MAX_MINUTES]] as [$key, $min, $max]) {
                $v = (int) ($_POST[$key] ?? $min);
                if ($v < $min || $v > $max) {
                    throw new RuntimeException(t('Wartość poza zakresem {a}–{b}.', ['a' => $min, 'b' => $max]));
                }
                $limits[$key] = $v;
            }
            setting_set('scan_parallel_workers', (string) $workers);
            setting_set('scan_min_interval_minutes', (string) $minInterval);
            foreach ($limits as $key => $v) {
                setting_set($key, (string) $v);
            }
            scan_full_interval_write();
            log_event('settings', 'update', 'Skanowanie – portal: ' . $workers . ' naraz, odstęp ' . $minInterval . ' min, pełny przebieg co ' . $limits['scan_full_interval_minutes']
                . ' min, szybkie sprawdzanie co ' . $limits['health_interval_minutes'] . ' min; relay: ' . $limits['relay_scan_workers'] . ' naraz, co ' . $limits['relay_scan_interval_minutes']
                . ' min, szybkie sprawdzanie co ' . $limits['relay_health_interval_minutes'] . ' min; sieci dodatkowe: ' . $limits['sweep_workers']
                . ' procesy, co ' . $limits['sweep_interval_minutes'] . ' min; agenty na hostach: co ' . $limits['agent_report_interval_minutes'] . ' min');
            $_SESSION['settings_notice'] = t('Zapisano. Portal stosuje nowe wartości od najbliższego przebiegu, agenty relay przy najbliższym kontakcie z portalem.');
        } elseif ($action === 'save_ai' || $action === 'test_ai') {
            $provider = (string) ($_POST['ai_provider'] ?? 'anthropic');
            $provider = isset(AI_PROVIDERS[$provider]) ? $provider : 'anthropic';
            $keyNote = '';
            foreach (array_keys(AI_PROVIDERS) as $p) {
                $field = $p === 'anthropic' ? 'ai_api_key' : 'ai_key_' . $p;
                $setting = $p === 'anthropic' ? 'ai_api_key_enc' : 'ai_key_' . $p . '_enc';
                $key = trim((string) ($_POST[$field] ?? ''));
                if ($key !== '') {
                    if ($p === 'anthropic' && !preg_match('/^sk-ant-[A-Za-z0-9_\-]{20,}$/', $key)) {
                        throw new RuntimeException(t('To nie wygląda na klucz API Claude (zaczyna się od sk-ant-).'));
                    }
                    if ($p !== 'anthropic' && (str_starts_with($key, 'sk-ant-') || !preg_match('/^[A-Za-z0-9_\-.]{20,300}$/', $key))) {
                        throw new RuntimeException(t('To nie wygląda na klucz API {x}.', ['x' => AI_PROVIDERS[$p][0]]));
                    }
                    setting_set($setting, scan_encrypt($key));
                    if ($p === 'anthropic') {
                        setting_set('ai_key_mode', '');
                    }
                    $keyNote .= ', nowy klucz ' . $p;
                } elseif (!empty($_POST[$field . '_delete'])) {
                    setting_set($setting, '');
                    $keyNote .= ', klucz ' . $p . ' usunięty';
                }
                if ($p !== 'anthropic') {
                    $name = trim((string) ($_POST['ai_model_' . $p] ?? ''));
                    if ($name !== '' && !preg_match('/^[A-Za-z0-9._:\/-]{1,50}$/', $name)) {
                        throw new RuntimeException(t('Nazwa modelu może mieć litery, cyfry, kropki i myślniki.'));
                    }
                    setting_set('ai_model_' . $p, $name);
                    foreach (['in', 'out'] as $side) {
                        setting_set('ai_price_' . $side . '_' . $p, (string) max(0, min(100000, round((float) str_replace(',', '.', (string) ($_POST['ai_price_' . $side . '_' . $p] ?? '0')), 4))));
                    }
                }
            }
            if ($provider !== 'anthropic' && ai_provider_model($provider) === '' && $action !== 'test_ai') {
                throw new RuntimeException(t('Podaj nazwę modelu. Listę pobierze przycisk „Zapisz i sprawdź połączenie”.'));
            }
            setting_set('ai_provider', $provider);
            $model = (string) ($_POST['ai_model'] ?? AI_DEFAULT_MODEL);
            $effort = (string) ($_POST['ai_effort'] ?? 'high');
            setting_set('ai_model', isset(AI_MODELS[$model]) ? $model : AI_DEFAULT_MODEL);
            setting_set('ai_effort', in_array($effort, AI_EFFORTS, true) ? $effort : 'high');
            setting_set('ai_mask_ips', !empty($_POST['ai_mask_ips']) ? '1' : '0');
            $alertMails = array_values(array_unique(array_filter(array_map('trim', preg_split('/[\s,;]+/', (string) ($_POST['ai_alert_emails'] ?? '')) ?: []))));
            foreach ($alertMails as $mail) {
                if (!filter_var($mail, FILTER_VALIDATE_EMAIL)) {
                    throw new RuntimeException(t('Niepoprawny adres e-mail: {x}', ['x' => $mail]));
                }
            }
            $alertPhones = [];
            foreach (array_filter(array_map('trim', preg_split('/[,;\n]+/', (string) ($_POST['ai_alert_sms'] ?? '')) ?: [])) as $phone) {
                $alertPhones[] = phone_normalize($phone) ?? throw new RuntimeException(t('Niepoprawny numer telefonu: {x}', ['x' => $phone]));
            }
            if (count($alertMails) > 10 || count($alertPhones) > 10) {
                throw new RuntimeException(t('Najwyżej 10 adresów i 10 numerów.'));
            }
            setting_set('ai_alert_emails', implode(', ', $alertMails));
            setting_set('ai_alert_sms', implode(', ', array_unique($alertPhones)));
            setting_set('ai_extra_context', mb_substr(trim((string) ($_POST['ai_extra_context'] ?? '')), 0, 20000));
            log_event('settings', 'update', 'Asystent AI: model ' . ai_model() . ', dokładność ' . ai_effort() . $keyNote);
            if ($action === 'test_ai') {
                [$ok, $text] = ai_test_connection();
                if (!$ok) {
                    throw new RuntimeException($text);
                }
                $_SESSION['settings_notice'] = $text;
            } else {
                $_SESSION['settings_notice'] = t('Zapisano ustawienia asystenta AI.');
            }
        } elseif ($action === 'save_deepscan') {
            $workers = (int) ($_POST['deep_scan_workers'] ?? 3);
            $days = (int) ($_POST['deep_scan_interval_days'] ?? 7);
            $timeout = (int) ($_POST['deep_scan_host_timeout'] ?? 180);
            if ($workers < 1 || $workers > 16 || $days < 0 || $days > 365 || $timeout < 30 || $timeout > 900) {
                throw new RuntimeException(t('Skan głęboki: procesów od 1 do 16, odstęp od 0 do 365 dni, limit czasu od 30 do 900 sekund.'));
            }
            $communities = array_slice(preg_split('/[\s,;]+/', (string) ($_POST['deep_scan_snmp_communities'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: [], 0, 5);
            setting_set('deep_scan_workers', (string) $workers);
            setting_set('deep_scan_interval_days', (string) $days);
            setting_set('deep_scan_host_timeout', (string) $timeout);
            setting_set('deep_scan_use_nmap', !empty($_POST['deep_scan_use_nmap']) ? '1' : '0');
            setting_set('deep_scan_os_detect', !empty($_POST['deep_scan_os_detect']) ? '1' : '0');
            setting_set('deep_scan_snmp_communities', mb_substr(implode(' ', $communities), 0, 200));
            setting_set('discovery_broadcast_ping', !empty($_POST['discovery_broadcast_ping']) ? '1' : '0');
            deepscan_kick();
            $_SESSION['settings_notice'] = t('Zapisano ustawienia skanowania otoczenia. Działają od najbliższego skanu, bez restartu.');
        } elseif ($action === 'update_check' || $action === 'update_run') {
            update_request($action === 'update_run' ? 'update' : 'check');
            if ($action === 'update_run') {
                log_event('settings', 'update', 'Uruchomiono aktualizację SIEMDB z wersji ' . app_version());
            }
        } elseif ($action === 'run_now') {
            $result = retention_run('ręcznie');
            $_SESSION[$result['error'] ? 'settings_error' : 'settings_notice'] = t('Porządkowanie') . ': ' . retention_result_text($result) . '.';
        }
    } catch (Throwable $e) {
        $_SESSION['settings_error'] = td($e->getMessage());
    }
    redirect('index.php?page=settings');
}

$rules = retention_rules();
$stats = retention_stats();
$lastRun = json_decode((string) setting_get('retention_last_run', ''), true);
$projects = array_column(option_rows('projects'), 'label', 'id');
$tags = array_column(option_rows('tags'), 'label', 'id');
$csrf = sysmon_csrf();
$presets = [7 => t('7 dni'), 14 => t('14 dni'), 30 => t('30 dni'), 90 => t('90 dni'), 180 => t('180 dni'), 365 => '1 rok', 730 => t('2 lata'), 1825 => t('5 lat'), 0 => t('bez limitu')];

ob_start();
?>
<?php foreach (['settings_notice' => 'success', 'settings_error' => 'danger'] as $flash => $class): ?>
    <?php if (!empty($_SESSION[$flash])): ?>
        <div class="alert alert-<?= $class ?>"><?= e((string) $_SESSION[$flash]) ?></div>
        <?php unset($_SESSION[$flash]); ?>
    <?php endif; ?>
<?php endforeach; ?>
<?= render_update_card($csrf) ?>
<datalist id="retention-presets"><?php foreach ($presets as $days => $label): ?><option value="<?= (int) $days ?>" label="<?= e($label) ?>"><?php endforeach; ?></datalist>

<div class="row">
    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-history mr-2"></i><?= te('Przechowywanie historii – wartości domyślne') ?></h3></div>
            <form method="post" action="index.php?page=settings">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="save_defaults">
                <div class="card-body">
                    <p class="text-muted"><?= th('Każdy skan dopisuje historię. Tu ustawiasz, po ilu dniach stare wpisy są usuwane. <strong>0</strong> = bez limitu.') ?></p>
                    <?php foreach ($kinds as $kind => $def): ?>
                        <div class="form-group row align-items-center">
                            <label class="col-sm-7 col-form-label" for="days-<?= e($kind) ?>"><?= e($def['label']) ?><span class="d-block text-muted small font-weight-normal"><?= e($def['hint']) ?></span></label>
                            <div class="col-sm-5">
                                <div class="input-group">
                                    <input class="form-control" type="number" min="0" max="36500" list="retention-presets" id="days-<?= e($kind) ?>" name="days[<?= e($kind) ?>]" value="<?= (int) retention_days($kind) ?>" required>
                                    <div class="input-group-append"><span class="input-group-text"><?= te('dni') ?></span></div>
                                </div>
                            </div>
                        </div>
                    <?php endforeach; ?>
                    <hr>
                    <div class="form-group row align-items-center">
                        <label class="col-sm-7 col-form-label" for="thin-days"><?= te('Przerzedzanie wykresów zużycia') ?><span class="d-block text-muted small font-weight-normal"><?= te('Po tylu dniach zostaje jedna próbka na godzinę zamiast każdej (przy skanie co 15 min to 4× mniej danych). 0 = wyłączone.') ?></span></label>
                        <div class="col-sm-5">
                            <div class="input-group">
                                <input class="form-control" type="number" min="0" max="36500" id="thin-days" name="metrics_thin_after_days" value="<?= (int) setting_int('metrics_thin_after_days', 0) ?>" required>
                                <div class="input-group-append"><span class="input-group-text"><?= te('dni') ?></span></div>
                            </div>
                        </div>
                    </div>
                    <div class="form-group row align-items-center mb-0">
                        <label class="col-sm-7 col-form-label" for="scan-keep"><?= te('Dziennik przebiegów skanów') ?><span class="d-block text-muted small font-weight-normal"><?= te('Ile ostatnich przebiegów (z pełnym logiem) zostaje na każde skanowane urządzenie.') ?></span></label>
                        <div class="col-sm-5">
                            <div class="input-group">
                                <input class="form-control" type="number" min="5" max="1000" id="scan-keep" name="scan_runs_keep" value="<?= (int) setting_int('scan_runs_keep', 20) ?>" required>
                                <div class="input-group-append"><span class="input-group-text"><?= te('szt.') ?></span></div>
                            </div>
                        </div>
                    </div>
                </div>
                <div class="card-footer"><button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
            </form>
        </div>
    </div>

    <div class="col-xl-6">
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-database mr-2"></i><?= te('Zajętość bazy przez historię') ?></h3></div>
            <div class="card-body table-responsive p-0">
                <table class="table table-sm mb-0">
                    <thead><tr><th><?= te('Rodzaj') ?></th><th class="text-right"><?= te('Wierszy') ?></th><th class="text-right"><?= te('Rozmiar') ?></th><th class="text-right"><?= te('Przyrost / dobę') ?></th><th><?= te('Najstarszy wpis') ?></th><th class="text-right" title="<?= te('Szacunek przy obecnym tempie i domyślnym okresie – bez wyjątków i przerzedzania') ?>"><?= te('Docelowo ok.') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($stats['tables'] as $kind => $table): ?>
                        <tr>
                            <td><?= e($table['label']) ?></td>
                            <td class="text-right"><?= number_format($table['rows'], 0, i18n_dec(), ' ') ?></td>
                            <td class="text-right"><?= e(format_bytes_short($table['bytes'])) ?></td>
                            <td class="text-right"><?= number_format($table['per_day'], 0, i18n_dec(), ' ') ?></td>
                            <td><?= $table['oldest'] ? e(substr((string) $table['oldest'], 0, 16)) : '<span class="text-muted">–</span>' ?></td>
                            <td class="text-right"><?= $table['projected'] !== null ? e(format_bytes_short($table['projected'])) : '<span class="text-muted">' . (retention_days($kind) === 0 ? te('bez limitu') : '–') . '</span>' ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                    <tfoot><tr><th colspan="2"><?= te('Cała baza SIEMDB') ?></th><th class="text-right"><?= e(format_bytes_short($stats['total'])) ?></th><th colspan="3"></th></tr></tfoot>
                </table>
            </div>
            <div class="card-footer d-flex flex-wrap align-items-center">
                <form method="post" action="index.php?page=settings" class="mr-3" onsubmit="return confirm(<?= tj('Usunąć historię starszą niż ustawione okresy? Tej operacji nie da się cofnąć.') ?>)">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="run_now">
                    <button type="submit" class="btn btn-default"><i class="fas fa-broom mr-1"></i><?= te('Uporządkuj teraz') ?></button>
                </form>
                <span class="text-muted small">
                    <?php if (is_array($lastRun) && !empty($lastRun['at'])): ?>
                        <?= te('Ostatnie porządkowanie:') ?> <?= e(substr((string) $lastRun['at'], 0, 16)) ?> (<?= e((string) ($lastRun['trigger'] ?? '')) ?>) – <?= e(retention_result_text($lastRun)) ?>.
                    <?php else: ?>
                        <?= te('Porządkowanie uruchamia się samo raz na dobę razem ze skanami; jeszcze nie było wykonywane.') ?>

                    <?php endif; ?>
                </span>
            </div>
        </div>
    </div>
</div>

<?php
$deepConfig = deepscan_config();
$deepStats = db()->query("SELECT SUM(deep_scan = 1) AS enabled, SUM(deep_status = 'running') AS running, SUM(deep_requested_at IS NOT NULL) AS requested, MAX(deep_scanned_at) AS last_at FROM discovered_hosts")->fetch() ?: [];
$deepDue = deepscan_due_count(db(), $deepConfig);
?>
<?php $policy = password_policy(); ?>
<div class="card" id="password-settings">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-key mr-2"></i><?= te('Wymagania dla haseł') ?></h3></div>
    <form method="post" action="index.php?page=settings">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="save_passwords">
        <div class="card-body">
            <div class="form-group" style="max-width: 16rem"><label for="pw-min"><?= te('Najmniejsza długość') ?></label><div class="input-group"><input class="form-control" type="number" id="pw-min" name="password_min_length" min="8" max="64" value="<?= $policy['min'] ?>" required><div class="input-group-append"><span class="input-group-text"><?= te('znaków') ?></span></div></div></div>
            <?php foreach (['upper' => t('wielka litera'), 'lower' => t('mała litera'), 'digit' => t('cyfra'), 'special' => t('znak specjalny, np. ! # % -')] as $rule => $label): ?>
                <div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="pw-<?= $rule ?>" name="password_<?= $rule ?>" value="1"<?= $policy[$rule] ? ' checked' : '' ?>><label class="custom-control-label" for="pw-<?= $rule ?>"><?= e($label) ?></label></div>
            <?php endforeach; ?>
            <p class="text-muted small mt-2 mb-0"><?= te('Hasło nie może też zawierać loginu. Sprawdzane przy nowym koncie, zmianie w panelu i resecie z e-maila.') ?></p>
        </div>
        <div class="card-footer"><button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
    </form>
</div>
<div class="card" id="logs-settings">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-scroll mr-2"></i><?= te('Logi i syslog') ?></h3></div>
    <form method="post" action="index.php?page=settings">
        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
        <input type="hidden" name="action" value="save_logs">
        <div class="card-body">
            <p class="small text-muted mb-2"><?= e(logs_destination_text()) ?></p>
            <div class="form-row">
                <div class="form-group col-md-4">
                    <label class="mb-1"><?= te('Serwer syslog (puste = wyłączony)') ?></label>
                    <input class="form-control" name="syslog_host" placeholder="<?= te('np. 192.168.0.10') ?>" value="<?= e((string) setting_get('syslog_host', '')) ?>">
                </div>
                <div class="form-group col-md-2">
                    <label class="mb-1"><?= te('Port') ?></label>
                    <input type="number" class="form-control" name="syslog_port" min="1" max="65535" value="<?= setting_int('syslog_port', 514) ?>">
                </div>
                <div class="form-group col-md-2">
                    <label class="mb-1"><?= te('Protokół') ?></label>
                    <select class="form-control" name="syslog_proto">
                        <option value="udp"<?= setting_get('syslog_proto', 'udp') !== 'tcp' ? ' selected' : '' ?>>UDP</option>
                        <option value="tcp"<?= setting_get('syslog_proto', 'udp') === 'tcp' ? ' selected' : '' ?>>TCP</option>
                    </select>
                </div>
                <div class="form-group col-md-4">
                    <label class="mb-1"><?= te('Archiwum lokalne – dni (0 = bez limitu)') ?></label>
                    <input type="number" class="form-control" name="log_retention_days" min="0" max="36500" value="<?= setting_int('log_retention_days', 30) ?>">
                </div>
            </div>
            <p class="small text-muted mb-2"><?= te('Starsze wpisy są usuwane przy porządkowaniu (raz na dobę albo przyciskiem „Uporządkuj teraz”).') ?></p>
            <div class="custom-control custom-switch">
                <input type="checkbox" class="custom-control-input" id="weblog-forward" name="weblog_forward" value="1"<?= setting_get('weblog_forward', '1') !== '0' ? ' checked' : '' ?>>
                <label class="custom-control-label" for="weblog-forward"><?= te('Logi serwera WWW portalu: trafienia mod_security (WAF) oraz ostrzeżenia i błędy Apache/PHP – do Dziennika i do sysloga') ?></label>
            </div>
            <?php $wafMode = getenv('SIEMDB_WAF') ?: 'DetectionOnly'; ?>
            <p class="small text-muted mb-0 mt-1"><i class="fas fa-shield-alt mr-1"></i><?= te('mod_security (reguły OWASP CRS):') ?>
                <strong><?= e($wafMode === 'On' ? t('blokuje ataki') : ($wafMode === 'Off' ? t('wyłączony') : t('tylko wykrywa i zapisuje'))) ?></strong>.
                <?= te('Tryb zmienia SIEMDB_WAF w pliku .env (On, DetectionOnly, Off), potem ./run.sh start.') ?></p>
        </div>
        <div class="card-footer"><button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
    </form>
</div>
<div class="card" id="scan-parallel-settings">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-stream mr-2"></i><?= te('Skanowanie urządzeń') ?></h3></div>
    <form method="post" action="index.php?page=settings">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="save_scan_parallel">
        <div class="card-body">
            <h6 class="text-muted text-uppercase small font-weight-bold"><i class="fas fa-server mr-1"></i><?= te('Portal (skanuje sam)') ?></h6>
            <div class="form-row">
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="scan-parallel"><?= te('Skanów naraz') ?></label>
                    <input type="number" class="form-control" id="scan-parallel" name="scan_parallel_workers" min="1" max="<?= SCAN_PARALLEL_MAX ?>" value="<?= scan_parallel_workers() ?>" required>
                    <?php if (scan_parallel_workers() > scan_parallel_db_cap()): ?><small class="text-warning d-block"><?= te('Baza danych pozwala na {n} naraz – tyle faktycznie ruszy.', ['n' => scan_parallel_db_cap()]) ?></small><?php endif; ?>
                </div>
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="scan-min-interval"><?= te('Minimalny odstęp między skanami (min)') ?></label>
                    <input type="number" class="form-control" id="scan-min-interval" name="scan_min_interval_minutes" min="0" max="<?= SCAN_MIN_INTERVAL_MAX ?>" value="<?= scan_min_interval_minutes() ?>" required>
                </div>
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="scan-full-interval"><?= te('Pełny przebieg co (min)') ?></label>
                    <input type="number" class="form-control" id="scan-full-interval" name="scan_full_interval_minutes" min="5" max="1440" value="<?= scan_full_interval_minutes() ?>" required>
                </div>
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="health-interval"><?= te('Szybkie sprawdzanie co (min)') ?></label>
                    <input type="number" class="form-control" id="health-interval" name="health_interval_minutes" min="0" max="<?= HEALTH_INTERVAL_MAX ?>" value="<?= health_portal_interval() ?>" required>
                </div>
            </div>
            <p class="small text-muted mb-1"><i class="fas fa-heartbeat mr-1"></i><?= te('Szybkie sprawdzanie: osobno od pełnego skanu, co kilka minut, sprawdza tylko, czy urządzenie żyje – ping wszystkich adresów naraz, połączenie z portem zarządzania (bez logowania), przy SNMP odczyt czasu działania. Tysiące urządzeń w kilkadziesiąt sekund. Wynik trafia do historii dostępności, na Monitor i do powiadomień. 0 = wyłączone. Przy dużej sieci pełny przebieg można wtedy robić rzadziej, np. co kilka godzin.') ?><?php $hl = json_decode((string) setting_get('health_last', ''), true); if (is_array($hl)): ?> <?= te('Ostatnio: {at}, {n} urządzeń w {s} s, nie odpowiada {d}.', ['at' => substr((string) $hl['at'], 0, 16), 'n' => (int) $hl['devices'], 's' => (string) $hl['seconds'], 'd' => (int) $hl['down']]) ?><?php endif; ?></p>
            <p class="small text-muted mb-1"><?= te('Minimalny odstęp: automatyczny skan pomija urządzenie, które zeskanowano wcześniej niż tyle minut temu (0 = bez ograniczenia, domyślnie 10). Ręczne „Aktualizuj” skanuje zawsze od razu.') ?></p>
            <p class="small text-muted mb-0"><?= te('Ile urządzeń z „Agentów skanujących” portal skanuje jednocześnie – w harmonogramie i po „Aktualizuj”. Każde urządzenie to osobny proces z własnym połączeniem z bazą (około 30 MB pamięci). Dotyczy tylko skanów wykonywanych przez sam portal – agenty relay mają własne wartości poniżej. Skan głęboki ma osobne ustawienie niżej na tej stronie.') ?> <?= te('Najwyżej {max}. Naraz ruszy też najwyżej tyle procesów, ile pozwala baza danych: teraz {n} (max_connections minus 40 połączeń zapasu dla panelu), i tylko przy wolnej pamięci serwera (co najmniej 10% i 512 MB).', ['max' => SCAN_PARALLEL_MAX, 'n' => scan_parallel_db_cap()]) ?></p>

            <hr>
            <h6 class="text-muted text-uppercase small font-weight-bold"><i class="fas fa-route mr-1"></i><?= te('Agenty relay (domyślnie)') ?></h6>
            <div class="form-row">
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="relay-workers"><?= te('Urządzeń naraz') ?></label>
                    <input type="number" class="form-control" id="relay-workers" name="relay_scan_workers" min="1" max="<?= RELAY_WORKERS_MAX ?>" value="<?= relay_default_workers() ?>" required>
                </div>
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="relay-interval"><?= te('Pełny skan co (min)') ?></label>
                    <input type="number" class="form-control" id="relay-interval" name="relay_scan_interval_minutes" min="5" max="1440" value="<?= relay_default_interval() ?>" required>
                </div>
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="relay-health-interval"><?= te('Szybkie sprawdzanie co (min)') ?></label>
                    <input type="number" class="form-control" id="relay-health-interval" name="relay_health_interval_minutes" min="0" max="<?= HEALTH_INTERVAL_MAX ?>" value="<?= relay_default_health_interval() ?>" required>
                </div>
            </div>
            <p class="small text-muted mb-0"><?= te('Każde urządzenie agent skanuje raz na pełny skan, więc „pełny skan co” to też najczęstszy skan jednego urządzenia. Agent pobiera te wartości przy każdym kontakcie z portalem (od wersji 2.1.8), bez restartu. Słabszemu albo mocniejszemu agentowi można je zmienić na stronie Relay → Sieci.') ?> <?= te('Szybkie sprawdzanie robi agent od wersji 2.1.9 (aktualizuje się sam).') ?></p>

            <hr>
            <h6 class="text-muted text-uppercase small font-weight-bold"><i class="fas fa-terminal mr-1"></i><?= te('Linux / Proxmox – przeszukanie sieci dodatkowych (domyślnie)') ?></h6>
            <div class="form-row">
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="sweep-workers"><?= te('Procesów naraz na urządzeniu') ?></label>
                    <input type="number" class="form-control" id="sweep-workers" name="sweep_workers" min="1" max="<?= SWEEP_WORKERS_MAX ?>" value="<?= sweep_default_workers() ?>" required>
                </div>
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="sweep-interval"><?= te('Najczęściej co (min)') ?></label>
                    <input type="number" class="form-control" id="sweep-interval" name="sweep_interval_minutes" min="0" max="<?= INTERVAL_MAX_MINUTES ?>" value="<?= sweep_default_interval() ?>" required>
                </div>
            </div>
            <p class="small text-muted mb-0"><?= te('Urządzenie z wpisanymi sieciami dodatkowymi samo je pinguje i sprawdza porty. Przy kilku procesach każdy dostaje inne adresy (nikt nie sprawdza tego samego hosta dwa razy) – wszystkie idą w jednym połączeniu SSH. 0 minut = przy każdym skanie urządzenia. Każde urządzenie może mieć własne wartości (Agenty skanujące → edycja urządzenia).') ?></p>

            <hr>
            <h6 class="text-muted text-uppercase small font-weight-bold"><i class="fas fa-desktop mr-1"></i><?= te('Agenty na hostach – cron (domyślnie)') ?></h6>
            <div class="form-row">
                <div class="form-group col-sm-4 col-lg-3 mb-2">
                    <label for="agent-report-interval"><?= te('Raport najczęściej co (min)') ?></label>
                    <input type="number" class="form-control" id="agent-report-interval" name="agent_report_interval_minutes" min="0" max="<?= INTERVAL_MAX_MINUTES ?>" value="<?= agent_default_report_interval() ?>" required>
                </div>
            </div>
            <p class="small text-muted mb-0"><?= te('Agent uruchamiany z crona pyta portal, czy już jego kolej, i pomija przebieg, gdy od ostatniego raportu minęło mniej (0 = tak często, jak uruchamia go cron). Na jednym hoście działa zawsze najwyżej jeden przebieg naraz. Wymaga agenta pobranego z tej wersji portalu; starsze działają jak dotąd. Wartość dla jednego hosta: Raporty z hostów → kolumna „Raport co”.') ?></p>
        </div>
        <div class="card-footer"><button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
    </form>
</div>
<div class="card" id="ai-settings">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-robot mr-2"></i><?= te('Asystent AI (zewnętrzne API)') ?></h3></div>
    <form method="post" action="index.php?page=settings#ai-settings" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <div class="card-body">
            <p class="small mb-2"><?= te('AI w portalu (Asystent AI, analiza incydentów, kroki AI w Automatyzacji, podpowiedzi w raportach) wysyła dane portalu – incydenty, alarmy, stan i nazwy urządzeń, adresy IP, podatności, zmiany, zadania, powiązania – do API wybranego dostawcy. Nie wysyła haseł, kluczy ani danych kontaktowych osób. Klucze są zapisane zaszyfrowane w bazie.') ?></p>
            <?php if (!ai_library_ready()): ?>
                <div class="alert alert-warning small py-2"><?= te('W obrazie portalu brakuje biblioteki API Claude – zaktualizuj portal (aktualizacja przebuduje kontenery).') ?></div>
            <?php endif; ?>
            <div class="form-row">
                <div class="form-group col-md-7">
                    <label for="ai-provider"><?= te('Dostawca AI') ?></label>
                    <select class="form-control" id="ai-provider" name="ai_provider">
                        <?php foreach (AI_PROVIDERS as $p => [$pLabel, , $pCountry]): ?>
                            <option value="<?= e($p) ?>" <?= ai_provider() === $p ? 'selected' : '' ?>><?= e($pLabel . ' – ' . t('dane przetwarzane: {x}', ['x' => ['USA' => t('USA'), 'Chiny' => t('Chiny')][$pCountry]]) . (ai_api_key($p) !== '' ? ' · ' . t('klucz zapisany') : '')) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <small class="form-text text-muted"><?= te('Portal używa jednego dostawcy naraz. Klucze pozostałych zostają zapisane.') ?></small>
                </div>
            </div>
            <?php foreach (AI_PROVIDERS as $p => [$pLabel]):
                $field = $p === 'anthropic' ? 'ai_api_key' : 'ai_key_' . $p;
                $has = ai_api_key($p) !== '';
                [$priceIn, $priceOut] = $p === 'anthropic' ? [0, 0] : ai_provider_prices($p);
            ?>
            <div class="form-row ai-provider-row" data-provider="<?= e($p) ?>"<?= ai_provider() === $p ? '' : ' hidden' ?>>
                <div class="form-group col-md-5">
                    <label for="ai-key-<?= e($p) ?>"><?= e(t('Klucz API') . ': ' . $pLabel) ?></label>
                    <input type="password" class="form-control" id="ai-key-<?= e($p) ?>" name="<?= e($field) ?>" autocomplete="new-password" placeholder="<?= $has ? te('zapisany – zostaw puste = bez zmian') : ($p === 'anthropic' ? 'sk-ant-…' : 'sk-…') ?>">
                    <?php if ($has): ?>
                        <div class="custom-control custom-checkbox mt-1"><input type="checkbox" class="custom-control-input" id="ai-key-delete-<?= e($p) ?>" name="<?= e($field) ?>_delete" value="1"><label class="custom-control-label small" for="ai-key-delete-<?= e($p) ?>"><?= te('Usuń zapisany klucz') ?></label></div>
                    <?php endif; ?>
                </div>
                <?php if ($p === 'anthropic'): ?>
                <div class="form-group col-md-4">
                    <label for="ai-model"><?= te('Model') ?></label>
                    <select class="form-control" id="ai-model" name="ai_model">
                        <?php $claude = (string) setting_get('ai_model', AI_DEFAULT_MODEL); foreach (AI_MODELS as $id => [$label, $in, $out]): ?>
                            <option value="<?= e($id) ?>" <?= $claude === $id ? 'selected' : '' ?>><?= e($label) ?> (<?= e('$' . rtrim(rtrim(number_format($in, 2, '.', ''), '0'), '.') . ' / $' . rtrim(rtrim(number_format($out, 2, '.', ''), '0'), '.')) ?>)</option>
                        <?php endforeach; ?>
                    </select>
                    <small class="form-text text-muted"><?= te('Cena za milion tokenów: wejście / wyjście. Jedna analiza to zwykle kilkadziesiąt tysięcy tokenów wejścia.') ?></small>
                </div>
                <?php else: $known = ai_provider_models($p); ?>
                <div class="form-group col-md-3">
                    <label for="ai-model-<?= e($p) ?>"><?= te('Model') ?></label>
                    <input class="form-control" id="ai-model-<?= e($p) ?>" name="ai_model_<?= e($p) ?>" maxlength="50" list="ai-models-<?= e($p) ?>" value="<?= e(ai_provider_model($p)) ?>" autocomplete="off">
                    <datalist id="ai-models-<?= e($p) ?>"><?php foreach ($known as $m): ?><option value="<?= e($m) ?>"><?php endforeach; ?></datalist>
                    <small class="form-text text-muted"><?= $known ? e(t('Modele z API dostawcy: {n}. Zacznij pisać, żeby wybrać.', ['n' => count($known)])) : te('Wpisz klucz i kliknij „Zapisz i sprawdź połączenie” – portal pobierze listę modeli.') ?></small>
                </div>
                <div class="form-group col-md-2">
                    <label for="ai-price-in-<?= e($p) ?>"><?= te('Cena wejścia (USD)') ?></label>
                    <input type="number" step="0.0001" min="0" class="form-control" id="ai-price-in-<?= e($p) ?>" name="ai_price_in_<?= e($p) ?>" value="<?= e((string) $priceIn) ?>">
                </div>
                <div class="form-group col-md-2">
                    <label for="ai-price-out-<?= e($p) ?>"><?= te('Cena wyjścia (USD)') ?></label>
                    <input type="number" step="0.0001" min="0" class="form-control" id="ai-price-out-<?= e($p) ?>" name="ai_price_out_<?= e($p) ?>" value="<?= e((string) $priceOut) ?>">
                </div>
                <div class="col-12"><small class="form-text text-muted mt-0 mb-3"><?= te('Ceny za milion tokenów przepisz z cennika dostawcy – z nich portal liczy koszt w raportach. Zero oznacza koszt 0.') ?></small></div>
                <?php endif; ?>
            </div>
            <?php endforeach; ?>
            <div class="form-row">
                <div class="form-group col-md-3">
                    <label for="ai-effort"><?= te('Dokładność analizy') ?></label>
                    <select class="form-control" id="ai-effort" name="ai_effort">
                        <?php foreach (['low' => t('niska (szybko, tanio)'), 'medium' => t('średnia'), 'high' => t('wysoka (zalecana)'), 'xhigh' => t('bardzo wysoka'), 'max' => t('maksymalna (wolno, drogo)')] as $value => $label): ?>
                            <option value="<?= $value ?>" <?= ai_effort() === $value ? 'selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <div class="custom-control custom-checkbox mb-3">
                <input type="checkbox" class="custom-control-input" id="ai-mask" name="ai_mask_ips" value="1" <?= ai_mask_ips() ? 'checked' : '' ?>>
                <label class="custom-control-label" for="ai-mask"><?= te('Ukrywaj adresy IP') ?></label>
                <small class="form-text text-muted"><?= te('Adresy idą do API jako znaczniki IP-1, IP-2…; portal zamienia je z powrotem przy wyświetlaniu. Nazwy urządzeń zostają.') ?></small>
            </div>
            <div class="form-row">
                <div class="form-group col-md-6">
                    <label for="ai-alert-emails"><?= te('Powiadom e-mailem, gdy AI przestanie działać') ?></label>
                    <input type="text" class="form-control" id="ai-alert-emails" name="ai_alert_emails" maxlength="600" value="<?= e((string) setting_get('ai_alert_emails', '')) ?>" placeholder="admin@example.com, noc@example.com">
                    <?php if (!mail_configured()): ?><small class="form-text text-warning"><?= te('Poczta nie jest skonfigurowana (Ustawienia → E-mail i SMS) – e-mail nie wyjdzie.') ?></small><?php endif; ?>
                </div>
                <div class="form-group col-md-6">
                    <label for="ai-alert-sms"><?= te('Powiadom SMS-em') ?></label>
                    <input type="text" class="form-control" id="ai-alert-sms" name="ai_alert_sms" maxlength="300" value="<?= e((string) setting_get('ai_alert_sms', '')) ?>" placeholder="600100200, 48600100300">
                    <?php if (!sms_configured()): ?><small class="form-text text-warning"><?= te('SMS nie jest skonfigurowany (Ustawienia → E-mail i SMS) – SMS nie wyjdzie.') ?></small><?php endif; ?>
                </div>
                <div class="col-12"><small class="form-text text-muted mt-0 mb-3"><?= te('Wiadomość wychodzi, gdy na koncie API zabraknie środków, API odrzuci klucz albo przekroczony zostanie limit zapytań. Jedna na powód na {n} godzin. Kilka adresów lub numerów oddziel przecinkami.', ['n' => AI_ALERT_PAUSE_H]) ?></small></div>
            </div>
            <div class="form-group mb-0">
                <label for="ai-extra"><?= te('Dodatkowa wiedza dla AI') ?></label>
                <textarea class="form-control" id="ai-extra" name="ai_extra_context" rows="5" maxlength="20000" placeholder="<?= te('Np. które systemy są krytyczne dla firmy, okna serwisowe, historia poważnych awarii i ich przyczyny, czego nie wolno restartować w godzinach pracy. Bez haseł.') ?>"><?= e(ai_extra_context()) ?></textarea>
            </div>
        </div>
        <div class="card-footer">
            <button type="submit" name="action" value="save_ai" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
            <button type="submit" name="action" value="test_ai" class="btn btn-default ml-1"><i class="fas fa-plug mr-1"></i><?= te('Zapisz i sprawdź połączenie') ?></button>
        </div>
    </form>
    <script>
    document.getElementById('ai-provider').addEventListener('change', function () {
        var chosen = this.value;
        document.querySelectorAll('.ai-provider-row').forEach(function (row) { row.hidden = row.dataset.provider !== chosen; });
    });
    </script>
</div>
<div class="card" id="deep-scan-settings">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-search-location mr-2"></i><?= te('Skanowanie otoczenia i skan głęboki') ?></h3></div>
    <form method="post" action="index.php?page=settings">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="save_deepscan">
        <div class="card-body">
            <p class="mb-2"><?= te('Skan głęboki dokładnie rozpoznaje host z sieci: szeroka lista portów, wersje usług, strony WWW i certyfikaty, wersja VMware, SNMP. Jest wyłączony dla każdego hosta, dopóki nie włączysz go w') ?> <a href="index.php?page=discovery"><?= te('Wykrytych hostach') ?></a> (<?= te('pojedynczo albo hurtem) lub nie użyjesz przycisku „Skanuj głęboko teraz”. Działa w osobnych procesach, niezależnie od zwykłych skanów.') ?></p>
            <p class="mb-3">
                <span class="badge badge-light border"><?= te('hosty z włączonym skanem:') ?> <?= (int) ($deepStats['enabled'] ?? 0) ?></span>
                <span class="badge badge-light border"><?= te('czeka w kolejce:') ?> <?= (int) $deepDue ?></span>
                <span class="badge badge-light border"><?= te('w trakcie:') ?> <?= (int) ($deepStats['running'] ?? 0) ?></span>
                <span class="badge badge-light border"><?= te('ostatni skan:') ?> <?= e($deepStats['last_at'] ? substr((string) $deepStats['last_at'], 0, 16) : t('jeszcze nie było')) ?></span>
                <?php if (deepscan_nmap_path() !== ''): ?>
                    <span class="badge badge-success"><?= te('program nmap: zainstalowany') ?></span>
                <?php else: ?>
                    <span class="badge badge-warning"><?= te('program nmap: brak w obrazie – działają sondy wbudowane') ?></span>
                <?php endif; ?>
            </p>
            <div class="form-row">
                <div class="form-group col-md-3">
                    <label for="deep-workers"><?= te('Procesów naraz') ?></label>
                    <input type="number" class="form-control" id="deep-workers" name="deep_scan_workers" min="1" max="16" value="<?= (int) $deepConfig['workers'] ?>" required>
                    <small class="text-muted"><?= te('Ile hostów skanować równocześnie (1–16).') ?></small>
                </div>
                <div class="form-group col-md-3">
                    <label for="deep-days"><?= te('Powtarzaj co (dni)') ?></label>
                    <input type="number" class="form-control" id="deep-days" name="deep_scan_interval_days" min="0" max="365" value="<?= (int) $deepConfig['interval_days'] ?>" required>
                    <small class="text-muted"><?= te('Dla hostów z „Tak”. 0 = tylko raz i na żądanie.') ?></small>
                </div>
                <div class="form-group col-md-3">
                    <label for="deep-timeout"><?= te('Limit czasu na host (s)') ?></label>
                    <input type="number" class="form-control" id="deep-timeout" name="deep_scan_host_timeout" min="30" max="900" value="<?= (int) $deepConfig['host_timeout'] ?>" required>
                    <small class="text-muted"><?= te('Po tym czasie zapisywany jest wynik częściowy.') ?></small>
                </div>
                <div class="form-group col-md-3">
                    <label for="deep-communities"><?= te('SNMP community do sprawdzenia') ?></label>
                    <input type="text" class="form-control" id="deep-communities" name="deep_scan_snmp_communities" value="<?= e(implode(' ', $deepConfig['communities'])) ?>" autocomplete="off">
                    <small class="text-muted"><?= te('Najwyżej 5, oddzielone spacją. Puste = tylko wykrycie SNMP v3.') ?></small>
                </div>
            </div>
            <div class="custom-control custom-checkbox mb-1">
                <input type="checkbox" class="custom-control-input" id="deep-nmap" name="deep_scan_use_nmap" value="1" <?= $deepConfig['use_nmap'] ? 'checked' : '' ?>>
                <label class="custom-control-label" for="deep-nmap"><?= th('Używaj programu nmap do rozpoznawania wersji usług (<code>-sV</code>), jeśli jest zainstalowany') ?></label>
            </div>
            <div class="custom-control custom-checkbox mb-1">
                <input type="checkbox" class="custom-control-input" id="deep-os" name="deep_scan_os_detect" value="1" <?= $deepConfig['os_detect'] ? 'checked' : '' ?>>
                <label class="custom-control-label" for="deep-os"><?= th('Próbuj też rozpoznać system po odpowiedziach na pakiety (<code>-O --osscan-guess</code>) – wymaga uprawnień do surowych pakietów; gdy ich nie ma, ten krok jest pomijany') ?></label>
            </div>
            <div class="custom-control custom-checkbox">
                <input type="checkbox" class="custom-control-input" id="broadcast-ping" name="discovery_broadcast_ping" value="1" <?= discovery_broadcast_enabled() ? 'checked' : '' ?>>
                <label class="custom-control-label" for="broadcast-ping"><?= te('Zwykły skan otoczenia: przed odczytem tablicy ARP wyślij ping na adres rozgłoszeniowy sieci (z urządzeń, do których jest dostęp)') ?></label>
            </div>
        </div>
        <div class="card-footer"><button type="submit" class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
    </form>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-broom mr-2"></i><?= te('Porządek po usuniętych elementach') ?></h3></div>
    <div class="card-body">
        <p class="mb-2"><?= te('Usunięcie elementu (serwera, wirtualizatora, VM, urządzenia sieciowego...) usuwa też wszystko, co należało tylko do niego: interfejsy, sieci WiFi, wykresy, historię dostępności, zdjęcia, dostępy oraz przypisania do projektów, tagów i osób – również dla elementów podrzędnych usuwanych razem z nim.') ?></p>
        <p class="text-muted mb-3"><?= te('Zostają zasoby współdzielone: VLANy, sieci IP, projekty, tagi, osoby, licencje i wykryte hosty (znika tylko powiązanie). Hop ścieżki dostępu zostaje jako opis z nazwą elementu, dziennik akcji zostaje jako ślad, a dostęp skanujący jest wyłączany i odpinany, żeby skan nie odtworzył usuniętego elementu.') ?></p>
        <form method="post" action="index.php?page=settings" class="d-inline">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <button type="submit" name="action" value="orphans_check" class="btn btn-default"><i class="fas fa-search mr-1"></i><?= te('Sprawdź osierocone wpisy') ?></button>
            <button type="submit" name="action" value="orphans_clean" class="btn btn-default ml-2" onclick="return confirm(<?= tj('Usunąć wpisy wskazujące na elementy, których już nie ma?') ?>)"><i class="fas fa-broom mr-1"></i><?= te('Usuń osierocone wpisy') ?></button>
        </form>
        <span class="text-muted small ml-2"><?= te('To samo wykonuje się automatycznie raz na dobę.') ?></span>
    </div>
</div>

<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-sliders-h mr-2"></i><?= te('Wyjątki dla projektów i tagów') ?></h3></div>
    <div class="card-body">
        <p class="text-muted mb-3"><?= th('Wyjątek zastępuje wartość domyślną dla wszystkich elementów projektu albo elementów oznaczonych tagiem. Gdy element pasuje do kilku wyjątków, obowiązuje <strong>najdłuższy</strong> okres. Przykład: projekt „Produkcja” – 730 dni, tag „test” – 14 dni.') ?></p>
        <form method="post" action="index.php?page=settings" class="form-row align-items-end">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="rule_save">
            <div class="form-group col-lg-3 col-md-6">
                <label for="rule-scope"><?= te('Projekt albo tag') ?></label>
                <select class="form-control" id="rule-scope" name="scope" required>
                    <option value="">- <?= te('wybierz') ?> -</option>
                    <optgroup label="<?= te('Projekty') ?>"><?php foreach ($projects as $id => $label): ?><option value="project:<?= (int) $id ?>"><?= e((string) $label) ?></option><?php endforeach; ?></optgroup>
                    <optgroup label="<?= te('Tagi') ?>"><?php foreach ($tags as $id => $label): ?><option value="tag:<?= (int) $id ?>"><?= e((string) $label) ?></option><?php endforeach; ?></optgroup>
                </select>
            </div>
            <div class="form-group col-lg-2 col-md-3">
                <label for="rule-metrics"><?= te('Wykresy zużycia (dni)') ?></label>
                <input class="form-control" type="number" min="0" max="36500" list="retention-presets" id="rule-metrics" name="metrics_days" placeholder="<?= te('domyślnie') ?>">
            </div>
            <div class="form-group col-lg-2 col-md-3">
                <label for="rule-availability"><?= te('Dostępność (dni)') ?></label>
                <input class="form-control" type="number" min="0" max="36500" list="retention-presets" id="rule-availability" name="availability_days" placeholder="<?= te('domyślnie') ?>">
            </div>
            <div class="form-group col-lg-3 col-md-8">
                <label for="rule-note"><?= te('Uwagi') ?></label>
                <input class="form-control" type="text" maxlength="255" id="rule-note" name="note" placeholder="<?= te('np. wymóg audytu') ?>">
            </div>
            <div class="form-group col-lg-2 col-md-4">
                <button type="submit" class="btn btn-primary btn-block"><i class="fas fa-plus mr-1"></i><?= te('Dodaj / zmień') ?></button>
            </div>
        </form>
        <?php if (!$projects && !$tags): ?><p class="text-muted small mb-0"><?= te('Nie ma jeszcze projektów ani tagów – dodaj je w „Projekty → Projekty” i „Ustawienia → Słowniki → Tagi”.') ?></p><?php endif; ?>
    </div>
    <div class="card-body table-responsive p-0 border-top">
        <table class="table table-hover mb-0">
            <thead><tr><th><?= te('Zakres') ?></th><th><?= te('Wykresy zużycia') ?></th><th><?= te('Historia dostępności') ?></th><th class="text-right"><?= te('Elementów') ?></th><th><?= te('Uwagi') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rules as $rule): ?>
                <?php $label = retention_scope_label((string) $rule['scope_type'], (int) $rule['scope_id']); ?>
                <tr>
                    <td>
                        <i class="fas <?= $rule['scope_type'] === 'project' ? 'fa-folder-open' : 'fa-tag' ?> text-muted mr-1"></i><?= $rule['scope_type'] === 'project' ? te('Projekt') : 'Tag' ?>:
                        <?php if ($label !== null): ?><a href="<?= e(entity_url($rule['scope_type'] === 'project' ? 'projects' : 'tags', (int) $rule['scope_id'])) ?>"><?= e($label) ?></a><?php else: ?><span class="text-muted">(<?= te('usunięty)') ?></span><?php endif; ?>
                    </td>
                    <td><?= e(retention_days_label($rule['metrics_days'] === null ? null : (int) $rule['metrics_days'])) ?></td>
                    <td><?= e(retention_days_label($rule['availability_days'] === null ? null : (int) $rule['availability_days'])) ?></td>
                    <td class="text-right"><?= $label !== null ? (int) retention_rule_size($rule) : 0 ?></td>
                    <td class="text-wrap"><?= e((string) $rule['note']) ?></td>
                    <td class="text-right">
                        <form method="post" action="index.php?page=settings" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć ten wyjątek?') ?>)">
                            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                            <input type="hidden" name="action" value="rule_delete">
                            <input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                            <button type="submit" class="btn btn-xs btn-danger" title="<?= te('Usuń wyjątek') ?>" aria-label="<?= te('Usuń wyjątek') ?>"><i class="fas fa-trash"></i></button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$rules): ?><tr><td colspan="6" class="text-muted"><?= te('Brak wyjątków – wszystko przechowywane według wartości domyślnych.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
<?php
render_layout(t('Ustawienia'), ob_get_clean(), 'settings');

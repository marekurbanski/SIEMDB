<?php

/**
 * Aktualizacje z repozytorium. Portal nie ma dostępu do Dockera ani gita: zostawia w update/in słowo "check" albo "update",
 * a pracę wykonuje kontener sysmon_updater (scripts/update.sh). Postęp i wynik są w update/out/status.json.
 */

function update_dir(): string
{
    return dirname(__DIR__, 2) . '/update';
}

function app_version(): string
{
    return trim((string) @file_get_contents(dirname(__DIR__, 2) . '/VERSION')) ?: '0.0.0';
}

/** Historia wersji, które działały na tej bazie. */
function migrate_versions_log(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS sysmon_versions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        version VARCHAR(40) NOT NULL,
        commit_hash VARCHAR(40) NOT NULL DEFAULT '',
        applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/**
 * W trakcie aktualizacji nikt nie może pisać do bazy (powstaje jej kopia, potem zmienia się struktura).
 * Przepuszczamy tylko migrację i sprawdzenie "czy działa" z wnętrza kontenera.
 */
function update_maintenance_guard(): void
{
    if (defined('SYSMON_MIGRATING') || !is_file(update_dir() . '/out/maintenance')) {
        return;
    }
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "Trwa aktualizacja SIEMDB - pomijam ten przebieg.\n");
        exit(0);
    }
    if (($_SERVER['REMOTE_ADDR'] ?? '') === '127.0.0.1' && isset($_GET['health'])) {
        return;
    }
    http_response_code(503);
    header('Retry-After: 30');
    header('Cache-Control: no-store');
    // Baza może teraz nie działać, a pliki być w trakcie podmiany: język z ciasteczka, tłumaczenia tylko z pliku, w razie kłopotu po polsku.
    $lang = 'pl';
    $say = fn (string $text): string => $text;
    try {
        require_once __DIR__ . '/i18n.php';
        $cookie = (string) ($_COOKIE['sysmon_lang'] ?? '');
        if (isset(i18n_languages()[$cookie])) {
            $lang = $cookie;
            $say = fn (string $text): string => i18n_factory($text, $lang) ?: $text;
        }
    } catch (Throwable $e) {
        // zostaje polski
    }
    $script = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    if ($script !== 'index.php' || strtolower((string) ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '')) === 'xmlhttprequest') {
        header('Content-Type: application/json; charset=utf-8');
        exit(json_encode(['ok' => false, 'error' => 'maintenance', 'message' => $say('Trwa aktualizacja SIEMDB')], JSON_UNESCAPED_UNICODE));
    }
    $step = htmlspecialchars($say((string) (update_status()['message'] ?? '')), ENT_QUOTES, 'UTF-8');
    exit('<!doctype html><html lang="' . $lang . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $say('Trwa aktualizacja') . '</title>'
        . '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f4f6f9;color:#212529;font:16px/1.5 system-ui,sans-serif}main{max-width:32rem;padding:2rem}h1{font-size:1.5rem;margin:0 0 .5rem}</style></head>'
        . '<body><main><h1>' . $say('Trwa aktualizacja SIEMDB') . '</h1><p id="step" aria-live="polite">' . $step . '</p><p>' . $say('Strona wróci sama, gdy aktualizacja się skończy. Dane są bezpieczne.') . '</p></main>'
        // Zwykłe odświeżanie zatrzymałoby się na błędzie przeglądarki, gdy kontener akurat się restartuje.
        . '<script>setInterval(function(){fetch(location.pathname+"?page=login",{cache:"no-store",redirect:"manual"}).then(function(r){if(r.status!==503){location.replace(location.href);return}return r.text().then(function(t){var m=t.match(/id="step"[^>]*>([^<]*)</);if(m){document.getElementById("step").textContent=new DOMParser().parseFromString(m[1],"text/html").documentElement.textContent}})}).catch(function(){})},3000)</script></body></html>');
}

/** Stan z kontenera aktualizacji; pusta tablica, gdy jeszcze nic nie zapisał. */
function update_status(): array
{
    return json_decode((string) @file_get_contents(update_dir() . '/out/status.json'), true) ?: [];
}

/** Czy kontener aktualizacji działa (znak życia co kilka sekund; przy dłuższej pracy świadczy o niej stan). */
function update_agent_alive(): bool
{
    return time() - (int) @file_get_contents(update_dir() . '/out/alive') < 60 || in_array(update_status()['state'] ?? '', ['running', 'checking'], true);
}

function update_pending(): bool
{
    clearstatcache();
    return is_file(update_dir() . '/in/request') || in_array(update_status()['state'] ?? '', ['running', 'checking'], true);
}

function update_request(string $action): void
{
    if (!in_array($action, ['check', 'update'], true)) {
        throw new RuntimeException(t('Nieznana operacja.'));
    }
    if (!update_agent_alive()) {
        throw new RuntimeException(t('Kontener aktualizacji nie działa. Uruchom na serwerze: ./run.sh'));
    }
    if (update_pending()) {
        throw new RuntimeException(t('Poprzednia operacja jeszcze trwa.'));
    }
    if (@file_put_contents(update_dir() . '/in/request', $action) === false) {
        throw new RuntimeException(t('Nie można zapisać prośby w katalogu update/in (ma należeć do uid 33).'));
    }
}

function render_update_card(string $csrf): string
{
    $status = update_status();
    $alive = update_agent_alive();
    $pending = update_pending();
    $behind = (int) ($status['behind'] ?? 0);
    $state = (string) ($status['state'] ?? '');
    $history = db()->query('SELECT version, commit_hash, applied_at FROM sysmon_versions ORDER BY id DESC LIMIT 5')->fetchAll();
    ob_start();
    ?>
    <div class="card" id="aktualizacja">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-cloud-download-alt mr-2"></i><?= te('Aktualizacja') ?></h3></div>
        <div class="card-body">
            <p class="mb-2"><?= te('Wersja') ?> <strong><?= e(app_version()) ?></strong><?php if (!empty($status['commit'])): ?> <span class="text-muted">(<?= te('{commit} z {date}', ['commit' => $status['commit'], 'date' => (string) $status['commit_date']]) ?>)</span><?php endif; ?></p>
            <?php if (!$alive): ?>
                <p class="mb-0 text-muted"><?= th('Aktualizacja z panelu jest niedostępna: kontener <code>sysmon_updater</code> nie działa. Uruchom na serwerze <code>./run.sh</code>.') ?></p>
            <?php else: ?>
                <?php if ($state === 'error'): ?>
                    <div class="alert alert-danger"><?= e(td((string) $status['message'])) ?></div>
                <?php elseif ($pending): ?>
                    <p class="js-update-pending" aria-live="polite"><i class="fas fa-spinner fa-spin mr-2"></i><?= e($state === 'running' || $state === 'checking' ? td((string) $status['message']) : t('Czekam na kontener aktualizacji…')) ?></p>
                <?php elseif ($status): ?>
                    <p class="<?= $behind ? 'font-weight-bold' : '' ?>"><?= $behind ? tf('Jest nowa wersja{new_version}, zmian', ['new_version' => ($status['new_version'] !== '' && $status['new_version'] !== app_version() ? ' ' . e($status['new_version']) : '')]) . ': ' . $behind . '.' : e(td((string) $status['message'])) ?> <span class="text-muted font-weight-normal"><?= te('Sprawdzono') ?> <?= e((string) $status['time']) ?>.</span></p>
                <?php endif; ?>
                <?php if ($behind && !$pending): ?>
                    <ul class="list-unstyled border rounded p-2 mb-3" style="max-height:16rem;overflow:auto">
                        <?php foreach ($status['changes'] as $change): ?><li><span class="text-muted mr-2"><?= e($change['date']) ?></span><?= e($change['subject']) ?></li><?php endforeach; ?>
                    </ul>
                <?php endif; ?>
                <?php if (!$pending): ?>
                    <form method="post" action="index.php?page=settings" class="d-inline">
                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                        <?php if ($behind): ?><button type="submit" name="action" value="update_run" class="btn btn-primary mr-2" onclick="return confirm(<?= tj('Zaktualizować teraz? Portal będzie niedostępny przez chwilę (do kilku minut). Przed zmianą powstanie kopia bazy.') ?>)"><i class="fas fa-download mr-1"></i><?= te('Aktualizuj') ?></button><?php endif; ?>
                        <button type="submit" name="action" value="update_check" class="btn btn-default"><i class="fas fa-sync-alt mr-1"></i><?= te('Sprawdź aktualizacje') ?></button>
                    </form>
                <?php endif; ?>
                <p class="text-muted small mt-3 mb-0"><?= te('Aktualizacja zmienia pliki programu i dokłada brakujące tabele i kolumny. Dane, załączniki i hasła zostają. Gdy coś się nie uda, wraca poprzednia wersja razem z bazą.') ?></p>
            <?php endif; ?>
            <?php if ($history): ?>
                <details class="mt-3"><summary><?= te('Historia wersji') ?></summary><ul class="list-unstyled small mb-0 mt-2"><?php foreach ($history as $row): ?><li><?= e($row['applied_at']) ?> – <?= e($row['version']) ?><?= $row['commit_hash'] !== '' ? ' (' . e(substr($row['commit_hash'], 0, 7)) . ')' : '' ?></li><?php endforeach; ?></ul></details>
            <?php endif; ?>
        </div>
    </div>
    <?php if ($pending): ?><script>setTimeout(function again() { fetch(location.href, { cache: 'no-store' }).then(function () { location.replace('index.php?page=settings'); }).catch(function () { setTimeout(again, 3000); }); }, 3000);</script><?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

<?php

/**
 * Dostosowanie struktury bazy do wersji plików. Uruchamiają je install.sh i aktualizacja.
 * Migracje (app/lib/migrations.php) sprawdzają stan bazy i dokładają to, czego brakuje, więc działają z dowolnej starszej wersji.
 * Kod wyjścia różny od 0 = baza nie pasuje do kodu i aktualizacja musi się wycofać.
 *
 *   docker exec -u www-data sysmon_app php /var/www/app/cli/migrate.php [commit]
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

define('SYSMON_MIGRATING', true);

try {
    ob_start();
    require __DIR__ . '/../bootstrap.php';
    ob_end_clean();
    $pdo = db();

    // Część migracji celowo pomija błędy ("kolumna już istnieje"), dlatego na koniec sprawdzamy tabele wszystkich list.
    $missing = [];
    foreach (array_keys(entity_definitions()) as $type) {
        try {
            $pdo->query("SELECT 1 FROM `{$type}` LIMIT 1")->fetchAll();
        } catch (PDOException $e) {
            $missing[] = $type;
        }
    }
    if ($missing) {
        throw new RuntimeException('brakuje tabel: ' . implode(', ', $missing));
    }

    $version = app_version();
    $commit = preg_match('/^[0-9a-f]{7,40}$/', $argv[1] ?? '') ? $argv[1] : '';
    $last = $pdo->query('SELECT version, commit_hash FROM sysmon_versions ORDER BY id DESC LIMIT 1')->fetch() ?: ['version' => '', 'commit_hash' => ''];
    if ($last['version'] !== $version || ($commit !== '' && $last['commit_hash'] !== $commit)) {
        $pdo->prepare('INSERT INTO sysmon_versions (version, commit_hash) VALUES (?, ?)')->execute([$version, $commit]);
    }
    echo 'Baza zgodna z wersją ' . $version . ".\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'Migracja bazy nie powiodła się: ' . $e->getMessage() . "\n");
    exit(1);
}

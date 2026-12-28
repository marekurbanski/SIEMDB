<?php

/**
 * Skan głęboki wykrytych hostów - osobno od zwykłych skanów, kilka procesów naraz.
 *
 *   php deep-scan.php            rozdzielacz: liczy czekające hosty i uruchamia w tle tyle procesów, ile trzeba
 *                                (najwyżej tyle, ile ustawiono w Ustawieniach → Skan głęboki)
 *   php deep-scan.php --slot=N   jeden proces skanujący: bierze hosty z kolejki, aż się skończą
 *   php deep-scan.php --host=IP  jednorazowo skanuje podany host (musi być na liście wykrytych) i wypisuje wynik
 *
 * Harmonogram (scheduler.php) woła rozdzielacz co minutę i od razu po "Skanuj głęboko teraz".
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require dirname(__DIR__) . '/bootstrap.php';

$options = getopt('', ['slot:', 'host:']);
$pdo = db();
$config = deepscan_config();
$storage = scan_storage_dir();
$say = function (string $line): void {
    printf("[%s] skan głęboki: %s\n", date('Y-m-d H:i:s'), $line);
};

if (isset($options['host'])) {
    $stmt = $pdo->prepare('SELECT * FROM discovered_hosts WHERE ip = ? AND net = ""');
    $stmt->execute([(string) $options['host']]);
    $host = $stmt->fetch();
    if (!$host) {
        fwrite(STDERR, "Nie ma takiego adresu na liście wykrytych hostów.\n");
        exit(1);
    }
    $say($host['ip'] . ' → ' . deepscan_run_host($pdo, $host, $config, fn (string $line) => $say('  ' . $line)));
    exit(0);
}

if (!isset($options['slot'])) {
    @unlink($storage . '/deep-scan.flag');
    $due = deepscan_due_count($pdo, $config);
    if ($due === 0) {
        exit(0);
    }
    $want = min($config['workers'], $due);
    $started = 0;
    for ($slot = 1; $slot <= $config['workers'] && $started < $want; $slot++) {
        // Zajęte miejsce = proces z poprzedniego wywołania jeszcze pracuje; liczy się do limitu.
        $lock = @fopen($storage . '/deep-scan-' . $slot . '.lock', 'ce');
        if (!$lock) {
            continue;
        }
        $free = flock($lock, LOCK_EX | LOCK_NB);
        if ($free) {
            flock($lock, LOCK_UN);
        }
        fclose($lock);
        $started++;
        if ($free) {
            exec('php ' . escapeshellarg(__FILE__) . ' --slot=' . $slot . ' >> ' . (is_writable('/proc/1/fd/1') ? '/proc/1/fd/1' : '/dev/null') . ' 2>&1 &');
        }
    }
    exit(0);
}

$slot = max(1, min(16, (int) $options['slot']));
$lock = fopen($storage . '/deep-scan-' . $slot . '.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);   // to miejsce jest już zajęte
}
if ($slot > $config['workers']) {
    exit(0);   // zmniejszono liczbę procesów w ustawieniach
}

$deadline = time() + 3300;   // proces nie żyje wiecznie - po niespełna godzinie kończy, rozdzielacz uruchomi nowy
$count = 0;
while (time() < $deadline) {
    $host = deepscan_claim($pdo, $config);
    if (!$host) {
        break;
    }
    $summary = deepscan_run_host($pdo, $host, $config);
    $say(sprintf('[proces %d] %s%s → %s', $slot, $host['ip'], !empty($host['hostname']) ? ' (' . $host['hostname'] . ')' : '', $summary));
    $count++;
    $config = deepscan_config();   // zmiany ustawień działają bez restartu
    if ($slot > $config['workers']) {
        break;
    }
}
flock($lock, LOCK_UN);
exit(0);

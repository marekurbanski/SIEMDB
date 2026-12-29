<?php

/**
 * Po imporcie kopii części danych: hasła i klucze w zaimportowanych tabelach są zaszyfrowane kluczem portalu,
 * z którego pochodzi kopia. Ten skrypt przeszyfrowuje je na klucz tego portalu. Wywołuje go "./run.sh import":
 *   docker exec -i sysmon_app php /var/www/app/cli/rekey.php tabela1 tabela2 … < stary_klucz
 * Stary klucz przychodzi wejściem (nigdy w argumentach). Wartość, której stary klucz nie otwiera, zostaje bez zmian.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
ob_start();
require __DIR__ . '/../bootstrap.php';
ob_end_clean();

$old = base64_decode(trim((string) stream_get_contents(STDIN)), true);
if (!$old || strlen($old) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
    fwrite(STDERR, "Nieprawidłowy klucz z kopii.\n");
    exit(1);
}
if (hash_equals($old, scan_secret_key())) {
    echo "Klucz z kopii jest taki sam jak klucz portalu - nic do zrobienia.\n";
    exit(0);
}

/** Przeszyfrowuje wszystkie wartości „v1:…” w tekście (także wewnątrz JSON, gdzie ukośniki mają odwrotny ukośnik). */
$rekey = function (string $text, int &$done, int &$failed) use ($old): string {
    return (string) preg_replace_callback('~v1:(?:[A-Za-z0-9+=]|\\\\?/){40,}~', function ($m) use ($old, &$done, &$failed) {
        $escaped = str_contains($m[0], '\\/');
        $raw = base64_decode(substr(str_replace('\\/', '/', $m[0]), 3), true);
        $plain = $raw !== false && strlen($raw) > SODIUM_CRYPTO_SECRETBOX_NONCEBYTES
            ? sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $old) : false;
        if ($plain === false) {
            // Wartość zapisana już kluczem tego portalu (np. dopisana po imporcie) jest w porządku - nie liczy się jako błąd.
            if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES
                || sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), scan_secret_key()) === false) {
                $failed++;
            }
            return $m[0];
        }
        $done++;
        $new = scan_encrypt($plain);
        return $escaped ? str_replace('/', '\\/', $new) : $new;
    }, $text);
};

$pdo = db();
$known = array_flip($pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'")->fetchAll(PDO::FETCH_COLUMN));
$total = $bad = 0;
foreach (array_slice($argv, 1) as $table) {
    if (!isset($known[$table])) {
        continue;
    }
    $cols = $pdo->prepare("SELECT column_name, column_key FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?
        AND (data_type IN ('char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext', 'json') OR column_key = 'PRI') AND extra NOT LIKE '%GENERATED%'");
    $cols->execute([$table]);
    $pk = $text = [];
    foreach ($cols->fetchAll(PDO::FETCH_NUM) as [$name, $key]) {
        if ($key === 'PRI') {
            $pk[] = $name;
        } else {
            $text[] = $name;
        }
    }
    if (!$pk || !$text) {
        continue;
    }
    $where = implode(' OR ', array_map(fn ($c) => "`{$c}` LIKE '%v1:%'", $text));
    $rows = $pdo->query('SELECT ' . implode(', ', array_map(fn ($c) => "`{$c}`", [...$pk, ...$text])) . " FROM `{$table}` WHERE {$where}")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $row) {
        $set = [];
        foreach ($text as $col) {
            if ($row[$col] === null) {
                continue;
            }
            $done = 0;
            $value = $rekey((string) $row[$col], $done, $bad);
            if ($done > 0) {
                $set[$col] = $value;
                $total += $done;
            }
        }
        if ($set) {
            $sql = "UPDATE `{$table}` SET " . implode(', ', array_map(fn ($c) => "`{$c}` = ?", array_keys($set))) . ' WHERE ' . implode(' AND ', array_map(fn ($c) => "`{$c}` <=> ?", $pk));
            $pdo->prepare($sql)->execute([...array_values($set), ...array_map(fn ($c) => $row[$c], $pk)]);
        }
    }
}
echo "Przeszyfrowano zapisanych haseł i kluczy: {$total}" . ($bad > 0 ? ", nie udało się otworzyć: {$bad} (zostały bez zmian)" : '') . ".\n";

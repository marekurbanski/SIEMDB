<?php

/**
 * Odświeża listę tekstów interfejsu (app/lang/_sources.php) i pokazuje, czego brakuje w plikach języków.
 *   docker exec sysmon_app php /var/www/app/cli/lang-scan.php [--check] [--missing=en]
 * --check: nic nie zapisuje, kończy się kodem 1, gdy lista jest nieaktualna albo brakuje tłumaczeń.
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}
ob_start();
require_once __DIR__ . '/../bootstrap.php';
ob_end_clean();

$options = getopt('', ['check', 'missing:']);
$root = dirname(__DIR__);
$public = is_dir(dirname($root) . '/html') ? dirname($root) . '/html' : dirname($root) . '/public';
$found = [];
$add = function (string $text, string $file) use (&$found): void {
    if ($text === '„' || $text === '”' || preg_match('/\p{L}/u', $text)) {
        $found[$text][$file] = true;
    }
};

// PHP: pierwszy argument t() / te() / th() / tf() / tj() / tm(), gdy jest zwykłym napisem.
$list = [];
foreach ([$root, $public] as $dir) {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $f) {
        $path = (string) $f;
        if (!str_contains($path, '/storage/') && !str_contains($path, '/downloads/') && in_array($f->getExtension(), ['php', 'js'], true)) {
            $list[] = $path;
        }
    }
}
sort($list);
foreach ($list as $path) {
    $name = str_starts_with($path, $root) ? substr($path, strlen($root) + 1) : 'public/' . substr($path, strlen($public) + 1);
    if (str_starts_with($name, 'lang/') || $name === 'cli/lang-scan.php') {
        continue;
    }
    $code = (string) file_get_contents($path);
    if (str_ends_with($path, '.js')) {
        preg_match_all("~(?<![\\w.$])TE?\\(\\s*(?:'((?:[^'\\\\\\n]|\\\\.)*)'|\"((?:[^\"\\\\\\n]|\\\\.)*)\")~u", $code, $m, PREG_SET_ORDER);
        foreach ($m as $x) {
            $add(stripcslashes($x[1] !== '' ? $x[1] : $x[2]), $name);
        }
        continue;
    }
    $tokens = array_values(array_filter(token_get_all($code), fn ($tok) => !is_array($tok) || !in_array($tok[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
    foreach ($tokens as $i => $tok) {
        if (is_array($tok) && $tok[0] === T_STRING && in_array($tok[1], ['t', 'te', 'th', 'tf', 'tj', 'tm'], true) && ($tokens[$i + 1] ?? '') === '('
            && is_array($tokens[$i + 2] ?? '') && $tokens[$i + 2][0] === T_CONSTANT_ENCAPSED_STRING
            && !(is_array($tokens[$i - 1] ?? '') && in_array($tokens[$i - 1][0], [T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON], true))) {
            $raw = $tokens[$i + 2][1];
            $add($raw[0] === "'" ? str_replace(["\\'", '\\\\'], ["'", '\\'], substr($raw, 1, -1)) : stripcslashes(substr($raw, 1, -1)), $name);
        }
    }
}

// Teksty tłumaczone przez zmienną: menu i definicje elementów.
$GLOBALS['sysmon_i18n_collect'] = true;
$GLOBALS['sysmon_i18n_used'] = [];
i18n_definitions(entity_definitions_source());
foreach (array_keys($GLOBALS['sysmon_i18n_used']) as $text) {
    $add((string) $text, 'config/entities.php');
}
$GLOBALS['sysmon_i18n_used'] = [];
foreach ([menu_items_all()] as $items) {
    menu_filter($items, []);
}
foreach (array_keys($GLOBALS['sysmon_i18n_used']) as $text) {
    $add((string) $text, 'lib/layout.php');
}

ksort($found, SORT_STRING);
$found = array_map(fn ($f) => array_keys($f), $found);
$out = "<?php\n\n// Lista tekstów interfejsu: tekst polski => pliki. Tworzy ją app/cli/lang-scan.php - nie edytuj ręcznie.\nreturn [\n";
foreach ($found as $text => $where) {
    $out .= '    ' . var_export((string) $text, true) . " => ['" . implode("', '", $where) . "'],\n";
}
$out .= "];\n";
$target = $root . '/lang/_sources.php';
$stale = !is_file($target) || file_get_contents($target) !== $out;
if (!isset($options['check']) && $stale) {
    file_put_contents($target, $out);
}

echo count($found) . " tekstów" . ($stale ? (isset($options['check']) ? ', lista NIEAKTUALNA' : ', lista zapisana') : ', lista aktualna') . "\n";
$bad = isset($options['check']) && $stale;
foreach (i18n_languages() as $lang => $meta) {
    if ($lang === I18N_DEFAULT) {
        continue;
    }
    $phrases = i18n_file($lang)['phrases'] ?? [];
    $missing = array_values(array_filter(array_map('strval', array_keys($found)), fn ($s) => ($phrases[$s] ?? '') === ''));
    $unused = array_diff(array_map('strval', array_keys($phrases)), array_map('strval', array_keys($found)));
    $broken = array_filter(array_map('strval', array_keys($phrases)), fn ($s) => $phrases[$s] !== '' && i18n_placeholders($s) !== i18n_placeholders($phrases[$s]));
    echo "{$lang}: brakuje " . count($missing) . ', nieużywane ' . count($unused) . ', złe pola w klamrach ' . count($broken) . "\n";
    foreach ($broken as $s) {
        echo "  ! {$s}\n";
    }
    if (($options['missing'] ?? '') === $lang) {
        foreach ($missing as $s) {
            echo $s . "\n";
        }
    }
    $bad = $bad || $broken || (isset($options['check']) && $missing);
}
exit($bad ? 1 : 0);

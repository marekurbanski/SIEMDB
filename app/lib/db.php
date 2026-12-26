<?php

require_once __DIR__ . '/device_store.php';
require_once __DIR__ . '/device_router.php';

function db(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $host = getenv('DB_HOST') ?: '127.0.0.1';
    $name = getenv('DB_NAME') ?: 'sysmon';
    $user = getenv('DB_USER') ?: 'sysmon';
    $pass = getenv('DB_PASS') ?: 'sysmon_pass';
    $port = (int) (getenv('DB_PORT') ?: 3306);

    $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
    $pdo = new DevicePDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::MYSQL_ATTR_INIT_COMMAND => 'SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci',
    ]);
    $pdo->exec('SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci');

    // Jedna strefa czasowa dla PHP i MySQL (daty skanów, wykresy). Zmiana: zmienna APP_TZ.
    $tz = getenv('APP_TZ') ?: 'Europe/Warsaw';
    try {
        date_default_timezone_set($tz);
        $pdo->prepare('SET time_zone = ?')->execute([$tz]);
    } catch (Throwable $e) {
        date_default_timezone_set('UTC');
    }

    return $pdo;
}


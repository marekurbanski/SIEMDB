<?php
// Odbiór danych od agentów w trybie listen (portal pobiera) - uruchamiane przez scheduler co minutę.
require __DIR__ . '/../bootstrap.php';

foreach (relay_pull_listen_agents() as $line) {
    echo '[' . date('Y-m-d H:i:s') . '] ' . $line . "\n";
}

<?php

declare(strict_types=1);

/**
 * Sonda: ten sam kod skanów co portal, ale bez bazy, sesji i migracji.
 * Funkcje zapisujące do bazy są wczytane (dzielą pliki z kodem zbierającym), lecz sonda ich nie wywołuje -
 * w trybie zbierania wynik skanu trafia do odesłania przez API zamiast do zapisu.
 */

ini_set('default_charset', 'UTF-8');
date_default_timezone_set(getenv('APP_TZ') ?: (getenv('TZ') ?: 'Europe/Warsaw'));

foreach ([
    'lib/i18n.php', 'lib/i18n_stored.php', 'config/entities.php', 'lib/db.php', 'lib/helpers.php', 'lib/device_components.php', 'lib/agent_import.php', 'lib/vlans.php', 'lib/metrics.php', 'lib/esxi_parse.php',
    'lib/links.php', 'lib/netdev.php', 'lib/oui_vendors.php', 'lib/fingerprint.php', 'lib/discovery.php', 'lib/l2.php', 'lib/availability.php', 'lib/wifi.php', 'lib/agent_block.php',
    'lib/discovery_assign.php', 'lib/versions.php', 'lib/scan_core.php', 'lib/scan_hop.php', 'lib/telnet.php', 'lib/snmp.php', 'lib/winrm.php', 'lib/scan_hosts.php', 'lib/scan_network.php', 'lib/rce.php',
    'lib/projects.php', 'lib/sim.php', 'lib/tasks.php', 'lib/documents.php',
] as $file) {
    require_once __DIR__ . '/' . $file;
}

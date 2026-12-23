<?php

declare(strict_types=1);

require_once __DIR__ . '/lib/errors.php';
// Biblioteki PHP z obrazu Dockera (Composer, poza katalogiem kodu) - na razie tylko klient API Claude dla asystenta AI.
if (is_file('/opt/siemdb/vendor/autoload.php')) {
    require_once '/opt/siemdb/vendor/autoload.php';
}
ini_set('default_charset', 'UTF-8');
if (!headers_sent()) {
    header('Content-Type: text/html; charset=UTF-8');
}

require_once __DIR__ . '/lib/session.php';
session_begin();

require_once __DIR__ . '/lib/updates.php';
update_maintenance_guard();

require_once __DIR__ . '/lib/i18n.php';
require_once __DIR__ . '/lib/i18n_stored.php';
require_once __DIR__ . '/config/entities.php';
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/migrations.php';
require_once __DIR__ . '/lib/auth.php';
require_once __DIR__ . '/lib/helpers.php';
require_once __DIR__ . '/lib/agent_import.php';
require_once __DIR__ . '/lib/vlans.php';
require_once __DIR__ . '/lib/metrics.php';
require_once __DIR__ . '/lib/esxi_parse.php';
require_once __DIR__ . '/lib/links.php';
require_once __DIR__ . '/lib/panels.php';
require_once __DIR__ . '/lib/entity_panels.php';
require_once __DIR__ . '/lib/entity_form.php';
require_once __DIR__ . '/lib/relations.php';
require_once __DIR__ . '/lib/relations_ui.php';
require_once __DIR__ . '/lib/netdev.php';
require_once __DIR__ . '/lib/paths.php';
require_once __DIR__ . '/lib/permissions.php';
require_once __DIR__ . '/lib/profiles.php';
require_once __DIR__ . '/lib/passwords.php';
require_once __DIR__ . '/lib/messaging.php';
require_once __DIR__ . '/lib/feedback.php';
require_once __DIR__ . '/lib/notifications.php';
require_once __DIR__ . '/lib/monitors.php';
require_once __DIR__ . '/lib/backup.php';
require_once __DIR__ . '/lib/tags.php';
require_once __DIR__ . '/lib/accesses.php';
require_once __DIR__ . '/lib/peek.php';
require_once __DIR__ . '/lib/oui_vendors.php';
require_once __DIR__ . '/lib/fingerprint.php';
require_once __DIR__ . '/lib/packages.php';
require_once __DIR__ . '/lib/discovery.php';
require_once __DIR__ . '/lib/power.php';
require_once __DIR__ . '/lib/l2.php';
require_once __DIR__ . '/lib/search.php';
require_once __DIR__ . '/lib/diagram.php';
require_once __DIR__ . '/lib/availability.php';
require_once __DIR__ . '/lib/listtools.php';
require_once __DIR__ . '/lib/settings.php';
require_once __DIR__ . '/lib/logs.php';
require_once __DIR__ . '/lib/totp.php';
require_once __DIR__ . '/lib/device_components.php';
require_once __DIR__ . '/lib/noc.php';
require_once __DIR__ . '/lib/projects.php';
require_once __DIR__ . '/lib/sim.php';
require_once __DIR__ . '/lib/tasks.php';
require_once __DIR__ . '/lib/documents.php';
require_once __DIR__ . '/lib/licenses.php';
require_once __DIR__ . '/lib/wifi.php';
require_once __DIR__ . '/lib/cleanup.php';
require_once __DIR__ . '/lib/agent_block.php';
require_once __DIR__ . '/lib/discovery_assign.php';
require_once __DIR__ . '/lib/scopefilter.php';
require_once __DIR__ . '/lib/reach.php';
require_once __DIR__ . '/lib/versions.php';
require_once __DIR__ . '/lib/versions_ui.php';
require_once __DIR__ . '/lib/api.php';
require_once __DIR__ . '/lib/probe.php';
require_once __DIR__ . '/lib/relay_crypto.php';
require_once __DIR__ . '/lib/relay.php';
require_once __DIR__ . '/lib/relay_nets.php';
require_once __DIR__ . '/lib/relay_update.php';
require_once __DIR__ . '/lib/relay_build.php';
require_once __DIR__ . '/lib/term.php';
require_once __DIR__ . '/lib/relay_tunnel.php';
require_once __DIR__ . '/lib/device_routes.php';
require_once __DIR__ . '/lib/rce.php';
require_once __DIR__ . '/lib/rce_variables.php';
require_once __DIR__ . '/lib/rce_ui.php';
require_once __DIR__ . '/lib/portal_metrics.php';
require_once __DIR__ . '/lib/scan_limits.php';
require_once __DIR__ . '/lib/health.php';
require_once __DIR__ . '/lib/scan_accounts.php';
require_once __DIR__ . '/lib/geo.php';
require_once __DIR__ . '/lib/ipam.php';
require_once __DIR__ . '/lib/apidocs.php';
require_once __DIR__ . '/lib/help.php';
require_once __DIR__ . '/lib/cve.php';
require_once __DIR__ . '/lib/cve_distro.php';
require_once __DIR__ . '/lib/cve_eol.php';
require_once __DIR__ . '/lib/cve_ui.php';
require_once __DIR__ . '/lib/scan_core.php';
require_once __DIR__ . '/lib/telnet.php';
require_once __DIR__ . '/lib/snmp.php';
require_once __DIR__ . '/lib/scan_hop.php';
require_once __DIR__ . '/lib/scan_access.php';
require_once __DIR__ . '/lib/ai.php';
require_once __DIR__ . '/lib/winrm.php';
require_once __DIR__ . '/lib/discovery_neighbors.php';
require_once __DIR__ . '/lib/deepscan.php';
require_once __DIR__ . '/lib/discovery_sync.php';
require_once __DIR__ . '/lib/hostmerge.php';
require_once __DIR__ . '/lib/vmmerge.php';
require_once __DIR__ . '/lib/host_nets.php';
require_once __DIR__ . '/lib/scan_hosts.php';
require_once __DIR__ . '/lib/scan_network.php';
require_once __DIR__ . '/lib/siem.php';
require_once __DIR__ . '/lib/siem_tools.php';
require_once __DIR__ . '/lib/netsec.php';
require_once __DIR__ . '/lib/syslog_routes.php';
require_once __DIR__ . '/lib/zones.php';
require_once __DIR__ . '/lib/found_by.php';
require_once __DIR__ . '/lib/portal_scan.php';
require_once __DIR__ . '/lib/tls.php';
require_once __DIR__ . '/lib/layout.php';

run_migrations();

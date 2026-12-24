# System logs

<!-- grupa: Settings | opis: The event log: logins, clicks, data changes, scans, relay, RCE. Filters, sending to syslog and archive time. -->

The menu **Settings → Logs → Event log** (administrator only) shows every event in the system:

| Category | What it records |
|---|---|
| Sign in | successful logins, logouts, failed attempts |
| Clicks and pages | every page opened |
| Data changes | every form action (save, delete, add); the log has only field names, never values |
| Scans | start and end of a device scan, duration, result |
| Relay agents | rejected agent connections (wrong token, cut off), accepted data |
| RCE | the result of every script run |
| Settings | changes to the log settings |
| WAF (mod_security) | OWASP CRS rule matches in requests to the portal: rule number and description, URL, sender IP |
| Web server | warnings and errors from the portal's Apache and PHP |

## Filters

Category, level (info / warning / error), who (user or agent), search in the content, date range.
Event details are expanded with the “data” button. The content of events is always in Polish.

## Where logs are sent

The top of the page says where the logs go. Events are always saved locally in the database.
If a syslog server (host, port, UDP or TCP) is given in **Settings → General → Logs and syslog**, every event is also sent there
in the syslog format (program `sysmon`, category in brackets).

## Portal web server and mod_security

The portal has a built-in mod_security with the OWASP CRS rules. By default it **only detects and logs** (it blocks nothing).
Rule matches and Apache/PHP warnings go to this log (categories “WAF (mod_security)” and “Web server”)
and to the syslog server from Settings (program `sysmon`, category `waf` or `web`), and from there to the SIEM. Form field values
(e.g. passwords) are removed – the log keeps the rule number, description, URL and sender IP.

- On/off: **Settings → General → Logs and syslog → Portal web server logs**.
- Mode: the `SIEMDB_WAF` variable in the `.env` file – `DetectionOnly` (default), `On` (blocks attacks), `Off` (disabled); then `./run.sh start`.
- The body of scan results from agents and the API, and of RCE and remediation scripts, is not inspected (by nature it contains commands);
  the URL and headers of these requests are.
- At most 300 entries per minute go to this log; the rest goes only to syslog.

## Retention

**Settings → General → Logs and syslog → Local archive – days.** Older entries are deleted during cleanup
(once a day or with the “Clean up now” button). 0 means no limit. Syslog is not deleted - the syslog server keeps it.

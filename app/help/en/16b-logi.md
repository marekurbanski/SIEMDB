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

## Filters

Category, level (info / warning / error), who (user or agent), search in the content, date range.
Event details are expanded with the “data” button. The content of events is always in Polish.

## Where logs are sent

The top of the page says where the logs go. Events are always saved locally in the database.
If a syslog server (host, port, UDP or TCP) is given in **Settings → General → Logs and syslog**, every event is also sent there
in the syslog format (program `sysmon`, category in brackets).

## Retention

**Settings → General → Logs and syslog → Local archive – days.** Older entries are deleted during cleanup
(once a day or with the “Clean up now” button). 0 means no limit. Syslog is not deleted - the syslog server keeps it.

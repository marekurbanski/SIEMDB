# Security and incidents (SIEM)
<!-- grupa: Data and views | opis: Security tools on Linux hosts, OpenSearch Security Analytics, incidents and the tasks made from them. -->

## How it works

The agent on a Linux host sends new log entries to the portal: every minute when it runs from cron (`sysmon-agent.sh --security-install`), or on every scan when the logs are collected by the SSH scan. The portal passes them to rsyslog, rsyslog to Logstash, and Logstash stores them in OpenSearch. The Security Analytics module compares them with rules; about every 20 seconds the portal fetches what it found and turns it into **incidents**.

Eight failed SSH logins from one address within 5 minutes are a password-guessing attempt, and a successful login from that address within 15 minutes of such a series is a critical incident. An SSH scan with root also refreshes the agent copy installed in cron, so there is no need to install it again after a portal update. A host the portal does not scan over SSH needs `--security-install` to be run again. Attempts on a server that accepts only keys and entries merged by rsyslog (“message repeated”) count too. An internet address that tries a few passwords on many servers is counted together. A host that sends logs through rsyslog (without the agent) has the same detection, plus password guessing for mail (Dovecot, Postfix), FTP and the Asterisk phone system.

**Installation.** `./install.sh` asks whether to install the SIEM (Enter = yes; with less than 3 GB of free RAM or 10 GB of disk space the default is no). It then installs OpenSearch, Logstash and rsyslog on the same server, picks free ports (if 514 is taken, it suggests another one) and connects the portal by itself: the OpenSearch connection, sending the portal logs, the address for devices, log retention and detection. Later: `./install.sh --siem`. For separate servers use the installers in the `siem/` directory.

**Detectors and daily indices.** A detector does not work on the alias of all days (`siem-linux`) but on `siem-detect-linux`, `siem-detect-tools` and `siem-detect-network`. Every minute the portal points these aliases at the newest daily index. OpenSearch did not match new entries when an alias covered several daily indices. Entries that land in an older index after the day changes (very late ones) are not checked by the detectors.

## Tools on the host

The **Security** tab of a server or virtual machine shows what is on the host. An administrator selects the tools there.

- **Selecting a tool that is missing installs additional packages on the host.** The agent does this at its next connection.
- A tool found on the host is only read. The **Configure** button lets the agent set it up.
- Clearing a tool stops data collection. The package stays.
- A disabled SELinux is switched to logging only (permissive). You have to restart the host yourself afterwards.
- **WAF** (Apache or nginx): mod_security with OWASP CRS rules, in detection-only mode (`DetectionOnly`) – it blocks nothing. Before reloading the server the agent tests the configuration (`apache2ctl configtest`, `nginx -t`) and rolls the change back if the test fails. Rule hits from the server's error log go to the SIEM; an attack according to CRS (rule 949110) raises the incident “mod_security – attack on the web server”. Blocking (`SecRuleEngine On`) is switched on by the administrator. For nginx the module is in the Debian and Ubuntu repositories; on other distributions the agent reports the missing package.
- **Fail2ban**: detects addresses that guess SSH passwords or attack the web server (Apache and nginx jails when the server is on the host) and only reports them (`banaction = dummy`) – no address is blocked, so neither the portal's scanner nor the administrator can be locked out. A ban from a web server jail raises an incident; an SSH ban stays a log because it duplicates the “many failed SSH logins” rule. Fail2ban installed earlier by the administrator is only read.
- **Recommended for this host**: the tab suggests missing tools – a WAF when Apache or nginx runs on the host, plus Fail2ban and auditd. The AI analysis sees the same gaps and suggests what to enable on which host.
- Falco and osquery are only in their vendors’ repositories. Wazuh is only read.

On a host with the cron agent, collection has to be switched on once with the command shown in that tab (as root). A host scanned over SSH (from the portal, a probe or a relay agent) needs nothing: at every scan the agent checks its privileges in the order **root account → sudo without a password → sudo with the scan account password**, reports the tools and installs the selected ones in the background (the next scan shows the result). Saving changes requests an SSH scan at once. Without root and without working sudo the tools are not installed and the scan reports a warning. The password goes only to sudo's input – it is not in the command, in the scan log or on the host's disk; a failed attempt is not repeated within that scan (protection against account lockout). It works on Linux (Proxmox too); not on ESXi or Windows.

### Host system logs

Tools are not everything: the Linux detection rules (SSH logins, sudo, account changes) need the host's system logs. The same **Security** tab shows whether they arrive (latest entry within a day – “received”) and, if not, gives commands to run on the host as root: they install rsyslog if it is missing and send all logs over TCP to the portal's rsyslog address, with a queue on the host's disk (up to 256 MB) for when the portal is unreachable. The last command sends a test entry. The host is recognised by the sender address and, when that does not match (NAT, several addresses), by its host name. The portal checks this at every detection fetch.

**Event time from another time zone.** The commands send logs in RFC 5424 format, with time and time zone. Devices and servers that send the old format (RFC 3164, time without a zone) and run in a different time zone than the SIEM (e.g. UTC) get the time of receipt instead of a time shifted by whole hours; the difference in seconds is in the `clock_skew_s` field. Entries delayed for another reason (e.g. from the sender's queue) keep their own time.

### Web server: scans and attacks (mod_security)

An Apache server with mod_security and the OWASP CRS rules can send its error log to the SIEM. The portal makes two kinds of incidents from it:

- **Web server scan attempt (request to the IP address)**, low level. Someone opened the server by its bare IP address or by a name the server does not serve. This is how automated scanners usually start. This incident is always reported, even when the rules start at a higher level.
- **mod_security – attack on a web server**, medium level. The CRS rules judged the request to be an attack (score above the threshold, rule 949110). This incident follows the selected rule level.

One open incident per server and kind collects further hits (counter, last source address and a sample request). Other CRS rule hits stay ordinary logs in the SIEM.

For this to work, Apache needs a default site for the IP address and unknown names. That site shows nothing (403/404) and blocks nothing, but logs every request as a possible scan. It also writes the whole request to the mod_security audit log, which stays on the server. File `/etc/apache2/sites-available/000-catchall.conf` (enable it with `a2ensite 000-catchall`; the name starts with `000` so the site comes first):

```apache
<VirtualHost *:80>
    ServerName catchall.invalid
    DocumentRoot /var/www/catchall
    ErrorLog ${APACHE_LOG_DIR}/catchall-error.log
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,PORTAL_ADDRESS" "id:1100,phase:1,pass,nolog,ctl:auditEngine=On,ctl:forceRequestBodyVariable=On"
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,PORTAL_ADDRESS" "id:1101,phase:2,pass,log,severity:NOTICE,tag:'siemdb-catchall',msg:'SIEMDB catchall: request to IP address or unknown host name (possible scan)',logdata:'%{REQUEST_METHOD} host=%{REQUEST_HEADERS.Host} uri=%{REQUEST_URI} ua=%{REQUEST_HEADERS.User-Agent} body=%{REQUEST_BODY}'"
</VirtualHost>
<Directory /var/www/catchall>
    Options None
    AllowOverride None
    Require all granted
</Directory>
```

For port 443 add a second, identical `<VirtualHost *:443>` block with `SSLEngine on`, a certificate (e.g. `ssl-cert-snakeoil`) and rules numbered 1102 and 1103. Create the empty directory `/var/www/catchall`. `PORTAL_ADDRESS` is the address the SIEMDB portal scans from, so its own scans are not reported.

rsyslog sends the Apache error log to the SIEM (a file in `/etc/rsyslog.d/`, address and port of the SIEM rsyslog from Settings → SIEM):

```
module(load="imfile")
ruleset(name="apache_siemdb") {
    action(type="omfwd" target="ADDRESS" port="PORT" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*error.log" Tag="apache-error:" Facility="local1" Severity="warning" freshStartTail="on" ruleset="apache_siemdb")
```

### Web server: access.log

mod_security only reports requests that the CRS rules judged to be an attack. So that the SIEM also sees file downloads and address guessing, the server sends its access log as program `apache-access` (or `nginx-access`). File `/etc/rsyslog.d/92-access-siemdb.conf` (put in your portal address and port):

```
module(load="imfile")
ruleset(name="siemdbAccess") {
    action(type="omfwd" target="192.0.2.10" port="5514" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*access.log" Tag="apache-access:" Facility="local1" Severity="info" freshStartTail="on" ruleset="siemdbAccess")
```

If another rsyslog file already loads `imfile`, remove the first line. Address parameters with a password, token or session are hidden in the SIEM. The portal turns these logs into five kinds of incidents, a separate one for each attacking address:

- **web server returned a sensitive file**, level high, at once: a 200 answer to `.env`, `.git`, `.inc`, `.md`, copies, backup archives, keys and configuration files. A site that answers 200 to every unknown address triggers it too – best block such files in the web server.
- **break-in attempt on a web server**, level high, by default from the first request: the address carries an attack payload – SQL injection, XSS, path traversal, command execution (also Log4Shell and Shellshock in the browser header), SSRF, SSTI. When mod_security reported the same request, both go to one incident.
- **web server attacks from one address**, level medium: probing for sensitive files, addresses of known holes, panels and APIs the server does not have (WordPress, phpMyAdmin, swagger – only on a 4xx answer), scanning tools. By default from 5 requests in 10 minutes.
- **many login attempts on a website**, level medium: by default from 20 POST requests to a login page or 401 answers in 10 minutes.
- **scanning of web server addresses**, level medium: by default from 30 answers 400, 403, 404 or 405 in 10 minutes, or at once when one internet address asks for 60 different page addresses in a minute (this also catches sites that answer 200 to everything). The series is not counted for private addresses, because that is what a reverse proxy looks like.

You change the thresholds in **Settings → SIEM**, in the reactions part. The `attack_class` field of an event says what was recognised (e.g. `sqli`, `traversal`, `scanner_tool`).

All attacks (also from mod_security and password guessing on devices) get a separate incident for each source address, so an automation can block every attacker. From MikroTik the SIEM also counts failed L2TP and IPsec connections.

**Attempts to get into the router and the VPN (MikroTik).** An alarm is raised by eight failed attempts from one address in 5 minutes or twenty in an hour (slow guessing). Counted are: a wrong router password (Winbox, SSH, WebFig, API, Telnet, FTP), a wrong user password for L2TP, PPTP, SSTP and OpenVPN, a wrong IPsec pre-shared key and failed IKEv2 authentication. A successful login after such a series is a critical incident – a successful VPN connection too. Separate medium-level incidents:

- **VPN probing**: eight rejected IPsec encryption proposals from one address in 5 minutes (this is what a VPN scanner without the key looks like);
- **port scan**: within 5 minutes the router firewall dropped connections from one address to at least 15 different ports or addresses. It needs the dropping rule to be marked: `log=yes log-prefix=siemdb-drop` (the command is in the device's **Security** tab). Single firewall lines are not stored, only the detected scan reaches the SIEM.

With a wrong L2TP password the router does not give the address in the same line. The SIEM takes it from the line about the start of the connection, but only when exactly one address was connecting in the last 30 seconds – otherwise the incident has no address and blocks nobody. After the update paste the commands from the **Security** tab once more, because the topics `l2tp` and `firewall` were added.

What the router does not log: failed WireGuard attempts. The sender address of a single packet can be forged, so before blocking automatically after a port scan add your own public addresses to an exclusion group.

## Routers, switches and firewalls

Nothing is installed on these devices. The portal watches them in three ways and shows the result in `Network → Network security` and in the device’s **Security** tab.

- **Configuration changes.** Every scan compares the configuration with the previous one. A change creates an incident with the list of added and removed lines. Changes to address lists, DHCP leases and static DNS only go to the history, unless the address list lets traffic through the firewall. The history keeps the last 100 versions per device. On the device card's Configuration tab, the version table has a “Show” button (the whole version); after you tick exactly two versions, “Compare” shows them side by side: removed, added and changed blocks are joined by connectors and both panes scroll together.
- **Dangerous settings.** For example management access or DNS open to the internet, Telnet, SNMP with the `public` community, no firewall. The **Accept** button means it should stay that way. The incident closes by itself once everything is fixed or accepted.
- **Logs.** The device sends them to the portal or to a relay agent, depending on which one can see it. Incidents are created by: 8 failed logins from one address within 5 minutes, a successful login after such a series, an account change, a restart, an attack detected by FortiGate and a login from a new address. During the first week the portal learns the addresses and reports only those from the internet.

To enable logs, paste the commands from the device’s **Security** tab on the device. The portal fills in the right address and port. A device behind a relay agent sends logs to the agent, which passes them to the portal through the tunnel; when the tunnel is down, the logs wait at the agent. All addresses are listed in `Settings → SIEM`, under **Where to send logs**, where you can also enter an address the portal does not know. The `siemdb-number` tag tells the portal which device it is.

The assessment needs the full configuration: MikroTik and FortiGate over SSH, Cisco with a privilege 15 account. A scan over the REST API or SNMP does not provide it. Syslog is neither encrypted nor signed, so send it only over the internal network or a VPN.

## First-time setup

1. **Settings → General**: rsyslog address, TCP protocol.
2. **Settings → SIEM**: OpenSearch address, login, password and certificate, then **Test connection**.
3. **Start detection**. The portal creates the rules and detectors itself.
4. Under **Incident response** choose from which level a task is created, in which project, and which notifications to send. Several can be ticked at once, e.g. e-mail and SMS: every new incident from the chosen level goes out through all of them. The **E-mail / SMS** block in automations uses the same notifications when “notifications about new incidents (SIEM settings)” is chosen – changing recipients in one place works everywhere.

## Incidents

The same finding on the same host raises the counter of the open incident. After closing, the next finding creates a new one. The task has the device assigned, but no person.

The incident list (Open and All) refreshes itself every 30 seconds. The most important open incidents are also on the **Monitor (screen)** – with the device's CPU, RAM and disk and the number of agents scanning it: local (agent on the host) and remote (portal, probe, relay agent). The **Portal load (24 h)** card on that screen shows the CPU, RAM, disk, load and network of the server the portal runs on (a sample every minute, 30 days of history) and the number of database connections. The third chart shows running agents: local (agents on hosts that reported in the last hour) and remote (relay agents and probes heard from in the last 10 minutes). The fourth chart shows scans in progress (instances running in parallel): portal device scans, portal deep scan, and scans and RCE jobs in relay agents (reported since agent 2.1.8; it scans up to 10 devices at once, variable `SYSMON_SCAN_WORKERS`, at most 100). Agents on hosts run briefly from cron, so for them the chart only shows how many reported in the last hour.

Minor alerts (low level) from commands run by the SIEMDB scan itself do not create incidents; medium and higher ones always do. A closed minor alert without an attacker address does not come back as a new incident for 24 hours – further hits are added to the closed one. When the level of an open incident rises, notifications and automations with a higher threshold run for it once more.

On every incident list you can select rows and choose **Bulk change**: **Set status** (a note is required for “mitigated” and “risk accepted”; an empty note does not erase existing ones), **Set level** (a later detection with a higher level raises it again) or **Delete incidents** (administrators only, any status). Only incidents you may edit are changed. If the problem of a deleted incident still exists, the next detection creates a new one – a way to make the portal check it again.

An incident is visible to those who can see the device and have **Incidents** enabled in their profile (by default only the administrator). Passwords in commands are masked, but logs may contain other sensitive data.

### Change of installed packages

The portal also raises an incident when the agent sends a package list different from the previous one (added, removed, changed versions). The level – or “do not report” – is chosen in the **Incident response** section; the default is “low”. One open incident per host collects further changes, and the full history is in the host's “Versions and software” tab. This incident does not need OpenSearch.

### The portal's own logins

The portal and relay agents log in to devices on every scan, so SSH logs constantly show successful logins such as `Accepted password for <user> from <address>`. In the **The portal's own logins** section enter the addresses the portal and agents connect from (one IP address or CIDR network per line, optionally followed by a space and a description). The portal also learns them by itself: a successful login with the scan user during the portal's scan of that device (up to 5 minutes before the scan ends) adds the address to the **Learned automatically** list. The portal's own network scans are skipped in the same way: when the portal host has auditd, `nmap` started by the portal (network scan, deep scan, availability check) does not create a “HackTool Execution” incident. Only exactly the same command at the same moment counts – any other run of such a program is reported.

A successful login from such an address with the user the portal or an agent scans that device with raises no incident, and the AI analysis (general and incident) is told it is a normal scan. Failed logins from these addresses and logins with other users are still reported. Close already open incidents about such logins by hand.

**Why an automation did or did not do something:** in the incident, on the “Overview” tab, the “Automation runs” list is at the bottom. The link opens the run step by step.

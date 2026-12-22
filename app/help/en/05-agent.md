# Agent on a host (Linux, ESXi, Proxmox, Windows)
<!-- grupa: Scanning | opis: A script run on the host itself that sends data to the portal – for when the portal cannot connect to the host. -->

The agent is a script run on a host: `sysmon-agent.sh` for Linux, ESXi and Proxmox, `sysmon-agent.ps1` for Windows. It collects the same data as a scan over SSH but works the other way round: **the host itself sends** a report to the portal. It is useful when the portal has no SSH access to the host, but the host sees the portal.

> If the portal can connect to the host over SSH, it is simpler to add it in [Scanning devices](help:skanowanie) – the agent is then sent and run automatically, without installation.

## Running it (Linux, ESXi, Proxmox)

1. Create a token with the `ingest` scope in `Settings → API → Tokens and log` (it is shown only once).
2. Copy the script to the host – you can download it from `…/agent.php?download`.
3. Run:

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." sh sysmon-agent.sh
```

When run manually, the agent asks whether the host is a hypervisor and whether to add itself to cron. In cron it asks no questions. Started from cron, the agent first asks the portal whether it is its turn (Settings → Device scanning → Agents on hosts, and for a single host the “Report every” column in Reports from hosts) and skips the run when it is too early. At most one run works at a time on a host. To force a run: `SYS_MON_FORCE=1`.

## Variables

| Variable | Meaning |
|---|---|
| `SYS_MON_URL` | address of the portal's `agent.php` |
| `SYS_MON_TOKEN` | API token with the `ingest` scope |
| `SYS_MON_HOST_ROLE` | `hypervisor` forces the hypervisor role (the report creates a server and a hypervisor instead of a VM) |
| `SYS_MON_HYPERVISOR_TYPE` | `proxmox`, `esxi`, `kvm`, `hyper-v` |
| `SYS_MON_NONINTERACTIVE=1` | no questions (cron) |
| `SYS_MON_CRON_SCHEDULE` | schedule of the cron entry (twice a day by default) |
| `SYS_MON_OUT_FILE` | where to save the XML report |
| `SYS_MON_AGENT_ID` | your own permanent host identifier |

An example for cron on Proxmox:

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="proxmox" SYS_MON_NONINTERACTIVE=1 sh sysmon-agent.sh
```

## What it collects

The system and full release number, kernel, CPU, RAM, disks, interfaces and VLANs, neighbors (ARP), open ports with processes, running services, the **full list of packages**, versions given by the programs themselves (Apache, PHP, nginx, MySQL/MariaDB, PostgreSQL, Docker…), local accounts (without passwords), BIOS and motherboard. On ESXi additionally virtual machines, datastores and the virtual network.

The package list is turned into a [list of software with versions](help:wersje). On Debian and Ubuntu the agent also gives the source package of each package and the release code name, and on RHEL, CentOS, AlmaLinux and Rocky Linux – the version epoch, source package and module (AppStream). [Missing security fixes](help:podatnosci) are calculated from this. An agent downloaded before 2 December 2026 does not send this data – download it again.

## Ports and processes

For every listening port the agent reports the **process**: name, user, systemd unit, program path and command. An agent running as root (or an SSH scan with sudo) sees everything. Without root the system does not show other users' processes – then the agent takes the socket's systemd unit (e.g. `mongod.service`), its process and the program from the service definition, and turns the socket owner from a number (`uid:104`) into an account name. This is shown in the item's “Ports and services” tab. The Windows agent reports the process, the program path and the Windows service.

## Package list and changes

The agent calculates a **checksum** (SHA-256) of the package list. It sends the full list only when the checksum has changed or once a day; other reports carry only the checksum marked “unchanged”. When the portal does not know that checksum (e.g. after a database restore), it answers so that the next report sends the whole list. An SSH scan always sends the full list.

The portal compares the list with the previous one. Added, removed and changed package versions are shown in the “Versions and software” tab (the “Installed packages – changes” card), and every change can raise an [incident](help:siem) – by default with the “low” level. The first list is the initial state and reports nothing.

## Windows agent

You can download the PowerShell script from `Settings → Agents → Scanning agents → Windows agent` or from `…/agent.php?download=windows`. It works in Windows PowerShell 5.1 and newer.

One-time run:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..."
```

Installation with a task in Task Scheduler – in PowerShell run **as administrator**:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..." -Install
```

| Parameter | Meaning |
|---|---|
| `-Url`, `-Token` | address of `agent.php` and a token with the `ingest` scope (or the variables `SYS_MON_URL`, `SYS_MON_TOKEN`) |
| `-Install` | copies the agent to `%ProgramData%\SysMon`, saves the address and token in a file available only to SYSTEM and administrators, creates the task “SysMon Agent” run as SYSTEM |
| `-IntervalHours` | how often in hours the task runs (12 by default) |
| `-Uninstall` | removes the task and the saved configuration |
| `-NoUpload` | only saves the report to a file |
| `-OutFile` | where to save the report (by default `%ProgramData%\SysMon\sysmon-agent.json`) |
| `-SkipCertificateCheck` | does not verify the portal certificate – only for self-signed certificates |

The Windows agent collects: the system with its build number, CPU, RAM, disks, interfaces and VLANs, routes, neighbors, listening ports with processes, running services, installed programs with versions, local accounts, BIOS and motherboard, and on a Hyper-V host also virtual machines and switches.

> By default the Windows agent **verifies the certificate** of the portal (the Linux agent does not). A portal with a self-signed certificate requires `-SkipCertificateCheck`.

## A host without access to the portal

The agent always saves the report to a file: `/var/tmp/sysmon-agent/sysmon-agent.xml` on Linux, `%ProgramData%\SysMon\sysmon-agent.json` on Windows. You can move the file and upload or paste it in `Settings → Agents → Scanning agents → Agent file import`.

## Recognizing a host and blocking

- Every agent has a **permanent identifier** (the system UUID on ESXi, `machine-id` with a MAC address on Linux, the computer UUID on Windows). The portal uses it to recognize the host, so the next report overwrites the previous one instead of creating a duplicate – also when many hosts use one token.
- The list “Agents (reports…)” has a **Delete** button. A deleted agent is **blocked**: its further reports are rejected, and the script prints on the host what to do. The same happens after deleting the item the report belonged to.
- The block is lifted by “Unblock” in the list of blocked agents, by a manual “Update” next to the device, or by adding the device again.

## Portal responses

| Response | Meaning |
|---|---|
| `ok: true` | report accepted |
| 401 `unauthorized` | no token, or the token is invalid, revoked or expired |
| 403 `forbidden` | the token does not have the `ingest` scope |
| 403 `agent_blocked` | the agent was deleted in the panel |

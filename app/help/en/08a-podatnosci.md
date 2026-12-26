# Vulnerabilities (CVE): Alert, Warning, OK
<!-- grupa: Data and views | opis: Whether the versions of systems, programs and packages (Debian, Ubuntu, RHEL, CentOS, AlmaLinux, Rocky Linux) have known vulnerabilities, whether the system still has vendor support, what the risk is and how to remove it. -->

The **CVE** column in the lists of network devices, servers, hypervisors and VMs shows whether there are known vulnerabilities for the system and software versions of a device. Clicking the badge opens a window with details.

## What the statuses mean

| Status | Meaning |
|---|---|
| **Alert** (red) | a confirmed vulnerability of high or critical severity, or one that is actively exploited in attacks |
| **Warning** (yellow) | less severe vulnerabilities or ones “to be verified” – the match is not certain; also a **system without vendor support** (an hourglass next to the status) |
| **OK** (green) | checked: the database has no vulnerabilities for this version, and a host with Debian, Ubuntu, RHEL, CentOS, AlmaLinux or Rocky Linux has all released security fixes installed |
| waiting for the database | the database for this product has not been downloaded yet |
| not checked | there is nothing to check: an unknown version or a product the database does not cover |

The number on the badge is the number of vulnerabilities of that level. Vulnerabilities reviewed by a person are not counted.

> “OK” means only that the downloaded databases have no vulnerabilities for the checked components. New vulnerabilities are described with a delay, and the status does not assess the device configuration.

## Where the data comes from

The system downloads from the **NVD** database (American NIST) only the vulnerabilities of products that are in the inventory – e.g. you have a MikroTik, so the RouterOS database is downloaded.

- Only the **product name** is sent to NVD. Versions and device data stay in the system – versions are matched locally.
- The database refreshes itself (every 24 hours by default). The button “Download now” in `Applications → Versions and software → Vulnerabilities (CVE)` requests a download right away.
- When a product disappears from the inventory, its database is deleted.
- An administrator can turn the download off there, change the interval and enter an NVD API key (without a key the download is slower, but works).

## System packages: Debian, Ubuntu, RHEL, CentOS, AlmaLinux and Rocky Linux

Distributions patch bugs without changing the program version number (Apache 2.4.62 from Debian has fixes from newer releases), so a comparison with NVD would give false alarms. That is why hosts with these distributions are checked differently: **the list of installed packages is compared with the fix database of the distribution itself**. The result is the vulnerabilities for which the distribution has already released a fix and the host has not installed it – exactly what a system update removes.

| Distribution | Source | Notes |
|---|---|---|
| Debian (releases present in the Security Tracker: stable, oldstable, testing) | Debian Security Tracker | matched by source package; the kernel is assessed by the newest installed `linux-image-…` package |
| Ubuntu (releases for which Canonical publishes OVAL data) | Ubuntu Security (OVAL) | the CVSS score is in the database; fixes marked “Ubuntu Pro (ESM)” require a Pro subscription; **the kernel is not assessed** |
| RHEL and CentOS (without CentOS Stream), releases 5–10 | Red Hat Security (OVAL) – RHSA advisories | the CVSS score and advisory number are in the database; the kernel is assessed by the newest installed `kernel` package; packages from modules (AppStream) are compared only with fixes of their own stream |
| Rocky Linux, releases 8–10 | Red Hat Security (OVAL) – the same database as RHEL | Rocky is a rebuilt RHEL with the same package versions; its own databases are incomplete or not updated (see below). A fix usually reaches Rocky a few days after Red Hat |
| AlmaLinux, releases 8–10 | AlmaLinux Errata (OVAL) – ALSA advisories | AlmaLinux's own database, with the advisory number and severity; the numeric CVSS score is added by the option of fetching from NVD |

- The databases are downloaded **in full** and matched locally – the host's package list is never sent anywhere.
- A package list from a scan is needed (agent or SSH). The release is recognized by its code name (`trixie`, `jammy`), which the agent reports.
- **An older agent** does not report source packages (Debian) or package modules (RHEL, AlmaLinux and Rocky Linux 8 and newer) – the result is then incomplete, and the window says so. Download the current agent in `Scanning agents`. A scan over SSH always uses the current one.
- The window gives a ready command: `sudo apt update && sudo apt upgrade` (RHEL / CentOS: `sudo yum update`, from release 8 and for AlmaLinux and Rocky Linux: `sudo dnf upgrade`) or an update of selected packages. After updating the kernel or libraries, services or the host need a restart. The list refreshes after the next scan.
- A host whose kernel has not been updated for a long time has thousands of entries (every kernel fix is a separate CVE number). The window shows the 150 most severe, the overview 600; the full set is in the API.
- A container without its own kernel gets no kernel vulnerabilities, even if it has the headers installed (`linux-libc-dev`).

### RHEL and CentOS after the end of support

CentOS is a rebuilt RHEL with the same package versions, so Red Hat advisories apply to it. For a release past its end of support (e.g. CentOS 7 and RHEL 7 since 30 June 2024) a database is downloaded that also covers fixes released only in the **paid ELS add-on**. This way you see vulnerabilities that a regular update will not remove:

- a vulnerability marked **“no fix for CentOS”** – Red Hat fixed it, but only in ELS; CentOS did not get this fix. It counts towards the status, because the host is vulnerable. Only migrating the system or paid fixes remove it.
- a vulnerability marked **“fix only in ELS”** (RHEL) – an ELS subscription is needed to install it.
- the window says how many vulnerabilities `sudo yum update` removes and how many remain.

Packages that CentOS rebuilds with `.centos` in the release number (e.g. `httpd`, `dhcp`) are compared after aligning the numbering with RHEL. When the numbering differs more, the vulnerability goes to “to be verified”.

### AlmaLinux and Rocky Linux

Both systems are a rebuilt RHEL, but they are checked from different sources:

- **AlmaLinux** has its own complete advisory database (ALSA) in the same format as Red Hat – the host is compared with it directly, and the window links to `errata.almalinux.org`.
- **Rocky Linux** is assessed with the **Red Hat database**. The Rocky project's own OVAL file has not been updated since March 2025, and its advisory export leaves out some packages – in a test on the same package list it found 266 vulnerabilities where the Red Hat database found 373. The Red Hat database is complete, and the package versions are the same.
- The effect for Rocky: for a few days after a Red Hat advisory is released, the window may show a fix that Rocky has not published yet. If `sudo dnf upgrade` finds no newer version, wait and try again.
- Packages from modules (AppStream) have a different build number in Rocky than in RHEL (`…module+el8.10.0+1234+abcd`). This number is ignored in the comparison; the version and release of the package count.
- CentOS Stream is not checked – it has no advisories of its own, and its packages are ahead of RHEL.

### Severity of vulnerabilities in packages

Ubuntu and Red Hat give a CVSS score in their databases, AlmaLinux – a severity (critical / high / medium / low) without a numeric score. **Debian gives no scores** – so its vulnerabilities have the status Warning, and Alert only when they are on the CISA KEV list (exploited in real attacks; the list is downloaded together with the databases).

An administrator can turn on the option **“Fetch the score (CVSS) and full description of vulnerabilities found in packages from NVD”** (`Versions and software → Vulnerabilities (CVE)`). Then for every vulnerability found the system asks NVD about its number and gets the score, description and links – high and critical vulnerabilities become Alerts.

> With this option on, the **CVE number** of every vulnerability found is sent to NVD (without host names, packages or versions). The option is off by default. Without an NVD API key up to 60 entries per hour are fetched, with a key up to 300; programs and libraries first, the kernel last.

## A system without vendor support

A system for which the vendor no longer releases security fixes is a risk regardless of the list of vulnerabilities: new bugs are simply not fixed in it. Therefore:

- **after the end of support** the device gets one warning (a status of at least Warning) and an hourglass next to the CVE badge;
- **up to half a year before the end** the window shows information with the date – without affecting the status;
- the window gives the date when fixes end, what the risk is and what to do (migration, paid extended support and until when it is available);
- the warning can be reviewed like a vulnerability (“mitigated otherwise”, “risk accepted”) – always for one device;
- the vulnerability overview has the card **Systems without vendor support** with a list of such devices.

The calendar is built in and covers: CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky Linux, Debian, Ubuntu, Windows Server, Windows 7–10 and VMware ESXi. What counts is a system confirmed by a scan or entered manually – the guest label from a hypervisor is not enough. Windows LTSC / IoT releases have their own dates and are not assessed.

## The details window

For every checked component (system, program) the window lists vulnerabilities starting from the most severe. An expanded vulnerability has three parts:

- **What this vulnerability is** – a description from NVD, the Debian database or a Red Hat or AlmaLinux advisory, the type of error and links to the full entry (NVD, Debian Security Tracker, Ubuntu Security, the Red Hat database).
- **What is the risk** – severity on a 0–10 scale, information about active exploitation (the CISA KEV list) and a plain description: where the attack can come from, whether login and user participation are needed, what the effects are.
- **How to remove it** – the version to update to (for packages: the package name, the version with the fix, an `apt`, `yum` or `dnf` command and the Red Hat or AlmaLinux advisory number), the CISA recommendation and links to the vendor advisory, fix or workaround.

## “To be verified”

Some matches are not certain and get the mark “to be verified” with the reason given:

- the NVD entry says “all versions” and has had no fixed version for years – usually an entry that was never completed,
- NVD gives a date instead of a version number,
- the vulnerability affects only selected models or configurations,
- only the version line is known, without the patch level (e.g. ESXi with patches – NVD describes them by advisory names, not build numbers).

Such entries give the status Warning until you review them.

## Reviewing a vulnerability

After checking, a vulnerability can be marked as **Does not affect this device**, **Mitigated otherwise** or **Risk accepted**, with a short justification. It then stops affecting the status but stays visible with the decision, author and date.

- Ticking **for all devices** saves one decision for the whole inventory – useful when the NVD entry is outdated.
- Choosing the empty entry undoes the decision.

## What the status does not cover

| What | Why |
|---|---|
| Packages of other distributions (CentOS Stream, Oracle Linux, Fedora, SUSE, Alpine…) | distributions patch bugs without changing the program version number, so a comparison with NVD would give false alarms; their fix databases are not supported yet (the end of system support is checked) |
| Vulnerabilities without a released fix | the status shows what the distribution vendor has already fixed; vulnerabilities for which there is no fix yet (or which were considered unimportant) are not counted |
| RHEL releases with an extended cycle (EUS, E4S, AUS) | the comparison concerns the main line of the release; a host kept on an older side release may have an inflated result |
| The Ubuntu kernel | Canonical describes it with a test of the running kernel, which the scan does not collect |
| Packages from outside the distribution (third-party repositories, EPEL, vendor .deb / .rpm files) | the distribution database does not know them |
| The Windows system | the assessment needs the level of installed fixes, which the scan does not collect (programs installed in Windows are checked) |
| VMs known only from the hypervisor | there is no system version – a scan of the VM itself is needed |
| Products outside the list | these are checked: RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, FortiManager, FortiAnalyzer, Junos, ESXi, Proxmox VE and programs such as Apache, nginx, PHP, MySQL, MariaDB, PostgreSQL, OpenSSL, OpenSSH, Docker, VMware Tools |

Programs on Linux are checked in NVD when they do not come from a distribution package (compiled from source, a vendor image); packages of Debian, Ubuntu, RHEL, CentOS, AlmaLinux and Rocky Linux are assessed by the distribution's fix database.

## The “Vulnerabilities” menu

The **Vulnerabilities** menu collects the vulnerabilities of all devices you can see. The bug icon in the top bar shows the number of serious (Alert) unhandled items; it refreshes every few minutes.

- **Unhandled** – items without a decision and items marked “Being fixed”. A row is a vulnerability in a given product and version, with the devices it affects.
- **Handled** – items with a decision: status, comment, who and when.
- Filters: search by CVE, product and device, severity, kind of device, device and “KEV only”.

With rows selected you can, in bulk:

- **set a status**: Being fixed, Fixed manually, Not affected, Mitigated otherwise, Risk accepted (all but the first require a comment),
- **create a remediation task** with a project, person and due date, linked to the devices,
- **move** items back to unhandled.

The change applies to the devices shown in the selected rows that you are allowed to edit. When a scan no longer detects a vulnerability (after an update), the item disappears from both lists. “Being fixed” does not change the device status.

**Fixed manually** holds until the next scan of the device. If a newer scan still detects the vulnerability, the item returns to unhandled, marked “still detected after the fix”. If it is a false detection (for example a fix without a version change), choose “Not affected” or “Mitigated otherwise” – those decisions also hold after later scans.

The downloaded databases and settings are in `Applications → Versions and software → Vulnerabilities (CVE)`. The same data is in the [API](help:api): `GET /vulnerabilities`.

A physical server that runs a hypervisor has no separate system assessment – see the hypervisor.

## Paid fixes and Proxmox

Vulnerabilities fixed only in paid support (Ubuntu Pro, ELS) can be hidden: **Versions and software → Vulnerabilities**, the switch “Show vulnerabilities fixed only in paid support”. A host that already has Ubuntu Pro packages always shows them.

Debian packages on a Proxmox VE host are checked on the physical server (a scan with the package list is required). The Proxmox kernel (pve-kernel) is not assessed.

On a Proxmox VE hypervisor only Proxmox itself is assessed; programs from Debian packages (e.g. OpenSSH) are assessed on the physical server, if it has sent its package list.

# Settings, history and housekeeping
<!-- grupa: Administration | opis: How long to keep history, what happens when items are deleted and how to keep the database under control. -->

## Update

The card at the top of `Settings` shows the version and the available changes (checked automatically every 12 hours or with the button “Check for updates”). **Update** downloads the new version from the repository:

- for a while the page “Update in progress” is shown instead of the portal, and scans wait,
- a database backup is made before the change; data, attachments and passwords stay,
- when something goes wrong, the previous version comes back together with the database, and the reason is shown in this card.

It does not matter how many versions were skipped. The same from the server: `./run.sh update`.

## History retention

`Settings` (administrator only):

- **Default values** in days (0 = no limit) for usage charts, availability history and the action log.
- **Exceptions for projects and tags** – e.g. the project “Production” 730 days, the tag “test” 14 days. An exception replaces the default value; when several match, the longest period applies.
- **Thinning of charts** – after a given number of days one sample per hour stays.
- **The number of scan runs** (with the log) kept per device.
- **Usage** – number of rows, size, growth per day; the button “Clean up now”.

Cleanup starts by itself once a day.

## Deleting items

Deleting an item deletes everything that belonged only to it – also in child items deleted together with it (server → hypervisors → VMs → applications; network device → interfaces and WiFi networks):

- usage charts, availability history, detected software and version history,
- photos, management access, custom names,
- assignments to projects, tags, people and VLANs.

Shared resources **stay** (VLANs, networks, projects, tags, people, licenses), as do action log entries and – as a description – the steps of access paths. The scanning access of the deleted item is **turned off**, so that the next scan does not recreate it.

### Company and project

Before deletion a preview is shown: what will disappear together with the entry, and what will stay and why. Items belonging **only** to the deleted projects are deleted together with them; an item also assigned elsewhere stays and loses only this assignment. For a project there is the variant “delete only the entry, leave the items”.

## Device scanning

**Scans at once** – how many devices from “Scanning agents” the portal scans at the same time (1–500, default 4; at most as many start at once as the database allows: `max_connections` minus 40, and only while the server has free memory: at least 10% and 512 MB). Each is a separate process with its own database connection, about 30 MB of memory. Probes and relay agents scan at their own pace. In the same card: **Full run every** (portal, default 15 min), defaults for **relay agents** (devices at once, full scan every – the agent fetches them when it contacts the portal; for one agent change them on the Relay page → Networks), for the **sweep of additional networks** from Linux and Proxmox (processes at once, at most every – each device can have its own) and for **agents on hosts** (report at most every). **Quick check every** (portal and the relay agent default, 0–60 min, default 5, 0 = disabled) – a light test whether a device is alive, separate from the full scan (see [Availability](help:dostepnosc)); in a large network set the full run less often then, e.g. every few hours.

**Minimum interval between scans** – the automatic scan skips a device scanned less than this many minutes ago (0–1440, default 10, 0 = no limit). A manual “Update” always scans right away.

## Neighborhood scanning and deep scan

The card sets up the [deep scan](help:otoczenie) of discovered hosts:

| Setting | Meaning |
|---|---|
| Processes at once | how many hosts are scanned at the same time (1–16, 3 by default) |
| Repeat every (days) | how often to return to hosts with “Deep scan: Yes” (7 by default; 0 = only once and on request) |
| Time limit per host | after this many seconds a partial result is saved (180 by default) |
| SNMP communities to check | at most 5 names; an empty field = only SNMP v3 is detected |
| Use nmap | recognizing service versions if nmap is in the image; without it the built-in probes work |
| Try to recognize the system (`-O`) | requires raw packet privileges; when they are missing, the step is skipped |
| Broadcast ping | whether the regular neighborhood scan should ping the broadcast address before reading ARP |

Changes apply from the next scan, without a restart. The indicators above the form show how many hosts have the scan turned on, how many are waiting and whether nmap is installed.

> On Docker Desktop (macOS, Windows) the container sees the network through address translation: recognizing service versions works, but the system fingerprint (`-O`) then describes the intermediary, not the host. On a Linux server this limitation does not exist when the portal works in the host network: `./install.sh --network host` (the default in new installations on Linux).

## Cleanup after deleted items

In `Settings` you can check (as a trial) and delete orphaned entries – ones pointing to items that no longer exist. The same is done automatically once a day.

## Backups

- `Settings → Export and wipe` creates a file with the whole database, the encryption key and the attachments. Downloading it requires your password.
- The file is loaded with `./run.sh import file.tar.gz`. **The import replaces the current database.**
- The **What goes into the file** checkboxes let you make a copy of part of the data: accounts and settings (with API keys), automations and RCE, devices, the CVE catalogue, other records. Everything ticked is a full copy. Importing a copy of part of the data replaces only the tables from the file, leaves the rest of the database and the encryption key alone, and re-encrypts the passwords from the file with the key of the target portal. Both portals must have the same version. Links to data that is not in the file will lead nowhere or to a different entry – use a full copy to move everything.
- `./run.sh export` makes a fuller copy: it also includes the `.env` file and the relay agents' tunnel keys.
- All saved passwords can be read from a copy. Keep it in a safe place.
- **The password encryption key** is the file `app/storage/scan_secret.key`. Without it the saved passwords cannot be read.

## Wiping the whole database

On the same page, administrators only:

| Mode | What stays |
|---|---|
| Devices only | scan accesses, RCE, automations and exclusions, projects, tasks, documents, networks, VLANs, incidents, accounts and settings; devices, everything collected about them and the passwords saved with them are removed |
| Data only | users, profiles, settings, notifications, schedules, translations, API tokens, relay agents |
| Everything | only your account, the dictionaries and the CVE catalog |

1. Choose the mode and enter your password.
2. On the second screen check how much data will disappear, tick the confirmation and type the given phrase. You have 5 minutes.

The portal first saves a full copy on the server. Without a successful copy it deletes nothing. Running scans and other background work are stopped – there is no need to wait for them.

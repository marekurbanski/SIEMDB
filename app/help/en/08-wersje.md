# Versions, firmware, software and the responsible person
<!-- grupa: Data and views | opis: What system, firmware and programs each device has – and whom to tell about a vulnerability. -->

The goal: when a vulnerability notice appears, filter out the devices with a given version in a few moments and know who is responsible for them.

## What is recorded

| Data | Where it comes from |
|---|---|
| System and system version | Linux (full release number), Windows (edition and build number), RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, ESXi and Proxmox (version with build) |
| Firmware | server BIOS / UEFI with its date, RouterBOOT on MikroTik, Cisco bootloader, FortiGate BIOS |
| Hardware version | motherboard with revision, MikroTik revision and architecture, Cisco Version ID, virtual hardware version of a VM |
| Software | Linux: packages recognized as programs and versions given by the programs themselves; Windows: “Programs and Features”; MikroTik: additional packages; VMs on ESXi: VMware Tools |
| Version changes | comparison of consecutive scans and manual changes in the form |

A scan overwrites the system and version. For devices without a scan you enter them manually – in the form or in bulk (“Bulk change → Set a field value”).

> A VM known only from the hypervisor shows a gray name of the guest system without a version. The exact system, version and programs are recorded only by a scan of the VM itself – over SSH or with an agent.

## The “Versions and software” page

`Applications → Versions and software` has these tabs:

- **Systems, firmware and hardware** – one row per device: vendor, model, hardware version, system, version, firmware, serial number, responsible person with contact details.
- **Software** – one row per program on a device: product, version, package, whether the service is running.
- **Version summary** – how many devices have a given system, hardware with firmware or program in a given version. The number leads to the list of these devices.
- **Search in packages** – search by name and part of the version in all packages of all hosts, also outside the recognized programs (e.g. `libwebp`, `log4j`).
- **Version changes** – what was updated, added or removed, and when.

### Example: a vulnerability in Cisco IOS 15.2

1. Open the tab “Systems, firmware and hardware”.
2. In the filter of the “Vendor” column type `cisco`, in “System version” – `15.2`.
3. The columns “Responsible person” and “Contact” show whom to write to. “Export” saves the list to Excel.

## Device card

The **Versions and software** tab shows the system, firmware, hardware version, detected programs (with the date of first detection) and the version change history of this device. In the lists of VMs and servers the **Software** column names the most important programs, e.g. “Apache HTTP Server 2.4.58 · PHP 8.2.7”.

## Responsible person

The **Responsible person** field names the person from the “Contacts” list to whom matters of the device are reported. Network devices, servers, hypervisors and VMs have it.

- It is shown in a list column, in the card header (“Responsible person: …” with e-mail and phone) and in every row of the versions page.
- **In bulk in a list of one type**: select rows → “Bulk change” → “Responsible person – set”.
- **In bulk for different types at once**: on the versions page filter the devices, select rows and choose “Bulk change”.
- A hypervisor without its own person shows the person of the server it runs on.
- The person's card has the tab “Responsible for maintenance” with their devices.

## Good to know

- On Linux about 85 programs are recognized: web servers, databases, runtimes, containers, mail, DNS/DHCP, VPN, monitoring and libraries important for vulnerabilities (OpenSSL, glibc, curl, xz, Log4j, sudo, polkit). You will find the other packages in “Search in packages”.
- The program version is the version without distribution suffixes; the full package version is in the “Package / details” column. Distributions often patch bugs without changing the program number – when assessing a vulnerability look at the package version.
- A scan that did not read the package list does not erase the last known one.
- The same data is available through the [API](help:api): “who has OpenSSL 3.0.x” is a single request.
- Whether a given version has known vulnerabilities is shown by the CVE column – see [Vulnerabilities (CVE)](help:podatnosci).

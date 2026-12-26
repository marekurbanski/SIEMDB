# Neighborhood scan and discovered hosts
<!-- grupa: Scanning | opis: Hosts that scanned devices see in the network – what is known about them and how to turn them into inventory items. -->

Every scanned device knows its neighborhood: the ARP table, DHCP leases, the MAC table, LLDP/CDP neighbors. The neighborhood scan checks these hosts and gathers them in the list `Network → Discovered hosts`.

## How it works

A device with “Use this device for neighborhood scanning” ticked (on by default) does the following after every scan:

- it **pings the broadcast address** of its networks and reads the ARP table again – this reveals hosts the device has not talked to for a long time (Linux, Proxmox, ESXi, MikroTik, Cisco, FortiGate – each with its own command; Windows only reads `arp -a`). This covers IPv4 networks from /30 to /16 in size, at most 8 networks per device; you can turn it off in [Settings](help:ustawienia),
- it **pings from its own side** the hosts it sees itself (MikroTik, Linux, Proxmox, ESXi, FortiGate over SSH or Telnet),
- the portal – or a probe – **checks typical TCP ports** (36 ports, at most 40 hosts per run, each address no more often than once every 12 hours),
- the system **guesses the kind and system** of the host from the TTL, open ports, banners, name and network card vendor.

> The regular scan is deliberately gentle: it does not go through whole subnets, does not use UDP and does not log in anywhere. A more accurate recognition comes from the deep scan – turned on separately for chosen hosts.

An open port **902 (vmware-auth)** means a VMware ESXi hypervisor, even when the other evidence (SSH, TTL 64) points to Linux. The exception: a host with Windows ports – there 902 is VMware Workstation.

## Recognition by certificate and MAC address

When a host has an open web port, the portal – or the probe or relay agent that checked the ports – reads what the device itself reports:

- **443 and 8443** – the TLS certificate (CN name, organization O, unit OU, issuer); when the certificate says nothing, also the `Server` header and the page title over HTTPS,
- **80 and 8080** – the `Server` header, the name from the login prompt and the page title.

The result appears in the port banner column. Organization “Fortinet” means a Fortinet device, and a CN starting with `FGT` means a FortiGate (`FAZ` – FortiAnalyzer, `FMG` – FortiManager, `FAP` – FortiAP). Recognized vendors include Fortinet, MikroTik, Cisco, Aruba, Huawei, Digi, Palo Alto, TP-Link, VMware, Proxmox, Juniper, Ubiquiti, Sophos, SonicWall, Synology, QNAP, Dell iDRAC and HPE iLO. The certificate is the device's own answer, so it sets the **vendor, system and kind** more strongly than TTL, ports or the card vendor.

A host without a name gets the name from the certificate CN (e.g. the FortiGate serial number), unless it is an IP address, a wildcard name or a default name (`localhost`, a Cisco self-signed certificate, login domains of home routers).

When there is no web port or it says nothing, the **MAC address** remains: the portal knows card prefixes from the public IEEE registry for several dozen vendors of network equipment, servers, virtualization, printers, cameras and IoT. The card vendor suggests the kind (e.g. Fortinet and Palo Alto – firewall, MikroTik, Juniper and Digi – router), but it is the weakest evidence.

## Networks behind a router (additional networks)

A device scanned over SSH (Linux, Proxmox) can itself sweep networks it has a route to, even when the portal and the relay agent do not. Example: portal → relay agent → computer `10.0.0.4` → NAT router → network `192.168.10.0/24`. Only the computer `10.0.0.4` reaches that network.

1. **Scanning agents** → edit the device (here `10.0.0.4`).
2. In the **Additional networks to sweep from this device** field, enter the networks, one per line, e.g. `192.168.10.0/24`.
3. Save. At every scan of this device (from the portal, a probe or through a relay agent) the device itself pings every address and then checks common TCP ports on the hosts that replied. Below the field you can set **Processes at once** (several processes, each on different addresses, over one SSH connection – no host is checked twice) and **At most every** (if less time has passed since the last sweep, the scan skips it; 0 = at every scan). Empty fields use the defaults from Settings.

The hosts land in **Discovered hosts**, and their ports have the source “device NAME”. IPv4 networks are allowed (public addresses used inside the network too), from /16 to /32, up to 65,536 addresses per device. With `fping` on the device a /16 network takes about a minute, without it a few minutes. Ping has a 7-minute limit; whatever it does not finish is reported in the scan notes. Ports are checked with `bash` (`/dev/tcp`) or `nc`, at most 128 hosts per scan. There will be no MAC addresses (they do not pass through a router), and the device will not find hosts that do not answer ping. On open ports the device also reads the service banner (e.g. the SSH version), the TLS certificate (`openssl`) and the web page (`curl`, or without it `openssl`, `bash` or `nc`), so the name from the certificate, the vendor and the device type are recognized just as in a scan from the portal.

### Connecting through a device (hop)

You can also scan hosts in such a network with a login and open a console to them – through the same device:

1. **Scanning agents** → **Add device**: the address of the host behind the router (e.g. `192.168.10.20`), the type, an SSH, Telnet or SNMP connection, and that host's login and password.
2. In the **Connect through device (hop)** field, select the intermediate device (here `10.0.0.4`).
3. Save and click **Update**.

The scanner first logs in to `10.0.0.4` and goes on from there: SSH goes through an SSH tunnel, Telnet through port forwarding, and SNMP through a short Python script that runs on `10.0.0.4` only during the scan (`python3` is required). The host is scanned by the same scanner as the intermediate device (portal, probe or relay agent), so the “Scanned by” field is then ignored. The intermediate device can be a Linux or Proxmox host scanned over SSH that does not itself connect through another device.

The SSH and Telnet console buttons for such a host carry the note “via NAME”. The same applies to hosts found in additional networks. The portal (or the relay agent) logs in to the intermediate device with the credentials saved for that device, and you type the host's login and password in the terminal as usual. The console does not work through a device scanned by a probe. SNMP v3 does not work through a relay agent either.

## Deep scan

The deep scan examines one host thoroughly from the network. Every host has a **Deep scan** setting – “No” by default.

| What it does | Where the knowledge comes from |
|---|---|
| checks about 200 TCP ports and reads service greetings | built-in probe – always works |
| downloads the main page of web services: server, title, certificate | built-in probe |
| asks the VMware interface for the exact version and build number of ESXi / vCenter | built-in probe (information available without login) |
| checks SNMP: versions v1 / v2c / v3 and the device description | built-in probe; you set the *community* names to check in Settings |
| recognizes service versions on the 1000 most common ports (`nmap -sV`) and the system from its answers to packets (`-O --osscan-guess`) | nmap – only if it is in the application image |

How to use it:

- **The “Deep scan” column** in the list: the checkbox turns repeating on or off for a host, and next to it you see the state (queued, running, date of the last scan).
- **In bulk**: select rows → “Bulk change” → “Deep scan – turn on / turn off / run now”.
- **Deep scan now**: a button in the row, on the host card and on the inventory item card in the **Ports** tab – a one-time scan, regardless of the setting.
- The result (ports with program versions, web pages, SNMP, the recognized system with the reasoning) is on the host card and in the item's Ports tab. The ports also go to the port list with the viewpoint “deep scan (SIEMDB portal)”.

The recognized system replaces the ordinary guess, unless you confirmed it yourself or the host is an already scanned inventory item. What the device says about itself (VMware, SNMP) counts most, then recognized services, and last the network stack fingerprint – which can be misleading (ESXi looks like FreeBSD).

**Detected SNMP.** If a host answered SNMP v1 / v2c with one of the checked *community* names (`public` by default; you set the list in Settings) and is not scanned yet, an **SNMP?** badge appears in the list, and the host card asks whether to add it to `Scanning agents`. After clicking “Yes, add”, a device scanned over SNMP is created (the type is chosen from the description: Cisco, MikroTik, FortiGate or another network device) and the first scan starts right away. Nothing is added without a click. For hosts that are a server or a virtual machine in the inventory the portal does not suggest this – the SNMP scanner describes network devices.

**Recognition from the certificate and SNMP.** The deep scan reads the product name from the TLS certificate (e.g. `OU = FortiAnalyzer`) and from the SNMP description, so a device such as FortiAnalyzer gets its system and kind without a manual correction. The vendor alone (e.g. “Fortinet”) without a product name sets only the system, not the kind. A virtual machine whose data comes only from the hypervisor (without an agent scan) gives way to the deep scan result; a manual confirmation still wins.

**Overwrite with deep scan data.** When a host has an item in the inventory and you want the system and kind to come from the scan, the host card has the button “Overwrite with deep scan data” (requires a scan result). It opens a window where you see only the fields that differ from the current ones (System, Kind, Vendor from SNMP, Host name from SNMP) – the current value next to the value from the scan. The vendor (from SNMP or from the O= field in the TLS certificate) is filled in by itself when the entry has none yet; the host card shows Vendor and Model separately. Ticked fields get the value from the scan, unticked ones stay unchanged; the inventory no longer reverts this data. The button “Go back to the inventory data” restores the data from the inventory. Overwriting concerns only the entry in the list of discovered hosts - the inventory item itself (e.g. a virtual machine) is not changed.

The deep scan runs in separate processes, in parallel with regular scans. The number of processes, the repeat interval and the time limit per host are set in [Settings](help:ustawienia). Hosts with “Yes” are scanned again every set number of days; ignored ones – never.

> The deep scan is clearly visible in the network and in the logs of the scanned devices (hundreds of connections in a short time). Turn it on for devices you manage. It works only for regular IPv4 host addresses, changes nothing and does not try to log in.

## List of discovered hosts

The list opens on the **All** tab; the other tabs narrow it to new (unknown) hosts, hosts in the inventory and ignored ones.

The columns show the address, MAC and vendor, the name (from DHCP, DNS, ARP comments), the guessed kind and system, the ping result, open ports, which device sees the host, and the assignment to a company, project and tags.

With a host you can:

| Action | Effect |
|---|---|
| Confirm the guess | the kind and system are remembered – further scans do not overwrite them |
| Create an item | a network device, server or VM is created with the host's data |
| Link to an existing one | the host is attached to an item that is already in the inventory |
| Ignore | the host disappears from the list of “new” ones and is no longer checked |
| Deep scan now | a one-time thorough scan of the host – see “Deep scan” |
| Add to scanning | after you enter the login and password the host goes to “Scanning agents” (SSH, Telnet, SNMP or API). The type and connection are suggested, and “Who scans” and the hop are based on who discovered the host: a host from an additional network of a Linux / Proxmox device connects through that device, a host seen by a relay agent or probe – through the same scanner |

- A double click on “guess” opens a window for quickly confirming or correcting the kind and system.
- Several hosts at once: select rows and use “Bulk change”. The **Scan access – add** operation adds all selected hosts with the same login and password; it picks the scanner and hop for each one separately, like the single form. Hosts that are already scanned stay unchanged.

### After adding to scanning

- When the scan succeeds, the host immediately points to the item created from it (VM, server, device) and moves to the “In the inventory” tab. Ports and assignments given earlier move to this item.
- The “Scanning of this host” card in the details shows the state of the last scan. With the status **“last scan with notes”** the text of the notes is shown below (e.g. a scan without root rights), and the button **Log of the last scan** opens the full run in “Scanning agents”.
- The **CVE** column in the list and the row “Vulnerabilities (CVE)” in the details show the status of the item the host belongs to – see [Vulnerabilities (CVE)](help:podatnosci). The neighborhood scan alone does not know software versions, so a host without an item has no status.

## A host that is already in the inventory

When a discovered host belongs to an item that has been scanned (SSH, Telnet, API, SNMP or agent), guesses are not needed:

- the system, kind, **vendor and model** come from the item and carry the mark “certain” with the source (e.g. “device scan”),
- such data also replaces a manual confirmation – it is the answer of the device itself, updated at every scan,
- a host without a name gets the name of the item.
- exception: a virtual machine known only from the hypervisor (without an agent scan) does not overwrite a manual confirmation – e.g. MikroTik CHR, which ESXi reports as “Other Linux”.

**A router on a virtual machine.** When you save a host linked to a virtual machine as a router, switch or firewall, it moves to **network devices**: the portal links it to the device with the same management address or creates a new one (named like the machine). The machine stays in the inventory, as it still runs on the hypervisor, and both items get a reference to each other in their notes. For a host saved like this earlier, use the **Move to network devices** button.

**Deleting a host together with the inventory.** When the host has a linked item or the inventory has items with its IP address (virtual machine, network device, server, hypervisor), the **Delete host** button opens a window listing them. The selected items are deleted permanently together with the host, each with what belongs only to it; untick the ones that should stay. A virtual machine comes back at the next hypervisor scan if it is still there.

**Bulk delete – a clean slate after changing the addressing.** Select hosts in the list (all of them, if you like) and choose **Delete hosts and everything linked to them** in the bulk changes. A preview opens first, and nothing disappears before you confirm. Deleted are: the host entries; inventory items with these addresses (network devices, servers, hypervisors with their machines, virtual machines – each can be unticked); scan access with logins and passwords; access data on relay agents; reports of installed agents (the old agent is blocked so it does not return with the old addressing); hosts discovered only by the devices being deleted; IP address entries and networks in which nothing remains. A relay agent installed on a deleted host is only offered and unticked by default, because without it scanning cannot continue. Make a database backup before a large deletion.

The vendor and model are shown under the kind and system in the list and on the host card. The network card vendor (from the MAC address) stays next to the MAC address.

## Host card

Clicking a host opens its card instead of the list (go back with the “Discovered hosts” button). The first tab, **Host**, holds the discovery data: address, MAC, system and type, ports, observations, confirmation, assignment, deep scan and console.

When the host is linked to an inventory item, next to it are **that item's tabs** – the same as on its card: data and editing, projects, tasks, documentation, availability, security, console, RCE, location, people and licences, photos, monitoring. Some data repeats in the “Host” tab – there you see what the scan saw, in the item's tabs what is in the inventory. Saving in the item's tabs takes you to the item's card.

A host without an item has an **Inventory** tab: create an item from this host or link it to an existing one. The item does not need access to the device – after creating it you return to the host card, now with the item's tabs.

**The same address in different segments means different devices.** The portal merges entries by IP address only within one network segment and when the MAC addresses do not contradict each other. A container address is merged with the container only when the host was seen solely by the server the container runs on. When in doubt, two separate entries remain.

## The same MAC address = the same host

Entries with the same MAC address are one device under several IP addresses: a router or server in several networks, or a host that got a new address from DHCP. The list marks them “same host ×N”, and the host card gives the other addresses.

- If one of these entries is linked to an inventory item, the others are linked to it automatically.
- If none is linked and one has a manually confirmed kind and system, the others inherit it.

A MAC address is not taken into account when it proves nothing: addresses of virtual gateways (VRRP, HSRP, GLBP), group addresses, and a MAC under which more than 8 addresses are seen (a router answering for other addresses). Matching by MAC works within one network – from behind a router you see the router's MAC, not the host's.

## Merge hosts

`Network → Merge hosts` gathers entries that are the same device and joins them into one.

| Group | When it is created | Rating |
|---|---|---|
| same MAC address | two or more entries with one MAC | certain |
| same inventory item | entries linked to one item (a router in several networks, a server with several cards) | certain |
| same host name | the same name with different MACs | to check – e.g. several access points with the same name are different devices |

How to merge:

1. In a group select the entries to merge and mark the **main** one – its IP address stays the host's address. The system suggests the entry linked to an item, responding to ping and with the most data.
2. **Merge selected** joins the group; **Merge all certain ones** does it for all groups rated as certain.

What happens to the data:

- empty fields of the main entry (MAC, name, description, vendor, model, company) are filled in from the other entries; a name such as “localhost” gives way to a real one,
- the system and kind come from the entry that knows the most from a scan: certain data from an item scan → deep scan → manual confirmation → guess; with equal rank the fuller description wins,
- the most recent deep scan result stays, notes are combined, and the “Deep scan” setting stays on if any of the entries had it,
- ports (at their own addresses), observations from devices, assignments and detected connections move to the main entry,
- under each group you see in advance what will be filled in and from which entry.

The addresses of removed duplicates become **additional addresses** of the main entry: they are shown in the list under the IP address and on the host card, and further scans do not create new entries for them. The table “Already merged” lets you **detach** an address – it immediately comes back as a separate entry in the discovered hosts list (with the MAC and name from the time of the merge) and, when an inventory item has this address, linked to it. The merge itself cannot be undone: the combined data stays with the main entry.

A group with entries belonging to **different** inventory items is marked as a conflict and cannot be merged until you correct the links.

### Manual merge

When the system did not build a group by itself (different MAC, different name), use the **Merge manually** card at the top of the page:

1. Search by IP address, host name, MAC, description or additional address (at least 2 characters).
2. Select the discovered hosts that are the same device and mark the **main** one.
3. If needed, choose the **inventory item** (network device, virtual machine, physical server or hypervisor) the main entry should be linked to.
4. Click **Merge selected**.

Two discovered hosts are enough, or one host and an inventory item – then the host is only linked. Hosts previously linked to another item are unlinked from it; the item itself stays in the inventory. Hosts and items marked as a **duplicate** are not unlinked but merged.

**Duplicate in the inventory.** When the same device is in the inventory twice (e.g. two network devices), select the item that **stays** and mark the other one as a **duplicate**. The duplicate is deleted, and everything that pointed to it – discovered hosts, projects, tags, people, documents, accesses and scans, history, charts, incidents, child items – moves to the item that stays. Empty fields are filled from the duplicate. Details read by scans (interfaces, partitions, accounts, packages) stay with the item that already has them. The **Entries that will move** column shows how much data will move. It is enough to search for both items by name – selecting hosts is not needed then. When you come here from the discovered hosts list and the selected hosts were linked to different items of the same kind, the duplicate is already marked. The merge is written to the action log; it cannot be undone.

**Duplicates in the inventory are detected automatically.** When an item's address is already an address (main or additional) of a discovered host linked to another item of the same kind – usually after merging hosts that each had their own item – a **Duplicates in the inventory** card appears at the top of this page, and the item list (e.g. network devices) shows a button with their number. **Check and merge** opens “Merge manually” with both items and the duplicate already marked. You can also select duplicates in the list of network devices, physical servers or hypervisors and choose **Merge – this is the same device** in **Bulk changes**: the first selected item stays, the others are marked as duplicates (virtual machines have their own “Merge – it is the same host”). The **Merge** button above the list does the same – it becomes active once at least two rows are selected.

You can also tick several hosts in the **discovered hosts** list and choose **Merge – this is one device** in **Bulk changes**. The same card opens with the hosts already ticked and suggested inventory items (linked to them or matching their address or name); the host linked to the inventory is preselected as the main entry. Nothing changes until you click **Merge selected**.

## Assignment to a company and project

An unknown host remembers its assignment; when you create an item from it or a scan matches it to an existing one, the assignment moves to that item. A host already in the inventory shows the assignments of its item.

## Discovered by

The **Discovered by** column and field (discovered hosts, network devices, servers, hypervisors, VMs and networks) shows where the data came from: **Portal** (scan from the portal), **Probe** with its name, **Relay** with the relay agent's name, or **Agent** with the name of the host running the agent. Hover to see through which device or scan target. A VM also gets the source of its hypervisor, and a network the sources of the hosts discovered in it.

## Ports and viewpoints

The **Ports** tab on an item card and the list `Applications → Detected ports and services` show ports with the information “seen from”: from the portal, from a named probe, or reported by an agent on the host itself. The same port may be open from one network and invisible from another.

## Detected connections

When a network device sees a host's MAC address, the system records through which port and VLAN the host is connected. This way known items get into the right VLANs, automatic entries appear in “Connections (cables)”, and the layered map draws these connections.

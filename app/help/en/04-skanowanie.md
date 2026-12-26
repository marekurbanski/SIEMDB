# Scanning devices
<!-- grupa: Scanning | opis: Adding devices to scan over SSH, WinRM, Telnet, API or SNMP, the schedule, the log and passwords. -->

`Scanning agents` is the place where you point to devices, and the system connects to them by itself and fills in the inventory: hardware, system and versions, interfaces, VLANs, addresses, virtual machines, network neighbors. A scan only reads data – it does not change the configuration of devices.

## Adding a device

The form opens from the menu `Settings → Agents → Add device` or with the button above the list; saving and **Cancel** return to the list. At the bottom of a Linux host’s edit page you will also find the security tools ([SIEM](help:siem)). Below the device list is the **Host reports** table – results of scans and agents, not settings.

**Straight from the item card.** A network device, physical server, hypervisor and virtual machine have a **Scanning this device** card on the **Overview** tab: choose the kind and connection, enter the login and password, and the item lands here with its management address, already linked to it. When access already exists, the card shows its state and a **Change login and password** button. For servers and machines there is also a link to the agent, which sends the result to the portal on its own instead of using a password.

The form “Add a device to scan”:

1. Choose the **device** and the **connection** – the port is filled in by itself.
2. Enter the address, login and password (for the FortiGate API – a token).
3. Optionally a name, notes and an assignment: company, project, tags.
4. **Save and scan** requests the first scan right away; **Save** only adds the device.

| Device | Connection | What is collected |
|---|---|---|
| Linux | SSH or Telnet | system and version, CPU/RAM, partitions, interfaces, VLANs, ports, services, packages, local accounts, BIOS and motherboard |
| VMware ESXi | SSH | the same plus virtual machines, datastores, vSwitches and port groups with VLANs, sensors, host BIOS |
| Proxmox VE | API or SSH | VMs and containers, storage, networks, VLAN tags on VM cards |
| Windows | SSH (OpenSSH + PowerShell) or WinRM (port 5985 / 5986) | system, disks, interfaces, ports with processes, services, installed programs, accounts, Hyper-V |
| Cisco IOS / IOS-XE | SSH, Telnet or SNMP | version, model, serial number, bootloader, VLANs, access/trunk ports, addresses, ARP, CDP |
| MikroTik RouterOS | SSH, API (RouterOS 7), Telnet or SNMP | version, RouterBOOT, packages, interfaces, VLANs, addresses, routes, tunnels, DHCP, ARP, neighbors, WiFi, configuration dump |
| FortiGate | API (token), SSH, Telnet or SNMP | model, FortiOS, interfaces, VLANs, addresses, ARP, WiFi networks |
| FortiManager, FortiAnalyzer (type "FortiGate") | SSH | model, serial number, version, interfaces, routes, CPU, RAM, disk, HA mode, licence, managed devices, configuration |
| Other network device | SNMP | name, description, vendor, model, serial number, firmware, interfaces with MAC addresses and speed, IP addresses, VLANs (802.1Q), ARP, LLDP neighbors |

### WinRM (Windows without SSH)

Windows can be scanned over **WinRM** – remote PowerShell, which is on by default in server systems (open port 5985). In `Scanning agents` choose the type **Windows** and the connection **WinRM**; the port is suggested by itself.

- **Port 5985** (HTTP) – NTLM login; the password does not cross the network, and the content of every message is encrypted with the session key. **Port 5986** (HTTPS) – encrypted with TLS.
- **Account**: an administrator. Enter a domain account as `DOMAIN\login`, a local one with the login alone.
- The range of data is the same as over SSH – the same read-only script is run. Nothing needs to be installed in Windows.
- If WinRM is off (typical of Windows 10/11): in PowerShell as administrator run `Enable-PSRemoting -Force`.
- “Rejected the login or password” with the right password and a local account other than the built-in Administrator usually means remote UAC (`LocalAccountTokenFilterPolicy`) – use a domain account or the built-in Administrator.
- Kerberos and certificate login are not supported; the server must accept Negotiate/NTLM (the default setting).

### Telnet

A **Telnet** connection works the same way as SSH – the same commands and the same range of data – and is meant for devices that have no SSH. You enter the login and password as for SSH (on Cisco the same password is used for `enable`).

> Telnet encrypts nothing: the login, the password and the data read cross the network in clear text. Use it only in a trusted management network and only when the device does not support SSH.

### SNMP

An **SNMP** connection reads the standard tables of a device (port 161/UDP), so it also works with hardware the system does not know by name – then choose “Other network device (SNMP)”.

| Version | What to enter |
|---|---|
| v1, v2c | *community* – type it in the password field; the login stays empty |
| v3 without authentication | only the user name |
| v3 with authentication | user, password and algorithm: MD5, SHA or SHA-224/256/384/512 |
| v3 with encryption | additionally an encryption password and algorithm: DES, AES-128, AES-192, AES-256 (for Cisco the separate variants AES-192-C / AES-256-C) |

Not everything available over SSH can be read over SNMP: there is no configuration dump, tunnels, DHCP leases or WiFi networks. If a device has SSH or an API, choose that – leave SNMP for the rest.

> A scan changes nothing, but the account must be able to log in and read the configuration. On MikroTik a read-only account may not be enough: pinging the neighborhood requires the `test` right, and the configuration dump – wider permissions. On Linux the scan tries in turn: the root account, sudo without a password, sudo with the scan account password (the scan log says which worked). Without any of them some data (port processes, firewall) will be incomplete. Whatever the account cannot read, the scan skips and notes in the log.

## This portal as a scanning device

The **This portal** card on the scanning agents page. After ticking “Use this portal as a scanning device”, the portal scans the given networks itself, at the same rhythm as the device scan:

1. it pings every address (in its own local network it asks over ARP, so it also sees hosts that do not answer ping),
2. it reads names from DNS,
3. it checks common TCP ports – at most 40 hosts per run, each address no more than once every 12 hours.

It does not log in to hosts and needs no passwords. The result is in [Discovered hosts](help:otoczenie), filter “portal SIEMDB”. A host that stopped answering stays on the list marked as not answering.

Enter IPv4 networks (public addresses used inside the network too) from /20 to /32, at most 16 networks and 4096 addresses. The portal suggests its own networks when it runs in the host network. In the Docker network (also on macOS and Windows) MAC addresses and hosts that do not answer ping are not visible.

## Scan on request and schedule

- **Update** next to a device requests a scan; it runs in the background within a few seconds, and the “Status” column shows “queued”, “scanning…” and the result. The page refreshes by itself.
- **The automatic scan** covers all active devices every 15 minutes (exactly at :00, :15, :30, :45). Its state is shown in the header of the device list. These scans produce the usage charts and the availability history.
- **Scans at once** (`Settings → General → Device scanning`, default 4, at most 500): the portal scans this many devices at the same time, each in a separate process. With many devices a full pass takes several times less. The portal lowers this number itself when the database will not accept that many connections (`max_connections` minus 40).
- **Minimum interval between scans** (same place, default 10 minutes, 0 = no limit): an automatic pass skips a device scanned less than this many minutes ago, so it is not burdened with too frequent logins. A manual **Update** always scans right away.
- A device with the note “probe: …” is scanned by a probe standing in its network, not by the portal – see [Probes](help:sondy).

## Result, log and diagnosis

- The **Link** column points to the inventory item created or updated by the scan.
- The **Log** button shows the last scan step by step.
- When an SSH login fails, the log contains the full answer of the device, the conversation with the SSH server (version, offered login methods) and a conclusion: host unreachable, no common algorithms, password rejected or password login turned off. With a rejected password the log describes the saved password without its content (number of characters, trailing spaces).

## Assignment set on a device

The company, project and tags chosen in the form go to everything the scan finds: the device itself, the server and VMs of a hypervisor, hosts from the neighborhood.

- The assignment is given **once** per item – whatever you later remove manually does not come back.
- Changing the assignment on a device makes the next scan give it anew to all the items found.

## Passwords

- Device passwords are encrypted in the database with the key from the file `app/storage/scan_secret.key`. **Make a copy of this file** – if it is lost, the passwords must be entered again.
- Special characters in a password (`!`, `$`, a space) are not changed.
- Logins and passwords entered here are used only by the scanner: they are not shown in “Access” or on the item card, and they cannot be viewed anywhere. You can only replace them with new ones. Access that people should see is added separately in [Access](help:uprawnienia).

## Removing a device from the list

Removing an entry deletes the scan history and the agent report, but the inventory items stay. The other way round: deleting an item from the inventory **turns off** its scanning access (keeping the password), so that the next scan does not recreate the item.

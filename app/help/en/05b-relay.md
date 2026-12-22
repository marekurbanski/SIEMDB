# Relay agent

<!-- grupa: Agents | opis: An agent in Docker in another network: an SSH tunnel to the portal, scans, jobs and a console to the devices behind it. Two modes: server and client. -->

A relay agent is a Docker container that you set up in a network the portal cannot see. It keeps a **permanent SSH tunnel** to the portal and:

- receives **logs** (syslog) from devices in its network and passes them to the portal,
- **scans** its own network and devices, and sends the results to the portal over the API through this tunnel,
- is a **hop**: an SSH/Telnet console from the portal goes through the tunnel to the agent, and from it to the device.

When the agent's computer has several network cards (e.g. 10.0.0.5 and 192.168.10.5), the agent sweeps **every IPv4 network it has an address in** (public ones too) – up to 8 networks, each up to /24. Docker and virtual interfaces are skipped. The addresses the agent sees are on the **Relay** page in the “IP addresses” column. It can also scan devices in a network where it has no address (a target with “Scanned by: Relay agent”), as long as it has a route to them.

**What the agent collects.** In its own networks, the same as the portal's environment scan: ping, MAC addresses from ARP, DNS names, common TCP ports with banners, and the TLS certificate and web page on ports 443, 8443, 80 and 8080 (hence the host name from the CN, the vendor and the type, e.g. FortiGate). Devices that the agent scans over SSH or API have the same data as when scanned from the portal. If a device has “Use this device for neighborhood scanning” ticked, the agent also checks the hosts from its ARP and DHCP tables: it pings them from the device and checks their ports itself. The portal prepares that list of hosts at one scan of the device and the agent checks them at the next one, so they appear in “Discovered hosts” one cycle later.

Agents do not talk to each other - each one is connected only to the portal.

## Two modes

| Mode | Who sets up the tunnel | What to open in the firewall |
|---|---|---|
| **Server** | the portal connects to the agent | the agent port (you choose it when downloading, e.g. 443 or 9443) |
| **Client** | the agent connects to the portal | the portal tunnel port (`SYSMON_TUNNEL_PORT` in the portal's `.env`, 2222 by default) |

The portal tunnel port is separate from the port of the web page. Once the tunnel is up, both modes work the same way.
The chosen port carries the SSH protocol, also when it is 443 - a firewall that inspects the content of traffic may block it.

## Downloading and starting

1. **Settings → Agents → Relay agent → Download agent**: name, mode and address. In server mode you can enter the agent address later in the table, as `IP:port`.
   In client mode enter the portal address **as seen from the agent's network**.
2. Optionally enter the **networks for which the console may be opened through the agent**. An empty field = all that the agent sees.
3. Unpack the ZIP on a machine with Docker and run:

```bash
./start.sh     # builds the image and starts the agent (the first time takes a few minutes)
./stop.sh      # stops it
```

On Windows: `start.bat` and `stop.bat`. Logs: `docker logs -f sysmon-relay-NAME`.

**Without copying the ZIP:** instead of “Download ZIP” click **Install link**. The portal shows a command (a `curl` and a `wget` version) to paste on the agent host:

```bash
curl -fsSk 'http://PORTAL:8080/relay_get.php?t=…&f=tgz' | tar xz && sh sysmon-relay-NAME/install.sh
```

The command downloads the package into the current directory and runs `install.sh`. The script switches to `sudo` by itself, checks Docker and Docker Compose and installs them if they are missing (the vendor script `get.docker.com`, and if that fails – the system packages; Alpine: `apk`), starts the Docker service and the agent. `install.sh` is in the ZIP too.

- The host must reach the portal. If the address field shows `localhost`, enter the IP address or name of the portal – the command updates itself.
- The link works **once** and is valid for **an hour**; then the package is removed from the portal. It contains the agent keys – do not paste the command where others can see it.
- Generating a link (like downloading the ZIP) replaces the keys of the agent with that name.
- Installing Docker needs internet access on the host. It works on Linux; on Windows and macOS install Docker Desktop and use the ZIP.

On Linux the agent works in the host network and sees MAC addresses. Docker Desktop (Windows, macOS) does not provide such a network: device scans
and the console work, but neighbor discovery sees only Docker's internal network.

**Do you have an agent from before version 2.0?** In the table it has the note “old agent – download a new package”. Stop it (`./stop.sh` in its old
directory), download a package for the same name and start it in a new directory. Credentials and discovered hosts stay in the portal.

**Custom name.** The agent ID (e.g. `relay-9a1c`) is set by the portal and cannot be changed. To know which agent is which, give it a custom name – when downloading (the “Custom name (optional)” field) or later on the **Relay** page in the “Agent” column. The name appears wherever you choose or see the agent: “Scanned by”, “Discovered by”, the console route, the agent's network.

**Agent networks.** The “Networks” button next to an agent opens the list of its address ranges. For each you can set the **network zone** (stored on the network in the inventory – everything in that range gets it), **company**, **project** and **description**. Company, project and description go to hosts the agent discovers in that network (and their inventory items) and to devices the agent scans – right after saving and with every later result from the agent. They are assigned once: what you change by hand later does not come back. Empty fields change nothing.

**Additional networks (routed).** On its own, the agent sweeps only the networks where it has an address. Enter a network reachable through a router (the agent has no address in it but has a route to it) in the agent's “Networks” view, in the **Additional networks (routed)** field – one per line, e.g. `10.20.0.0/16` and `192.168.10.0/24`. IPv4 networks are allowed (public addresses used inside the network too), from /16 to /32, up to 262,144 addresses in total (four /16 networks); an address without a mask is a single host. The agent gets the list at its next discovery, pings every address (about 1000 requests per second, so a /16 network takes about a minute) and then checks the ports of the hosts that replied. The hosts land in “Discovered hosts” just like those from its own network, but **without MAC addresses** (they do not pass through a router). The agent will not find hosts that do not answer ping. Additional networks also appear in the table below, so you can set their zone, company and project right away. The traffic comes from the agent's computer – any firewall on the way must let ping and the checked ports through.

## Updates

The portal remembers which scripts each agent has and **sends new ones by itself** when they change. If that fails (e.g. the tunnel is down), it tries again every minute.
The agent switches over after finishing scans and jobs; open consoles keep working. If the new version does not start or cannot communicate
with the portal, the agent **goes back to the previous one**, and the table shows the reason. The portal tries again after an hour or when you click **Try again**.

- **auto: on / off** under the version switches the automatic mode; when it is off, the **Update** button starts sending.
- “download a new package” means that the agent container itself has changed. This is rare, and only then do you need to do something on its machine.

## Route to a device (hop)

The console buttons (**Discovered hosts** → address, the **Console** tab of a device) say which way the connection goes: `SSH 22` directly
from the portal, `SSH 22 · name` through an agent. The portal **remembers the last route used** and shows it first, as a dark button.

The **Route** field under the buttons sets it permanently, e.g. “always through the agent office”. It then applies to the console and to RCE scripts.
When several routes lead to an address and none has been chosen yet, an RCE script **does not run** and says why - the same address in two
networks may be a different device.

## The same address in two networks

Every agent has a **separate network**. `192.168.1.1` behind agent A and `192.168.1.1` behind agent B are two different devices: separate in the list of discovered
hosts, in the inventory, in the console and in scripts. The address then shows which network it is from.

The portal treats them as one device only when the MAC address or serial number matches.

If an agent is in the same network as the portal or another agent, set this in the table in the **Network** column: “same as of the portal” or “same as of agent X”.
Without this, hosts whose MAC address is not visible will be on the list twice. After the change the portal merges entries with the same addresses;
when they belong to different inventory items, they stay separate.

The deep scan is run by the portal, so it does not work for hosts in an agent's network. The list of networks and VLANs is shared: the class `192.168.1.0/24` used
in two places is a single entry there.

## Device logs

The agent receives syslog on port 514 (UDP and TCP) and passes it through the tunnel to the portal, which sends it to rsyslog. You choose the port when downloading the package; 0 turns receiving off. To change it later: `SYSMON_SYSLOG_PORT` in the agent’s `.env`, and in Docker Desktop also in `docker-compose.desktop.yml`.

Ready commands are in the device’s **Security** tab. On Linux the agent reports its own address to the portal. In Docker Desktop it does not know the computer’s address, so enter it in `Settings → SIEM`.

- Port 514 may be taken by that computer’s own rsyslog. The agent reports it in the table (**Logs** column) and retries every minute.
- The port must be open in the firewall of the agent’s computer, but only for the device network. Whoever can send to it can plant false logs.
- Without the tunnel, logs wait on the agent’s disk: up to 500,000 entries, then the oldest are dropped.
- An agent from a package older than version 2.1 receives logs on Linux after the script update alone. In Docker Desktop you need to download a new package.

## When the tunnel breaks

The agent keeps scanning with the last list of devices, and the results wait on its disk (up to 200,000; then the oldest ones disappear). When the tunnel is back,
they go to the portal with the time they were collected, so the charts have no gap. The **In queue** column shows how many results were waiting at the last contact.

## Security

- Login **with keys only**, no passwords. Every package has its own keys, and both sides know the other's key in advance - nobody can step in between.
- Downloading a package again replaces the keys: the old one stops working.
- The agent key opens in the portal only a tunnel to three API addresses: results, jobs and the credentials of **this** agent. It gives no shell and no access to the panel.
- On the agent the portal can only: send scripts, ask about the state and open a connection to a device in the allowed networks.
- The agent keeps device passwords for scans encrypted in memory, not on disk. A password typed in an SSH console passes through the agent encrypted.
  However, the portal does not check whether the SSH key of the device itself has changed. **Telnet is not encrypted** - from the agent to the device the password goes in clear text.
- **Cut off** closes the tunnel at once, together with open consoles. **Delete** also removes the keys and credentials (discovered hosts stay).
- Console connections are in the **Logs** (who, when, where, through which agent) and in the log of the agent itself.

Whoever takes over the portal also gets to the networks behind the agents. Limit this with the allowed networks field and with a firewall between the agent and the rest of the network.

## Agent settings (`.env` in the agent directory, then `./start.sh`)

| Variable | Meaning |
|---|---|
| `SYSMON_ALLOW_NETS` | networks for the console, e.g. `192.168.1.0/24,10.0.0.0/8`; empty = all |
| `SCAN_INTERVAL_SECONDS` | how often to scan, in seconds, before the first contact with the portal (then the portal value applies) |
| `SYSMON_SCAN_WORKERS` | how many devices to scan at once before the first contact with the portal (10; then Settings or Relay → Networks) |
| `SYSMON_HEALTH_INTERVAL` | how often (seconds) to run the quick check (ping and port) before the first contact with the portal (300, 0 = disabled; then Settings or Relay → Networks) |
| `SYSMON_PORTAL_HOST`, `SYSMON_PORTAL_PORT` | address and tunnel port of the portal (client mode) |
| `SYSMON_SSH_PORT` | agent port (server mode); in Docker Desktop also change it in `docker-compose.desktop.yml` |

`.env` and the `config` directory contain keys - do not share them. `data` holds the queue of results.

## Credentials

You enter the login and password for devices in **Hosts discovered by agents**. An agent gets only its own entries.

You can also add a device you know is behind the agent directly in `Settings → Agents → Add device`: in **Scanned by**, choose **Relay agent: name**. The address must be an IP, and the type one the agent supports (ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate; SSH or API). The password goes to the agent's credentials, and the scan result to the same entry in the list. Deleting the entry also removes the data from the agent.

## Troubleshooting

The **Tunnel** column gives the reason for a missing connection:

- **the agent is not connected** (client) - check that the container is running and that the portal tunnel port is visible from its network.
- **nothing is listening / no response** (server) - check the address, the port, the firewall and that the container is running.
- **someone other than this agent responds** - there is another machine or an older package at this address. Start the one downloaded last.
- **the agent rejected the portal key** - the portal has new keys (e.g. restored without a copy of the `tunnel` directory). Download the package again.
- **the tunnel container is not running** - on the portal run `./run.sh` and look into `docker logs sysmon_tunnel`.

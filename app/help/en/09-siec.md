# Network: devices, addressing, VLANs, WiFi
<!-- grupa: Data and views | opis: Network devices and everything related to them – IP networks, VLANs, WiFi networks and connections. -->

Network data comes mainly from scans of routers, switches and firewalls. You add manually what a scan does not see.

## Network devices

The device card has tabs that depend on what the device reported:

| Tab | Content |
|---|---|
| Overview | model, system, CPU and RAM usage, charts |
| Interfaces | ports with the VLAN mode (access / trunk), link state and traffic |
| Routing | the route table and manual “access between networks” entries |
| VPN and tunnels | WireGuard, IPsec, point-to-point tunnels |
| Devices in the network | hosts seen by the device: ARP, DHCP, the MAC table |
| WiFi | networks, transmitters and connected clients |
| Management services | enabled services (SSH, web, API…) |
| Configuration | the last configuration dump (without passwords) |
| VLANs, Ports, Detected connections | links with the rest of the inventory |

## Networks (IP addressing)

- Every IP address in the system is a link to its network.
- The network card has the **Addresses in the network** tab – all devices from this class, also hosts known only from ARP.
- A network can be linked to a VLAN, a company and a data center.
- For a network larger than /24 the address grid shows one /24 block at a time. The block list shows how many addresses are in use in each block (devices, servers, VMs and hosts discovered by scans). Choosing a block keeps you on the same tab.

## Network zones

A zone says what a network is for: LAN, DMZ, WAN, guests. You edit the list in `Settings → Dictionaries → Network zones`. A network has one zone; choose it in the network’s data, or tick many networks at once on the zone’s card. On the network list you can also select rows and choose **Network zone – set** in “Bulk change”. The **Order** field sets the order of zones; empty = the zone goes to the end of the list.

The zones of devices, servers and machines are **worked out by the portal** and shown in the card header and in a list column. An element can be in several zones. It is placed in a zone when:

- it has an address in a network of that zone,
- another device sees it on an interface in that zone,
- a relay agent whose network is in that zone sees it.

Click the zones in the header to see the reason. When the interface through which a host is seen is unknown, the zone is passed on only by a device that is itself in one zone - otherwise a router would put every host into all zones.

**Manual zone.** On the lists of devices, servers, hypervisors, VMs and discovered hosts, select rows and choose **Network zone – set manually** in “Bulk changes” (a specific zone or “no zone”). A manual zone replaces the computed one and is marked with a hand icon. **Network zone – compute from the network** returns to automatic computation. A discovered host that is in the inventory takes the zone of its element. Hosts seen through an interface in a network without a zone no longer inherit zones from other interfaces of the same router.

## VLANs

- The list of VLANs shows in the “Devices” column where each VLAN occurs.
- The VLAN card: the tabs **Devices** (port by port, access / tagged / native mode) and **Networks and connections**.
- The card of a device or VM: the **VLANs** tab with its VLANs.
- Assignments from a scan disappear when the next scan does not confirm them; manual ones stay.

## WiFi networks

`Network → WiFi networks` and the “WiFi” tab of a device show networks (SSIDs) with their band, security, VLAN, transmitters and clients.

- A scan adds networks by itself (MikroTik, FortiGate, Cisco).
- **A scan does not fetch network passwords.** A password can be entered manually – it is encrypted, and revealing it requires the password permission.
- A network that disappeared from the configuration is deleted; if it has a password, note or tag entered – it stays as turned off.

## Connections (cables)

A list of connections between devices: access / trunk mode, VLANs, cable type. Entries are created manually or automatically from what devices see (MAC addresses, LLDP, CDP). A manual entry takes precedence over an automatic one.

## Next

- How to get from device A to B: [Access paths and the route between devices](help:sciezki).
- Hosts that devices see but that are not in the inventory: [Discovered hosts](help:otoczenie).

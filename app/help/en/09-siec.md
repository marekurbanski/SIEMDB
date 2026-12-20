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

# Access paths and the route between devices
<!-- grupa: Data and views | opis: How to get from A to B – described paths, routes calculated from addressing and routing, and manual entries about access between networks. -->

`Projects → Access paths` has three tabs.

## Described paths

Sequences of steps (“hops”) built manually, with a description of the method: routing, SSH tunnel, jump server, access menu. The search at the top finds paths from project to project, and the graphical editor lets you rearrange the steps. Paths are visible on the cards of the items that appear in them.

## Route between devices

You enter two devices – a name or an IP address, also from outside the inventory – and get all routes that follow from the data in the database. **Nothing is checked live.**

- **Directly** – both devices have addresses in the same network. A shared VLAN and the switch ports on which the addresses are seen are shown separately.
- **Through intermediate devices** – routers, firewalls, L3 switches, point-to-point tunnels, and servers and VMs with addresses in several networks.

Every device on the way gets a verdict from its routing table:

| Route status | Meaning |
|---|---|
| directly | both devices in the same network |
| consistent with routing | every device has the target network connected or a route leading exactly this way |
| possible – to be confirmed | the networks meet, but data is missing (a device not scanned, a host with two cards, the route does not start from the gateway) |
| inconsistent with routing | the routing table sends traffic elsewhere or has no route |
| blocked manually | a device on the way has a “no access” entry |

- The **return route** is also calculated – routing can be asymmetric.
- When there is no route, the page explains why: which networks both ends are in and where the trail ends.
- A route found can be **saved as a described path** with a button, and protocols added to it.

## Access between networks

What scans do not show – a firewall rule, NAT, a server forwarding traffic – is recorded as an entry on a device: **from network → to network**, the direction (one way or both), **access allowed / no access**, protocol, port and notes.

- “Access allowed” confirms the passage through the device, “no access” closes the route.
- The protocol and port are information shown with the route; the route finder does not filter by protocol.
- You add an entry in this tab, from the link “mark access manually” next to a step of a found route, or from the “Routing” tab of a network device.

## Limitations

- Routing tables come only from scanned network devices; servers and VMs do not provide them.
- The main routing table counts; a route from an additional table is described as policy routing.
- IPv4 only.

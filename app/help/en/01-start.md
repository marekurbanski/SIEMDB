# Getting started
<!-- grupa: Getting started | opis: Screen layout, search, the global filter and the item card. -->

SIEMDB is an infrastructure inventory: companies, data centers, hardware, virtual machines, networks, projects and applications – linked together and largely filled in automatically by scans. This topic shows how to find your way around.

## Screen layout

- **Menu on the left** – lists of items grouped by subject (Projects, Organization, Locations, Physical servers, Virtualization, Network, Applications, Maps) and Settings with its submenus (agents, users, dictionaries, API).
- **Top bar** – search, the global filter (Company, Project, Tags), the `A-` / `A+` buttons that change the text size, the language flag, the `?` icon that opens help for the current page, and sign out.
- **Dashboard** – item counts and shortcuts to lists.

## Search

The field at the top (keyboard shortcut `/`) searches everything at once: names, IP and MAC addresses, serial numbers, VLANs, discovered hosts, access paths, scan data (vSwitches, datastores, routes, DHCP leases), tasks, documents (including their content and attachment names), SIM cards, and also this Help and the API description.

- While you type, suggestions appear in the form “name :: kind” with the menu path.
- `Enter` without choosing a suggestion opens a results page with the place in the menu, the matching field and links to the item's tabs.
- Results respect your permissions and the global filter.

## Global filter

Three fields in the top bar narrow **all** lists, the dashboard, maps, discovered hosts and search to the chosen company, project or tags.

- Within one field it is enough to match any of the chosen entries; between fields all must match.
- Company and project also cover the infrastructure their items run on (the VM's hypervisor and server, networks, VLANs, rack, data center). A tag covers exactly the tagged items.
- Above the page content you see the bar “View narrowed to: …”. Clicking an entry removes it, “show everything” turns the filter off.

> The filter is only a view in the current session, not a permission. The card of an item outside the filter still opens, and licenses, access paths, the action log and users are not filtered.

## Item card

Clicking a name in a list opens a card with tabs. The set of tabs depends on the kind of item:

| Tab | What it contains |
|---|---|
| Overview | current usage, charts and the most important facts (hypervisors, VMs, servers, network devices) |
| Data and editing | custom name, tags, management access and a form with all fields |
| Projects | projects the item belongs to (there can be several) |
| Documentation | documents assigned to the item, its project or model |
| Availability | “up / not responding” history |
| Versions and software | system, firmware, detected programs and version change history |
| People, licenses | contacts; licenses have a separate “Licenses” tab |
| Photos | photos of the hardware (servers, devices, racks, data centers) |
| Accounts and access | user accounts on the item |

- **Custom name** (top of the “Data” tab) – a name given by you. Scans do not overwrite it, and the name from the scan stays as a note.
- **Quick preview** – the eye icon next to every link to an item shows its most important data without leaving the page (close with `Esc`).
- **The card header** shows whether management access is saved, who is responsible for maintenance, and the power action buttons.

## Where to start

1. Add a company and – if you want to divide the data – projects ([Inventory](help:ewidencja)).
2. Add the first devices to scan: a router, a hypervisor, a server ([Scanning devices](help:skanowanie)). Scans will add the rest by themselves.
3. Go through [Discovered hosts](help:otoczenie) and turn the important ones into inventory items.
4. Set the people responsible for devices ([Versions and software](help:wersje)).

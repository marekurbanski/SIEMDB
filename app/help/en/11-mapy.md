# Maps and diagrams
<!-- grupa: Data and views | opis: Graphical views of the infrastructure – the layered map, classic diagrams and the map of a single project. -->

## Layered map

`Maps → Layered map` draws the whole inventory as switchable layers: locations, servers, VMs, network devices, networks, VLANs, cables, projects, paths and – in the “Discovered hosts” layer – hosts not described yet. Turn on only the layers you need at the moment.

The **Columns** field divides the map into data centers or network zones, and the **Network zone** field leaves only one zone. Devices connecting zones have their own column.

## Classic diagrams

`Maps → Classic diagrams` shows diagrams of locations, networks and infrastructure with connection lines.
The **Grouping** field draws frames by data center or by network zone.

| Action | Effect |
|---|---|
| dragging the background | moves the diagram |
| mouse wheel | zooms in and out |
| dragging an item | changes its position (the “Layout” button restores the arrangement) |
| hovering | highlights the connections of the item |
| click | quick preview |
| double click | full item card |

There is also a full screen mode (exit: `Esc`).

## Project map

The button “Project dependency map” on the project card (`Projects → Projects`) opens a diagram of one project: applications, VMs, hypervisors, servers, racks, data centers, VLANs and access paths. It is the fastest way to see what a project depends on.

## Good to know

- Maps respect the [global filter](help:start#filtr-globalny) – choosing a company or project simplifies the diagram.
- Users with a limited scope have no access to the cross-cutting maps.

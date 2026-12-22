# Inventory: what is where
<!-- grupa: Getting started | opis: Kinds of items, how they are linked and where they are in the menu. -->

Every menu entry is a list of one kind of items. Items point to each other, so from any place you can reach the others: VM → hypervisor → server → rack → data center.

## Kinds of items

| Menu | Items | What they are for |
|---|---|---|
| Organization | Companies, Contacts, Licenses | who the owner is and whom to call |
| Locations | Data centers, Racks | where the hardware physically stands |
| Physical servers | Servers, Interfaces (IP), Partitions | server hardware |
| Device components | Cards, RAID controllers, RAM, power supplies, fans, SFP modules, SIM cards, sensors (temperature) - for servers and network devices | removable and added parts, with serial numbers |
| Virtualization | Hypervisors, Virtual machines, VM interfaces, VM partitions | ESXi, Proxmox, Hyper-V and their VMs |
| Network | Network devices, Interfaces, Networks (IP addressing), VLANs, WiFi networks, SIM cards, Connections (cables), Discovered hosts | see [Network](help:siec) |
| Projects | Projects, Tasks, Gantt chart, Documentation, Access paths | what the items work for, who takes part and what needs to be done |
| Applications | Applications, Versions and software, Detected ports and services | what runs on the machines |
| Settings → Dictionaries | Tags, People's roles, Document types | your own labels and pick lists |

## Adding and editing

- The **Add** button above a list opens an empty form; clicking a name opens a card with a form in the “Data and editing” tab.
- Most devices need no manual entry – a scan creates them. You add manually what a scan does not see: companies, projects, people, racks, devices without access.
- Fields filled in by a scan (system, version, number of CPUs, usage) are overwritten by the next scan. The custom name, notes, tags and assignments stay.

## Company and project

- **Company** – the owner. Items have no “company” field of their own: they belong to a company through a project.
- **Project** – what the items work for (e.g. ERP, Helpdesk, a customer deployment). It covers the assigned devices, servers, VMs and applications together with the infrastructure they run on.
- One item can belong to **many projects**.

> The former “Systems” have been merged with projects. Every former system is now a project with the same links, and old links lead to it.

You add an item to a project from the project card (the “Items” tab), from the item card (the “Projects” tab), in bulk from a list, or automatically – by setting a project on a scanned device ([Scanning](help:skanowanie)).

## Project participants and roles

The **Participants** tab on the project card gathers in one table the people from accounts on the project's servers, hypervisors, VMs, devices and applications, from the project's own accounts, from contacts and from task assignments. Next to each person you see their role and the places they come from.

- A **role** (e.g. administrator, developer, project manager) is a field of an account, a contact and a portal user.
- The list of roles is kept in `Settings → Dictionaries → People's roles`. Deleting a role leaves the people, just without it.

## Tasks

`Projects → Tasks` is the list of tasks from all projects; the tasks of one project are also on its card.

- A task has a subject, description, project, status (idea, planned, in progress, finished), priority and start date.
- Start and end times are optional (every half hour). Without them a task lasts whole days.
- **Completion** is chosen in 10% steps. A task with the status “finished” always has 100%.
- An empty end date means a task **without a deadline**. Overdue tasks are marked in the list.
- You can assign many people to a task, each with their role in that task.
- A task can concern many devices: choose a type (router, switch, server, VM, application…), then specific devices. The task is then also visible in the “Tasks” tab on the device card. A physical server and the hypervisor running on it are one machine, so they show the same tasks.
- A task can have several **parent tasks**, also from other projects. The portal does not let you arrange them in a loop.

### Gantt chart

`Projects → Gantt chart` shows the tasks of all projects on a timeline; the chart of one project is in its “Tasks” tab.

- The scale is changed with the buttons **Hours / Days / Weeks / Months**. The hour scale is divided into half hours and shows one week at a time; you choose the day with arrows or from a calendar. The red vertical line is now. The time axis is several times wider than the screen: move it left and right with two fingers on the touchpad, Shift + mouse wheel or the scroll bar; more time is added when you reach the edge.
- **Moving a task**: grab the bar and drag it left or right. **Making it longer or shorter**: grab the left or right edge of the bar. On the hour scale the change goes in half-hour steps, on the others in whole days. It is saved at once, and the **Undo** button under the chart restores the previous dates. `Esc` cancels dragging.
- **Order**: grab the dots on the left of a task and drag up or down (or use the arrow keys). The order is separate in each project, and a new task goes to the end.
- The text “no dates” can be dragged to a chosen place – the task then gets its dates.
- The darker part of the bar is the percentage completed.
- The bar color shows the status. A bar fading to the right is a task without a deadline, and a red line after the bar is a delay.
- An arrow leads from a parent task to the dependent one. A dashed red one means that the task starts before its parent ends.
- Arrows are visible only between tasks that are on the chart. Dependencies between projects are shown on the chart of all projects.
- The search field narrows the chart by subject, person and device. Clicking a bar opens the task.

## Documentation

`Projects → Documentation` keeps instructions, manuals and solutions to problems.

- You write the **Content** in an editor with headings, lists, tables, links and photos. A photo can be inserted with a button or pasted from the clipboard.
- **Attachments** are any files up to 100 MB each. Photos have thumbnails and a preview on click, other files are downloaded.
- The **Document type** is chosen from a list kept in `Settings → Dictionaries → Document types`.
- A document can be assigned to projects, to specific devices or to **every device of a given type and model** – e.g. a manual for a switch model appears in the “Documentation” tab of every such switch. A physical server and the hypervisor running on it show the same documents.

## SIM cards

`Network → SIM cards` is a register of cards: ID number (ICCID), phone number, IMSI, operator, APN, static IP address, plan, owner, dates and a comment.

- A card sits in **one** device, and a device has at most one card from the register.
- A card found by a scan (an LTE modem in the device, e.g. MikroTik) is added automatically: with its ID number, IMSI and operator, assigned to that device. For a card entered by hand the scan only fills in missing numbers; status, phone number and PINs stay. If the device already has a different card in the register, the scan does not replace it.
- A card in a device takes over its projects. For a card without a device you enter projects separately.
- PIN, PUK and the APN password are encrypted. The **Show** button reveals them, which requires the right to see passwords. They are not in search or in logs.

## People, licenses, tags

- **Contacts** are assigned to items with a role (business owner, technical administrator, support…). Separately there is the **Responsible person** field for device maintenance – see [Versions and software](help:wersje).
- **Licenses** have an expiry date and a support contact; the list shows which ones expire soon.
- **Tags** are defined in `Settings → Dictionaries → Tags` and attached at the top of the “Data” tab or in bulk. They are used for filtering, permissions and exceptions in history retention.

## Racks and data centers

- A data center has an address and a map with its location (click on the map or search by address).
- The **Rack layout (U)** tab draws the rack with devices at their U positions – fill in “U position” and “Height in U” in the server or device data.
- Hardware photos (the “Photos” tab) are shown in the rack layout.

## Deleting

Deleting an item deletes what belonged only to it (charts, history, photos, assignments) and leaves shared resources. For a company and a project a preview comes first: what will disappear and what will stay. Details: [Settings and housekeeping](help:ustawienia#usuwanie-elementow).

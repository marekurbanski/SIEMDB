# Lists: filters, columns, bulk changes, export
<!-- grupa: Getting started | opis: Tools common to every list – filtering, your own column layout, changing many rows at once and export. -->

All lists in the system work the same way. Above the table there is a toolbar, under the headers – filter fields.

## Filtering and pages

- Under the header of each column there is a filter field. The text you type narrows the list to rows that contain it in that column; filters in several columns work together.
- Example: in the list of network devices type `cisco` in “Vendor” and `15.2` in “System version”.
- Above and below the table there are page number buttons and the information “Rows a–b of N”.

## Sorting

- Clicking a column header sorts the list ascending, the second click – descending, the third restores the original order. An arrow in the header shows the direction.
- IP addresses, numbers and dates are compared as values, not as text (10.0.0.9 comes before 10.0.0.10). Empty cells always go to the end.
- Sorting covers the whole list after filters, not only the current page.

## Columns

The **Columns** button lets every user set up the list their own way:

- tick which columns should be visible,
- change the order by dragging or with the arrows,
- choose the number of rows per page.

The settings are saved on your account – separately for each list – and come back after signing in on another computer. The “Default” button undoes the changes.

## Selecting

- The checkbox in a row selects the row; the checkbox in the header selects all rows after filters.
- Clicking with the `Shift` key selects a range.

## Bulk change

After you select rows, the **Bulk change** button opens a window with a list of operations:

| Operation | What it does |
|---|---|
| Responsible person – set / clear | says who is responsible for maintaining the selected devices |
| Tags – add / remove | attaches or detaches the chosen tags |
| Project – change / add / remove | “change” replaces the current project (all of them or one you point to) |
| Contact person – add / remove | with a role, e.g. Technical administrator |
| Set a field value | any form field except names, IP addresses, serial numbers and passwords; you can also clear a field |
| Network zone – set | devices, servers, hypervisors and VMs: manual zone; networks: the network's zone, which items with addresses in that network get right away |
| Scan access – add | network devices, servers, hypervisors and VMs: the management address goes to “Scanning agents” with one login and password (SSH, Telnet, SNMP or API); the scanner and hop are chosen automatically – see [Neighborhood](help:otoczenie) |

Each row is checked separately: the change covers only those you have the right to edit, and the message says how many were changed, how many skipped and how many needed no change.

## Merge – it is the same host

The same virtual machine is sometimes listed twice: once from the agent and once from the hypervisor’s machine list. When the entries share a MAC address, the portal shows this above the machine list and on the machine’s page – click **Merge entries**. For other entries, select them in the list and choose **Bulk change → Merge – it is the same host**. You will see a comparison: pick the entry to keep, then for each value (name, system, notes…) and each group of data (projects, ports, accounts…) which entry to keep it from. You need edit and delete rights to both entries; merging cannot be undone.

## Export

The **Export** button saves the list to Excel (`.xlsx`), CSV (semicolon-separated, opens correctly in Polish Excel) or PDF.

- The selected rows are exported, and when nothing is selected – all rows after filters.
- The layout of the file matches your column layout.

## Special columns

- **Status** – whether the item responds, with a bar of the last 24 hours ([Availability](help:dostepnosc)).
- **Management** – a green mark when SSH / API / Telnet access is saved; a warning when the last scanning connection failed.
- **Software** (VMs, servers) – the most important detected programs with versions.
- **Projects, Tags** – the item's assignments.

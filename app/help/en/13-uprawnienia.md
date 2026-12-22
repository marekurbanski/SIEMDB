# Users, permissions, passwords
<!-- grupa: Administration | opis: Permission profiles, narrowing the scope to projects and tags, and password protection. -->

## Permission profiles

A profile is a named set of permissions. Every account has one profile. An administrator creates profiles in `Settings → Permission profiles`.

| Built-in profile | What it can do |
|---|---|
| Administrator | everything, including settings, API tokens and profiles; it cannot be changed |
| Editor | adding, editing and deleting items |
| View | read only |

A profile sets three things:

- **What it can do** – separately for each kind of item: viewing, adding, editing, deleting, passwords, power. Clicking a column header selects the whole column.
- **Which menus it sees** – a hidden entry disappears from the menu and cannot be opened from the address bar either.
- **Global permissions** – managing scans, users and portal texts.

The quickest way to start is “Create similar” next to an existing profile. A change to a profile applies at once to every account that has it.

## Additional permissions

On the `Users` page a single account can get, on top of its profile:

- **Can see passwords** – can reveal saved passwords with the “Show” button,
- **Power actions** – restarting, shutting down and turning on machines,
- **Manages scans** – adding devices to scanning and starting scans,
- **Manages users** – except administrator accounts, and without changing their own permissions,
- **Corrects portal texts**.

Each account has “Edit”, “Disable account” and “Delete” buttons. Deleting is permanent; a disabled account can be enabled again. You cannot delete your own account.

## Restricted user

An account marked as restricted sees only items from the projects and tags granted to it. Every grant has separate rights: view, edit, delete, passwords, power.

- **A project** covers the assigned applications, VMs and devices (also ones added later), their hypervisors, servers, networks, VLANs and devices on paths, as well as the project's tasks and documents.
- **A tag** covers items marked with the tag.

Cross-cutting views (maps, access paths, resource access, scanning agents, discovered hosts) are not available to restricted accounts.

> **Clone permissions**: choose the source person and tick to whom their scope should be copied – faster than setting it from scratch.

## Passwords and access

- In the page code passwords are always replaced with asterisks. The **Show** button fetches the password with a separate request and requires the right to the passwords of that item.
- Passwords of accounts, management access, scanned devices and WiFi networks, as well as the PIN, PUK and APN password of SIM cards, are encrypted in the database.
- **Management access** (the “Data” tab of a server, hypervisor, device, VM): panel address (iDRAC, iLO, web), protocol, login and password – an item can have several.
- **Accounts and access** (card tab): user accounts existing on the item. The agent imports local Linux and Windows accounts without passwords. Scans of routers, switches and firewalls add administrator accounts (MikroTik, FortiGate, FortiManager, FortiAnalyzer, Cisco) with their role, trusted addresses and 2FA. The password cannot be read, so the password column shows “UNAVAILABLE”. An account that the next scan no longer finds is disabled, not deleted.
- `Resource access` in the menu is a cross-cutting table: who has an account on what. All access entries are in one table with a **Type** column (switches, routers, hypervisors, servers, VMs, applications, projects). The **Search** field searches all columns at once (e.g. “marek” finds the login, the person and the resource), the fields below the headers filter one column, and the tiles above the table show only one type.

## API tokens and accounts

An API token is not a user account: it is not subject to scope restrictions or the global filter and sees the whole inventory (without passwords). That is why only an administrator creates tokens – see [API](help:api).

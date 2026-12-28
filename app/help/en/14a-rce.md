# RCE – scripts

<!-- grupa: Scripts | opis: Scripts run on devices: choosing devices and login credentials, run history, Credentials sets. -->

The **RCE** menu has the subpages **Scripts**, **Run history**, **Add script**, **Variables** and **Credentials**. RCE requires the "manage inventory" permission.

## Scripts

The scripts table has search, column filters and export like other lists. The number in the **Runs** column leads to that script's history.

Running:

1. Select scripts with the box at the start of the row.
2. In the **Run selected scripts** card choose devices: hypervisors, VMs, network devices, physical servers and discovered hosts. Pick several with Ctrl / Cmd or Shift; the field above a list narrows it (e.g. 192.168.10.). Search: a dot is a plain dot, `*` is any string and `_` one character. A full IP address matches only as a whole (192.168.10.1 does not find 192.168.10.15), a partial one matches the start of the address. Changing the search clears the selection in that list, so items from the previous search are not added.
3. Optionally choose **Login credentials** – a set from Credentials.
4. Click **Check and run**. The next screen shows how many devices match each script and why the rest are skipped (kind, version, no route, variables). The job is queued only after **Add to queue**.

The same screen opens from the **RCE** button on device lists (for selected rows) and from the **RCE** tab on a device card.

## Credentials

A set is a name, login, password and an optional port. The password is encrypted in the database and never shown; when editing, an empty field keeps the current one.

A set chosen at run time **replaces** the login and password assigned to the device (and the port, if the set gives one). The route stays the same: the portal's scan target (also through a hop) or a relay agent. A device with no access data at all gets a direct connection from the portal. Relay agents accept a set from version 2.1.7 – an older agent is skipped with a reason.

## Run history

A table of all jobs: when, script, element, route (with the Credentials set name, if one was used), status and output. **show result** expands the script's output. The page refreshes itself while something is queued or running.

The same script is not queued a second time while its previous job on that element is waiting or running. A script started by an automation with different variables (for example another IP address to block) is a separate job and is queued next to it.

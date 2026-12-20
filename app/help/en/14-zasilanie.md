# Power actions and the log
<!-- grupa: Administration | opis: Restarting, shutting down and turning on from the panel – with confirmation and a log. -->

## Buttons in the card header

The cards of servers, hypervisors, VMs and network devices have action buttons in the header: restart, shut down, and for VMs also turn on. Only a user with the “Power actions” permission sees them.

- Every action requires **confirmation by typing the name** of the item.
- The action runs through the saved scanning access or management access (SSH / API) of that item.

## Execution

The action runs right after confirmation. The former dry run mode has been removed – whoever has the permission really restarts and shuts down. Older dry run entries stay in the log as “dry run”.

## Action log

`Action log` in the menu shows every action: who, when, on what, which command, in which mode and with what result. Entries stay also after the item is deleted – as an audit trail. The retention period is set in [Settings](help:ustawienia).

## Limitations

- Actions are run by the portal. Devices reachable only through a [probe](help:sondy) do not support power actions.

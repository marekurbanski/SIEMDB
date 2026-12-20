# Power actions and the log
<!-- grupa: Administration | opis: Restarting, shutting down and turning on from the panel – with confirmation, a log and a dry run mode. -->

## Buttons in the card header

The cards of servers, hypervisors, VMs and network devices have action buttons in the header: restart, shut down, and for VMs also turn on. Only a user with the “Power actions” permission sees them.

- Every action requires **confirmation by typing the name** of the item.
- The action runs through the saved scanning access or management access (SSH / API) of that item.

## Dry run mode

By default actions work in **dry run mode**: the panel shows what it would run and adds an entry to the log, but **sends nothing to devices**. The card header marks this with the badge “dry run”.

Real execution is turned on by the server administrator with the entry `SYSMON_POWER_ENABLED=1` in the `.env` file and the command `./run.sh`.

> Before you turn on real execution, check a few dry runs in the log – you will see exactly which command would go to the device.

## Action log

`Action log` in the menu shows every action: who, when, on what, which command, in which mode and with what result. Entries stay also after the item is deleted – as an audit trail. The retention period is set in [Settings](help:ustawienia).

## Limitations

- Actions are run by the portal. Devices reachable only through a [probe](help:sondy) do not support power actions.

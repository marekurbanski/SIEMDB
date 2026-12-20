# Availability, usage and charts
<!-- grupa: Data and views | opis: Whether an item was up and how loaded it was – the “Status” field, the “Availability” tab and usage charts. -->

## The “Status” field and availability history

Every scan records whether the item responded at that moment:

| What happened | How it is recorded |
|---|---|
| successful scan | up |
| timeout or connection refused | not responding |
| login error | responding (with a description – the device is alive, it just did not let us in) |
| VM | by the power state given by the hypervisor |
| interface | by the link state |
| discovered host | by ping |

- In lists the **Status** field shows the current state and a bar of the last 24 hours: green – up, red – not responding, gray – not checked, with the availability percentage.
- The item card has the **Availability** tab: range 24 h / 7 days / 30 days, a timeline, a list of outages (from–to, duration, reason).

> A failed hypervisor scan does not mean its VMs are down – their history gets a gray gap “not checked”.

## Usage and charts

- The **Overview** tab of a hypervisor, VM, server and network device shows the current CPU, RAM and disk usage and charts.
- Chart range: 24 h, 7 days, 30 days, a year.
- VMs on a hypervisor have usage data without installing anything in the guest (disks and IP addresses require guest tools, e.g. VMware Tools).
- An ESXi hypervisor also shows power draw and hardware sensors.

Samples are created at every scan – hence the importance of the automatic scan every 15 minutes. How long the history is kept is set in [Settings](help:ustawienia).

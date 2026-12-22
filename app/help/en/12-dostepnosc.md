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
| quick check (every few minutes) | ping or management port responds – up; nothing responds – not responding |

- In lists the **Status** field shows the current state and a bar of the last 24 hours: green – up, red – not responding, gray – not checked, with the availability percentage.
- The item card has the **Availability** tab: range 24 h / 7 days / 30 days, a timeline, a list of outages (from–to, duration, reason).

> A failed hypervisor scan does not mean its VMs are down – their history gets a gray gap “not checked”.

## Quick check

Separately from the full scan, every few minutes (5 by default) the portal only checks whether the devices in “Scanning agents” are alive: it pings all addresses at once, connects to the management port (SSH, WinRM, API, Telnet – without logging in) and for SNMP reads the uptime (a drop = restart). A closed port also means the host is alive. Thousands of devices take a few dozen seconds, so the state on the Monitor and in notifications is fresh even when the full scan is rare. Devices behind a relay agent are checked by the agent itself (from version 2.1.9), devices behind a probe or through a hop – only by the full scan. The result is shown next to the device in “Scanning agents” (heart icon) and in the Monitor header; set the interval in [Settings](help:ustawienia) (0 = disabled).

## Usage and charts

- The **Overview** tab of a hypervisor, VM, server and network device shows the current CPU, RAM and disk usage and charts.
- Chart range: 24 h, 7 days, 30 days, a year.
- VMs on a hypervisor have usage data without installing anything in the guest (disks and IP addresses require guest tools, e.g. VMware Tools).
- An ESXi hypervisor also shows power draw and hardware sensors.

Samples are created at every scan – hence the importance of the automatic scan every 15 minutes. How long the history is kept is set in [Settings](help:ustawienia).

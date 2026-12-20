# Probes: networks the portal cannot reach
<!-- grupa: Scanning | opis: A machine in a cut-off network that scans the devices there and sends the results to the portal. -->

A probe solves this situation: devices are in a network the SIEMDB server cannot reach, but there is a machine there that sees both that network and the portal. The probe runs **the same scan engine** as the portal and sends the results back over the API. It makes only outgoing connections (HTTPS to the portal) – the portal does not need to see that network.

## How it works

1. Every 30 seconds the probe asks the portal for jobs.
2. It gets the devices that are due: requested with the “Update” button or by the periodic scan (every 15 minutes).
3. It connects to the device (SSH or API), collects data and sends it to the portal.
4. The portal saves it the same way as the results of its own scans: inventory, versions, log, availability history.

All device types are supported, as well as the [neighborhood scan](help:otoczenie): the portal points out the hosts seen by the device, and the probe pings them from the device and checks ports from its own network.

## Starting a probe

1. `Settings → Agents → Scanning agents → Probes`: enter a name and choose **Add probe and show token**. The token is shown only once.
2. On the probe machine (Linux with Docker) copy the project directory and in the file `docker-compose.probe.yml` enter the portal address (`SYSMON_URL`) and the token (`SYSMON_PROBE_TOKEN`).
3. Run:

```
docker compose -f docker-compose.probe.yml up -d --build
```

4. In the list of probes the state changes to “connected”.
5. For devices from that network choose **Scanned by: Probe …** in the form.

Without Docker it is enough to have PHP with the curl extension, `ssh` and `sshpass`:

```
SYSMON_URL="https://portal-address" SYSMON_PROBE_TOKEN="smk_..." php app/cli/probe.php
```

Adding `--once` runs one round and exits (e.g. from cron). Probe log: `docker logs -f sysmon_probe`.

## Device passwords

| Variant | How it works | When |
|---|---|---|
| Password in the portal (default) | encrypted in the database, sent to the probe with every job | convenient: one place to manage |
| Password kept only on the probe | the portal does not save it; the probe takes it from its own file | when passwords must not leave that network |

For the second variant tick “Password kept only on the probe” next to the device, and on the probe create the file named by the variable `SYSMON_PROBE_SECRETS`:

```
{
  "LAB-CCR": {"username": "scanner", "password": "..."},
  "10.1.0.5": {"password": "..."}
}
```

The key is the device name or its address. The entry in the file takes precedence also when the portal knows the password.

## State and management

- The list of probes shows the state (“connected” / “no connection since…”), the machine, version, last connection and number of devices.
- **New token** invalidates the previous one – use it after moving a probe or when you suspect a leak, then enter the new token on the probe machine.
- **Deleting a probe** revokes the token and turns off its devices; assign them another probe or scanning from the portal.

> The probe token allows downloading the login data of this probe's devices, so only an administrator manages probes. A probe has no access to the devices of other probes or to the rest of the inventory.

## Limitations

- Power actions (restart, shutdown) are run by the portal – for devices reachable only through a probe they will not work.
- When a probe does not send a result within 20 minutes, the device goes back to the queue.

## Relay agent

When you also need an SSH/Telnet console to devices in that network, or the portal should set up the connection itself, use a **Relay agent** (menu **Settings → Agents → Relay agent**).
In “Scanning agents” it is shown as the probe “Agent …”, and its devices are assigned to it.

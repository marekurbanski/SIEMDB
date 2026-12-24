# Containers (Docker)
<!-- grupa: Data and views | opis: Docker containers on hosts – how the portal knows them, linking to a host, ports, security assessment, history and logs to SIEM. -->

A container is not a separate device: it runs on a host (a virtual machine, a server, a router with container support) and uses its kernel, network and disks. That is why in SIEMDB every container is **linked to a host**, and the list `Virtualization → Containers` gathers them from all hosts.

## How the portal knows containers

| Source | What it gives |
|---|---|
| the `sysmon-agent.sh` agent on a host with Docker | the full list: name, image, state, health, restart count, compose project, networks with IP and MAC addresses, published ports, mounts, CPU and RAM |
| SSH scan of the host (root account or sudo) | the same – the scan runs the same code on the host as the agent |
| discovered hosts | a container with its own network address (macvlan, ipvlan) shows up in `Network → Discovered hosts` like an ordinary host |

Works with Docker and with Podman compatible with the `docker` command. A container the host report no longer lists is removed from the portal together with the discovered host entries of its addresses; the host history (the “Containers” tab) keeps a “removed” event. A container recreated under the same name (`docker compose up`, a new image) gets a new ID and usually a new MAC – the portal recognises it by name and updates the existing entry, so the application, logs to SIEM and links stay, and the discovered host with the same IP gets the new MAC. Discovered host entries from this host's internal Docker networks that no container uses any more are removed (only with a locally administered MAC, without the `.1` gateway and without inventory elements). An empty report removes nothing.

In the discovered hosts list, a container linked manually or by MAC is named “Docker: container name” (the DNS name, if any, stays below) and shows the projects and tags of the host it runs on, marked “from host”. These assignments are only displayed and work in the scope filter – the assignment form on the discovered host page changes only its own.

## The “Containers” tab on a host

On the host page the **Containers** tab shows containers grouped by compose project:

- state and health (`healthcheck`), start time, restart count and restart policy,
- **host ports** – only those published on the host; ports visible only in the Docker network are counted separately,
- networks with IP and MAC addresses, CPU and memory use at the time of the report,
- **Application** – choose the application from the inventory that this container provides; the **link** button suggests an application by the image name or the recognised service,
- **Logs to SIEM** – see below.

Below the table is the change history: new container, back, image change, state change, restarts, removal.

In the host's open ports table a port published by a container has a badge with the container name and image, so you can see at once which container opens it.

## Security assessment

The portal assesses each container by itself:

| What | Rating |
|---|---|
| port of a sensitive service (database, Redis, Elasticsearch/OpenSearch, Docker API, admin panel) published on all host addresses (`0.0.0.0`) | warning – if only other containers use it, publish it on `127.0.0.1` or not at all |
| privileged container (`--privileged`) | danger |
| mounted Docker socket (`/var/run/docker.sock`) | danger – in practice that is root on the host |
| host network (`network_mode: host`) | information – the container's ports are the host's ports |
| killed for lack of memory (OOM) | warning |

When a container that was running stops with an exit code other than 0, or restarts at least 3 times between reports, the portal creates an **incident** in `Security → Incidents`.

## A container with its own network address

A container in a macvlan network has its own IP and MAC address, so the neighborhood scan finds it like any other host. The portal recognises it like this:

- **a MAC starting with `02:42`** is assigned by older Docker versions (newer ones pick a random locally administered address) – in the discovered hosts list such an entry is marked “probably a container”,
- **a locally administered MAC** (second bit of the first byte) is used by containers and virtual machines, but also by phones with a random MAC – it is only a hint,
- when the host's agent reports a container with **the same MAC**, the discovered host is linked to it automatically,
- when the MAC does not match, but a container on a host with an agent now has **the same IP address** (a recreated container – Docker then assigns a new MAC), or the address lies in a **Docker network** of one host (a subnet without routers and servers from the inventory), the list shows “probably a container on” with the host name and the discovered host page suggests it in the assignment field,
- when a switch sees this MAC on the same port as a single known host, the discovered host page suggests that host (“Probably runs on”).

Without an agent you assign it manually: on the discovered host page, in the **Container** section, choose the host in the “Assign as a container on host” field, type the container name and save. There you can also move it to another host or unlink it. Requires the permission to manage the inventory.

## Container logs to SIEM

Tick **Logs to SIEM** for the chosen containers and save. The logs are collected by:

- the agent's security mode (`sysmon-agent.sh --security-install`) – every 5 minutes,
- or an SSH scan with root.

The first upload starts from the current moment, later ones take only new lines (at most 3000 lines per run). In SIEM they have the tool `docker` and the field `container` with the container name. Without a configured SIEM (`Settings → SIEM`) they have nowhere to go.

## What is not there yet

- container logs are not collected by the relay agent or the probe – only by the agent on the host or an SSH scan from the portal,
- images are not checked for vulnerabilities (CVE),
- Kubernetes and other orchestrators are not handled separately – you only see the containers on individual hosts.

# Troubleshooting
<!-- grupa: Administration | opis: The most common situations – a scan does not work, an agent or probe is rejected, data is missing. -->

## A scan ends with an error

Start with the **Log** button next to the device in “Scanning agents” – it contains the full answer of the device and a conclusion.

| Symptom | What to check |
|---|---|
| “No connection… Connection timed out” | the server cannot reach the address: network, VPN, firewall. If the device is in a cut-off network – use a [probe](help:sondy) |
| “Connection refused” | wrong port, or the SSH / API service is turned off on the device |
| “The device rejected the password login” | login and password; whether the account may log in with a password over SSH; the log describes the saved password (length, trailing spaces) without its content |
| MikroTik rejects the login despite the right password | an account with an uploaded SSH key turns the password off (`/ip ssh password-authentication`); an address restriction on the account; no `ssh` right in the group |
| “no common algorithms” | a very old or very new device – the result of the conversation with the SSH server is in the log |
| the scan succeeded, but some data is empty | the account has no right to read this part (e.g. the configuration dump, port processes without root) – the log notes it |

## Scans do not run by themselves

- The header of the list “Remotely scanned devices” shows the state of the automatic scan. When it “is not working” – check the container `sysmon_scheduler` (`docker logs sysmon_scheduler`).
- The device must be turned on in the list. A device detached after an item or probe was deleted is turned off – the message in the “Status” column says why.
- “scanning…” for a long time next to a probe's device: the probe has not sent the result; after 20 minutes the job goes back to the queue.

## An agent is rejected

| Response | Solution |
|---|---|
| 401 `unauthorized` | create a token with the `ingest` scope in “Settings → API → Tokens and log” and enter it in `SYS_MON_TOKEN` |
| 403 `forbidden` | the token does not have the `ingest` scope |
| 403 `agent_blocked` | the agent was deleted in the panel – “Unblock” in the list of blocked agents |
| no response | the host cannot reach the portal; the report stays in a file and can be uploaded manually |
| Windows: certificate error (SSL/TLS trust) | the portal has a self-signed certificate – add `-SkipCertificateCheck` or install the certificate on the host |
| Windows: “running scripts is disabled” | run it through `powershell -ExecutionPolicy Bypass -File …` |

## A probe shows “no connection”

- Check the probe log (`docker logs sysmon_probe`): the first error line says whether the portal is unavailable or rejected the token.
- After “New token” in the panel the old one stops working – enter the new one on the probe machine and start the probe again.
- A self-signed portal certificate: set `SYSMON_INSECURE_TLS=1` on the probe.

## Versions or software are missing

- The columns “Firmware” and “Hardware version” are filled in only by a successful scan of the device.
- A VM with a gray system name is known only from the hypervisor – add it to scanning (SSH) or run the agent on it.
- A program is not in the software list? Check “Search in packages” – all packages are there, also ones not recognized as a program.

## The CVE column

- “waiting for the database” does not go away: check the download state in `Versions and software → Vulnerabilities (CVE)` – the table of databases shows an error if NVD was unavailable. The download is done by the scan scheduler (the container `sysmon_scheduler`), which must have Internet access.
- “not checked”: hover over the badge – the tooltip says what is missing (a version, support for the product).
- A vulnerability looks outdated or does not affect the device: mark it in the details window, “for all devices” if needed ([Vulnerabilities (CVE)](help:podatnosci#rozpatrzenie-podatnosci)).

## The API returns an error

- 401 – no `Authorization: Bearer …` header, or the token is revoked or expired.
- 403 – the token does not have the scope required by the operation (the scope is given next to every operation in the documentation).
- 422 – invalid fields; the response lists each in `fields` with a description.
- Every request, also a rejected one, is in the log on the tokens page.

## Duplicate items

- Two entries of the same host after a scan and an import: link the discovered host to the existing item ([Discovered hosts](help:otoczenie)) or delete the unnecessary entry.
- Synchronization through the API creates duplicates of devices known from scans: use `match` at the first write ([API](help:api)).

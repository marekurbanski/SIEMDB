# Automation

<!-- grupa: Scripts | opis: n8n workflows in the portal: SIEMDB blocks (incidents, AI filter, device data, RCE, notifications, tasks, NIS2 / DORA reports), events, approvals, history. -->

The **Automation** menu chains steps into workflows: something happens in the portal (a new incident, an alert, a finished RCE script) or a schedule fires, and the next blocks fetch data, filter it, send messages and change things in the portal. Each block receives the output of the previous one.

The editor is n8n running in a separate container, opened inside the portal window (no second sign-in). Access: administrators always, other people when **Automation** is ticked in their permission profile (Settings → Permission profiles).

## Subpages

- **Automations** – the list of workflows: turn on / off, edit, history, delete. Administrators see all of them, other people only their own.
- **Run history** – recent runs with result and duration; **Details** opens the run in the editor (input and output data of every block).
- **To approve** – steps waiting for approval and recent decisions. When something is waiting, an icon with a count shows in the top bar.
- **New automation** and the **Editor** tab – the n8n editor.

## SIEMDB blocks

Search for “SIEMDB” in the editor:

- **SIEMDB Trigger** – starts the workflow on an event: a new or changed incident (with a minimum severity), an alert starting or ending, a finished RCE script. It registers in the portal when the workflow is turned on; events arrive within seconds.
- **SIEMDB** – actions:
  - **Incident**: list (status, minimum severity, last N minutes, search), details, create, update (status, severity, root cause, mitigation, lessons), AI analysis, NIS2 / DORA report text for the stages.
  - **Alert**: active alerts.
  - **Inventory Element** and **Device**: inventory elements and device search (vendor, model, OS, firmware).
  - **Vulnerability**: vulnerabilities from the CVE database.
  - **RCE Script**: run a script on a device (optionally with a Credentials set) and wait for the result.
  - **Notification**: send through a notification from Settings → Notifications (e-mail, SMS, HTTP), with your own subject and text.
  - **Task**: a new task in a project.
  - **AI**: ask AI about the data from the previous block, or an AI filter that keeps only matching items (e.g. “only real attacks”). It uses the key from Settings → AI assistant; IP addresses are masked as in the Assistant.

All other n8n blocks (schedule, conditions, loops, HTTP, code) work as usual.

## Block permissions

SIEMDB blocks act with the rights of the person who owns the workflow: a regular person cannot do anything in an automation that they cannot do in the portal (e.g. RCE needs the "manage inventory" permission). Administrators' workflows act as an administrator. When a person loses access to Automation or their account is disabled, their blocks stop working; when the account is removed, the administrators' account takes over the workflows.

The portal creates the n8n accounts and the "SIEMDB" credentials (an API token with the "automation" scope, listed in **API and tokens**). Nothing needs to be typed in.

## Approval before a step

Blocks that change or send something have a **Require approval** option. Such a step waits (up to the set number of minutes) for a decision in **To approve**. **Approve and run** runs the action at once and the workflow continues with its result; **Reject** or the timeout ends the step with an error. Without this option steps run immediately.

## Backup and update

`./run.sh export` also saves the Automation data (workflows, history, the n8n key) and `./run.sh import` restores it. The first update to a version with Automation downloads the n8n image (about 2 GB). The portal also works without the n8n container – the Automation page then says that the service is not responding.

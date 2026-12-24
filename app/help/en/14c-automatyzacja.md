# Automation

<!-- grupa: Scripts | opis: Built-in flow editor: triggers, conditions, loops, data parsing, AI, RCE scripts, e-mail / SMS, approvals, run history. -->

The **Automation** menu joins steps into flows: something happens (a new incident, an alert, a scan result, a device stops responding, an RCE script finishes, an API call) or a scheduled time comes, and arrows lead through the next blocks. Every block sees the result of the previous one and of all earlier ones.

The editor is part of the portal (no separate service or sign-in). Access: administrators always, other people when **Automation** is ticked in their permission profile (Settings → Permission profiles).

## Pages

- **Automations** – the list: turn on / off, **Run** (starts as manual), **Copy**, **History**, **Delete**. Administrators see all, other people only their own.
- **Run history** – result, trigger, time and number of steps; **Details** show the trigger data and the result of every step, and **Show in editor** shows the path on the diagram.
- **To approve** – steps waiting for approval and recent decisions. When something is waiting, the top bar shows an icon with a number.
- **New automation** – an empty editor.

## Editor

- **Adding blocks**: click a block in the palette on the left. The new block is placed after the selected (or last added) block and gets an arrow from it right away. Blocks can also be dragged onto the diagram.
- **Arrows**: drag from an output dot (right side of a block) to another block's input. Colours: green – “yes” / “approved”, red – “no” / “rejected”, dashed purple – “repeat” in a loop. A clicked arrow or block is removed with the **Delete** key (a block also with its cross).
- **Step settings**: click a block – panel on the right. The **{{ }}** button next to a field inserts data from the trigger, earlier steps and variables.
- **Save** stores the diagram; **Save and test** stores it and runs the flow right away with the test data of the **Manual** or **API call** block (other triggers start with empty data). The result shows on the diagram: green frame – successful step, red – error, yellow – waiting, faded – a step that was not reached; the path taken is shown by moving blue arrows. A clicked block shows its result.
- The **Runs** list in the toolbar shows any of the recent runs on the diagram. The magnifier buttons change the zoom and ⤢ fits the whole diagram to the window.

An automation has one trigger. Only an automation with a trigger can be turned on.

## Blocks

**Triggers**

- **Manual** – the **Run** button or a test in the editor; field **Test data (JSON)**.
- **Schedule** – every N minutes, daily at a time, on selected weekdays or a cron expression (minute hour day month weekday, e.g. `0 7 * * 1-5`).
- **Security incident** – new or changed incident, severity threshold, optionally only if it contains a text (name, host, IP).
- **Alert from a device or server** – alert raised or back to normal, element type.
- **Scan result** – a device scan finished (successful / with an error).
- **Device availability** – quick check (ping / port): stopped or started responding again.
- **RCE script finished** – script result (successful / with an error), optionally one script only.
- **API call** – start from outside (see below).

**Flow**

- **Condition** – all or any of the conditions (equals, greater, contains, starts with, regex pattern, empty…); outputs **yes** / **no**.
- **Choose a path** – compares a value with a list of cases (one per line); each case has its own output, the last one is **other**.
- **Loop** – N times, for each list item or while a condition is met. The **repeat** output leads to the loop's steps – connect the last of them back to the loop's input with an arrow; after the last repetition the **ready** output is used. Inside the loop: `{{ loop.item }}`, `{{ loop.index }}` (from 0), `{{ loop.n }}` (from 1). Repetition limit: field **Maximum repetitions**, at most 1000.
- **Pause** – waits seconds, minutes or hours.
- **Human approval** – waits for a decision in **To approve**: output **approved** or **denied** (also when the time runs out).
- **End** – ends the run as successful or as an error.

**Data**

- **Fetch SIEMDB data** – incidents, incident details, active alerts, inventory elements, devices, vulnerabilities, RCE run result.
- **Data parsing** – JSON, CSV, lines, a text table (e.g. MikroTik `print` output), key: value or a regular expression with named groups. Result: `items` (list) and `count`.
- **Filter and sort a list** – keeps the items that meet the conditions (item field: `{{ item.name }}`), sorts and trims.
- **Set variables** – stores values as `{{ vars.name }}`; the **Increase a variable by 1** field makes a counter.
- **Text from template** – builds text from the data (`{{ prev.text }}` for the next steps).
- **Vulnerability report (PDF)** – numbers, a short text for the message and a PDF file with the full list.
- **Create a file** – PDF, TXT, CSV, JSON or Markdown from text, e.g. for an attachment.

**AI** (key from Settings → AI assistant; IP addresses in the instruction and data are masked as in the Assistant)

- **AI: process** – an instruction and data from previous steps; result as text, JSON data (fields for the next steps, e.g. `{{ prev.data.level }}`), code or a file.
- **AI: choose a path** – assigns the data to one of the categories; each category has its own output, the last one is **other**.
- **AI: filter a list** – keeps the items that meet the described criterion (e.g. “real attacks only”).

**Actions**

- **RCE script on a device** – a script on an element (optionally with a Credentials set), waiting for the result. The script can be fixed or chosen by an earlier step (e.g. AI) – then only from the **Allowed scripts** list. Automation variables replace `[FLOW:name]` in the script body; every variable has a rule (IP address, network, number, word, host name, MAC address, short text without shell characters) – a value that does not match its rule stops the script before it runs. A script with `[FLOW:…]` started manually from the RCE menu does not run.
- **E-mail / SMS** – sent through a notification from Settings → Notifications (recipients and channel come from there), own subject and body, attachments from earlier steps (e.g. `{{ prev.file }}`; e-mail only, up to 8 MB in total).
- **Incident: add / change**, **Task in a project**, **AI incident analysis**.

Code written by AI never runs by itself: it comes out as text or a file. Only an RCE script saved in the portal can be run.

Every action block has an **On error** field: stop the automation or continue (step result: `error`).

## Data between steps

In fields marked **{{ }}** you write expressions:

- `{{ trigger.title }}` – trigger data, `{{ prev.output }}` – result of the previous step, `{{ steps.3.items }}` – result of step #3 (the number is shown on the block), `{{ vars.n }}` – variables, `{{ now }}`, `{{ today }}`.
- Filters after a bar: `{{ prev.items | count }}`, `{{ prev.items | pluck:host | join:", " }}`, `{{ trigger.source_ip | default:"-" }}`, `{{ prev.output | slice:0:2000 }}`, `{{ trigger.time | date:"Y-m-d H:i" }}`. Available: json, text, upper, lower, trim, count, first, last, keys, lines, join, default, number, round, replace, date, slice, pluck. Put an argument containing a colon or a bar in quotes.
- A field with a single expression only passes the value without turning it into text (e.g. a list for a loop or a file for an attachment).

## Approval before a step

Blocks that change or send something have the option **Require approval before running**. Such a step waits (up to the set number of minutes) for a decision in **To approve**. **Approve** runs the action right away and the automation continues; **Reject** or running out of time ends the step with a refusal (with **On error: continue** – result `error`). Without this option steps run immediately.

## Permissions

An automation runs with the rights of the person who owns it: a regular person cannot do anything in it that they cannot do in the portal (e.g. RCE needs the “inventory management” permission). Administrators' automations and those created by the command run as an administrator.

## Calling from outside (API)

An automation with the **API call** trigger starts with `POST /api.php/v1/automation/flows/{id}/run` and an API token with the **automation** scope (API and tokens). The JSON body goes to `{{ trigger }}`. `GET /api.php/v1/automation/flows` returns the list, `GET /api.php/v1/automation/runs/{id}` – the run state.

## Example automations

A command in the portal container creates two ready examples on the administrators' account:

- **intrusion → connection table on the router → e-mail**: a new incident (high severity or above) runs the RCE script “Tablica połączeń (MikroTik)” (read only) on a MikroTik router and sends an e-mail with the incident description and the script result;
- **daily vulnerability report (PDF) → e-mail**: every day at 7:00 a report with the PDF file attached.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=address@company.com
```

Options: `--router=ID` (network device; by default the first MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (creates them turned off, for review). It creates the missing RCE script and e-mail notification by itself. Messages go out once mail is set up (Settings → Email and SMS).

## Limits and background work

Runs execute in the background (the schedule is checked about every 10 s): at most 5 at a time, 1000 steps per run, 200 blocks per automation, 50 waiting runs of one automation. An automation does not start itself, and an event chain (an automation creates an incident that starts another one) has at most 3 levels. History keeps the last 200 runs of each automation.

## Moving from n8n (up to version 2.9)

From version 3.0 n8n is not used: its container is removed during the update, and n8n accounts and tokens are deleted. n8n flows are not migrated – the examples can be created again with the command above. The n8n data stays in the Docker volume `automation` until you remove it manually.

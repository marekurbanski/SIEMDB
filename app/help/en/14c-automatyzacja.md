# Automation

<!-- grupa: Scripts | opis: Built-in flow editor: triggers, conditions, loops, data parsing, AI, RCE scripts, e-mail / SMS, approvals, run history. -->

The **Automation** menu joins steps into flows: something happens (a new incident, an alert, a scan result, a device stops responding, an RCE script finishes, an API call) or a scheduled time comes, and arrows lead through the next blocks. Every block sees the result of the previous one and of all earlier ones.

The editor is part of the portal (no separate service or sign-in). Access: administrators always, other people when **Automation** is ticked in their permission profile (Settings → Permission profiles).

## Pages

- **Automations** – the list: turn on / off, **Run** (starts as manual), **Copy**, **History**, **Delete**. Administrators see all, other people only their own.
- **Run history** – result, trigger, time and number of steps; **Details** show the trigger data and the result of every step, and **Show in editor** shows the path on the diagram. Selected runs can be started once more with **Run selected again** (e.g. after an AI outage); **Select those ended with an error** picks all failed ones. The new run gets the same trigger data and the current flow, and its steps really run.
- **To approve** – steps waiting for approval and recent decisions. When something is waiting, the top bar shows an icon with a number.
- **Exclusions** – named groups of IP addresses, networks (CIDR) and domains, e.g. “Don't create IP rules” with your own networks, VPN and the portal address. They are used by the **Exclusions** block; the groups do not change incidents or SIEM logs. The **Hits** counter shows how many times an entry matched, and each group lists the automations that use it. Changed by an administrator.
- **New automation** – an empty editor.

## Editor

- **Adding blocks**: click a block in the palette on the left. The new block is placed below the selected (or last added) block and gets an arrow from it right away. Blocks can also be dragged onto the diagram.
- **Arrows** run top to bottom: drag from an output dot (bottom of a block; with several outputs the label is under the dot) to another block's input dot (top). Colours: green – “yes” / “approved”, red – “no” / “rejected”, dashed purple – “repeat” in a loop. A clicked arrow or block is removed with the **Delete** key (a block also with its cross).
- **Step settings**: click a block – panel on the right. The **{{ }}** button next to a field inserts data from the trigger, earlier steps and variables.
- **Save** stores the diagram; **Save and test** stores it and runs the flow right away with the test data of the **Manual** or **API call** block; with an incident, alert, scan result, availability or finished RCE script trigger, with a real event chosen in the **Test data for the editor** field (by default the latest), as if it had just happened. The test runs for real – AI, tasks, incidents, RCE scripts on devices and messages. Only blocks with **Require approval before running** ticked wait for approval in **To approve** (or via the buttons in the step panel). The result shows on the diagram: green frame – successful step, red – error, yellow – waiting, faded – a step that was not reached; the arrows of the path taken are green when the step behind them has run, blue and flowing while the step is running or waiting, and red on an error. A clicked block shows its status at the top of the panel: start, duration, result or error, and when it waits for approval – the request, the deadline (without a decision the step ends with an error) and the **Approve** / **Reject** buttons. Below the diagram there is the **Run log**: the steps in order with time, status, duration and a short result; clicking a row shows that block. The editor shows the latest run right away and refreshes it while it is running; a running run can be stopped with **Cancel** (the step running right now finishes, the next ones do not run).
- **AI agent** (collapsible section above the step settings): describe in plain words what should happen, e.g. “new incident → PDF report by e-mail → ping 8.8.8.8 on the incident's device”, and click **Build diagram**. The agent picks the blocks, arrows and data between steps, uses only existing RCE scripts, notifications and projects, and lists below the button what you should check. The draft goes onto the diagram – nothing is saved or run until you click **Save**. RCE scripts and messages in the draft have approval before running ticked. The agent uses the key from **Settings → AI assistant** (usually a few cents) and needs access to the AI assistant; IP addresses in the description are masked as in other AI steps. When the description plainly asks for automation without questions (e.g. “don't ask”), no step waits for approval. Devices named by IP and people named by first name are given to the agent with their ids; in a loop over a list it replaces `{{ trigger.… }}` with the current item `{{ loop.item.… }}` itself. The last description is stored with the automation and comes back in the description field with its date – you can edit it and build the diagram again.
- The **Runs** list in the toolbar shows each of the latest runs on the diagram. The magnifier buttons change the zoom, ⤢ fits the whole diagram to the window, and the tree button arranges the blocks from the trigger downwards (branches side by side). Diagrams from earlier versions (blocks in a row) are arranged this way automatically when opened – save to keep the new layout.

An automation has one trigger. Only an automation with a trigger can be turned on.

## Blocks

**Triggers**

- **Manual** – the **Run** button or a test in the editor; field **Test data (JSON)**.
- **Schedule** – every N minutes, daily at a time, on selected weekdays or a cron expression (minute hour day month weekday, e.g. `0 7 * * 1-5`).
- **Security incident** – new or changed incident, severity threshold, optionally only if it contains a text (name, host, IP). When the level of an open incident rises to the threshold, an automation for new incidents starts for it too (once).
- **Alert from a device or server** – alert raised or back to normal, element type.
- **Scan result** – a device scan finished (successful / with an error).
- **Device availability** – quick check (ping / port): stopped or started responding again.
- **RCE script finished** – script result (successful / with an error), optionally one script only.
- **API call** – start from outside (see below).

**Flow**

- **Condition** – all or any of the conditions (equals, greater, contains, starts with, regex pattern, empty…); outputs **yes** / **no**.
- **Choose a path** – compares a value with a list of cases (one per line); each case has its own output, the last one is **other**.
- **Exclusions** – finds IP addresses (and domains, if the group has any) in the given value, e.g. `{{ steps.8.data.ip }}` or `{{ loop.item }}`, and checks them against the chosen group. An address from the group goes to the **excluded** output, otherwise **continue**. Mode **any address is in the group** or **all addresses are in the group**. The data passes on unchanged, with the fields `excluded`, `matched` (addresses from the group) and `kept` (addresses outside the group) added. Put it before a step that blocks an address (e.g. RCE with a firewall rule), so the automation never blocks your own addresses.
- **Threat assessment (no AI)** – decides about blocking an address without calling AI, so it costs nothing. It adds up points (0–100): incident level (low 5, medium 20, high 40, critical 55), rule tagged with an attack technique (+10), number of hits (+5 to +15), other incidents from this address in 30 days (+10 to +30), an earlier high or critical incident (+10), attacks on different devices (+15), incidents accepted as known risk (−30). **Sensitivity** sets the thresholds: trusting (block from 85, no block up to 45), calm (70 / 35), balanced (55 / 25), alert (40 / 15), panic (blocks every foreign address). Outputs: **block**, **do not block** and **unsure** – a score between the thresholds; connect the AI step there, so AI assesses only the doubtful cases. A private, own or excluded address, or one of the SIEMDB scanner, always gives **do not block**. The reasons are in `{{ prev.reason_text }}`, the score in `{{ prev.score }}`.
- **Loop** – N times, for each list item or while a condition is met. The **repeat** output leads to the loop's steps – connect the last of them back to the loop's input with an arrow; after the last repetition the **ready** output is used. Inside the loop: `{{ loop.item }}`, `{{ loop.index }}` (from 0), `{{ loop.n }}` (from 1). Repetition limit: field **Maximum repetitions**, at most 1000.
- **Pause** – waits seconds, minutes or hours.
- **Human approval** – waits for a decision in **To approve**: output **approved** or **denied** (also when the time runs out).
- **End** – ends the run as successful or as an error.

**Data**

- **Fetch SIEMDB data** – incidents and incident details, the incident's **related devices** (each with a `ref` field in the form `kind:id`, the device kind for RCE and a `main` flag for the main device), **incident tasks and their progress**, an **incident overview** (new in the last hours, taken up – in progress or with a handler, old unresolved and not taken up, closed in that period; ready text in `text`), **task progress per incident** (done out of all, average progress, overdue tasks, incidents without tasks), active alerts, inventory elements, devices, **vulnerabilities with the device** (each has `device_ref` and the device name, the `devices` list gathers devices with their CVEs; filter by devices, e.g. `{{ trigger.entity_type }}:{{ trigger.entity_id }}` or the list from the “related devices” step), **SIEM logs** (a query as in the SIEM search over the last minutes, Linux servers, network or both; an empty query returns nothing) and the RCE run result.
- **Data parsing** – JSON, CSV, lines, a text table (e.g. MikroTik `print` output), key: value or a regular expression with named groups. Result: `items` (list) and `count`.
- **Data digest for AI** – from large data (SIEM logs, incidents, several steps at once) keeps IP addresses with counts (external ones separately, internal networks configurable), repeated messages with an example, hosts, programs and the time range; the most frequent external address is `top_ip`. Put it before the AI step. When the data for AI still exceeds the limit (about 200k characters), the AI step no longer stops with an error: it shortens the data itself and adds such a digest.
- **Filter and sort a list** – keeps the items that meet the conditions (item field: `{{ item.name }}`), sorts and trims.
- **Set variables** – stores values as `{{ vars.name }}`; the **Increase a variable by 1** field makes a counter.
- **Text from template** – builds text from the data (`{{ prev.text }}` for the next steps).
- **Report from the Reports menu** – a ready-made or saved report (incidents and attacks, vulnerabilities, system, tasks, AI usage) for a chosen period: text, numbers and a file. Details in the “Reports” section.
- **Vulnerability report (PDF)** – numbers, a short text for the message and a PDF file with the full list.
- **Create a file** – PDF, TXT, CSV, JSON or Markdown from text, e.g. for an attachment.

**AI** (key from Settings → AI assistant; IP addresses in the instruction and data are masked as in the Assistant)

- **AI: process** – an instruction and data from previous steps; result as text, JSON data (fields for the next steps, e.g. `{{ prev.data.level }}`), code or a file.
- **AI: choose a path** – assigns the data to one of the categories; each category has its own output, the last one is **other**.
- **AI: filter a list** – keeps the items that meet the described criterion (e.g. “real attacks only”).

Write the instruction in plain words, e.g. “judge whether this is an attack and give the address to block”. Along with it the AI gets a built-in description of SIEMDB and rules for judging attacks, the goal and steps of this automation, what the next steps will do with the answer (conditions, script variables), and portal facts about the IP addresses in the data: own, private, in an exclusion group, known device, earlier incidents. The knowledge about your environment from Settings → AI assistant is included too. The AI does not carry out anything itself – the next blocks do; when a needed block is missing, the AI is told to say so. Text from logs is marked as data, and the AI is told to ignore instructions an attacker wrote into it.

**Actions**

- **RCE script on a device** – a script on an element (optionally with a Credentials set), waiting for the result. The element can be fixed or taken **from data**: the kind “device from data (kind:id)” and the **Device** field, e.g. `{{ loop.item.ref }}` in a loop over the incident's devices, `{{ prev.main.ref }}` or `{{ item.device_ref }}` from the vulnerability list. The script can be fixed, **matched to the device kind** (the first one on the **Allowed scripts** list for MikroTik, Linux, Windows…; the same automation then works on different devices) or chosen by an earlier step (e.g. AI) – also only from the allowed list. Automation variables replace `[FLOW:name]` in the script body; every variable has a rule (IP address, network, number, word, host name, MAC address, short text without shell characters) – a value that does not match its rule stops the script before it runs. A script with `[FLOW:…]` started manually from the RCE menu does not run.
- **E-mail / SMS** – sent through a notification from Settings → Notifications (recipients and channel come from there), own subject and body, attachments from earlier steps (e.g. `{{ prev.file }}`; e-mail only, up to 8 MB in total). Choosing **notifications about new incidents (SIEM settings)** sends through every notification ticked in SIEM → Settings (e.g. e-mail with the attachment and SMS without it) – one block for incident alerts in every automation.
- **Task in a project** – one task or **one for each list item** (e.g. a task list from AI: `{{ prev.data.tasks }}`; in the title and description the item is `{{ item }}`, e.g. `{{ item.title }}`, the deadline e.g. `{{ item.days }}` days; at most 30 tasks, one approval for the whole list). With the **Incident (id)** field the tasks go to the incident's remediation plan (incident card, progress reports) and get its devices. Fields **Start** and **End** (e.g. `{{ item.start }}`, `{{ item.end }}`), **Responsible people** and **Depends on** (titles of earlier tasks from the same list, e.g. `{{ item.depends_on }}` – they become parent tasks).
- **Incident: add / change**, **AI incident analysis**. When changing an incident you can fill in **Causes**, **Actions** and **Lessons** (e.g. from AI).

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

An automation with the **API call** trigger starts with `POST /api.php/v1/automation/flows/{id}/run` and an API token with the **automation** scope (API and tokens). The JSON body goes to `{{ trigger }}`. `GET /api.php/v1/automation/flows` returns the list, `GET /api.php/v1/automation/runs/{id}` – the run state. `GET /api.php/v1/automation/reports` and `/reports/{key or id}` return reports from the Reports menu.

## Example automations

A command in the portal container creates ready examples on the administrators' account:

- **intrusion → connection table on the router → e-mail**: a new incident (high severity or above) runs the RCE script “Tablica połączeń (MikroTik)” (read only) on a MikroTik router and sends an e-mail with the incident description and the script result;
- **daily vulnerability report (PDF) → e-mail**: every day at 7:00 a report with the PDF file attached;
- **incident → AI analysis → report → tasks → RCE on the device**: the incident details, the vulnerabilities of its device and the SIEM logs of its addresses go to AI, which assesses the risk and proposes remediation tasks; a PDF report is made, the tasks land in the incident's remediation plan, a “Ping 8.8.8.8” matched to the device kind runs on the incident's device, and finally an e-mail with the report goes out;
- **incident → AI → report → tasks → RCE on related devices**: as above, but the ping runs in a loop on every device named in the incident (that supports RCE), and the e-mail collects the results;
- **daily incident overview**: at 7:00 incidents split into new, taken up (in progress), old unresolved and closed – PDF and e-mail;
- **daily remediation task progress per incident**: at 7:30 for every unresolved incident its tasks, progress and overdue tasks, plus the list of incidents without tasks – PDF and e-mail.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=address@company.com
```

Options: `--router=ID` (network device for the first example; by default the first MikroTik, without one that example is skipped), `--project=ID` (project for remediation tasks; by default “Zadania naprawcze z automatyzacji” is created), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (creates all of them turned off). The examples with AI, RCE and tasks are always created turned off – review them and turn them on in the editor (they need an AI key). The command creates the missing RCE scripts (“Ping 8.8.8.8” for every device kind, connection table) and the e-mail notification by itself. Messages go out once mail is set up (Settings → Email and SMS).

## Limits and background work

When a scheduled time comes and the previous run of this automation is still going, that time is skipped (an entry in the event log) – two runs do not duplicate tasks and messages.

The **Fetch SIEMDB data** block lists incidents from the most dangerous, so an automation handles those first. SIEM logs with both sources selected also cover tool and web server events.

Runs execute in the background (the schedule is checked about every 10 s): at most 5 at a time, 1000 steps per run, 200 blocks per automation, 50 waiting runs of one automation. An automation does not start itself, and an event chain (an automation creates an incident that starts another one) has at most 3 levels. History keeps the last 200 runs of each automation. An automation started by an event and without AI steps has priority: 3 slots are reserved for such runs and 500 of them may wait, so blocking an attacker does not queue behind AI analyses.

## Moving from n8n (up to version 2.9)

From version 3.0 n8n is not used: its container is removed during the update, and n8n accounts and tokens are deleted. n8n flows are not migrated – the examples can be created again with the command above. The n8n data stays in the Docker volume `automation` until you remove it manually.

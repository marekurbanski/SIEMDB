# Reports

<!-- grupa: Data and views | opis: Reports on incidents and attacks, vulnerabilities, the system, tasks and AI usage: choice of period, sections and filters, hints, PDF and CSV, saved reports, sending from Automation and the API. -->

The **Reports** menu gathers portal data into one document for a chosen period.

| Report | What it shows |
|---|---|
| **Incident report** | timeline, important incidents, mitigations (what stopped the attack and after how many seconds), solutions (causes, lessons, tasks), hints, open incidents, attacking addresses, attacked devices |
| **Vulnerability report** | dangerous ones and those used in attacks, what to update, devices, new and handled in the period, unsupported systems |
| **System report** | device state, outages, alarms, disk and resource usage, scan errors, silent agents, automations, portal load |
| **Task report** | overdue, due soon, finished and added in the period, by person and project, tasks from incidents and vulnerabilities |
| **AI usage report** | cost and tokens by module, task, model and person, most expensive and failed requests, 30-day forecast |

## Attacks of the last 2–3 days

1. Open `Reports → Incident report` and choose **Attacks of the last days** from the list.
2. Click **2 days** or **3 days**.
3. Download the **PDF** or **CSV**.

The report skips incidents without an attacker address. Repeats of the same attack are one entry with a count, e.g. "(×5)".

The **Attack map** section shows a pulsing dot on a world map for every country the attacks came from; the more incidents, the bigger the dot, and pointing at it shows the number of addresses and hits. Below the map there is a table of countries (it also goes into PDF and CSV). The country comes from the public registry of IP address allocations, which the portal downloads by itself once a week – attacker addresses are not sent anywhere. It is the country where the allocation is registered, so a cloud server may be elsewhere. Countries with attacks are tinted and state borders are lighter; the portal keeps the country outlines locally. In the PDF the report starts with a cover page (title, period, who generated it and when, summary), and the map sits below the timeline chart.

## Your own report

**Customise** opens the options: title, period (also a custom date range), detail, sections and filters. **Save report** stores these options under a name, not the content: a "last 3 days" report always shows the last three days. A report can be private or visible to other people allowed to see this type of report. Saved and ready-made reports are in `Reports → Saved reports`.

Detail sets the number of entries per section and the length of descriptions: short 10, normal 30, full up to 500.

## Hints

The **Hints** section is calculated from the data, without AI and at no cost: addresses that come back despite a block, attacks with no automation response, attacked devices with dangerous vulnerabilities, tasks without a person, full disks.

The **AI hints** button sends the report to the AI, which describes what matters most and what to do. The request is paid and counts in the AI usage report. The result stays in the report, so a PDF with hints does not pay twice. IP addresses are masked the same way as in the AI assistant.

## Sending from Automation

The **Report from the Reports menu** block (Data category) makes a ready-made or saved report. Example of a daily message: **Schedule** → **Report from the Reports menu** (Attacks of the last days, period `24h`) → **E-mail / SMS** with the text `{{ prev.text }}` and the attachment `{{ prev.file }}`.

- **Period**: `24h`, `3d`, `today`, `yesterday`, `week`, `month`, `prev_month`; an empty field = the period from the report.
- **AI hints**: as in the report, yes or no. If the AI does not answer, the report is made without hints and the reason is in `ai_error`.
- Numbers for conditions are in `numbers`, e.g. `{{ prev.numbers.important }}` in the incident report.

## API

With a token of the **automation** scope: `GET /api.php/v1/automation/reports` returns the list and `GET /api.php/v1/automation/reports/attacks?period=3d&format=pdf` a finished report (instead of `attacks` use a key or number from the list). Parameters: `period`, `title`, `detail`, `ai`, `format` (`pdf`, `csv`, `md`, `none`). The file is in the `file.data` field (base64).

## Permissions and accuracy

- Each report is a separate menu item in the permission profile, off by default. The right to the source data is also needed, e.g. to Incidents. The system report requires access to the whole inventory.
- AI usage has been recorded since version 4.4.0. Older requests were rebuilt from history, so automations from before that version have no task name.
- The AI cost is calculated from the API price list and may differ slightly from the bill.

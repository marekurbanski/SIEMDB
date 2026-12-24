# NIS2 and DORA compliance
<!-- grupa: Data and views | opis: Services, incidents with reporting deadlines, risk register, remediation plans and a compliance review with evidence. -->

SIEMDB **supports meeting** the requirements of NIS2 (Directive 2022/2555 and national law) and DORA (Regulation 2022/2554). It keeps the records, suggests, watches deadlines and collects evidence. It sends nothing to authorities and does not replace legal assessment: a person makes the decisions and submits the reports.

## Where to start

1. **Compliance → Compliance settings** (administrator): choose whether the entity is subject to NIS2, DORA or neither. Enter the entity name, the contact person and the report recipient. Select the incident notification and the project for remediation plan tasks.
2. **Compliance → Services**: describe the services you provide (e.g. mail, payment system) with criticality, owner, RTO and RPO. Add devices, applications, licences, projects and companies to them.
3. **Risk register** and **Compliance review**, described below.

## Services

A service joins inventory elements into one whole. A failure of any element means the service is affected. The service criticality (“critical”, “important”, “standard”) matters when classifying an incident: DORA treats an incident as major only when it affected critical or important services. Every device card has a **Services** tab.

## Incidents

Incidents from [SIEM](help:siem) are created automatically. **Incidents → Add incident** is for an event reported by people or a supplier, or detected outside SIEM. The “Detected” field matters: deadlines run from that moment.

The incident card has these tabs:

- **Classification.** Questions from NIS2 Art. 23(3) or from Regulation 2024/1772 (DORA). Hints from system data are next to the questions, but nothing is ticked automatically. A person confirms the result and may consciously treat the incident as significant or not despite the criteria.
- **Reports.** For a significant incident: stages with deadlines (NIS2: early warning 24 h, notification 72 h, final report within a month; DORA: initial notification 4 h after classification and no later than 24 h after detection, intermediate report 72 h, final report within a month). Each stage has ready-to-copy text. After sending, enter the date and the reference number given by the authority.
- **Remediation plan**, described below.
- **Root cause and lessons.** They go into the final report. The AI assistant can write the first version (prefixed “AI analysis:”, see the AI assistant help).

The “mitigated” and “risk accepted” states require a note: what was done or why the risk is acceptable. A reminder arrives before a reporting deadline (the notification from the compliance settings, the notification of the company whose elements the incident concerns, and the incident handler). A flag icon appears in the top bar.

> Weekends and holidays: NIS2 does not exclude them. DORA lets some entities move a deadline to noon of the next working day – an option in the compliance settings controls this.

## Risk register

A risk has a threat, assets at risk, likelihood and impact on a 1–5 scale, an owner, a decision and a review date. The score is likelihood × impact: 1–4 low, 5–9 medium, 10–14 high, 15–25 critical.

| Decision | Meaning |
|---|---|
| mitigation | remedial actions, then a residual assessment |
| acceptance | requires a justification and a next review date |
| transfer | insurance or a supplier |
| avoidance | stop the activity |

The **Risk matrix and suggestions** page shows a 5×5 matrix (before and after treatment) and suggestions from system data: CVE vulnerabilities, end of support, risky network settings, expiring licences, services without RTO / RPO or an owner, accounts without 2FA. You add a suggestion to the register or mark it “Not applicable” with a justification – both choices are kept as evidence.

## Remediation plan

An incident, a risk and a compliance review item have a **Remediation plan** tab. The system picks a step template by incident type or risk source, and people from relations: handler, service owner, device maintainer, supplier contact. A field without a person stays empty for you to choose.

The draft is a table and a Gantt chart: drag bars, change dates, add and remove steps. Dependent steps move by themselves. A red bar ends after the final report deadline. **Accept the plan and create tasks** creates tasks in the chosen project, with dependencies and devices.

When the [AI assistant](help:ai) is configured, the **Propose with AI** button asks the AI for its own plan. The AI receives the event type, the description and roles (not names), and IP addresses are masked. The result appears as the “AI proposal” template to correct before accepting.

An administrator changes template steps in **Settings → Dictionaries → Remediation plan templates**. “Restore default” returns to the built-in steps.

## Compliance review

**Compliance → Compliance review** is a list of items: NIS2 Art. 20, Art. 21(2)(a)–(j) and Art. 23, or the DORA pillars (Art. 5–16, 17–23, 24–27, 28–30, 45). For each item:

- **System evidence** – current facts, e.g. open risks, overdue reviews, unclassified incidents, late reports, services without RTO, the last backup, vulnerabilities, accounts without 2FA. The icon shows the worst of them.
- **Assessment** – met, partially, not met, not applicable. The last three require a justification.
- **Documents** – policies and procedures from Documentation.
- **Assessment history** – who assessed what and when.
- **Remediation plan** – for a gap, with the “Compliance review gap” template.

The **Print / PDF** button opens a printable version (save as PDF in the browser print dialog), **CSV** downloads a table for the auditor.

## Dashboard and Monitor

The “NIS2 / DORA compliance – to do” card on the Dashboard and a tile on the Monitor show late reports, approaching deadlines, overdue risk reviews and critical risks without a decision. Overdue reviews also have an icon in the top bar.

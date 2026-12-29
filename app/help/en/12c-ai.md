# AI assistant
<!-- grupa: Data and views | opis: Conclusions, threats and a remediation plan from an external AI (Claude) based on portal data, and a conversation about them. -->

## What it does

The **AI assistant** menu (below Incidents) sends a snapshot of portal data to Anthropic's Claude API. By default **Refresh suggestions** gives short **priority advice**: the 3–7 most important matters, each with what to do, the consequence if it is not done, which threats it removes and the threat path (from the exposed or failing element to what would be hit).

With **Detailed report** ticked (next to the button) the result is complete – slower and more expensive – and shows:

- **Summary** – the overall state and the most important findings, each marked as “fact from data” or “assumption”;
- **Remediation plan** – steps in order, with dependencies (“after step 2”), effort and the risk if skipped;
- **CVE priorities** – vulnerabilities ordered by exposure, zone, relations and whether they are actively exploited (the KEV list), not only by CVSS score; each with a workaround if the patch has to wait;
- **Changes and tasks** – the risk of planned work, e.g. “do not update this until the incident is gone”;
- **Blast radius and attack paths** – what stops working with a given incident and how an attacker could move between items;
- **Dependency diagram** – a diagram of the items that matter for the current threats;
- **Data quality and noise** – gaps in the inventory (hosts without a description, failed scans) and recurring reports worth silencing.

The assistant **only advises** – it changes nothing in the portal or on devices. Links in the results lead to items, incidents, tasks and CVE descriptions. Verify the model's conclusions before acting.

## Refreshing and the conversation

The **Refresh suggestions** button (top right) collects current data and requests a new analysis. It usually takes 1–3 minutes; the page refreshes itself. One analysis runs at a time. Choose older analyses from the list next to the button.

Below the result is **Conversation about this analysis**. The AI sees the same data and its own conclusions, so you can ask for details or add what it does not know (e.g. “this router is behind a firewall”). The conversation is visible only to the person who holds it. Do not type passwords or keys there.

## What goes to the API

The snapshot covers: devices (state, system, addresses, zones, usage, who scans), vulnerabilities with alarms, open incidents and incidents closed in the last 90 days, alarms, outages from 30 days, risky settings of network devices, changes from 30 days, tasks, projects with criticality, other inventory items, relations and data gaps. **Not sent**: passwords, keys, scan credentials or people's contact details.

**CVE decisions**: vulnerabilities marked in the portal as “Does not affect this device”, “Mitigated otherwise” or “Risk accepted” go to the AI as the team's decision. The AI does not report them again or tell you to patch them – unless the data shows a new fact that contradicts the decision (then it points to it).

The **Hide IP addresses** option replaces addresses with markers IP-1, IP-2…; the portal swaps them back when displaying. Device names stay.


## Incident causes

On the incident card, on the **Root cause and lessons** tab, the **Analyse the cause (AI)** button sends the chain of events to the API: the incident data and its last event, the inventory element, SIEM logs of the same host or the same source address (from half an hour before the first to 10 minutes after the last event, up to 150 entries), earlier incidents of this element from the last 90 days with their lessons, and the additional knowledge from the settings. AI fills in three fields: root cause, actions taken and ongoing, and lessons. Each starts with **“AI analysis:”** so it is clear that this is a draft for a person to check.

The same request prepares a **remediation plan**: steps with a description, duration, person's role and dependencies (“After steps” – a step starts only once the listed ones are finished; independent steps run in parallel). The plan appears on the **Remediation plan** tab as the “AI proposal” draft. You can correct it (in the table or by dragging bars on the chart); tasks in the project are created only when you click **Accept the plan and create tasks**. Once a plan has been accepted, AI does not propose another one.

AI writes only to empty fields and to fields it filled itself before. Once you remove the “AI analysis:” prefix after checking, or write your own text, the field is yours and AI will not change it again. A new analysis updates only the AI fields.

The analysis starts only with a button – it never runs by itself in the background. The AI buttons (**Analyse the cause (AI)**, **Propose with AI**, **Refresh suggestions**, **Build diagram** in the automation editor) work when an API key is set in Settings; without a key they are greyed out and a tooltip says that no AI API key is connected. Each analysis is a separate API request; its cost is shown on the tab. Hiding IP addresses works the same as in the analysis.

## Settings

`Settings → General → AI assistant` (administrator only):

| Field | Meaning |
|---|---|
| AI provider | Claude (Anthropic), ChatGPT (OpenAI) or DeepSeek; the portal uses one at a time, the keys of the others stay saved |
| Notify by e-mail / SMS | addresses and numbers of people who get a message when AI stops working: no credit on the API account, rejected key or request limit; one message per reason every 6 hours |
| API key | a key from the Anthropic console (platform.claude.com → API keys), starts with `sk-ant-`; stored encrypted in the database, empty field = unchanged |
| Model | Claude Opus 5.5 (recommended), Sonnet 5.5, Haiku 5.5 or Fable 5.2; the price per million tokens is shown next to it |
| Analysis depth | from low (fast, cheap) to maximum (slow, expensive); high is recommended |
| Hide IP addresses | see above |
| Additional knowledge for the AI | permanent information: critical systems, maintenance windows, outage history, what must not be restarted during working hours |

The **Save and test the connection** button checks the key against the API. One analysis is usually several tens of thousands of input tokens; the cost of each analysis and answer is shown with the result. The provider charges the account the key belongs to.

**ChatGPT and DeepSeek.** Enter the provider's key and click **Save and test the connection**: the portal fetches the list of models, from which you choose one. Copy the input and output prices per million tokens from the provider's price list, because the portal uses them to calculate cost in the AI usage report. The chosen provider handles everything: the Assistant, incident analysis, AI steps in Automation and hints in reports. The data goes to the company whose key you use: Anthropic and OpenAI process it in the USA, DeepSeek in China. Results of different models differ in quality, so after changing the provider check how automations with AI steps behave.

The **AI assistant** menu has to be enabled manually in permission profiles (by default only the administrator sees it).

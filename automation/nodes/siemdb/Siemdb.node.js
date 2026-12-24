'use strict';
// Blok SIEMDB: działania na danych portalu (incydenty, elementy, podatności, RCE, powiadomienia, zadania, AI).
// Każde działanie idzie przez API portalu (/api.php/v1/automation/run) z uprawnieniami osoby, do której należy token.
// "Require approval" zatrzymuje przepływ do decyzji w portalu (Automatyzacja → Do zatwierdzenia).

const LEVELS = [
	{ name: 'Low', value: 'low' },
	{ name: 'Medium', value: 'medium' },
	{ name: 'High', value: 'high' },
	{ name: 'Critical', value: 'critical' },
];
const STATUSES = [
	{ name: 'New', value: 'open' },
	{ name: 'In Progress', value: 'ack' },
	{ name: 'Mitigated', value: 'mitigated' },
	{ name: 'Risk Accepted', value: 'accepted' },
	{ name: 'Closed', value: 'closed' },
];
// Działania, które coś zmieniają albo wysyłają - przy nich można włączyć potwierdzenie.
const CHANGING = ['incident.create', 'incident.update', 'incident.analyze', 'rce.run', 'notify.send', 'task.create', 'ai.prompt', 'ai.filter'];

const show = (resource, operations) => ({ show: { resource: [resource], ...(operations ? { operation: operations } : {}) } });

class Siemdb {
	constructor() {
		this.description = {
			displayName: 'SIEMDB',
			name: 'siemdb',
			icon: 'file:siemdb.svg',
			group: ['transform'],
			version: 1,
			subtitle: '={{$parameter["resource"] + ": " + $parameter["operation"]}}',
			description: 'Incidents, inventory, vulnerabilities, RCE, notifications, tasks and AI from the SIEMDB portal',
			defaults: { name: 'SIEMDB' },
			inputs: ['main'],
			outputs: ['main'],
			credentials: [{ name: 'siemdbApi', required: true }],
			properties: [
				{
					displayName: 'Resource', name: 'resource', type: 'options', noDataExpression: true, default: 'incident',
					options: [
						{ name: 'Incident', value: 'incident' },
						{ name: 'Alert', value: 'alert' },
						{ name: 'Inventory Element', value: 'element' },
						{ name: 'Device', value: 'device' },
						{ name: 'Vulnerability', value: 'vulnerability' },
						{ name: 'RCE Script', value: 'rce' },
						{ name: 'Notification', value: 'notify' },
						{ name: 'Task', value: 'task' },
						{ name: 'AI', value: 'ai' },
					],
				},
				// ---- operacje ----
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('incident'), default: 'list',
					options: [
						{ name: 'Get Many', value: 'list', action: 'Get incidents', description: 'Incidents filtered by severity, status and time' },
						{ name: 'Get', value: 'get', action: 'Get an incident' },
						{ name: 'Create', value: 'create', action: 'Create an incident' },
						{ name: 'Update', value: 'update', action: 'Update an incident', description: 'Status, severity, root cause, mitigation, lessons' },
						{ name: 'Analyze With AI', value: 'analyze', action: 'Analyze an incident with AI', description: 'Queues the AI wrap-up (root cause, mitigation, lessons, plan)' },
						{ name: 'NIS2 / DORA Report', value: 'report', action: 'Get the NIS2 or DORA report text' },
					],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('alert'), default: 'list',
					options: [{ name: 'Get Active', value: 'list', action: 'Get active alerts' }],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('element'), default: 'list',
					options: [
						{ name: 'Get Many', value: 'list', action: 'Get inventory elements' },
						{ name: 'Get', value: 'get', action: 'Get an inventory element' },
					],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('device'), default: 'list',
					options: [{ name: 'Search', value: 'list', action: 'Search devices', description: 'Devices by type, vendor, model, OS, firmware' }],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('vulnerability'), default: 'list',
					options: [
						{ name: 'Get Many', value: 'list', action: 'Get vulnerabilities' },
						{ name: 'Get Report (PDF)', value: 'report', action: 'Get a vulnerability report as PDF', description: 'Counts, a short text for a message and a PDF file (binary property "data")' },
					],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('rce'), default: 'run',
					options: [
						{ name: 'Run', value: 'run', action: 'Run a script on a device' },
						{ name: 'Get Result', value: 'result', action: 'Get the result of a script run' },
					],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('notify'), default: 'send',
					options: [{ name: 'Send', value: 'send', action: 'Send a notification', description: 'E-mail, SMS or HTTP via Settings → Notifications' }],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('task'), default: 'create',
					options: [{ name: 'Create', value: 'create', action: 'Create a task' }],
				},
				{
					displayName: 'Operation', name: 'operation', type: 'options', noDataExpression: true, displayOptions: show('ai'), default: 'prompt',
					options: [
						{ name: 'Ask', value: 'prompt', action: 'Ask AI', description: 'Answer an instruction, optionally about the input data' },
						{ name: 'Filter Items', value: 'filter', action: 'Filter items with AI', description: 'Keeps only input items that match a criterion' },
					],
				},
				// ---- incydenty ----
				{ displayName: 'Incident ID', name: 'id', type: 'number', default: 0, required: true, displayOptions: show('incident', ['get', 'update', 'analyze', 'report']) },
				{
					displayName: 'Status', name: 'status', type: 'options', default: 'unresolved', displayOptions: show('incident', ['list']),
					options: [{ name: 'Not Resolved (New or In Progress)', value: 'unresolved' }, { name: 'All', value: 'all' }, ...STATUSES],
				},
				{ displayName: 'Minimum Severity', name: 'min_level', type: 'options', default: 'low', displayOptions: show('incident', ['list']), options: LEVELS },
				{ displayName: 'Detected in Last (Minutes)', name: 'since_minutes', type: 'number', default: 0, description: '0 = any time', displayOptions: show('incident', ['list']) },
				{ displayName: 'Search', name: 'search', type: 'string', default: '', description: 'Rule name, host or IP contains', displayOptions: show('incident', ['list']) },
				{ displayName: 'Title', name: 'title', type: 'string', default: '', required: true, displayOptions: show('incident', ['create']) },
				{ displayName: 'Severity', name: 'level', type: 'options', default: 'medium', displayOptions: show('incident', ['create']), options: LEVELS },
				{ displayName: 'Description', name: 'description', type: 'string', typeOptions: { rows: 4 }, default: '', displayOptions: show('incident', ['create']) },
				{ displayName: 'Affected Elements', name: 'elements', type: 'string', default: '', placeholder: 'physical_servers:12, services:3', description: 'Comma-separated type:id', displayOptions: show('incident', ['create']) },
				{
					displayName: 'Fields to Change', name: 'changes', type: 'collection', default: {}, placeholder: 'Add field', displayOptions: show('incident', ['update']),
					options: [
						{ displayName: 'Status', name: 'status', type: 'options', default: 'ack', options: STATUSES },
						{ displayName: 'Severity', name: 'level', type: 'options', default: 'medium', options: LEVELS },
						{ displayName: 'Description', name: 'description', type: 'string', typeOptions: { rows: 3 }, default: '' },
						{ displayName: 'Root Cause', name: 'root_cause', type: 'string', typeOptions: { rows: 3 }, default: '' },
						{ displayName: 'Mitigation', name: 'mitigation', type: 'string', typeOptions: { rows: 3 }, default: '' },
						{ displayName: 'Lessons Learned', name: 'lessons', type: 'string', typeOptions: { rows: 3 }, default: '' },
						{ displayName: 'Append Text Instead of Replacing', name: 'append', type: 'boolean', default: true },
					],
				},
				{ displayName: 'Stage', name: 'stage', type: 'options', default: '', displayOptions: show('incident', ['report']),
					options: [{ name: 'All Stages', value: '' }, { name: 'Early Warning', value: 'early' }, { name: 'Initial / Notification', value: 'notification' }, { name: 'Intermediate', value: 'intermediate' }, { name: 'Final', value: 'final' }] },
				// ---- elementy ----
				{ displayName: 'Element Type Name or ID', name: 'type', type: 'options', typeOptions: { loadOptionsMethod: 'getTypes' }, default: '', required: true, displayOptions: show('element'),
					description: 'Choose from the list, or specify an ID using an <a href="https://docs.n8n.io/code/expressions/">expression</a>' },
				{ displayName: 'Element ID', name: 'id', type: 'number', default: 0, required: true, displayOptions: show('element', ['get']) },
				{ displayName: 'Search', name: 'search', type: 'string', default: '', displayOptions: show('element', ['list']) },
				// ---- urządzenia / podatności ----
				{
					displayName: 'Filters', name: 'filters', type: 'fixedCollection', typeOptions: { multipleValues: true }, default: {}, placeholder: 'Add filter',
					description: 'Query parameters of GET /v1/devices or /v1/vulnerabilities (e.g. vendor, model, os_name, severity, product)',
					displayOptions: { show: { resource: ['device', 'vulnerability'], operation: ['list'] } },
					options: [{ displayName: 'Filter', name: 'filter', values: [
						{ displayName: 'Name', name: 'name', type: 'string', default: '' },
						{ displayName: 'Value', name: 'value', type: 'string', default: '' },
					] }],
				},
				{ displayName: 'Report Title', name: 'report_title', type: 'string', default: 'Raport podatności', displayOptions: show('vulnerability', ['report']) },
				{ displayName: 'Status', name: 'report_status', type: 'options', default: '', displayOptions: show('vulnerability', ['report']),
					options: [{ name: 'Alert and Warning', value: '' }, { name: 'Alert Only', value: 'alert' }, { name: 'Warning Only', value: 'warning' }] },
				{ displayName: 'Actively Exploited Only (KEV)', name: 'kev_only', type: 'boolean', default: false, displayOptions: show('vulnerability', ['report']) },
				{ displayName: 'Include Reviewed', name: 'include_reviewed', type: 'boolean', default: false, description: 'Whether to include vulnerabilities marked as reviewed (accepted / not applicable)', displayOptions: show('vulnerability', ['report']) },
				// ---- RCE ----
				{ displayName: 'Script Name or ID', name: 'script_id', type: 'options', typeOptions: { loadOptionsMethod: 'getScripts' }, default: '', required: true, displayOptions: show('rce', ['run']),
					description: 'Choose from the list, or specify an ID using an <a href="https://docs.n8n.io/code/expressions/">expression</a>' },
				{ displayName: 'Element Type', name: 'element_type', type: 'string', default: 'physical_servers', required: true, displayOptions: show('rce', ['run']) },
				{ displayName: 'Element ID', name: 'element_id', type: 'number', default: 0, required: true, displayOptions: show('rce', ['run']) },
				{ displayName: 'Credential Set Name or ID', name: 'credential_id', type: 'options', typeOptions: { loadOptionsMethod: 'getCredentialSets' }, default: '', displayOptions: show('rce', ['run']),
					description: 'Optional RCE credential set that overrides the device credentials. Choose from the list, or specify an ID using an <a href="https://docs.n8n.io/code/expressions/">expression</a>' },
				{ displayName: 'Wait for Result', name: 'wait', type: 'boolean', default: true, displayOptions: show('rce', ['run']) },
				{ displayName: 'Wait at Most (Minutes)', name: 'wait_minutes', type: 'number', default: 10, displayOptions: { show: { resource: ['rce'], operation: ['run'], wait: [true] } } },
				{ displayName: 'Run ID', name: 'run_id', type: 'number', default: 0, required: true, displayOptions: show('rce', ['result']) },
				// ---- powiadomienia ----
				{ displayName: 'Notification Name or ID', name: 'notification_id', type: 'options', typeOptions: { loadOptionsMethod: 'getNotifications' }, default: '', required: true, displayOptions: show('notify'),
					description: 'Defined in SIEMDB Settings → Notifications. Choose from the list, or specify an ID using an <a href="https://docs.n8n.io/code/expressions/">expression</a>' },
				{ displayName: 'Subject', name: 'subject', type: 'string', default: '', description: 'Empty = subject of the notification', displayOptions: show('notify') },
				{ displayName: 'Message', name: 'body', type: 'string', typeOptions: { rows: 5 }, default: '', description: 'Empty = text of the notification; fields like [element] are filled from Values', displayOptions: show('notify') },
				{
					displayName: 'Values', name: 'values', type: 'fixedCollection', typeOptions: { multipleValues: true }, default: {}, placeholder: 'Add value',
					description: 'Fields for the notification text: element, type, param, value, condition, state, ip, link…', displayOptions: show('notify'),
					options: [{ displayName: 'Value', name: 'value', values: [
						{ displayName: 'Field', name: 'name', type: 'string', default: 'element' },
						{ displayName: 'Value', name: 'value', type: 'string', default: '' },
					] }],
				},
				{ displayName: 'Attachments (Binary Properties)', name: 'attachments', type: 'string', default: '', placeholder: 'data',
					description: 'E-mail only. Comma-separated names of binary properties of the input item to attach, e.g. "data" from Get Report (PDF)', displayOptions: show('notify') },
				// ---- zadania ----
				{ displayName: 'Project Name or ID', name: 'project_id', type: 'options', typeOptions: { loadOptionsMethod: 'getProjects' }, default: '', required: true, displayOptions: show('task'),
					description: 'Choose from the list, or specify an ID using an <a href="https://docs.n8n.io/code/expressions/">expression</a>' },
				{ displayName: 'Title', name: 'title', type: 'string', default: '', required: true, displayOptions: show('task') },
				{ displayName: 'Description', name: 'description', type: 'string', typeOptions: { rows: 4 }, default: '', displayOptions: show('task') },
				{ displayName: 'Due Date', name: 'due_date', type: 'string', default: '', placeholder: 'YYYY-MM-DD', displayOptions: show('task') },
				// ---- AI ----
				{ displayName: 'Instruction', name: 'prompt', type: 'string', typeOptions: { rows: 5 }, default: '', required: true, displayOptions: show('ai', ['prompt']) },
				{ displayName: 'Include Input Data', name: 'include', type: 'boolean', default: true, displayOptions: show('ai', ['prompt']) },
				{ displayName: 'Criterion', name: 'criteria', type: 'string', typeOptions: { rows: 3 }, default: '', required: true, placeholder: 'Keep only incidents that look like a real attack, not a scanner', displayOptions: show('ai', ['filter']) },
				// ---- wspólne ----
				{ displayName: 'Limit', name: 'limit', type: 'number', default: 50, typeOptions: { minValue: 1 }, displayOptions: { show: { resource: ['incident', 'element'], operation: ['list'] } } },
				{ displayName: 'Split Into Items', name: 'split', type: 'boolean', default: true, description: 'Whether to output one item per result instead of one item with a list',
					displayOptions: { show: { operation: ['list', 'filter'] } } },
				{ displayName: 'Require Approval', name: 'approval', type: 'boolean', default: false,
					description: 'Whether to wait until someone approves this step in SIEMDB (Automation → To approve) before it runs',
					displayOptions: { show: { resource: ['incident', 'rce', 'notify', 'task', 'ai'], operation: ['create', 'update', 'analyze', 'run', 'send', 'prompt', 'filter'] } } },
				{ displayName: 'Approval Note', name: 'approval_summary', type: 'string', default: '', description: 'Shown to the approver', displayOptions: { show: { approval: [true] } } },
				{ displayName: 'Approval Timeout (Minutes)', name: 'approval_minutes', type: 'number', default: 60, displayOptions: { show: { approval: [true] } } },
			],
		};
		this.methods = {
			loadOptions: {
				getScripts() { return loadList(this, 'scripts'); },
				getNotifications() { return loadList(this, 'notifications'); },
				getProjects() { return loadList(this, 'projects'); },
				getCredentialSets() { return loadList(this, 'credentials', true); },
				getTypes() { return loadList(this, 'types'); },
			},
		};
	}

	async execute() {
		const items = this.getInputData();
		const out = [];
		const workflow = (this.getWorkflow() || {}).name || '';
		for (let i = 0; i < items.length; i++) {
			const resource = this.getNodeParameter('resource', i);
			const op = this.getNodeParameter('operation', i);
			const operation = (resource === 'notify' ? 'notify' : resource) + '.' + op;
			try {
				const params = buildParams(this, resource, op, i, items);
				if (operation === 'notify.send') {
					const names = String(this.getNodeParameter('attachments', i, '') || '').split(',').map((n) => n.trim()).filter(Boolean);
					params.attachments = [];
					for (const name of names) {
						const meta = (items[i].binary || {})[name];
						if (!meta) throw new Error(`No binary property "${name}" on the input item`);
						const buffer = await this.helpers.getBinaryDataBuffer(i, name);
						params.attachments.push({ name: meta.fileName || name, mime: meta.mimeType || 'application/octet-stream', data: buffer.toString('base64') });
					}
				}
				const approval = CHANGING.includes(operation) && this.getNodeParameter('approval', i, false);
				let result = await runOperation(this, operation, params, approval ? {
					summary: this.getNodeParameter('approval_summary', i, '') || describe(operation, params),
					minutes: this.getNodeParameter('approval_minutes', i, 60), workflow,
				} : null);
				if (operation === 'rce.run' && this.getNodeParameter('wait', i, true) && result.run_id) {
					result = await waitForRun(this, result.run_id, this.getNodeParameter('wait_minutes', i, 10));
				}
				if (operation === 'vulnerability.report' && result.file) {
					const file = result.file;
					delete result.file;
					out.push({ json: result, binary: { data: await this.helpers.prepareBinaryData(Buffer.from(file.data, 'base64'), file.name, file.mime) }, pairedItem: { item: i } });
					continue;
				}
				const split = (op === 'list' || op === 'filter') && this.getNodeParameter('split', i, true);
				if (split && Array.isArray(result.items)) {
					for (const entry of result.items) {
						out.push({ json: entry, pairedItem: { item: i } });
					}
				} else {
					out.push({ json: result, pairedItem: { item: i } });
				}
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({ json: { error: error.message }, pairedItem: { item: i } });
					continue;
				}
				throw error;
			}
			if (resource === 'ai' && op === 'filter') {
				break;      // filtr AI dostaje od razu wszystkie pozycje wejścia
			}
		}
		return [out];
	}
}

function buildParams(ctx, resource, op, i, items) {
	const p = (name, fallback) => ctx.getNodeParameter(name, i, fallback);
	const pairs = (collection, key) => {
		const res = {};
		for (const row of ((collection || {})[key] || [])) {
			if (row.name) res[row.name] = row.value;
		}
		return res;
	};
	switch (resource + '.' + op) {
		case 'incident.list': return { status: p('status', 'unresolved'), min_level: p('min_level', 'low'), since_minutes: p('since_minutes', 0), search: p('search', ''), limit: p('limit', 50) };
		case 'incident.get':
		case 'incident.analyze': return { id: p('id', 0) };
		case 'incident.report': return { id: p('id', 0), stage: p('stage', '') };
		case 'incident.create': return { title: p('title', ''), level: p('level', 'medium'), description: p('description', ''), elements: p('elements', '') };
		case 'incident.update': return { id: p('id', 0), ...p('changes', {}) };
		case 'alert.list': return {};
		case 'element.list': return { type: p('type', ''), search: p('search', ''), limit: p('limit', 50) };
		case 'element.get': return { type: p('type', ''), id: p('id', 0) };
		case 'device.list':
		case 'vulnerability.list': return { filters: pairs(p('filters', {}), 'filter') };
		case 'vulnerability.report': return { title: p('report_title', ''), status: p('report_status', ''), kev_only: p('kev_only', false), include_reviewed: p('include_reviewed', false) };
		case 'rce.run': return { script_id: p('script_id', ''), element_type: p('element_type', ''), element_id: p('element_id', 0), credential_id: p('credential_id', '') || 0 };
		case 'rce.result': return { run_id: p('run_id', 0) };
		case 'notify.send': return { notification_id: p('notification_id', ''), subject: p('subject', ''), body: p('body', ''), values: pairs(p('values', {}), 'value') };
		case 'task.create': return { project_id: p('project_id', ''), title: p('title', ''), description: p('description', ''), due_date: p('due_date', '') };
		case 'ai.prompt': return { prompt: p('prompt', ''), data: p('include', true) ? items[i].json : null };
		case 'ai.filter': return { criteria: p('criteria', ''), items: items.map((item) => item.json) };
	}
	return {};
}

function describe(operation, params) {
	const shown = Object.assign({}, params);
	if (Array.isArray(shown.attachments)) shown.attachments = shown.attachments.map((file) => file.name);    // bez treści plików
	if (Array.isArray(shown.items)) shown.items = shown.items.length + ' items';
	const text = JSON.stringify(shown);
	return operation + ': ' + (text.length > 300 ? text.slice(0, 300) + '…' : text);
}

async function call(ctx, method, path, body) {
	const creds = await ctx.getCredentials('siemdbApi');
	const response = await ctx.helpers.httpRequestWithAuthentication.call(ctx, 'siemdbApi', {
		method, url: String(creds.url).replace(/\/+$/, '') + '/api.php/v1/automation/' + path,
		body, json: true, returnFullResponse: true, ignoreHttpStatusErrors: true, timeout: 300000,
	});
	const data = response.body || {};
	if (response.statusCode >= 400 || data.ok === false) {
		throw new Error('SIEMDB: ' + (data.message || data.error || ('HTTP ' + response.statusCode)));
	}
	return { status: response.statusCode, data };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function runOperation(ctx, operation, params, approval) {
	const body = { operation, params };
	if (approval) {
		Object.assign(body, { approval: true, summary: approval.summary, approval_minutes: approval.minutes, workflow: approval.workflow });
	}
	const first = await call(ctx, 'POST', 'run', body);
	if (first.status !== 202) {
		delete first.data.ok;
		return first.data;
	}
	// Czekamy na decyzję w portalu; po zgodzie działanie wykonuje portal, a tu przychodzi jego wynik.
	const id = first.data.approval_id;
	const until = Date.now() + (approval.minutes * 60 + 30) * 1000;
	while (Date.now() < until) {
		await sleep(5000);
		const state = (await call(ctx, 'GET', 'approvals/' + id)).data;
		if (state.status === 'done') return Object.assign({ approved_by: state.decided_by }, state.result || {});
		if (state.status === 'rejected') throw new Error('SIEMDB: step rejected by ' + (state.decided_by || 'approver'));
		if (state.status === 'error') throw new Error('SIEMDB: ' + ((state.result || {}).error || 'step failed after approval'));
		if (state.status === 'expired') break;
	}
	throw new Error('SIEMDB: approval request #' + id + ' expired');
}

async function waitForRun(ctx, runId, minutes) {
	const until = Date.now() + Math.max(1, minutes) * 60000;
	let item = null;
	while (Date.now() < until) {
		item = (await runOperation(ctx, 'rce.result', { run_id: runId }, null)).item;
		if (item && item.finished) return item;
		await sleep(5000);
	}
	return Object.assign({ timed_out: true }, item || { id: runId });
}

async function loadList(ctx, what, optional) {
	const data = (await call(ctx, 'GET', 'options/' + what)).data;
	const list = (data.items || []).map((entry) => ({ name: entry.name, value: entry.value }));
	return optional ? [{ name: '— none —', value: '' }, ...list] : list;
}

module.exports = { Siemdb };

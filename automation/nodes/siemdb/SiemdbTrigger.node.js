'use strict';
// Wyzwalacz SIEMDB: przepływ startuje, gdy w portalu powstaje incydent, zmienia się alarm albo kończy się skrypt RCE.
// Po włączeniu przepływu blok rejestruje swój adres w portalu (POST /v1/automation/hooks) razem z losowym sekretem;
// portal wysyła zdarzenia z nagłówkiem X-Siemdb-Secret, a blok odrzuca wszystko bez zgodnego sekretu.

const crypto = require('crypto');

const EVENTS = [
	{ name: 'Incident Created', value: 'incident.created' },
	{ name: 'Incident Updated', value: 'incident.updated' },
	{ name: 'Alert Raised', value: 'alert.raised' },
	{ name: 'Alert Resolved', value: 'alert.resolved' },
	{ name: 'RCE Script Finished', value: 'rce.finished' },
];

class SiemdbTrigger {
	constructor() {
		this.description = {
			displayName: 'SIEMDB Trigger',
			name: 'siemdbTrigger',
			icon: 'file:siemdb.svg',
			group: ['trigger'],
			version: 1,
			subtitle: '={{$parameter["events"].join(", ")}}',
			description: 'Starts the workflow on SIEMDB events: new incident, alert, finished RCE script',
			defaults: { name: 'SIEMDB Trigger' },
			inputs: [],
			outputs: ['main'],
			credentials: [{ name: 'siemdbApi', required: true }],
			webhooks: [{ name: 'default', httpMethod: 'POST', responseMode: 'onReceived', path: 'siemdb' }],
			properties: [
				{ displayName: 'Events', name: 'events', type: 'multiOptions', options: EVENTS, default: ['incident.created'], required: true },
				{
					displayName: 'Minimum Incident Severity', name: 'min_level', type: 'options', default: '',
					description: 'Only for incident events', options: [
						{ name: 'Any', value: '' }, { name: 'Medium', value: 'medium' }, { name: 'High', value: 'high' }, { name: 'Critical', value: 'critical' },
					],
				},
			],
		};
		this.webhookMethods = {
			default: {
				async checkExists() {
					const data = this.getWorkflowStaticData('node');
					if (!data.hookId) return false;
					try {
						await call(this, 'GET', 'hooks/' + data.hookId);
						return true;
					} catch (error) {
						delete data.hookId;
						return false;
					}
				},
				async create() {
					const data = this.getWorkflowStaticData('node');
					const url = this.getNodeWebhookUrl('default') || '';
					const match = url.match(/(webhook(?:-test)?\/.+)$/);
					if (!match) throw new Error('SIEMDB: cannot read the webhook path from ' + url);
					data.secret = crypto.randomBytes(24).toString('hex');
					const res = await call(this, 'POST', 'hooks', {
						path: match[1], events: this.getNodeParameter('events', []), min_level: this.getNodeParameter('min_level', ''),
						secret: data.secret, workflow: (this.getWorkflow() || {}).name || '',
					});
					data.hookId = res.id;
					return true;
				},
				async delete() {
					const data = this.getWorkflowStaticData('node');
					if (data.hookId) {
						try { await call(this, 'DELETE', 'hooks/' + data.hookId); } catch (error) { /* już usunięte */ }
					}
					delete data.hookId;
					delete data.secret;
					return true;
				},
			},
		};
	}

	async webhook() {
		const req = this.getRequestObject();
		const data = this.getWorkflowStaticData('node');
		const given = String(req.headers['x-siemdb-secret'] || '');
		const expected = String(data.secret || '');
		const ok = expected !== '' && given.length === expected.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected));
		if (!ok) {
			const res = this.getResponseObject();
			res.status(403).json({ ok: false, error: 'forbidden' });
			return { noWebhookResponse: true };
		}
		const body = this.getBodyData() || {};
		return { workflowData: [[{ json: { event: body.event, time: body.time, ...(body.data || {}) } }]] };
	}
}

async function call(ctx, method, path, body) {
	const creds = await ctx.getCredentials('siemdbApi');
	const response = await ctx.helpers.httpRequestWithAuthentication.call(ctx, 'siemdbApi', {
		method, url: String(creds.url).replace(/\/+$/, '') + '/api.php/v1/automation/' + path,
		body, json: true, returnFullResponse: true, ignoreHttpStatusErrors: true,
	});
	const data = response.body || {};
	if (response.statusCode >= 400 || data.ok === false) {
		throw new Error('SIEMDB: ' + (data.message || data.error || ('HTTP ' + response.statusCode)));
	}
	return data;
}

module.exports = { SiemdbTrigger };

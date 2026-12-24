'use strict';
// Dane logowania bloków SIEMDB: adres portalu i token API z zakresem "automation".
// Portal zakłada je sam (po jednym na konto n8n) - zwykle nie trzeba ich wpisywać.
class SiemdbApi {
	constructor() {
		this.name = 'siemdbApi';
		this.displayName = 'SIEMDB';
		this.icon = 'file:siemdb.svg';
		this.properties = [
			{ displayName: 'Portal URL', name: 'url', type: 'string', default: 'http://app', description: 'Address of the SIEMDB portal as seen from the automation container' },
			{ displayName: 'API Token', name: 'token', type: 'string', typeOptions: { password: true }, default: '', description: 'Token with the "automation" scope (SIEMDB → API and tokens)' },
		];
		this.authenticate = { type: 'generic', properties: { headers: { Authorization: '=Bearer {{$credentials.token}}' } } };
		this.test = { request: { baseURL: '={{$credentials.url}}', url: '/api.php/v1/automation/ping' } };
	}
}
module.exports = { SiemdbApi };

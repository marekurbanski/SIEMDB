/* Dokumentacja API: przykłady żądań w kilku językach i formularz "Wypróbuj". Dane: window.SYSMON_APIDOCS (app/lib/apidocs.php). */
(function ($) {
    'use strict';
    var D = window.SYSMON_APIDOCS;
    if (!D) { return; }

    var state = { lang: 'curl', type: 'network_devices' };
    try { state.lang = window.localStorage.getItem('sysmonApiLang') || 'curl'; } catch (e) { /* prywatne okno */ }
    var types = {}, ops = {};
    D.types.forEach(function (t) { types[t.type] = t; });
    D.ops.forEach(function (o) { ops[o.id] = o; });

    // ---- Przykładowe wartości pól
    function sampleValue(field) {
        var n = field.name;
        if (field.type === 'select') { return 1; }
        if (field.type === 'select_static') { return (field.options || [''])[0]; }
        if (field.type === 'number') { return /vlan_tag/.test(n) ? 20 : (/port/.test(n) ? 443 : 1); }
        if (field.type === 'date') { return '2027-12-31'; }
        if (field.type === 'email' || /email/.test(n)) { return 'jan.kowalski@example.com'; }
        if (/(^|_)ip($|_)|ip_address/.test(n)) { return '10.10.20.11'; }
        if (n === 'cidr') { return '10.10.20.0/24'; }
        if (/phone/.test(n)) { return '+48 600 100 200'; }
        if (n === 'vendor') { return 'Cisco'; }
        if (n === 'model') { return 'WS-C2960X-24TS-L'; }
        if (n === 'os_name') { return 'Cisco IOS'; }
        if (n === 'os_version') { return '15.2(7)E9'; }
        if (n === 'hostname') { return 'srv-biuro-01'; }
        if (n === 'ssid') { return T('Biuro'); }
        if (n === 'name') { return 'sw-biuro-01'; }
        if (field.type === 'textarea') { return T('Opis'); }
        return 'tekst';
    }
    function typeFields() { return (types[state.type] || { fields: [] }).fields; }
    function createBody() {
        var body = { external_id: '4711' }, optional = 0, first = null;
        typeFields().forEach(function (f) {
            if (f.required) { body[f.name] = sampleValue(f); first = first || f.name; }
        });
        typeFields().forEach(function (f) {
            if (!f.required && optional < 3 && f.type !== 'textarea' && f.type !== 'select') { body[f.name] = sampleValue(f); optional++; }
        });
        if (first) { body.match = [first]; }
        return body;
    }
    function updateBody() {
        var body = {}, count = 0;
        typeFields().forEach(function (f) {
            if (!f.required && count < 2 && f.type !== 'textarea' && f.type !== 'select') { body[f.name] = sampleValue(f); count++; }
        });
        return body;
    }
    function recordExample() {
        var rec = { id: 1 }, filled = 0;
        typeFields().forEach(function (f) { rec[f.name] = (f.required || filled++ < 5) ? sampleValue(f) : null; });
        rec.updated_at = '2026-12-01T10:15:00+01:00';
        rec.external_ids = { noc: '4711' };
        return rec;
    }
    function genericResponse(op) {
        var rec = recordExample();
        if (op.id === 'list') { return { ok: true, type: state.type, total: 1, limit: 100, offset: 0, items: [rec] }; }
        if (op.id === 'get') { return { ok: true, item: rec }; }
        return { ok: true, created: op.id === 'create', item: rec };
    }

    // ---- Żądanie przykładowe dla operacji
    function requestFor(op) {
        var path = op.path.replace('{typ}', state.type).replace('{id}', '1');
        var url = (op.absolute ? D.web : D.base) + path;
        var query = (op.example && op.example.query) || null;
        if (query) {
            url += '?' + Object.keys(query).map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(query[k]); }).join('&');
        }
        var body = null, raw = null;
        if (op.body_raw) { raw = op.body_raw; }
        else if (op.body) { body = op.body; }
        else if (op.id === 'create') { body = createBody(); }
        else if (op.id === 'update') { body = updateBody(); }
        return { method: op.method, url: url, body: body, raw: raw, contentType: raw ? (op.content_type || 'application/xml') : (body ? 'application/json' : null) };
    }
    function pretty(value) { return JSON.stringify(value, null, 2); }
    function indent(text, spaces) { return text.split('\n').join('\n' + new Array(spaces + 1).join(' ')); }

    // ---- Literały w językach przykładów
    function phpLiteral(value, depth) {
        depth = depth || 1;
        var pad = new Array(depth * 4 + 1).join(' '), end = new Array((depth - 1) * 4 + 1).join(' ');
        if (value === null) { return 'null'; }
        if (typeof value === 'boolean') { return value ? 'true' : 'false'; }
        if (typeof value === 'number') { return String(value); }
        if (typeof value === 'string') { return "'" + value.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'"; }
        if (Array.isArray(value)) {
            if (!value.length) { return '[]'; }
            return '[' + value.map(function (v) { return phpLiteral(v, depth + 1); }).join(', ') + ']';
        }
        var keys = Object.keys(value);
        if (!keys.length) { return '[]'; }
        return '[\n' + keys.map(function (k) { return pad + phpLiteral(k) + ' => ' + phpLiteral(value[k], depth + 1) + ','; }).join('\n') + '\n' + end + ']';
    }
    function pyLiteral(value, depth) {
        depth = depth || 1;
        var pad = new Array(depth * 4 + 1).join(' '), end = new Array((depth - 1) * 4 + 1).join(' ');
        if (value === null) { return 'None'; }
        if (typeof value === 'boolean') { return value ? 'True' : 'False'; }
        if (typeof value === 'number') { return String(value); }
        if (typeof value === 'string') { return JSON.stringify(value); }
        if (Array.isArray(value)) { return '[' + value.map(function (v) { return pyLiteral(v, depth + 1); }).join(', ') + ']'; }
        var keys = Object.keys(value);
        if (!keys.length) { return '{}'; }
        return '{\n' + keys.map(function (k) { return pad + JSON.stringify(k) + ': ' + pyLiteral(value[k], depth + 1) + ','; }).join('\n') + '\n' + end + '}';
    }

    var generators = {
        curl: function (r) {
            var lines = ['curl' + (r.method === 'GET' ? '' : ' -X ' + r.method) + ' "' + r.url + '"', '  -H "Authorization: Bearer $TOKEN"'];
            if (r.contentType) { lines.push('  -H "Content-Type: ' + r.contentType + '"'); }
            if (r.body) { lines.push("  -d '" + pretty(r.body).replace(/'/g, "'\\''") + "'"); }
            if (r.raw) { lines.push('  --data-binary @raport.xml'); }
            return lines.join(' \\\n') + (r.raw ? '\n\n# raport.xml:\n' + r.raw.split('\n').map(function (l) { return '# ' + l; }).join('\n') : '');
        },
        php: function (r) {
            var headers = ["'Authorization: Bearer ' . $token"];
            if (r.contentType) { headers.push("'Content-Type: " + r.contentType + "'"); }
            var opts = ['    CURLOPT_RETURNTRANSFER => true,', "    CURLOPT_CUSTOMREQUEST => '" + r.method + "',", '    CURLOPT_HTTPHEADER => [' + headers.join(', ') + '],'];
            var before = '';
            if (r.body) {
                before = '$data = ' + phpLiteral(r.body) + ';\n\n';
                opts.push('    CURLOPT_POSTFIELDS => json_encode($data, JSON_UNESCAPED_UNICODE),');
            }
            if (r.raw) { opts.push("    CURLOPT_POSTFIELDS => file_get_contents('raport.xml'),"); }
            return '<?php\n$token = getenv(\'SYSMON_TOKEN\');\n\n' + before + "$ch = curl_init('" + r.url + "');\ncurl_setopt_array($ch, [\n" + opts.join('\n') + '\n]);\n'
                + '$response = json_decode((string) curl_exec($ch), true);\n$status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);\ncurl_close($ch);\n\n'
                + "if (empty($response['ok'])) {\n    throw new RuntimeException($response['message'] ?? \"HTTP {$status}\");\n}\nprint_r($response);";
        },
        python: function (r) {
            var args = ['    "' + r.url + '",', '    headers={"Authorization": f"Bearer {token}"' + (r.raw ? ', "Content-Type": "' + r.contentType + '"' : '') + '},'];
            var before = '';
            if (r.body) { before = 'data = ' + pyLiteral(r.body) + '\n\n'; args.push('    json=data,'); }
            if (r.raw) { args.push('    data=open("raport.xml", "rb").read(),'); }
            args.push('    timeout=30,');
            return 'import os\nimport requests\n\ntoken = os.environ["SYSMON_TOKEN"]\n\n' + before + 'response = requests.' + r.method.toLowerCase() + '(\n' + args.join('\n') + '\n)\n'
                + 'result = response.json()\nif not result.get("ok"):\n    raise RuntimeError(result.get("message", response.status_code))\nprint(result)';
        },
        js: function (r) {
            var headers = ['    Authorization: `Bearer ${token}`,'];
            if (r.contentType) { headers.push('    "Content-Type": "' + r.contentType + '",'); }
            var init = ['  method: "' + r.method + '",', '  headers: {\n' + headers.join('\n') + '\n  },'];
            var before = '';
            if (r.body) { before = 'const data = ' + pretty(r.body) + ';\n\n'; init.push('  body: JSON.stringify(data),'); }
            if (r.raw) { before = 'const report = await (await import("node:fs/promises")).readFile("raport.xml");\n\n'; init.push('  body: report,'); }
            return 'const token = process.env.SYSMON_TOKEN;\n\n' + before + 'const response = await fetch("' + r.url + '", {\n' + init.join('\n') + '\n});\n'
                + 'const result = await response.json();\nif (!result.ok) {\n  throw new Error(result.message ?? `HTTP ${response.status}`);\n}\nconsole.log(result);';
        },
        powershell: function (r) {
            var lines = ['$headers = @{ Authorization = "Bearer $env:SYSMON_TOKEN" }'];
            var call = 'Invoke-RestMethod -Method ' + r.method.charAt(0) + r.method.slice(1).toLowerCase() + ' -Uri "' + r.url.replace(/\$/g, '`$') + '" -Headers $headers';
            if (r.body) {
                lines.push("$body = @'\n" + pretty(r.body) + "\n'@");
                call += ' -ContentType "application/json; charset=utf-8" -Body ([Text.Encoding]::UTF8.GetBytes($body))';
            }
            if (r.raw) { call += ' -ContentType "' + r.contentType + '" -InFile "raport.xml"'; }
            lines.push('$result = ' + call);
            lines.push('$result | ConvertTo-Json -Depth 8');
            return lines.join('\n');
        }
    };

    // ---- Rysowanie
    function renderTypeFields() {
        var type = types[state.type];
        if (!type) { return; }
        $('#apidoc-type-title').text(type.title + ' (' + type.type + ')');
        var $body = $('#apidoc-type-fields').empty();
        type.fields.forEach(function (f) {
            var values = f.options ? f.options.join(', ') : (f.references ? 'id z /' + f.references : '');
            $('<tr>').append($('<td>').append($('<code>').text(f.name)), $('<td>').text(f.label), $('<td>').text(f.type), $('<td>').text(f.required ? T('tak') : ''), $('<td>').addClass('text-muted').text(values)).appendTo($body);
        });
    }
    function renderOp($op, resetTry) {
        var op = ops[$op.attr('data-op')];
        if (!op) { return; }
        var r = requestFor(op);
        $op.find('.apidoc-path').text(op.path.replace('{typ}', op.generic ? state.type : '{typ}'));
        $op.find('.js-apidoc-code').text((generators[state.lang] || generators.curl)(r));
        if (op.generic) { $op.find('.js-apidoc-response').text(pretty(genericResponse(op))); }
        if (resetTry) {
            $op.find('.js-try-url').val(r.url);
            $op.find('.js-try-body').val(r.raw || (r.body ? pretty(r.body) : ''));
            $op.find('.js-try-result').prop('hidden', true);
        }
    }
    function renderAll(resetGeneric) {
        $('.apidoc-langs button').each(function () { $(this).toggleClass('btn-primary', $(this).attr('data-lang') === state.lang).toggleClass('btn-default', $(this).attr('data-lang') !== state.lang); });
        renderTypeFields();
        $('.apidoc-op').each(function () {
            var op = ops[$(this).attr('data-op')] || {};
            renderOp($(this), resetGeneric === 'all' || (resetGeneric === 'generic' && op.generic));
        });
    }

    $(function () {
        state.type = $('#apidoc-type').val() || state.type;
        renderAll('all');

        $('.apidoc-langs').on('click', 'button', function () {
            state.lang = $(this).attr('data-lang');
            try { window.localStorage.setItem('sysmonApiLang', state.lang); } catch (e) { /* bez zapisu */ }
            renderAll(false);
        });
        $('#apidoc-type').on('change', function () { state.type = $(this).val(); renderAll('generic'); });

        $(document).on('click', '.apidoc-copy', function () {
            var $btn = $(this), text = $btn.siblings('pre').text();
            var done = function () { $btn.html('<i class="fas fa-check"></i>'); setTimeout(function () { $btn.html('<i class="far fa-copy"></i>'); }, 1200); };
            if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done); }
        });

        // Wypróbuj: żądanie idzie z przeglądarki prosto do API tego portalu, z tokenem wpisanym u góry strony.
        $(document).on('click', '.js-try-run', function () {
            var $op = $(this).closest('.apidoc-op'), op = ops[$op.attr('data-op')];
            var token = $.trim($('#apidoc-token').val());
            var url = $.trim($op.find('.js-try-url').val());
            var $result = $op.find('.js-try-result').prop('hidden', false), $status = $op.find('.js-try-status'), $out = $op.find('.js-try-output');
            if (!token) { $status.text(T('Wpisz token u góry strony.')); $out.text(''); $('#apidoc-token').trigger('focus'); return; }
            if (url.indexOf(D.web + '/') !== 0) { $status.text(T('Adres musi zaczynać się od {url} – token nie jest wysyłany pod inne adresy.', { url: D.web + '/' })); $out.text(''); return; }
            var r = requestFor(op), init = { method: op.method, headers: { Authorization: 'Bearer ' + token }, credentials: 'omit' };
            var body = $op.find('.js-try-body').val();
            if (op.method !== 'GET' && body) { init.body = body; init.headers['Content-Type'] = r.contentType || 'application/json'; }
            $status.text(T('Wysyłam…')); $out.text('');
            var started = Date.now();
            fetch(url, init).then(function (response) {
                return response.text().then(function (text) {
                    var shown = text;
                    try { shown = pretty(JSON.parse(text)); } catch (e) { /* nie JSON */ }
                    $status.html('').append($('<span>').addClass('badge font-weight-normal badge-' + (response.status < 300 ? 'success' : (response.status < 500 ? 'warning' : 'danger'))).text('HTTP ' + response.status), document.createTextNode(' w ' + (Date.now() - started) + ' ms'));
                    $out.text(shown);
                });
            }).catch(function (error) { $status.text(T('Żądanie nie doszło: {error}', { error: error.message })); });
        });

        // Wejście z wyszukiwarki albo spisu: rozwiń wskazaną operację.
        function openFromHash() {
            var $target = window.location.hash ? $(window.location.hash) : $();
            if ($target.is('details')) { $target.prop('open', true); $target[0].scrollIntoView(); }
        }
        $(window).on('hashchange', openFromHash);
        openFromHash();
    });
})(jQuery);

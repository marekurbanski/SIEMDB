/* diagTerm - konsola SSH/Telnet (xterm.js). Rozmawia z public/term.php; hasło wpisuje użytkownik w terminalu.
 *  - sysmonTermInline(btn): terminal w zakładce (karta urządzenia sieciowego). Sesja żyje, dopóki strona jest otwarta,
 *    więc można przeskakiwać między zakładkami.
 *  - sysmonTermOpen(btn): terminal w oknie (lista hostów). */
(function () {
    'use strict';

    var sessions = [];   // wszystkie otwarte sesje (do zamknięcia przy wyjściu z strony)
    var enc = new TextEncoder();

    function b64encode(text) {
        var bytes = enc.encode(text);
        var bin = '';
        for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin);
    }

    function b64decode(text) {
        var bin = atob(text);
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }

    function post(s, fields) {
        var body = new URLSearchParams();
        Object.keys(fields).forEach(function (k) { body.set(k, fields[k]); });
        body.set('csrf', s.csrf);
        return fetch('term.php', {
            method: 'POST',
            body: body,
            credentials: 'same-origin',
            headers: { 'X-CSRF-Token': s.csrf }
        }).then(function (r) {
            return r.json().catch(function () { return { ok: false, error: T('Nieczytelna odpowiedź ({code})', { code: r.status }) }; })
                .then(function (j) {
                    if (!r.ok || !j.ok) throw new Error(j.error || T('Błąd {code}', { code: r.status }));
                    return j;
                });
        });
    }

    function setStatus(s, text, cls) {
        if (!s.statusEl) return;
        s.statusEl.className = 'small ' + (cls || 'text-muted');
        s.statusEl.textContent = text;
    }

    function poll(s) {
        if (!s.polling || s.closed) return;
        post(s, { action: 'read', id: s.id, since: s.since }).then(function (j) {
            if (s.closed) return;
            if (j.data) s.term.write(b64decode(j.data));
            s.since = j.next;
            if (j.closed) {
                s.polling = false;
                setStatus(s, T('Sesja zakończona.'), 'text-warning');
                s.term.write('\r\n\x1b[33m[' + T('sesja zakończona') + ']\x1b[0m\r\n');
                s.onEnded && s.onEnded();
                return;
            }
            setTimeout(function () { poll(s); }, 0);
        }).catch(function (err) {
            if (s.closed) return;
            s.polling = false;
            setStatus(s, T('Błąd konsoli: {error}', { error: err.message }), 'text-danger');
        });
    }

    function via(s) {
        if (s.via) return ' ' + T('przez urządzenie {name}', { name: s.viaName || s.via }) + (s.agent ? ' (' + T('przez agenta {name}', { name: s.agent }) + ')' : '');
        return s.agent ? ' ' + T('przez agenta {name}', { name: s.agent }) : '';
    }

    function connect(s) {
        if (s.id || s.closed) return;
        var login = s.loginEl ? s.loginEl.value.trim() : '';
        if (s.proto === 'ssh' && login === '') {
            setStatus(s, T('Dla SSH podaj login.'), 'text-warning');
            return;
        }
        s.connectBtn && (s.connectBtn.disabled = true);
        setStatus(s, T('Łączenie z {host}…', { host: s.ip + ':' + s.port + via(s) }), 'text-muted');
        post(s, { action: 'open', ip: s.ip, proto: s.proto, port: s.port, login: login, agent: s.agent, via: s.via, element: s.element }).then(function (j) {
            if (s.closed) return;
            s.id = j.id;
            s.term = new Terminal({ cursorBlink: true, convertEol: true, fontSize: 13, cols: 110, rows: 30,
                theme: { background: '#000000', foreground: '#e6e6e6' } });
            s.term.open(s.screenEl);
            s.term.onData(function (data) {
                if (!s.id || s.closed) return;
                s.queue = (s.queue || Promise.resolve()).then(function () {
                    return post(s, { action: 'input', id: s.id, data: b64encode(data) });
                }).catch(function (err) { setStatus(s, T('Błąd wysyłania: {error}', { error: err.message }), 'text-danger'); });
            });
            s.term.focus();
            setStatus(s, T('Połączono z {host}.', { host: s.ip + ':' + s.port + ' (' + s.proto + ')' + via(s) }), 'text-success');
            s.polling = true;
            poll(s);
        }).catch(function (err) {
            if (s.closed) return;
            setStatus(s, err.message, 'text-danger');
            s.connectBtn && (s.connectBtn.disabled = false);
        });
    }

    // Zamyka sesję po stronie portalu i zwalnia terminal.
    function stop(s) {
        if (s.closed) return;
        s.closed = true;
        s.polling = false;
        sessions = sessions.filter(function (x) { return x !== s; });
        if (s.term) { s.term.dispose(); s.term = null; }
        if (s.id) {
            var body = new URLSearchParams({ action: 'close', id: s.id });
            body.set('csrf', s.csrf);
            fetch('term.php', { method: 'POST', body: body, credentials: 'same-origin', keepalive: true,
                headers: { 'X-CSRF-Token': s.csrf } });
        }
    }

    function newSession(btn) {
        var s = {
            proto: btn.getAttribute('data-term-proto'),
            ip: btn.getAttribute('data-term-ip'),
            port: parseInt(btn.getAttribute('data-term-port'), 10),
            agent: btn.getAttribute('data-term-agent') || '',
            via: btn.getAttribute('data-term-via') || '',
            viaName: btn.getAttribute('data-term-via-name') || '',
            element: btn.getAttribute('data-term-element') || '',
            csrf: btn.getAttribute('data-term-csrf'),
            since: 0, id: null, term: null, polling: false, closed: false, queue: null
        };
        sessions.push(s);
        return s;
    }

    /* ---------- zakładka: terminal w panelu pod przyciskami ---------- */

    function buildPanel(container) {
        var panel = document.createElement('div');
        panel.className = 'sysmon-term-panel mt-3';
        panel.innerHTML =
            '<div class="form-row align-items-end mb-2">' +
            '  <div class="col-md-3"><label class="small mb-0">' + TE('Login') + '</label>' +
            '    <input class="term-login form-control form-control-sm" autocomplete="off" placeholder="np. admin"></div>' +
            '  <div class="col-md-2"><button type="button" class="term-connect btn btn-sm btn-primary btn-block">' + TE('Połącz') + '</button></div>' +
            '  <div class="col-md-2"><button type="button" class="term-disconnect btn btn-sm btn-outline-secondary btn-block">' + TE('Rozłącz') + '</button></div>' +
            '  <div class="col-md-5"><span class="term-status small text-muted">' + TE('Podaj login i połącz. Hasło wpiszesz w terminalu (nie jest zapisywane).') + '</span></div>' +
            '</div>' +
            '<div class="term-screen" style="background:#000;padding:6px;border-radius:4px;min-height:420px"></div>';
        container.appendChild(panel);
        return panel;
    }

    window.sysmonTermInline = function (btn) {
        if (typeof Terminal === 'undefined') {
            alert(T('Nie załadowano xterm.js (public/assets/vendor/xterm).'));
            return;
        }
        var container = btn.closest('.sysmon-term-inline');
        var panel = container.querySelector('.sysmon-term-panel') || buildPanel(container);
        var key = btn.getAttribute('data-term-proto') + '|' + btn.getAttribute('data-term-port') + '|' + (btn.getAttribute('data-term-agent') || '') + '|' + (btn.getAttribute('data-term-via') || '');

        // Ta sama konsola już działa: tylko pokazujemy ją (sesja przeżyła zmianę zakładki).
        if (panel._sess && !panel._sess.closed && panel._key === key) {
            panel.style.display = '';
            if (panel._sess.term) panel._sess.term.focus();
            return;
        }
        // Inny protokół / port: zamykamy poprzednią sesję i zaczynamy nową.
        if (panel._sess) stop(panel._sess);
        panel.style.display = '';
        panel.querySelector('.term-screen').innerHTML = '';
        var s = newSession(btn);
        s.loginEl = panel.querySelector('.term-login');
        s.connectBtn = panel.querySelector('.term-connect');
        s.statusEl = panel.querySelector('.term-status');
        s.screenEl = panel.querySelector('.term-screen');
        s.loginEl.value = '';
        s.connectBtn.disabled = false;
        s.statusEl.textContent = T('Podaj login i połącz. Hasło wpiszesz w terminalu (nie jest zapisywane).');
        s.statusEl.className = 'term-status small text-muted';
        panel._sess = s;
        panel._key = key;
        panel.querySelector('.term-status').setAttribute('data-title', s.proto.toUpperCase() + ' ' + s.ip + ':' + s.port);
        s.connectBtn.onclick = function () { connect(s); };
        s.loginEl.onkeydown = function (e) { if (e.key === 'Enter') connect(s); };
        panel.querySelector('.term-disconnect').onclick = function () {
            stop(s);
            panel.style.display = 'none';
            panel._sess = null;
        };
        s.loginEl.focus();
    };

    /* ---------- okno: terminal w modalu (lista hostów) ---------- */

    function ensureModal() {
        if (document.getElementById('diagterm-modal')) return;
        var html = '' +
            '<div class="modal fade" id="diagterm-modal" tabindex="-1" role="dialog" aria-hidden="true">' +
            '  <div class="modal-dialog modal-xl" role="document">' +
            '    <div class="modal-content" style="background:#1e1e1e;color:#ddd">' +
            '      <div class="modal-header py-2" style="border-color:#333">' +
            '        <h5 class="modal-title"><i class="fas fa-terminal mr-1"></i>diagTerm · <span id="diagterm-title"></span></h5>' +
            '        <button type="button" class="close text-light" data-dismiss="modal" aria-label="' + TE('Zamknij') + '"><span aria-hidden="true">&times;</span></button>' +
            '      </div>' +
            '      <div class="modal-body py-2">' +
            '        <div class="form-row align-items-end mb-2">' +
            '          <div class="col-md-4"><label class="small mb-0">' + TE('Login') + '</label>' +
            '            <input id="diagterm-login" class="form-control form-control-sm" autocomplete="off" placeholder="np. root"></div>' +
            '          <div class="col-md-2"><button id="diagterm-connect" type="button" class="btn btn-sm btn-primary btn-block">' + TE('Połącz') + '</button></div>' +
            '          <div class="col-md-6"><div id="diagterm-status" class="small text-muted">' + TE('Podaj login i połącz. Hasło wpiszesz w terminalu (nie jest zapisywane).') + '</div></div>' +
            '        </div>' +
            '        <div id="diagterm-screen" style="background:#000;padding:6px;border-radius:4px;min-height:420px"></div>' +
            '      </div>' +
            '    </div>' +
            '  </div>' +
            '</div>';
        var wrap = document.createElement('div');
        wrap.innerHTML = html;
        document.body.appendChild(wrap.firstChild);
    }

    window.sysmonTermOpen = function (btn) {
        if (typeof Terminal === 'undefined') {
            alert(T('Nie załadowano xterm.js (public/assets/vendor/xterm).'));
            return;
        }
        ensureModal();
        var s = newSession(btn);
        s.loginEl = document.getElementById('diagterm-login');
        s.connectBtn = document.getElementById('diagterm-connect');
        s.statusEl = document.getElementById('diagterm-status');
        s.screenEl = document.getElementById('diagterm-screen');
        s.screenEl.innerHTML = '';
        s.loginEl.value = '';
        s.connectBtn.disabled = false;
        s.statusEl.textContent = T('Podaj login i połącz. Hasło wpiszesz w terminalu (nie jest zapisywane).');
        s.statusEl.className = 'small text-muted';
        document.getElementById('diagterm-title').textContent = s.proto.toUpperCase() + ' ' + s.ip + ':' + s.port + via(s);
        s.connectBtn.onclick = function () { connect(s); };
        s.loginEl.onkeydown = function (e) { if (e.key === 'Enter') connect(s); };
        var modal = $('#diagterm-modal');
        modal.off('hidden.bs.modal.diagterm').on('hidden.bs.modal.diagterm', function () { stop(s); });
        modal.modal('show');
        setTimeout(function () { s.loginEl.focus(); }, 300);
    };

    // Stała trasa do urządzenia (wprost albo przez wybranego agenta); po zapisie strona pokazuje właściwe przyciski.
    window.sysmonTermRoute = function (select) {
        var msg = select.parentNode.parentNode.querySelector('.js-term-route-msg');
        var s = { csrf: select.getAttribute('data-term-csrf') };
        post(s, { action: 'route', ip: select.getAttribute('data-term-ip'), element: select.getAttribute('data-term-element'), route: select.value })
            .then(function () { location.reload(); })
            .catch(function (e) { msg.textContent = e.message; msg.className = 'small js-term-route-msg text-danger'; });
    };

    // Zamknięcie strony: zwalniamy sesje po stronie portalu (keepalive).
    window.addEventListener('pagehide', function () {
        sessions.slice().forEach(stop);
    });
})();

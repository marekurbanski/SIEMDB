/* Tryb poprawiania tekstów: klik w tekst na stronie otwiera okienko z tłumaczeniem. */
(function () {
    'use strict';
    var data = window.SYSMON_I18N;
    if (!data) { return; }
    var ui = data.ui, box = null, hovered = null;
    var attrs = ['placeholder', 'title', 'data-original-title', 'aria-label'];

    function norm(text) { return String(text).replace(/<\/?[a-z]+>/g, '').replace(/[\s\u00a0]+/g, ' ').trim(); }
    function el(tag, cls, text) { var n = document.createElement(tag); if (cls) { n.className = cls; } if (text !== undefined) { n.textContent = text; } return n; }

    var index = [];
    data.list.forEach(function (item) {
        item.shown.forEach(function (shown) { var n = norm(shown); if (n) { index.push({ text: n, item: item }); } });
    });

    // Najpierw dokładne trafienia; gdy ich nie ma - teksty będące częścią klikniętego (np. „Pomoc: Sieć”).
    function find(texts) {
        var out = [], i;
        function add(item) { if (out.indexOf(item) < 0) { out.push(item); } }
        for (i = 0; i < texts.length; i++) {
            index.forEach(function (x) { if (x.text === texts[i]) { add(x.item); } });
        }
        if (!out.length) {
            for (i = 0; i < texts.length && !out.length; i++) {
                index.filter(function (x) { return x.text.length > 3 && texts[i].indexOf(x.text) >= 0; })
                    .sort(function (a, b) { return b.text.length - a.text.length; }).slice(0, 4).forEach(function (x) { add(x.item); });
            }
        }
        return out;
    }

    // Teksty pod kursorem: węzeł tekstu, element, w którym leży (z prostymi znacznikami), i podpowiedzi.
    function textsAt(target, x, y) {
        var out = [], node = null, i;
        function push(t) { t = norm(t || ''); if (t && t.length < 3000 && out.indexOf(t) < 0) { out.push(t); } }
        if (document.caretPositionFromPoint) { var p = document.caretPositionFromPoint(x, y); node = p && p.offsetNode; }
        else if (document.caretRangeFromPoint) { var r = document.caretRangeFromPoint(x, y); node = r && r.startContainer; }
        if (node && node.nodeType === 3 && target.contains(node)) { push(node.nodeValue); push(node.parentNode.textContent); }
        for (i = 0; i < target.childNodes.length; i++) { if (target.childNodes[i].nodeType === 3) { push(target.childNodes[i].nodeValue); } }
        if (target.tagName === 'SELECT' && target.selectedOptions[0]) { push(target.selectedOptions[0].textContent); }
        push(target.textContent);
        for (var n = target, up = 0; n && n.getAttribute && up < 3; n = n.parentNode, up++) {
            for (i = 0; i < attrs.length; i++) { push(n.getAttribute(attrs[i])); }
            if (up && /^(P|LI|TD|TH|LABEL|H[1-6]|BUTTON|A|SPAN|DIV)$/.test(n.tagName) && n.textContent.length < 600) { push(n.textContent); }
        }
        return out;
    }

    function close() { if (box) { box.remove(); box = null; } }

    function save(item, text, status, buttons) {
        buttons.forEach(function (b) { b.disabled = true; });
        status.textContent = '';
        fetch('index.php?page=translations', {
            method: 'POST', credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' },
            body: new URLSearchParams({ csrf: window.SYSMON.csrf, action: 'save', lang: data.lang, source: item.source, text: text })
        }).then(function (r) { return r.json(); }).then(function (r) {
            if (!r.ok) { throw new Error(r.error || ui.error); }
            location.reload();
        }).catch(function (e) {
            buttons.forEach(function (b) { b.disabled = false; });
            status.textContent = e.message || ui.error;
        });
    }

    function open(items, x, y) {
        close();
        box = el('div', 'i18n-box');
        box.setAttribute('role', 'dialog');
        box.setAttribute('aria-label', ui.title);
        box.appendChild(el('div', 'font-weight-bold mb-2', ui.title + ' – ' + data.name));
        if (!items.length) { box.appendChild(el('p', 'text-muted mb-2', ui.none)); }
        items.forEach(function (item) {
            var part = el('div', 'i18n-item'), area = el('textarea', 'form-control form-control-sm'), status = el('div', 'small text-danger mt-1'), row = el('div', 'mt-2');
            if (data.lang !== 'pl' || item.text !== item.source) { part.appendChild(el('div', 'small text-muted mb-1', ui.original + ': ' + item.source)); }
            if (data.lang !== 'pl' && item.text !== item.factory) { part.appendChild(el('div', 'small text-muted mb-1', ui.factory + ': ' + (item.factory || ui.missing))); }
            area.value = item.text;
            area.setAttribute('aria-label', item.source);
            var ok = el('button', 'btn btn-sm btn-primary mr-2', ui.save), back = el('button', 'btn btn-sm btn-default', ui.restore);
            ok.type = back.type = 'button';
            ok.addEventListener('click', function () { save(item, area.value, status, [ok, back]); });
            back.addEventListener('click', function () { save(item, '', status, [ok, back]); });
            area.addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { ok.click(); } });
            row.appendChild(ok);
            if (item.factory ? item.text !== item.factory : item.text !== item.source) { row.appendChild(back); }
            part.appendChild(area); part.appendChild(row); part.appendChild(status);
            box.appendChild(part);
        });
        if (items.length) { box.appendChild(el('div', 'small text-muted mt-2', ui.everyone)); }
        document.body.appendChild(box);
        var w = box.offsetWidth, h = box.offsetHeight;
        box.style.left = Math.max(8, Math.min(x, document.documentElement.clientWidth - w - 8)) + window.scrollX + 'px';
        box.style.top = Math.max(8, Math.min(y + 14, window.innerHeight - h - 8)) + window.scrollY + 'px';
        var first = box.querySelector('textarea');
        if (first) { first.focus(); first.select(); }
    }

    function own(target) { return !target.closest || target.closest('.i18n-box, .i18n-bar, .sysmon-lang-item'); }

    // Przechwytujemy klik, zanim zadziała link albo przycisk. Alt + klik = zwykłe działanie strony.
    ['mousedown', 'mouseup', 'click', 'submit'].forEach(function (type) {
        document.addEventListener(type, function (e) {
            if (e.altKey || own(e.target) || (type === 'submit')) { return; }
            if (type === 'click' && e.detail === 0) { return; }   // klawiatura i skrypty
            e.preventDefault();
            e.stopPropagation();
            if (type === 'click') { open(find(textsAt(e.target, e.clientX, e.clientY)), e.clientX, e.clientY); }
        }, true);
    });
    document.addEventListener('mouseover', function (e) {
        if (hovered) { hovered.classList.remove('i18n-hover'); hovered = null; }
        if (own(e.target) || e.target === document.body) { return; }
        var own1 = Array.prototype.filter.call(e.target.childNodes, function (n) { return n.nodeType === 3; }).map(function (n) { return norm(n.nodeValue); }).filter(Boolean);
        attrs.forEach(function (a) { var v = norm(e.target.getAttribute(a) || ''); if (v) { own1.push(v); } });
        if (own1.length && find(own1).length) { hovered = e.target; hovered.classList.add('i18n-hover'); }
    }, true);
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { close(); } });

    var bar = el('div', 'i18n-bar'), form = el('form'), end = el('button', 'btn btn-xs btn-warning text-nowrap', ui.end);
    form.method = 'post'; form.action = 'index.php?page=translations';
    [['csrf', window.SYSMON.csrf], ['action', 'mode'], ['back', data.back]].forEach(function (f) { var i = el('input'); i.type = 'hidden'; i.name = f[0]; i.value = f[1]; form.appendChild(i); });
    end.type = 'submit'; form.appendChild(end);
    bar.appendChild(el('span', '', ui.hint)); bar.appendChild(form);
    document.body.appendChild(bar);
})();

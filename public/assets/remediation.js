/*
 * Szkic planu naprawczego: tabela kroków i wykres Gantta (przeciąganie paska = zmiana startu, uchwyt na końcu = czas trwania).
 * Zależności ("po krokach") przesuwają kolejne kroki tak, żeby nie zaczynały się przed końcem poprzednich.
 * Konfiguracja w data-config (render_remediation_panel w app/lib/remediation.php). Bez zewnętrznych bibliotek.
 */
(function () {
    'use strict';

    var DAY = 86400000;
    var LABEL = 400; // szerokość opisów zadań na wykresie (px), jak .rem-gantt-label w app.css

    function parseDate(value) {
        var p = String(value || '').split('-');
        return p.length === 3 ? Date.UTC(+p[0], +p[1] - 1, +p[2]) : NaN;
    }
    function formatDate(ms) {
        return new Date(ms).toISOString().slice(0, 10);
    }
    function el(tag, attrs, text) {
        var node = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
        if (text !== undefined) { node.textContent = text; }
        return node;
    }

    function init(box) {
        var cfg = JSON.parse(box.getAttribute('data-config'));
        var t = cfg.i18n;
        var rows = clone(cfg.drafts[cfg.template] || []);
        var deadline = cfg.deadline ? parseDate(cfg.deadline) : null;
        var gantt = box.querySelector('.rem-gantt');
        var table = box.querySelector('.rem-table');
        var form = box.querySelector('.js-rem-accept');
        var aiState = box.querySelector('.js-rem-ai-state');
        var templateSelect = box.querySelector('.js-rem-template');
        function addAiOption() {
            if (!templateSelect.querySelector('option[value="__ai"]')) {
                var option = el('option', { value: '__ai' }, t.ai);
                templateSelect.insertBefore(option, templateSelect.firstChild);
            }
        }
        if (cfg.aiRows) {
            cfg.drafts.__ai = cfg.aiRows;
            addAiOption();
            if (cfg.template === '__ai') {
                templateSelect.value = '__ai';
                rows = clone(cfg.aiRows);
                aiState && (aiState.textContent = cfg.aiNotes || '');
            }
        }

        function clone(list) { return JSON.parse(JSON.stringify(list)); }
        function endOf(row) { return parseDate(row.start) + (Math.max(1, +row.days || 1) - 1) * DAY; }

        /* Zależności: krok nie zaczyna się przed końcem kroków, po których ma iść. */
        function cascade() {
            rows.forEach(function (row, index) {
                row.after = (row.after || []).map(Number).filter(function (n) { return n >= 1 && n <= index; });
                row.after.forEach(function (parent) {
                    var minStart = endOf(rows[parent - 1]) + DAY;
                    if (parseDate(row.start) < minStart) { row.start = formatDate(minStart); }
                });
            });
        }

        function renderTable() {
            var head = el('tr');
            ['#', t.title, t.person, t.start, t.days, t.after, ''].forEach(function (label) { head.appendChild(el('th', { 'class': 'small' }, label)); });
            table.tHead.innerHTML = '';
            table.tHead.appendChild(head);
            var body = table.tBodies[0];
            body.innerHTML = '';
            rows.forEach(function (row, index) {
                var tr = el('tr');
                var late = deadline !== null && endOf(row) > deadline;
                if (late) { tr.className = 'table-danger'; tr.title = t.late; }
                tr.appendChild(el('td', { 'class': 'small text-muted' }, String(index + 1)));
                var cell = el('td', { style: 'min-width:560px' });
                var title = el('input', { 'class': 'form-control form-control-sm', maxlength: '190', 'aria-label': t.title });
                title.value = row.title;
                title.addEventListener('input', function () { row.title = title.value; drawGantt(); });
                var desc = el('textarea', { 'class': 'form-control form-control-sm mt-1 text-muted', rows: '2', maxlength: '2000', 'aria-label': t.description });
                desc.value = row.description || '';
                desc.addEventListener('input', function () { row.description = desc.value; });
                cell.appendChild(title);
                cell.appendChild(desc);
                tr.appendChild(cell);
                var select = el('select', { 'class': 'form-control form-control-sm', 'aria-label': t.person });
                select.appendChild(el('option', { value: '' }, t.empty));
                Object.keys(cfg.people).forEach(function (key) {
                    var option = el('option', { value: key }, cfg.people[key]);
                    if (key === row.assignee) { option.selected = true; }
                    select.appendChild(option);
                });
                select.title = cfg.roles[row.role] || '';
                select.addEventListener('change', function () { row.assignee = select.value; });
                tr.appendChild(el('td', { style: 'min-width:170px' })).appendChild(select);
                var start = el('input', { type: 'date', 'class': 'form-control form-control-sm', 'aria-label': t.start });
                start.value = row.start;
                start.addEventListener('change', function () { if (start.value) { row.start = start.value; refresh(); } });
                tr.appendChild(el('td')).appendChild(start);
                var days = el('input', { type: 'number', min: '1', max: '365', 'class': 'form-control form-control-sm', style: 'width:5em', 'aria-label': t.days });
                days.value = row.days;
                days.addEventListener('change', function () { row.days = Math.max(1, Math.min(365, +days.value || 1)); refresh(); });
                tr.appendChild(el('td')).appendChild(days);
                var after = el('input', { 'class': 'form-control form-control-sm', style: 'width:6em', placeholder: '–', 'aria-label': t.after });
                after.value = (row.after || []).join(',');
                after.addEventListener('change', function () { row.after = after.value.split(/[^0-9]+/).filter(Boolean).map(Number); refresh(); });
                tr.appendChild(el('td')).appendChild(after);
                var remove = el('button', { type: 'button', 'class': 'btn btn-xs btn-outline-danger', title: t.remove, 'aria-label': t.remove });
                remove.innerHTML = '<i class="fas fa-times"></i>';
                remove.addEventListener('click', function () {
                    rows.splice(index, 1);
                    rows.forEach(function (r) {
                        r.after = (r.after || []).filter(function (n) { return n !== index + 1; }).map(function (n) { return n > index + 1 ? n - 1 : n; });
                    });
                    refresh();
                });
                tr.appendChild(el('td')).appendChild(remove);
                body.appendChild(tr);
            });
        }

        function drawGantt() {
            gantt.innerHTML = '';
            if (!rows.length) { return; }
            var min = Math.min.apply(null, rows.map(function (r) { return parseDate(r.start); }));
            var max = Math.max.apply(null, rows.map(endOf).concat(deadline !== null ? [deadline] : []));
            var span = Math.round((max - min) / DAY) + 2;
            var width = Math.max(gantt.clientWidth - LABEL, 300);
            var dayWidth = Math.max(8, Math.min(40, width / span));
            var inner = el('div', { 'class': 'rem-gantt-inner', style: 'width:' + (LABEL + span * dayWidth) + 'px' });
            var scale = el('div', { 'class': 'rem-gantt-scale', style: 'margin-left:' + LABEL + 'px' });
            for (var d = 0; d < span; d += Math.max(1, Math.round(60 / dayWidth))) {
                scale.appendChild(el('span', { style: 'left:' + (d * dayWidth) + 'px' }, formatDate(min + d * DAY).slice(5)));
            }
            inner.appendChild(scale);
            rows.forEach(function (row, index) {
                var line = el('div', { 'class': 'rem-gantt-row' });
                line.appendChild(el('div', { 'class': 'rem-gantt-label text-truncate small', title: row.title }, (index + 1) + '. ' + row.title));
                var track = el('div', { 'class': 'rem-gantt-track' });
                var left = Math.round((parseDate(row.start) - min) / DAY) * dayWidth;
                var late = deadline !== null && endOf(row) > deadline;
                var bar = el('div', { 'class': 'rem-gantt-bar' + (late ? ' late' : ''), style: 'left:' + left + 'px;width:' + (Math.max(1, +row.days) * dayWidth - 2) + 'px', title: row.start + ' · ' + row.days + ' ' + t.days + (late ? ' · ' + t.late : '') });
                // Uchwyt zmiany długości tylko na szerszych paskach – na wąskim zasłaniałby cały pasek (długość zmienia się wtedy w tabeli).
                var handle = el('span', { 'class': 'rem-gantt-handle' });
                if (+row.days * dayWidth >= 24) { bar.appendChild(handle); }
                drag(bar, handle, row, dayWidth);
                track.appendChild(bar);
                line.appendChild(track);
                inner.appendChild(line);
            });
            if (deadline !== null) {
                inner.appendChild(el('div', { 'class': 'rem-gantt-deadline', style: 'left:' + (LABEL + Math.round((deadline - min) / DAY + 1) * dayWidth) + 'px', title: t.deadline + ' ' + cfg.deadline }));
            }
            gantt.appendChild(inner);
        }

        /* Przeciąganie: pasek przesuwa start, uchwyt zmienia liczbę dni (krok = 1 dzień). */
        function drag(bar, handle, row, dayWidth) {
            bar.addEventListener('pointerdown', function (event) {
                var resize = event.target === handle;
                var x0 = event.clientX;
                var start0 = parseDate(row.start);
                var days0 = +row.days;
                bar.setPointerCapture(event.pointerId);
                function move(e) {
                    var delta = Math.round((e.clientX - x0) / dayWidth);
                    if (resize) {
                        row.days = Math.max(1, days0 + delta);
                        bar.style.width = (row.days * dayWidth - 2) + 'px';
                    } else {
                        row.start = formatDate(start0 + delta * DAY);
                        bar.style.transform = 'translateX(' + (delta * dayWidth) + 'px)';
                    }
                }
                function up() {
                    bar.removeEventListener('pointermove', move);
                    bar.removeEventListener('pointerup', up);
                    refresh();
                }
                bar.addEventListener('pointermove', move);
                bar.addEventListener('pointerup', up);
                event.preventDefault();
            });
        }

        function refresh() {
            cascade();
            renderTable();
            drawGantt();
        }

        templateSelect.addEventListener('change', function () {
            cfg.template = this.value;
            rows = clone(cfg.drafts[cfg.template] || []);
            form.elements.template.value = cfg.template === '__ai' ? '' : cfg.template;
            form.elements.ai_used.value = cfg.template === '__ai' ? '1' : '0';
            aiState && (aiState.textContent = cfg.template === '__ai' ? (cfg.aiNotes || '') : '');
            refresh();
        });
        box.querySelector('.js-rem-add').addEventListener('click', function () {
            var last = rows.length ? endOf(rows[rows.length - 1]) + DAY : Date.now();
            rows.push({ title: '', description: '', days: 1, after: rows.length ? [rows.length] : [], role: 'none', assignee: '', start: formatDate(last) });
            refresh();
        });
        form.addEventListener('submit', function (event) {
            var data = rows.filter(function (r) { return String(r.title).trim() !== ''; });
            if (!data.length) { event.preventDefault(); return; }
            form.elements.rows.value = JSON.stringify(rows);
        });

        /* AI: zlecenie w tle i odpytywanie co 3 s; gotowa propozycja zastępuje szkic (szablon zostaje do wyboru). */
        var aiButton = box.querySelector('.js-rem-ai');
        function useAi(result) {
            cfg.drafts.__ai = result.rows;
            cfg.aiNotes = result.notes || '';
            addAiOption();
            templateSelect.value = '__ai';
            form.elements.template.value = '';
            rows = clone(result.rows);
            form.elements.ai_used.value = '1';
            aiState.textContent = result.notes || '';
            refresh();
        }
        function poll() {
            fetch('index.php?page=remediation&action=ai_status&kind=' + encodeURIComponent(cfg.kind) + '&ref=' + encodeURIComponent(cfg.ref), { credentials: 'same-origin', cache: 'no-store' })
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.status === 'done' && data.rows) {
                        aiButton.disabled = false;
                        useAi(data);
                    } else if (data.status === 'error') {
                        aiButton.disabled = false;
                        aiState.textContent = data.error;
                    } else {
                        setTimeout(poll, 3000);
                    }
                })
                .catch(function () { setTimeout(poll, 5000); });
        }
        if (aiButton) {
            aiButton.addEventListener('click', function () {
                aiButton.disabled = true;
                aiState.innerHTML = '<i class="fas fa-spinner fa-spin"></i>';
                var body = new FormData();
                body.append('csrf', form.elements.csrf.value);
                body.append('action', 'ai');
                body.append('kind', cfg.kind);
                body.append('ref', cfg.ref);
                fetch('index.php?page=remediation', { method: 'POST', body: body, credentials: 'same-origin' })
                    .then(function (r) { return r.json(); })
                    .then(function (data) {
                        if (data.error) { aiButton.disabled = false; aiState.textContent = data.error; return; }
                        setTimeout(poll, 3000);
                    })
                    .catch(function () { aiButton.disabled = false; });
            });
            if (cfg.aiStatus === 'queued' || cfg.aiStatus === 'running') {
                aiButton.disabled = true;
                aiState.innerHTML = '<i class="fas fa-spinner fa-spin"></i>';
                poll();
            } else if (cfg.aiStatus === 'error') {
                aiState.textContent = cfg.aiError;
            }
        }

        refresh();
        // Wykres liczy szerokość z kontenera: po pokazaniu ukrytej zakładki rysujemy jeszcze raz.
        if (window.jQuery) {
            window.jQuery(document).on('shown.bs.tab', function () { drawGantt(); });
        }
        window.addEventListener('resize', drawGantt);
    }

    document.querySelectorAll('.remediation[data-config]').forEach(init);
})();

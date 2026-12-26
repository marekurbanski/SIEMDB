// Automatyzacja: edytor przepływów na Drawflow (app/pages/automation.php, katalog bloków z app/lib/flow_nodes.php).
// Strzałki: znacznik SVG na końcu każdej linii (kierunek wyjście → wejście), kolor według wyjścia (tak / nie / powtórz).
(function () {
    'use strict';
    var root = document.getElementById('flow-editor');
    var cfgEl = document.getElementById('fe-config');
    if (!root || !cfgEl) {
        return;
    }
    var C = JSON.parse(cfgEl.textContent);
    var T = C.t;
    var canvas = document.getElementById('fe-canvas');
    var panel = document.getElementById('fe-panel');
    var palette = document.getElementById('fe-palette');
    var statusEl = document.getElementById('fe-status');
    var nameEl = document.getElementById('fe-name');
    var enabledEl = document.getElementById('fe-enabled');
    var runsEl = document.getElementById('fe-runs');
    var runLink = document.getElementById('fe-run-link');
    var runCancel = document.getElementById('fe-run-cancel');
    // Rozwinięty/zwinięty wynik kroku przetrwa odświeżanie co 1,5 s (klucz: uruchomienie + blok).
    var outOpen = {};
    document.addEventListener('toggle', function (e) {
        var key = e.target.getAttribute && e.target.getAttribute('data-out');
        if (key) {
            outOpen[key] = e.target.open;
        }
    }, true);
    var flowId = C.flow ? C.flow.id : null;
    var dirty = false;
    var selected = null;
    var runData = null;
    var pollTimer = null;

    if (typeof Drawflow === 'undefined') {
        canvas.innerHTML = '<div class="alert alert-warning m-3">Drawflow: cdn.jsdelivr.net</div>';
        return;
    }
    // Drawflow zaczyna przesuwanie schematu tylko, gdy PIERWSZA klasa klikniętego tła to parent-drawflow albo drawflow.
    // Wewnętrzne .drawflow kurczy się przy pomniejszeniu, więc większość tła to sam kontener - musi mieć parent-drawflow na początku.
    canvas.className = 'parent-drawflow ' + canvas.className.replace(/\bparent-drawflow\b/g, '').trim();
    var editor = new Drawflow(canvas);
    // Kursor: otwarta dłoń nad tłem, zamknięta podczas przesuwania.
    canvas.addEventListener('mousedown', function (e) {
        var first = e.target.classList ? e.target.classList[0] : '';
        if (e.button === 0 && (first === 'parent-drawflow' || first === 'drawflow')) {
            canvas.classList.add('fe-panning');
        }
    });
    window.addEventListener('mouseup', function () { canvas.classList.remove('fe-panning'); });
    window.addEventListener('blur', function () { canvas.classList.remove('fe-panning'); });
    editor.reroute = false;
    editor.curvature = 0.45;
    editor.zoom_min = 0.3;
    editor.zoom_max = 1.6;
    // Układ z góry na dół: wejście u góry bloku, wyjścia na dole. Linia wychodzi w dół i wchodzi od góry;
    // strzałka wracająca w górę (np. do pętli) obchodzi bloki z prawej strony.
    editor.createCurvature = function (sx, sy, ex, ey) {
        var dy = ey - sy;
        if (dy < 30) {
            var off = Math.max(140, Math.abs(ex - sx) / 2 + 140);
            return ' M ' + sx + ' ' + sy + ' C ' + (sx + off) + ' ' + (sy + 90) + ' ' + (ex + off) + ' ' + (ey - 90) + ' ' + ex + ' ' + ey;
        }
        var h = Math.max(30, dy * 0.5);
        return ' M ' + sx + ' ' + sy + ' C ' + sx + ' ' + (sy + h) + ' ' + ex + ' ' + (ey - h) + ' ' + ex + ' ' + ey;
    };
    editor.start();

    function esc(s) {
        return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }
    function setStatus(text, cls) {
        statusEl.textContent = text || '';
        statusEl.className = 'fe-status small ml-2 ' + (cls || '');
    }
    function markDirty() {
        dirty = true;
        setStatus(T.unsaved, 'text-warning');
    }
    function def(type) {
        return C.catalog[type] || null;
    }
    function optionsFor(field) {
        if (field.options) {
            return field.options;
        }
        return C.options[field.opts] || [];
    }
    function defaults(type) {
        var d = def(type);
        var data = { _label: '' };
        d.fields.forEach(function (f) {
            data[f.name] = f['default'] !== undefined ? JSON.parse(JSON.stringify(f['default'])) : '';
        });
        return data;
    }
    function nonEmptyLines(text) {
        return String(text || '').split(/\r?\n/).map(function (s) { return s.trim(); }).filter(function (s) { return s !== ''; }).slice(0, 10);
    }
    // Wyjścia bloku: [{label, color}].
    function outputsOf(type, data) {
        var d = def(type);
        if (d.dynamic) {
            var list = nonEmptyLines(data[d.dynamic]).map(function (s) { return { label: s.length > 22 ? s.slice(0, 21) + '…' : s }; });
            list.push({ label: d.dynamic_extra || '' });
            return list;
        }
        return d.outputs;
    }
    function optionLabel(field, value) {
        var opts = optionsFor(field);
        for (var i = 0; i < opts.length; i++) {
            if (String(opts[i][0]) === String(value)) {
                return opts[i][1];
            }
        }
        return value;
    }
    function fieldVisible(field, data) {
        if (!field.show) {
            return true;
        }
        return Object.keys(field.show).every(function (k) {
            var v = data[k];
            return field.show[k].some(function (want) { return want === v || String(want) === String(v); });
        });
    }
    // Krótki opis ustawień pod nazwą bloku.
    function summary(type, data) {
        var d = def(type);
        var parts = [];
        (d.sum || []).forEach(function (name) {
            var f = d.fields.filter(function (x) { return x.name === name; })[0];
            if (!f || !fieldVisible(f, data)) {
                return;
            }
            var v = data[name];
            if (v === '' || v == null || (Array.isArray(v) && !v.length)) {
                return;
            }
            if (f.type === 'select') {
                v = optionLabel(f, v);
            } else if (f.type === 'multiselect') {
                v = v.map(function (x) { return optionLabel(f, x); }).join(', ');
            } else if (f.type === 'conditions') {
                v = v.map(function (r) { return r.left + ' ' + (C.operators[r.op] || r.op) + ' ' + r.right; }).join('; ');
            } else if (f.type === 'pairs') {
                v = v.map(function (r) { return r.name; }).join(', ');
            } else if (f.type === 'textarea') {
                v = nonEmptyLines(v).join(' · ');
            }
            if (v === '-' || v === '') {
                return;
            }
            parts.push(String(v));
        });
        var s = parts.join(' · ');
        return s.length > 70 ? s.slice(0, 69) + '…' : s;
    }
    function nodeHtml(id, type, data) {
        var d = def(type);
        var label = data._label || d.label;
        return '<div class="fe-node-inner fe-cat-' + d.cat + '">' +
            '<div class="fe-node-head"><i class="fas ' + esc(d.icon) + '"></i><span class="fe-node-title">' + esc(label) + '</span><span class="fe-node-id">#' + id + '</span></div>' +
            '<div class="fe-node-sum">' + esc(summary(type, data)) + '</div>' +
            '<div class="fe-node-run"></div></div>';
    }
    function refreshNode(id) {
        var node = editor.getNodeFromId(id);
        var el = document.querySelector('#node-' + id + ' .drawflow_content_node');
        if (el) {
            el.innerHTML = nodeHtml(id, node.name, node.data);
        }
        labelOutputs(id);
        applyRun();
    }
    // Etykiety przy kropkach wyjść i kolory linii.
    function labelOutputs(id) {
        var node = editor.getNodeFromId(id);
        var outs = outputsOf(node.name, node.data);
        var el = document.getElementById('node-' + id);
        if (!el) {
            return;
        }
        el.style.width = outs.length > 3 ? (outs.length * 78) + 'px' : '';
        outs.forEach(function (o, i) {
            var dot = el.querySelector('.outputs .output_' + (i + 1));
            if (dot) {
                dot.setAttribute('data-label', o.label || '');
                dot.setAttribute('title', o.label || '');
            }
        });
        colorConnections(id);
    }
    function colorConnections(id) {
        var node = editor.getNodeFromId(id);
        var outs = outputsOf(node.name, node.data);
        document.querySelectorAll('.connection.node_out_node-' + id).forEach(function (svg) {
            svg.classList.remove('fe-yes', 'fe-no', 'fe-loop');
            var m = /output_(\d+)/.exec(svg.getAttribute('class'));
            var o = m ? outs[parseInt(m[1], 10) - 1] : null;
            if (o && o.color) {
                svg.classList.add('fe-' + o.color);
            }
        });
    }
    // Liczba wyjść po zmianie przypadków / kategorii.
    function syncOutputs(id) {
        var node = editor.getNodeFromId(id);
        var want = outputsOf(node.name, node.data).length;
        var have = Object.keys(node.outputs).length;
        while (have < want) {
            editor.addNodeOutput(id);
            have++;
        }
        while (have > want) {
            editor.removeNodeOutput(id, 'output_' + have);
            have--;
        }
        labelOutputs(id);
    }
    function hasTrigger() {
        var data = editor.export().drawflow.Home.data;
        return Object.keys(data).some(function (k) { return def(data[k].name) && def(data[k].name).cat === 'trigger'; });
    }
    function addNode(type, x, y) {
        var d = def(type);
        if (!d) {
            return null;
        }
        if (d.cat === 'trigger' && hasTrigger()) {
            setStatus(T.oneTrigger, 'text-danger');
            return null;
        }
        var data = defaults(type);
        var id = editor.addNode(type, d.inputs, outputsOf(type, data).length, x, y, 'fe-' + type.replace('.', '-'), data, '');
        refreshNode(id);
        markDirty();
        updateEmpty();
        return id;
    }

    /* ---------- Paleta ---------- */
    function buildPalette() {
        var html = '<input type="search" class="form-control form-control-sm mb-2" id="fe-search" placeholder="' + esc(T.search) + '">';
        Object.keys(C.categories).forEach(function (cat) {
            html += '<div class="fe-pal-cat" data-cat="' + cat + '"><div class="fe-pal-title">' + esc(C.categories[cat]) + '</div>';
            Object.keys(C.catalog).forEach(function (type) {
                var d = C.catalog[type];
                if (d.cat !== cat) {
                    return;
                }
                html += '<div class="fe-pal-item fe-cat-' + cat + '" draggable="true" data-type="' + esc(type) + '" title="' + esc(d.help) + '" tabindex="0">' +
                    '<i class="fas ' + esc(d.icon) + '"></i><span>' + esc(d.label) + '</span></div>';
            });
            html += '</div>';
        });
        palette.innerHTML = html;
        palette.querySelectorAll('.fe-pal-item').forEach(function (item) {
            item.addEventListener('dragstart', function (ev) {
                ev.dataTransfer.setData('text/plain', item.getAttribute('data-type'));
            });
            item.addEventListener('click', function () { addAfter(item.getAttribute('data-type')); });
            item.addEventListener('keydown', function (ev) {
                if (ev.key === 'Enter') {
                    addAfter(item.getAttribute('data-type'));
                }
            });
        });
        document.getElementById('fe-search').addEventListener('input', function () {
            var q = this.value.toLowerCase();
            palette.querySelectorAll('.fe-pal-item').forEach(function (item) {
                item.style.display = !q || item.textContent.toLowerCase().indexOf(q) >= 0 || (item.getAttribute('title') || '').toLowerCase().indexOf(q) >= 0 ? '' : 'none';
            });
        });
    }
    // Kliknięcie w palecie: blok staje za zaznaczonym (albo ostatnio dodanym) i dostaje od niego strzałkę.
    var lastAdded = null;
    function addAfter(type) {
        var data = editor.export().drawflow.Home.data;
        var anchor = selected != null && data[selected] ? data[selected] : (lastAdded != null && data[lastAdded] ? data[lastAdded] : null);
        var x, y;
        if (anchor) {
            var anchorEl = document.getElementById('node-' + anchor.id);
            x = anchor.pos_x;
            y = anchor.pos_y + (anchorEl ? anchorEl.offsetHeight : 70) + 70;
            var taken = function () {
                return Object.keys(data).some(function (k) { return Math.abs(data[k].pos_x - x) < 240 && Math.abs(data[k].pos_y - y) < 90; });
            };
            for (var i = 0; i < 12 && taken(); i++) {
                x += 270;
            }
        } else {
            var rect = canvas.getBoundingClientRect();
            var pos = toCanvas(rect.left + 60, rect.top + rect.height / 3);
            x = pos.x;
            y = pos.y;
        }
        var id = addNode(type, x, y);
        if (id == null) {
            return;
        }
        if (anchor && def(type).inputs > 0 && Object.keys(anchor.outputs || {}).length) {
            editor.addConnection(anchor.id, id, 'output_1', 'input_1');
        }
        lastAdded = id;
        var el = document.getElementById('node-' + id);
        var view = canvas.getBoundingClientRect();
        var r = el ? el.getBoundingClientRect() : null;
        if (r && (r.right + 40 > view.right || r.bottom > view.bottom || r.left < view.left || r.top < view.top)) {
            fit();
        }
    }
    function toCanvas(clientX, clientY) {
        var pc = editor.precanvas;
        var rect = pc.getBoundingClientRect();
        return { x: (clientX - rect.left) / editor.zoom, y: (clientY - rect.top) / editor.zoom };
    }
    canvas.addEventListener('dragover', function (ev) { ev.preventDefault(); });
    canvas.addEventListener('drop', function (ev) {
        ev.preventDefault();
        var type = ev.dataTransfer.getData('text/plain');
        if (type) {
            var pos = toCanvas(ev.clientX, ev.clientY);
            lastAdded = addNode(type, pos.x - 20, pos.y - 20);
        }
    });

    /* ---------- Panel ustawień ---------- */
    // Podpowiedzi danych: wyzwalacz, poprzednie kroki, zmienne, pętla.
    function suggestions(currentId) {
        var list = [];
        var data = editor.export().drawflow.Home.data;
        var trig = null;
        Object.keys(data).forEach(function (k) {
            var d = def(data[k].name);
            if (d && d.cat === 'trigger') {
                trig = data[k];
            }
        });
        list.push(['{{ prev }}', T.prevStep]);
        if (trig) {
            list.push(['{{ trigger }}', T.triggerData]);
            (def(trig.name).out || []).forEach(function (f) { list.push(['{{ trigger.' + f + ' }}', '']); });
        }
        Object.keys(data).forEach(function (k) {
            var n = data[k];
            var d = def(n.name);
            if (!d || d.cat === 'trigger' || String(n.id) === String(currentId)) {
                return;
            }
            var label = (n.data._label || d.label) + ' #' + n.id;
            list.push(['{{ steps.' + n.id + ' }}', label]);
            (d.out || []).forEach(function (f) { list.push(['{{ steps.' + n.id + '.' + f + ' }}', label]); });
        });
        list.push(['{{ vars.n }}', T.variables], ['{{ loop.item }}', T.loopItem], ['{{ loop.index }}', T.loopIndex], ['{{ item }}', T.item], ['{{ now }}', T.now], ['{{ today }}', T.today]);
        return list;
    }
    function insertAt(input, text) {
        var s = input.selectionStart != null ? input.selectionStart : input.value.length;
        var e = input.selectionEnd != null ? input.selectionEnd : input.value.length;
        input.value = input.value.slice(0, s) + text + input.value.slice(e);
        input.focus();
        input.selectionStart = input.selectionEnd = s + text.length;
        input.dispatchEvent(new Event('input', { bubbles: true }));
    }
    function varButton(id) {
        var items = suggestions(id).map(function (s) {
            return '<a class="dropdown-item fe-var" href="#" data-v="' + esc(s[0]) + '"><code>' + esc(s[0]) + '</code>' + (s[1] ? ' <span class="text-muted small">' + esc(s[1]) + '</span>' : '') + '</a>';
        }).join('');
        return '<div class="dropdown fe-var-wrap"><button type="button" class="btn btn-xs btn-outline-secondary dropdown-toggle" data-toggle="dropdown" title="' + esc(T.insertVar) + '">{{ }}</button>' +
            '<div class="dropdown-menu dropdown-menu-right fe-var-menu">' + items + '</div></div>';
    }
    function fieldHtml(f, value, id) {
        var name = esc(f.name);
        var help = f.help ? '<small class="form-text text-muted">' + esc(f.help) + '</small>' : '';
        var tplBtn = f.tpl ? varButton(id) : '';
        var label = '<label class="fe-label">' + esc(f.label) + tplBtn + '</label>';
        var html = '';
        switch (f.type) {
            case 'checkbox':
                return '<div class="form-group fe-field" data-field="' + name + '"><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="fe-f-' + name + '" data-k="' + name + '"' + (value ? ' checked' : '') + '>' +
                    '<label class="custom-control-label" for="fe-f-' + name + '">' + esc(f.label) + '</label></div>' + help + '</div>';
            case 'select':
                html = '<select class="custom-select custom-select-sm" data-k="' + name + '">' + optionsFor(f).map(function (o) {
                    return '<option value="' + esc(o[0]) + '"' + (String(o[0]) === String(value) ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
                }).join('') + '</select>';
                break;
            case 'multiselect':
                var vals = (value || []).map(String);
                html = '<div class="fe-multi" data-k="' + name + '">' + optionsFor(f).filter(function (o) { return o[0] !== ''; }).map(function (o, i) {
                    var cid = 'fe-m-' + name + '-' + i;
                    return '<div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="' + cid + '" value="' + esc(o[0]) + '"' + (vals.indexOf(String(o[0])) >= 0 ? ' checked' : '') + '>' +
                        '<label class="custom-control-label" for="' + cid + '">' + esc(o[1]) + '</label></div>';
                }).join('') + '</div>';
                break;
            case 'number':
                html = '<input type="number" class="form-control form-control-sm" data-k="' + name + '" value="' + esc(value) + '">';
                break;
            case 'textarea':
            case 'code':
                html = '<textarea class="form-control form-control-sm' + (f.type === 'code' ? ' text-monospace' : '') + '" rows="' + (f.type === 'code' ? 5 : 4) + '" data-k="' + name + '">' + esc(value) + '</textarea>';
                break;
            case 'conditions':
                html = '<div class="fe-rows" data-k="' + name + '" data-kind="conditions">' + (value || []).map(function (r) { return condRow(r, id); }).join('') + '</div>' +
                    '<button type="button" class="btn btn-xs btn-outline-primary fe-add-row" data-k="' + name + '"><i class="fas fa-plus mr-1"></i>' + esc(T.addRow) + '</button>';
                break;
            case 'pairs':
            case 'vars':
                html = '<div class="fe-rows" data-k="' + name + '" data-kind="' + f.type + '">' + (value || []).map(function (r) { return pairRow(r, f.type, id); }).join('') + '</div>' +
                    '<button type="button" class="btn btn-xs btn-outline-primary fe-add-row" data-k="' + name + '"><i class="fas fa-plus mr-1"></i>' + esc(T.addRow) + '</button>';
                break;
            default:
                html = '<input type="text" class="form-control form-control-sm' + (f.tpl ? ' text-monospace' : '') + '" data-k="' + name + '" value="' + esc(value) + '">';
        }
        return '<div class="form-group fe-field" data-field="' + name + '">' + label + html + help + '</div>';
    }
    function condRow(r, id) {
        return '<div class="fe-row fe-cond">' +
            '<input type="text" class="form-control form-control-sm text-monospace" data-r="left" value="' + esc(r.left || '') + '" placeholder="{{ prev.pole }}">' +
            '<select class="custom-select custom-select-sm" data-r="op">' + Object.keys(C.operators).map(function (k) {
                return '<option value="' + k + '"' + (k === r.op ? ' selected' : '') + '>' + esc(C.operators[k]) + '</option>';
            }).join('') + '</select>' +
            '<input type="text" class="form-control form-control-sm text-monospace" data-r="right" value="' + esc(r.right || '') + '">' +
            '<button type="button" class="btn btn-xs btn-link text-danger fe-del-row" title="' + esc(T.remove) + '"><i class="fas fa-times"></i></button></div>';
    }
    function pairRow(r, kind) {
        var rule = '';
        if (kind === 'vars') {
            rule = '<select class="custom-select custom-select-sm" data-r="rule">' + Object.keys(C.varRules).map(function (k) {
                return '<option value="' + k + '"' + (k === (r.rule || 'word') ? ' selected' : '') + '>' + esc(C.varRules[k]) + '</option>';
            }).join('') + '</select>';
        }
        return '<div class="fe-row fe-pair' + (kind === 'vars' ? ' fe-pair3' : '') + '">' +
            '<input type="text" class="form-control form-control-sm" data-r="name" value="' + esc(r.name || '') + '" placeholder="' + esc(T.name_) + '">' + rule +
            '<input type="text" class="form-control form-control-sm text-monospace" data-r="value" value="' + esc(r.value || '') + '" placeholder="' + esc(T.value_) + '">' +
            '<button type="button" class="btn btn-xs btn-link text-danger fe-del-row" title="' + esc(T.remove) + '"><i class="fas fa-times"></i></button></div>';
    }
    function readRows(box) {
        var kind = box.getAttribute('data-kind');
        return Array.prototype.map.call(box.querySelectorAll('.fe-row'), function (row) {
            var r = {};
            row.querySelectorAll('[data-r]').forEach(function (el) { r[el.getAttribute('data-r')] = el.value; });
            return r;
        }).filter(function (r) { return kind === 'conditions' ? true : (r.name || '').trim() !== ''; });
    }
    function showPanel(id) {
        selected = id;
        if (id == null) {
            panel.innerHTML = '<div class="fe-panel-empty text-muted small">' + esc(T.noSelection) + '</div>' + runSummaryHtml();
            return;
        }
        var node = editor.getNodeFromId(id);
        var d = def(node.name);
        var html = '<div class="fe-panel-head fe-cat-' + d.cat + '"><i class="fas ' + esc(d.icon) + ' mr-1"></i><strong>' + esc(d.label) + '</strong> <span class="text-muted">#' + id + '</span></div>' +
            '<div id="fe-step-run">' + stepRunHtml(id) + '</div>' +
            '<p class="small text-muted mb-2">' + esc(d.help) + '</p>' +
            '<div class="form-group fe-field"><label class="fe-label">' + esc(T.label) + '</label><input type="text" class="form-control form-control-sm" data-k="_label" value="' + esc(node.data._label || '') + '" placeholder="' + esc(d.label) + '"></div>';
        d.fields.forEach(function (f) {
            html += fieldHtml(f, node.data[f.name] !== undefined ? node.data[f.name] : f['default'], id);
        });
        if (node.name === 'trigger.api') {
            html += '<div class="form-group"><label class="fe-label">' + esc(T.apiHint) + '</label><input type="text" class="form-control form-control-sm text-monospace" readonly value="' + esc(C.apiUrl.replace('{id}', flowId || '{id}')) + '"></div>';
        }
        panel.innerHTML = html;
        applyVisibility(node);
    }
    function applyVisibility(node) {
        def(node.name).fields.forEach(function (f) {
            var el = panel.querySelector('.fe-field[data-field="' + f.name + '"]');
            if (el) {
                el.style.display = fieldVisible(f, node.data) ? '' : 'none';
            }
        });
    }
    function panelChanged(target) {
        if (selected == null) {
            return;
        }
        var node = editor.getNodeFromId(selected);
        var data = JSON.parse(JSON.stringify(node.data));
        var box = target.closest('.fe-rows');
        var multi = target.closest('.fe-multi');
        if (box) {
            data[box.getAttribute('data-k')] = readRows(box);
        } else if (multi) {
            data[multi.getAttribute('data-k')] = Array.prototype.map.call(multi.querySelectorAll('input:checked'), function (i) { return i.value; });
        } else if (target.getAttribute('data-k')) {
            var k = target.getAttribute('data-k');
            var f = def(node.name).fields.filter(function (x) { return x.name === k; })[0];
            data[k] = target.type === 'checkbox' ? target.checked : (f && f.type === 'number' ? (target.value === '' ? '' : Number(target.value)) : target.value);
        } else {
            return;
        }
        editor.updateNodeDataFromId(selected, data);
        node = editor.getNodeFromId(selected);
        if (def(node.name).dynamic) {
            syncOutputs(selected);
        }
        refreshNode(selected);
        applyVisibility(node);
        markDirty();
    }
    panel.addEventListener('input', function (ev) { panelChanged(ev.target); });
    panel.addEventListener('change', function (ev) { panelChanged(ev.target); });
    panel.addEventListener('click', function (ev) {
        var v = ev.target.closest('.fe-var');
        if (v) {
            ev.preventDefault();
            var group = v.closest('.fe-field');
            var input = group.querySelector('input[type=text], textarea');
            if (input) {
                insertAt(input, v.getAttribute('data-v'));
            }
            return;
        }
        var add = ev.target.closest('.fe-add-row');
        if (add) {
            var box = panel.querySelector('.fe-rows[data-k="' + add.getAttribute('data-k') + '"]');
            var kind = box.getAttribute('data-kind');
            box.insertAdjacentHTML('beforeend', kind === 'conditions' ? condRow({ left: '', op: 'eq', right: '' }, selected) : pairRow({}, kind, selected));
            panelChanged(box.lastElementChild.querySelector('[data-r]'));
            return;
        }
        var del = ev.target.closest('.fe-del-row');
        if (del) {
            var rows = del.closest('.fe-rows');
            del.closest('.fe-row').remove();
            var node = editor.getNodeFromId(selected);
            var data = JSON.parse(JSON.stringify(node.data));
            data[rows.getAttribute('data-k')] = readRows(rows);
            editor.updateNodeDataFromId(selected, data);
            refreshNode(selected);
            markDirty();
        }
    });

    /* ---------- Zdarzenia edytora ---------- */
    editor.on('nodeSelected', function (id) { showPanel(id); });
    editor.on('nodeUnselected', function () { showPanel(null); });
    editor.on('nodeRemoved', function () { showPanel(null); markDirty(); updateEmpty(); });
    editor.on('nodeMoved', markDirty);
    editor.on('connectionCreated', function (c) {
        // Wejście bloku przyjmuje wiele strzałek; wyjście może prowadzić do wielu bloków (wykonywane po kolei).
        colorConnections(c.output_id);
        markDirty();
    });
    editor.on('connectionRemoved', markDirty);
    editor.on('zoom', function (z) { document.getElementById('fe-zoom-reset').textContent = Math.round(z * 100) + '%'; });
    document.getElementById('fe-zoom-in').addEventListener('click', function () { editor.zoom_in(); });
    document.getElementById('fe-zoom-out').addEventListener('click', function () { editor.zoom_out(); });
    document.getElementById('fe-zoom-reset').addEventListener('click', function () { editor.zoom_reset(); });
    document.getElementById('fe-zoom-fit').addEventListener('click', function () { fit(); });
    // Cały schemat w oknie (Drawflow skaluje względem środka płótna).
    function fit() {
        var data = editor.export().drawflow.Home.data;
        var keys = Object.keys(data);
        if (!keys.length) {
            return;
        }
        var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        keys.forEach(function (k) {
            var el = document.getElementById('node-' + k);
            var w = el ? el.offsetWidth : 230, h = el ? el.offsetHeight : 80;
            minX = Math.min(minX, data[k].pos_x); minY = Math.min(minY, data[k].pos_y);
            maxX = Math.max(maxX, data[k].pos_x + w + 60); maxY = Math.max(maxY, data[k].pos_y + h);
        });
        var W = canvas.clientWidth, H = canvas.clientHeight, bw = maxX - minX, bh = maxY - minY;
        var z = Math.max(editor.zoom_min, Math.min(1, (W - 40) / bw, (H - 40) / bh));
        editor.zoom = z;
        editor.zoom_last_value = z;
        editor.canvas_x = (W - bw * z) / 2 - W / 2 - (minX - W / 2) * z;
        editor.canvas_y = (H - bh * z) / 2 - H / 2 - (minY - H / 2) * z;
        editor.precanvas.style.transform = 'translate(' + editor.canvas_x + 'px, ' + editor.canvas_y + 'px) scale(' + z + ')';
        document.getElementById('fe-zoom-reset').textContent = Math.round(z * 100) + '%';
    }
    nameEl.addEventListener('input', markDirty);
    enabledEl.addEventListener('change', markDirty);
    window.addEventListener('beforeunload', function (ev) {
        if (dirty) {
            ev.preventDefault();
            ev.returnValue = '';
        }
    });
    function updateEmpty() {
        var empty = document.getElementById('fe-empty');
        var has = Object.keys(editor.export().drawflow.Home.data).length > 0;
        empty.style.display = has ? 'none' : '';
        empty.textContent = T.empty;
    }

    /* ---------- Zapis i test ---------- */
    function graphForSave() {
        var g = editor.export();
        Object.keys(g.drawflow.Home.data).forEach(function (k) { g.drawflow.Home.data[k].html = ''; });
        return g;
    }
    var pendingPrompt = '';
    function post(action, extra) {
        var body = new URLSearchParams();
        body.set('ajax', '1');
        body.set('csrf', C.csrf);
        body.set('action', action);
        if (flowId) {
            body.set('id', flowId);
        }
        body.set('name', nameEl.value);
        body.set('enabled', enabledEl.checked ? '1' : '');
        body.set('graph', JSON.stringify(graphForSave()));
        if (pendingPrompt && (action === 'save' || action === 'test')) {
            body.set('ai_prompt', pendingPrompt);
        }
        Object.keys(extra || {}).forEach(function (k) { body.set(k, extra[k]); });
        return fetch('index.php?page=automation', { method: 'POST', body: body, credentials: 'same-origin' }).then(function (r) { return r.json(); });
    }
    function afterSave(res) {
        if (res.error) {
            setStatus(res.error, 'text-danger');
            return false;
        }
        dirty = false;
        if (!flowId && res.id) {
            flowId = res.id;
            history.replaceState(null, '', 'index.php?page=automation&view=editor&id=' + res.id);
        }
        setStatus(res.message || T.saved, 'text-success');
        return true;
    }
    document.getElementById('fe-save').addEventListener('click', function () {
        post('save').then(afterSave).catch(function (e) { setStatus(String(e), 'text-danger'); });
    });
    document.getElementById('fe-test').addEventListener('click', function () {
        var sample = '{}';
        var data = editor.export().drawflow.Home.data;
        Object.keys(data).forEach(function (k) {
            if (data[k].data && typeof data[k].data.sample === 'string' && def(data[k].name).cat === 'trigger') {
                sample = data[k].data.sample;
            }
        });
        post('test', { sample: sample }).then(function (res) {
            if (afterSave(res) && res.run_id) {
                C.runs.unshift({ id: res.run_id, status: 'queued', label: new Date().toTimeString().slice(0, 5) + ' · ' + T.testLabel });
                fillRuns(res.run_id);
                loadRun(res.run_id);
            }
        }).catch(function (e) { setStatus(String(e), 'text-danger'); });
    });

    /* ---------- Podgląd uruchomienia na schemacie ---------- */
    function fillRuns(sel) {
        runsEl.innerHTML = '<option value="">' + esc(T.noRun) + '</option>' + C.runs.map(function (r) {
            return '<option value="' + r.id + '"' + (String(r.id) === String(sel) ? ' selected' : '') + '>#' + r.id + ' · ' + esc((T.statusLabels[r.status] || r.status)) + ' · ' + esc(r.label) + '</option>';
        }).join('');
    }
    if (runCancel) {
        runCancel.addEventListener('click', function () {
            var id = this.getAttribute('data-run');
            if (!id || !confirm(T.cancelAsk.replace('{id}', id))) {
                return;
            }
            post('cancel_run', { run: id }).then(function (res) {
                if (res.error) {
                    setStatus(res.error, 'text-danger');
                }
                loadRun(id);
            });
        });
    }
    runsEl.addEventListener('change', function () {
        if (this.value) {
            loadRun(this.value);
        } else {
            runData = null;
            runLink.classList.add('d-none');
            applyRun();
            refreshRunViews();
        }
    });
    function loadRun(id) {
        clearTimeout(pollTimer);
        runLink.href = 'index.php?page=automation&view=run&id=' + id;
        runLink.classList.remove('d-none');
        fetch('index.php?page=automation&run_state=' + encodeURIComponent(id), { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (res) {
            if (res.error && !res.status) {
                setStatus(res.error, 'text-danger');
                return;
            }
            runData = res;
            applyRun();
            refreshRunViews();
            var live = ['queued', 'running', 'waiting'].indexOf(res.status) >= 0;
            if (runCancel) {
                runCancel.classList.toggle('d-none', !live);
                runCancel.setAttribute('data-run', id);
            }
            C.runs.forEach(function (r) {
                if (String(r.id) === String(id) && r.status !== res.status) {
                    r.status = res.status;
                    fillRuns(id);
                }
            });
            if (live) {
                setStatus(T.running + ' (' + (T.statusLabels[res.status] || res.status) + ')', 'text-info');
                pollTimer = setTimeout(function () { loadRun(id); }, 1500);
            } else {
                setStatus(T.runDone + ': ' + (T.statusLabels[res.status] || res.status) + (res.error ? ' - ' + res.error : ''), res.status === 'ok' ? 'text-success' : 'text-danger');
                C.runs.forEach(function (r) { if (String(r.id) === String(id)) { r.status = res.status; } });
                fillRuns(id);
            }
        });
    }
    function lastStep(nodeId) {
        if (!runData) {
            return null;
        }
        var found = null;
        runData.steps.forEach(function (s) { if (String(s.node_id) === String(nodeId)) { found = s; } });
        return found;
    }
    function applyRun() {
        document.querySelectorAll('#fe-canvas .drawflow-node').forEach(function (el) {
            el.classList.remove('fe-run-ok', 'fe-run-error', 'fe-run-waiting', 'fe-run-running', 'fe-run-skip');
            var badge = el.querySelector('.fe-node-run');
            if (badge) {
                badge.textContent = '';
            }
            if (!runData) {
                return;
            }
            var id = el.id.replace('node-', '');
            var s = lastStep(id);
            if (!s) {
                el.classList.add('fe-run-skip');
                return;
            }
            el.classList.add('fe-run-' + s.status);
            if (badge) {
                var count = runData.steps.filter(function (x) { return String(x.node_id) === String(id); }).length;
                badge.textContent = (T.statusLabels[s.status] || s.status) + (count > 1 ? ' ×' + count : '') + (s.ms != null ? ' · ' + (s.ms / 1000).toFixed(1) + ' s' : '');
            }
        });
        // Strzałki przebytej drogi: zielona - krok za nią wykonany, płynąca niebieska - krok trwa albo czeka, czerwona - krok z błędem.
        document.querySelectorAll('#fe-canvas .connection').forEach(function (svg) { svg.classList.remove('fe-walked', 'fe-flow-done', 'fe-flow-live', 'fe-flow-error'); });
        if (runData && runData.path) {
            runData.path.forEach(function (p) {
                var svg = document.querySelector('.connection.node_out_node-' + p[0] + '.node_in_node-' + p[2] + '.output_' + p[1]);
                if (!svg) {
                    return;
                }
                var target = lastStep(p[2]);
                var st = target ? target.status : '';
                svg.classList.remove('fe-flow-done', 'fe-flow-live', 'fe-flow-error');
                svg.classList.add(st === 'error' ? 'fe-flow-error' : (st === 'running' || st === 'waiting' || !target ? 'fe-flow-live' : 'fe-flow-done'));
            });
        }
    }
    function runSummaryHtml() {
        if (!runData) {
            return '';
        }
        return '<div class="fe-run-box mt-3"><div class="fe-label">' + esc(T.details) + ' #' + runData.id + '</div>' +
            (runData.error ? '<div class="text-danger small mb-1">' + esc(runData.error) + '</div>' : '') +
            '<pre class="fe-pre small">' + esc(runData.trigger) + '</pre></div>';
    }
    var STATUS_BADGE = { ok: 'success', error: 'danger', running: 'warning', waiting: 'warning', queued: 'secondary', cancelled: 'secondary' };
    function badge(status) {
        return '<span class="badge badge-' + (STATUS_BADGE[status] || 'secondary') + '">' + esc(T.statusLabels[status] || status) + '</span>';
    }
    function hms(dt) {
        return dt ? String(dt).slice(11, 19) : '';
    }
    // Czas kroku: zakończony - zmierzony, trwający - od startu do teraz (zegar serwera i przeglądarki mogą się różnić o sekundy).
    function duration(s) {
        // Krok, który czekał (zgoda, wynik RCE), ma w ms tylko ostatnie wznowienie - liczymy od startu do końca.
        if (s.started_at && s.finished_at) {
            var total = Math.round((new Date(String(s.finished_at).replace(' ', 'T')) - new Date(String(s.started_at).replace(' ', 'T'))) / 1000);
            if (total >= 2) {
                return total >= 60 ? Math.floor(total / 60) + ' min ' + (total % 60) + ' s' : total + ' s';
            }
        }
        if (s.ms != null) {
            return (s.ms / 1000).toFixed(1) + ' s';
        }
        if (!s.started_at) {
            return '';
        }
        var sec = Math.max(0, Math.round((Date.now() - new Date(String(s.started_at).replace(' ', 'T')).getTime()) / 1000));
        return sec >= 60 ? Math.floor(sec / 60) + ' min ' + (sec % 60) + ' s' : sec + ' s';
    }
    function waitHtml(s) {
        var html = '';
        if (s.approval) {
            html += '<div class="fe-wait small"><i class="fas fa-user-check mr-1"></i>' + esc(T.waitApproval.replace('{id}', s.approval.id)) +
                '<div class="text-muted">' + esc(s.approval.summary) + '</div>' +
                '<div class="text-muted">' + esc(T.expires.replace('{time}', s.approval.expires_at)) + '</div>';
            if (s.approval.can_decide) {
                html += '<div class="mt-1"><button type="button" class="btn btn-success btn-xs mr-1 js-decide" data-approval="' + s.approval.id + '" data-decision="approve"><i class="fas fa-check mr-1"></i>' + esc(T.approve) + '</button>' +
                    '<button type="button" class="btn btn-outline-danger btn-xs js-decide" data-approval="' + s.approval.id + '" data-decision="reject"><i class="fas fa-times mr-1"></i>' + esc(T.reject) + '</button></div>';
            } else {
                html += '<a href="index.php?page=automation&view=approvals">' + esc(T.toApprovals) + '</a>';
            }
            html += '</div>';
        } else if (s.until) {
            html += '<div class="fe-wait small"><i class="fas fa-hourglass-half mr-1"></i>' + esc(T.waitRce.replace('{time}', s.until)) + '</div>';
        }
        return html;
    }
    function stepRunHtml(id) {
        if (!runData) {
            return '';
        }
        var s = lastStep(id);
        var count = runData.steps.filter(function (x) { return String(x.node_id) === String(id); }).length;
        if (!s) {
            return '<div class="fe-step-status mb-2"><div class="fe-label">' + esc(T.stepStatus) + ' · #' + runData.id + '</div><span class="text-muted small">' + esc(T.notReached) + '</span></div>';
        }
        return '<div class="fe-step-status mb-2 fe-st-' + esc(s.status) + '"><div class="fe-label">' + esc(T.stepStatus) + ' · #' + runData.id + '</div>' +
            '<div class="small">' + badge(s.status) + (count > 1 ? ' <span class="text-muted">×' + count + '</span>' : '') +
            ' <span class="text-muted ml-1">' + esc(T.started) + ' ' + esc(hms(s.started_at)) + (s.finished_at ? ' · ' + esc(T.finished) + ' ' + esc(hms(s.finished_at)) : '') + ' · ' + esc(duration(s)) + '</span></div>' +
            waitHtml(s) +
            (s.error ? '<div class="text-danger small mt-1">' + esc(T.error) + ': ' + esc(s.error) + '</div>' : '') +
            (s.output && !s.approval ? '<details class="mt-1" data-out="' + runData.id + '-' + esc(id) + '"' + ((outOpen[runData.id + '-' + id] !== undefined ? outOpen[runData.id + '-' + id] : s.status !== 'error') ? ' open' : '') + '><summary class="small text-muted">' + esc(T.output) + '</summary><pre class="fe-pre small">' + esc(s.output) + '</pre></details>' : '') + '</div>';
    }
    // Log uruchomienia pod schematem: kroki po kolei; kliknięcie wiersza pokazuje blok w panelu.
    function logHtml() {
        if (!runData) {
            return '<div class="text-muted small p-2">' + esc(T.noRun) + '</div>';
        }
        var rows = runData.steps.map(function (s) {
            var info = s.error || (s.approval ? T.waitApproval.replace('{id}', s.approval.id) : (s.until ? T.waitRce.replace('{time}', s.until) : ''));
            if (!info && s.output) {
                info = String(s.output).replace(/\s+/g, ' ').slice(0, 160);
            }
            return '<tr class="js-log-row fe-log-' + esc(s.status) + '" data-node="' + esc(s.node_id) + '"><td class="text-muted">' + esc(hms(s.started_at)) + '</td><td>' + esc(s.node_label) + ' <span class="text-muted">#' + esc(s.node_id) + '</span></td>' +
                '<td>' + badge(s.status) + '</td><td class="text-muted text-nowrap">' + esc(duration(s)) + '</td><td class="fe-log-info">' + esc(info) + '</td></tr>';
        }).join('');
        return '<table class="table table-sm table-hover mb-0"><tbody>' + rows + '</tbody></table>' +
            (runData.error ? '<div class="text-danger small px-2 py-1">' + esc(runData.error) + '</div>' : '');
    }
    var logEl = document.getElementById('fe-log-body');
    var logHead = document.getElementById('fe-log-head');
    function refreshRunViews() {
        var box = document.getElementById('fe-step-run');
        if (selected != null && box) {
            var html = stepRunHtml(selected);
            if (box.innerHTML !== html && box.getAttribute('data-html') !== html) {
                box.innerHTML = html;
                box.setAttribute('data-html', html);
            }
        } else if (selected == null) {
            showPanel(null);
        }
        if (logEl) {
            logHead.innerHTML = esc(T.log) + (runData ? ' #' + runData.id + ' · ' + esc(runData.label) + ' ' + badge(runData.status) +
                ' <span class="text-muted font-weight-normal">' + esc(hms(runData.created_at)) + (runData.finished_at ? ' – ' + esc(hms(runData.finished_at)) : '') + '</span>' : '');
            logEl.innerHTML = logHtml();
        }
    }
    document.addEventListener('click', function (e) {
        var row = e.target.closest('.js-log-row');
        if (row) {
            showPanel(row.getAttribute('data-node'));
            document.querySelectorAll('#fe-canvas .drawflow-node.selected').forEach(function (n) { n.classList.remove('selected'); });
            var n = document.getElementById('node-' + row.getAttribute('data-node'));
            if (n) {
                n.classList.add('selected');
            }
            return;
        }
        var btn = e.target.closest('.js-decide');
        if (btn) {
            btn.disabled = true;
            post('decide', { approval: btn.getAttribute('data-approval'), decision: btn.getAttribute('data-decision') }).then(function (res) {
                if (res.error) {
                    setStatus(res.error, 'text-danger');
                }
                if (runData) {
                    loadRun(runData.id);
                }
            });
        }
    });

    /* ---------- Układanie schematu z góry na dół ---------- */
    // Poziom bloku = najdłuższa droga od wyzwalacza (strzałki wracające do pętli pomijane), na poziomie kolejność według
    // rodzica i numeru wyjścia (np. „tak” po lewej, „nie” po prawej).
    function layoutPositions() {
        var data = editor.export().drawflow.Home.data;
        var ids = Object.keys(data);
        var out = {};
        var indeg = {};
        ids.forEach(function (k) { out[k] = []; indeg[k] = 0; });
        ids.forEach(function (k) {
            Object.keys(data[k].outputs || {}).sort(function (a, b) { return parseInt(a.split('_')[1], 10) - parseInt(b.split('_')[1], 10); }).forEach(function (port) {
                (data[k].outputs[port].connections || []).forEach(function (c) {
                    if (data[c.node]) {
                        out[k].push({ to: String(c.node), port: parseInt(port.split('_')[1], 10) });
                    }
                });
            });
        });
        // Strzałki wsteczne: DFS od bloków bez wejść (najpierw wyzwalacz).
        var back = {};
        var state = {};
        function dfs(k) {
            state[k] = 1;
            out[k].forEach(function (e) {
                if (state[e.to] === 1) {
                    back[k + '>' + e.to] = true;
                } else if (!state[e.to]) {
                    dfs(e.to);
                }
            });
            state[k] = 2;
        }
        ids.forEach(function (k) { out[k].forEach(function (e) { indeg[e.to]++; }); });
        var roots = ids.filter(function (k) { return def(data[k].name) && def(data[k].name).cat === 'trigger'; })
            .concat(ids.filter(function (k) { return indeg[k] === 0; }));
        roots.concat(ids).forEach(function (k) { if (!state[k]) { dfs(k); } });
        var level = {};
        var order = {};
        ids.forEach(function (k) { level[k] = 0; });
        for (var pass = 0; pass < ids.length; pass++) {
            var changed = false;
            ids.forEach(function (k) {
                out[k].forEach(function (e) {
                    if (!back[k + '>' + e.to] && level[e.to] < level[k] + 1) {
                        level[e.to] = level[k] + 1;
                        changed = true;
                    }
                });
            });
            if (!changed) {
                break;
            }
        }
        var rows = {};
        ids.forEach(function (k) { (rows[level[k]] = rows[level[k]] || []).push(k); });
        var pos = {};
        var maxW = 0;
        Object.keys(rows).sort(function (a, b) { return a - b; }).forEach(function (lv) {
            rows[lv].forEach(function (k) {
                // Klucz: pozycja rodzica (pierwszego) + numer wyjścia.
                var key = 0;
                ids.forEach(function (p) {
                    out[p].forEach(function (e) {
                        if (e.to === k && !back[p + '>' + k] && pos[p] && key === 0) {
                            key = pos[p].x * 10 + e.port;
                        }
                    });
                });
                order[k] = key;
            });
            rows[lv].sort(function (a, b) { return order[a] - order[b] || a - b; });
            rows[lv].forEach(function (k, i) {
                pos[k] = { x: i, y: parseInt(lv, 10) };
            });
            maxW = Math.max(maxW, rows[lv].length);
        });
        var result = {};
        Object.keys(rows).forEach(function (lv) {
            var n = rows[lv].length;
            rows[lv].forEach(function (k, i) {
                result[k] = { x: 80 + ((maxW - n) / 2 + i) * 290, y: 40 + parseInt(lv, 10) * 150 };
            });
        });
        return result;
    }
    function autoLayout() {
        var p = layoutPositions();
        Object.keys(p).forEach(function (k) {
            var node = editor.drawflow.drawflow.Home.data[k];
            var el = document.getElementById('node-' + k);
            if (!node || !el) {
                return;
            }
            node.pos_x = p[k].x;
            node.pos_y = p[k].y;
            el.style.left = p[k].x + 'px';
            el.style.top = p[k].y + 'px';
            editor.updateConnectionNodes('node-' + k);
        });
        fit();
    }
    // Schemat zapisany poziomo (przed układem z góry na dół): większość strzałek nie idzie w dół.
    function looksHorizontal() {
        var data = editor.export().drawflow.Home.data;
        var down = 0;
        var other = 0;
        Object.keys(data).forEach(function (k) {
            Object.keys(data[k].outputs || {}).forEach(function (port) {
                (data[k].outputs[port].connections || []).forEach(function (c) {
                    var t = data[c.node];
                    if (t) {
                        if (t.pos_y - data[k].pos_y > 50) { down++; } else { other++; }
                    }
                });
            });
        });
        return other > down;
    }
    document.getElementById('fe-layout').addEventListener('click', function () {
        autoLayout();
        markDirty();
    });

    /* ---------- Start ---------- */
    buildPalette();
    // Wczytanie schematu na płótno (zapisany albo szkic od agenta AI). forceLayout: układ od wyzwalacza w dół.
    function loadGraph(graph, forceLayout) {
        var g = graph && graph.drawflow ? graph : { drawflow: { Home: { data: {} } } };
        if (Array.isArray(g.drawflow.Home.data)) {
            g.drawflow.Home.data = {};
        }
        Object.keys(g.drawflow.Home.data).forEach(function (k) {
            var n = g.drawflow.Home.data[k];
            if (def(n.name)) {
                n.html = nodeHtml(n.id, n.name, n.data);
            }
        });
        editor.import(g);
        Object.keys(g.drawflow.Home.data).forEach(function (k) { labelOutputs(g.drawflow.Home.data[k].id); });
        setTimeout(function () {
            if (forceLayout || looksHorizontal()) {
                autoLayout();
            } else {
                fit();
            }
        }, 50);
    }

    /* ---------- Agent AI: szkic schematu z opisu ---------- */
    var agentGo = document.getElementById('fe-agent-go');
    if (agentGo) {
        var agentPrompt = document.getElementById('fe-agent-prompt');
        var agentStatus = document.getElementById('fe-agent-status');
        agentGo.addEventListener('click', function () {
            if (agentPrompt.value.trim() === '') {
                agentPrompt.focus();
                return;
            }
            var nodes = editor.export().drawflow.Home.data;
            if (Object.keys(nodes).length && !window.confirm(T.agentReplace)) {
                return;
            }
            agentGo.disabled = true;
            agentStatus.className = 'small mt-2 text-muted';
            agentStatus.innerHTML = '<i class="fas fa-spinner fa-spin mr-1"></i>' + esc(T.agentBusy);
            var usedPrompt = agentPrompt.value;
            post('ai_build', { prompt: usedPrompt }).then(function (res) {
                agentGo.disabled = false;
                if (res.error) {
                    agentStatus.className = 'small mt-2 text-danger';
                    agentStatus.textContent = res.error;
                    return;
                }
                pendingPrompt = usedPrompt;
                editor.clear();
                loadGraph(res.graph, true);
                if (!flowId || nameEl.value === T.newName || nameEl.value.trim() === '') {
                    nameEl.value = res.name;
                }
                updateEmpty();
                showPanel(null);
                markDirty();
                var html = '<div class="text-success"><i class="fas fa-check mr-1"></i>' + esc(T.agentDone) + '</div>';
                if (res.notes && res.notes.length) {
                    html += '<div class="mt-1"><strong>' + esc(T.agentNotes) + ':</strong><ul class="fe-agent-notes">' +
                        res.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>';
                }
                if (res.cost_usd) {
                    html += '<div class="text-muted">' + esc(T.agentCost.replace('{cost}', res.cost_usd)) + '</div>';
                }
                agentStatus.className = 'small mt-2';
                agentStatus.innerHTML = html;
            }).catch(function (e) {
                agentGo.disabled = false;
                agentStatus.className = 'small mt-2 text-danger';
                agentStatus.textContent = String(e);
            });
        });
    }

    // Ostatni opis dla agenta: w polu opisu, z datą - do poprawienia i ponownego zbudowania.
    var agentLast = document.getElementById('fe-agent-last');
    if (C.flow && C.flow.ai_prompt && document.getElementById('fe-agent-prompt')) {
        document.getElementById('fe-agent-prompt').value = C.flow.ai_prompt;
        if (agentLast) {
            agentLast.textContent = T.agentLast.replace('{time}', C.flow.ai_prompt_at);
        }
    }

    if (C.flow) {
        nameEl.value = C.flow.name;
        enabledEl.checked = !!C.flow.enabled;
        loadGraph(C.flow.graph, false);
    } else {
        nameEl.value = T.newName;
    }
    // Bez wskazanego uruchomienia edytor pokazuje ostatnie - status bloków i log są widoczne od razu.
    if (!C.openRun && C.runs.length) {
        C.openRun = C.runs[0].id;
    }
    fillRuns(C.openRun || '');
    updateEmpty();
    showPanel(null);
    if (C.openRun) {
        loadRun(C.openRun);
    }
    dirty = false;
    setStatus('');
})();

// Mapa warstwowa: kolumny = serwerownie, wiersze = rodzaje elementów, warstwy włączane przełącznikami.
(function () {
    'use strict';

    var holder = document.getElementById('topology-data');
    var container = document.getElementById('topo-canvas');
    if (!holder || !container) {
        return;
    }
    if (typeof vis === 'undefined') {
        container.textContent = T('Nie udało się załadować biblioteki mapy (vis-network). Sprawdź dostęp do cdn.jsdelivr.net.');
        return;
    }

    var data = JSON.parse(holder.textContent);
    var INK = '#212529', MUTED = '#6c757d', DIM = '#d5d8dc', DIM_TEXT = '#b5bac0';
    var CELL_W = 128, CELL_H = 88, COL_PAD = 30, ROW_PAD = 22, HEADER_H = 56, LABEL_W = 150;
    var FONT_FACE = '"Font Awesome 5 Free"';

    var nodeById = {};
    data.nodes.forEach(function (n) { nodeById[n.id] = n; });
    var pathById = {};
    data.paths.forEach(function (p) { pathById[p.id] = p; });
    var adjacency = {};
    data.edges.forEach(function (e) {
        (adjacency[e.from] = adjacency[e.from] || []).push(e);
        (adjacency[e.to] = adjacency[e.to] || []).push(e);
    });

    var state = { layers: {}, company: '', dc: '', project: '', zone: '', group: 'dc', path: '', selected: null, hovered: null };
    var bands = { cols: [], rows: [], left: 0, top: 0, width: 0, height: 0 };
    var visibleNodes = {};
    var visibleEdges = {};

    var ZONE_COLORS = { secondary: '#6c757d', primary: '#007bff', info: '#17a2b8', success: '#28a745', warning: '#ffc107', danger: '#dc3545', dark: '#343a40' };

    var EDGE_STYLE = {
        contains: { color: '#c3c2b7', width: 1 },
        virt: { color: '#898781', width: 1.3 },
        cable: { color: '#343a40', width: 2.6 },
        l2: { color: '#52514e', width: 1.4, dashes: [2, 4] },
        addr: { color: '#1baf7a', width: 1 },
        vlan: { color: '#c98500', width: 1, dashes: [4, 4] },
        'vlan-net': { color: '#c98500', width: 1.4, dashes: [4, 4] },
        sys: { color: '#d55181', width: 1.3 },
        'app-vm': { color: '#d55181', width: 1 },
        path: { color: '#0b0b0b', width: 3, dashes: [9, 5], arrows: 'to' }
    };

    function shortLabel(text) {
        text = String(text || '');
        return text.length > 19 ? text.slice(0, 18) + '…' : text;
    }

    /* ---------- Widoczność: warstwy + filtry ---------- */

    function columnOf(n) { return state.group === 'zone' ? n.zone : (n.dc || 0); }

    function passesDirect(n) {
        if (state.company && String(n.company) !== state.company) { return false; }
        if (state.dc && String(n.dc) !== state.dc) { return false; }
        if (state.project && n.projects.indexOf(parseInt(state.project, 10)) === -1) { return false; }
        if (state.zone && n.zones.indexOf(parseInt(state.zone, 10)) === -1) { return false; }
        return true;
    }

    // Elementy wspólne (bez firmy / serwerowni, np. VLAN w kilku lokalizacjach) zostają, gdy łączą się z pasującym.
    function passesByNeighbour(n, base) {
        if (state.zone && n.zones.length) { return false; }
        if (state.project) {
            // w filtrze projektu pokazujemy też bezpośrednie otoczenie elementów projektu
        } else {
            if (state.company && n.company !== null && String(n.company) !== state.company) { return false; }
            if (state.dc && n.dc !== null && n.dc !== 0 && String(n.dc) !== state.dc) { return false; }
        }
        var edges = adjacency[n.id] || [];
        for (var i = 0; i < edges.length; i++) {
            var other = edges[i].from === n.id ? edges[i].to : edges[i].from;
            if (base[other]) { return true; }
        }
        return false;
    }

    function computeVisibility() {
        var filtering = state.company || state.dc || state.project || state.zone;
        var base = {};
        var allowed = {};
        data.nodes.forEach(function (n) {
            if (!filtering || passesDirect(n)) { base[n.id] = true; allowed[n.id] = true; }
        });
        if (filtering) {
            data.nodes.forEach(function (n) {
                if (!base[n.id] && passesByNeighbour(n, base)) { allowed[n.id] = true; }
            });
        }
        var forced = {};
        if (state.path && pathById[state.path]) {
            pathById[state.path].nodes.forEach(function (id) { forced[id] = true; });
        }
        visibleNodes = {};
        data.nodes.forEach(function (n) {
            if (forced[n.id] || (allowed[n.id] && state.layers[n.layer])) { visibleNodes[n.id] = true; }
        });
        visibleEdges = {};
        data.edges.forEach(function (e) {
            if (!visibleNodes[e.from] || !visibleNodes[e.to]) { return; }
            var on = state.layers[e.layer];
            if (e.kind === 'path') { on = state.layers.paths || (state.path && e.path === state.path); }
            if (on) { visibleEdges[e.id] = true; }
        });
    }

    /* ---------- Układ: siatka kolumn (lokalizacje) i wierszy (rodzaje) ---------- */

    function computeLayout() {
        var cells = {};
        var rowsUsed = {};
        var colsUsed = {};
        data.nodes.forEach(function (n) {
            if (!visibleNodes[n.id]) { return; }
            var col = columnOf(n);
            var key = col + '|' + n.row;
            (cells[key] = cells[key] || []).push(n);
            rowsUsed[n.row] = true;
            colsUsed[col] = true;
        });
        var rowList = Object.keys(rowsUsed).map(Number).sort(function (a, b) { return a - b; });
        var colList = (state.group === 'zone' ? data.zoneColumns : data.columns).filter(function (c) { return colsUsed[c.id]; });

        var perLine = {};
        colList.forEach(function (c) {
            var max = 1;
            rowList.forEach(function (r) { max = Math.max(max, (cells[c.id + '|' + r] || []).length); });
            perLine[c.id] = Math.min(max, c.id <= 0 ? 4 : 3);
        });
        var rowLines = {};
        rowList.forEach(function (r) {
            var lines = 1;
            colList.forEach(function (c) { lines = Math.max(lines, Math.ceil((cells[c.id + '|' + r] || []).length / perLine[c.id])); });
            rowLines[r] = lines;
        });

        var kindByRow = {};
        Object.keys(data.kinds).forEach(function (k) { kindByRow[data.kinds[k].row] = data.kinds[k]; });

        var positions = {};
        bands = { cols: [], rows: [], left: 0, top: 0, width: 0, height: 0 };
        var x = 0;
        colList.forEach(function (c, index) {
            var width = perLine[c.id] * CELL_W + COL_PAD;
            bands.cols.push({ x: x, w: width, label: c.label, sub: c.sub, color: ZONE_COLORS[c.color], alt: index % 2 === 1 });
            var y = 0;
            rowList.forEach(function (r) {
                var height = rowLines[r] * CELL_H + ROW_PAD;
                var list = cells[c.id + '|' + r] || [];
                list.forEach(function (n, i) {
                    var line = Math.floor(i / perLine[c.id]);
                    var inLine = Math.min(perLine[c.id], list.length - line * perLine[c.id]);
                    var offset = (width - inLine * CELL_W) / 2;
                    positions[n.id] = { x: x + offset + (i % perLine[c.id] + 0.5) * CELL_W, y: y + ROW_PAD / 2 + line * CELL_H + CELL_H / 2 - 8 };
                });
                y += height;
            });
            x += width;
        });
        var yy = 0;
        rowList.forEach(function (r) {
            var height = rowLines[r] * CELL_H + ROW_PAD;
            var kind = kindByRow[r] || { label: '', layer: 'locations' };
            bands.rows.push({ y: yy, h: height, label: kind.label, color: (data.layers[kind.layer] || {}).color || MUTED });
            yy += height;
        });
        bands.width = x;
        bands.height = yy;
        return positions;
    }

    function drawBands(ctx) {
        if (!bands.cols.length) { return; }
        ctx.save();
        bands.cols.forEach(function (c) {
            ctx.fillStyle = c.alt ? '#f4f5f3' : '#fcfcfb';
            ctx.fillRect(c.x, -HEADER_H, c.w, bands.height + HEADER_H);
            if (c.color) {
                ctx.fillStyle = c.color;
                ctx.fillRect(c.x + 6, -HEADER_H, c.w - 12, 5);
            }
            ctx.fillStyle = INK;
            ctx.font = '600 15px "Source Sans Pro", Arial, sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'alphabetic';
            ctx.fillText(c.label, c.x + c.w / 2, -HEADER_H + 24, c.w - 12);
            ctx.fillStyle = MUTED;
            ctx.font = '12px "Source Sans Pro", Arial, sans-serif';
            ctx.fillText(c.sub || '', c.x + c.w / 2, -HEADER_H + 42, c.w - 12);
        });
        ctx.strokeStyle = '#e1e0d9';
        ctx.lineWidth = 1;
        bands.rows.forEach(function (r) {
            ctx.beginPath();
            ctx.moveTo(-LABEL_W, r.y);
            ctx.lineTo(bands.width, r.y);
            ctx.stroke();
            ctx.fillStyle = r.color;
            ctx.fillRect(-LABEL_W, r.y + 8, 4, r.h - 16);
            ctx.fillStyle = '#52514e';
            ctx.font = '13px "Source Sans Pro", Arial, sans-serif';
            ctx.textAlign = 'left';
            ctx.textBaseline = 'middle';
            ctx.fillText(r.label, -LABEL_W + 12, r.y + r.h / 2, LABEL_W - 20);
        });
        ctx.beginPath();
        ctx.moveTo(-LABEL_W, bands.height);
        ctx.lineTo(bands.width, bands.height);
        ctx.stroke();
        ctx.restore();
    }

    /* ---------- Style węzłów i krawędzi ---------- */

    function focusSet() {
        if (state.path && pathById[state.path]) {
            var set = {};
            pathById[state.path].nodes.forEach(function (id) { set[id] = true; });
            return { nodes: set, pathOnly: true };
        }
        var center = state.hovered || state.selected;
        if (!center || !visibleNodes[center]) { return null; }
        var nodes = {};
        nodes[center] = true;
        (adjacency[center] || []).forEach(function (e) {
            if (visibleEdges[e.id]) { nodes[e.from === center ? e.to : e.from] = true; }
        });
        return { nodes: nodes, center: center };
    }

    function nodeStyle(n, focus) {
        var kind = data.kinds[n.kind];
        var color = (data.layers[n.layer] || {}).color || MUTED;
        var dim = focus && !focus.nodes[n.id];
        var selected = state.selected === n.id;
        return {
            id: n.id,
            hidden: !visibleNodes[n.id],
            label: shortLabel(n.label),
            shape: 'icon',
            icon: { face: FONT_FACE, weight: '900', code: String.fromCharCode(parseInt(kind.icon, 16)), size: selected ? 38 : 30, color: dim ? DIM : color },
            font: { size: 12, color: dim ? DIM_TEXT : INK, face: '"Source Sans Pro", Arial, sans-serif', strokeWidth: 3, strokeColor: '#fcfcfb', bold: selected },
            title: kind.label + ': ' + n.label
        };
    }

    var parallelIndex = {};
    (function () {
        var seen = {};
        data.edges.forEach(function (e) {
            var pair = e.from < e.to ? e.from + '|' + e.to : e.to + '|' + e.from;
            parallelIndex[e.id] = seen[pair] || 0;
            seen[pair] = (seen[pair] || 0) + 1;
        });
    })();

    function edgeStyle(e, focus) {
        var style = EDGE_STYLE[e.kind] || EDGE_STYLE.contains;
        var active = true;
        if (focus) {
            active = focus.pathOnly ? (e.kind === 'path' && e.path === state.path) : (e.from === focus.center || e.to === focus.center);
        }
        var showLabel = (e.kind === 'cable' || e.kind === 'path' || (e.kind === 'l2' && focus)) && e.label && active;
        var index = parallelIndex[e.id];
        return {
            id: e.id,
            from: e.from,
            to: e.to,
            hidden: !visibleEdges[e.id],
            color: { color: active ? style.color : '#e6e8ea', highlight: style.color, hover: style.color, opacity: active ? (e.kind === 'addr' || e.kind === 'vlan' ? 0.75 : 1) : 0.6 },
            width: active && focus ? style.width + 0.8 : style.width,
            dashes: style.dashes || false,
            arrows: style.arrows ? { to: { enabled: true, scaleFactor: 0.8 } } : '',
            label: showLabel ? e.label : undefined,
            font: { size: 10, color: '#52514e', strokeWidth: 4, strokeColor: '#fcfcfb', align: 'middle' },
            title: (e.titles || []).join('\n') || undefined,
            smooth: index > 0 ? { enabled: true, type: index % 2 ? 'curvedCW' : 'curvedCCW', roundness: 0.12 * Math.ceil(index / 2 + 0.5) } : false
        };
    }

    /* ---------- Sieć ---------- */

    var nodesDS = new vis.DataSet();
    var edgesDS = new vis.DataSet();
    var network = new vis.Network(container, { nodes: nodesDS, edges: edgesDS }, {
        physics: false,
        layout: { improvedLayout: false },
        interaction: { hover: true, tooltipDelay: 200, dragNodes: true, multiselect: false, selectConnectedEdges: false, keyboard: { enabled: true, bindToWindow: false } },
        nodes: { shape: 'icon' },
        edges: { smooth: false, hoverWidth: 1, selectionWidth: 0 }
    });
    network.on('beforeDrawing', drawBands);

    function restyle() {
        var focus = focusSet();
        nodesDS.update(data.nodes.map(function (n) { return nodeStyle(n, focus); }));
        edgesDS.update(data.edges.map(function (e) { return edgeStyle(e, focus); }));
    }

    function refresh(relayout, fit) {
        computeVisibility();
        if (relayout) {
            var positions = computeLayout();
            var focus = focusSet();
            nodesDS.update(data.nodes.map(function (n) {
                var style = nodeStyle(n, focus);
                if (positions[n.id]) { style.x = positions[n.id].x; style.y = positions[n.id].y; }
                return style;
            }));
            edgesDS.update(data.edges.map(function (e) { return edgeStyle(e, focus); }));
        } else {
            restyle();
        }
        updateCounter();
        if (fit) { fitView(); }
    }

    // Cała mapa: dopasowanie do siatki (z nagłówkami kolumn i etykietami wierszy), nie tylko do węzłów.
    function fitView() {
        if (!bands.cols.length) { return; }
        var width = bands.width + LABEL_W + 20;
        var height = bands.height + HEADER_H + 20;
        var scale = Math.min(container.clientWidth / width, container.clientHeight / height, 1.4);
        network.moveTo({ position: { x: (bands.width - LABEL_W) / 2, y: (bands.height - HEADER_H) / 2 }, scale: scale, animation: false });
    }

    function updateCounter() {
        var el = document.getElementById('topo-counter');
        if (el) {
            el.textContent = T('Widoczne: {n} elementów, {links} powiązań', { n: Object.keys(visibleNodes).length, links: Object.keys(visibleEdges).length });
        }
    }

    /* ---------- Panel boczny ---------- */

    var panelEmpty = document.getElementById('topo-panel-empty');
    var panelBody = document.getElementById('topo-panel-body');
    var EDGE_KIND_LABEL = {
        contains: T('Lokalizacja'), virt: T('Wirtualizacja'), cable: T('Kable / połączenia'), addr: T('Adresacja (sieci)'),
        vlan: T('VLANy'), 'vlan-net': T('VLANy'), sys: T('Projekty'), 'app-vm': T('Aplikacje'), path: T('Ścieżki'), l2: T('Połączenia wykryte (MAC)')
    };

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined) { node.textContent = text; }
        return node;
    }

    function showPanel(id) {
        var n = nodeById[id];
        if (!n) {
            panelBody.hidden = true;
            panelEmpty.hidden = false;
            return;
        }
        panelBody.textContent = '';
        panelBody.appendChild(el('div', 'topo-panel-kind', data.kinds[n.kind].label + ' · ' + T('warstwa') + ' ' + data.layers[n.layer].label));
        panelBody.appendChild(el('div', 'topo-panel-name', n.label));
        if (n.facts.length) {
            var dl = el('dl');
            n.facts.forEach(function (f) {
                dl.appendChild(el('dt', '', f[0]));
                dl.appendChild(el('dd', '', f[1]));
            });
            panelBody.appendChild(dl);
        }
        if (n.url) {
            var link = el('a', 'btn btn-sm btn-primary', T('Otwórz szczegóły'));
            link.href = n.url;
            panelBody.appendChild(link);
        }

        var groups = {};
        (adjacency[id] || []).forEach(function (e) {
            var other = nodeById[e.from === id ? e.to : e.from];
            if (!other) { return; }
            var label = EDGE_KIND_LABEL[e.kind] || e.kind;
            (groups[label] = groups[label] || []).push({ node: other, edge: e });
        });
        Object.keys(groups).forEach(function (label) {
            panelBody.appendChild(el('h6', '', label + ' (' + groups[label].length + ')'));
            var list = el('ul', 'topo-neighbours');
            groups[label].forEach(function (item) {
                var li = el('li');
                var a = el('a', '', item.node.label);
                a.href = '#';
                a.addEventListener('click', function (ev) {
                    ev.preventDefault();
                    focusNode(item.node.id);
                });
                li.appendChild(a);
                li.appendChild(document.createTextNode(' '));
                li.appendChild(el('span', 'text-muted small', data.kinds[item.node.kind].label));
                var info = [item.edge.label ? String(item.edge.label).replace(/\n/g, ' · ') : ''].concat(item.edge.titles || []).filter(function (t, i, all) { return t && all.indexOf(t) === i; });
                if (info.length) { li.appendChild(el('small', '', info.slice(0, 4).join('; '))); }
                list.appendChild(li);
            });
            panelBody.appendChild(list);
        });
        panelEmpty.hidden = true;
        panelBody.hidden = false;
    }

    function setLayer(layer, on) {
        state.layers[layer] = on;
        var label = document.querySelector('.topo-layer[data-layer="' + layer + '"]');
        if (label) {
            label.classList.toggle('is-off', !on);
            label.querySelector('input').checked = on;
        }
    }

    function focusNode(id) {
        var n = nodeById[id];
        if (!n) { return; }
        var relayout = false;
        if (!state.layers[n.layer]) { setLayer(n.layer, true); relayout = true; }
        computeVisibility();
        if (!visibleNodes[id]) {
            // element poza bieżącym filtrem - czyścimy filtry, żeby go pokazać
            state.company = state.dc = state.project = state.zone = '';
            ['topo-company', 'topo-dc', 'topo-project', 'topo-zone'].forEach(function (sid) { var s = document.getElementById(sid); if (s) { s.value = ''; } });
            relayout = true;
        }
        state.selected = id;
        state.hovered = null;
        refresh(relayout, false);
        network.selectNodes([id]);
        network.focus(id, { scale: Math.max(network.getScale(), 0.9), animation: { duration: 300 } });
        showPanel(id);
    }

    /* ---------- Zdarzenia ---------- */

    network.on('click', function (params) {
        state.selected = params.nodes.length ? params.nodes[0] : null;
        state.hovered = null;
        restyle();
        showPanel(state.selected);
    });
    network.on('hoverNode', function (params) {
        if (state.path) { return; }
        state.hovered = params.node;
        restyle();
    });
    network.on('blurNode', function () {
        if (state.hovered === null) { return; }
        state.hovered = null;
        restyle();
    });

    Array.prototype.forEach.call(document.querySelectorAll('#topo-layers input[type="checkbox"]'), function (box) {
        setLayer(box.value, box.checked);
        box.addEventListener('change', function () {
            setLayer(box.value, box.checked);
            refresh(true, true);
        });
    });

    function bindSelect(id, key) {
        var select = document.getElementById(id);
        if (!select) { return; }
        select.addEventListener('change', function () {
            state[key] = select.value;
            if (key === 'company') {
                // serwerownie innej firmy nie mają sensu przy wybranej firmie
                var dcSelect = document.getElementById('topo-dc');
                Array.prototype.forEach.call(dcSelect.options, function (opt) {
                    opt.hidden = !!(select.value && opt.value && opt.getAttribute('data-company') !== select.value);
                });
                if (dcSelect.selectedOptions[0] && dcSelect.selectedOptions[0].hidden) { dcSelect.value = ''; state.dc = ''; }
            }
            refresh(true, true);
        });
    }
    bindSelect('topo-company', 'company');
    bindSelect('topo-dc', 'dc');
    bindSelect('topo-project', 'project');
    bindSelect('topo-zone', 'zone');

    // Firmy i szafy nie mają stref, więc w układzie według stref ta warstwa startuje wyłączona.
    function setGroup(group) {
        state.group = group;
        setLayer('locations', group !== 'zone');
    }
    var groupSelect = document.getElementById('topo-group');
    groupSelect.addEventListener('change', function () { setGroup(groupSelect.value); refresh(true, true); });
    if (groupSelect.value === 'zone') { setGroup('zone'); }

    var pathSelect = document.getElementById('topo-path');
    if (pathSelect) {
        pathSelect.addEventListener('change', function () {
            state.path = pathSelect.value;
            state.selected = null;
            state.hovered = null;
            network.unselectAll();
            refresh(true, false);
            if (state.path && pathById[state.path]) {
                network.fit({ nodes: pathById[state.path].nodes.filter(function (id) { return visibleNodes[id]; }), animation: false });
                var p = pathById[state.path];
                panelBody.textContent = '';
                panelBody.appendChild(el('div', 'topo-panel-kind', T('Ścieżka dostępu')));
                panelBody.appendChild(el('div', 'topo-panel-name', p.name));
                if (p.description) { panelBody.appendChild(el('p', 'text-muted small', p.description)); }
                var list = el('ol', 'pl-3');
                p.nodes.forEach(function (id) {
                    var li = el('li');
                    var a = el('a', '', nodeById[id].label);
                    a.href = '#';
                    a.addEventListener('click', function (ev) { ev.preventDefault(); network.focus(id, { scale: 1, animation: { duration: 300 } }); });
                    li.appendChild(a);
                    li.appendChild(el('span', 'text-muted small', ' ' + data.kinds[nodeById[id].kind].label));
                    list.appendChild(li);
                });
                panelBody.appendChild(list);
                panelEmpty.hidden = true;
                panelBody.hidden = false;
            } else {
                showPanel(null);
                fitView();
            }
        });
    }

    var search = document.getElementById('topo-search');
    var datalist = document.getElementById('topo-search-list');
    if (search && datalist) {
        data.nodes.forEach(function (n) {
            var option = document.createElement('option');
            option.value = n.label;
            option.label = data.kinds[n.kind].label;
            datalist.appendChild(option);
        });
        var runSearch = function () {
            var q = search.value.trim().toLowerCase();
            if (!q) { return; }
            var exact = null, partial = null;
            data.nodes.forEach(function (n) {
                var label = n.label.toLowerCase();
                if (label === q && !exact) { exact = n; }
                if (!partial && (label.indexOf(q) !== -1 || n.facts.some(function (f) { return String(f[1]).toLowerCase().indexOf(q) !== -1; }))) { partial = n; }
            });
            var hit = exact || partial;
            if (hit) { focusNode(hit.id); }
        };
        search.addEventListener('change', runSearch);
        search.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); runSearch(); } });
    }

    document.getElementById('topo-fit').addEventListener('click', fitView);
    document.getElementById('topo-relayout').addEventListener('click', function () { refresh(true, true); });

    refresh(true, true);

    // Ikony rysowane są fontem Font Awesome - po jego załadowaniu odrysowujemy mapę.
    if (document.fonts && document.fonts.load) {
        document.fonts.load('900 30px ' + FONT_FACE).then(function () { network.redraw(); fitView(); });
    }
    window.sysmonTopology = { network: network, data: data, state: state };
})();

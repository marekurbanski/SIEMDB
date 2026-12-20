// Interaktywne schematy (widok systemu, schematy klasyczne): przesuwanie, powiększanie, przestawianie elementów,
// podświetlanie połączeń, szybki podgląd po kliknięciu.
$(function () {
    if (typeof vis === 'undefined') {
        return;
    }
    var INK = '#212529', MUTED = '#6c757d', DIM = '#e6e8ea';

    function esc(text) {
        return String(text == null ? '' : text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    // Etykieta ma się zmieścić w jednej linii elementu: przycinanie według faktycznej szerokości tekstu,
    // bo zawijanie zmienia wysokość elementów i psuje odstępy między wierszami.
    var FACE = 'Source Sans Pro, Arial, sans-serif', LABEL_WIDTH = 166;
    var measure = document.createElement('canvas').getContext('2d');
    function fitText(text, bold) {
        text = String(text || '');
        measure.font = (bold ? 'bold ' : '') + '13px ' + FACE;
        if (measure.measureText(text).width <= LABEL_WIDTH) { return text; }
        while (text.length > 1 && measure.measureText(text + '…').width > LABEL_WIDTH) {
            text = text.slice(0, -1);
        }
        return text.replace(/[\s·:,\-]+$/, '') + '…';
    }

    function init(el) {
        if (el.dataset.ready) { return; }
        var cfg;
        try { cfg = JSON.parse(el.dataset.diagram); } catch (e) { return; }
        if (!cfg.nodes.length) { return; }
        el.dataset.ready = '1';
        var $wrap = $(el).closest('.sysmon-diagram-wrap');
        var byId = {};
        cfg.nodes.forEach(function (n) { byId[n.id] = n; });

        function nodeStyle(n, dimmed) {
            return {
                id: n.id,
                x: n.x, y: n.y,
                label: '<b>' + esc(fitText((n.short ? n.short + ' · ' : '') + n.title, true)) + '</b>' + (n.subtitle ? '\n' + esc(fitText(n.subtitle, false)) : ''),
                title: (n.kindLabel ? n.kindLabel + ': ' : '') + n.title + (n.subtitle ? '\n' + n.subtitle : '') + (n.url ? '\n' + T('(klik: podgląd, dwuklik: szczegóły)') : ''),
                color: {
                    border: dimmed ? DIM : n.border, background: dimmed ? '#fafafa' : n.fill,
                    highlight: { border: n.border, background: n.fill }, hover: { border: n.border, background: n.fill }
                },
                font: { color: dimmed ? '#adb5bd' : INK, multi: 'html', size: 13, face: FACE, bold: { color: dimmed ? '#adb5bd' : INK, size: 13 }, align: 'center' },
                borderWidth: 1.6, borderWidthSelected: 3
            };
        }
        function edgeStyle(e, i, dimmed) {
            return {
                id: 'e' + i, from: e.from, to: e.to,
                color: { color: dimmed ? DIM : e.color, highlight: e.color, hover: e.color },
                dashes: e.dashed ? [6, 5] : false,
                width: dimmed ? 1 : 2,
                label: e.label || undefined,
                font: { size: 10, color: MUTED, strokeWidth: 3, strokeColor: '#ffffff', align: 'middle' },
                arrows: { to: { enabled: true, scaleFactor: 0.6 } },
                smooth: { enabled: true, type: 'cubicBezier', roundness: 0.35 }
            };
        }

        var nodes = new vis.DataSet(cfg.nodes.map(function (n) { return nodeStyle(n, false); }));
        var edges = new vis.DataSet(cfg.edges.map(function (e, i) { return edgeStyle(e, i, false); }));
        var network = new vis.Network(el, { nodes: nodes, edges: edges }, {
            physics: false,
            layout: { improvedLayout: false },
            nodes: { shape: 'box', margin: { top: 8, bottom: 8, left: 10, right: 10 }, widthConstraint: { minimum: 120, maximum: 204 }, shapeProperties: { borderRadius: 6 }, shadow: { enabled: true, color: 'rgba(0,0,0,.08)', size: 6, x: 0, y: 2 } },
            edges: { selectionWidth: 1.5, hoverWidth: 1 },
            interaction: { hover: true, dragNodes: true, dragView: true, zoomView: true, tooltipDelay: 250, navigationButtons: false, keyboard: { enabled: false }, multiselect: false }
        });

        // Ramki grup (np. serwerownie) rysowane pod elementami, w układzie współrzędnych schematu.
        if (cfg.frames && cfg.frames.length) {
            network.on('beforeDrawing', function (ctx) {
                ctx.save();
                cfg.frames.forEach(function (f) {
                    ctx.setLineDash([7, 5]);
                    ctx.lineWidth = 1.5;
                    ctx.strokeStyle = '#adb5bd';
                    ctx.fillStyle = 'rgba(255,255,255,.6)';
                    var r = 8, x = f[0], y = f[1], w = f[2], h = f[3];
                    ctx.beginPath();
                    ctx.moveTo(x + r, y); ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
                    ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
                    ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r);
                    ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y);
                    ctx.closePath();
                    ctx.fill();
                    ctx.stroke();
                    ctx.setLineDash([]);
                    ctx.fillStyle = MUTED;
                    ctx.font = '600 13px Source Sans Pro, Arial, sans-serif';
                    ctx.fillText(f[4] || '', x + 12, y + 20);
                });
                ctx.restore();
            });
        }

        function fit(animate) {
            network.fit({ animation: animate ? { duration: 350, easingFunction: 'easeInOutQuad' } : false });
        }
        // Widok startowy: cały schemat, a gdy przez to napisy byłyby nieczytelne - pełna szerokość od góry
        // (resztę widać po przesunięciu, przycisk "Dopasuj" pokazuje całość).
        function initialView() {
            fit(false);
            if (network.getScale() >= 0.45) { return; }
            var minX = Infinity, maxX = -Infinity, minY = Infinity;
            cfg.nodes.forEach(function (n) {
                minX = Math.min(minX, n.x - 100); maxX = Math.max(maxX, n.x + 100); minY = Math.min(minY, n.y - 40);
            });
            (cfg.frames || []).forEach(function (f) {
                minX = Math.min(minX, f[0]); maxX = Math.max(maxX, f[0] + f[2]); minY = Math.min(minY, f[1]);
            });
            var scale = Math.max(0.45, Math.min(0.8, el.clientWidth / (maxX - minX + 40)));
            network.moveTo({ scale: scale, position: { x: (minX + maxX) / 2, y: minY - 20 / scale + el.clientHeight / 2 / scale }, animation: false });
        }
        function zoom(factor) {
            network.moveTo({ scale: Math.max(0.15, Math.min(4, network.getScale() * factor)), animation: { duration: 200, easingFunction: 'easeInOutQuad' } });
        }

        // Podświetlenie: element pod kursorem + jego sąsiedzi, reszta przygaszona.
        var focused = null;
        function focusNode(id) {
            if (focused === id) { return; }
            focused = id;
            var near = {};
            if (id) {
                near[id] = true;
                cfg.edges.forEach(function (e) {
                    if (e.from === id) { near[e.to] = true; }
                    if (e.to === id) { near[e.from] = true; }
                });
            }
            nodes.update(cfg.nodes.map(function (n) {
                var s = nodeStyle(n, !!id && !near[n.id]);
                delete s.x; delete s.y;     // pozycje zostają tam, gdzie przesunął je użytkownik
                return s;
            }));
            edges.update(cfg.edges.map(function (e, i) { return edgeStyle(e, i, !!id && e.from !== id && e.to !== id); }));
        }
        network.on('hoverNode', function (p) { focusNode(p.node); el.style.cursor = byId[p.node] && byId[p.node].url ? 'pointer' : 'grab'; });
        network.on('blurNode', function () { focusNode(null); el.style.cursor = 'grab'; });
        network.on('dragStart', function () { el.style.cursor = 'grabbing'; });
        network.on('dragEnd', function () { el.style.cursor = 'grab'; });
        el.style.cursor = 'grab';

        // Klik: szybki podgląd (ta sama karta co przy ikonie oka); dwuklik: pełne szczegóły.
        var clickTimer = null;
        network.on('click', function (p) {
            clearTimeout(clickTimer);
            if (!p.nodes.length) { return; }
            var n = byId[p.nodes[0]];
            if (!n || !n.peekType || !n.peekId) { return; }
            var point = p.event && p.event.center ? p.event.center : { x: window.innerWidth / 2, y: window.innerHeight / 2 };
            clickTimer = setTimeout(function () {
                var $anchor = $('#sysmon-diagram-peek-anchor');
                if (!$anchor.length) {
                    $anchor = $('<button type="button" id="sysmon-diagram-peek-anchor" class="js-peek" tabindex="-1" aria-hidden="true"></button>').css({ position: 'fixed', width: 1, height: 1, opacity: 0, padding: 0, border: 0, pointerEvents: 'none' }).appendTo(document.body);
                }
                $anchor.css({ left: point.x, top: point.y }).attr('data-peek-type', n.peekType).attr('data-peek-id', n.peekId).data('peek-type', n.peekType).data('peek-id', n.peekId);
                $anchor.trigger('click');
            }, 240);
        });
        network.on('doubleClick', function (p) {
            clearTimeout(clickTimer);
            if (p.nodes.length && byId[p.nodes[0]] && byId[p.nodes[0]].url) {
                window.location.href = byId[p.nodes[0]].url;
            }
        });

        $wrap.on('click', '.js-diagram-zoom-in', function () { zoom(1.3); });
        $wrap.on('click', '.js-diagram-zoom-out', function () { zoom(1 / 1.3); });
        $wrap.on('click', '.js-diagram-fit', function () { fit(true); });
        $wrap.on('click', '.js-diagram-reset', function () {
            nodes.update(cfg.nodes.map(function (n) { return { id: n.id, x: n.x, y: n.y }; }));
            fit(true);
        });
        $wrap.on('click', '.js-diagram-full', function () {
            var on = !$wrap.hasClass('is-full');
            $wrap.toggleClass('is-full', on);
            $(this).html(on ? '<i class="fas fa-compress-arrows-alt mr-1"></i>' + TE('Zamknij pełny ekran') : '<i class="fas fa-expand-arrows-alt mr-1"></i>' + TE('Pełny ekran'));
            setTimeout(function () { network.redraw(); fit(false); }, 60);
        });
        $(document).on('keydown', function (e) {
            if (e.key === 'Escape' && $wrap.hasClass('is-full') && !$('.peek-card.open').length) {
                $wrap.find('.js-diagram-full').trigger('click');
            }
        });
        $(window).on('resize', function () { network.redraw(); });

        $(el).data('network', network);
        network.once('afterDrawing', initialView);
    }

    function initVisible(root) {
        $(root).find('.sysmon-diagram').each(function () {
            if ($(this).is(':visible')) { init(this); }
        });
    }
    initVisible(document);
    $(document).on('sysmon:tab-shown', function (e, $pane) { initVisible($pane); });
});

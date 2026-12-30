// Mapa ataków w raporcie incydentów: własna ciemna mapa z konturów państw (Natural Earth), kraje z atakami podkolorowane,
// pulsujący punkt na kraj - wielkość według liczby incydentów. Leaflet tylko rysuje; żadnych kafelków z internetu.
(function () {
    if (typeof L === 'undefined') {
        return;
    }
    function esc(s) {
        return String(s).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
    }
    function mix(a, b, k) {
        var out = '#';
        for (var i = 1; i < 7; i += 2) {
            var x = parseInt(a.substr(i, 2), 16), y = parseInt(b.substr(i, 2), 16);
            out += ('0' + Math.round(x + (y - x) * k).toString(16)).slice(-2);
        }
        return out;
    }
    var world = {};
    try {
        world = JSON.parse((document.getElementById('rep-world') || {}).textContent || '{}');
    } catch (e) {
        world = {};
    }
    Array.prototype.forEach.call(document.querySelectorAll('.rep-map'), function (el) {
        var points, c;
        try {
            points = JSON.parse(el.dataset.points || '[]');
            c = JSON.parse(el.dataset.colors || '{}');
        } catch (e) {
            points = [];
        }
        if (!points.length) {
            el.hidden = true;
            return;
        }
        el.style.background = c.sea;
        var map = L.map(el, { scrollWheelZoom: false, minZoom: 1, maxZoom: 6, zoomSnap: 0.25, attributionControl: false,
            maxBounds: [[-75, -200], [86, 200]], maxBoundsViscosity: 0.8 });
        var max = Math.max.apply(null, points.map(function (p) { return p.n; }));
        var byCc = {};
        points.forEach(function (p) { byCc[p.cc] = p; });
        function tip(p) {
            return '<strong>' + esc(p.name) + '</strong><br>' + esc(el.dataset.lIncidents) + ': ' + esc(p.n) + '<br>' + esc(el.dataset.lIps) + ': ' + esc(p.ips) + '<br>' + esc(el.dataset.lHits) + ': ' + esc(p.hits);
        }
        var canvas = L.canvas({ padding: 0.5 });
        Object.keys(world).forEach(function (cc) {
            var p = byCc[cc];
            var shape = L.polygon(world[cc].map(function (ring) { return ring.map(function (q) { return [q[1], q[0]]; }); }), {
                renderer: canvas, color: c.border, weight: p ? 1.2 : 0.7, opacity: p ? 1 : 0.75,
                fillColor: p ? mix(c.land, c.hot, 0.35 + 0.65 * Math.sqrt(p.n / max)) : c.land, fillOpacity: 1, interactive: !!p
            }).addTo(map);
            if (p) {
                shape.bindTooltip(tip(p), { sticky: true });
            }
        });
        // Największe pod spodem, żeby mały kraj obok dużego dało się wskazać.
        points.slice().sort(function (a, b) { return b.n - a.n; }).forEach(function (p, i) {
            var size = Math.round(14 + 34 * Math.sqrt(p.n / max));
            var icon = L.divIcon({
                className: 'rep-pulse-wrap', iconSize: [size, size], iconAnchor: [size / 2, size / 2],
                html: '<span class="rep-pulse" style="width:' + size + 'px;height:' + size + 'px;animation-delay:' + (i % 7) * 0.3 + 's"><b>' + (size >= 26 ? esc(p.n) : '') + '</b></span>'
            });
            L.marker([p.lat, p.lng], { icon: icon, keyboard: false, zIndexOffset: i * 10 }).addTo(map)
                .bindTooltip(tip(p), { direction: 'top', offset: [0, -size / 2] });
        });
        map.fitBounds([[-48, -165], [80, 178]], { padding: [4, 4] });
        // Kółko myszy przewija stronę; mapę przybliża dopiero po kliknięciu w nią.
        map.on('click', function () { map.scrollWheelZoom.enable(); });
        map.on('mouseout', function () { map.scrollWheelZoom.disable(); });
    });
})();

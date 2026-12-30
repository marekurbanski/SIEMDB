// Mapa ataków w raporcie incydentów: pulsujący punkt na kraj, wielkość według liczby incydentów. Mapa: OpenStreetMap (Leaflet).
(function () {
    if (typeof L === 'undefined') {
        return;
    }
    function esc(s) {
        return String(s).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
    }
    Array.prototype.forEach.call(document.querySelectorAll('.rep-map'), function (el) {
        var points;
        try {
            points = JSON.parse(el.dataset.points || '[]');
        } catch (e) {
            points = [];
        }
        if (!points.length) {
            el.hidden = true;
            return;
        }
        var map = L.map(el, { scrollWheelZoom: false, worldCopyJump: true, minZoom: 1, maxZoom: 6, attributionControl: true });
        L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 6, attribution: '&copy; OpenStreetMap' }).addTo(map);
        var max = Math.max.apply(null, points.map(function (p) { return p.n; }));
        var bounds = [];
        // Największe pod spodem, żeby mały kraj obok dużego dało się wskazać.
        points.slice().sort(function (a, b) { return b.n - a.n; }).forEach(function (p, i) {
            var size = Math.round(14 + 34 * Math.sqrt(p.n / max));
            var icon = L.divIcon({
                className: 'rep-pulse-wrap', iconSize: [size, size], iconAnchor: [size / 2, size / 2],
                html: '<span class="rep-pulse" style="width:' + size + 'px;height:' + size + 'px;animation-delay:' + (i % 7) * 0.3 + 's"><b>' + (size >= 26 ? esc(p.n) : '') + '</b></span>'
            });
            L.marker([p.lat, p.lng], { icon: icon, keyboard: false, zIndexOffset: i * 10 }).addTo(map)
                .bindTooltip('<strong>' + esc(p.name) + '</strong><br>' + esc(el.dataset.lIncidents) + ': ' + esc(p.n) + '<br>' + esc(el.dataset.lIps) + ': ' + esc(p.ips) + '<br>' + esc(el.dataset.lHits) + ': ' + esc(p.hits),
                    { direction: 'top', offset: [0, -size / 2] });
            bounds.push([p.lat, p.lng]);
        });
        if (bounds.length > 1) {
            map.fitBounds(bounds, { padding: [40, 40], maxZoom: 4 });
        } else {
            map.setView(bounds[0], 3);
        }
        // Kółko myszy przewija stronę; mapę przybliża dopiero po kliknięciu w nią.
        map.on('click', function () { map.scrollWheelZoom.enable(); });
        map.on('mouseout', function () { map.scrollWheelZoom.disable(); });
    });
})();

// Położenie urządzeń: mapa na stronie głównej + edytor położenia na karcie urządzenia.
// Mapy: OpenStreetMap (Leaflet). Adres: Nominatim (jak w serwerowniach).
(function () {
    if (typeof L === 'undefined' || typeof $ === 'undefined') {
        return;
    }

    function addTiles(map) {
        L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
            maxZoom: 19,
            attribution: '&copy; OpenStreetMap'
        }).addTo(map);
    }

    // ---- Mapa główna
    function initHomeMap() {
        var el = document.getElementById('home-map');
        if (!el) {
            return;
        }
        var data = [];
        try {
            data = JSON.parse((document.getElementById('home-map-data') || {}).textContent || '[]');
        } catch (err) {
            data = [];
        }
        var map = L.map(el).setView([52.1, 19.4], 6);
        addTiles(map);
        var points = [];
        var icons = {
            network_devices: 'fa-network-wired',
            physical_servers: 'fa-server',
            hypervisors: 'fa-layer-group',
            virtual_machines: 'fa-desktop'
        };
        // Panel maszyn wirtualizatora: pojawia się po najechaniu na ikonę wirtualizatora.
        var vmPanel = $('<div class="geo-vm-panel" hidden></div>');
        $(el).append(vmPanel);
        var hideTimer = null;
        function hideVms() {
            hideTimer = setTimeout(function () { vmPanel.prop('hidden', true); }, 250);
        }
        function showVms(m) {
            clearTimeout(hideTimer);
            vmPanel.empty();
            vmPanel.append($('<div class="geo-vm-head">').text(T('Maszyny na: {name} ({n})', { name: m.name, n: m.vms.length })));
            if (!m.vms.length) {
                vmPanel.append($('<div class="small text-muted">').text(T('Brak maszyn.')));
            }
            m.vms.forEach(function (vm) {
                var row = $('<a class="geo-vm-row">').attr('href', vm.url);
                row.append($('<span class="geo-dot">').addClass('geo-dot-' + vm.state));
                row.append(document.createTextNode(vm.name));
                vmPanel.append(row);
            });
            vmPanel.prop('hidden', false);
        }
        vmPanel.on('mouseenter', function () { clearTimeout(hideTimer); }).on('mouseleave', hideVms);

        data.forEach(function (m) {
            var ll = [m.lat, m.lon];
            points.push(ll);
            var icon = L.divIcon({
                className: 'geo-pin geo-pin-' + m.state,
                html: '<i class="fas ' + (icons[m.type] || 'fa-circle') + '"></i>',
                iconSize: [28, 28],
                iconAnchor: [14, 14],
                popupAnchor: [0, -14]
            });
            var box = $('<div>');
            $('<a>').attr('href', m.url).text(m.name).appendTo(box);
            box.append($('<div class="small text-muted">').text(m.label + ' · ' + m.stateLabel));
            box.append($('<div class="small text-muted">').text(T('Położenie: {source}', { source: m.source })));
            if (m.vms) {
                box.append($('<div class="small text-muted">').text(T('Maszyny: {n} (najedź, żeby zobaczyć)', { n: m.vms.length })));
            }
            var marker = L.marker(ll, { icon: icon }).addTo(map).bindPopup(box[0]);
            if (m.vms) {
                marker.on('mouseover', function () { showVms(m); });
                marker.on('mouseout', hideVms);
            }
        });
        if (points.length) {
            map.fitBounds(points, { padding: [30, 30], maxZoom: 14 });
        }
    }

    // ---- Edytor położenia na karcie urządzenia
    function setupEditor($editor) {
        if ($editor.data('ready')) {
            return;
        }
        $editor.data('ready', true);
        var el = $editor.find('.js-geo-map')[0];
        var $lat = $editor.find('.js-geo-lat');
        var $lon = $editor.find('.js-geo-lon');
        var $addr = $editor.find('.js-geo-address');
        var $status = $editor.find('.js-geo-status');
        var startLat = parseFloat($editor.data('lat'));
        var startLon = parseFloat($editor.data('lon'));
        var hasStart = !isNaN(startLat) && !isNaN(startLon);
        var map = L.map(el).setView(hasStart ? [startLat, startLon] : [52.1, 19.4], hasStart ? 15 : 6);
        addTiles(map);
        var marker = null;

        $lat.val(hasStart ? startLat.toFixed(6) : '');
        $lon.val(hasStart ? startLon.toFixed(6) : '');

        function fill(lat, lon) {
            $lat.val(lat.toFixed(6));
            $lon.val(lon.toFixed(6));
        }

        function setPoint(lat, lon, zoom) {
            var ll = L.latLng(lat, lon);
            if (!marker) {
                marker = L.marker(ll, { draggable: true }).addTo(map);
                marker.on('dragend', function () {
                    var p = marker.getLatLng();
                    fill(p.lat, p.lng);
                    $status.text(T('Ustawiono ręcznie - kliknij „Zapisz”.'));
                });
            } else {
                marker.setLatLng(ll);
            }
            if (zoom) {
                map.setView(ll, zoom);
            }
            fill(lat, lon);
            $status.text(T('Ustawiono {position} - kliknij „Zapisz”.', { position: lat.toFixed(5) + ', ' + lon.toFixed(5) }));
        }

        if (hasStart) {
            setPoint(startLat, startLon, 0);
        }
        map.on('click', function (e) { setPoint(e.latlng.lat, e.latlng.lng, 0); });

        // Mapa była ukryta podczas inicjalizacji - przelicz rozmiar przy pokazaniu.
        $editor.data('map', map);

        $editor.find('.js-geo-find').on('click', function () {
            var query = $.trim($addr.val() || '');
            if (!query) {
                $status.text(T('Wpisz adres albo miasto.'));
                return;
            }
            $status.text(T('Szukam: {query}…', { query: query }));
            $.getJSON('https://nominatim.openstreetmap.org/search', { format: 'json', limit: 1, q: query })
                .done(function (rows) {
                    if (rows && rows.length) {
                        setPoint(parseFloat(rows[0].lat), parseFloat(rows[0].lon), 16);
                    } else {
                        $status.text(T('Nie znaleziono adresu. Kliknij mapę albo wpisz współrzędne.'));
                    }
                })
                .fail(function () {
                    $status.text(T('Wyszukiwanie adresu jest teraz niedostępne - wpisz współrzędne lub kliknij mapę.'));
                });
        });

        // Ręcznie wpisane współrzędne od razu przesuwają znacznik.
        $lat.add($lon).on('change', function () {
            var la = parseFloat(String($lat.val()).replace(',', '.'));
            var lo = parseFloat(String($lon.val()).replace(',', '.'));
            if (!isNaN(la) && !isNaN(lo) && Math.abs(la) <= 90 && Math.abs(lo) <= 180) {
                setPoint(la, lo, 15);
            }
        });

        function save(payload) {
            $status.text(T('Zapisuję…'));
            return $.ajax({
                url: $editor.data('save-url'),
                method: 'POST',
                dataType: 'json',
                headers: { 'X-CSRF-Token': $editor.data('csrf') },
                data: $.extend({ type: $editor.data('type'), id: $editor.data('id') }, payload)
            }).done(function () {
                $status.text(T('Zapisano. Odświeżam…'));
                window.location.reload();
            }).fail(function (xhr) {
                var msg = (xhr.responseJSON && xhr.responseJSON.error) || T('Nie udało się zapisać położenia.');
                $status.text(msg);
            });
        }

        $editor.find('.js-geo-save').on('click', function () {
            var la = parseFloat(String($lat.val()).replace(',', '.'));
            var lo = parseFloat(String($lon.val()).replace(',', '.'));
            if (isNaN(la) || isNaN(lo)) {
                $status.text(T('Najpierw ustaw punkt na mapie albo wpisz współrzędne.'));
                return;
            }
            save({ lat: la, lon: lo, address: $.trim($addr.val() || '') });
        });

        $editor.find('.js-geo-clear').on('click', function () {
            if (window.confirm(T('Usunąć ręczne położenie? Urządzenie wróci do położenia z serwerowni (jeśli jest).'))) {
                save({ clear: 1 });
            }
        });
    }

    $(function () {
        initHomeMap();

        $(document).on('click', '.js-geo-toggle', function () {
            var $editor = $($(this).data('target'));
            if (!$editor.length) {
                return;
            }
            var opening = $editor.prop('hidden');
            $editor.prop('hidden', !opening);
            if (opening) {
                setupEditor($editor);
                var map = $editor.data('map');
                if (map) {
                    setTimeout(function () { map.invalidateSize(); }, 50);
                }
            }
        });
    });
})();

// Położenie serwerowni: mapa OpenStreetMap (Leaflet), wybór kliknięciem/przeciągnięciem albo wyszukanie z adresu.
$(function () {
    var el = document.getElementById('dc-map');
    if (!el || typeof L === 'undefined') {
        return;
    }
    var $lat = $('#latitude'), $lng = $('#longitude'), $status = $('.js-geo-status');
    var lat = parseFloat(el.dataset.lat), lng = parseFloat(el.dataset.lng);
    var hasPoint = !isNaN(lat) && !isNaN(lng);
    var map = null, marker = null;

    function setPoint(newLat, newLng, zoom) {
        var ll = L.latLng(newLat, newLng);
        if (!marker) {
            marker = L.marker(ll, { draggable: true }).addTo(map);
            marker.on('dragend', function () {
                var p = marker.getLatLng();
                fill(p.lat, p.lng);
            });
        } else {
            marker.setLatLng(ll);
        }
        if (zoom) {
            map.setView(ll, zoom);
        }
        fill(newLat, newLng);
    }

    function fill(newLat, newLng) {
        $lat.val(newLat.toFixed(6));
        $lng.val(newLng.toFixed(6));
        $status.text(T('Ustawiono {position} - kliknij „Zapisz” w formularzu.', { position: newLat.toFixed(5) + ', ' + newLng.toFixed(5) }));
    }

    function init() {
        if (map) {
            map.invalidateSize();
            return;
        }
        map = L.map(el).setView(hasPoint ? [lat, lng] : [52.1, 19.4], hasPoint ? 15 : 6);
        L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
            maxZoom: 19,
            attribution: '&copy; OpenStreetMap'
        }).addTo(map);
        if (hasPoint) {
            marker = L.marker([lat, lng], { draggable: true }).addTo(map);
            marker.on('dragend', function () {
                var p = marker.getLatLng();
                fill(p.lat, p.lng);
            });
        }
        map.on('click', function (e) { setPoint(e.latlng.lat, e.latlng.lng); });
    }

    // Mapa w ukrytej zakładce ma zerowy rozmiar - inicjalizujemy ją dopiero, gdy jest widoczna.
    if ($(el).is(':visible')) {
        init();
    }
    $(document).on('sysmon:tab-shown', function () {
        if ($(el).is(':visible')) {
            init();
        }
    });

    $('.js-geo-from-address').on('click', function () {
        // Adres z pól formularza (jeśli zmienione i jeszcze niezapisane), inaczej zapisany.
        var parts = [$('#address').val(), [$('#postal_code').val(), $('#city').val()].join(' '), $('#country').val()];
        var query = $.trim(parts.filter(function (p) { return $.trim(p || '') !== ''; }).join(', ')) || $(this).data('address');
        if (!query) {
            $status.text(T('Najpierw wpisz adres albo miasto w formularzu.'));
            return;
        }
        init();
        $status.text(T('Szukam: {query}…', { query: query }));
        var city = $.trim([$('#city').val(), $('#country').val()].filter(function (p) { return $.trim(p || '') !== ''; }).join(', '));
        $.getJSON('https://nominatim.openstreetmap.org/search', { format: 'json', limit: 1, q: query })
            .done(function (rows) {
                if (rows && rows.length) {
                    setPoint(parseFloat(rows[0].lat), parseFloat(rows[0].lon), 16);
                    return;
                }
                if (!city || city === query) {
                    $status.text(T('Nie znaleziono adresu „{query}”. Kliknij miejsce na mapie ręcznie.', { query: query }));
                    return;
                }
                // Dokładny adres nieznany - ustawiamy chociaż miasto, resztę można doprecyzować znacznikiem.
                $.getJSON('https://nominatim.openstreetmap.org/search', { format: 'json', limit: 1, q: city }).done(function (cityRows) {
                    if (cityRows && cityRows.length) {
                        setPoint(parseFloat(cityRows[0].lat), parseFloat(cityRows[0].lon), 12);
                        $status.text(T('Nie znaleziono dokładnego adresu - ustawiono miasto „{city}”. Przeciągnij znacznik we właściwe miejsce i zapisz.', { city: city }));
                    } else {
                        $status.text(T('Nie znaleziono adresu „{query}”. Kliknij miejsce na mapie ręcznie.', { query: query }));
                    }
                });
            })
            .fail(function () {
                $status.text(T('Wyszukiwanie adresu jest teraz niedostępne - wybierz miejsce kliknięciem na mapie.'));
            });
    });
});

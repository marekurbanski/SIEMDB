// Przyciski i odnośniki z data-confirm pytają przed akcją (np. usunięcie).
$(document).on('click', 'button[data-confirm], a[data-confirm], input[type="submit"][data-confirm]', function (e) {
    if (!window.confirm($(this).attr('data-confirm'))) {
        e.preventDefault();
        e.stopImmediatePropagation();
    }
});

$(function () {
    $('[data-toggle="tooltip"]').tooltip();
});

// Skrócony tekst (clip_text w PHP): „…” rozwija całość na miejscu.
$(document).on('click', '.clip-more', function (e) {
    e.preventDefault();
    var $box = $(this).closest('.clip-text');
    $box.addClass('open').removeAttr('title').find('.clip-rest').removeClass('d-none');
    $(this).remove();
});



$(function () {
    function applyFontSize(size) {
        var normalized = Math.max(12, Math.min(18, parseInt(size, 10) || 14));
        document.documentElement.style.setProperty('--sysmon-font-size', normalized + 'px');
        localStorage.setItem('sysmonFontSize', String(normalized));
    }

    applyFontSize(localStorage.getItem('sysmonFontSize') || 14);

    $('.sysmon-font-btn').on('click', function () {
        var current = parseInt(localStorage.getItem('sysmonFontSize') || '14', 10);
        var delta = parseInt($(this).data('font-delta'), 10) || 0;
        applyFontSize(current + delta);
    });
});

$(function () {
    // Pełny ekran (np. monitor w firmie): przełącznik i ukrycie belki bocznej / nagłówka w trybie pełnoekranowym.
    var root = document.documentElement;
    function fsElement() { return document.fullscreenElement || document.webkitFullscreenElement || null; }
    function syncFullscreen() {
        var on = !!fsElement();
        document.body.classList.toggle('noc-fs', on);
        $('.sysmon-fullscreen-btn').each(function () {
            $(this).find('i').attr('class', on ? 'fas fa-compress' : 'fas fa-expand');
            $(this).attr('title', on ? T('Wyjdź z pełnego ekranu') : T('Pełny ekran (monitor)'));
        });
    }
    // Delegacja: działa też, gdy przycisk jest wstawiony po załadowaniu strony.
    $(document).on('click', '.sysmon-fullscreen-btn', function () {
        var request = root.requestFullscreen || root.webkitRequestFullscreen;
        if (fsElement()) {
            (document.exitFullscreen || document.webkitExitFullscreen).call(document);
        } else if (request) {
            var p = request.call(root);
            if (p && p.catch) { p.catch(function () { alert(T('Przeglądarka nie pozwoliła na pełny ekran. Użyj F11 albo otwórz stronę w zwykłej przeglądarce.')); }); }
        } else {
            alert(T('Ta przeglądarka nie obsługuje pełnego ekranu. Użyj F11.'));
        }
    });
    document.addEventListener('fullscreenchange', syncFullscreen);
    document.addEventListener('webkitfullscreenchange', syncFullscreen);

    // Łączenie wpisów: zmiana zostawianego wpisu podpowiada jego wartości (pustych nie wybiera).
    $(document).on('change', '[data-merge-main]', function () {
        $('[data-merge-from="' + $(this).data('merge-main') + '"]').not('[data-empty]').prop('checked', true);
    });

    // Dostęp do skanowania (wykryte hosty, zmiany hurtowe): z wybranym pośrednikiem skanuje ten sam skaner co on.
    function refreshAccessRoute(el) {
        var $wrap = $(el).closest('form');
        var via = $wrap.find('.js-access-via').val();
        $wrap.find('.js-access-probe').prop('disabled', via !== undefined && via !== '0' && via !== 'auto');
    }
    $(document).on('change', '.js-access-via', function () { refreshAccessRoute(this); });
    $('.js-access-via').each(function () { refreshAccessRoute(this); });

    var types = window.SYSMON_SCAN_TYPES;
    var $type = $('#scan-device-type');
    if (!types || !$type.length) {
        return;
    }
    var $conn = $('#scan-connection-type');
    var $port = $('#scan-port');
    var $hint = $('#scan-hint');
    var $tls = $('#scan-verify-tls-wrap');
    var $snmp = $('#scan-snmp-fields');
    var $snmpVersion = $('#scan-snmp-version');
    var labels = { ssh: 'SSH', api: 'API', telnet: T('Telnet (nieszyfrowany)'), snmp: 'SNMP', winrm: 'WinRM (5985 / 5986)' };
    var lastDefault = null;

    // SNMP: pola wersji i protokołów v3; dla v1 / v2c hasłem jest community, a login nie istnieje.
    function refreshSnmp() {
        var isSnmp = $conn.val() === 'snmp';
        var v3 = isSnmp && $snmpVersion.val() === '3';
        $snmp.toggle(isSnmp);
        $snmp.find('.scan-snmp-v3').toggle(v3);
        var $form = $conn.closest('form');
        $form.find('input[name=username]').closest('.form-group').toggle(!isSnmp || v3).find('label').text(v3 ? T('Użytkownik SNMP v3') : T('Login'));
        $form.find('input[name=password]').closest('.form-group').find('label').first()
            .text(isSnmp ? (v3 ? T('Hasło uwierzytelniania') : 'Community') : T('Hasło / token'));
    }

    function refresh(keepSelection) {
        var cfg = types[$type.val()] || { connections: { ssh: 22 }, hints: {} };
        // Przy zmianie typu bierzemy domyślne połączenie (pierwsze z listy), przy edycji - zapisane.
        var selected = keepSelection ? ($conn.data('selected') || $conn.val()) : Object.keys(cfg.connections)[0];
        $conn.empty();
        $.each(cfg.connections, function (name) {
            $conn.append($('<option>').val(name).text(labels[name] || name.toUpperCase()));
        });
        if (!cfg.connections[selected]) {
            selected = Object.keys(cfg.connections)[0];
        }
        $conn.val(selected);
        refreshConnection();
    }

    function refreshConnection() {
        var cfg = types[$type.val()] || { connections: {}, hints: {} };
        var def = cfg.connections[$conn.val()];
        var current = $.trim($port.val());
        if (!current || (lastDefault !== null && String(current) === String(lastDefault))) {
            $port.val(def);
        }
        lastDefault = def;
        $hint.text(cfg.hints[$conn.val()] || '');
        $tls.toggle($conn.val() === 'api');
        var viaOk = ['ssh', 'telnet', 'snmp'].indexOf($conn.val()) >= 0;
        $('#scan-via-wrap').toggle(viaOk);
        $('#scan-via').prop('disabled', !viaOk);
        if (typeof refreshVia === 'function') {
            refreshVia();
        }
        refreshSnmp();
    }

    // Hop: urządzenie skanuje ten sam skaner, co pośredniczące - wybór „Kto skanuje” nie ma wtedy znaczenia.
    function refreshVia() {
        $('#scan-probe').prop('disabled', !$('#scan-via').prop('disabled') && $('#scan-via').val() > 0);
    }
    $('#scan-via').on('change', refreshVia);
    refreshVia();

    // Przy wejściu w edycję zapisany port zostaje (np. SSH na 2222) - domyślny wpisujemy tylko w puste pole.
    lastDefault = null;
    refresh(true);
    $type.on('change', function () { refresh(false); });
    $conn.on('change', refreshConnection);
    $snmpVersion.on('change', refreshSnmp);

    $(document).on('submit', '.scan-now-form', function () {
        var $btn = $(this).find('button');
        $btn.prop('disabled', true).html('<i class="fas fa-spinner fa-spin mr-1"></i>' + TE('Zlecam…'));
        $('.scan-now-form button').prop('disabled', true);
    });

    // Skany idą w tle: dopóki coś czeka w kolejce albo się skanuje, co kilka sekund pytamy o stan
    // i odświeżamy stronę, gdy skan się skończy (nie przerywając wypełniania formularza).
    if ($('.js-scan-pending').length) {
        var pendingNote = false;
        var pollTimer = setInterval(function () {
            $.getJSON('index.php?page=agents&poll=1').done(function (res) {
                var busy = false;
                $.each(res.targets || {}, function (id, t) { if (t.queued || t.status === 'running') { busy = true; } });
                if (busy) { return; }
                clearInterval(pollTimer);
                var $active = $(document.activeElement);
                var typing = $active.is('input, textarea, select') && $.trim($('input[name="host"]').val() || '') !== '';
                if (typing) {
                    if (!pendingNote) {
                        pendingNote = true;
                        $('.js-scan-pending').first().after(' <a href="index.php?page=agents#scan-targets" class="small">' + TE('skan zakończony – odśwież') + '</a>');
                    }
                } else {
                    window.location.reload();
                }
            });
        }, 4000);
    }
    $('.scan-now-btn').closest('form').on('submit', function (e) {
        var submitter = e.originalEvent && e.originalEvent.submitter;
        if (submitter && $(submitter).hasClass('scan-now-btn')) {
            // przycisk z name=scan_now musi trafić do POST, więc kopiujemy go do hidden przed zablokowaniem
            $(this).append('<input type="hidden" name="scan_now" value="1">');
            $(submitter).prop('disabled', true).html('<i class="fas fa-spinner fa-spin mr-1"></i>' + TE('Zapisuję…'));
        }
    });
});

// Zakładki widoku szczegółów: aktywna zakładka w adresie (#tab-...), stare kotwice (#vm-ports) otwierają właściwą zakładkę.
$(function () {
    var $tabs = $('.sysmon-tabs');
    if (!$tabs.length) {
        return;
    }
    function openFromHash() {
        var hash = window.location.hash;
        if (!hash || hash.length < 2) {
            return;
        }
        var target = null;
        try { target = document.querySelector(hash); } catch (e) { return; }
        if (!target) {
            return;
        }
        var $pane = $(target).closest('.tab-pane');
        if ($pane.length) {
            $tabs.find('a[data-toggle="pill"][href="#' + $pane.attr('id') + '"]').tab('show');
            if (!$(target).is('.tab-pane')) {
                setTimeout(function () { target.scrollIntoView({ block: 'start' }); }, 200);
            }
        }
    }
    $tabs.on('shown.bs.tab', 'a[data-toggle="pill"]', function (e) {
        if (history.replaceState) {
            history.replaceState(null, '', $(e.target).attr('href'));
        }
        $(document).trigger('sysmon:tab-shown', [$($(e.target).attr('href'))]);
    });
    $(document).on('click', 'a[href^="#tab-"]:not([data-toggle])', function (e) {
        var $link = $tabs.find('a[data-toggle="pill"][href="' + $(this).attr('href') + '"]');
        if ($link.length) {
            e.preventDefault();
            $link.tab('show');
        }
    });
    $(window).on('hashchange', openFromHash);
    openFromHash();
});

// Wykresy historii metryk (Chart.js): linie 2px, jedna oś, pionowy celownik i jeden dymek dla wszystkich serii.
$(function () {
    if (typeof Chart === 'undefined') {
        return;
    }
    var INK = '#52514e', MUTED = '#898781', GRID = '#e1e0d9', AXIS = '#c3c2b7';

    function pad(n) { return n < 10 ? '0' + n : '' + n; }
    function fmtTime(ms, withDate) {
        var d = new Date(ms);
        var time = pad(d.getHours()) + ':' + pad(d.getMinutes());
        return withDate ? pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + ' ' + time : time;
    }
    function fmtValue(v, unit) {
        var rounded = Math.round(v * 10) / 10;
        return (document.documentElement.lang === 'en' ? String(rounded) : String(rounded).replace('.', ',')) + (unit === '%' ? '%' : ' ' + unit);
    }

    var crosshair = {
        id: 'sysmonCrosshair',
        afterDatasetsDraw: function (chart) {
            var active = chart.tooltip && chart.tooltip.getActiveElements ? chart.tooltip.getActiveElements() : [];
            if (!active.length) { return; }
            var x = active[0].element.x, area = chart.chartArea, ctx = chart.ctx;
            ctx.save();
            ctx.beginPath();
            ctx.moveTo(x, area.top);
            ctx.lineTo(x, area.bottom);
            ctx.lineWidth = 1;
            ctx.strokeStyle = AXIS;
            ctx.stroke();
            ctx.restore();
        }
    };

    function buildTable(holder, cfg) {
        var stamps = {};
        cfg.series.forEach(function (s, i) {
            s.data.forEach(function (p) { (stamps[p[0]] = stamps[p[0]] || {})[i] = p[1]; });
        });
        var keys = Object.keys(stamps).map(Number).sort(function (a, b) { return b - a; }).slice(0, 15);
        var table = document.createElement('table');
        table.className = 'table table-sm mb-0';
        var head = table.createTHead().insertRow();
        [T('Czas')].concat(cfg.series.map(function (s) { return s.label; })).forEach(function (label) {
            var th = document.createElement('th');
            th.textContent = label;
            head.appendChild(th);
        });
        var body = table.createTBody();
        keys.forEach(function (ts) {
            var row = body.insertRow();
            row.insertCell().textContent = fmtTime(ts, true);
            cfg.series.forEach(function (s, i) {
                row.insertCell().textContent = stamps[ts][i] === undefined ? '' : fmtValue(stamps[ts][i], cfg.unit);
            });
        });
        holder.appendChild(table);
    }

    function initChart(el) {
        if (el.dataset.ready) { return; }
        var cfg;
        try { cfg = JSON.parse(el.dataset.chart); } catch (e) { return; }
        el.dataset.ready = '1';
        var all = [];
        cfg.series.forEach(function (s) { s.data.forEach(function (p) { all.push(p[0]); }); });
        var min = Math.min.apply(null, all), max = Math.max.apply(null, all);
        var multiDay = (max - min) > 36 * 3600 * 1000;
        var sparse = cfg.series.every(function (s) { return s.data.length < 40; });
        if (min === max) { min -= 3600 * 1000; max += 3600 * 1000; }

        new Chart(el.querySelector('canvas'), {
            type: 'line',
            data: {
                datasets: cfg.series.map(function (s) {
                    return {
                        label: s.label,
                        data: s.data.map(function (p) { return { x: p[0], y: p[1] }; }),
                        borderColor: s.color,
                        backgroundColor: s.color,
                        borderWidth: 2,
                        pointRadius: sparse ? 3 : 0,
                        pointHoverRadius: 5,
                        pointBorderColor: '#fcfcfb',
                        pointBorderWidth: sparse ? 1 : 0,
                        pointHoverBorderColor: '#fcfcfb',
                        pointHoverBorderWidth: 2,
                        tension: 0,
                        spanGaps: true
                    };
                })
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: false,
                interaction: { mode: 'index', intersect: false, axis: 'x' },
                scales: {
                    x: {
                        type: 'linear', min: min, max: max,
                        grid: { display: false },
                        border: { color: AXIS },
                        ticks: { color: MUTED, maxTicksLimit: 7, maxRotation: 0, callback: function (v) { return fmtTime(v, multiDay); } }
                    },
                    y: {
                        beginAtZero: true,
                        max: cfg.max || undefined,
                        grid: { color: GRID },
                        border: { display: false },
                        ticks: { color: MUTED, maxTicksLimit: 6, callback: function (v) { return fmtValue(v, cfg.unit); } }
                    }
                },
                plugins: {
                    legend: {
                        display: cfg.series.length > 1,
                        position: 'bottom',
                        labels: { color: INK, usePointStyle: true, pointStyle: 'line', boxWidth: 24, padding: 14 }
                    },
                    tooltip: {
                        backgroundColor: '#ffffff', borderColor: AXIS, borderWidth: 1,
                        titleColor: MUTED, bodyColor: '#0b0b0b', bodyFont: { weight: '600' },
                        usePointStyle: true, boxWidth: 18, padding: 10,
                        callbacks: {
                            title: function (items) { return items.length ? fmtTime(items[0].parsed.x, true) : ''; },
                            label: function (item) { return ' ' + fmtValue(item.parsed.y, cfg.unit) + '  ' + item.dataset.label; },
                            labelPointStyle: function () { return { pointStyle: 'line', rotation: 0 }; }
                        }
                    }
                }
            },
            plugins: [crosshair]
        });

        var holder = el.parentNode.querySelector('.metric-chart-table .table-responsive');
        if (holder) { buildTable(holder, cfg); }
    }

    function initVisible(root) {
        $(root).find('.metric-chart').each(function () {
            if ($(this).is(':visible')) { initChart(this); }
        });
    }
    initVisible(document);
    $(document).on('sysmon:tab-shown', function (e, $pane) { initVisible($pane); });
});

// Zdjęcia: powiększenie po kliknięciu paska, podgląd kadru suwakiem.
$(function () {
    var $box = null;
    $(document).on('click', 'a.js-lightbox', function (e) {
        e.preventDefault();
        if (!$box) {
            $box = $('<div class="sysmon-lightbox" role="dialog" aria-label="' + TE('Podgląd zdjęcia') + '"><button type="button" class="sysmon-lightbox-close" aria-label="' + TE('Zamknij') + '">&times;</button><figure><img alt=""><figcaption></figcaption></figure></div>').appendTo(document.body);
            $box.on('click', function (ev) {
                if (!$(ev.target).is('img')) { $box.removeClass('open'); }
            });
            $(document).on('keydown', function (ev) {
                if (ev.key === 'Escape') { $box.removeClass('open'); }
            });
        }
        $box.find('img').attr('src', $(this).attr('href'));
        $box.find('figcaption').text($(this).data('caption') || '');
        $box.addClass('open');
    });
    $(document).on('input', '.js-photo-focus', function () {
        $(this).closest('.photo-card').find('.photo-strip img').css('object-position', '50% ' + $(this).val() + '%');
    });
});

// Dane zarządzania: pokazanie hasła na żądanie (tylko administrator) i kopiowanie kliknięciem.
$(function () {
    $(document).on('click', '.js-secret-show', function () {
        var $btn = $(this);
        var $code = $btn.siblings('.js-secret');
        if ($code.data('shown')) {
            $code.text('••••••••').data('shown', false);
            $btn.html('<i class="fas fa-eye mr-1"></i>' + TE('Pokaż'));
            return;
        }
        $.ajax({ url: $code.data('url'), dataType: 'json' })
            .done(function (res) {
                $code.text(res.secret || '(puste)').data('shown', true);
                $btn.html('<i class="fas fa-eye-slash mr-1"></i>' + TE('Ukryj'));
            })
            .fail(function (xhr) {
                var msg = xhr.responseJSON && xhr.responseJSON.error ? xhr.responseJSON.error : T('Nie udało się odczytać hasła.');
                $code.text(msg);
            });
    });
    // Lista wyboru z opcją „inny – wpisz”: pole tekstowe pojawia się tylko przy tej opcji.
    $(document).on('change', '.js-select-other select', function () {
        var other = $(this).val() === '__other';
        $(this).closest('.js-select-other').find('input').toggleClass('d-none', !other).prop('required', other).trigger(other ? 'focus' : 'blur');
    });

    $(document).on('click', '.js-copy, .js-secret', function () {
        var $el = $(this);
        if ($el.is('.js-secret') && !$el.data('shown')) { return; }
        if (navigator.clipboard) {
            navigator.clipboard.writeText($.trim($el.text())).then(function () {
                $el.addClass('copied');
                setTimeout(function () { $el.removeClass('copied'); }, 900);
            });
        }
    });
});

// Szybki podgląd elementu: ikona przy linku do szczegółów otwiera kartę z najważniejszymi danymi (X, Esc albo klik obok zamyka).
$(function () {
    var $card = null, $content = null, request = null, $opener = null;

    function close() {
        if (request) { request.abort(); request = null; }
        if ($card) { $card.removeClass('open'); }
        if ($opener && $opener.length && document.contains($opener[0])) { $opener.trigger('focus'); }
        $opener = null;
    }

    function place(anchor) {
        var rect = anchor.getBoundingClientRect();
        var width = $card.outerWidth(), height = $card.outerHeight();
        var vw = window.innerWidth, vh = window.innerHeight, gap = 8;
        var left = rect.right + gap;
        if (left + width > vw - gap) { left = rect.left - width - gap; }      // nie mieści się z prawej → z lewej
        if (left < gap) { left = Math.max(gap, (vw - width) / 2); }             // wąski ekran → na środku
        var top = Math.min(rect.top - 12, vh - height - gap);
        $card.css({ left: Math.round(left), top: Math.round(Math.max(gap, top)) });
    }

    function open(btn) {
        if (!$card) {
            $card = $('<div class="peek-card" role="dialog" aria-label="' + TE('Szybki podgląd') + '"><button type="button" class="peek-close" aria-label="' + TE('Zamknij podgląd') + '">&times;</button><div class="peek-content"></div></div>').appendTo(document.body);
            $content = $card.find('.peek-content');
            $card.on('click', '.peek-close', close);
        }
        if (request) { request.abort(); }
        // Podgląd otwarty z wnętrza karty zastępuje jej treść, ale zostaje w tym samym miejscu.
        var inside = $.contains($card[0], btn);
        if (!inside) { $opener = $(btn); }
        $content.html('<div class="peek-body text-muted"><i class="fas fa-spinner fa-spin mr-1"></i>' + TE('Wczytywanie…') + '</div>');
        $card.addClass('open');
        if (!inside) { place(btn); }
        var anchor = inside ? null : btn;
        request = $.ajax({ url: 'index.php', data: { page: 'peek', type: $(btn).data('peek-type'), id: $(btn).data('peek-id') }, dataType: 'html' })
            .done(function (html) { $content.html(html); })
            .fail(function (xhr, status) {
                if (status === 'abort') { return; }
                $content.html(xhr.responseText && xhr.status !== 200 && xhr.status < 500 ? xhr.responseText : '<div class="peek-body text-muted">' + TE('Nie udało się wczytać podglądu.') + '</div>');
            })
            .always(function (a, status) {
                if (status === 'abort') { return; }
                request = null;
                $content.find('[data-toggle="tooltip"]').tooltip();
                if (anchor && document.contains(anchor)) { place(anchor); }
                $card.find('.peek-close').trigger('focus');
            });
    }

    $(document).on('click', '.js-peek', function (e) {
        e.preventDefault();
        e.stopPropagation();
        open(this);
    });
    $(document).on('click', function (e) {
        if ($card && $card.hasClass('open') && !$(e.target).closest('.peek-card, .js-peek, .tooltip').length) { close(); }
    });
    $(document).on('keydown', function (e) {
        if (e.key === 'Escape' && $card && $card.hasClass('open')) { close(); }
    });
    $(window).on('resize', function () { if ($card && $card.hasClass('open')) { close(); } });
});

// Wyszukiwarka w górnym pasku: podpowiedzi podczas pisania ("Dashboard :: System"), strzałki + Enter wybierają,
// Enter bez wyboru otwiera pełną stronę wyników. Klawisz "/" przenosi do pola.
$(function () {
    var $input = $('#global-search-input');
    var $list = $('#global-search-list');
    if (!$input.length) {
        return;
    }
    var timer = null, request = null, items = [], active = -1, lastQuery = '';

    function hide() {
        $list.prop('hidden', true).empty();
        $input.attr('aria-expanded', 'false');
        items = [];
        active = -1;
    }

    function mark(text, q) {
        var frag = document.createDocumentFragment();
        var pos = text.toLowerCase().indexOf(q.toLowerCase());
        if (pos < 0 || !q) {
            frag.appendChild(document.createTextNode(text));
            return frag;
        }
        frag.appendChild(document.createTextNode(text.slice(0, pos)));
        var m = document.createElement('mark');
        m.textContent = text.slice(pos, pos + q.length);
        frag.appendChild(m);
        frag.appendChild(document.createTextNode(text.slice(pos + q.length)));
        return frag;
    }

    function setActive(index) {
        active = index;
        $list.children('.global-search-item').each(function (i) {
            $(this).toggleClass('active', i === active).attr('aria-selected', i === active ? 'true' : 'false');
        });
    }

    function render(data) {
        $list.empty();
        items = data.items || [];
        active = -1;
        items.forEach(function (item, i) {
            var a = document.createElement('a');
            a.className = 'global-search-item';
            a.href = item.url;
            a.setAttribute('role', 'option');
            var main = document.createElement('div');
            main.className = 'global-search-main';
            var title = document.createElement('span');
            title.className = 'global-search-title';
            title.appendChild(mark(item.title, data.q));
            var kind = document.createElement('span');
            kind.className = 'global-search-kind';
            kind.textContent = ' :: ' + item.kind;
            main.appendChild(title);
            main.appendChild(kind);
            a.appendChild(main);
            var sub = document.createElement('div');
            sub.className = 'global-search-sub';
            sub.textContent = item.path;
            a.appendChild(sub);
            if (item.hint) {
                var hint = document.createElement('div');
                hint.className = 'global-search-sub';
                hint.appendChild(mark(item.hint, data.q));
                a.appendChild(hint);
            }
            $(a).on('mouseenter', function () { setActive(i); });
            $list.append(a);
        });
        var all = document.createElement('a');
        all.className = 'global-search-all';
        all.href = 'index.php?page=search&q=' + encodeURIComponent(data.q);
        all.textContent = items.length ? T('Pokaż wszystkie wyniki dla „{query}” (Enter)', { query: data.q }) : T('Brak podpowiedzi - Enter przeszuka całą bazę');
        $list.append(all);
        $list.prop('hidden', false);
        $input.attr('aria-expanded', 'true');
    }

    function query() {
        var q = $.trim($input.val());
        if (q.length < 2) {
            hide();
            lastQuery = '';
            return;
        }
        if (q === lastQuery) {
            return;
        }
        lastQuery = q;
        if (request) { request.abort(); }
        request = $.getJSON('index.php', { page: 'search', format: 'json', q: q })
            .done(function (data) {
                if ($.trim($input.val()) === data.q) { render(data); }
            })
            .always(function () { request = null; });
    }

    $input.on('input', function () {
        clearTimeout(timer);
        timer = setTimeout(query, 170);
    });
    $input.on('focus', function () {
        if ($.trim($input.val()).length >= 2 && !items.length) { lastQuery = ''; query(); }
    });
    $input.on('keydown', function (e) {
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            if (!items.length) { return; }
            e.preventDefault();
            var next = active + (e.key === 'ArrowDown' ? 1 : -1);
            if (next < -1) { next = items.length - 1; }
            if (next >= items.length) { next = -1; }
            setActive(next);
        } else if (e.key === 'Enter') {
            if (active >= 0 && items[active]) {
                e.preventDefault();
                window.location.href = items[active].url;
            }
            // bez wybranej podpowiedzi formularz wysyła się normalnie → strona wyników
        } else if (e.key === 'Escape') {
            hide();
        }
    });
    $(document).on('click', function (e) {
        if (!$(e.target).closest('.global-search').length) { hide(); }
    });
    $(document).on('keydown', function (e) {
        if (e.key === '/' && !$(e.target).is('input, textarea, select') && !e.ctrlKey && !e.metaKey) {
            e.preventDefault();
            $input.trigger('focus').trigger('select');
        }
    });
});


// Urządzenie skanowane: po wybraniu firmy pojawiają się projekt / tagi; listy pokazują tylko pozycje tej firmy.
$(function () {
    var $company = $('#scan-assign-company');
    if (!$company.length) {
        return;
    }
    function sync() {
        var company = String($company.val() || '0');
        $('#scan-assign-more').toggle(company !== '0');
        $('.js-scan-assign-filtered').each(function () {
            var $select = $(this);
            $select.children('option').each(function () {
                var owner = String($(this).attr('data-company') || '');
                // pozycja "- bez -" i projekty bez firmy pasują do każdej firmy
                var fits = this.value === '0' || owner === company || (owner === '0' && $select.attr('name') === 'assign_project_id');
                $(this).prop('hidden', !fits).prop('disabled', !fits);
            });
            if ($select.children('option:selected').prop('disabled')) {
                $select.val('0');
            }
        });
    }
    $company.on('change', sync);
    sync();
});


// Wykryte hosty: dwuklik na "Rodzaj / system" albo "Pewność" otwiera okno potwierdzenia przypuszczenia.
$(function () {
    var $modal = $('#guess-modal');
    if (!$modal.length) {
        return;
    }
    $(document).on('dblclick', '.js-guess-edit', function () {
        var $row = $(this).closest('tr');
        var confirmed = String($row.attr('data-confirmed')) === '1';
        var known = ($row.attr('data-kind') || '') !== '' || ($row.attr('data-os') || '') !== '';
        $modal.find('[name="host_id"]').val($row.attr('data-id'));
        $modal.find('.js-guess-host').text($row.attr('data-host') || '');
        $modal.find('[name="device_kind"]').val($row.attr('data-kind') || '');
        $modal.find('[name="os_guess"]').val($row.attr('data-os') || '');
        $modal.find('.js-guess-state').html(confirmed
            ? '<span class="badge badge-success"><i class="fas fa-check mr-1"></i>potwierdzone</span>'
            : (known ? '<span class="badge badge-warning"><i class="fas fa-question mr-1"></i>' + TE('przypuszczenie') + '</span>' : '<span class="badge badge-light border">' + TE('nie wiem') + '</span>'));
        $modal.find('.js-guess-reason').text($row.attr('data-reason') || (known ? '' : T('Skan nie ustalił rodzaju ani systemu – możesz je wpisać.')));
        $modal.find('.js-guess-unconfirm').toggle(confirmed);
        if (window.getSelection) { window.getSelection().removeAllRanges(); }   // dwuklik zaznacza tekst w komórce
        $modal.modal('show');
    });
    $modal.on('shown.bs.modal', function () { $modal.find('[name="device_kind"]').trigger('focus'); });
});


// Filtr globalny w górnym pasku (firma / projekt / tagi): wielokrotny wybór, "wszystkie" = brak zawężenia.
$(function () {
    var $form = $('#scope-filter-form');
    if (!$form.length) {
        return;
    }
    function state() {
        return $form.find('input[type="checkbox"][name]:checked').map(function () { return this.name + '=' + this.value; }).get().join('&');
    }
    var initial = state();
    $form.on('click', '.scope-filter-menu', function (e) { e.stopPropagation(); });      // klik w liście nie zamyka jej
    $form.on('change', '.js-scope-all', function () {
        var $menu = $(this).closest('.scope-filter-menu');
        if (this.checked) {
            $menu.find('input[name]').prop('checked', false);
        } else if (!$menu.find('input[name]:checked').length) {
            this.checked = true;     // "wszystkie" odznacza się przez wybranie konkretnej pozycji
        }
    });
    $form.on('change', 'input[name]', function () {
        var $menu = $(this).closest('.scope-filter-menu');
        $menu.find('.js-scope-all').prop('checked', !$menu.find('input[name]:checked').length);
    });
    $form.on('input', '.scope-filter-search', function () {
        var q = $.trim(this.value).toLowerCase();
        $(this).closest('.scope-filter-menu').find('.scope-filter-options .scope-filter-option').each(function () {
            $(this).toggle(!q || $(this).text().toLowerCase().indexOf(q) !== -1);
        });
    });
    // Zamknięcie listy po zmianie wyboru = zastosowanie filtra (bez dodatkowego klikania "Zastosuj").
    $form.on('hidden.bs.dropdown', '.scope-filter-item', function () {
        if (state() !== initial) {
            initial = state();
            $form.trigger('submit');
        }
    });
});


// Podatności (CVE): znaczek na liście otwiera okno ze szczegółami urządzenia (co to za podatność, zagrożenie, jak usunąć).
jQuery(function ($) {
    $(document).on('click', '.js-cve-open', function (event) {
        if (event.ctrlKey || event.metaKey || event.shiftKey) { return; }     // nowa karta / okno: zwykły odsyłacz
        event.preventDefault();
        var href = $(this).attr('href');
        var $modal = $('#cve-modal');
        if (!$modal.length) {
            $modal = $(
                '<div class="modal fade" id="cve-modal" tabindex="-1" role="dialog" aria-labelledby="cve-modal-title" aria-hidden="true">' +
                '<div class="modal-dialog modal-xl" role="document"><div class="modal-content">' +
                '<div class="modal-header"><h5 class="modal-title" id="cve-modal-title"><i class="fas fa-shield-alt mr-2"></i>' + TE('Podatności (CVE)') + '</h5>' +
                '<a class="btn btn-sm btn-default ml-auto mr-2 js-cve-full" href="#">' + TE('Otwórz jako stronę') + '</a>' +
                '<button type="button" class="close ml-0" data-dismiss="modal" aria-label="' + TE('Zamknij') + '"><span aria-hidden="true">&times;</span></button></div>' +
                '<div class="modal-body"></div></div></div></div>'
            ).appendTo('body');
        }
        $modal.find('.js-cve-full').attr('href', href);
        $modal.find('.modal-body').html('<p class="text-muted mb-0"><i class="fas fa-spinner fa-spin mr-1"></i>' + TE('Wczytuję…') + '</p>');
        $modal.modal('show');
        $.get(href + '&fragment=1').done(function (html) {
            $modal.find('.modal-body').html(html);
        }).fail(function () {
            $modal.find('.modal-body').html('<p class="text-danger mb-0">' + TE('Nie udało się wczytać szczegółów – otwórz je jako stronę.') + '</p>');
        });
    });
});

/* Okienko „O programie”: wysyłka sugestii bez przeładowania strony */
(function () {
    var form = document.getElementById('about-form');
    if (!form) { return; }
    var result = document.getElementById('about-result');
    var text = document.getElementById('about-text');
    var button = form.querySelector('[type="submit"]');
    function mailto() {
        return 'mailto:' + form.dataset.mail + '?subject=' + encodeURIComponent(form.dataset.subject) + '&body=' + encodeURIComponent(text.value);
    }
    function show(kind, message, withLink) {
        result.textContent = '';
        var box = document.createElement('div');
        box.className = 'alert alert-' + kind + ' mb-0';
        box.textContent = message;
        if (withLink) {
            var link = document.createElement('a');
            link.href = mailto();
            link.className = 'd-block';
            link.textContent = T('Wyślij ze swojego programu pocztowego');
            box.appendChild(link);
        }
        result.appendChild(box);
    }
    // Przy każdym otwarciu: adres z zalogowanego konta (przeglądarka potrafi wstawić własny albo zostawić pusty).
    $('#about-modal').on('show.bs.modal', function () {
        var reply = document.getElementById('about-reply');
        if (reply) { reply.value = reply.defaultValue; }
        result.textContent = '';
    });
    form.addEventListener('submit', function (event) {
        event.preventDefault();
        if (form.dataset.ready !== '1') {
            window.location.href = mailto();
            return;
        }
        button.disabled = true;
        result.textContent = T('Wysyłanie…');
        fetch(form.action, { method: 'POST', body: new FormData(form), credentials: 'same-origin' })
            .then(function (response) { return response.json().then(function (data) { return { status: response.status, data: data }; }); })
            .then(function (answer) {
                show(answer.data.ok ? 'success' : 'danger', answer.data.message, answer.status === 502);
                if (answer.data.ok) { text.value = ''; }
            })
            .catch(function () { show('danger', T('Nie udało się wysłać wiadomości.'), true); })
            .then(function () { button.disabled = false; });
    });
})();

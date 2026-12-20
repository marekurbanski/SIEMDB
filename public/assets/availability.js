// Oś czasu dostępności w szczegółach elementu: podpowiedź z dokładnym czasem pod kursorem
// i przełączanie zakresu (24 h / 7 dni / 30 dni) bez przeładowania strony.
$(function () {
    var $tip = null;

    function pad(n) { return n < 10 ? '0' + n : '' + n; }
    function fmt(ts) {
        var d = new Date(ts * 1000), now = new Date();
        var time = pad(d.getHours()) + ':' + pad(d.getMinutes());
        return d.toDateString() === now.toDateString() ? time : pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + ' ' + time;
    }
    function esc(text) {
        return String(text == null ? '' : text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }
    function tip() {
        if (!$tip) {
            $tip = $('<div class="avail-tip" role="status"></div>').appendTo(document.body);
        }
        return $tip;
    }
    function hideTip($track) {
        if ($tip) { $tip.hide(); }
        if ($track) {
            $track.find('.avail-cursor').hide();
            $track.find('.avail-seg.is-hover').removeClass('is-hover');
        }
    }
    // Odcinek pod danym punktem osi; "nie odpowiada" jest rysowane na wierzchu, więc ma pierwszeństwo.
    function segmentAt($track, clientX, clientY) {
        var found = null;
        $track.children('.avail-seg').each(function () {
            var r = this.getBoundingClientRect();
            if (clientX >= r.left && clientX <= r.right) { found = this; }
        });
        return found;
    }
    function show($track, clientX, clientY) {
        var rect = $track[0].getBoundingClientRect();
        var ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
        var from = parseInt($track.data('from'), 10), to = parseInt($track.data('to'), 10);
        var ts = Math.round(from + ratio * (to - from));
        var seg = segmentAt($track, clientX, clientY);
        var $cursor = $track.find('.avail-cursor');
        if (!$cursor.length) { $cursor = $('<div class="avail-cursor"></div>').appendTo($track); }
        $cursor.css('left', (ratio * 100) + '%').show();
        $track.find('.avail-seg.is-hover').removeClass('is-hover');
        var html = '<div class="avail-tip-time">' + esc(fmt(ts)) + '</div>';
        if (seg) {
            var $seg = $(seg).addClass('is-hover');
            var cls = (seg.className.match(/avail-seg-(up|down|paused)/) || [])[0] || 'avail-seg-none';
            html += '<div class="avail-tip-state"><span class="avail-swatch ' + cls + '"></span>' + esc($seg.data('state')) + '</div>'
                + '<div>' + esc($seg.data('when')) + ' · ' + esc($seg.data('duration')) + '</div>'
                + ($seg.data('extra') ? '<div class="avail-tip-extra">' + esc($seg.data('extra')) + '</div>' : '');
        } else {
            html += '<div class="avail-tip-state"><span class="avail-swatch avail-seg-none"></span>' + TE('brak sprawdzenia') + '</div>'
                + '<div class="avail-tip-extra">' + TE('w tym czasie element nie był skanowany') + '</div>';
        }
        var $t = tip().html(html).show();
        var w = $t.outerWidth(), h = $t.outerHeight();
        var left = Math.min(window.innerWidth - w - 8, Math.max(8, clientX + 14));
        var top = rect.top - h - 8;
        if (top < 8) { top = rect.bottom + 8; }
        $t.css({ left: left, top: top });
    }

    $(document).on('mousemove', '.avail-track', function (e) { show($(this), e.clientX, e.clientY); });
    $(document).on('mouseleave blur', '.avail-track', function () { hideTip($(this)); });
    // Klawiatura: strzałki przesuwają wskaźnik po osi (krok 1% zakresu).
    $(document).on('keydown', '.avail-track', function (e) {
        if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') { return; }
        e.preventDefault();
        var $track = $(this), rect = this.getBoundingClientRect();
        var pos = $track.data('kbd-pos');
        pos = Math.max(0, Math.min(1, (pos == null ? 1 : pos) + (e.key === 'ArrowLeft' ? -0.01 : 0.01)));
        $track.data('kbd-pos', pos);
        show($track, rect.left + pos * rect.width, rect.top);
    });

    $(document).on('click', '.avail-ranges a[data-avail-range]', function (e) {
        var $panel = $(this).closest('.avail-panel');
        var url = $panel.data('avail-url');
        if (!url) { return; }
        e.preventDefault();
        hideTip(null);
        $panel.addClass('is-loading');
        $.get(url, { range: $(this).data('avail-range') })
            .done(function (html) {
                var $new = $($.parseHTML($.trim(html))).filter('.avail-panel');
                if ($new.length) { $panel.replaceWith($new); } else { $panel.removeClass('is-loading'); }
            })
            .fail(function () { window.location.href = e.currentTarget.href; });
    });
});

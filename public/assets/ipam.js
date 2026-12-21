// IPAM sieci: dymek przy adresie (najazd kursorem) z przyciskami Rezerwuj / Zwolnij.
(function () {
    if (typeof $ === 'undefined') {
        return;
    }
    var labels = { busy: T('zajęty'), reserved: T('zarezerwowany'), free: T('wolny'), edge: T('adres sieci / rozgłoszeniowy (nie do przydziału)') };

    function dataFor($ipam) {
        try {
            return JSON.parse($ipam.find('.js-ipam-data').first().text() || '{}');
        } catch (e) {
            return {};
        }
    }

    function actionForm($ipam, action, ip, text, cls) {
        var $form = $('<form method="post" action="network_address.php" class="d-inline mr-1">');
        $form.append($('<input type="hidden" name="csrf">').val($ipam.data('csrf')));
        $form.append($('<input type="hidden" name="network_id">').val($ipam.data('network')));
        $form.append($('<input type="hidden" name="return">').val($ipam.data('return')));
        $form.append($('<input type="hidden" name="ip">').val(ip));
        $form.append($('<input type="hidden" name="action">').val(action));
        $form.append($('<button type="submit" class="btn btn-xs ' + cls + '">').text(text));
        return $form;
    }

    function fill($tip, $ipam, info) {
        $tip.empty();
        $tip.append($('<div class="font-weight-bold mb-1">').append($('<code>').text(info.ip)).append(' · ' + (labels[info.class] || info.class)));
        if (info.gateway) {
            $tip.append($('<div class="small">').text(T('Brama domyślna')));
        }
        (info.members || []).forEach(function (m) {
            var line = $('<div class="small">');
            if (m.url) {
                line.append($('<a>').attr('href', m.url).text(m.label));
            } else {
                line.append(document.createTextNode(m.label));
            }
            line.append($('<span class="text-muted">').text(' · ' + m.source + (m.mac ? ' · ' + m.mac : '')));
            $tip.append(line);
        });
        if (info.manual && (info.label || info.comment)) {
            $tip.append($('<div class="small mt-1">').text(T('Ręczny wpis') + ': ' + (info.label || '') + (info.comment ? ' – ' + info.comment : '')));
        }
        if (info.reserved) {
            $tip.append($('<div class="small mt-1">').text(T('Rezerwacja') + ': ' + (info.reservedBy || '?') + (info.reservedAt ? ', ' + info.reservedAt : '')));
        }
        if (info.canComment) {
            var $cform = $('<form method="post" action="network_address.php" class="mt-2">');
            $cform.append($('<input type="hidden" name="csrf">').val($ipam.data('csrf')));
            $cform.append($('<input type="hidden" name="network_id">').val($ipam.data('network')));
            $cform.append($('<input type="hidden" name="return">').val($ipam.data('return')));
            $cform.append($('<input type="hidden" name="ip">').val(info.ip));
            $cform.append($('<input type="hidden" name="action" value="comment">'));
            $cform.append($('<label class="small mb-0">').text(T('Komentarz')));
            $cform.append($('<div class="input-group input-group-sm">')
                .append($('<input type="text" name="comment" class="form-control" maxlength="500">').val(info.comment || ''))
                .append($('<div class="input-group-append">').append($('<button type="submit" class="btn btn-default">').text(T('Zapisz'))))
            );
            $tip.append($cform);
        }
        if (info.canReserve || info.canRelease) {
            var $actions = $('<div class="mt-2">');
            if (info.canReserve) {
                $actions.append(actionForm($ipam, 'reserve', info.ip, T('Rezerwuj'), 'btn-primary'));
            }
            if (info.canRelease) {
                $actions.append(actionForm($ipam, 'release', info.ip, T('Zwolnij rezerwację'), 'btn-outline-secondary'));
            }
            $tip.append($actions);
        }
    }

    // Dymek znika z opóźnieniem, żeby dało się przejechać kursorem na przyciski.
    var hideTimer = null;
    function scheduleHide($tip) {
        clearTimeout(hideTimer);
        hideTimer = setTimeout(function () { $tip.prop('hidden', true); }, 400);
    }

    $(document).on('mouseenter', '.ipam-cell', function () {
        clearTimeout(hideTimer);
        var $cell = $(this);
        var $ipam = $cell.closest('.ipam');
        var info = dataFor($ipam)[$cell.data('ip')];
        var $tip = $ipam.find('.ipam-tip').first();
        if (!info) {
            return;
        }
        fill($tip, $ipam, info);
        var cell = $cell.position();
        var left = cell.left + $cell.outerWidth() + 4;
        if (left + 290 > $ipam.width()) {
            left = Math.max(0, cell.left - 290);
        }
        $tip.css({ left: left, top: Math.max(0, cell.top - 10) }).prop('hidden', false);
    });

    $(document).on('mouseleave', '.ipam-cell', function () {
        scheduleHide($(this).closest('.ipam').find('.ipam-tip').first());
    });

    $(document).on('mouseenter', '.ipam-tip', function () {
        clearTimeout(hideTimer);
    });

    $(document).on('mouseleave', '.ipam-tip', function () {
        scheduleHide($(this));
    });

    $(document).on('change', '.js-ipam-block', function () {
        // Zostajemy w edycji sieci, przy siatce adresów.
        window.location.href = 'index.php?' + $(this.form).serialize() + '#network-members';
    });
})();

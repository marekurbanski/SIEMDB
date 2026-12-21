// Agent relay: przełącznik trybu w formularzu pobierania i kółko podczas budowania paczki ZIP.
(function () {
    if (typeof $ === 'undefined') {
        return;
    }
    var $form = $('#relay-download');
    if (!$form.length) {
        return;
    }

    function syncMode() {
        var listen = $form.find('.js-relay-mode').val() === 'listen';
        $form.find('.js-relay-listen').prop('hidden', !listen);
        $form.find('.js-relay-uplink').prop('hidden', listen);
        $form.find('input[name="port"]').prop('required', listen);
        $form.find('input[name="portal_host"], input[name="portal_port"]').prop('required', !listen);
    }
    $form.find('.js-relay-mode').on('change', syncMode);
    syncMode();

    // Jednorazowy link: polecenie do wklejenia na hoście (curl albo wget, paczka tar.gz, potem install.sh).
    var $box = $('.js-relay-linkbox');
    var link = null;
    function shellQuote(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
    function renderCommands() {
        if (!link) { return; }
        var base = $.trim($box.find('.js-relay-linkbase').val()).replace(/\/+$/, '');
        var url = base + '/' + link.path + '&f=tgz';
        var host = '';
        try { host = new URL(base).hostname; } catch (e) { host = ''; }
        $box.find('.js-relay-linklocal').toggleClass('d-none', !/^(localhost|127\.|\[?::1\]?$)/.test(host));
        var tail = ' | tar xz && sh ' + link.dir + '/install.sh';
        $box.find('.js-relay-cmd-curl').val('curl -fsSk ' + shellQuote(url) + tail);
        $box.find('.js-relay-cmd-wget').val('wget -qO- --no-check-certificate ' + shellQuote(url) + tail);
    }
    $box.find('.js-relay-linkbase').on('input', renderCommands);
    $box.on('click', '.js-relay-copy', function () {
        var input = $(this).closest('.input-group').find('input')[0];
        input.select();
        var done = function () { $(input).addClass('is-valid'); setTimeout(function () { $(input).removeClass('is-valid'); }, 1500); };
        if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(input.value).then(done); } else { document.execCommand('copy'); done(); }
    });
    $form.find('.js-relay-link').on('click', function () {
        var el = $form[0];
        if (!el.reportValidity()) { return; }
        var $btn = $(this);
        var $err = $form.find('.js-relay-error');
        $err.text('');
        $btn.prop('disabled', true);
        $form.find('.js-relay-link-spin').removeClass('d-none');
        var data = new FormData(el);
        data.append('link', '1');
        fetch($form.attr('action'), { method: 'POST', body: data, credentials: 'same-origin' })
            .then(function (resp) {
                return resp.json().catch(function () { return {}; }).then(function (j) {
                    if (!resp.ok || !j.ok) { throw new Error(j.error || T('Błąd {code}', { code: resp.status })); }
                    return j;
                });
            })
            .then(function (j) {
                link = j;
                var $base = $box.find('.js-relay-linkbase');
                if (!$base.val()) { $base.val($box.data('base') || window.location.origin); }
                $box.find('.js-relay-linkexp').text(j.expires);
                $box.prop('hidden', false);
                renderCommands();
            })
            .catch(function (err) { $err.text(err.message || T('Nie udało się przygotować paczki')); })
            .finally(function () {
                $btn.prop('disabled', false);
                $form.find('.js-relay-link-spin').addClass('d-none');
            });
    });

    $form.on('submit', function (e) {
        e.preventDefault();
        var $btn = $form.find('.js-relay-submit');
        var $err = $form.find('.js-relay-error');
        $err.text('');
        $btn.prop('disabled', true);
        $form.find('.js-relay-spin').removeClass('d-none');
        $form.find('.js-relay-icon').addClass('d-none');
        $form.find('.js-relay-label').text(T('Przygotowuję paczkę…'));

        fetch($form.attr('action'), { method: 'POST', body: new FormData(this), credentials: 'same-origin' })
            .then(function (resp) {
                if (!resp.ok) {
                    return resp.json().catch(function () { return {}; }).then(function (j) {
                        throw new Error(j.error || T('Błąd {code}', { code: resp.status }));
                    });
                }
                var name = 'sysmon-relay.zip';
                var cd = resp.headers.get('Content-Disposition') || '';
                var m = /filename="([^"]+)"/.exec(cd);
                if (m) { name = m[1]; }
                return resp.blob().then(function (blob) { return { blob: blob, name: name }; });
            })
            .then(function (file) {
                var url = URL.createObjectURL(file.blob);
                var a = document.createElement('a');
                a.href = url;
                a.download = file.name;
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
                window.location.reload();
            })
            .catch(function (err) {
                $err.text(err.message || T('Nie udało się pobrać paczki.'));
            })
            .finally(function () {
                $btn.prop('disabled', false);
                $form.find('.js-relay-spin').addClass('d-none');
                $form.find('.js-relay-icon').removeClass('d-none');
                $form.find('.js-relay-label').text(T('Pobierz ZIP'));
            });
    });
})();

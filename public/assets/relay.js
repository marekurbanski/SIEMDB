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

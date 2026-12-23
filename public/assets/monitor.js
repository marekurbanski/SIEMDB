// Dzwonek i gwiazdka przy wartościach, filtr zakładki „Monitorowanie” oraz formularze powiadomień i harmonogramów.
(function () {
    var box = null, owner = null;

    function close() {
        if (box) { box.remove(); box = null; }
        if (owner) { owner.focus(); owner = null; }
    }
    function send(button, action, form) {
        var data = form ? new FormData(form) : new FormData();
        data.append('csrf', window.SYSMON.csrf);
        data.append('action', action);
        ['type', 'id', 'key'].forEach(function (name) { data.append(name, button.dataset[name]); });
        return fetch('index.php?page=monitor', {method: 'POST', body: data, credentials: 'same-origin'}).then(function (response) {
            return response.json().then(function (json) { if (!json.ok) { throw new Error(json.error); } });
        });
    }
    function done() {
        // Zakładki trzymają się w adresie (#), więc po przeładowaniu użytkownik zostaje w tym samym miejscu.
        window.location.reload();
    }
    function open(button) {
        close();
        owner = button;
        box = document.createElement('div');
        box.className = 'monitor-popup';
        box.setAttribute('role', 'dialog');
        box.textContent = '…';
        document.body.appendChild(box);
        var query = new URLSearchParams({page: 'monitor', type: button.dataset.type, id: button.dataset.id, key: button.dataset.key});
        fetch('index.php?' + query, {credentials: 'same-origin'}).then(function (response) { return response.text(); }).then(function (html) {
            if (!box || owner !== button) { return; }
            box.innerHTML = html;
            place(button);
            var first = box.querySelector('input');
            if (first) { first.focus(); }
        });
        place(button);
    }
    function place(button) {
        var rect = button.getBoundingClientRect(), width = 0, height = box.offsetHeight;
        // Na telefonie strona bywa szersza niż ekran, więc liczy się widoczny fragment.
        var view = window.visualViewport, x = view ? view.offsetLeft : 0, visible = view ? view.width : window.innerWidth;
        box.style.maxWidth = (visible - 16) + 'px';
        width = box.offsetWidth;
        var left = Math.max(x + 8, Math.min(rect.left, x + visible - width - 8));
        var top = rect.bottom + 6;
        if (top + height > window.innerHeight - 8) { top = Math.max(8, Math.min(rect.top - height - 6, window.innerHeight - height - 8)); }
        box.style.left = left + 'px';
        box.style.top = top + 'px';
    }

    document.addEventListener('click', function (event) {
        var bell = event.target.closest('.monitor-bell'), star = event.target.closest('.monitor-star');
        if (bell) {
            event.preventDefault();
            event.stopPropagation();
            if (owner === bell) { close(); } else { open(bell); }
            return;
        }
        if (star) {
            event.preventDefault();
            star.disabled = true;
            send(star, 'star').then(done, function (error) { star.disabled = false; window.alert(error.message); });
            return;
        }
        if (!box) { return; }
        if (event.target.closest('.js-monitor-close')) { close(); return; }
        if (event.target.closest('.js-monitor-delete')) { send(owner, 'delete').then(done, fail); return; }
        if (!box.contains(event.target)) { close(); }
    }, true);
    function fail(error) {
        var line = box && box.querySelector('.monitor-error');
        if (line) { line.textContent = error.message; line.hidden = false; }
    }
    document.addEventListener('submit', function (event) {
        if (!event.target.classList.contains('monitor-form')) { return; }
        event.preventDefault();
        send(owner, 'save', event.target).then(done, fail);
    });
    document.addEventListener('input', function (event) {
        // Wpisanie wartości od razu zaznacza jej warunek.
        if (event.target.classList.contains('js-monitor-value') && event.target.value !== '') {
            event.target.closest('.monitor-op').querySelector('input[type="checkbox"]').checked = true;
        }
    });
    document.addEventListener('keydown', function (event) { if (event.key === 'Escape' && box) { close(); } });

    // Zakładka „Monitorowanie”: szukanie i tylko monitorowane.
    var filter = document.querySelector('.js-monitor-filter'), only = document.querySelector('.js-monitor-only');
    if (filter && only) {
        var apply = function () {
            var text = filter.value.trim().toLowerCase();
            document.querySelectorAll('.monitor-group').forEach(function (group) {
                var shown = 0;
                group.querySelectorAll('tbody tr').forEach(function (row) {
                    var ok = (!text || row.textContent.toLowerCase().indexOf(text) >= 0) && (!only.checked || row.dataset.monitored);
                    row.hidden = !ok;
                    shown += ok ? 1 : 0;
                });
                group.hidden = shown === 0;
            });
        };
        filter.addEventListener('input', apply);
        only.addEventListener('change', apply);
    }

    // Powiadomienie: pola zależne od sposobu wysyłki i wstawianie pól w miejscu kursora.
    var form = document.getElementById('notification-form');
    if (form) {
        var channel = document.getElementById('n-channel'), format = document.getElementById('n-format'), last = document.getElementById('n-body');
        var sync = function () {
            form.querySelectorAll('[data-channel]').forEach(function (part) {
                part.hidden = part.dataset.channel.split(' ').indexOf(channel.value) < 0;
            });
            var raw = channel.value === 'post' && format.value === 'raw';
            form.querySelector('.js-raw').hidden = !raw;
            form.querySelector('.js-params').hidden = raw;
        };
        channel.addEventListener('change', sync);
        format.addEventListener('change', sync);
        sync();
        form.addEventListener('focusin', function (event) { if (event.target.classList.contains('js-fill')) { last = event.target; } });
        form.querySelectorAll('.js-field').forEach(function (button) {
            button.addEventListener('click', function () {
                if (last.offsetParent === null) { last = Array.from(form.querySelectorAll('.js-fill')).filter(function (el) { return el.offsetParent !== null; })[0]; }
                last.setRangeText(button.dataset.field, last.selectionStart, last.selectionEnd, 'end');
                last.focus();
            });
        });
    }

    // Harmonogram: składanie wiersza z dni i godzin oraz podgląd tygodnia.
    var rules = document.getElementById('s-rules');
    if (rules) {
        var timer = null;
        var preview = function () {
            clearTimeout(timer);
            timer = setTimeout(function () {
                fetch('index.php?' + new URLSearchParams({page: 'schedules', action: 'preview', rules: rules.value}), {credentials: 'same-origin'})
                    .then(function (response) { return response.text(); }).then(function (html) { document.getElementById('schedule-preview').innerHTML = html; });
            }, 350);
        };
        rules.addEventListener('input', preview);
        var allDay = document.getElementById('s-allday'), fromInput = document.getElementById('s-from'), toInput = document.getElementById('s-to');
        var cronOut = document.getElementById('s-cron-preview'), addButton = document.querySelector('.js-schedule-add');
        // Wiersze crona z zaznaczonych dni i godzin (cały dzień = bez godzin).
        var built = function () {
            var days = Array.from(document.querySelectorAll('.js-day:checked')).map(function (box) { return box.value; });
            if (!days.length) { return []; }
            var week = days.length === 7 ? '*' : days.join(',');
            if (allDay.checked) { return ['* * * * ' + week]; }
            var from = fromInput.value.split(':').map(Number), to = toInput.value.split(':').map(Number);
            if (from.length < 2 || to.length < 2 || isNaN(from[0]) || isNaN(to[0])) { return []; }
            var start = from[0] * 60 + from[1], end = to[0] * 60 + to[1];
            if (start === end) { return []; }
            var next = days.length === 7 ? '*' : days.map(function (d) { return d % 7 + 1; }).join(',');
            return end > start ? range(start, end, week) : range(start, 1440, week).concat(range(0, end, next));     // po północy: kolejny dzień
        };
        var refresh = function () {
            fromInput.disabled = toInput.disabled = allDay.checked;
            var lines = built();
            cronOut.textContent = lines.length ? lines.join('\n') : '—';
            addButton.disabled = !lines.length;
        };
        [allDay, fromInput, toInput].concat(Array.from(document.querySelectorAll('.js-day'))).forEach(function (el) {
            el.addEventListener('change', refresh);
            el.addEventListener('input', refresh);
        });
        refresh();
        addButton.addEventListener('click', function () {
            var lines = built();
            if (!lines.length) { return; }
            rules.value = (rules.value.trim() + '\n' + lines.join('\n')).trim();
            preview();
        });
    }
    /** Minuty [start, end) jako wiersze crona. */
    function range(start, end, week) {
        var lines = [], hour = Math.floor(start / 60), last = Math.floor(end / 60), m1 = start % 60, m2 = end % 60;
        if (start >= end) { return lines; }
        if (hour === last) { return [span(m1, m2 - 1) + ' ' + hour + ' * * ' + week]; }
        if (m1) { lines.push(span(m1, 59) + ' ' + hour + ' * * ' + week); hour++; }
        if (hour <= last - 1) { lines.push('* ' + span(hour, last - 1) + ' * * ' + week); }
        if (m2) { lines.push(span(0, m2 - 1) + ' ' + last + ' * * ' + week); }
        return lines;
    }
    function span(from, to) { return from === to ? String(from) : from + '-' + to; }
})();

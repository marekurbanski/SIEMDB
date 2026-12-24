/* Wykres Gantta zadań: skala godzin / dni / tygodni / miesięcy, filtry, zmiana terminów i kolejności myszą.
   Czas liczony w dniach od epoki (UTC) jako ułamki - bez stref i zmian czasu. Koniec jest chwilą, do której zadanie trwa (wyłącznie). */
$(function () {
    'use strict';

    var DAY = 86400000;
    var HALF = 1 / 48;
    var MONTHS = [T('sty'), T('lut'), T('mar'), T('kwi'), T('maj'), T('cze'), T('lip'), T('sie'), T('wrz'), T('paź'), T('lis'), T('gru')];
    var WEEKDAYS = [T('niedz.'), T('pon.'), T('wt.'), T('śr.'), T('czw.'), T('pt.'), T('sob.')];
    var SCALES = { hour: 36 * 48, day: 28, week: 9, month: 2.6 };      // szerokość jednego dnia w pikselach
    var MARGIN = { day: 10, week: 21, month: 60 };      // dni zapasu przed pierwszym i za ostatnim zadaniem
    var HOUR_DAYS = 7;                                  // skala godzin pokazuje tydzień naraz - cały projekt miałby setki tysięcy pikseli
    var LIMIT = 5 * 366;                                // literówka w roku nie może rozciągnąć wykresu na stulecia

    function pad(n) { return ('0' + n).slice(-2); }
    function snap(value) { return Math.round(value * 48) / 48; }
    /* "2026-12-18 08:30" → dni; sama data to początek dnia, a jako koniec - koniec dnia. */
    function parse(text, isEnd) {
        if (!text) { return null; }
        var p = text.split(/[- :]/);
        return Math.round(Date.UTC(+p[0], +p[1] - 1, +p[2]) / DAY) + (p.length > 3 ? (+p[3] * 60 + +p[4]) / 1440 : (isEnd ? 1 : 0));
    }
    function dateText(day) {
        var d = new Date(Math.floor(day + 1e-6) * DAY);
        return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate());
    }
    function format(value, isEnd) {
        if (value === null) { return ''; }
        var halves = Math.round((value - Math.floor(value + 1e-6)) * 48);
        if (halves === 0) { return dateText(isEnd ? value - 1 : value); }
        return dateText(value) + ' ' + pad(Math.floor(halves / 2)) + ':' + (halves % 2 ? '30' : '00');
    }
    function normalize(text) {
        return text.toLowerCase().replace(/ł/g, 'l').normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    }
    function storedScale() {
        try { return SCALES[localStorage.getItem('sysmon-gantt-scale')] ? localStorage.getItem('sysmon-gantt-scale') : 'week'; } catch (e) { return 'week'; }
    }

    $('.js-gantt').each(function () {
        var $root = $(this);
        var data = JSON.parse($root.find('script[type="application/json"]').text());
        var $scroll = $root.find('.gantt-scroll');
        var $status = $root.find('.js-gantt-status-line');
        var loaded = Date.now();
        // Szkic (plan naprawczy): zmiany myszą nie idą do bazy, tylko zdarzeniem gantt:change do strony; oś mieści cały plan na szerokość.
        var draft = !!data.draft;
        var scale = draft ? 'day' : storedScale();
        var from = 0;
        var to = 1;
        var px = 1;
        var hourStart = null;       // pierwszy dzień widoczny w skali godzin
        var extraLeft = 0;          // dni dosunięte przy przewijaniu do lewego / prawego brzegu
        var extraRight = 0;
        var extending = false;
        var lastWidth = 0;
        var drag = null;

        function now() { return parse(data.now, false) + (Date.now() - loaded) / DAY; }

        function prepare(task) {
            task.from = parse(task.start, false);
            task.to = parse(task.end, true);
            task.wholeEnd = task.end.length === 10;
            task.key = normalize([task.title].concat(task.people, task.devices).join(' '));
            return task;
        }
        data.tasks.forEach(prepare);

        function taskById(id) { return data.tasks.filter(function (task) { return task.id === +id; })[0]; }

        function visible() {
            var words = normalize($root.find('.js-gantt-search').val() || '').split(/\s+/).filter(Boolean);
            var project = $root.find('.js-gantt-project').val() || '';
            var status = $root.find('.js-gantt-status').val();
            return data.tasks.filter(function (task) {
                return (!project || String(task.projectId) === project)
                    && (!status || (status === 'open' ? task.status !== 'done' : task.status === status))
                    && words.every(function (word) { return task.key.indexOf(word) !== -1; });
            });
        }

        function describe(task) {
            var lines = [task.title, draft ? task.sub : data.statuses[task.status] + ' · ' + task.progress + '%' + (task.late ? ' · ' + T('po terminie') : '')];
            lines.push((task.start || T('bez daty startu')) + ' – ' + (task.end || T('bezterminowo')));
            if (task.parentNames.length) { lines.push(T('Nadrzędne: {names}', { names: task.parentNames.join(', ') })); }
            if (task.people.length) { lines.push(T('Osoby: {names}', { names: task.people.join(', ') })); }
            if (task.devices.length) { lines.push(T('Urządzenia: {names}', { names: task.devices.join(', ') })); }
            return lines.join('\n');
        }

        function place($el, start, end) {
            return $el.css({ left: (start - from) * px, width: Math.max(0, (end - start) * px) });
        }
        /* Zakres rysowany: bez startu - ostatni dzień; bez końca - do krawędzi wykresu. */
        function shownFrom(task) { return task.from === null ? task.to - 1 : task.from; }
        function shownTo(task) { return task.to === null ? Math.max(to, task.from + 1) : task.to; }

        function placeBar($bar, task) {
            var start = Math.max(shownFrom(task), from);
            var end = Math.min(shownTo(task), to);
            place($bar, start, Math.max(end, start));
            var width = (end - start) * px;
            $bar.toggleClass('gantt-narrow', width < 30);
            $bar.find('.gantt-label').text(draft ? (width > 60 ? task.label : '') : width > 110 ? data.statuses[task.status] + ' · ' + task.progress + '%' : (width > 38 ? task.progress + '%' : ''));
        }

        function bar(task) {
            var $bar = $('<a class="gantt-bar" draggable="false"></a>').addClass('gantt-' + task.status).toggleClass('gantt-open', task.to === null)
                .attr({ href: task.url, 'data-task': task.id, 'aria-label': describe(task).replace(/\n/g, ', ') });
            var cutStart = shownFrom(task) < from;
            var cutEnd = task.to !== null && task.to > to;
            if (cutStart) { $bar.attr('data-cut-start', ''); }
            if (cutEnd) { $bar.attr('data-cut-end', ''); }
            // Część wykonana liczona od całego zadania, także gdy widać tylko jego fragment.
            var start = Math.max(shownFrom(task), from);
            var end = Math.min(shownTo(task), to);
            var done = (shownFrom(task) + (shownTo(task) - shownFrom(task)) * task.progress / 100 - start) / (end - start) * 100;
            $('<span class="gantt-part"></span>').css('width', Math.max(0, Math.min(100, done)) + '%').appendTo($bar);
            $bar.append('<span class="gantt-label"></span>');
            if (task.canEdit) {
                $bar.addClass('gantt-editable');
                if (!cutStart) { $bar.append('<span class="gantt-edge gantt-edge-start" data-edge="start"></span>'); }
                if (!cutEnd) { $bar.append('<span class="gantt-edge gantt-edge-end" data-edge="end"></span>'); }
            }
            placeBar($bar, task);
            return $bar;
        }

        function taskRow(task, width) {
            var $sub = $('<span class="gantt-sub"></span>').text(draft ? task.sub : data.statuses[task.status] + ' · ' + task.progress + '%');
            if (task.late) { $sub.append(document.createTextNode(' · '), $('<span class="gantt-late">' + TE('po terminie') + '</span>')); }
            var more = task.people.concat(task.devices).join(', ');
            if (more) { $sub.append(document.createTextNode(' · ' + more)); }
            var $track = $('<div class="gantt-track"></div>').width(width);
            if (task.from === null && task.to === null) {
                if (now() >= from && now() < to) {
                    $('<span class="gantt-nodate">' + TE('bez dat') + '</span>').toggleClass('gantt-editable', task.canEdit).attr({ 'data-task': task.id, title: task.canEdit ? T('Przeciągnij, aby nadać termin') : '' }).css('left', (now() - from) * px + 8).appendTo($track);
                }
            } else {
                if (shownTo(task) > from && shownFrom(task) < to) {
                    $track.append(bar(task));
                    if (task.late && task.to < to && now() > from) { place($('<span class="gantt-delay"></span>'), Math.max(task.to, from), Math.min(now(), to)).appendTo($track); }
                }
                if (scale === 'hour') { $('<button type="button" class="gantt-jump d-none"></button>').appendTo($track); }
            }
            var $name = $('<div class="gantt-name"></div>');
            if (task.canEdit && !draft) {
                $name.append($('<button type="button" class="gantt-grip"><i class="fas fa-grip-vertical"></i></button>').attr({ title: T('Przeciągnij, aby zmienić kolejność'), 'aria-label': T('Zmień kolejność:') + ' ' + task.title + ' ' + T('(strzałki w górę i w dół)') }));
            }
            $name.append($('<div class="gantt-text"></div>').append($('<a></a>').attr({ href: task.url, title: task.title }).text(task.order + '. ' + task.title), $sub));
            return $('<div class="gantt-row gantt-task"></div>').attr({ 'data-row': task.id, 'data-project': task.projectId }).append($name, $track);
        }

        function header(width) {
            var $track = $('<div class="gantt-track"></div>').width(width);
            var $lines = $('<div class="gantt-lines"></div>').width(width).css('--gantt-slot', px * HALF + 'px');
            for (var day = from; day < to; day++) {
                var date = new Date(day * DAY);
                var weekday = date.getUTCDay();
                if (scale === 'hour') {
                    place($('<span class="gantt-month"></span>'), day, day + 1).append($('<span></span>').text(WEEKDAYS[weekday] + ' ' + date.getUTCDate() + ' ' + MONTHS[date.getUTCMonth()] + ' ' + date.getUTCFullYear())).appendTo($track);
                    $('<i class="month"></i>').css('left', (day - from) * px).appendTo($lines);
                    for (var i = 0; i < 48; i++) {
                        place($('<span class="gantt-tick"></span>'), day + i * HALF, day + (i + 1) * HALF).toggleClass('gantt-half', i % 2 === 1).text(Math.floor(i / 2) + ':' + (i % 2 ? '30' : '00')).appendTo($track);
                    }
                } else if (date.getUTCDate() === 1 || day === from) {
                    var next = Math.min(to, Math.round(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 1) / DAY));
                    var name = MONTHS[date.getUTCMonth()];
                    var wide = (next - day) * px;
                    var year = date.getUTCMonth() === 0 || day === from || scale !== 'month';
                    place($('<span class="gantt-month"></span>'), day, next).append($('<span></span>').text(wide < 34 ? '' : (year && wide > 62 ? name + ' ' + date.getUTCFullYear() : name))).appendTo($track);
                    $('<i class="month"></i>').css('left', (day - from) * px).appendTo($lines);
                }
                if ((scale === 'day' || scale === 'hour') && (weekday === 0 || weekday === 6)) { place($('<i class="weekend"></i>'), day, day + 1).appendTo($lines); }
                if (scale === 'day') {
                    place($('<span class="gantt-tick"></span>'), day, day + 1).text(date.getUTCDate()).appendTo($track);
                } else if (scale === 'week' && weekday === 1) {
                    place($('<span class="gantt-tick"></span>'), day, Math.min(to, day + 7)).text(date.getUTCDate() + '.' + pad(date.getUTCMonth() + 1)).appendTo($track);
                }
            }
            var deadline = data.deadline ? parse(data.deadline, true) : null;
            if (deadline !== null && deadline >= from && deadline < to) { $('<i class="deadline"></i>').attr('title', data.deadlineLabel || '').css('left', (deadline - from) * px).appendTo($lines); }
            if (now() >= from && now() < to) { $('<i class="today"></i>').css('left', (now() - from) * px).appendTo($lines); }
            return [$('<div class="gantt-head"></div>').append('<div class="gantt-name">' + TE('Zadanie') + '</div>', $track), $lines];
        }

        /* Strzałki od końca zadania nadrzędnego do początku zależnego. Gdy nadrzędne jest odfiltrowane, strzałki nie ma. */
        function arrows($grid, tasks) {
            $grid.find('.gantt-arrows').remove();
            var NS = 'http://www.w3.org/2000/svg';
            var boxes = {};
            $grid.find('[data-task]').each(function () {
                var track = this.parentNode;
                var left = track.offsetLeft + this.offsetLeft;
                boxes[this.getAttribute('data-task')] = { cutStart: this.hasAttribute('data-cut-start'), cutEnd: this.hasAttribute('data-cut-end'), left: left, right: left + this.offsetWidth, y: track.offsetTop + this.offsetTop + this.offsetHeight / 2, bottom: track.offsetTop + this.offsetTop + this.offsetHeight, rowTop: track.offsetTop, rowBottom: track.offsetTop + track.offsetHeight };
            });
            var byId = {};
            tasks.forEach(function (task) { byId[task.id] = task; });
            var svg = document.createElementNS(NS, 'svg');
            svg.setAttribute('class', 'gantt-arrows');
            svg.setAttribute('width', $grid.outerWidth());
            svg.setAttribute('height', $grid.outerHeight());
            svg.setAttribute('aria-hidden', 'true');
            tasks.forEach(function (child) {
                child.parents.forEach(function (parentId) {
                    var parent = byId[parentId];
                    var a = boxes[parentId];
                    var b = boxes[child.id];
                    if (!parent || !a || !b || a.cutEnd || b.cutStart) { return; }      // końcówka poza widocznym zakresem
                    var conflict = parent.status !== 'done' && parent.to !== null && child.from !== null && child.from < parent.to - (parent.wholeEnd ? 1 : 0);      // całodniowe mogą się stykać w jednym dniu
                    var tip = b.left - 1;
                    var gap = b.y > a.y ? b.rowTop : b.rowBottom;      // linia między wierszami, tuż przy zadaniu zależnym
                    var d;
                    if (parent.to === null && parent.from !== null) {
                        // Bezterminowe nie ma końca: strzałka schodzi z paska przy początku zadania zależnego.
                        var x = Math.max(a.left + 8, Math.min(tip - 12, a.right - 8));
                        d = 'M' + x + ' ' + (b.y > a.y ? a.bottom : 2 * a.y - a.bottom) + (x <= tip - 12 ? 'V' + b.y : 'V' + gap + 'H' + (tip - 12) + 'V' + b.y) + 'H' + tip;
                    } else if (tip >= a.right + 20) {
                        d = 'M' + a.right + ' ' + a.y + 'H' + (a.right + 8) + 'V' + b.y + 'H' + tip;
                    } else {
                        d = 'M' + a.right + ' ' + a.y + 'H' + (a.right + 8) + 'V' + gap + 'H' + (tip - 12) + 'V' + b.y + 'H' + tip;
                    }
                    var group = document.createElementNS(NS, 'g');
                    group.setAttribute('class', 'gantt-arrow' + (conflict ? ' gantt-conflict' : ''));
                    group.setAttribute('data-from', parentId);
                    group.setAttribute('data-to', child.id);
                    [d, 'M' + tip + ' ' + b.y + 'l-7 -4.5v9z'].forEach(function (path, index) {
                        var el = document.createElementNS(NS, 'path');
                        el.setAttribute('d', path);
                        el.setAttribute('class', index ? 'gantt-arrow-head' : 'gantt-arrow-line');
                        group.appendChild(el);
                    });
                    svg.appendChild(group);
                });
            });
            if (svg.childNodes.length) { $grid.append(svg); }
        }
        // Wskazane zadanie wyróżnia swoje strzałki.
        $scroll.on('mouseenter focusin', '.gantt-bar', function () {
            var id = this.getAttribute('data-task');
            $scroll.find('.gantt-arrow').each(function () {
                this.classList.toggle('gantt-arrow-on', this.getAttribute('data-from') === id || this.getAttribute('data-to') === id);
            });
        }).on('mouseleave focusout', '.gantt-bar', function () { $scroll.find('.gantt-arrow').removeClass('gantt-arrow-on'); });

        function nameWidth() { return parseInt(getComputedStyle($root[0]).getPropertyValue('--gantt-name'), 10) || 300; }

        /* Ustawia podaną chwilę w jednej trzeciej widocznej osi. */
        function scrollToTime(value) { $scroll.scrollLeft((value - from) * px - ($scroll.innerWidth() - nameWidth()) / 3); }
        function timeInView() { return from + ($scroll.scrollLeft() + ($scroll.innerWidth() - nameWidth()) / 3) / px; }

        function showDate() {
            if (scale !== 'hour') { return; }
            $root.find('.js-gantt-date').val(dateText(Math.max(from, Math.min(to - HALF, timeInView()))));
            // Zadanie poza widocznym fragmentem osi: przycisk prowadzący do niego.
            var left = from + $scroll.scrollLeft() / px;
            var right = left + ($scroll.innerWidth() - nameWidth()) / px;
            $scroll.find('.gantt-jump').each(function () {
                var task = taskById($(this).closest('.gantt-row').attr('data-row'));
                var before = shownTo(task) <= left;
                var hidden = !before && shownFrom(task) < right;
                $(this).toggleClass('d-none', hidden);
                if (!hidden) { $(this).attr('data-time', before ? shownTo(task) - 4 * HALF : shownFrom(task)).text(before ? '← ' + format(shownTo(task), true) : format(shownFrom(task), false) + ' →'); }
            });
        }
        /* Skala godzin: przejście do dnia; tydzień wokół niego rysuje się od nowa, gdy dzień jest poza zakresem albo na brzegu. */
        function goTo(value) {
            if (scale === 'hour' && (value < from + 1 || value > to - 2)) {
                hourStart = Math.floor(value) - 2;
                render(null);
            }
            scrollToTime(value);
            showDate();
        }

        /* keep: true = zostaw przewinięcie, liczba = pokaż tę chwilę, null = bez przewijania. */
        function render(keep) {
            var available = $scroll.innerWidth();
            if (!available) { return; }      // zakładka jeszcze ukryta - narysuje się po pokazaniu
            var left = from + $scroll.scrollLeft() / px;
            var today = Math.floor(now());
            var tasks = visible();
            if (scale === 'hour') {
                hourStart = hourStart === null ? today - 2 : hourStart;
                from = hourStart;
                to = from + HOUR_DAYS;
            } else if (draft) {
                var firstDay = today;
                var lastDay = today + 1;
                tasks.forEach(function (task) {
                    [task.from, task.to].forEach(function (value) {
                        if (value !== null) { firstDay = Math.min(firstDay, Math.floor(value)); lastDay = Math.max(lastDay, Math.ceil(value)); }
                    });
                });
                if (data.deadline) { lastDay = Math.max(lastDay, parse(data.deadline, true)); }
                from = firstDay - 1;
                to = lastDay + 1;
            } else {
                var first = today;
                var last = today;
                tasks.forEach(function (task) {
                    [task.from, task.to].forEach(function (value) {
                        if (value !== null) { first = Math.min(first, Math.floor(value)); last = Math.max(last, Math.ceil(value)); }
                    });
                });
                from = Math.max(first, today - LIMIT) - MARGIN[scale];
                to = Math.min(last, today + LIMIT) + MARGIN[scale] + 1;
                // Oś ma co najmniej 3 szerokości ekranu: krótki projekt nie jest rozciągany na całą szerokość,
                // tylko da się go przesuwać w lewo i w prawo (dwa palce na touchpadzie, Shift + kółko, pasek przewijania).
                var screenDays = Math.max(1, (available - nameWidth()) / SCALES[scale]);
                var missing = Math.ceil(screenDays * 3 - (to - from));
                if (missing > 0) {
                    from -= Math.ceil(missing / 2);
                    to += Math.ceil(missing / 2);
                }
                from -= extraLeft;
                to += extraRight;
            }
            px = Math.max(SCALES[scale], (available - nameWidth()) / (to - from));
            var width = (to - from) * px;

            hideTip();
            var $grid = $('<div class="gantt-grid"></div>').addClass('gantt-by-' + scale).width(nameWidth() + width);
            $grid.append(header(width));
            if (data.projects.length) {
                data.projects.forEach(function (project) {
                    var own = tasks.filter(function (task) { return task.projectId === project.id; });
                    if (!own.length) { return; }
                    $('<div class="gantt-row gantt-group"></div>').append(
                        $('<div class="gantt-name"></div>').append($('<a></a>').attr({ href: project.url, title: project.name }).text(project.name + ' (' + own.length + ')')),
                        $('<div class="gantt-track"></div>').width(width)
                    ).appendTo($grid);
                    own.forEach(function (task) { $grid.append(taskRow(task, width)); });
                });
            } else {
                tasks.forEach(function (task) { $grid.append(taskRow(task, width)); });
            }
            var top = $scroll.scrollTop();
            $scroll.empty().append(tasks.length ? $grid : $('<div class="gantt-empty">' + TE('Żadne zadanie nie pasuje do filtrów.') + '</div>'));
            if (tasks.length) { arrows($grid, tasks); }
            $root.find('[data-gantt-scale]').each(function () {
                var on = $(this).data('gantt-scale') === scale;
                $(this).toggleClass('btn-primary', on).toggleClass('btn-default', !on).attr('aria-pressed', on);
            });
            $root.find('.js-gantt-nav').toggleClass('d-none', scale !== 'hour');
            $scroll.scrollTop(top);
            if (keep === true) { $scroll.scrollLeft((left - from) * px); } else if (typeof keep === 'number') { scrollToTime(keep); }
            showDate();
        }

        function hideTip() { $scroll.find('.gantt-bar').tooltip('dispose'); }
        $scroll.on('mouseenter focus', '.gantt-bar', function () {
            if (drag) { return; }
            $(this).tooltip({ title: describe(taskById(this.getAttribute('data-task'))), trigger: 'hover focus', placement: 'top', boundary: 'window', template: '<div class="tooltip gantt-tooltip" role="tooltip"><div class="arrow"></div><div class="tooltip-inner"></div></div>' }).tooltip('show');
        });

        /* ---------- Zapis zmian ---------- */
        function message(text, isError, undo) {
            $status.toggleClass('text-danger', !!isError).text(text);
            if (undo) { $('<button type="button" class="btn btn-sm btn-default ml-2"><i class="fas fa-undo mr-1"></i>' + TE('Cofnij') + '</button>').on('click', undo).appendTo($status); }
        }
        function send(fields, done) {
            if (draft) {
                // Szkic: daty zmienia strona (tabela planu, zależności), a potem rysuje wykres jeszcze raz przez api.set.
                var task = taskById(fields.id);
                if (fields.action === 'dates' && task) { $root.trigger('gantt:change', [task.id, fields.start, fields.end]); }
                return;
            }
            $.ajax({ url: 'index.php?page=gantt', method: 'POST', dataType: 'json', data: $.extend({ csrf: window.SYSMON.csrf }, fields) })
                .done(done)
                .fail(function (xhr) {
                    data.tasks.forEach(prepare);      // wracają daty sprzed przeciągnięcia
                    render(true);
                    message((xhr.responseJSON && xhr.responseJSON.error) || T('Nie udało się zapisać zmiany – odśwież stronę.'), true);
                });
        }
        function saveDates(task, start, end, isUndo) {
            var old = { start: task.start, end: task.end };
            send({ action: 'dates', id: task.id, start: start, end: end }, function (res) {
                $.extend(task, res.task);
                prepare(task);
                render(true);
                message((isUndo ? T('Przywrócono „{title}”', { title: task.title }) : T('Zapisano „{title}”', { title: task.title })) + ': ' + (task.start || T('bez startu')) + ' – ' + (task.end || T('bezterminowo')), false, isUndo ? null : function () { saveDates(task, old.start, old.end, true); });
            });
        }
        function saveOrder(task, after, before, isUndo) {
            var own = data.tasks.filter(function (other) { return other.projectId === task.projectId; });
            var index = own.indexOf(task);
            var old = { after: index > 0 ? own[index - 1].id : 0, before: index + 1 < own.length ? own[index + 1].id : 0 };
            send({ action: 'order', id: task.id, after: after, before: before }, function (res) {
                data.tasks.forEach(function (other) { if (res.order[other.id]) { other.order = res.order[other.id]; } });
                data.tasks.sort(function (a, b) { return a.projectId - b.projectId || a.order - b.order; });
                render(true);
                message(T('„{title}” ma teraz numer {n}.', { title: task.title, n: task.order }), false, isUndo ? null : function () { saveOrder(task, old.after, old.before, true); });
                $scroll.find('[data-row="' + task.id + '"] .gantt-grip').trigger('focus');
            });
        }

        /* ---------- Przeciąganie: pasek (termin), brzeg paska (start / koniec), uchwyt z lewej (kolejność) ---------- */
        var $hint = $('<div class="gantt-hint"></div>');

        function pointerTime(x) {
            var box = $scroll[0].getBoundingClientRect();
            return from + (x - box.left - $scroll[0].clientLeft - nameWidth() + $scroll.scrollLeft()) / px;
        }

        function moveBar() {
            var unit = scale === 'hour' ? HALF : 1;
            var task = drag.task;
            if (drag.mode === 'place') {
                var at = pointerTime(drag.x);
                task.from = scale === 'hour' ? Math.floor(at * 48) / 48 : Math.floor(at);
                task.to = task.from + (scale === 'hour' ? 2 * HALF : 1);
                drag.$el.css('left', (task.from - from) * px);
            } else {
                var delta = Math.round((pointerTime(drag.x) - drag.grabbed) / unit) * unit;
                if (drag.mode === 'start') {
                    while (delta > 0 && drag.end - (drag.start + delta) < HALF - 1e-6) { delta -= unit; }
                    task.from = snap(drag.start + delta);
                } else if (drag.mode === 'end') {
                    while (delta < 0 && drag.end + delta - drag.start < HALF - 1e-6) { delta += unit; }
                    task.to = snap(drag.end + delta);
                } else {
                    task.from = drag.from === null ? null : snap(drag.from + delta);
                    task.to = drag.to === null ? null : snap(drag.to + delta);
                }
                drag.changed = delta !== 0;
                if (!drag.changed) { task.from = drag.from; task.to = drag.to; }
                placeBar(drag.$el, task);
                arrows($scroll.find('.gantt-grid'), visible());
            }
            $hint.text((format(task.from, false) || T('bez startu')) + ' – ' + (format(task.to, true) || T('bezterminowo')));
        }

        function moveRow() {
            var rows = $scroll.find('.gantt-task[data-project="' + drag.task.projectId + '"]').get();
            var index = 0;
            rows.forEach(function (row, i) {
                var box = row.getBoundingClientRect();
                if (drag.y > box.top + box.height / 2) { index = i + 1; }
            });
            drag.after = index > 0 ? +rows[index - 1].getAttribute('data-row') : 0;
            drag.before = index < rows.length ? +rows[index].getAttribute('data-row') : 0;
            drag.changed = drag.after !== drag.task.id && drag.before !== drag.task.id;
            var edge = index < rows.length ? rows[index].offsetTop : rows[index - 1].offsetTop + rows[index - 1].offsetHeight;
            drag.$line.css('top', edge - 1);
            $hint.text(drag.task.title);
        }

        function step() {
            if (!drag || !drag.active) { return; }
            // Przy krawędzi wykres sam się przewija.
            var box = $scroll[0].getBoundingClientRect();
            if (drag.mode === 'row') {
                if (drag.y < box.top + 70) { $scroll[0].scrollTop -= 8; } else if (drag.y > box.bottom - 30) { $scroll[0].scrollTop += 8; }
                moveRow();
            } else {
                if (drag.x < box.left + nameWidth() + 25) { $scroll[0].scrollLeft -= 12; } else if (drag.x > box.right - 25) { $scroll[0].scrollLeft += 12; }
                moveBar();
            }
            $hint.css({ left: Math.min(drag.x + 14, window.innerWidth - $hint.outerWidth() - 8), top: drag.y + 18 });
        }

        function finish(save) {
            var done = drag;
            if (!done) { return; }
            drag = null;
            window.clearInterval(done.timer);
            $(document).off('.gantt');
            $('body').removeClass('gantt-dragging');
            $hint.detach();
            if (!done.active) { return; }
            if (done.mode === 'row') {
                done.$line.remove();
                done.$el.removeClass('gantt-moving');
                if (save && done.changed) { saveOrder(done.task, done.after, done.before); }
                return;
            }
            $scroll.one('click.ganttdrag', '.gantt-bar', function (e) { e.preventDefault(); });      // puszczenie przycisku to nie kliknięcie w link
            window.setTimeout(function () { $scroll.off('click.ganttdrag'); }, 50);
            if (save && (done.changed || done.mode === 'place')) {
                var start = format(done.task.from, false);
                var end = format(done.task.to, true);
                saveDates(done.task, start, end);
            } else {
                done.task.from = done.from;
                done.task.to = done.to;
                render(true);
            }
        }

        $scroll.on('pointerdown', '.gantt-bar.gantt-editable, .gantt-nodate.gantt-editable, .gantt-grip', function (e) {
            if (e.button !== 0 || drag) { return; }
            var isRow = $(this).hasClass('gantt-grip');
            var $row = $(this).closest('.gantt-row');
            var task = taskById($row.attr('data-row'));
            drag = {
                task: task, $el: isRow ? $row : $(this), x: e.clientX, y: e.clientY, startX: e.clientX, startY: e.clientY, active: false, changed: false,
                mode: isRow ? 'row' : ($(this).hasClass('gantt-nodate') ? 'place' : ($(e.target).data('edge') || 'move')),
                from: task.from, to: task.to, grabbed: pointerTime(e.clientX)
            };
            if (drag.mode === 'start' || drag.mode === 'end') {
                drag.start = shownFrom(task);
                drag.end = shownTo(task);
            }
            $(document).on('pointermove.gantt', function (ev) {
                drag.x = ev.clientX;
                drag.y = ev.clientY;
                if (!drag.active && Math.abs(drag.x - drag.startX) + Math.abs(drag.y - drag.startY) < 5) { return; }
                if (!drag.active) {
                    drag.active = true;
                    hideTip();
                    $('body').addClass('gantt-dragging').append($hint);
                    if (drag.mode === 'row') {
                        drag.$line = $('<div class="gantt-drop"></div>').appendTo($scroll.find('.gantt-grid'));
                        drag.$el.addClass('gantt-moving');
                    }
                    drag.timer = window.setInterval(step, 40);
                }
                ev.preventDefault();
                step();
            }).on('pointerup.gantt', function () { finish(true); }).on('pointercancel.gantt', function () { finish(false); }).on('keydown.gantt', function (ev) {
                if (ev.key === 'Escape') { finish(false); }
            });
        }).on('dragstart', '.gantt-bar', function (e) { e.preventDefault(); });

        // Kolejność z klawiatury.
        $scroll.on('keydown', '.gantt-grip', function (e) {
            if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') { return; }
            e.preventDefault();
            var $row = $(this).closest('.gantt-row');
            var task = taskById($row.attr('data-row'));
            var rows = $scroll.find('.gantt-task[data-project="' + task.projectId + '"]');
            var neighbour = rows.get(rows.index($row) + (e.key === 'ArrowUp' ? -1 : 1));
            if (neighbour && rows.index($row) + (e.key === 'ArrowUp' ? -1 : 1) >= 0) {
                saveOrder(task, e.key === 'ArrowUp' ? 0 : +neighbour.getAttribute('data-row'), e.key === 'ArrowUp' ? +neighbour.getAttribute('data-row') : 0);
            }
        });

        /* ---------- Pasek narzędzi ---------- */
        $root.on('click', '[data-gantt-scale]', function () {
            // Gdy „teraz” jest na ekranie, zostaje na ekranie także po zmianie skali.
            var offset = (now() - from) * px - $scroll.scrollLeft();
            var at = offset >= 0 && offset < $scroll.innerWidth() - nameWidth() ? now() : timeInView();
            scale = $(this).data('gantt-scale');
            extraLeft = extraRight = 0;
            try { if (!draft) { localStorage.setItem('sysmon-gantt-scale', scale); } } catch (e) { /* tryb prywatny */ }
            hourStart = Math.floor(at) - 2;
            render(at);
        });
        $root.on('click', '.js-gantt-today', function () { goTo(now()); });
        $root.on('click', '[data-gantt-step]', function () { goTo(timeInView() + $(this).data('gantt-step')); });
        $root.on('change', '.js-gantt-date', function () { if (this.value) { goTo(parse(this.value, false) + 8 / 24); } });
        $root.on('click', '.gantt-jump', function () { goTo(+this.getAttribute('data-time')); });
        $root.on('input change', '.js-gantt-search, .js-gantt-project, .js-gantt-status', function () { render(true); });
        $scroll.on('scroll', showDate);
        // Przy brzegu osi dochodzi kolejny ekran czasu, więc przesuwanie nie kończy się na pierwszym zadaniu.
        $scroll.on('scroll', function () {
            if (scale === 'hour' || drag || extending || draft) { return; }
            var view = $scroll.innerWidth() - nameWidth();
            var screenDays = Math.ceil(view / px);
            var atLeft = $scroll.scrollLeft() < view / 2 && extraLeft < LIMIT;
            var atRight = $scroll.scrollLeft() + $scroll.innerWidth() > $scroll[0].scrollWidth - view / 2 && extraRight < LIMIT;
            if (!atLeft && !atRight) { return; }
            extending = true;
            window.setTimeout(function () {
                if (atLeft) { extraLeft += screenDays; }
                if (atRight) { extraRight += screenDays; }
                render(true);
                extending = false;
            }, 0);
        });

        if (draft) {
            $scroll.on('click', 'a', function (e) { e.preventDefault(); });
        }
        $root.data('gantt', {
            set: function (tasks, deadline) {
                data.tasks = tasks;
                data.tasks.forEach(prepare);
                if (deadline !== undefined) { data.deadline = deadline; }
                render(true);
            }
        });
        $root.trigger('gantt:ready');

        new ResizeObserver(function () {
            var width = $scroll.innerWidth();
            if (width && !drag && Math.abs(width - lastWidth) > 20) {      // pierwsze pokazanie zakładki albo zmiana szerokości okna
                var firstTime = !lastWidth;
                lastWidth = width;
                render(firstTime ? now() : true);
            }
        }).observe($scroll[0]);
    });
});

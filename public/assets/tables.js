// Listy: filtry, stronicowanie, zaznaczanie wierszy, zmiany hurtowe, eksport (CSV / XLSX / PDF)
// oraz kolumny ustawiane osobno przez każdego użytkownika (widoczność, kolejność, rozmiar strony).
(function ($) {
    'use strict';

    var S = window.SYSMON = window.SYSMON || {};
    S.prefs = S.prefs || {};
    var PL = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };
    var PAGE_SIZES = [[10, '10'], [25, '25'], [50, '50'], [100, '100'], [250, '250'], [100000, T('wszystkie')]];
    var PDF_SCRIPTS = ['https://cdn.jsdelivr.net/npm/pdfmake@0.2.10/build/pdfmake.min.js', 'https://cdn.jsdelivr.net/npm/pdfmake@0.2.10/build/vfs_fonts.js'];
    var usedViews = {};

    function slug(text) {
        return $.trim(String(text || '')).toLowerCase()
            .replace(/[ąćęłńóśźż]/g, function (c) { return PL[c]; })
            .replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 50);
    }
    function hash(text) {
        var h = 5381;
        for (var i = 0; i < text.length; i++) { h = ((h << 5) + h + text.charCodeAt(i)) >>> 0; }
        return h.toString(36);
    }
    function param(name) {
        return new URLSearchParams(window.location.search).get(name) || '';
    }
    function pad(n) { return n < 10 ? '0' + n : '' + n; }
    function stamp() {
        var d = new Date();
        return d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + '-' + pad(d.getHours()) + pad(d.getMinutes());
    }

    // Klucz widoku: jawny (data-view) albo wyliczony ze strony, zakładki i nagłówków - bez numeru elementu,
    // żeby np. lista interfejsów wyglądała tak samo przy każdym urządzeniu.
    function viewKey($table, labels) {
        var key = $table.attr('data-view');
        if (!key) {
            var pane = $table.closest('.tab-pane').attr('id');
            key = (param('page') || 'dashboard') + (param('type') ? ':' + param('type') : '') + (pane ? '#' + pane : '') + '.' + hash(labels.join('|'));
        }
        key = key.replace(/[^A-Za-z0-9_:.#\-]/g, '').slice(0, 140);
        usedViews[key] = (usedViews[key] || 0) + 1;
        return usedViews[key] > 1 ? key + '-' + usedViews[key] : key;
    }

    function cellText($td) {
        var explicit = $td.attr('data-export');
        if (explicit !== undefined) { return explicit; }
        var $copy = $td.clone();
        $copy.find('script, style, .sysmon-noexport').remove();
        $copy.find('.badge, br').each(function () { $(this).after(document.createTextNode(' ; ')); });
        return $.trim($copy.text().replace(/\s+/g, ' ')).replace(/(\s*;\s*)+$/, '').replace(/\s*;\s*/g, ', ');
    }

    function loadScript(src) {
        return new Promise(function (resolve, reject) {
            var el = document.createElement('script');
            el.src = src;
            el.onload = resolve;
            el.onerror = function () { reject(new Error(T('Nie udało się pobrać {file}', { file: src }))); };
            document.head.appendChild(el);
        });
    }
    var pdfReady = null;
    function ensurePdf() {
        if (!pdfReady) {
            pdfReady = (window.pdfMake ? Promise.resolve() : loadScript(PDF_SCRIPTS[0])).then(function () { return loadScript(PDF_SCRIPTS[1]); });
            pdfReady.catch(function () { pdfReady = null; });
        }
        return pdfReady;
    }

    function enhance(table) {
        var $table = $(table);
        if ($table.data('sysmon-enhanced')) { return; }
        var $thead = $table.children('thead').first();
        var $tbody = $table.children('tbody').first();
        var $headerRow = $thead.children('tr').first();
        var $ths = $headerRow.children('th');
        if (!$ths.length || !$tbody.length) { return; }
        $table.data('sysmon-enhanced', true);

        // ---- Model kolumn
        var cols = [], byKey = {};
        var simple = $ths.filter('[colspan]').length > 0 || $thead.children('tr').length > 1;   // złożony nagłówek: bez przestawiania kolumn
        $ths.each(function (i) {
            var $th = $(this), label = $.trim($th.text());
            var key = $th.attr('data-col') || slug(label) || ('kol' + i);
            while (byKey[key]) { key += '_2'; }
            var col = { key: key, label: label, fixed: key === 'actions' || label === '' || (i === $ths.length - 1 && /^akcje$/i.test(label)) };
            $th.attr('data-col', key);
            cols.push(col);
            byKey[key] = col;
        });
        var defaultOrder = cols.map(function (c) { return c.key; });
        var domOrder = defaultOrder.slice();
        var hidden = {};
        var view = viewKey($table, cols.map(function (c) { return c.label; }));
        var saved = S.prefs[view] || {};
        var defaultPageSize = parseInt($table.data('page-size'), 10) || 25;
        var pageSize = parseInt(saved.pageSize, 10) || defaultPageSize;
        var currentPage = 1;
        var title = $table.attr('data-title') || $.trim($table.closest('.card').find('.card-title').first().text()) || document.title;

        function dataRows() {
            return $tbody.children('tr').filter(function () { return $(this).children('td').length === cols.length + 1; });
        }

        // ---- Kolumna zaznaczania
        $headerRow.prepend('<th class="sysmon-col-select"><input type="checkbox" class="js-select-all" title="' + TE('Zaznacz wszystkie wiersze (po filtrach)') + '" aria-label="' + TE('Zaznacz wszystkie wiersze') + '"></th>');
        $tbody.children('tr').each(function () {
            var $cells = $(this).children('td');
            if ($cells.length === cols.length) {
                $(this).prepend('<td class="sysmon-col-select"><input type="checkbox" class="js-select-row" aria-label="' + TE('Zaznacz wiersz') + '"></td>');
            } else if ($cells.length === 1 && $cells.attr('colspan')) {
                $cells.attr('colspan', cols.length + 1);
                $(this).addClass('sysmon-note-row');
            }
        });

        // ---- Wiersz filtrów
        var $filterRow = $('<tr class="sysmon-filter-row"><th class="sysmon-col-select"></th></tr>');
        cols.forEach(function (col) {
            var $cell = $('<th></th>');
            if (!col.fixed) {
                $cell.append($('<input>', { type: 'search', 'class': 'form-control form-control-sm sysmon-column-filter', placeholder: col.label, 'aria-label': T('Filtr: {name}', { name: col.label }) }));
            }
            $filterRow.append($cell);
        });
        $thead.append($filterRow);

        // Link z innej strony (np. VLAN z podglądu urządzenia): ?fcol=<kolumna>&fval=<wartość> ustawia filtr tej kolumny.
        // Wartość zaczynająca się od = to dokładne dopasowanie (VLAN 2 nie złapie 20).
        var preCol = param('fcol'), preVal = param('fval');
        if (preCol && preVal) {
            var preIdx = $headerRow.children('th').filter(function () {
                return $(this).attr('data-col') === preCol || $.trim($(this).text()) === preCol;
            }).first().index();
            if (preIdx > 0) {
                $filterRow.children('th').eq(preIdx).find('input').val(preVal);
            }
        }

        // ---- Pasek narzędzi i stronicowanie
        var bulkTarget = $table.attr('data-bulk');
        var rceType = $table.attr('data-rce');
        var $toolbar = $(
            '<div class="sysmon-table-toolbar">' +
                '<span class="sysmon-selection text-muted"></span>' +
                '<button type="button" class="btn btn-xs btn-link js-select-none" hidden>odznacz</button>' +
                (bulkTarget ? '<button type="button" class="btn btn-xs btn-primary js-bulk" disabled title="' + TE('Zaznacz wiersze, żeby ustawić im wspólne wartości') + '"><i class="fas fa-layer-group mr-1"></i>' + TE('Zmień hurtem') + '</button>' : '') +
                (bulkTarget && $(bulkTarget).find('[name="op"] option[value="element_merge"], [name="op"] option[value="vm_merge"]').length ? '<button type="button" class="btn btn-xs btn-info js-merge" disabled title="' + TE('Zaznacz co najmniej dwa wiersze, które są tym samym urządzeniem') + '"><i class="fas fa-object-group mr-1"></i>' + TE('Scal') + '</button>' : '') +
                (rceType ? '<button type="button" class="btn btn-xs btn-warning js-rce" disabled title="' + TE('Zaznacz elementy, żeby uruchomić na nich skrypt RCE') + '"><i class="fas fa-code mr-1"></i>RCE</button>' : '') +
                '<span class="sysmon-toolbar-right">' +
                    '<span class="dropdown">' +
                        '<button type="button" class="btn btn-xs btn-default dropdown-toggle" data-toggle="dropdown" aria-haspopup="true" aria-expanded="false"><i class="fas fa-file-export mr-1"></i>' + TE('Eksport') + '</button>' +
                        '<span class="dropdown-menu dropdown-menu-right">' +
                            '<span class="dropdown-header js-export-scope"></span>' +
                            '<button type="button" class="dropdown-item js-export" data-format="xlsx"><i class="fas fa-file-excel mr-2 text-muted"></i>Excel (.xlsx)</button>' +
                            '<button type="button" class="dropdown-item js-export" data-format="csv"><i class="fas fa-file-csv mr-2 text-muted"></i>CSV</button>' +
                            '<button type="button" class="dropdown-item js-export" data-format="pdf"><i class="fas fa-file-pdf mr-2 text-muted"></i>PDF</button>' +
                        '</span>' +
                    '</span>' +
                    '<span class="dropdown">' +
                        '<button type="button" class="btn btn-xs btn-default dropdown-toggle" data-toggle="dropdown" aria-haspopup="true" aria-expanded="false"><i class="fas fa-columns mr-1"></i>' + TE('Kolumny') + '</button>' +
                        '<span class="dropdown-menu dropdown-menu-right sysmon-columns-menu"></span>' +
                    '</span>' +
                '</span>' +
            '</div>');
        var $holder = $table.closest('.table-responsive');
        ($holder.length ? $holder : $table).before($toolbar);

        // Stronicowanie nad i pod tabelą: te same przyciski z numerami stron w obu miejscach.
        var pagerHtml = '<span class="sysmon-table-info text-muted"></span><nav class="sysmon-pager-buttons" aria-label="' + TE('Strony listy') + '"></nav>';
        var $pagerTop = $('<div class="sysmon-table-pager sysmon-table-pager-top"></div>').html(pagerHtml);
        var $pagerBottom = $('<div class="sysmon-table-pager"></div>').html(pagerHtml);
        $toolbar.after($pagerTop);
        ($holder.length ? $holder : $table).after($pagerBottom);
        var $pagers = $pagerTop.add($pagerBottom);

        /** Numery stron do pokazania: wszystkie, a przy wielu stronach pierwsza, ostatnia i okolice bieżącej (0 = wielokropek). */
        function pageNumbers(current, totalPages) {
            var pages = [];
            if (totalPages <= 9) {
                for (var i = 1; i <= totalPages; i++) { pages.push(i); }
                return pages;
            }
            var from = Math.max(2, current - 2);
            var to = Math.min(totalPages - 1, current + 2);
            if (current <= 4) { from = 2; to = 6; }
            if (current >= totalPages - 3) { from = totalPages - 5; to = totalPages - 1; }
            pages.push(1);
            if (from > 2) { pages.push(0); }
            for (var p = from; p <= to; p++) { pages.push(p); }
            if (to < totalPages - 1) { pages.push(0); }
            pages.push(totalPages);
            return pages;
        }
        function renderPager(total, allRows, totalPages) {
            var html = '';
            if (totalPages > 1) {
                html += '<button type="button" class="btn btn-xs btn-default js-page" data-page="' + (currentPage - 1) + '" aria-label="' + TE('Poprzednia strona') + '"' + (currentPage <= 1 ? ' disabled' : '') + '><i class="fas fa-chevron-left"></i></button>';
                pageNumbers(currentPage, totalPages).forEach(function (page) {
                    if (page === 0) {
                        html += '<span class="sysmon-page-gap" aria-hidden="true">…</span>';
                    } else if (page === currentPage) {
                        html += '<button type="button" class="btn btn-xs btn-primary sysmon-page-btn" aria-current="page" aria-label="' + TE('Strona {n}, bieżąca', { n: page }) + '">' + page + '</button>';
                    } else {
                        html += '<button type="button" class="btn btn-xs btn-default sysmon-page-btn js-page" data-page="' + page + '" aria-label="' + TE('Strona {n}', { n: page }) + '">' + page + '</button>';
                    }
                });
                html += '<button type="button" class="btn btn-xs btn-default js-page" data-page="' + (currentPage + 1) + '" aria-label="' + TE('Następna strona') + '"' + (currentPage >= totalPages ? ' disabled' : '') + '><i class="fas fa-chevron-right"></i></button>';
            }
            var first = total === 0 ? 0 : (currentPage - 1) * pageSize + 1;
            var last = Math.min(total, currentPage * pageSize);
            var info = totalPages > 1 ? T('Wiersze {first}–{last} z {total}', { first: first, last: last, total: total }) : T('Wyniki: {n}', { n: total });
            if (total !== allRows) { info += ' (wszystkich: ' + allRows + ')'; }
            $pagers.find('.sysmon-pager-buttons').html(html);
            $pagers.find('.sysmon-table-info').text(info);
            $pagerTop.toggle(allRows > 0 && totalPages > 1);     // przy jednej stronie górny pasek tylko zabierałby miejsce
            $pagerBottom.toggle(allRows > 0);
        }

        // ---- Filtrowanie i strony
        // Opcjonalne pole szukania we wszystkich kolumnach: data-search="#id-pola" przy tabeli.
        var $globalSearch = $table.attr('data-search') ? $($table.attr('data-search')) : $();
        function rowMatches($row) {
            var words = $.trim($globalSearch.val() || '').toLowerCase().split(/\s+/).filter(Boolean);
            if (words.length) {
                var all = $row.text().toLowerCase();
                for (var w = 0; w < words.length; w++) {
                    if (all.indexOf(words[w]) === -1) { return false; }
                }
            }
            var match = true;
            $filterRow.find('input').each(function () {
                var query = $.trim($(this).val()).toLowerCase();
                if (!query) { return; }
                var $cell = $row.children('td').eq($(this).closest('th').index());
                var text = (($cell.attr('data-export') || '') + ' ' + $cell.text()).toLowerCase();
                var found = query.charAt(0) === '='
                    ? $.trim($cell.text()).toLowerCase() === query.slice(1).trim()
                    : text.indexOf(query) !== -1;
                if (!found) {
                    match = false;
                    return false;
                }
            });
            return match;
        }
        function matchedRows() {
            return dataRows().filter(function () { return rowMatches($(this)); });
        }
        function selectedRows() {
            return dataRows().filter(function () { return $(this).find('.js-select-row').prop('checked'); });
        }
        function applyTableState() {
            var $rows = dataRows();
            var $matched = $rows.filter(function () { return rowMatches($(this)); });
            var total = $matched.length;
            var totalPages = Math.max(1, Math.ceil(total / pageSize));
            currentPage = Math.min(Math.max(1, currentPage), totalPages);
            var start = (currentPage - 1) * pageSize;

            $rows.hide();
            $matched.slice(start, start + pageSize).show();
            $tbody.children('.sysmon-empty-row').remove();
            if (total === 0 && $rows.length > 0) {
                $tbody.append('<tr class="sysmon-empty-row"><td colspan="' + (cols.length + 1) + '" class="text-muted">' + TE('Brak wyników dla filtrów.') + '</td></tr>');
            }
            renderPager(total, $rows.length, totalPages);
            updateSelection();
        }
        function updateSelection() {
            var $selected = selectedRows();
            var count = $selected.length;
            var $matched = matchedRows();
            dataRows().each(function () { $(this).toggleClass('sysmon-row-selected', $(this).find('.js-select-row').prop('checked')); });
            $toolbar.find('.sysmon-selection').text(count ? T('Zaznaczono: {n}', { n: count }) : '');
            $toolbar.find('.js-select-none').prop('hidden', !count);
            $toolbar.find('.js-bulk').prop('disabled', !count);
            $toolbar.find('.js-rce').prop('disabled', !count);
            $toolbar.find('.js-merge').prop('disabled', count < 2);
            $toolbar.find('.js-export-scope').text(count ? T('Zaznaczone wiersze: {n}', { n: count }) : T('Wszystkie wiersze po filtrach: {n}', { n: $matched.length }));
            var matchedSelected = $matched.filter(function () { return $(this).find('.js-select-row').prop('checked'); }).length;
            $headerRow.find('.js-select-all')
                .prop('checked', $matched.length > 0 && matchedSelected === $matched.length)
                .prop('indeterminate', matchedSelected > 0 && matchedSelected < $matched.length);
        }

        $filterRow.on('input', 'input', function () { currentPage = 1; applyTableState(); });
        $globalSearch.on('input', function () { currentPage = 1; applyTableState(); });

        // ---- Sortowanie: kliknięcie nagłówka (rosnąco → malejąco → kolejność pierwotna)
        var sortKey = null, sortDir = 0;
        function sortValue($td) {
            var raw = $td.attr('data-order');
            var text = $.trim(raw !== undefined ? raw : cellText($td)).replace(/\s+/g, ' ');
            if (text === '') { return { t: 9, v: '' }; }                       // puste zawsze na końcu
            var ip = text.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/\d+)?(?![\d.])/);
            if (ip) { return { t: 0, v: ((+ip[1] * 256 + +ip[2]) * 256 + +ip[3]) * 256 + +ip[4] }; }
            var date = text.match(/^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/);
            if (date) { return { t: 1, v: Date.UTC(+date[1], +date[2] - 1, +date[3], +(date[4] || 0), +(date[5] || 0), +(date[6] || 0)) }; }
            var num = text.match(/^-?\d+(?:[.,]\d+)?(?=$|\s|%)/);
            if (num) { return { t: 2, v: parseFloat(num[0].replace(',', '.')) }; }
            return { t: 3, v: text.toLowerCase() };
        }
        function applySort() {
            var $rows = dataRows();
            $rows.each(function (i) { if ($(this).data('sm-idx') === undefined) { $(this).data('sm-idx', i); } });
            var index = sortKey === null ? -1 : domOrder.indexOf(sortKey) + 1;
            var list = $rows.get().map(function (tr) {
                return { tr: tr, idx: $(tr).data('sm-idx'), key: index > 0 ? sortValue($(tr).children('td').eq(index)) : null };
            });
            list.sort(function (a, b) {
                if (index > 0 && sortDir !== 0) {
                    var x = a.key, y = b.key, cmp;
                    if ((x.t === 9) !== (y.t === 9)) { return x.t === 9 ? 1 : -1; }
                    if (x.t !== y.t) { cmp = x.t - y.t; }
                    else if (x.t === 3) { cmp = x.v.localeCompare(y.v, 'pl', { numeric: true }); }
                    else { cmp = x.v < y.v ? -1 : (x.v > y.v ? 1 : 0); }
                    if (cmp !== 0) { return cmp * sortDir; }
                }
                return a.idx - b.idx;
            });
            list.forEach(function (item) { $tbody.append(item.tr); });
            $headerRow.children('th').removeClass('sysmon-sort-asc sysmon-sort-desc').removeAttr('aria-sort');
            if (index > 0 && sortDir !== 0) {
                $headerRow.children('th').eq(index).addClass(sortDir > 0 ? 'sysmon-sort-asc' : 'sysmon-sort-desc').attr('aria-sort', sortDir > 0 ? 'ascending' : 'descending');
            }
        }
        if (!simple) {
            $headerRow.children('th').each(function () {
                var key = $(this).attr('data-col');
                if (key && byKey[key] && !byKey[key].fixed) {
                    $(this).addClass('sysmon-sortable').attr('tabindex', '0').attr('title', ($(this).attr('title') ? $(this).attr('title') + ' – ' : '') + T('Kliknij, żeby posortować'));
                }
            });
            $headerRow.on('click keydown', 'th.sysmon-sortable', function (e) {
                if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') { return; }
                if ($(e.target).closest('input, select, button, a').length) { return; }
                e.preventDefault();
                var key = $(this).attr('data-col');
                if (sortKey !== key) { sortKey = key; sortDir = 1; }
                else if (sortDir === 1) { sortDir = -1; }
                else { sortKey = null; sortDir = 0; }
                applySort();
                currentPage = 1;
                applyTableState();
            });
        }
        $pagers.on('click', '.js-page', function () {
            currentPage = parseInt($(this).attr('data-page'), 10) || 1;
            applyTableState();
            // Zmiana strony (górne i dolne przyciski): przewijamy do nagłówka tabeli, żeby nowa strona zaczynała się od jej początku.
            window.scrollTo(0, Math.max(0, $headerRow.offset().top - 70));
        });

        // ---- Zaznaczanie (z Shiftem: zakres między ostatnio klikniętym a bieżącym wierszem)
        var lastClicked = null;
        $headerRow.on('change', '.js-select-all', function () {
            var on = $(this).prop('checked');
            matchedRows().each(function () { $(this).find('.js-select-row').prop('checked', on); });
            updateSelection();
        });
        $tbody.on('click', '.js-select-row', function (e) {
            var row = $(this).closest('tr')[0];
            if (e.shiftKey && lastClicked && lastClicked !== row) {
                var rows = matchedRows().get();
                var a = rows.indexOf(lastClicked), b = rows.indexOf(row);
                if (a !== -1 && b !== -1) {
                    var on = $(this).prop('checked');
                    rows.slice(Math.min(a, b), Math.max(a, b) + 1).forEach(function (r) { $(r).find('.js-select-row').prop('checked', on); });
                }
            }
            lastClicked = row;
            updateSelection();
        });
        $toolbar.on('click', '.js-select-none', function () {
            dataRows().find('.js-select-row').prop('checked', false);
            updateSelection();
        });

        // ---- Kolumny: kolejność i widoczność
        function allRows() {
            return $headerRow.add($filterRow).add(dataRows());
        }
        function applyOrder(order) {
            allRows().each(function () {
                var cells = $(this).children().get();
                var map = {};
                domOrder.forEach(function (key, i) { map[key] = cells[i + 1]; });
                for (var i = 0; i < order.length; i++) { this.appendChild(map[order[i]]); }
            });
            domOrder = order.slice();
        }
        function applyHidden() {
            allRows().each(function () {
                var cells = $(this).children().get();
                domOrder.forEach(function (key, i) { cells[i + 1].classList.toggle('sysmon-col-hidden', !!hidden[key]); });
            });
        }
        function normalizedOrder(wanted) {
            var order = [];
            (wanted || []).forEach(function (key) { if (byKey[key] && !byKey[key].fixed && order.indexOf(key) === -1) { order.push(key); } });
            defaultOrder.forEach(function (key) { if (!byKey[key].fixed && order.indexOf(key) === -1) { order.push(key); } });
            defaultOrder.forEach(function (key) { if (byKey[key].fixed) { order.push(key); } });
            return order;
        }
        function movable() {
            return domOrder.filter(function (key) { return !byKey[key].fixed; });
        }

        var saveTimer = null;
        function savePrefs() {
            var prefs = { order: movable(), hidden: Object.keys(hidden).filter(function (k) { return hidden[k]; }), pageSize: pageSize };
            S.prefs[view] = prefs;
            clearTimeout(saveTimer);
            saveTimer = setTimeout(function () {
                $.post('index.php?page=prefs', { csrf: S.csrf, view: view, prefs: JSON.stringify(prefs) }).fail(function () { flash(T('Nie udało się zapisać ustawień kolumn – odśwież stronę.')); });
            }, 350);
        }
        function flash(text) {
            var $note = $('<span class="sysmon-toolbar-note text-danger"></span>').text(text);
            $toolbar.find('.sysmon-toolbar-note').remove();
            $toolbar.find('.sysmon-toolbar-right').before($note);
            setTimeout(function () { $note.fadeOut(300, function () { $note.remove(); }); }, 6000);
        }

        var $menu = $toolbar.find('.sysmon-columns-menu');
        function renderMenu() {
            var html = '<span class="dropdown-header">' + TE('Kolumny tej listy – tylko dla Ciebie') + '</span><span class="sysmon-col-list">';
            movable().forEach(function (key, i, list) {
                html += '<span class="sysmon-col-item" draggable="true" data-key="' + key + '">' +
                    '<i class="fas fa-grip-vertical sysmon-col-grip" aria-hidden="true"></i>' +
                    '<label><input type="checkbox" class="js-col-toggle"' + (hidden[key] ? '' : ' checked') + '> <span></span></label>' +
                    '<button type="button" class="btn btn-xs btn-link js-col-move" data-dir="-1" title="' + TE('Przesuń wyżej (w lewo)') + '" aria-label="' + TE('Przesuń wyżej') + '"' + (i === 0 ? ' disabled' : '') + '><i class="fas fa-arrow-up"></i></button>' +
                    '<button type="button" class="btn btn-xs btn-link js-col-move" data-dir="1" title="' + TE('Przesuń niżej (w prawo)') + '" aria-label="' + TE('Przesuń niżej') + '"' + (i === list.length - 1 ? ' disabled' : '') + '><i class="fas fa-arrow-down"></i></button>' +
                    '</span>';
            });
            html += '</span><span class="sysmon-col-footer"><label>' + TE('Wierszy na stronę') + ' <select class="form-control form-control-sm js-page-size">';
            PAGE_SIZES.forEach(function (size) { html += '<option value="' + size[0] + '"' + (size[0] === pageSize ? ' selected' : '') + '>' + size[1] + '</option>'; });
            html += '</select></label><button type="button" class="btn btn-xs btn-default js-col-reset"><i class="fas fa-undo mr-1"></i>' + TE('Domyślne') + '</button></span>';
            $menu.html(html);
            $menu.find('.sysmon-col-item').each(function () { $(this).find('label span').text(byKey[$(this).data('key')].label); });
        }
        $menu.on('click', function (e) { e.stopPropagation(); });
        $menu.on('change', '.js-col-toggle', function () {
            var key = $(this).closest('.sysmon-col-item').data('key');
            var visible = movable().filter(function (k) { return !hidden[k]; });
            if (!$(this).prop('checked') && visible.length <= 1) {
                $(this).prop('checked', true);     // przynajmniej jedna kolumna musi zostać
                return;
            }
            hidden[key] = !$(this).prop('checked');
            applyHidden();
            savePrefs();
        });
        function moveKey(key, toIndex) {
            var list = movable();
            var from = list.indexOf(key);
            if (from === -1) { return; }
            toIndex = Math.max(0, Math.min(list.length - 1, toIndex));
            list.splice(toIndex, 0, list.splice(from, 1)[0]);
            applyOrder(normalizedOrder(list));
            renderMenu();
            savePrefs();
        }
        $menu.on('click', '.js-col-move', function () {
            var key = $(this).closest('.sysmon-col-item').data('key');
            moveKey(key, movable().indexOf(key) + parseInt($(this).data('dir'), 10));
            $menu.find('.sysmon-col-item[data-key="' + key + '"] .js-col-move[data-dir="' + $(this).data('dir') + '"]').trigger('focus');
        });
        $menu.on('change', '.js-page-size', function () {
            pageSize = parseInt($(this).val(), 10) || defaultPageSize;
            currentPage = 1;
            applyTableState();
            savePrefs();
        });
        $menu.on('click', '.js-col-reset', function () {
            hidden = {};
            pageSize = defaultPageSize;
            applyOrder(normalizedOrder([]));
            applyHidden();
            currentPage = 1;
            applyTableState();
            renderMenu();
            delete S.prefs[view];
            clearTimeout(saveTimer);
            $.post('index.php?page=prefs', { csrf: S.csrf, view: view, reset: 1 });
        });
        // Przeciąganie pozycji na liście kolumn
        var dragKey = null;
        $menu.on('dragstart', '.sysmon-col-item', function (e) {
            dragKey = $(this).data('key');
            $(this).addClass('dragging');
            e.originalEvent.dataTransfer.effectAllowed = 'move';
            e.originalEvent.dataTransfer.setData('text/plain', dragKey);
        });
        $menu.on('dragend', '.sysmon-col-item', function () {
            dragKey = null;
            $menu.find('.sysmon-col-item').removeClass('dragging drop-before drop-after');
        });
        $menu.on('dragover', '.sysmon-col-item', function (e) {
            if (!dragKey) { return; }
            e.preventDefault();
            var rect = this.getBoundingClientRect();
            var after = e.originalEvent.clientY > rect.top + rect.height / 2;
            $menu.find('.sysmon-col-item').removeClass('drop-before drop-after');
            $(this).addClass(after ? 'drop-after' : 'drop-before');
        });
        $menu.on('drop', '.sysmon-col-item', function (e) {
            e.preventDefault();
            var target = $(this).data('key');
            if (!dragKey || dragKey === target) { return; }
            var after = $(this).hasClass('drop-after');
            var list = movable().filter(function (k) { return k !== dragKey; });
            var moved = dragKey;
            list.splice(list.indexOf(target) + (after ? 1 : 0), 0, moved);
            applyOrder(normalizedOrder(list));
            renderMenu();
            savePrefs();
        });

        // ---- Eksport: zaznaczone wiersze, a gdy nic nie zaznaczono - wszystkie po filtrach; kolumny tak, jak widać
        function exportData() {
            var keys = domOrder.filter(function (key) { return !byKey[key].fixed && !hidden[key]; });
            var $rows = selectedRows();
            if (!$rows.length) { $rows = matchedRows(); }
            return {
                title: title,
                headers: keys.map(function (key) { return byKey[key].label; }),
                rows: $rows.map(function () {
                    var $cells = $(this).children('td');
                    return [keys.map(function (key) { return cellText($cells.eq(domOrder.indexOf(key) + 1)); })];
                }).get()
            };
        }
        function exportPdf(data) {
            var count = data.headers.length;
            var landscape = count > 5;
            var lens = data.headers.map(function (h) { return Math.max(4, Math.min(40, h.length)); });
            data.rows.forEach(function (row) { row.forEach(function (v, i) { lens[i] = Math.max(lens[i], Math.min(40, String(v).length)); }); });
            var sum = lens.reduce(function (a, b) { return a + b; }, 0) || 1;
            var avail = (landscape ? 841.89 : 595.28) - 48 - count * 9;
            var size = count <= 8 ? 8 : (count <= 12 ? 7 : 6);
            var now = new Date();
            var when = pad(now.getDate()) + '.' + pad(now.getMonth() + 1) + '.' + now.getFullYear() + ' ' + pad(now.getHours()) + ':' + pad(now.getMinutes());
            var doc = {
                pageSize: 'A4',
                pageOrientation: landscape ? 'landscape' : 'portrait',
                pageMargins: [24, 28, 24, 30],
                info: { title: data.title },
                defaultStyle: { fontSize: size },
                content: [
                    { text: data.title, fontSize: 13, bold: true, margin: [0, 0, 0, 2] },
                    { text: 'SIEMDB · ' + T('eksport {date} · wierszy: {n}', { date: when, n: data.rows.length }), color: '#6c757d', margin: [0, 0, 0, 8] },
                    {
                        table: {
                            headerRows: 1,
                            widths: lens.map(function (l) { return Math.max(18, avail * l / sum); }),
                            body: [data.headers.map(function (h) { return { text: h, bold: true, fillColor: '#e9ecef' }; })]
                                .concat(data.rows.map(function (row) { return row.map(function (v) { return String(v); }); }))
                        },
                        layout: {
                            hLineWidth: function () { return 0.5; }, vLineWidth: function () { return 0; },
                            hLineColor: function () { return '#ced4da'; },
                            paddingLeft: function () { return 4; }, paddingRight: function () { return 4; },
                            paddingTop: function () { return 3; }, paddingBottom: function () { return 3; }
                        }
                    }
                ],
                footer: function (page, pages) { return { text: page + ' / ' + pages, alignment: 'right', margin: [0, 8, 24, 0], fontSize: 7, color: '#6c757d' }; }
            };
            window.pdfMake.createPdf(doc).download('sysmon-' + (slug(data.title).replace(/_/g, '-') || T('eksport')) + '-' + stamp() + '.pdf');
        }
        $toolbar.on('click', '.js-export', function () {
            var format = $(this).data('format');
            var data = exportData();
            if (!data.rows.length) {
                flash(T('Brak wierszy do eksportu.'));
                return;
            }
            if (format === 'pdf') {
                var $btn = $(this).prop('disabled', true);
                ensurePdf().then(function () { exportPdf(data); })
                    .catch(function () { flash(T('Nie udało się pobrać biblioteki PDF (brak połączenia z siecią?).')); })
                    .then(function () { $btn.prop('disabled', false); });
                return;
            }
            var $form = $('<form method="post" action="index.php?page=export" hidden></form>');
            $form.append($('<input type="hidden" name="csrf">').val(S.csrf), $('<input type="hidden" name="format">').val(format), $('<input type="hidden" name="payload">').val(JSON.stringify(data)));
            $form.appendTo(document.body).trigger('submit').remove();
        });

        // ---- Zmiany hurtowe: okno wyrenderowane przez serwer, tu tylko lista zaznaczonych
        $toolbar.on('click', '.js-bulk', function () {
            var ids = selectedRows().map(function () { return $(this).attr('data-id'); }).get().filter(Boolean);
            var $modal = $(bulkTarget);
            if (!ids.length || !$modal.length) { return; }
            $modal.find('input[name="ids"]').val(ids.join(','));
            $modal.find('.js-bulk-count').text(ids.length);
            $modal.modal('show');
        });

        // ---- Scal: zaznaczone elementy to ten sam sprzęt - prosto do porównania i scalenia (bez okna zmian hurtowych)
        $toolbar.on('click', '.js-merge', function () {
            var ids = selectedRows().map(function () { return $(this).attr('data-id'); }).get().filter(Boolean);
            var $form = $(bulkTarget).find('form').first();
            var $op = $form.find('[name="op"]');
            var op = $op.find('option[value="element_merge"]').length ? 'element_merge' : 'vm_merge';
            if (ids.length < 2 || !$form.length) { return; }
            $form.find('input[name="ids"]').val(ids.join(','));
            $op.val(op);
            $form[0].submit();
        });

        // ---- RCE: wybór skryptów dla zaznaczonych elementów (ekran rce, action=pick)
        $toolbar.on('click', '.js-rce', function () {
            var ids = selectedRows().map(function () { return $(this).attr('data-id'); }).get().filter(Boolean);
            if (!ids.length || !rceType) { return; }
            window.location.href = 'index.php?page=rce&action=pick&type=' + encodeURIComponent(rceType) +
                '&ids=' + encodeURIComponent(ids.join(','));
        });

        // ---- Start: zapisane ustawienia użytkownika
        if (!simple) {
            // Domyślnie ukryte kolumny (data-hidden-cols) obowiązują, dopóki użytkownik nie zapisze własnego wyboru.
            var defaultHidden = saved.hidden ? saved.hidden : ($table.attr('data-hidden-cols') || '').split(',').filter(Boolean);
            defaultHidden.forEach(function (key) { if (byKey[key] && !byKey[key].fixed) { hidden[key] = true; } });
            if (movable().every(function (key) { return hidden[key]; })) { hidden = {}; }
            var wanted = normalizedOrder(saved.order);
            if (wanted.join('|') !== domOrder.join('|')) { applyOrder(wanted); }
            applyHidden();
            renderMenu();
        } else {
            $menu.closest('.dropdown').remove();
        }
        applyTableState();
    }

    function enhanceAll(root) {
        $(root || document).find('.sysmon-data-table').each(function () { enhance(this); });
    }
    window.sysmonEnhanceTables = enhanceAll;

    $(function () {
        enhanceAll(document);

        // Okno zmian hurtowych: pokazuj tylko pola wybranej operacji.
        function syncBulk($modal) {
            var op = $modal.find('[name="op"]').val();
            $modal.find('.bulk-section, .bulk-only').each(function () {
                $(this).toggle(String($(this).data('bulk-ops')).split(' ').indexOf(op) !== -1);
            });
            var field = $modal.find('[name="field"]').val();
            var clear = $modal.find('[name="clear"]').prop('checked');
            $modal.find('.bulk-field-value').each(function () {
                $(this).toggle($(this).data('bulk-field') === field && !clear);
            });
        }
        $(document).on('change', '#bulk-modal [name="op"], #bulk-modal [name="field"], #bulk-modal [name="clear"]', function () { syncBulk($(this).closest('.modal')); });
        $(document).on('show.bs.modal', '#bulk-modal', function () { syncBulk($(this)); });
        $(document).on('submit', '#bulk-modal form', function () {
            var $form = $(this);
            var op = $form.find('[name="op"]').val();
            var count = $form.find('.js-bulk-count').text();
            if (op === 'delete') {
                return window.confirm(T('Usunąć na stałe zaznaczone wiersze ({n})?', { n: count }));
            }
            if (op === 'field_set' && $form.find('[name="clear"]').prop('checked')) {
                return window.confirm(T('Wyczyścić pole „{field}” w zaznaczonych wierszach ({n})?', { field: $form.find('[name="field"] option:selected').text(), n: count }));
            }
            if (/_set$/.test(op) && !$form.find('[name="' + op.replace('_set', '_from') + '"]').val()) {
                return window.confirm(T('Zastąpić wszystkie dotychczasowe przypisania (projekty) w zaznaczonych wierszach ({n})?', { n: count }));
            }
            if (/_remove$/.test(op)) {
                return window.confirm(T('Usunąć to przypisanie z zaznaczonych wierszy ({n})?', { n: count }));
            }
            return true;
        });
    });
})(jQuery);

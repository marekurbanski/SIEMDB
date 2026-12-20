/* Formularze projektów, kart SIM, zadań i dokumentów: lista z wyszukiwaniem (js-picker), dodawane wiersze, edytor treści. */
$(function () {
    'use strict';

    /* ---------- Lista wyboru z wyszukiwaniem (pojedyncza i wielokrotna). Bez JS zostaje zwykły <select>. ---------- */
    function normalize(text) {
        return text.toLowerCase().replace(/ł/g, 'l').normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    }

    function picker(select) {
        var $select = $(select);
        var multiple = select.multiple;
        var $box = $('<div class="sysmon-picker"><div class="sysmon-picker-chips"></div><input type="text" class="form-control" autocomplete="off" role="combobox" aria-expanded="false"><div class="sysmon-picker-list" role="listbox"></div></div>');
        var $chips = $box.find('.sysmon-picker-chips');
        var $input = $box.find('input').attr('placeholder', $select.data('placeholder') || T('Szukaj…')).attr('aria-label', $('label[for="' + select.id + '"]').text() || T('Szukaj'));
        var $list = $box.find('.sysmon-picker-list');
        var items = [];
        $select.find('option').each(function () {
            if (this.value !== '') {
                items.push({ option: this, group: $(this).parent('optgroup').attr('label') || '', text: this.text, key: normalize(this.text + ' ' + ($(this).parent('optgroup').attr('label') || '')) });
            }
        });
        var $filter = $($select.data('filter') || []);      // osobna lista "typ" zawęża wybór do jednej grupy
        $select.addClass('d-none').attr('tabindex', -1).after($box);
        if ($select.prop('required')) { $select.prop('required', false).data('required', true); }

        function chips() {
            $chips.empty();
            items.forEach(function (item) {
                if (!item.option.selected) { return; }
                $('<span class="badge badge-light border sysmon-picker-chip"></span>').text(item.text).append(
                    $('<button type="button" class="close" title="' + TE('Usuń') + '">&times;</button>').attr('aria-label', T('Usuń {name}', { name: item.text })).on('click', function () {
                        item.option.selected = false;
                        if (!multiple) { select.value = ''; }
                        $select.trigger('change');
                        chips();
                    })
                ).appendTo($chips);
            });
        }
        function close() { $list.removeClass('open').empty(); $input.attr('aria-expanded', 'false'); }
        function open() {
            var words = normalize($input.val()).split(/\s+/).filter(Boolean);
            var group = null;
            var shown = 0;
            var found = items.filter(function (item) {
                return !item.option.selected && (!$filter.val() || item.group === $filter.val()) && words.every(function (word) { return item.key.indexOf(word) !== -1; });
            });
            $list.empty().addClass('open');
            $input.attr('aria-expanded', 'true');
            found.slice(0, 60).forEach(function (item) {
                if (item.group !== group) {
                    group = item.group;
                    if (group) { $('<div class="sysmon-picker-group"></div>').text(group).appendTo($list); }
                }
                $('<button type="button" class="sysmon-picker-item" role="option" tabindex="-1"></button>').text(item.text).data('item', item).toggleClass('active', shown++ === 0).appendTo($list);
            });
            if (!found.length) { $('<div class="sysmon-picker-group"></div>').text(T('Nic nie pasuje')).appendTo($list); }
            if (found.length > 60) { $('<div class="sysmon-picker-group"></div>').text(T('…i jeszcze {n} – zawęź wyszukiwanie', { n: found.length - 60 })).appendTo($list); }
        }
        function choose($item) {
            var item = $item.data('item');
            if (!item) { return; }
            if (!multiple) { $select.find('option').prop('selected', false); }
            item.option.selected = true;
            $select.trigger('change');
            $input.val('');
            chips();
            if (multiple) { open(); $input.trigger('focus'); } else { close(); }
        }
        $input.on('focus click input', open).on('blur', function () { window.setTimeout(close, 150); }).on('keydown', function (e) {
            var $active = $list.find('.active');
            if (e.key === 'Enter') {
                e.preventDefault();
                choose($active);
            } else if (e.key === 'Escape') {
                close();
            } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                if (!$list.hasClass('open')) { open(); return; }
                var $all = $list.find('.sysmon-picker-item');
                var index = $all.index($active) + (e.key === 'ArrowDown' ? 1 : -1);
                if (index >= 0 && index < $all.length) {
                    $active.removeClass('active');
                    $all.eq(index).addClass('active')[0].scrollIntoView({ block: 'nearest' });
                }
            }
        });
        $list.on('mousedown', function (e) { e.preventDefault(); }).on('click', '.sysmon-picker-item', function () { choose($(this)); });
        $filter.on('change', function () { $input.val('').trigger('focus'); open(); });
        chips();
        $(select.form).on('submit', function (e) {
            if ($select.data('required') && !$select.find('option:selected').filter(function () { return this.value !== ''; }).length) {
                e.preventDefault();
                e.stopImmediatePropagation();
                $input.trigger('focus');
            }
        });
    }
    $('select.js-picker').each(function () { picker(this); });

    /* ---------- Osoby zadania: dodawanie i usuwanie wierszy ---------- */
    $(document).on('click', '.js-row-add', function () {
        var $form = $(this).closest('form');
        $form.find('.js-rows').append($form.find('template.js-row-template').html());
        $form.find('.js-rows .js-row').last().find('select').first().trigger('focus');
    });
    $(document).on('click', '.js-row-remove', function () { $(this).closest('.js-row').remove(); });
    $(document).on('change', '.js-task-person', function () {
        var fn = $(this).find('option:selected').data('function');
        var $function = $(this).closest('.js-row').find('.js-task-function');
        if (fn && !$function.val()) { $function.val(String(fn)); }
    });

    /* ---------- Edytor treści dokumentu ---------- */
    var FILE_URL = /^index\.php\?page=file&id=\d+$/;
    var BUTTONS = [
        ['formatBlock:H2', 'heading', T('Nagłówek')], ['formatBlock:H3', 'heading fa-xs', T('Mniejszy nagłówek')], ['formatBlock:P', 'paragraph', T('Zwykły tekst')], null,
        ['bold', 'bold', T('Pogrubienie')], ['italic', 'italic', T('Kursywa')], ['underline', 'underline', T('Podkreślenie')], ['strikeThrough', 'strikethrough', T('Przekreślenie')], null,
        ['insertUnorderedList', 'list-ul', T('Lista punktowana')], ['insertOrderedList', 'list-ol', T('Lista numerowana')], ['formatBlock:BLOCKQUOTE', 'quote-right', T('Cytat')], ['formatBlock:PRE', 'code', T('Kod / polecenia')], null,
        ['link', 'link', T('Wstaw link')], ['unlink', 'unlink', T('Usuń link')], ['table', 'table', T('Wstaw tabelę')], ['image', 'image', T('Wstaw zdjęcie')], ['insertHorizontalRule', 'minus', T('Linia')], null,
        ['removeFormat', 'eraser', T('Usuń formatowanie')], ['undo', 'undo', T('Cofnij')], ['redo', 'redo', T('Ponów')], ['source', 'file-code', T('Kod HTML')]
    ];

    $('.js-doc-editor').each(function () {
        var $root = $(this);
        var $source = $root.find('textarea');
        var $bar = $('<div class="doc-toolbar" role="toolbar" aria-label="' + TE('Formatowanie') + '"></div>');
        var $area = $('<div class="doc-content doc-area" contenteditable="true" role="textbox" aria-multiline="true"></div>').attr('aria-label', $('label[for="' + $source.attr('id') + '"]').text() || T('Treść'));
        var $status = $('<div class="small text-muted mt-1" aria-live="polite"></div>');
        var $file = $('<input type="file" accept="image/jpeg,image/png,image/webp,image/gif" multiple hidden>');
        var saved = null;
        var sourceMode = false;
        var uploading = 0;

        BUTTONS.forEach(function (button) {
            $bar.append(button ? $('<button type="button" class="btn btn-sm btn-default"></button>').attr({ 'data-cmd': button[0], title: button[2], 'aria-label': button[2] }).html('<i class="fas fa-' + button[1] + '"></i>') : '<span class="doc-toolbar-gap"></span>');
        });
        $area.html($source.val());
        $source.addClass('d-none').before($bar, $area).after($status, $file);
        document.execCommand('defaultParagraphSeparator', false, 'p');

        function remember() {
            var selection = window.getSelection();
            if (selection.rangeCount && $area[0].contains(selection.anchorNode)) { saved = selection.getRangeAt(0).cloneRange(); }
        }
        function restore() {
            var selection = window.getSelection();
            if (selection.rangeCount && $area[0].contains(selection.anchorNode) && document.activeElement === $area[0]) { return; }
            $area[0].focus();
            if (saved) {
                selection.removeAllRanges();
                selection.addRange(saved);
            }
        }
        function insert(html) { restore(); document.execCommand('insertHTML', false, html); remember(); }
        function esc(text) { return $('<i>').text(text).html(); }

        function upload(files) {
            Array.prototype.forEach.call(files, function (file) {
                var data = new FormData();
                data.append('csrf', $root.data('csrf'));
                data.append('file', file, file.name || 'zrzut.png');
                uploading++;
                $status.text(T('Wgrywam zdjęcie…'));
                $.ajax({ url: $root.data('upload'), method: 'POST', data: data, processData: false, contentType: false, dataType: 'json' })
                    .done(function (res) { insert('<img src="' + esc(res.url) + '" alt="' + esc(file.name || '').replace(/"/g, '&quot;') + '">'); $status.text(''); })
                    .fail(function (xhr) { $status.text((xhr.responseJSON && xhr.responseJSON.error) || T('Nie udało się wgrać zdjęcia.')); })
                    .always(function () { uploading--; });
            });
        }

        document.addEventListener('selectionchange', remember);      // ostatnie miejsce kursora w treści - tu trafia link, tabela i zdjęcie
        $bar.on('mousedown', 'button', function (e) { e.preventDefault(); }).on('click', 'button', function () {
            var command = String($(this).data('cmd')).split(':');
            if (command[0] === 'source') {
                sourceMode = !sourceMode;
                if (sourceMode) { $source.val($area.html()); } else { $area.html(new DOMParser().parseFromString($source.val(), 'text/html').body.innerHTML); clean($area[0]); }
                $source.toggleClass('d-none', !sourceMode);
                $area.toggleClass('d-none', sourceMode);
                $bar.find('button').not(this).prop('disabled', sourceMode);
                return;
            }
            if (command[0] === 'link') {
                remember();
                var url = window.prompt(T('Adres linku:'), 'https://');
                if (url && /^(https?:\/\/|mailto:|index\.php\?)/i.test(url)) {
                    restore();
                    if (window.getSelection().isCollapsed) { insert('<a href="' + esc(url).replace(/"/g, '&quot;') + '">' + esc(url) + '</a>'); } else { document.execCommand('createLink', false, url); }
                } else if (url && url !== 'https://') {
                    $status.text(T('Link musi zaczynać się od https://, http:// albo mailto:'));
                }
                return;
            }
            if (command[0] === 'table') {
                remember();
                var size = (window.prompt(T('Rozmiar tabeli (wiersze x kolumny):'), '3x3') || '').match(/(\d+)\s*[x×*]\s*(\d+)/i);
                if (size) {
                    var rows = Math.min(50, +size[1]);
                    var cols = Math.min(12, +size[2]);
                    var html = '<table><tbody>';
                    for (var r = 0; r < rows; r++) {
                        html += '<tr>' + new Array(cols + 1).join(r === 0 ? '<th><br></th>' : '<td><br></td>') + '</tr>';
                    }
                    insert(html + '</tbody></table><p><br></p>');
                }
                return;
            }
            if (command[0] === 'image') { remember(); $file.trigger('click'); return; }
            restore();
            document.execCommand(command[0], false, command[1] || null);
            remember();
        });
        $file.on('change', function () { upload(this.files); this.value = ''; });

        // Wklejanie: zdjęcie ze schowka wgrywamy, tekst sformatowany czyścimy ze stylów i obcych obrazków.
        function clean(root) {
            $(root).find('script,style,meta,link,title,iframe,object,embed,form,input,button,svg').remove();
            $(root).find('*').each(function () {
                var node = this;
                if (node.nodeName === 'IMG' && !FILE_URL.test(node.getAttribute('src') || '')) { $(node).remove(); return; }
                Array.prototype.slice.call(node.attributes).forEach(function (attribute) {
                    if (['href', 'src', 'alt', 'colspan', 'rowspan'].indexOf(attribute.name) === -1) { node.removeAttribute(attribute.name); }
                });
                if (node.hasAttribute('href') && !/^(https?:\/\/|mailto:|index\.php\?)/i.test(node.getAttribute('href'))) { node.removeAttribute('href'); }
            });
        }
        function images(transfer) { return Array.prototype.filter.call((transfer && transfer.files) || [], function (file) { return /^image\//.test(file.type); }); }
        $area.on('paste', function (e) {
            var data = e.originalEvent.clipboardData;
            var html = data.getData('text/html');
            var pictures = images(data);
            if (pictures.length && !data.getData('text/plain')) {
                e.preventDefault();
                remember();
                upload(pictures);
            } else if (html) {
                e.preventDefault();
                var doc = new DOMParser().parseFromString(html, 'text/html');
                var before = doc.body.querySelectorAll('img').length;
                clean(doc.body);
                if (before > doc.body.querySelectorAll('img').length) { $status.text(T('Obrazki z wklejonego tekstu pominięto – wstaw je przyciskiem „Wstaw zdjęcie” albo wklej pojedynczo.')); }
                document.execCommand('insertHTML', false, doc.body.innerHTML);
            }
        }).on('drop', function (e) {
            var pictures = images(e.originalEvent.dataTransfer);
            if (pictures.length) { e.preventDefault(); upload(pictures); }
        }).on('dragover', function (e) { e.preventDefault(); });

        $root.closest('form').on('submit', function (e) {
            if (uploading > 0) {
                e.preventDefault();
                $status.text(T('Poczekaj, aż zdjęcie się wgra, i zapisz ponownie.'));
                return;
            }
            if (!sourceMode) { $source.val($area.html()); }
        });
    });
});

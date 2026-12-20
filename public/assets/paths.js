// Ścieżki dostępu: filtrowanie listy elementów po rodzaju oraz zmiana kolejności hopów przeciąganiem.
// Wszystko działa też bez tego pliku (jedna lista z grupami + przyciski strzałek).
(function () {
    'use strict';

    /* ---------- Formularz hopa: rodzaj → elementy ---------- */
    var typeSelect = document.getElementById('ap-type');
    var elementSelect = document.getElementById('ap-element');
    var elementGroup = document.getElementById('ap-element-group');
    var labelInput = document.getElementById('ap-label');

    if (typeSelect && elementSelect) {
        // Zapamiętujemy komplet grup, żeby móc je przywracać (ukrywanie <optgroup> nie działa we wszystkich przeglądarkach).
        var groups = Array.prototype.slice.call(elementSelect.querySelectorAll('optgroup'));
        var emptyOption = elementSelect.querySelector('option[value=""]');

        var applyType = function (keepValue) {
            var type = typeSelect.value;
            var current = keepValue ? elementSelect.value : '';
            groups.forEach(function (group) {
                if (group.parentNode) {
                    group.parentNode.removeChild(group);
                }
            });
            if (type === '') {
                elementSelect.value = '';
                elementGroup.style.display = 'none';
                if (labelInput) {
                    labelInput.required = true;
                }
                return;
            }
            elementGroup.style.display = '';
            if (labelInput) {
                labelInput.required = false;
            }
            groups.forEach(function (group) {
                if (group.getAttribute('data-type') === type) {
                    elementSelect.appendChild(group);
                }
            });
            if (emptyOption) {
                emptyOption.textContent = '— ' + T('wybierz') + ' —';
            }
            elementSelect.value = current && current.indexOf(type + ':') === 0 ? current : '';
            if (!elementSelect.value) {
                elementSelect.selectedIndex = 0;
            }
        };

        typeSelect.addEventListener('change', function () {
            applyType(false);
            if (typeSelect.value === '' && labelInput) {
                labelInput.focus();
            }
        });
        applyType(true);
    }

    /* ---------- Przeciąganie hopów ---------- */
    var chain = document.querySelector('.ap-chain-editable');
    var reorderForm = document.querySelector('.ap-reorder-form');
    if (!chain || !reorderForm) {
        return;
    }

    var dragged = null;
    var startOrder = '';
    var steps = function () {
        return Array.prototype.slice.call(chain.querySelectorAll('.ap-step[data-hop-id]'));
    };
    var order = function () {
        return steps().map(function (step) { return step.getAttribute('data-hop-id'); }).join(',');
    };
    var clearMarks = function () {
        steps().forEach(function (step) { step.classList.remove('ap-drop-before', 'ap-drop-after'); });
    };

    chain.addEventListener('dragstart', function (event) {
        var step = event.target.closest ? event.target.closest('.ap-step[data-hop-id]') : null;
        if (!step) {
            return;
        }
        dragged = step;
        startOrder = order();
        step.classList.add('ap-dragging');
        event.dataTransfer.effectAllowed = 'move';
        try { event.dataTransfer.setData('text/plain', step.getAttribute('data-hop-id')); } catch (e) { /* IE */ }
    });

    chain.addEventListener('dragover', function (event) {
        if (!dragged) {
            return;
        }
        var target = event.target.closest ? event.target.closest('.ap-step[data-hop-id]') : null;
        if (!target || target === dragged) {
            return;
        }
        event.preventDefault();
        var rect = target.getBoundingClientRect();
        var after = event.clientX > rect.left + rect.width / 2;
        clearMarks();
        target.classList.add(after ? 'ap-drop-after' : 'ap-drop-before');
        target.setAttribute('data-drop', after ? 'after' : 'before');
    });

    chain.addEventListener('drop', function (event) {
        if (!dragged) {
            return;
        }
        var target = event.target.closest ? event.target.closest('.ap-step[data-hop-id]') : null;
        if (!target || target === dragged) {
            return;
        }
        event.preventDefault();
        if (target.getAttribute('data-drop') === 'after') {
            chain.insertBefore(dragged, target.nextSibling);
        } else {
            chain.insertBefore(dragged, target);
        }
    });

    chain.addEventListener('dragend', function () {
        if (!dragged) {
            return;
        }
        dragged.classList.remove('ap-dragging');
        dragged = null;
        clearMarks();
        var current = order();
        if (current !== startOrder) {
            // Kolejność zapisuje serwer i odsyła odświeżony łańcuch (strzałki i numery zgodne z nowym układem).
            reorderForm.querySelector('input[name="order"]').value = current;
            chain.style.opacity = '.5';
            reorderForm.submit();
        }
    });
})();

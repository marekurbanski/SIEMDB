// Edytor profilu: zmiana wymaga podglądu, nagłówek kolumny zaznacza wszystko, grupa menu zaznacza swoje pozycje.
(function () {
    var form = document.getElementById('profile-form');
    if (!form) { return; }
    form.addEventListener('change', function (event) {
        var box = event.target;
        if (box.dataset.action) {
            var row = box.closest('tr'), view = row.querySelector('[data-action="view"]');
            if (view && box !== view && box.checked) { view.checked = true; }
            if (box === view && !view.checked) {
                row.querySelectorAll('input[data-action]').forEach(function (other) { other.checked = false; });
            }
        }
        if (box.classList.contains('js-menu-group')) {
            box.closest('li').querySelectorAll('ul input').forEach(function (item) { item.checked = box.checked; });
        }
        groups();
    });
    form.querySelectorAll('.js-right-col').forEach(function (button) {
        button.addEventListener('click', function () {
            var boxes = Array.from(form.querySelectorAll('input[data-action="' + button.dataset.action + '"]'));
            var on = !boxes.every(function (box) { return box.checked; });
            boxes.forEach(function (box) {
                if (box.checked !== on) {
                    box.checked = on;
                    box.dispatchEvent(new Event('change', {bubbles: true}));
                }
            });
        });
    });
    function groups() {
        Array.from(form.querySelectorAll('.js-menu-group')).reverse().forEach(function (group) {
            var items = Array.from(group.closest('li').querySelectorAll('ul input:not(.js-menu-group)'));
            var checked = items.filter(function (item) { return item.checked; }).length;
            group.checked = items.length > 0 && checked === items.length;
            group.indeterminate = checked > 0 && checked < items.length;
        });
    }
    groups();
})();

// Odhacza wymagania hasła w trakcie pisania. Ostatecznie i tak sprawdza serwer (lib/passwords.php).
(function () {
    var tests = {upper: /\p{Lu}/u, lower: /\p{Ll}/u, digit: /\d/, special: /[^\p{L}\d\s]/u};
    document.querySelectorAll('.password-rules').forEach(function (list) {
        var input = document.getElementById(list.dataset.for);
        if (!input) { return; }
        function check() {
            list.querySelectorAll('li').forEach(function (item) {
                var rule = item.dataset.rule;
                var ok = rule === 'min' ? Array.from(input.value).length >= Number(list.dataset.min) : tests[rule].test(input.value);
                item.classList.toggle('text-success', ok);
                item.querySelector('i').className = (ok ? 'fas fa-check-circle' : 'far fa-circle') + ' mr-1';
            });
        }
        input.addEventListener('input', check);
        check();
    });
})();

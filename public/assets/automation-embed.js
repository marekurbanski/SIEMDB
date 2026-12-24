/* Edytor n8n w portalu SIEMDB: oznacza stronę w ramce portalu i ukrywa wylogowanie oraz ustawienia konta n8n
   (konta n8n prowadzi portal - własne hasło zmienione w n8n odcięłoby edytor od portalu). */
(function () {
    'use strict';
    var embedded = false;
    try { embedded = window.top !== window.self && window.top.location.host === window.location.host; } catch (e) { embedded = false; }
    if (!embedded) {
        // Poza ramką (np. otwarte w nowej karcie) - wracamy do portalu, żeby nawigacja i uprawnienia były jedne.
        if (!/\/automation\/(webhook|form|signin|signup)/.test(window.location.pathname)) {
            var rest = window.location.pathname.replace(/^\/automation\/?/, '');
            window.location.replace('/index.php?page=automation&view=editor&path=' + encodeURIComponent(rest || 'home/workflows'));
        }
        return;
    }
    document.documentElement.classList.add('siemdb-embed');
    var hidden = /^(sign out|wyloguj|settings|personal settings|ustawienia)$/i;
    var sweep = function () {
        document.querySelectorAll('[role="menuitem"], .el-dropdown-menu__item, a[href$="/settings/personal"], a[href$="/signout"]').forEach(function (el) {
            var text = (el.textContent || '').trim();
            if (hidden.test(text) || /\/(signout|settings\/personal|settings\/users)$/.test(el.getAttribute('href') || '')) {
                el.classList.add('siemdb-hidden');
            }
        });
        // Wylogowanie w n8n kończyłoby się ekranem logowania n8n; portal zaloguje ponownie.
        if (/\/automation\/signin/.test(window.location.pathname)) {
            window.top.location.href = '/index.php?page=automation&relogin=1';
        }
    };
    new MutationObserver(sweep).observe(document.documentElement, {childList: true, subtree: true});
    document.addEventListener('DOMContentLoaded', sweep);
})();

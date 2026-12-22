/*
 * Historia konfiguracji urządzenia sieciowego (zakładka Konfiguracja):
 *  - „Pokaż” wczytuje jedną wersję,
 *  - „Porównaj” (dokładnie dwie zaznaczone) pokazuje różnice obok siebie jak w PhpStorm:
 *    starsza wersja po lewej, nowsza po prawej, bloki usunięte / dodane / zmienione połączone łącznikami,
 *    panele przewijają się razem (dopasowanie po blokach), niezmienione fragmenty zwinięte.
 * Bez zewnętrznych bibliotek; różnice liczone algorytmem Myersa.
 */
(function () {
  "use strict";

  var ROW = 18;          // wysokość wiersza w px (musi zgadzać się z CSS)
  var CONTEXT = 3;       // ile niezmienionych linii zostaje wokół zmiany
  var MAX_D = 3000;      // limit „odległości” dla dokładnego dopasowania
  var COLORS = { del: "#f8b4b4", ins: "#a3d9a5", mod: "#a9c7f5" };

  function css() {
    if (document.getElementById("cfg-diff-css")) { return; }
    var s = document.createElement("style");
    s.id = "cfg-diff-css";
    s.textContent = [
      ".cfgd-box{border:1px solid #dee2e6;border-radius:4px;background:#fff}",
      ".cfgd-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 10px;border-bottom:1px solid #dee2e6;background:#f8f9fa;font-size:.85rem}",
      ".cfgd-head .cfgd-sp{flex:1}",
      ".cfgd-cols{display:grid;grid-template-columns:minmax(0,1fr) 56px minmax(0,1fr)}",
      ".cfgd-cap{padding:4px 10px;font-weight:600;font-size:.8rem;border-bottom:1px solid #dee2e6;background:#fbfbfc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}",
      ".cfgd-pane{height:600px;overflow:auto;font:12px/18px SFMono-Regular,Menlo,Consolas,monospace;background:#fff}",
      ".cfgd-gut{height:600px;position:relative;background:#fbfbfc;border-left:1px solid #e9ecef;border-right:1px solid #e9ecef;cursor:ns-resize}",
      ".cfgd-gut svg{position:absolute;left:0;top:0}",
      ".cfgd-in{min-width:100%;width:max-content}",
      ".cfgd-r{height:18px;white-space:pre;display:flex}",
      ".cfgd-n{flex:0 0 44px;text-align:right;padding-right:8px;color:#adb5bd;user-select:none;background:#fbfbfc;position:sticky;left:0}",
      ".cfgd-t{padding-right:12px}",
      ".cfgd-del{background:#fdecec}.cfgd-del .cfgd-n{background:#f9dada}",
      ".cfgd-ins{background:#e8f6e9}.cfgd-ins .cfgd-n{background:#d3efd5}",
      ".cfgd-mod{background:#e9f1fd}.cfgd-mod .cfgd-n{background:#d6e5fb}",
      ".cfgd-mod mark{background:#b9d1f7;padding:0;border-radius:2px}",
      ".cfgd-fold{color:#6c757d;background:repeating-linear-gradient(135deg,#f6f7f8,#f6f7f8 6px,#eef0f2 6px,#eef0f2 12px);cursor:pointer;font-style:italic}",
      ".cfgd-fold .cfgd-n{background:transparent}",
      ".cfgd-leg i{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 3px 0 8px;vertical-align:-1px}",
      ".cfgd-pre{max-height:600px;overflow:auto;white-space:pre;font-size:.8rem;margin:0}",
      "@media (max-width:767px){.cfgd-cols{grid-template-columns:minmax(0,1fr) 28px minmax(0,1fr)}}"
    ].join("\n");
    document.head.appendChild(s);
  }

  function esc(t) { return String(t).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function fmt(t, p) { return String(t).replace(/\{(\w+)\}/g, function (m, k) { return p[k] !== undefined ? p[k] : m; }); }

  /* ---------- różnice (Myers) ---------- */

  function myers(a, b) {
    var n = a.length, m = b.length, max = n + m, off = max + 1;
    var v = new Int32Array(2 * max + 3), trace = [];
    for (var d = 0; d <= max; d++) {
      if (d > MAX_D) { return null; }
      for (var k = -d; k <= d; k += 2) {
        var x = (k === -d || (k !== d && v[off + k - 1] < v[off + k + 1])) ? v[off + k + 1] : v[off + k - 1] + 1;
        var y = x - k;
        while (x < n && y < m && a[x] === b[y]) { x++; y++; }
        v[off + k] = x;
        if (x >= n && y >= m) { trace.push(v.slice(off - d, off + d + 1)); return back(trace, n, m); }
      }
      trace.push(v.slice(off - d, off + d + 1));
    }
    return null;
  }
  function back(trace, n, m) {
    var ops = [], x = n, y = m;
    for (var d = trace.length - 1; d > 0; d--) {
      var pv = trace[d - 1], k = x - y, pd = d - 1;
      var get = function (kk) { return pv[kk + pd]; };
      var pk = (k === -d || (k !== d && get(k - 1) < get(k + 1))) ? k + 1 : k - 1;
      var px = get(pk), py = px - pk;
      while (x > px && y > py) { ops.push(["=", x - 1, y - 1]); x--; y--; }
      if (x === px) { ops.push(["+", y - 1]); } else { ops.push(["-", x - 1]); }
      x = px; y = py;
    }
    while (x > 0 && y > 0) { ops.push(["=", x - 1, y - 1]); x--; y--; }
    return ops.reverse();
  }

  /** Lista segmentów: {eq: [[i, j], ...]} albo {del: [i...], ins: [j...]}. */
  function segments(a, b) {
    var pre = 0;
    while (pre < a.length && pre < b.length && a[pre] === b[pre]) { pre++; }
    var suf = 0;
    while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) { suf++; }
    var ma = a.slice(pre, a.length - suf), mb = b.slice(pre, b.length - suf);
    var ops = myers(ma, mb), approx = false;
    if (ops === null) {
      approx = true;
      ops = [];
      ma.forEach(function (_, i) { ops.push(["-", i]); });
      mb.forEach(function (_, j) { ops.push(["+", j]); });
    }
    var segs = [], cur = null, i;
    function eq(ia, ib) {
      if (!cur || !cur.eq) { cur = { eq: [] }; segs.push(cur); }
      cur.eq.push([ia, ib]);
    }
    for (i = 0; i < pre; i++) { eq(i, i); }
    ops.forEach(function (op) {
      if (op[0] === "=") { eq(op[1] + pre, op[2] + pre); return; }
      if (!cur || cur.eq) { cur = { del: [], ins: [] }; segs.push(cur); }
      if (op[0] === "-") { cur.del.push(op[1] + pre); } else { cur.ins.push(op[1] + pre); }
    });
    for (i = 0; i < suf; i++) { eq(a.length - suf + i, b.length - suf + i); }
    return { segs: segs, approx: approx };
  }

  /** Zmieniony wiersz: zaznacza środek, który różni się od pary (wspólny początek i koniec bez zaznaczenia). */
  function inline(s, other) {
    var p = 0;
    while (p < s.length && p < other.length && s[p] === other[p]) { p++; }
    var q = 0;
    while (q < s.length - p && q < other.length - p && s[s.length - 1 - q] === other[other.length - 1 - q]) { q++; }
    if (p + q >= s.length) { return esc(s); }
    return esc(s.slice(0, p)) + "<mark>" + esc(s.slice(p, s.length - q)) + "</mark>" + esc(s.slice(s.length - q));
  }

  /* ---------- widok porównania ---------- */

  function buildRows(A, B, segs, showAll, T) {
    var L = [], R = [], blocks = [], stats = { del: 0, ins: 0, mod: 0 };
    function row(arr, num, html, cls, foldId) {
      arr.push('<div class="cfgd-r' + (cls ? " cfgd-" + cls : "") + '"' + (foldId !== undefined ? ' data-fold="1"' : "") + '><span class="cfgd-n">' + (num === null ? "" : num) + '</span><span class="cfgd-t">' + html + "</span></div>");
    }
    segs.forEach(function (seg, si) {
      if (seg.eq) {
        var eqs = seg.eq, len = eqs.length, keep = [];
        if (showAll || len <= 2 * CONTEXT + 1) {
          keep = [[0, len]];
        } else {
          var head = si === 0 ? 0 : CONTEXT, tail = si === segs.length - 1 ? 0 : CONTEXT;
          keep = [[0, head], null, [len - tail, len]];
          if (head + tail >= len) { keep = [[0, len]]; }
        }
        keep.forEach(function (part) {
          if (part === null) {
            var hidden = len - (si === 0 ? 0 : CONTEXT) - (si === segs.length - 1 ? 0 : CONTEXT);
            var txt = "⋯ " + esc(fmt(T.unchanged, { n: hidden }));
            L.push('<div class="cfgd-r cfgd-fold" data-fold="1"><span class="cfgd-n"></span><span class="cfgd-t">' + txt + "</span></div>");
            R.push('<div class="cfgd-r cfgd-fold" data-fold="1"><span class="cfgd-n"></span><span class="cfgd-t">' + txt + "</span></div>");
            return;
          }
          for (var k = part[0]; k < part[1]; k++) {
            row(L, eqs[k][0] + 1, esc(A[eqs[k][0]]), "");
            row(R, eqs[k][1] + 1, esc(B[eqs[k][1]]), "");
          }
        });
        return;
      }
      var kind = seg.del.length && seg.ins.length ? "mod" : (seg.del.length ? "del" : "ins");
      stats[kind] += Math.max(seg.del.length, seg.ins.length);
      var blk = { kind: kind, lTop: L.length * ROW, rTop: R.length * ROW };
      seg.del.forEach(function (ia, n) {
        var pair = kind === "mod" && n < seg.ins.length ? B[seg.ins[n]] : null;
        row(L, ia + 1, pair !== null ? inline(A[ia], pair) : esc(A[ia]), kind === "mod" ? "mod" : "del");
      });
      seg.ins.forEach(function (ib, n) {
        var pair = kind === "mod" && n < seg.del.length ? A[seg.del[n]] : null;
        row(R, ib + 1, pair !== null ? inline(B[ib], pair) : esc(B[ib]), kind === "mod" ? "mod" : "ins");
      });
      blk.lBot = L.length * ROW;
      blk.rBot = R.length * ROW;
      blocks.push(blk);
    });
    return { L: L, R: R, blocks: blocks, stats: stats };
  }

  function compareView(host, va, vb, T) {
    css();
    if (va.id > vb.id) { var t = va; va = vb; vb = t; }
    var A = va.content.split("\n"), B = vb.content.split("\n");
    var diff = segments(A, B), showAll = false;
    var flat = !va.original || !vb.original;

    function cap(v) { return T.version + " #" + v.id + " · " + T.from + " " + v.created_at + " " + T.to + " " + (v.until || T.now); }

    function render() {
      var r = buildRows(A, B, diff.segs, showAll, T);
      var s = r.stats;
      var same = !r.blocks.length;
      host.innerHTML =
        '<div class="cfgd-box">' +
        '<div class="cfgd-head"><strong><i class="fas fa-columns mr-1"></i>#' + va.id + " ↔ #" + vb.id + "</strong>" +
        '<span class="cfgd-leg small text-muted"><i style="background:' + COLORS.del + '"></i>' + esc(T.removed) + " " + s.del +
        '<i style="background:' + COLORS.ins + '"></i>' + esc(T.added) + " " + s.ins +
        '<i style="background:' + COLORS.mod + '"></i>' + esc(T.changed) + " " + s.mod + "</span>" +
        '<label class="small mb-0 ml-2"><input type="checkbox" class="js-cfgd-all mr-1"' + (showAll ? " checked" : "") + ">" + esc(T.showAll) + "</label>" +
        '<span class="cfgd-sp"></span><button type="button" class="btn btn-xs btn-default js-cfg-close"><i class="fas fa-times mr-1"></i>' + esc(T.close) + "</button></div>" +
        (flat ? '<div class="small text-muted px-2 py-1 border-bottom">' + esc(T.flat) + "</div>" : "") +
        (diff.approx ? '<div class="small text-warning px-2 py-1 border-bottom">' + esc(T.tooBig) + "</div>" : "") +
        (same ? '<div class="p-3 text-success"><i class="fas fa-check mr-1"></i>' + esc(T.same) + "</div>" : "") +
        '<div class="cfgd-cols"><div class="cfgd-cap" title="' + esc(cap(va)) + '">' + esc(cap(va)) + '</div><div class="cfgd-cap"></div><div class="cfgd-cap" title="' + esc(cap(vb)) + '">' + esc(cap(vb)) + "</div>" +
        '<div class="cfgd-pane js-l"><div class="cfgd-in">' + r.L.join("") + '</div></div><div class="cfgd-gut js-g"></div><div class="cfgd-pane js-r"><div class="cfgd-in">' + r.R.join("") + "</div></div></div></div>";
      wire(r);
    }

    function wire(r) {
      var left = host.querySelector(".js-l"), right = host.querySelector(".js-r"), gut = host.querySelector(".js-g");
      var lH = left.firstChild.offsetHeight, rH = right.firstChild.offsetHeight;
      // Punkty kotwiczące do przeliczania przewijania: początki i końce bloków po obu stronach.
      var anchors = [[0, 0]];
      r.blocks.forEach(function (b) { anchors.push([b.lTop, b.rTop], [b.lBot, b.rBot]); });
      anchors.push([lH, rH]);
      function map(y, from, to) {
        for (var i = 0; i < anchors.length - 1; i++) {
          var a0 = anchors[i][from], a1 = anchors[i + 1][from];
          if (y <= a1 || i === anchors.length - 2) {
            var b0 = anchors[i][to], b1 = anchors[i + 1][to];
            if (a1 === a0) { return b1; }
            return b0 + (Math.min(Math.max(y, a0), a1) - a0) * (b1 - b0) / (a1 - a0);
          }
        }
        return y;
      }
      var lock = false;
      function sync(src, dst, from, to) {
        if (lock) { return; }
        lock = true;
        // Na początku wyrównane górne krawędzie, na końcu dolne, pomiędzy - płynnie (jak w PhpStorm).
        var maxS = src.scrollHeight - src.clientHeight, f = maxS > 0 ? Math.min(1, src.scrollTop / maxS) : 0;
        dst.scrollTop = map(src.scrollTop + src.clientHeight * f, from, to) - dst.clientHeight * f;
        draw();
        setTimeout(function () { lock = false; }, 30);   // nie requestAnimationFrame: w karcie w tle nie wywołuje się
      }
      left.addEventListener("scroll", function () { sync(left, right, 0, 1); });
      right.addEventListener("scroll", function () { sync(right, left, 1, 0); });
      gut.addEventListener("wheel", function (e) { e.preventDefault(); left.scrollTop += e.deltaY; }, { passive: false });

      function draw() {
        var w = gut.clientWidth, h = gut.clientHeight, ls = left.scrollTop, rs = right.scrollTop, out = [];
        r.blocks.forEach(function (b) {
          var y1 = b.lTop - ls, y2 = b.lBot - ls, y3 = b.rTop - rs, y4 = b.rBot - rs;
          if (Math.max(y2, y4) < -ROW || Math.min(y1, y3) > h + ROW) { return; }
          if (y2 - y1 < 2) { y2 = y1 + 2; }
          if (y4 - y3 < 2) { y4 = y3 + 2; }
          var c = w / 2, col = COLORS[b.kind];
          out.push('<path d="M0 ' + y1 + " C" + c + " " + y1 + " " + c + " " + y3 + " " + w + " " + y3 + " L" + w + " " + y4 + " C" + c + " " + y4 + " " + c + " " + y2 + " 0 " + y2 +
            ' Z" fill="' + col + '" fill-opacity=".55" stroke="' + col + '" stroke-width="1"/>');
        });
        gut.innerHTML = '<svg width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + " " + h + '">' + out.join("") + "</svg>";
      }
      draw();
      host.querySelector(".js-cfgd-all").addEventListener("change", function () { showAll = this.checked; render(); });
      host.querySelectorAll("[data-fold]").forEach(function (el) { el.addEventListener("click", function () { showAll = true; render(); }); });
      // Pierwsza zmiana na górze widoku.
      if (r.blocks.length) { left.scrollTop = Math.max(0, r.blocks[0].lTop - 3 * ROW); sync(left, right, 0, 1); }
    }

    render();
  }

  function singleView(host, v, T) {
    css();
    host.innerHTML = '<div class="cfgd-box"><div class="cfgd-head"><strong><i class="fas fa-file-code mr-1"></i>' + esc(T.version) + " #" + v.id + "</strong>" +
      '<span class="small text-muted">' + esc(T.from) + " " + esc(v.created_at) + " " + esc(T.to) + " " + esc(v.until || T.now) + " · " + v.content.split("\n").length + " " + esc(T.lines) + "</span>" +
      '<span class="cfgd-sp"></span><button type="button" class="btn btn-xs btn-default js-cfg-close"><i class="fas fa-times mr-1"></i>' + esc(T.close) + "</button></div>" +
      (!v.original ? '<div class="small text-muted px-2 py-1 border-bottom">' + esc(T.flat) + "</div>" : "") +
      '<pre class="code-box cfgd-pre">' + esc(v.content) + "</pre></div>";
  }

  /* ---------- zakładka ---------- */

  function init(root) {
    var T = {};
    try { T = JSON.parse(root.getAttribute("data-i18n") || "{}"); } catch (e) { /* teksty domyślne */ }
    var view = root.querySelector(".js-cfg-view"), btn = root.querySelector(".js-cfg-compare"), hint = root.querySelector(".js-cfg-hint");
    var cache = {};

    function load(id) {
      if (cache[id]) { return Promise.resolve(cache[id]); }
      return fetch("index.php?page=netconfig&id=" + encodeURIComponent(id), { credentials: "same-origin", cache: "no-store", headers: { "X-Requested-With": "XMLHttpRequest" } })
        .then(function (r) { return r.json(); })
        .then(function (j) { if (!j || !j.ok) { throw new Error(j && j.error ? j.error : "error"); } cache[id] = j; return j; });
    }
    function busy() { view.hidden = false; view.innerHTML = '<div class="text-muted p-2"><i class="fas fa-spinner fa-spin mr-1"></i>' + esc(T.loading) + "</div>"; }
    function fail(e) { view.innerHTML = '<div class="alert alert-danger mb-0">' + esc(T.error) + " " + esc(e && e.message ? e.message : "") + "</div>"; }
    function show() { view.scrollIntoView({ behavior: "smooth", block: "start" }); }

    function picks() { return Array.prototype.slice.call(root.querySelectorAll(".js-cfg-pick:checked")); }
    function update() {
      var on = picks().length === 2;
      root.querySelectorAll(".js-cfg-pick").forEach(function (c) { c.disabled = on && !c.checked; });
      if (btn) {
        btn.disabled = !on;
        btn.classList.toggle("btn-success", on);
        btn.classList.toggle("btn-secondary", !on);
      }
      if (hint) { hint.style.visibility = on ? "hidden" : ""; }
    }
    root.addEventListener("change", function (e) { if (e.target.classList.contains("js-cfg-pick")) { update(); } });
    root.addEventListener("click", function (e) {
      var s = e.target.closest(".js-cfg-show");
      if (s) {
        busy();
        load(s.getAttribute("data-id")).then(function (v) { singleView(view, v, T); show(); }, fail);
        return;
      }
      if (e.target.closest(".js-cfg-close")) { view.hidden = true; view.innerHTML = ""; return; }
      if (btn && e.target.closest(".js-cfg-compare") && !btn.disabled) {
        var ids = picks().map(function (c) { return c.value; });
        if (ids.length !== 2) { return; }
        busy();
        Promise.all([load(ids[0]), load(ids[1])]).then(function (v) { compareView(view, v[0], v[1], T); show(); }, fail);
      }
    });
    update();
  }

  function boot() { document.querySelectorAll(".nd-config").forEach(init); }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", boot); } else { boot(); }
})();

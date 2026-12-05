// Roon Site Bridge web admin: live updates without reloading the page.
// Every few seconds the page is fetched in the background and only the parts marked
// data-live-id are swapped in place, so scroll position, selections and typing are kept.
(function () {
  "use strict";
  var EVERY = 10000;
  var body = document.body;
  var toggle = document.getElementById("live-toggle");
  var ageEl = document.getElementById("live-age");
  var lastOK = Date.now();
  var timer = null;
  var busy = false;

  function load(key, def) {
    try { var v = localStorage.getItem(key); return v === null ? def : v; } catch (e) { return def; }
  }
  function save(key, v) {
    try { localStorage.setItem(key, v); } catch (e) { /* private mode etc. */ }
  }

  var paused = load("rsb-live", "on") === "off";

  function userIsBusy() {
    var a = document.activeElement;
    if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return true;
    var sel = window.getSelection && window.getSelection();
    return !!(sel && !sel.isCollapsed && String(sel).length > 0); // don't wipe a text selection
  }

  function showAge() {
    if (!ageEl) return;
    if (paused) { ageEl.textContent = ""; return; }
    var s = Math.round((Date.now() - lastOK) / 1000);
    ageEl.textContent = s < 2 ? "updated just now" : "updated " + s + "s ago";
  }

  function render() {
    if (!toggle) return;
    toggle.textContent = paused ? "Paused" : "Live";
    toggle.className = "live-toggle " + (paused ? "off" : "on");
    toggle.setAttribute("aria-pressed", paused ? "false" : "true");
    toggle.title = paused ? "Click to resume live updates" : "Click to pause live updates";
    showAge();
  }

  function refresh() {
    if (paused || busy || document.hidden || userIsBusy()) return;
    busy = true;
    fetch(location.pathname + location.search, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) {
        if (r.redirected && /\/login/.test(r.url)) { signedOut(); return null; }
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.text();
      })
      .then(function (html) {
        if (html === null || html === undefined) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        doc.querySelectorAll("[data-live-id]").forEach(function (fresh) {
          var cur = document.querySelector('[data-live-id="' + CSS.escape(fresh.getAttribute("data-live-id")) + '"]');
          if (cur && cur.innerHTML !== fresh.innerHTML) cur.innerHTML = fresh.innerHTML;
        });
        lastOK = Date.now();
        body.classList.remove("stale");
      })
      .catch(function () { body.classList.add("stale"); })
      .then(function () { busy = false; showAge(); });
  }

  function signedOut() {
    paused = true;
    clearInterval(timer);
    var n = document.getElementById("live-note");
    if (n) { n.hidden = false; }
    render();
  }

  if (body.hasAttribute("data-live")) {
    if (toggle) {
      toggle.hidden = false;
      toggle.addEventListener("click", function () {
        paused = !paused;
        save("rsb-live", paused ? "off" : "on");
        render();
        if (!paused) refresh();
      });
    }
    render();
    timer = setInterval(refresh, EVERY);
    setInterval(showAge, 1000);
    document.addEventListener("visibilitychange", function () { if (!document.hidden) refresh(); });
  }

  // Confirmation for destructive forms (replaces inline handlers; CSP allows no inline script).
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) {
      if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
    });
  });
})();

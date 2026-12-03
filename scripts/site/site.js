// Theme toggle, code copy buttons, "on this page" highlighting and search. No dependencies, no inline handlers.
(function () {
  "use strict";
  var root = document.documentElement;

  // ---- theme: system by default, then light, then dark ----
  var toggle = document.getElementById("theme-toggle");
  function current() {
    var t = root.getAttribute("data-theme");
    if (t) return t;
    return window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  if (toggle) {
    toggle.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("bosun-docs-theme", next); } catch (e) {}
    });
  }

  // ---- copy buttons on code blocks ----
  document.querySelectorAll("pre").forEach(function (pre) {
    var code = pre.querySelector("code");
    if (!code || !navigator.clipboard) return;
    var b = document.createElement("button");
    b.type = "button";
    b.className = "copy";
    b.textContent = "Copy";
    b.setAttribute("aria-label", "Copy this code to the clipboard");
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(code.innerText).then(function () {
        b.textContent = "Copied";
        setTimeout(function () { b.textContent = "Copy"; }, 1400);
      });
    });
    pre.appendChild(b);
  });

  // ---- "on this page": mark the heading being read ----
  var links = {};
  document.querySelectorAll(".toc a[href^='#']").forEach(function (a) { links[a.getAttribute("href").slice(1)] = a; });
  var heads = Object.keys(links).map(function (id) { return document.getElementById(id); }).filter(Boolean);
  if (heads.length && "IntersectionObserver" in window) {
    var visible = {};
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { visible[e.target.id] = e.isIntersecting; });
      var first = heads.find(function (h) { return visible[h.id]; });
      if (!first) return;
      Object.keys(links).forEach(function (k) { links[k].removeAttribute("aria-current"); });
      links[first.id].setAttribute("aria-current", "true");
    }, { rootMargin: "-70px 0px -70% 0px" });
    heads.forEach(function (h) { io.observe(h); });
  }

  // ---- search ----
  var dlg = document.getElementById("search");
  var openers = document.querySelectorAll("[data-search-open]");
  if (!dlg || typeof dlg.showModal !== "function") {
    openers.forEach(function (o) { o.hidden = true; });
    return;
  }
  var input = dlg.querySelector("input");
  var list = dlg.querySelector("ul");
  var index = null, loading = false, picked = 0, shown = [];
  var base = document.querySelector("meta[name=site-root]");
  base = base ? base.content : "";

  function load(cb) {
    if (index) return cb();
    if (loading) return;
    loading = true;
    fetch(base + "search-index.json").then(function (r) { return r.json(); }).then(function (j) {
      index = j; cb();
    }).catch(function () {
      loading = false;
      list.textContent = "";
      var li = document.createElement("li");
      li.className = "empty";
      li.textContent = "Search could not load. Use the menu instead.";
      list.appendChild(li);
    });
  }

  function words(q) { return q.toLowerCase().split(/[^a-z0-9_.:-]+/).filter(Boolean); }

  function run() {
    var ws = words(input.value);
    list.textContent = "";
    shown = [];
    picked = 0;
    if (!ws.length) return;
    var scored = [];
    index.forEach(function (e) {
      var hay = (e.h + " " + e.t).toLowerCase(), title = (e.p + " " + e.h).toLowerCase(), s = 0;
      for (var i = 0; i < ws.length; i++) {
        if (hay.indexOf(ws[i]) < 0) return;
        if (title.indexOf(ws[i]) >= 0) s += 8;
        if (e.h.toLowerCase().indexOf(ws[i]) === 0) s += 4;
        s += 1;
      }
      if (e.u === "api-reference.html") s -= 6; // generated reference: the guides answer a question first
      if (e.a === "") s += 2; // a page's own top section ranks above a subsection with the same words
      scored.push([s, e]);
    });
    scored.sort(function (a, b) { return b[0] - a[0]; });
    shown = scored.slice(0, 9).map(function (x) { return x[1]; });
    if (!shown.length) {
      var li = document.createElement("li");
      li.className = "empty";
      li.textContent = "Nothing matches. Try fewer or different words.";
      list.appendChild(li);
      return;
    }
    shown.forEach(function (e, i) {
      var li = document.createElement("li"), a = document.createElement("a");
      a.href = base + e.u + (e.a ? "#" + e.a : "");
      var t = document.createElement("span"); t.className = "r-title";
      t.textContent = e.a ? e.p + " › " + e.h : e.p;
      var s = document.createElement("span"); s.className = "r-snip";
      var at = e.t.toLowerCase().indexOf(ws[0]), from = Math.max(0, at - 40);
      s.textContent = (from ? "…" : "") + e.t.slice(from, from + 120) + (e.t.length > from + 120 ? "…" : "");
      a.appendChild(t); a.appendChild(s);
      if (i === 0) li.className = "on";
      li.appendChild(a);
      list.appendChild(li);
    });
  }

  function mark() {
    Array.prototype.forEach.call(list.children, function (li, i) { li.className = i === picked ? "on" : ""; });
    var on = list.children[picked];
    if (on && on.scrollIntoView) on.scrollIntoView({ block: "nearest" });
  }

  function open() {
    if (!dlg.open) dlg.showModal();
    input.focus();
    input.select();
    load(run);
  }
  openers.forEach(function (o) { o.addEventListener("click", open); });
  input.addEventListener("input", function () { load(run); });
  input.addEventListener("keydown", function (e) {
    if (e.key === "ArrowDown" && shown.length) { picked = (picked + 1) % shown.length; mark(); e.preventDefault(); }
    else if (e.key === "ArrowUp" && shown.length) { picked = (picked + shown.length - 1) % shown.length; mark(); e.preventDefault(); }
    else if (e.key === "Enter" && shown.length) { var a = list.children[picked].querySelector("a"); if (a) location.href = a.href; }
  });
  dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); });
  document.addEventListener("keydown", function (e) {
    var typing = /^(input|textarea|select)$/i.test((e.target.tagName || ""));
    if ((e.key === "/" && !typing && !dlg.open) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k")) {
      e.preventDefault();
      open();
    }
  });
})();

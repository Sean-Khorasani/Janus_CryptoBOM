/* Janus CryptoBOM public site — tiny, dependency-free enhancements. */
(function () {
  "use strict";

  var root = document.documentElement;
  var themeKey = "janus-site-theme";

  function applyTheme(theme) {
    if (theme === "light" || theme === "dark") {
      root.dataset.theme = theme;
    } else {
      root.removeAttribute("data-theme");
    }
    var btn = document.querySelector("[data-theme-toggle]");
    if (btn) {
      var current = root.dataset.theme === "light" ? "light" : "dark";
      btn.setAttribute("aria-label", current === "light" ? "Switch to dark theme" : "Switch to light theme");
      btn.setAttribute("title", current === "light" ? "Switch to dark theme" : "Switch to light theme");
      btn.dataset.currentTheme = current;
    }
  }

  function initTheme() {
    var saved = null;
    try { saved = localStorage.getItem(themeKey); } catch (err) { /* storage unavailable */ }
    applyTheme(saved);
    var btn = document.querySelector("[data-theme-toggle]");
    if (!btn) return;
    btn.addEventListener("click", function () {
      var current = root.dataset.theme === "light" ? "light" : "dark";
      var next = current === "light" ? "dark" : "light";
      applyTheme(next);
      try { localStorage.setItem(themeKey, next); } catch (err) { /* ignore */ }
    });
  }

  function initNav() {
    var toggle = document.querySelector(".nav-toggle");
    var links = document.getElementById("site-nav");
    if (!toggle || !links) return;
    function close() {
      links.classList.remove("open");
      toggle.setAttribute("aria-expanded", "false");
    }
    toggle.addEventListener("click", function () {
      var open = !links.classList.contains("open");
      links.classList.toggle("open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") close();
    });
    links.addEventListener("click", function (event) {
      if (event.target && event.target.closest && event.target.closest("a")) close();
    });
  }

  function initCopy() {
    document.querySelectorAll("[data-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-copy");
        var target = document.getElementById(targetId);
        if (!target) return;
        var text = target.innerText;
        var done = function (ok) {
          var old = btn.textContent;
          btn.textContent = ok ? "Copied" : "Copy failed";
          window.setTimeout(function () { btn.textContent = old; }, 1600);
        };
        if (navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(function () { done(true); }).catch(function () { done(false); });
        } else {
          try {
            var area = document.createElement("textarea");
            area.value = text;
            area.style.position = "fixed";
            area.style.opacity = "0";
            document.body.appendChild(area);
            area.select();
            var ok = document.execCommand("copy");
            document.body.removeChild(area);
            done(ok);
          } catch (err) { done(false); }
        }
      });
    });
  }

  function initDocsFilter() {
    var input = document.querySelector("[data-doc-filter]");
    if (!input) return;
    var cards = Array.prototype.slice.call(document.querySelectorAll("[data-doc-card]"));
    var empty = document.querySelector(".empty-filter");
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      var shown = 0;
      cards.forEach(function (card) {
        var haystack = (card.textContent + " " + (card.getAttribute("data-tags") || "")).toLowerCase();
        var match = !q || haystack.indexOf(q) !== -1;
        card.hidden = !match;
        if (match) shown += 1;
      });
      if (empty) empty.classList.toggle("show", shown === 0);
    });
  }

  function initReveal() {
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    if (!("IntersectionObserver" in window)) return;
    var items = Array.prototype.slice.call(document.querySelectorAll("[data-reveal]"));
    if (!items.length) return;
    root.classList.add("reveal-ready");
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.05 });
    items.forEach(function (item) { observer.observe(item); });
  }

  function init() {
    initTheme();
    initNav();
    initCopy();
    initDocsFilter();
    initReveal();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

// Small progressive enhancements; every page works without this script.
(function () {
  // Filters submit as soon as a choice changes.
  document.querySelectorAll("[data-autosubmit]").forEach(function (el) {
    el.addEventListener("change", function () { el.form && el.form.submit(); });
  });

  // Confirm destructive actions.
  document.querySelectorAll("[data-confirm]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      if (!window.confirm(btn.getAttribute("data-confirm"))) e.preventDefault();
    });
  });

  // Owner picker: summarise the chosen names in the closed control, close on outside click.
  document.querySelectorAll("details.picker").forEach(function (d) {
    var summary = d.querySelector("summary");
    function update() {
      var names = Array.from(d.querySelectorAll("input:checked")).map(function (i) {
        return i.nextElementSibling.textContent.trim();
      });
      summary.textContent = names.length ? names.join(", ") : summary.getAttribute("data-empty");
    }
    d.addEventListener("change", update);
    document.addEventListener("click", function (e) { if (!d.contains(e.target)) d.open = false; });
  });

  // Copy buttons: data-copy names the element whose text to copy.
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var el = document.getElementById(btn.getAttribute("data-copy"));
      var done = function () { var t = btn.textContent; btn.textContent = "Copied"; setTimeout(function () { btn.textContent = t; }, 1500); };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(el.value || el.textContent).then(done);
      } else { el.select(); document.execCommand("copy"); done(); }
    });
  });

  // While a scan runs, poll and reload once it finishes so new items show up.
  if (document.body.dataset.scanning === "1") {
    var timer = setInterval(function () {
      fetch("/api/status").then(function (r) { return r.json(); }).then(function (s) {
        if (!s.scanning) {
          clearInterval(timer);
          var url = new URL(window.location.href);
          url.searchParams.delete("flash"); url.searchParams.delete("kind");
          window.location.replace(url.toString());
        }
      }).catch(function () {});
    }, 4000);
  }
})();

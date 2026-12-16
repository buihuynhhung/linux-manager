// Đổi giờ UTC sang giờ địa phương, và cập nhật trạng thái máy qua SSE.
(function () {
  "use strict";

  // "5 phút trước", "3 ngày trước"… cho <time class="rel">.
  function relative(d) {
    var s = Math.round((Date.now() - d.getTime()) / 1000);
    if (s < 60) return "vừa xong";
    var m = Math.floor(s / 60);
    if (m < 60) return m + " phút trước";
    var h = Math.floor(m / 60);
    if (h < 24) return h + " giờ trước";
    var days = Math.floor(h / 24);
    if (days < 60) return days + " ngày trước";
    return d.toLocaleDateString();
  }

  function localTimes(root) {
    root.querySelectorAll("time[datetime]").forEach(function (t) {
      var d = new Date(t.getAttribute("datetime"));
      if (isNaN(d.getTime())) return;
      if (t.classList.contains("rel")) {
        t.title = d.toLocaleString();
        t.textContent = relative(d);
      } else {
        t.title = t.textContent;
        t.textContent = d.toLocaleString();
      }
    });
  }

  // Đánh dấu mục menu của trang hiện tại.
  function markNav() {
    var path = location.pathname;
    document.querySelectorAll(".nav a:not(.brand)").forEach(function (a) {
      var href = a.getAttribute("href");
      var here = href === "/" ? (path === "/" || path.indexOf("/machines/") === 0)
        : (path === href || path.indexOf(href + "/") === 0);
      if (here) a.setAttribute("aria-current", "page");
    });
  }

  // Thanh thao tác hàng loạt: chỉ hiện (và nổi ở đáy màn hình) khi đã chọn máy.
  function updateBulk() {
    var bar = document.querySelector("[data-bulk]");
    if (!bar) return;
    var n = document.querySelectorAll('input[name="machine"][form="bulk"]:checked').length;
    bar.classList.toggle("is-hidden", n === 0);
    bar.classList.toggle("is-floating", n > 0);
    var hint = document.querySelector("[data-bulk-hint]");
    if (hint) hint.hidden = n > 0;
    var label = bar.querySelector("[data-bulk-count]");
    if (label) label.textContent = "đã chọn " + n + " máy; luôn có bước xác nhận";
  }

  document.addEventListener("DOMContentLoaded", function () {
    localTimes(document);
    markNav();
    // Bộ lọc theo ngày: gửi kèm múi giờ của trình duyệt (phút lệch so với UTC).
    document.querySelectorAll("form[data-tz] input[name=tz]").forEach(function (i) {
      i.value = String(-new Date().getTimezoneOffset());
    });
    setInterval(function () {
      document.querySelectorAll("time.rel[datetime]").forEach(function (t) {
        var d = new Date(t.getAttribute("datetime"));
        if (!isNaN(d.getTime())) t.textContent = relative(d);
      });
    }, 60000);
    document.body.addEventListener("htmx:afterSwap", function (e) {
      localTimes(e.target.parentNode || document);
      updateBulk();
    });

    // Thao tác hàng loạt: ô "chọn tất cả" ở đầu bảng.
    var all = document.querySelector("[data-select-all]");
    if (all) {
      all.addEventListener("change", function () {
        document.querySelectorAll('input[name="machine"][form="bulk"]').forEach(function (c) {
          c.checked = all.checked;
        });
        updateBulk();
      });
    }
    document.addEventListener("change", function (e) {
      if (e.target.matches && e.target.matches('input[name="machine"][form="bulk"]')) updateBulk();
    });
    updateBulk();

    var live = document.querySelector("[data-live]");
    if (!live || !window.EventSource) return;
    var es = new EventSource("/events");
    es.addEventListener("machine", function (e) {
      var id = String(parseInt(e.data, 10));
      var els = document.querySelectorAll('[data-machine="' + id + '"]');
      if (els.length === 0 && live.dataset.live === "list") {
        // Máy chưa có trong bảng: máy mới đăng ký, hoặc vừa khớp bộ lọc.
        // Chỉ tải lại trang khi máy đó thuộc bộ lọc hiện tại, và khi chưa
        // chọn máy nào (để không mất lựa chọn).
        if (document.querySelector('input[name="machine"]:checked')) return;
        fetch("/machines/" + id + "/row" + (live.dataset.qs || ""), { credentials: "same-origin" })
          .then(function (r) { return r.ok ? r.text() : ""; })
          .then(function (html) { if (html.trim() !== "") location.reload(); });
        return;
      }
      els.forEach(function (el) {
        // Giữ ô chọn của dòng khi tải lại dòng đó.
        var box = el.querySelector('input[name="machine"]');
        var checked = box && box.checked;
        htmx.ajax("GET", el.dataset.src, { target: el, swap: "outerHTML" }).then(function () {
          if (!checked) return;
          var fresh = document.querySelector('[data-machine="' + id + '"] input[name="machine"]');
          if (fresh) fresh.checked = true;
          updateBulk();
        });
      });
    });
    es.addEventListener("reload", function () { location.reload(); });
  });
})();

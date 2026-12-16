// Đổi giờ UTC sang giờ địa phương, và cập nhật trạng thái máy qua SSE.
(function () {
  "use strict";

  function localTimes(root) {
    root.querySelectorAll("time[datetime]").forEach(function (t) {
      var d = new Date(t.getAttribute("datetime"));
      if (!isNaN(d.getTime())) {
        t.title = t.textContent;
        t.textContent = d.toLocaleString();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    localTimes(document);
    document.body.addEventListener("htmx:afterSwap", function (e) {
      localTimes(e.target.parentNode || document);
    });

    // Thao tác hàng loạt: ô "chọn tất cả" ở đầu bảng.
    var all = document.querySelector("[data-select-all]");
    if (all) {
      all.addEventListener("change", function () {
        document.querySelectorAll('input[name="machine"][form="bulk"]').forEach(function (c) {
          c.checked = all.checked;
        });
      });
    }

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
        });
      });
    });
    es.addEventListener("reload", function () { location.reload(); });
  });
})();

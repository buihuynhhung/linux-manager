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

    var live = document.querySelector("[data-live]");
    if (!live || !window.EventSource) return;
    var es = new EventSource("/events");
    es.addEventListener("machine", function (e) {
      var id = String(parseInt(e.data, 10));
      var els = document.querySelectorAll('[data-machine="' + id + '"]');
      if (els.length === 0 && live.dataset.live === "list") {
        // Máy mới đăng ký: tải lại danh sách.
        location.reload();
        return;
      }
      els.forEach(function (el) {
        htmx.ajax("GET", el.dataset.src, { target: el, swap: "outerHTML" });
      });
    });
    es.addEventListener("reload", function () { location.reload(); });
  });
})();

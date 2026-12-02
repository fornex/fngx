// SPDX-License-Identifier: GPL-3.0-or-later
// Script of the WHM pages. The pages work without it; it only refreshes
// the page of a background job when the job ends.
(function () {
  "use strict";
  function poll(el) {
    var url = el.getAttribute("data-poll");
    if (!url) {
      return;
    }
    var timer = window.setInterval(function () {
      var xhr = new XMLHttpRequest();
      xhr.open("GET", url);
      xhr.onload = function () {
        if (xhr.status !== 200) {
          return;
        }
        var s;
        try {
          s = JSON.parse(xhr.responseText);
        } catch (e) {
          return;
        }
        if (!s.running) {
          window.clearInterval(timer);
          window.location.reload();
        }
      };
      xhr.send();
    }, 2000);
  }
  document.addEventListener("DOMContentLoaded", function () {
    var els = document.querySelectorAll(".fngx-job[data-poll]");
    for (var i = 0; i < els.length; i++) {
      poll(els[i]);
    }
  });
})();

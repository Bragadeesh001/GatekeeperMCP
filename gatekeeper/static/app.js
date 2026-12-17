// Keyboard shortcuts for the approval queue: j/k move, a approve, r reject, / search.
(function () {
  "use strict";

  var selectedIndex = -1;

  function rows() {
    return Array.from(document.querySelectorAll("#queue tbody tr[data-ticket]"));
  }

  function select(index) {
    var all = rows();
    all.forEach(function (row) {
      row.removeAttribute("aria-selected");
    });
    if (all.length === 0) {
      selectedIndex = -1;
      return;
    }
    selectedIndex = Math.max(0, Math.min(index, all.length - 1));
    all[selectedIndex].setAttribute("aria-selected", "true");
    all[selectedIndex].scrollIntoView({ block: "nearest" });
  }

  function press(shortcut) {
    var all = rows();
    if (selectedIndex < 0 || selectedIndex >= all.length) {
      return;
    }
    var button = all[selectedIndex].querySelector('[data-shortcut="' + shortcut + '"]');
    if (button) {
      button.click();
    }
  }

  document.addEventListener("keydown", function (event) {
    if (event.ctrlKey || event.metaKey || event.altKey) {
      return;
    }
    var target = event.target;
    var typing = target instanceof HTMLElement && target.matches("input, select, textarea");
    if (typing) {
      if (event.key === "Escape") {
        target.blur();
      }
      return;
    }
    if (event.key === "j") {
      select(selectedIndex + 1);
    } else if (event.key === "k") {
      select(selectedIndex - 1);
    } else if (event.key === "a") {
      press("a");
    } else if (event.key === "r") {
      press("r");
    } else if (event.key === "/") {
      var search = document.getElementById("search");
      if (search) {
        event.preventDefault();
        search.focus();
      }
    }
  });

  // The queue refreshes itself every 10 seconds; keep the reviewer's place when it does.
  document.addEventListener("htmx:afterSwap", function () {
    if (selectedIndex >= 0) {
      select(selectedIndex);
    }
  });

  var preselected = document.querySelector("#queue tbody tr[aria-selected='true']");
  if (preselected) {
    selectedIndex = rows().indexOf(preselected);
  }
})();

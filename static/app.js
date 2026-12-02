/* Peaceful Cloud Console — minimal progressive enhancement.
   Everything important works without JavaScript; this only adds conveniences. */
(function () {
  "use strict";

  // Inline event handlers are blocked by the page's Content-Security-Policy,
  // so the two things they did live here.
  document.addEventListener("click", function (event) {
    var field = event.target.closest("input[data-select-on-click]");
    if (field) {
      field.select();
    }
  });

  // Web consoles open in their own window, like a cloud provider's instance
  // console. A stable name reuses that window on subsequent clicks.
  document.addEventListener("click", function (event) {
    var link = event.target.closest("a[data-console]");
    if (!link) {
      return;
    }
    event.preventDefault();
    var url = link.getAttribute("href");
    var name = link.getAttribute("data-console") || "instance";
    var win = window.open(url, "pcc-console-" + name,
      "popup=yes,width=1100,height=720,resizable=yes");
    if (win) {
      try { win.opener = null; } catch (e) { /* cross-origin, harmless */ }
    } else {
      // Pop-up blockers reject window.open with features; a plain tab is a
      // better fallback than silently doing nothing.
      window.open(url, "_blank");
    }
  });

  // Whole instance cards are click targets. Interactive children (links,
  // buttons, menus and form controls) keep their own behaviour.
  document.addEventListener("click", function (event) {
    if (event.defaultPrevented || event.button !== 0) {
      return;
    }
    var card = event.target.closest("[data-href]");
    if (!card) {
      return;
    }
    if (event.target.closest("a, button, summary, form, input, select, textarea, label, details")) {
      return;
    }
    window.location.href = card.getAttribute("data-href");
  });

  // ⌘K / Ctrl+K focuses the global search field.
  document.addEventListener("keydown", function (event) {
    if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) {
      return;
    }
    if (event.key.toLowerCase() !== "k") {
      return;
    }
    var input = document.getElementById("global-search");
    if (!input) {
      return;
    }
    event.preventDefault();
    input.focus();
    input.select();
  });

  document.addEventListener("htmx:afterRequest", function (event) {
    var form = event.target;
    if (form && form.matches && form.matches("form[data-reset-after-request]")) {
      form.reset();
    }
  });

  // Sidebar toggle on narrow screens.
  document.addEventListener("click", function (event) {
    var toggle = event.target.closest("#sidebar-toggle");
    if (toggle) {
      var sidebar = document.getElementById("sidebar");
      if (sidebar) {
        // Narrow overlay uses .open; wide layout collapses via body class
        // (desktop .sidebar.open has no rule, which is why the button
        // previously appeared to do nothing).
        if (window.matchMedia("(max-width: 1024px)").matches) {
          sidebar.classList.toggle("open");
          toggle.setAttribute("aria-expanded", sidebar.classList.contains("open") ? "true" : "false");
        } else {
          document.body.classList.toggle("sidebar-collapsed");
          toggle.setAttribute("aria-expanded", document.body.classList.contains("sidebar-collapsed") ? "false" : "true");
        }
      }
      return;
    }

    // Clicking outside the overlay dismisses it on narrow screens.
    if (window.matchMedia("(max-width: 1024px)").matches) {
      var openSidebar = document.getElementById("sidebar");
      if (openSidebar && openSidebar.classList.contains("open") &&
          !event.target.closest("#sidebar") && !event.target.closest("#sidebar-toggle")) {
        openSidebar.classList.remove("open");
      }
    }

    // Copy buttons: <button data-copy="text"> or data-copy-target="#selector".
    var copyBtn = event.target.closest("[data-copy], [data-copy-target]");
    if (copyBtn) {
      var text = copyBtn.getAttribute("data-copy");
      if (!text) {
        var target = document.querySelector(copyBtn.getAttribute("data-copy-target"));
        text = target ? (target.value !== undefined ? target.value : target.textContent) : "";
      }
      if (!text) {
        return;
      }
      var done = function () {
        if (copyBtn._copyOriginalHtml === undefined) {
          copyBtn._copyOriginalHtml = copyBtn.innerHTML;
        }
        if (copyBtn._copyTimer) {
          clearTimeout(copyBtn._copyTimer);
        }
        copyBtn.textContent = "Copied";
        copyBtn._copyTimer = setTimeout(function () {
          copyBtn.innerHTML = copyBtn._copyOriginalHtml;
          delete copyBtn._copyOriginalHtml;
          delete copyBtn._copyTimer;
        }, 1400);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done, function () {});
      } else {
        var area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (e) { /* ignore */ }
        document.body.removeChild(area);
      }
      return;
    }

    // One-time private key download: <button data-download-target="#id"
    // data-download-name="key.pem">. The key is read from the page, never
    // re-fetched, so it cannot be recovered after a reload.
    var downloadBtn = event.target.closest("[data-download-target]");
    if (downloadBtn) {
      var src = document.querySelector(downloadBtn.getAttribute("data-download-target"));
      var text = src ? (src.value !== undefined ? src.value : src.textContent) : "";
      if (!text) {
        return;
      }
      var blob = new Blob([text], { type: "application/x-pem-file" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = downloadBtn.getAttribute("data-download-name") || "ssh-key.pem";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      return;
    }

    // Close open dropdown menus when clicking elsewhere.
    if (!event.target.closest("details.menu")) {
      document.querySelectorAll("details.menu[open]").forEach(function (menu) {
        menu.removeAttribute("open");
      });
    }
  });

  // Client-side instance type filter (All / VMs / Containers). The server
  // still renders every card; this only hides cards and empty pool groups.
  var instanceFilter = "all";
  function applyInstanceFilter(filter) {
    instanceFilter = filter || "all";
    document.querySelectorAll("[data-instance-filter]").forEach(function (button) {
      var active = button.getAttribute("data-instance-filter") === instanceFilter;
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });

    var visibleTotal = 0;
    document.querySelectorAll("[data-pool-group]").forEach(function (group) {
      var visible = 0;
      group.querySelectorAll(".inst-card[data-kind]").forEach(function (card) {
        var show = instanceFilter === "all" || card.getAttribute("data-kind") === instanceFilter;
        card.hidden = !show;
        if (show) {
          visible++;
        }
      });

      var count = group.querySelector(".pool-sub");
      if (count) {
        count.textContent = visible + " instance" + (visible === 1 ? "" : "s");
      }
      group.hidden = visible === 0;
      visibleTotal += visible;
    });

    var empty = document.getElementById("instance-filter-empty");
    if (empty) {
      empty.classList.toggle("hidden", visibleTotal !== 0 || !document.querySelector("[data-pool-group]"));
    }
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-instance-filter]");
    if (!button) {
      return;
    }
    event.preventDefault();
    applyInstanceFilter(button.getAttribute("data-instance-filter"));
  });

  applyInstanceFilter("all");

  // Destructive actions ask for confirmation. Forms submitted via HTMX carry
  // hx-confirm so HTMX prompts instead — confirming twice would be worse.
  // (Without HTMX loaded, hx-* attributes are inert and this still applies.)
  document.addEventListener("submit", function (event) {
    var form = event.target.closest("form[data-confirm]");
    if (!form) {
      return;
    }
    if (window.htmx && (form.hasAttribute("hx-post") || form.hasAttribute("hx-get"))) {
      return;
    }
    if (!window.confirm(form.getAttribute("data-confirm"))) {
      event.preventDefault();
    }
  });

  // Instance detail tabs are HTMX-swapped into #tab-panel only, so the
  // server-rendered `active` class would never move. Keep it in sync here.
  // Full page loads already render the right tab as active.
  document.addEventListener("click", function (event) {
    var tab = event.target.closest(".tabs .tab");
    if (!tab) {
      return;
    }
    var container = tab.closest(".tabs");
    if (container) {
      container.querySelectorAll(".tab.active").forEach(function (el) {
        el.classList.remove("active");
      });
      tab.classList.add("active");
    }
  });

  // Settings sections are all rendered server-side; switching shows one
  // panel in place and keeps ?tab= in the address so a reload or a shared
  // link lands on the same section. Modified clicks still open a new tab.
  document.addEventListener("click", function (event) {
    var link = event.target.closest("a[data-settings-tab]");
    if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    var id = link.getAttribute("data-settings-tab");
    var panel = document.querySelector('[data-settings-panel="' + id + '"]');
    if (!panel) {
      return;
    }
    event.preventDefault();
    document.querySelectorAll("[data-settings-panel]").forEach(function (el) {
      el.hidden = el !== panel;
    });
    document.querySelectorAll(".settings-tabs [data-settings-tab]").forEach(function (tab) {
      var active = tab.getAttribute("data-settings-tab") === id;
      tab.classList.toggle("active", active);
      if (active) {
        tab.setAttribute("aria-current", "page");
      } else {
        tab.removeAttribute("aria-current");
      }
    });
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, "", link.getAttribute("href"));
    }
  });

  // Reveal a form while a long request is in flight.
  document.addEventListener("htmx:beforeRequest", function (event) {
    var el = event.detail.elt;
    if (el && el.tagName === "FORM") {
      el.setAttribute("aria-busy", "true");
    }
  });
  document.addEventListener("htmx:afterRequest", function (event) {
    var el = event.detail.elt;
    if (el && el.tagName === "FORM") {
      el.removeAttribute("aria-busy");
    }
  });
  // Same drain-to-reload for the HTMX polling fallback (no EventSource).
  document.addEventListener("htmx:afterSwap", function (event) {
    var target = event.detail && event.detail.target;
    if (target && target.id === "job-tracker") {
      noteTrackerState(!!target.querySelector(".job"));
    }
    // A lifecycle response swaps an instance card in place; keep the
    // type filter and its empty state accurate.
    if (document.querySelector("[data-pool-group]")) {
      applyInstanceFilter(instanceFilter);
    }
    // The blueprint grid is replaced when the platform changes.
    if (target && target.id === "blueprints") {
      syncCreateSummary();
    }
  });

  // Instance lifecycle actions (stop/start/reboot) swap in place instead of
  // reloading the page. The POST response already carries fresh buttons and
  // status via out-of-band swaps; the tab panel below still shows the old
  // state, and slow fields (address, uptime) converge a little later, so
  // refresh both here without a full reload. Deletes navigate via
  // HX-Redirect and need no handling.
  var headerPollTimers = [];
  function refreshInstanceTab() {
    var panel = document.getElementById("tab-panel");
    if (!panel || !window.htmx) {
      return;
    }
    var active = document.querySelector(".tabs .tab.active");
    var url = active && active.getAttribute("hx-get");
    if (!url) {
      return;
    }
    window.htmx.ajax("GET", url, { target: "#tab-panel", swap: "innerHTML" });
  }
  function pollInstanceHeader(name) {
    if (!name || !window.htmx) {
      return;
    }
    headerPollTimers.forEach(function (timer) { clearTimeout(timer); });
    headerPollTimers = [];
    // The header endpoint renders the same out-of-band fragments, so each
    // poll swaps the actions and status in place (swap none: only the OOB
    // parts apply).
    [2000, 6000, 12000, 25000].forEach(function (delay) {
      headerPollTimers.push(setTimeout(function () {
        if (!document.getElementById("instance-actions")) {
          return;
        }
        window.htmx.ajax("GET", "/instances/" + encodeURIComponent(name) + "/header", { swap: "none" });
      }, delay));
    });
  }
  function instanceNameFromRequest(elt) {
    if (!elt || !elt.getAttribute) {
      return null;
    }
    var url = elt.getAttribute("hx-post") || elt.getAttribute("action") || "";
    var match = url.match(/\/instances\/([^\/]+)\/state/);
    return match ? decodeURIComponent(match[1]) : null;
  }
  var lastInstanceRefreshAt = 0;
  function triggerInstanceRefresh(name) {
    var now = Date.now();
    if (now - lastInstanceRefreshAt < 150) {
      return;
    }
    lastInstanceRefreshAt = now;
    refreshInstanceTab();
    if (name) {
      pollInstanceHeader(name);
    }
  }
  document.addEventListener("htmx:afterRequest", function (event) {
    var detail = event.detail || {};
    if (!detail.successful) {
      return;
    }
    var name = instanceNameFromRequest(detail.elt);
    if (!name) {
      return;
    }
    triggerInstanceRefresh(name);
  });
  // The state response also triggers this event via HX-Trigger; refresh from
  // the current path in case a future form stops matching the pattern above.
  document.addEventListener("instance-updated", function () {
    var match = window.location.pathname.match(/^\/instances\/([^\/]+)/);
    var name = (match && match[1]) ? decodeURIComponent(match[1]) : null;
    triggerInstanceRefresh(name);
  });

  // AJAX flash messages (out-of-band #flash-wrap / #settings-flash swaps)
  // clear themselves; full page loads keep theirs until the next navigation.
  document.addEventListener("htmx:oobAfterSwap", function (event) {
    var target = event.detail && event.detail.target;
    if (!target) {
      return;
    }
    // After a wrong 2FA code the form swaps in place with a fresh challenge;
    // put the cursor back in the code field.
    if (target.id === "totp-form") {
      var input = target.querySelector('input[name="code"]');
      if (input) {
        input.focus();
        input.select();
      }
      return;
    }
    if (target.id !== "flash-wrap" && target.id !== "settings-flash" && target.id !== "login-flash") {
      return;
    }
    if (target.textContent.trim() === "") {
      return;
    }
    setTimeout(function () {
      if (document.body.contains(target)) {
        target.innerHTML = "";
      }
    }, 6000);
  });

  // The job tracker polls itself; stop polling once every job has finished by
  // letting the server render an idle tracker with a slow interval.
  //
  // Live updates via Server-Sent Events (inspect in DevTools under
  // Network > EventStream on GET /jobs/stream). The server keeps one
  // long-lived request open and pushes the same job_list partial only when
  // jobs change, instead of HTMX polling GET /jobs/active every 2s/15s.
  // No EventSource (or a 401/stream error) falls back to that polling.
  //
  // The tracker only shows active jobs, so a finished job vanishes from it
  // while the instance list on the page stays stale. When the tracker drains
  // from having jobs to having none, reload once so the new instance (or the
  // fresh state after a rebuild/delete elsewhere) appears without a manual
  // refresh.
  var initialTracker = document.getElementById("job-tracker");
  var sawActiveJobs = !!(initialTracker && initialTracker.querySelector(".job"));
  var jobReloadScheduled = false;
  function noteTrackerState(hasJobs) {
    if (hasJobs) {
      sawActiveJobs = true;
      return;
    }
    if (sawActiveJobs && !jobReloadScheduled) {
      jobReloadScheduled = true;
      setTimeout(function () { window.location.reload(); }, 1500);
    }
  }
  function swapJobTracker(html) {
    var current = document.getElementById("job-tracker");
    if (!current) {
      return;
    }
    var tpl = document.createElement("template");
    tpl.innerHTML = html.trim();
    var next = tpl.content.querySelector("#job-tracker");
    if (!next) {
      return;
    }
    // The stream replaces polling: strip the HTMX poll attributes from the
    // incoming node so replacing it also kills the old polling timer.
    next.removeAttribute("hx-get");
    next.removeAttribute("hx-trigger");
    next.removeAttribute("hx-swap");
    next.removeAttribute("hx-target");
    noteTrackerState(!!next.querySelector(".job"));
    current.replaceWith(next);
    if (window.htmx && typeof window.htmx.process === "function") {
      window.htmx.process(next);
    }
  }

  function connectJobStream() {
    var tracker = document.getElementById("job-tracker");
    if (!tracker || typeof window.EventSource === "undefined") {
      return;
    }
    var url = tracker.getAttribute("data-jobs-stream") || "/jobs/stream";
    var source;
    try {
      source = new window.EventSource(url);
    } catch (e) {
      return;
    }
    source.addEventListener("jobs", function (event) {
      if (event && typeof event.data === "string") {
        swapJobTracker(event.data);
      }
    });
    // On auth expiry or network failure the server answers 401/closes the
    // stream; stop retrying and leave the HTMX polling fallback in place.
    source.addEventListener("error", function () {
      if (source.readyState === window.EventSource.CLOSED) {
        source.close();
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", connectJobStream);
  } else {
    connectJobStream();
  }

  // Reveal the custom resource fields when the "Custom" plan is selected.
  function syncCustomPlan() {
    var custom = document.querySelector('input[name="size"]:checked');
    if (!custom) {
      return;
    }

    var disclosure = document.querySelector("details.disclosure");
    if (!disclosure) {
      return;
    }

    if (custom.value === "custom") {
      disclosure.setAttribute("open", "");
    } else {
      disclosure.removeAttribute("open");
    }
  }

  // Keep the sticky launch summary in sync with the wizard selections.
  function summaryText(id, text) {
    var el = document.getElementById(id);
    if (el) {
      el.textContent = text;
    }
  }

  function syncCreateSummary() {
    var form = document.getElementById("create-form");
    if (!form) {
      return;
    }

    var image = form.querySelector('input[name="image"]:checked');
    var blueprint = "—";
    if (image) {
      var imagePick = image.closest(".pick");
      var imageTitle = imagePick && imagePick.querySelector(".pick-title");
      blueprint = imageTitle ? imageTitle.textContent.trim() : image.value;
    }
    summaryText("summary-blueprint", blueprint);

    var kind = form.querySelector('input[name="kind"]:checked');
    var runtime = "—";
    if (kind) {
      var kindPick = kind.closest(".pick");
      var kindTitle = kindPick && kindPick.querySelector(".pick-title");
      runtime = kindTitle ? kindTitle.textContent.trim() : kind.value;
    }
    summaryText("summary-runtime", runtime);

    var size = form.querySelector('input[name="size"]:checked');
    var plan = "—";
    if (size) {
      if (size.value === "custom") {
        var cpu = form.querySelector('input[name="cpu"]');
        var memory = form.querySelector('input[name="memory_mb"]');
        var disk = form.querySelector('input[name="disk_gb"]');
        plan = (cpu && cpu.value ? cpu.value : "?") + " vCPU · " +
          (memory && memory.value ? memory.value : "?") + " MB · " +
          (disk && disk.value ? disk.value : "?") + " GB";
      } else {
        var sizeCard = size.closest(".size-card");
        plan = sizeCard ? (sizeCard.getAttribute("data-summary") || "") : "";
      }
    }
    summaryText("summary-plan", plan || "—");
  }

  document.addEventListener("change", function (event) {
    if (event.target.closest('input[name="size"]')) {
      syncCustomPlan();
    }
    if (event.target.closest('input[name="platform"]')) {
      syncInstanceType();
    }
    if (event.target.closest("#create-form")) {
      syncCreateSummary();
    }
  });
  document.addEventListener("input", function (event) {
    if (event.target.closest("#create-form")) {
      syncCreateSummary();
    }
  });
  syncCustomPlan();
  syncInstanceType();
  syncCreateSummary();
  setupBackupDestinationForm();
  // Backups page tabs, live filters, and post-HTMX-swap filter persistence.
  function setupBackupsPage() {
    var tabsNav = document.querySelector(".backups-tabs");
    if (!tabsNav) {
      return;
    }

    function activateTab(id, focusSelector) {
      var panel = document.querySelector('[data-backups-panel="' + id + '"]');
      if (!panel) {
        return false;
      }
      document.querySelectorAll("[data-backups-panel]").forEach(function (el) {
        el.hidden = el !== panel;
      });
      document.querySelectorAll(".backups-tabs [data-backups-tab]").forEach(function (tab) {
        var active = tab.getAttribute("data-backups-tab") === id;
        tab.classList.toggle("active", active);
        if (active) {
          tab.setAttribute("aria-current", "page");
        } else {
          tab.removeAttribute("aria-current");
        }
      });
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "/backups?tab=" + encodeURIComponent(id));
      }
      if (focusSelector) {
        var target = document.querySelector(focusSelector);
        if (target && typeof target.focus === "function") {
          target.focus();
        }
      }
      return true;
    }

    document.addEventListener("click", function (event) {
      var link = event.target.closest("a[data-backups-tab], a[data-open-backups-tab]");
      if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      var id = link.getAttribute("data-backups-tab") || link.getAttribute("data-open-backups-tab");
      var focusSel = link.getAttribute("data-focus-target");
      if (activateTab(id, focusSel)) {
        event.preventDefault();
      }
    });

    // --- Backups tab filters ---
    var backupType = "all";
    var searchInput = document.getElementById("backups-search");
    var instSelect = document.getElementById("backups-instance-filter");
    var destSelect = document.getElementById("backups-dest-filter");

    function applyBackupsFilter() {
      var q = searchInput ? searchInput.value.trim().toLowerCase() : "";
      var inst = instSelect ? instSelect.value : "";
      var dest = destSelect ? destSelect.value : "";
      var visibleTotal = 0;

      document.querySelectorAll("[data-backup-section]").forEach(function (sec) {
        var secType = sec.getAttribute("data-backup-section");
        var secVisible = 0;
        sec.querySelectorAll("[data-backup-row]").forEach(function (row) {
          var rType = row.getAttribute("data-backup-type") || secType;
          var rInst = row.getAttribute("data-backup-instance") || "";
          var rDest = row.getAttribute("data-backup-dest") || "";
          var rSearch = (row.getAttribute("data-backup-search") || "").toLowerCase();
          var show = (backupType === "all" || rType === backupType) &&
                     (!inst || rInst === inst) &&
                     (!dest || rDest === dest) &&
                     (!q || rSearch.indexOf(q) !== -1);
          row.hidden = !show;
          if (show) { secVisible++; }
        });
        sec.hidden = secVisible === 0;
        visibleTotal += secVisible;
      });

      var countEl = document.getElementById("backups-filter-count");
      if (countEl) {
        countEl.textContent = visibleTotal + " shown";
      }
      var emptyEl = document.getElementById("backups-filter-empty");
      if (emptyEl) {
        emptyEl.classList.toggle("hidden", visibleTotal > 0);
      }
    }

    document.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-backup-type-filter]");
      if (btn) {
        event.preventDefault();
        backupType = btn.getAttribute("data-backup-type-filter") || "all";
        document.querySelectorAll("[data-backup-type-filter]").forEach(function (b) {
          var active = b.getAttribute("data-backup-type-filter") === backupType;
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", active ? "true" : "false");
        });
        applyBackupsFilter();
        return;
      }
      if (event.target.closest("[data-reset-backup-filters]")) {
        event.preventDefault();
        backupType = "all";
        if (searchInput) { searchInput.value = ""; }
        if (instSelect) { instSelect.value = ""; }
        if (destSelect) { destSelect.value = ""; }
        document.querySelectorAll("[data-backup-type-filter]").forEach(function (b) {
          var active = b.getAttribute("data-backup-type-filter") === "all";
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", active ? "true" : "false");
        });
        applyBackupsFilter();
      }
    });
    if (searchInput) { searchInput.addEventListener("input", applyBackupsFilter); }
    if (instSelect) { instSelect.addEventListener("change", applyBackupsFilter); }
    if (destSelect) { destSelect.addEventListener("change", applyBackupsFilter); }

    // --- Jobs tab filters (persisted across HTMX 2s/15s swaps) ---
    var jobStatus = "all";
    var jobSearch = document.getElementById("backup-jobs-search");

    function applyJobsFilter() {
      var container = document.getElementById("backup-jobs");
      if (!container) { return; }
      var q = jobSearch ? jobSearch.value.trim().toLowerCase() : "";
      var rows = container.querySelectorAll("[data-job-row]");
      var visible = 0;
      rows.forEach(function (row) {
        var st = row.getAttribute("data-job-status") || "";
        var text = (row.getAttribute("data-job-search") || "").toLowerCase();
        var show = (jobStatus === "all" || st === jobStatus) && (!q || text.indexOf(q) !== -1);
        row.hidden = !show;
        if (show) { visible++; }
      });
      var card = container.querySelector(".card");
      var empty = document.getElementById("backup-jobs-filter-empty");
      if (rows.length > 0 && card && empty) {
        card.hidden = visible === 0;
        empty.classList.toggle("hidden", visible > 0);
      }
      var badge = document.getElementById("backups-jobs-badge");
      if (badge) {
        var activeCount = parseInt(container.getAttribute("data-active-count") || "0", 10);
        if (activeCount > 0) {
          badge.hidden = false;
          badge.classList.add("tab-count-active");
          badge.textContent = activeCount + " active";
        } else if (rows.length > 0) {
          badge.hidden = false;
          badge.classList.remove("tab-count-active");
          badge.textContent = String(rows.length);
        } else {
          badge.hidden = true;
        }
      }
    }

    document.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-job-status-filter]");
      if (btn) {
        event.preventDefault();
        jobStatus = btn.getAttribute("data-job-status-filter") || "all";
        document.querySelectorAll("[data-job-status-filter]").forEach(function (b) {
          var active = b.getAttribute("data-job-status-filter") === jobStatus;
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", active ? "true" : "false");
        });
        applyJobsFilter();
        return;
      }
      if (event.target.closest("[data-reset-job-filters]")) {
        event.preventDefault();
        jobStatus = "all";
        if (jobSearch) { jobSearch.value = ""; }
        document.querySelectorAll("[data-job-status-filter]").forEach(function (b) {
          var active = b.getAttribute("data-job-status-filter") === "all";
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", active ? "true" : "false");
        });
        applyJobsFilter();
      }
    });
    if (jobSearch) { jobSearch.addEventListener("input", applyJobsFilter); }
    document.body.addEventListener("htmx:afterSwap", function (event) {
      var target = event.detail && event.detail.target;
      if (target && (target.id === "backup-jobs" || target.querySelector("#backup-jobs"))) {
        applyJobsFilter();
      }
    });

    // --- Destinations tab type filter ---
    var destKind = "all";
    document.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-dest-kind-filter]");
      if (!btn) { return; }
      event.preventDefault();
      destKind = btn.getAttribute("data-dest-kind-filter") || "all";
      document.querySelectorAll("[data-dest-kind-filter]").forEach(function (b) {
        var active = b.getAttribute("data-dest-kind-filter") === destKind;
        b.classList.toggle("active", active);
        b.setAttribute("aria-pressed", active ? "true" : "false");
      });
      var visible = 0;
      document.querySelectorAll("[data-dest-row]").forEach(function (row) {
        var show = destKind === "all" || row.getAttribute("data-dest-kind") === destKind;
        row.hidden = !show;
        if (show) { visible++; }
      });
      var countEl = document.getElementById("dest-filter-count");
      if (countEl) {
        countEl.textContent = visible + " destination" + (visible === 1 ? "" : "s");
      }
    });
  }
  setupBackupsPage();

  // Application images are container-only; disable the VM option while the
  // apps platform is selected. The server validates this regardless.
  function syncInstanceType() {
    var platform = document.querySelector('input[name="platform"]:checked');
    var vm = document.querySelector('input[name="kind"][value="virtual-machine"]');
    var container = document.querySelector('input[name="kind"][value="container"]');
    var hint = document.getElementById("kind-hint");
    if (!vm || !container) {
      return;
    }
    if (platform && platform.value === "apps") {
      vm.disabled = true;
      container.checked = true;
      if (hint) {
        hint.textContent = "The selected application image runs as a container only.";
      }
      return;
    }
    vm.disabled = false;
    if (hint) {
      hint.textContent = "Application images run as containers only; operating systems run as either type.";
    }
  }

  // Generic modal dialog open/close + restore-as-new-instance modal.
  function setupModals() {
    document.addEventListener("click", function (event) {
      var openBtn = event.target.closest("[data-open-modal]");
      if (openBtn) {
        var target = document.getElementById(openBtn.getAttribute("data-open-modal"));
        if (target && typeof target.showModal === "function") {
          event.preventDefault();
          target.showModal();
          var nameInput = target.querySelector("#destination-name");
          if (nameInput) { nameInput.focus(); }
        }
        return;
      }
      var closeBtn = event.target.closest("[data-close-modal]");
      if (closeBtn) {
        var dlg = closeBtn.closest("dialog");
        if (dlg && typeof dlg.close === "function") {
          dlg.close();
        }
        return;
      }
      if (event.target && event.target.tagName === "DIALOG" && event.target.classList.contains("modal")) {
        event.target.close();
      }
    });

    var restoreModal = document.getElementById("restore-backup-modal");
    var restoreForm = document.getElementById("restore-backup-form");
    if (!restoreModal || !restoreForm) {
      return;
    }
    var subEl = document.getElementById("restore-modal-sub");
    var nextEl = document.getElementById("restore-modal-next");
    var nameWrap = document.getElementById("restore-new-name-wrap");
    var targetInput = document.getElementById("restore-target-instance");
    var warnEl = document.getElementById("restore-overwrite-warn");
    var warnSourceEl = document.getElementById("restore-warn-source");
    var overwriteSubEl = document.getElementById("restore-overwrite-sub");
    var submitBtn = document.getElementById("restore-submit-btn");
    var currentSource = "";

    function suggestRestoredName(source) {
      var suffix = "-restored";
      var clean = String(source || "instance").toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "");
      if (!clean) { clean = "instance"; }
      var maxBase = 63 - suffix.length;
      if (clean.length > maxBase) {
        clean = clean.slice(0, maxBase).replace(/-+$/g, "");
      }
      return clean + suffix;
    }

    function selectedRestoreMode() {
      var checked = restoreForm.querySelector('input[name="restore_mode"]:checked');
      return checked ? checked.value : "new";
    }

    function syncRestoreModal() {
      var isNew = selectedRestoreMode() === "new";
      if (nameWrap) { nameWrap.hidden = !isNew; }
      if (targetInput) {
        targetInput.disabled = !isNew;
        targetInput.required = isNew;
      }
      if (warnEl) { warnEl.hidden = isNew; }
      if (submitBtn) {
        submitBtn.textContent = isNew ? "Restore as new instance" : ("Overwrite " + (currentSource || "instance"));
        submitBtn.classList.toggle("btn-primary", isNew);
        submitBtn.classList.toggle("btn-danger", !isNew);
      }
    }

    restoreForm.addEventListener("change", function (event) {
      if (event.target && event.target.name === "restore_mode") {
        syncRestoreModal();
        if (selectedRestoreMode() === "new" && targetInput) {
          targetInput.focus();
          targetInput.select();
        }
      }
    });

    document.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-open-restore-modal]");
      if (!btn) { return; }
      event.preventDefault();
      var action = btn.getAttribute("data-restore-action") || "";
      var source = btn.getAttribute("data-restore-source") || "";
      var label = btn.getAttribute("data-restore-label") || "backup";
      var next = btn.getAttribute("data-restore-next") || "";
      currentSource = source;

      restoreForm.setAttribute("action", action);
      if (nextEl) { nextEl.value = next; }
      if (subEl) { subEl.textContent = "Source: " + source + " · " + label; }
      if (warnSourceEl) { warnSourceEl.textContent = source || "This instance"; }
      if (overwriteSubEl) { overwriteSubEl.textContent = "Replace " + (source || "the original instance") + " in place"; }
      if (targetInput) { targetInput.value = suggestRestoredName(source); }

      var newRadio = restoreForm.querySelector('input[name="restore_mode"][value="new"]');
      if (newRadio) { newRadio.checked = true; }
      syncRestoreModal();

      if (typeof restoreModal.showModal === "function") {
        restoreModal.showModal();
        if (targetInput) {
          targetInput.focus();
          targetInput.select();
        }
      }
    });
  }

  // Streamlined Add Backup Destination wizard.
  function setupBackupDestinationForm() {
    setupModals();

    var form = document.getElementById("destination-form");
    if (!form) {
      return;
    }
    var kindInputs = form.querySelectorAll('input[name="kind"]');
    var s3Fields = document.getElementById("destination-s3-fields");
    var sftpFields = document.getElementById("destination-sftp-fields");
    var nameInput = document.getElementById("destination-name");
    var repoLabel = document.getElementById("destination-repo-label");
    var repoURL = document.getElementById("destination-repo-url");
    var urlHint = document.getElementById("destination-url-hint");
    var sftpAuthBtns = form.querySelectorAll("[data-sftp-auth]");
    var sftpAuthHint = document.getElementById("dest-sftp-auth-hint");
    var sftpPassWrap = document.getElementById("dest-sftp-pass-wrap");
    var sftpPassInput = document.getElementById("dest-sftp-pass");
    var sftpAuthMode = "key";

    var copy = {
      s3: {
        namePlaceholder: "e.g. Cloudflare R2",
        repoLabel: "Repository URL",
        repoPlaceholder: "s3:https://endpoint/bucket/prefix",
        urlHint: "Format: s3:https://endpoint/bucket/prefix"
      },
      sftp: {
        namePlaceholder: "e.g. Hetzner Storage Box",
        repoLabel: "SFTP repository URL",
        repoPlaceholder: "sftp://user@host:23/backups",
        urlHint: "Format: sftp://user@host:port/path (port 23 for Hetzner Storage Box)"
      },
      local: {
        namePlaceholder: "e.g. Local archive disk",
        repoLabel: "Directory path",
        repoPlaceholder: "/mnt/backups/restic",
        urlHint: "Absolute path on the console host filesystem (administrators only)."
      }
    };

    function setSectionEnabled(container, enabled) {
      if (!container) { return; }
      container.hidden = !enabled;
      container.querySelectorAll("input, select, textarea").forEach(function (el) {
        el.disabled = !enabled;
      });
    }

    function syncSFTPAuth() {
      var isSFTP = selectedKind() === "sftp";
      var usePass = isSFTP && sftpAuthMode === "password";
      sftpAuthBtns.forEach(function (btn) {
        var active = btn.getAttribute("data-sftp-auth") === sftpAuthMode;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      });
      if (sftpPassWrap) { sftpPassWrap.hidden = !usePass; }
      if (sftpPassInput) {
        sftpPassInput.disabled = !usePass;
        sftpPassInput.required = usePass;
        if (!usePass) { sftpPassInput.value = ""; }
      }
      if (sftpAuthHint) {
        sftpAuthHint.textContent = usePass
          ? "Connects using the SFTP account password (ideal for Hetzner Storage Box sub-accounts)."
          : "An Ed25519 keypair will be created automatically. Paste its public key into authorized_keys.";
      }
    }

    function selectedKind() {
      for (var i = 0; i < kindInputs.length; i++) {
        if (kindInputs[i].checked) { return kindInputs[i].value; }
      }
      return "s3";
    }

    function sync() {
      var value = selectedKind();
      setSectionEnabled(s3Fields, value === "s3");
      setSectionEnabled(sftpFields, value === "sftp");
      syncSFTPAuth();
      var cfg = copy[value] || copy.s3;
      if (nameInput) { nameInput.placeholder = cfg.namePlaceholder; }
      if (repoLabel) { repoLabel.textContent = cfg.repoLabel; }
      if (repoURL) { repoURL.placeholder = cfg.repoPlaceholder; }
      if (urlHint) { urlHint.textContent = cfg.urlHint; }
    }

    kindInputs.forEach(function (radio) {
      radio.addEventListener("change", sync);
    });
    sftpAuthBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        sftpAuthMode = btn.getAttribute("data-sftp-auth") || "key";
        syncSFTPAuth();
        if (sftpAuthMode === "password" && sftpPassInput) {
          sftpPassInput.focus();
        }
      });
    });

    // Keep the retention summary header in sync if the user customizes values.
    var retentionSummary = document.getElementById("dest-retention-summary");
    var keepLast = document.getElementById("dest-keep-last");
    var keepDaily = document.getElementById("dest-keep-daily");
    var keepWeekly = document.getElementById("dest-keep-weekly");
    function syncRetention() {
      if (!retentionSummary || !keepLast || !keepDaily || !keepWeekly) { return; }
      retentionSummary.textContent = "· Keep " + (keepLast.value || "7") + " last, " +
        (keepDaily.value || "0") + " daily, " + (keepWeekly.value || "0") + " weekly";
    }
    [keepLast, keepDaily, keepWeekly].forEach(function (el) {
      if (el) { el.addEventListener("input", syncRetention); }
    });

    sync();
    syncRetention();
  }
})();

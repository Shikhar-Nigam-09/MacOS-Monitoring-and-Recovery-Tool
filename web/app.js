"use strict";

(function () {
  const root = document.getElementById("app-root");
  const connBadge = document.getElementById("conn-badge");
  let csrfToken = "";
  let sseSource = null;
  let pollTimer = null;
  let refreshTimer = null;
  const charts = {};

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function sevBadge(sevOrState) {
    const s = String(sevOrState || "info").toLowerCase();
    let cls = "badge-neutral";
    let label = s;
    if (s === "critical" || s === "failed" || s === "down") {
      cls = "badge-crit";
      label = "[!] " + s;
    } else if (s === "warning" || s === "warn" || s === "unhealthy" || s === "restarting") {
      cls = "badge-warn";
      label = "[~] " + s;
    } else if (s === "ok" || s === "running" || s === "normal" || s === "resolved") {
      cls = "badge-ok";
      label = "[OK] " + s;
    }
    return el("span", { class: "badge " + cls }, label);
  }

  function fmtTs(ts) {
    if (!ts) return "-";
    return new Date(Number(ts) * 1000).toLocaleString();
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
    if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " MB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
    return n + " B";
  }

  async function ensureCsrf() {
    if (csrfToken) return csrfToken;
    const res = await fetch("/api/csrf", { credentials: "same-origin" });
    if (res.ok) {
      const data = await res.json();
      csrfToken = data.csrf_token || "";
    }
    return csrfToken;
  }

  async function apiGet(path) {
    const res = await fetch(path, { credentials: "same-origin" });
    if (!res.ok) throw new Error("HTTP " + res.status + " on " + path);
    return res.json();
  }

  async function apiPost(path) {
    const tok = await ensureCsrf();
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-Sentinel-CSRF": tok },
    });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error("HTTP " + res.status + ": " + txt);
    }
    return res.json();
  }

  function destroyCharts() {
    for (const k of Object.keys(charts)) {
      charts[k].destroy();
      delete charts[k];
    }
  }

  function drawLineChart(canvasId, label, points, color) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || typeof window.Chart === "undefined") return;
    const labels = points.map((p) => new Date(p.ts * 1000).toLocaleTimeString());
    const values = points.map((p) => p.value);
    charts[canvasId] = new window.Chart(canvas.getContext("2d"), {
      type: "line",
      data: {
        labels,
        datasets: [{ label, data: values, borderColor: color, tension: 0.25, pointRadius: 0 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { display: false } },
        scales: { x: { ticks: { maxTicksLimit: 5 } } },
      },
    });
  }

  function currentRoute() {
    const raw = (window.location.hash || "#overview").slice(1);
    const parts = raw.split("/");
    return { page: parts[0] || "overview", arg: parts[1] || null };
  }

  function highlightNav(page) {
    const norm = page === "incident" ? "incidents" : page;
    document.querySelectorAll(".nav-link").forEach((a) => {
      a.classList.toggle("active", a.getAttribute("data-route") === norm);
    });
  }

  async function renderOverview() {
    const [status, latest, procs, incs, svcs, cpuSeries, swapSeries, diskSeries, netSeries] =
      await Promise.all([
        apiGet("/api/status"),
        apiGet("/api/metrics/latest"),
        apiGet("/api/processes?limit=8"),
        apiGet("/api/incidents?limit=6"),
        apiGet("/api/services"),
        apiGet("/api/metrics/series?metric=cpu_percent_total&step=2"),
        apiGet("/api/metrics/series?metric=swap_out_bytes_per_sec&step=2"),
        apiGet("/api/metrics/series?metric=disk_free_percent&step=2"),
        apiGet("/api/metrics/series?metric=net_upstream_rtt_ms&step=2"),
      ]);

    clearNode(root);
    const m = latest.metrics || {};
    const pressureCode = m.memory_pressure_level ? Number(m.memory_pressure_level.value) : 0;
    const pressureText = pressureCode >= 2 ? "critical" : pressureCode >= 1 ? "warn" : "normal";

    const topGrid = el("div", { class: "grid grid-4" });
    const cardDaemon = el("div", { class: "card" });
    cardDaemon.append(
      el("h3", null, "Daemon"),
      el("div", { class: "metric-val" }, "PID " + (status.pid || "?")),
      el("div", { class: "muted" }, "CPU " + (status.daemon_cpu_percent ?? "?") + "% | RSS " + fmtBytes(status.daemon_rss_bytes))
    );
    const cardPress = el("div", { class: "card" });
    cardPress.append(el("h3", null, "Memory Pressure"), sevBadge(pressureText));
    const cardInc = el("div", { class: "card" });
    const openCount = (incs.incidents || []).filter((i) => i.status !== "resolved").length;
    cardInc.append(
      el("h3", null, "Open Incidents"),
      el("div", { class: "metric-val" }, String(openCount)),
      sevBadge(openCount > 0 ? "warning" : "ok")
    );
    const cardSvc = el("div", { class: "card" });
    const svcList = svcs.services || [];
    cardSvc.append(
      el("h3", null, "Services"),
      el("div", { class: "metric-val" }, String(svcList.length)),
      el("div", { class: "muted" }, svcList.filter((s) => s.state === "running").length + " running")
    );
    topGrid.append(cardDaemon, cardPress, cardInc, cardSvc);
    root.appendChild(topGrid);

    const chartGrid = el("div", { class: "grid grid-2", style: "margin-top:14px" });
    const defs = [
      ["c-cpu", "CPU Total (%)", cpuSeries.points || [], "#0969da"],
      ["c-swap", "Swap-out Rate (B/s)", swapSeries.points || [], "#d29922"],
      ["c-disk", "Primary Disk Free (%)", diskSeries.points || [], "#1a7f37"],
      ["c-net", "Network Latency (ms)", netSeries.points || [], "#8250df"],
    ];
    for (const [cid, title] of defs) {
      const card = el("div", { class: "card" });
      card.append(el("h3", null, title));
      const wrap = el("div", { class: "chart-wrap" });
      wrap.appendChild(el("canvas", { id: cid }));
      card.appendChild(wrap);
      chartGrid.appendChild(card);
    }
    root.appendChild(chartGrid);
    for (const [cid, title, pts, col] of defs) drawLineChart(cid, title, pts, col);

    const midGrid = el("div", { class: "grid grid-2", style: "margin-top:14px" });
    const procCard = el("div", { class: "card" });
    procCard.appendChild(el("h3", null, "Top Processes"));
    const pTbl = el("table");
    const pHead = el("tr");
    pHead.append(el("th", null, "PID"), el("th", null, "Name"), el("th", null, "CPU%"), el("th", null, "RSS"));
    pTbl.appendChild(pHead);
    for (const p of procs.processes || []) {
      const tr = el("tr");
      tr.append(
        el("td", null, String(p.pid)),
        el("td", null, p.name),
        el("td", null, Number(p.cpu || 0).toFixed(1)),
        el("td", null, fmtBytes(p.rss))
      );
      pTbl.appendChild(tr);
    }
    procCard.appendChild(pTbl);

    const incCard = el("div", { class: "card" });
    incCard.appendChild(el("h3", null, "Recent Incidents"));
    const iTbl = el("table");
    for (const inc of incs.incidents || []) {
      const tr = el("tr");
      const link = el("a", { href: "#incident/" + encodeURIComponent(inc.id) }, inc.title);
      tr.append(el("td", null, sevBadge(inc.severity)), el("td", null, inc.status), el("td").appendChild(link).parentNode);
      iTbl.appendChild(tr);
    }
    incCard.appendChild(iTbl);
    midGrid.append(procCard, incCard);
    root.appendChild(midGrid);

    const svcTiles = el("div", { class: "card", style: "margin-top:14px" });
    svcTiles.appendChild(el("h3", null, "Service Tiles"));
    const tilesRow = el("div", { class: "row-actions" });
    for (const s of svcList) {
      const t = el("div", { class: "card" });
      t.append(el("strong", null, s.name + " "), sevBadge(s.state));
      tilesRow.appendChild(t);
    }
    svcTiles.appendChild(tilesRow);
    root.appendChild(svcTiles);
  }

  async function renderIncidents() {
    const data = await apiGet("/api/incidents?limit=100");
    clearNode(root);
    root.appendChild(el("h2", null, "Incidents"));
    const toolbar = el("div", { class: "toolbar" });
    const sevSel = el("select");
    for (const opt of ["all", "critical", "warning", "info"]) sevSel.appendChild(el("option", { value: opt }, "Severity: " + opt));
    const stSel = el("select");
    for (const opt of ["all", "open", "captured", "healing", "acknowledged", "resolved"]) stSel.appendChild(el("option", { value: opt }, "Status: " + opt));
    toolbar.append(sevSel, stSel);
    root.appendChild(toolbar);

    const card = el("div", { class: "card" });
    const tbl = el("table");
    root.appendChild(card).appendChild(tbl);

    function drawRows() {
      clearNode(tbl);
      const hdr = el("tr");
      hdr.append(el("th", null, "ID"), el("th", null, "Severity"), el("th", null, "Status"), el("th", null, "Opened"), el("th", null, "Title"));
      tbl.appendChild(hdr);
      for (const inc of data.incidents || []) {
        if (sevSel.value !== "all" && inc.severity !== sevSel.value) continue;
        if (stSel.value !== "all" && inc.status !== stSel.value) continue;
        const tr = el("tr");
        const a = el("a", { href: "#incident/" + encodeURIComponent(inc.id) }, inc.id);
        tr.append(
          el("td").appendChild(a).parentNode,
          el("td", null, sevBadge(inc.severity)),
          el("td", null, inc.status),
          el("td", null, fmtTs(inc.opened_at)),
          el("td", null, inc.title)
        );
        tbl.appendChild(tr);
      }
    }
    sevSel.addEventListener("change", drawRows);
    stSel.addEventListener("change", drawRows);
    drawRows();
  }

  async function renderIncidentDetail(incId) {
    const data = await apiGet("/api/incidents/" + encodeURIComponent(incId));
    const inc = data.incident;
    clearNode(root);

    const top = el("div", { class: "toolbar" });
    top.append(
      el("h2", null, inc.title + " (" + inc.id + ")"),
      sevBadge(inc.severity),
      el("span", { class: "badge badge-neutral" }, inc.status)
    );
    const btnAck = el("button", { class: "btn" }, "Acknowledge");
    btnAck.addEventListener("click", async () => {
      await apiPost("/api/incidents/" + encodeURIComponent(incId) + "/ack");
      await renderRoute();
    });
    const btnRes = el("button", { class: "btn btn-primary" }, "Resolve");
    btnRes.addEventListener("click", async () => {
      await apiPost("/api/incidents/" + encodeURIComponent(incId) + "/resolve");
      await renderRoute();
    });
    top.append(btnAck, btnRes);
    root.appendChild(top);

    const pmCard = el("div", { class: "card postmortem-body" });
    try {
      const res = await fetch("/api/incidents/" + encodeURIComponent(incId) + "/postmortem?format=html", {
        credentials: "same-origin",
      });
      if (res.ok) {
        const htmlStr = await res.text();
        const doc = new DOMParser().parseFromString(htmlStr, "text/html");
        doc.querySelectorAll("script,style,iframe,object,embed").forEach((n) => n.remove());
        pmCard.appendChild(document.importNode(doc.body, true));
      } else {
        pmCard.appendChild(el("p", { class: "muted" }, "Postmortem not captured yet."));
      }
    } catch (_e) {
      pmCard.appendChild(el("p", { class: "muted" }, "Postmortem unavailable."));
    }
    root.appendChild(pmCard);
  }

  async function renderServices() {
    const data = await apiGet("/api/services");
    clearNode(root);
    root.appendChild(el("h2", null, "Services"));
    const card = el("div", { class: "card" });
    const tbl = el("table");
    const hdr = el("tr");
    hdr.append(
      el("th", null, "Project"),
      el("th", null, "Service"),
      el("th", null, "State"),
      el("th", null, "PID"),
      el("th", null, "Restarts"),
      el("th", null, "Last Error"),
      el("th", null, "Actions")
    );
    tbl.appendChild(hdr);
    const logBox = el("pre", { class: "log-box", style: "margin-top:12px" }, "Select 'Logs' on a service to inspect output.");

    for (const s of data.services || []) {
      const tr = el("tr");
      const actTd = el("td", { class: "row-actions" });
      if (s.managed) {
        for (const [act, label] of [["start", "Start"], ["stop", "Stop"], ["restart", "Restart"]]) {
          const b = el("button", { class: act === "stop" ? "btn btn-danger" : "btn" }, label);
          b.addEventListener("click", async () => {
            if (act === "stop" && !window.confirm("Stop service " + s.name + "?")) return;
            await apiPost("/api/services/" + encodeURIComponent(s.name) + "/" + act);
            await renderRoute();
          });
          actTd.appendChild(b);
        }
      } else {
        actTd.appendChild(el("span", { class: "muted" }, "watch-only"));
      }
      const bLog = el("button", { class: "btn" }, "Logs");
      bLog.addEventListener("click", async () => {
        const res = await apiGet("/api/services/" + encodeURIComponent(s.name) + "/logs?tail=80");
        logBox.textContent = (res.lines || []).join("\n") || "(empty log)";
      });
      actTd.appendChild(bLog);

      tr.append(
        el("td", null, s.project),
        el("td", null, s.name),
        el("td", null, sevBadge(s.state)),
        el("td", null, s.pid || "-"),
        el("td", null, String(s.restarts || 0)),
        el("td", null, s.last_error || "-"),
        actTd
      );
      tbl.appendChild(tr);
    }
    card.append(tbl, logBox);
    root.appendChild(card);
  }

  async function renderRunbooks() {
    const [rbs, acts, heal] = await Promise.all([
      apiGet("/api/runbooks"),
      apiGet("/api/actions?limit=40"),
      apiGet("/api/heal"),
    ]);
    clearNode(root);

    const top = el("div", { class: "toolbar" });
    top.append(el("h2", null, "Runbooks & Self-Healing"), sevBadge(heal.paused ? "warning" : "ok"));
    const pauseBtn = el("button", { class: "btn" }, heal.paused ? "Resume Healing" : "Pause Healing");
    pauseBtn.addEventListener("click", async () => {
      await apiPost(heal.paused ? "/api/heal/resume" : "/api/heal/pause");
      await renderRoute();
    });
    top.appendChild(pauseBtn);
    root.appendChild(top);

    const outBox = el("pre", { class: "log-box", style: "margin-bottom:12px" }, "Click Plan or Run on a runbook.");
    const rbCard = el("div", { class: "card" });
    const tbl = el("table");
    const hdr = el("tr");
    hdr.append(el("th", null, "Name"), el("th", null, "Mode"), el("th", null, "Description"), el("th", null, "Actions"));
    tbl.appendChild(hdr);
    for (const r of rbs.runbooks || []) {
      const tr = el("tr");
      const tdAct = el("td", { class: "row-actions" });
      const bPlan = el("button", { class: "btn" }, "Plan");
      bPlan.addEventListener("click", async () => {
        const res = await apiPost("/api/runbooks/" + encodeURIComponent(r.name) + "/plan");
        outBox.textContent = JSON.stringify(res, null, 2);
      });
      const bRun = el("button", { class: "btn btn-danger" }, "Run");
      bRun.addEventListener("click", async () => {
        if (!window.confirm("Execute runbook '" + r.name + "' with real side effects?")) return;
        const res = await apiPost("/api/runbooks/" + encodeURIComponent(r.name) + "/run?execute=true");
        outBox.textContent = JSON.stringify(res, null, 2);
        await renderRoute();
      });
      tdAct.append(bPlan, bRun);
      tr.append(el("td", null, r.name), el("td", null, r.mode), el("td", null, r.description), tdAct);
      tbl.appendChild(tr);
    }
    rbCard.append(outBox, tbl);
    root.appendChild(rbCard);

    const actCard = el("div", { class: "card", style: "margin-top:14px" });
    actCard.appendChild(el("h3", null, "Audit Log"));
    const aTbl = el("table");
    const aHdr = el("tr");
    aHdr.append(el("th", null, "Time"), el("th", null, "Runbook"), el("th", null, "Action"), el("th", null, "Mode"), el("th", null, "Status"));
    aTbl.appendChild(aHdr);
    for (const a of acts.actions || []) {
      const tr = el("tr");
      tr.append(el("td", null, fmtTs(a.ts)), el("td", null, a.runbook), el("td", null, a.action), el("td", null, a.mode), el("td", null, a.status));
      aTbl.appendChild(tr);
    }
    actCard.appendChild(aTbl);
    root.appendChild(actCard);
  }

  async function renderHealth() {
    const [status, rules, base] = await Promise.all([
      apiGet("/api/status"),
      apiGet("/api/rules"),
      apiGet("/api/baselines/status"),
    ]);
    clearNode(root);
    root.appendChild(el("h2", null, "Sentinel Self-Health"));

    const colCard = el("div", { class: "card" });
    colCard.appendChild(el("h3", null, "Collectors"));
    const cTbl = el("table");
    const cHdr = el("tr");
    cHdr.append(el("th", null, "Collector"), el("th", null, "Interval"), el("th", null, "Failures"), el("th", null, "Last Error"));
    cTbl.appendChild(cHdr);
    const cols = (status.scheduler && status.scheduler.collectors) || {};
    for (const [name, c] of Object.entries(cols)) {
      const tr = el("tr");
      tr.append(el("td", null, name), el("td", null, c.interval_seconds + "s"), el("td", null, String(c.consecutive_failures || 0)), el("td", null, c.last_error || "-"));
      cTbl.appendChild(tr);
    }
    colCard.appendChild(cTbl);
    root.appendChild(colCard);

    const grid = el("div", { class: "grid grid-2", style: "margin-top:14px" });
    const bCard = el("div", { class: "card" });
    bCard.append(
      el("h3", null, "Baselines"),
      el("p", null, "Enabled: " + String(base.enabled) + " | Buckets: " + base.buckets + " | Samples: " + base.total_samples)
    );
    const rCard = el("div", { class: "card" });
    rCard.appendChild(el("h3", null, "Detection Rules"));
    const rTbl = el("table");
    for (const r of rules.rules || []) {
      const tr = el("tr");
      tr.append(el("td", null, r.name), el("td", null, sevBadge(r.enabled ? "ok" : "neutral")), el("td", null, r.description));
      rTbl.appendChild(tr);
    }
    rCard.appendChild(rTbl);
    grid.append(bCard, rCard);
    root.appendChild(grid);
  }

  async function renderRoute() {
    const { page, arg } = currentRoute();
    highlightNav(page);
    destroyCharts();
    try {
      if (page === "incidents") await renderIncidents();
      else if (page === "incident" && arg) await renderIncidentDetail(arg);
      else if (page === "services") await renderServices();
      else if (page === "runbooks") await renderRunbooks();
      else if (page === "health") await renderHealth();
      else await renderOverview();
    } catch (err) {
      clearNode(root);
      const card = el("div", { class: "card" });
      card.append(el("h3", null, "Unable to load view"), el("p", { class: "muted" }, String(err)));
      root.appendChild(card);
    }
  }

  function connectStream() {
    if (sseSource) sseSource.close();
    sseSource = new EventSource("/api/stream");
    sseSource.addEventListener("status", () => {
      connBadge.className = "badge badge-ok";
      connBadge.textContent = "connected";
    });
    sseSource.addEventListener("incident", () => {
      if (!refreshTimer) refreshTimer = setTimeout(() => { refreshTimer = null; renderRoute(); }, 400);
    });
    sseSource.addEventListener("service", () => {
      if (!refreshTimer) refreshTimer = setTimeout(() => { refreshTimer = null; renderRoute(); }, 400);
    });
    sseSource.onerror = () => {
      connBadge.className = "badge badge-warn";
      connBadge.textContent = "reconnecting";
      if (!pollTimer) {
        pollTimer = setInterval(() => { renderRoute(); }, 5000);
      }
    };
  }

  window.addEventListener("hashchange", renderRoute);
  window.addEventListener("DOMContentLoaded", async () => {
    await ensureCsrf();
    await renderRoute();
    connectStream();
  });
})();

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const VIEW_META = {
  overview: {
    title: "Overview",
    sub: "Real-time removable media inspection & containment policy enforcement",
  },
  history: {
    title: "Scan Reports",
    sub: "Complete archive of containment sessions and verdicts",
  },
  infections: {
    title: "Infection Tracker",
    sub: "Cross-device SHA-256 threat intelligence index",
  },
  devices: {
    title: "Tracked Devices",
    sub: "Ledger of physical USB drives and virtual test targets",
  },
  logs: {
    title: "Audit Log",
    sub: "Immutable event stream of scans, decisions, and errors",
  },
};

const state = {
  scans: [],
  infections: [],
  logs: [],
  activeScanId: null,
  autoTimer: null,
  watcherTimer: null,
  lastWatcherEventId: null,
  watcherEnabled: true,
  refreshing: false,
};

function esc(str) {
  const d = document.createElement("div");
  d.textContent = str ?? "";
  return d.innerHTML;
}

function chip(label, variant) {
  const cls = (variant || label || "info").toLowerCase().replace(/[^a-z0-9_]/g, "");
  return `<span class="chip chip-${cls}">${esc(label)}</span>`;
}

function formatTime(iso) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace("+00:00", "");
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 10 || idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function toast(message, type = "ok") {
  const stack = $("#toast-stack");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.2s";
    setTimeout(() => el.remove(), 220);
  }, 2600);
}

async function fetchJsonNoCache(url) {
  const sep = url.includes("?") ? "&" : "?";
  const res = await fetch(`${url}${sep}_=${Date.now()}`, {
    cache: "no-store",
    headers: { Accept: "application/json" },
  });
  if (!res.ok) {
    throw new Error(`${url} returned HTTP ${res.status}`);
  }
  return res.json();
}

function switchView(viewName) {
  if (!VIEW_META[viewName]) return;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
  $("#page-title").textContent = VIEW_META[viewName].title;
  $("#page-sub").textContent = VIEW_META[viewName].sub;
  $("#sidebar").classList.remove("open");
}

function setPipelineState(mode, text) {
  const stages = $$("#pipeline-track .stage");
  const chipEl = $("#pipeline-chip");
  $("#pipeline-status").textContent = text;
  stages.forEach((s) => s.classList.remove("active", "done"));

  if (mode === "running") {
    chipEl.textContent = "SCANNING";
    chipEl.className = "chip chip-warning";
    stages.forEach((s, i) => setTimeout(() => s.classList.add("active"), i * 110));
  } else if (mode === "done") {
    chipEl.textContent = "VERDICT READY";
    chipEl.className = "chip chip-allow";
    stages.forEach((s) => s.classList.add("done"));
  } else if (mode === "error") {
    chipEl.textContent = "ERROR";
    chipEl.className = "chip chip-error";
  } else {
    chipEl.textContent = "IDLE";
    chipEl.className = "chip";
  }
}

/* ==================== Data Fetchers ==================== */
async function fetchStatus() {
  const data = await fetchJsonNoCache("/api/status");
  const s = data.stats;

  $("#stat-total").textContent = s.total_scans;
  $("#stat-allow").textContent = s.allowed;
  $("#stat-readonly").textContent = s.read_only;
  $("#stat-block").textContent = s.blocked;
  $("#stat-quarantine").textContent = s.quarantined_files;
  $("#stat-threats").textContent = s.tracked_threats;

  $("#nav-count-scans").textContent = s.total_scans;
  $("#nav-count-threats").textContent = s.tracked_threats;
  $("#nav-count-devices").textContent = s.known_devices;

  const total = Math.max(1, s.allowed + s.read_only + s.blocked);
  const pAllow = Math.round((s.allowed / total) * 100);
  const pRo = Math.round((s.read_only / total) * 100);
  const pBlk = s.total_scans ? Math.max(0, 100 - pAllow - pRo) : 0;

  $("#bar-allow").style.width = s.total_scans ? `${pAllow}%` : "0%";
  $("#bar-readonly").style.width = s.total_scans ? `${pRo}%` : "0%";
  $("#bar-block").style.width = s.total_scans ? `${pBlk}%` : "0%";
  $("#pct-allow").textContent = `${s.total_scans ? pAllow : 0}%`;
  $("#pct-readonly").textContent = `${s.total_scans ? pRo : 0}%`;
  $("#pct-block").textContent = `${s.total_scans ? pBlk : 0}%`;

  const dot = $("#engine-dot");
  if (data.docker_available) {
    dot.className = "status-dot";
    $("#sandbox-mode-label").textContent = "Docker Sandbox Ready";
  } else {
    dot.className = "status-dot";
    $("#sandbox-mode-label").textContent = "Local Isolated Sandbox";
  }
  const t = data.thresholds || { allow_max: 24, readonly_max: 59 };
  $("#threshold-label").textContent = `Allow ≤${t.allow_max} · RO ≤${t.readonly_max} · Block ≥${t.readonly_max + 1}`;
  if (data.watcher) {
    renderWatcherStatus(data.watcher);
  }
}

async function fetchUSBs() {
  const data = await fetchJsonNoCache("/api/usbs");
  const container = $("#usb-list");
  const rows = [];

  (data.physical_drives || []).forEach((d) => {
    const cap = d.total_bytes ? ` · ${formatBytes(d.total_bytes)}` : "";
    rows.push(`
      <div class="drive-row">
        <div class="drive-info">
          <div class="drive-icon physical">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="2"/><circle cx="6" cy="17" r="2"/><circle cx="18" cy="17" r="2"/><path d="M12 7v13M12 13l-6 2M12 11l6 4"/></svg>
          </div>
          <div style="min-width:0">
            <div class="drive-name">${esc(d.label)} ${chip("USB", "allow")}</div>
            <div class="drive-path">${esc(d.path)} · ${esc(d.filesystem)} · ${esc(d.serial)}${cap}</div>
          </div>
        </div>
        <button type="button" class="btn btn-sm btn-primary btn-scan-drive" data-path="${esc(d.path)}" data-label="${esc(d.label)}">Scan</button>
      </div>
    `);
  });

  (data.demo_drives || []).forEach((d) => {
    rows.push(`
      <div class="drive-row">
        <div class="drive-info">
          <div class="drive-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
          </div>
          <div style="min-width:0">
            <div class="drive-name">${esc(d.name)} ${chip("DEMO", "info")}</div>
            <div class="drive-path">${esc(d.path)}</div>
          </div>
        </div>
        <button type="button" class="btn btn-sm btn-secondary btn-scan-drive" data-path="${esc(d.path)}" data-label="${esc(d.name)}">Scan</button>
      </div>
    `);
  });

  container.innerHTML = rows.length
    ? rows.join("")
    : `<div class="empty-state">No USB drives or demo folders found. Plug in a drive or click <strong>Reset Demos</strong>.</div>`;

  $$(".btn-scan-drive").forEach((btn) => {
    btn.addEventListener("click", () => runScan(btn.dataset.path, btn.dataset.label, btn));
  });
}

function renderRecentScans() {
  const tbody = $("#recent-scans-body");
  const list = state.scans.slice(0, 6);
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-state" style="border:none">No scans recorded yet. Run a scan above to see verdicts here.</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map(
      (s) => `
      <tr>
        <td class="mono">${esc(s.scan_id)}</td>
        <td><strong>${esc(s.label)}</strong></td>
        <td class="mono">${s.total_files} total · ${s.malicious_files} bad · ${s.suspicious_files} warn</td>
        <td class="mono"><strong>${s.risk_score}</strong>/100</td>
        <td>${chip(s.policy_action, s.policy_action)}</td>
        <td class="mono">${formatTime(s.completed_at)}</td>
        <td class="col-right">
          <div class="row-actions">
            <a class="btn btn-ghost btn-sm" href="/api/scans/${encodeURIComponent(s.scan_id)}/export/json" download title="Download JSON report">JSON</a>
            <a class="btn btn-ghost btn-sm" href="/api/scans/${encodeURIComponent(s.scan_id)}/export/pdf?print=1" target="_blank" rel="noopener" title="Export printable PDF report">PDF</a>
            <button type="button" class="btn btn-ghost btn-sm btn-view-scan" data-id="${esc(s.scan_id)}">Inspect</button>
          </div>
        </td>
      </tr>
    `
    )
    .join("");
  $$(".btn-view-scan").forEach((b) => b.addEventListener("click", () => viewScan(b.dataset.id)));
}

function renderHistoryTable() {
  const q = ($("#filter-history").value || "").trim().toLowerCase();
  const filtered = state.scans.filter(
    (s) =>
      !q ||
      (s.scan_id || "").toLowerCase().includes(q) ||
      (s.label || "").toLowerCase().includes(q) ||
      (s.policy_action || "").toLowerCase().includes(q)
  );
  const tbody = $("#history-body");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:20px">No matching scan reports.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered
    .map(
      (s) => `
      <tr>
        <td class="mono">${esc(s.scan_id)}</td>
        <td><strong>${esc(s.label)}</strong></td>
        <td class="mono">${s.total_files} (${s.malicious_files} bad, ${s.suspicious_files} warn)</td>
        <td class="mono"><strong>${s.risk_score}</strong>/100</td>
        <td>${chip(s.policy_action, s.policy_action)}</td>
        <td class="mono">${esc(s.sandbox_mode)}</td>
        <td class="mono">${formatTime(s.completed_at)}</td>
        <td class="col-right">
          <div class="row-actions">
            <a class="btn btn-ghost btn-sm" href="/api/scans/${encodeURIComponent(s.scan_id)}/export/json" download title="Download JSON report">JSON</a>
            <a class="btn btn-ghost btn-sm" href="/api/scans/${encodeURIComponent(s.scan_id)}/export/pdf?print=1" target="_blank" rel="noopener" title="Export printable PDF report">PDF</a>
            <button type="button" class="btn btn-ghost btn-sm btn-hist-view" data-id="${esc(s.scan_id)}">Inspect</button>
          </div>
        </td>
      </tr>
    `
    )
    .join("");
  $$(".btn-hist-view").forEach((b) => b.addEventListener("click", () => viewScan(b.dataset.id)));
}

function updateDownloadMenu() {
  const targetId = state.activeScanId || (state.scans[0] && state.scans[0].scan_id) || null;
  const labelEl = $("#download-target-label");
  const pdfLink = $("#menu-export-pdf");
  const jsonLink = $("#menu-export-json");
  if (!labelEl || !pdfLink || !jsonLink) return;

  if (!targetId) {
    labelEl.textContent = "No scans available yet";
    pdfLink.href = "#";
    jsonLink.href = "#";
    pdfLink.classList.add("disabled");
    jsonLink.classList.add("disabled");
    return;
  }

  const enc = encodeURIComponent(targetId);
  labelEl.textContent = state.activeScanId ? `Selected: ${targetId}` : `Latest: ${targetId}`;
  pdfLink.href = `/api/scans/${enc}/export/pdf?print=1`;
  jsonLink.href = `/api/scans/${enc}/export/json`;
  pdfLink.classList.remove("disabled");
  jsonLink.classList.remove("disabled");
}

async function fetchHistory() {
  const data = await fetchJsonNoCache("/api/scans?limit=60");
  state.scans = data.scans || [];
  renderRecentScans();
  renderHistoryTable();
  updateDownloadMenu();
}

function renderInfections() {
  const q = ($("#filter-infections").value || "").trim().toLowerCase();
  const filtered = state.infections.filter(
    (inf) =>
      !q ||
      (inf.sha256 || "").toLowerCase().includes(q) ||
      (inf.threat_label || "").toLowerCase().includes(q)
  );
  const tbody = $("#infections-body");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:20px">No threat fingerprints indexed yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered
    .map(
      (inf) => `
      <tr>
        <td>
          <div class="hash-line">
            <span>${esc((inf.sha256 || "").slice(0, 24))}…</span>
            <button type="button" class="copy-btn" data-copy="${esc(inf.sha256)}">Copy</button>
          </div>
        </td>
        <td>${esc(inf.threat_label)}</td>
        <td class="mono"><strong>${inf.seen_count}</strong></td>
        <td class="mono">${esc((inf.affected_devices || []).join(", "))}</td>
        <td class="mono">${formatTime(inf.last_seen)}</td>
      </tr>
    `
    )
    .join("");
  bindCopyButtons();
}

async function fetchInfections() {
  const data = await fetchJsonNoCache("/api/infections");
  state.infections = data.infections || [];
  renderInfections();
}

async function fetchDevices() {
  const data = await fetchJsonNoCache("/api/devices");
  const list = data.devices || [];
  const tbody = $("#devices-body");
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:20px">No tracked devices yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map(
      (d) => `
      <tr>
        <td class="mono">${esc(d.device_id)}</td>
        <td><strong>${esc(d.label)}</strong></td>
        <td>${d.is_physical ? chip("PHYSICAL", "allow") : chip("VIRTUAL", "info")}</td>
        <td class="mono">${esc(d.filesystem)}</td>
        <td class="mono">${d.scan_count}</td>
        <td>${chip(d.last_decision, d.last_decision)}</td>
        <td class="mono">${formatTime(d.last_seen)}</td>
      </tr>
    `
    )
    .join("");
}

function renderLogs() {
  const q = ($("#filter-logs").value || "").trim().toLowerCase();
  const filtered = state.logs.filter(
    (l) =>
      !q ||
      (l.event_type || "").toLowerCase().includes(q) ||
      (l.message || "").toLowerCase().includes(q) ||
      (l.level || "").toLowerCase().includes(q)
  );
  const tbody = $("#logs-body");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:20px">No audit events yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered
    .map(
      (l) => `
      <tr>
        <td class="mono">${formatTime(l.timestamp)}</td>
        <td>${chip(l.level, l.level)}</td>
        <td class="mono">${esc(l.event_type)}</td>
        <td class="mono">${esc(l.scan_id || "—")}</td>
        <td>${esc(l.message)}</td>
      </tr>
    `
    )
    .join("");
}

async function fetchLogs() {
  const data = await fetchJsonNoCache("/api/logs?limit=100");
  state.logs = data.logs || [];
  renderLogs();
}

function bindCopyButtons() {
  $$(".copy-btn").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy || "");
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1200);
      } catch {
        toast("Clipboard access blocked by browser", "err");
      }
    };
  });
}

/* ==================== Report Viewer ==================== */
function renderReport(report) {
  const section = $("#result-section");
  section.classList.remove("hidden");

  const label = report.device ? report.device.label : report.label;
  const policy = report.policy || {
    action: report.policy_action,
    risk_score: report.risk_score,
    reasons: report.reasons || [],
    recommended_controls: report.controls || [],
  };
  const files = report.behavior ? report.behavior.file_assessments : report.files || [];

  $("#result-title").textContent = `${label} · ${report.scan_id}`;
  $("#result-meta").textContent = `Sandbox: ${report.sandbox_mode} · Completed: ${formatTime(report.completed_at)} UTC`;

  const encodedId = encodeURIComponent(report.scan_id);
  state.activeScanId = report.scan_id;
  updateDownloadMenu();
  const jsonBtn = $("#btn-export-json");
  const pdfBtn = $("#btn-export-pdf");
  if (jsonBtn) jsonBtn.href = `/api/scans/${encodedId}/export/json`;
  if (pdfBtn) pdfBtn.href = `/api/scans/${encodedId}/export/pdf?print=1`;

  const badge = $("#result-decision");
  badge.textContent = policy.action;
  badge.className = `verdict verdict-${policy.action}`;

  const score = Number(policy.risk_score || 0);
  $("#result-score").textContent = score;
  const circumference = 314.16;
  const fill = $("#gauge-fill");
  fill.style.strokeDashoffset = `${circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference}`;
  fill.style.stroke = score >= 60 ? "var(--block)" : score >= 25 ? "var(--readonly)" : "var(--allow)";

  $("#result-reasons").innerHTML = (policy.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  $("#result-controls").innerHTML = (policy.recommended_controls || []).map((c) => `<li>${esc(c)}</li>`).join("");

  const tbody = $("#result-files-body");
  if (!files.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:18px">No files found in this target directory.</td></tr>`;
    return;
  }

  tbody.innerHTML = files
    .map((f, idx) => {
      const ent = Number(f.entropy || 0);
      const entPct = Math.min(100, Math.round((ent / 8) * 100));
      const entCls = ent >= 7.2 ? "high" : ent >= 6.0 ? "mid" : "";
      const vault = f.quarantined ? chip("QUARANTINED", "block") : `<span style="color:var(--text-muted)">—</span>`;
      const indicators = (f.indicators || []).length
        ? f.indicators.map((i) => `<li>${esc(i)}</li>`).join("")
        : `<li>No suspicious indicators detected.</li>`;
      const events = (f.sandbox_events || []).length
        ? f.sandbox_events.map((ev) => `<li><span class="mono">[${esc(ev.event_type)}]</span> ${esc(ev.detail)}</li>`).join("")
        : `<li>No sandbox anomalies recorded.</li>`;

      return `
        <tr>
          <td>
            <strong>${esc(f.relative_path)}</strong>
            <div class="hash-line">
              <span>${esc((f.sha256 || "").slice(0, 18))}…</span>
              <button type="button" class="copy-btn" data-copy="${esc(f.sha256)}">Copy</button>
            </div>
          </td>
          <td>${esc(f.detected_type)}</td>
          <td>
            <div class="entropy-bar">
              <div class="entropy-track"><div class="entropy-fill ${entCls}" style="width:${entPct}%"></div></div>
              <span>${ent.toFixed(2)}</span>
            </div>
          </td>
          <td class="mono"><strong>${f.risk_score}</strong></td>
          <td>${chip(f.severity || "clean", f.severity || "clean")}</td>
          <td>${vault}</td>
          <td class="col-right">
            <button type="button" class="btn btn-ghost btn-sm btn-toggle-detail" data-idx="${idx}">Trace</button>
          </td>
        </tr>
        <tr class="detail-row hidden" id="file-detail-${idx}">
          <td colspan="7">
            <div class="detail-grid">
              <div>
                <h4 class="mini-head">Detection Indicators</h4>
                <ul>${indicators}</ul>
              </div>
              <div>
                <h4 class="mini-head">Sandbox Trace Events</h4>
                <ul>${events}</ul>
              </div>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");

  $$(".btn-toggle-detail").forEach((btn) => {
    btn.addEventListener("click", () => {
      const row = $(`#file-detail-${btn.dataset.idx}`);
      const hidden = row.classList.toggle("hidden");
      btn.textContent = hidden ? "Trace" : "Hide";
    });
  });
  bindCopyButtons();
}

/* ==================== Auto USB Watcher ==================== */
function renderWatcherStatus(w) {
  if (!w) return;
  state.watcherEnabled = Boolean(w.enabled);

  const dot = $("#watcher-dot");
  const chipEl = $("#watcher-chip");
  const sub = $("#watcher-sub");
  const btn = $("#btn-toggle-watcher");
  const autoBox = $("#toggle-autoscan");

  autoBox.checked = Boolean(w.auto_scan);
  btn.textContent = w.enabled ? "Pause" : "Resume";

  if (w.active_scan_device) {
    dot.className = "status-dot warn";
    chipEl.textContent = "SCANNING";
    chipEl.className = "chip chip-warning";
    sub.textContent = `Auto-scanning newly inserted USB: ${w.active_scan_device}…`;
  } else if (!w.enabled || !w.running) {
    dot.className = "status-dot err";
    chipEl.textContent = w.enabled ? "STOPPED" : "PAUSED";
    chipEl.className = "chip chip-info";
    sub.textContent = w.enabled
      ? "Background watcher thread is not running."
      : "USB plug-in monitoring is paused.";
  } else {
    dot.className = "status-dot";
    chipEl.textContent = "MONITORING";
    chipEl.className = "chip chip-allow";
    const lastPoll = w.last_poll_at ? formatTime(w.last_poll_at).slice(11) : "—";
    sub.textContent = `Polling every ${w.poll_interval}s · ${w.connected_count} physical USB(s) attached · last check ${lastPoll} UTC`;
  }
}

async function pollWatcher() {
  try {
    const since = state.lastWatcherEventId === null ? 0 : state.lastWatcherEventId;
    const data = await fetchJsonNoCache(`/api/watcher?since_id=${since}`);
    renderWatcherStatus(data);

    // On very first poll, just sync the cursor so old events don't spam toasts
    if (state.lastWatcherEventId === null) {
      state.lastWatcherEventId = data.latest_event_id || 0;
      return;
    }

    const events = data.events || [];
    if (!events.length) return;

    state.lastWatcherEventId = data.latest_event_id || state.lastWatcherEventId;

    let shouldRefresh = false;
    for (const ev of events) {
      if (ev.type === "connected") {
        toast(`USB Plugged In: ${ev.label || ev.path}`, "ok");
        if (data.auto_scan) {
          setPipelineState("running", `USB detected — isolating ${ev.label || ev.path}…`);
        }
        shouldRefresh = true;
      } else if (ev.type === "disconnected") {
        toast(`USB Disconnected: ${ev.label || ev.path}`, "ok");
        shouldRefresh = true;
      } else if (ev.type === "scan_complete") {
        const isBlock = ev.policy_action === "BLOCK";
        toast(`Auto-Scan: ${ev.label} → ${ev.policy_action} (${ev.risk_score}/100)`, isBlock ? "err" : "ok");
        setPipelineState("done", `${ev.scan_id} auto-completed → ${ev.policy_action} (${ev.risk_score}/100)`);
        if (ev.scan_id) {
          viewScan(ev.scan_id);
        }
        shouldRefresh = true;
      } else if (ev.type === "error") {
        toast(ev.message, "err");
        setPipelineState("error", ev.message);
        shouldRefresh = true;
      }
    }

    if (shouldRefresh) {
      await refreshAll(false);
    }
  } catch {
    // Keep silent during background watcher poll to avoid toast spam
  }
}

async function updateWatcherSettings(payload) {
  try {
    const res = await fetch("/api/watcher/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    renderWatcherStatus(data);
    toast(
      "enabled" in payload
        ? `USB auto-detection ${payload.enabled ? "resumed" : "paused"}`
        : `Auto-scan on plug-in ${payload.auto_scan ? "enabled" : "disabled"}`
    );
  } catch (err) {
    toast(`Watcher update failed: ${err.message}`, "err");
  }
}

/* ==================== Actions ==================== */
async function refreshAll(manual = false) {
  if (state.refreshing) return;
  state.refreshing = true;

  const btn = $("#btn-refresh");
  const icon = $("#refresh-icon");
  const label = $("#refresh-label");
  btn.disabled = true;
  icon.classList.add("spinning");
  label.textContent = "Syncing…";

  try {
    const tasks = [
      fetchStatus(),
      fetchUSBs(),
      fetchHistory(),
      fetchInfections(),
      fetchDevices(),
      fetchLogs(),
    ];
    const results = await Promise.allSettled(tasks);
    const failed = results.filter((r) => r.status === "rejected");

    const now = new Date();
    const stamp = now.toTimeString().slice(0, 8);
    $("#last-updated").textContent = `Updated ${stamp}`;

    if (failed.length) {
      $("#engine-dot").className = "status-dot warn";
      if (manual) {
        toast(`Partial refresh: ${failed.length} endpoint(s) failed`, "err");
      }
      console.error("Refresh errors:", failed.map((f) => f.reason));
    } else if (manual) {
      toast("Dashboard & USB list refreshed");
    }
  } catch (err) {
    $("#engine-dot").className = "status-dot err";
    if (manual) toast(`Refresh failed: ${err.message}`, "err");
  } finally {
    state.refreshing = false;
    btn.disabled = false;
    icon.classList.remove("spinning");
    label.textContent = "Refresh";
  }
}

async function runScan(path, label, triggerBtn = null) {
  $("#scan-error").classList.add("hidden");
  if (triggerBtn) {
    triggerBtn.disabled = true;
    triggerBtn.textContent = "Scanning…";
  }
  setPipelineState("running", `Isolating & inspecting ${label || path}…`);

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, label }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan failed");

    setPipelineState("done", `${data.scan_id} completed → ${data.policy.action} (${data.behavior.device_risk_score}/100)`);
    renderReport(data);
    toast(`${data.device.label}: ${data.policy.action}`, data.policy.action === "BLOCK" ? "err" : "ok");
    await refreshAll(false);
    $("#result-section").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    setPipelineState("error", err.message);
    const errEl = $("#scan-error");
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
    toast(err.message, "err");
  } finally {
    if (triggerBtn) {
      triggerBtn.disabled = false;
      triggerBtn.textContent = "Scan";
    }
  }
}

async function viewScan(scanId) {
  try {
    const detail = await fetchJsonNoCache(`/api/scans/${encodeURIComponent(scanId)}`);
    switchView("overview");
    renderReport(detail);
    setPipelineState("done", `Viewing archived report ${detail.scan_id} → ${detail.policy_action}`);
    $("#result-section").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    toast(`Could not load ${scanId}: ${err.message}`, "err");
  }
}

/* ==================== Event Wiring ==================== */
$$(".nav-item").forEach((btn) => btn.addEventListener("click", () => switchView(btn.dataset.view)));
$("#btn-menu").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
$("#btn-refresh").addEventListener("click", () => refreshAll(true));
$("#btn-view-all-scans").addEventListener("click", () => switchView("history"));
$("#btn-close-report").addEventListener("click", () => {
  $("#result-section").classList.add("hidden");
  state.activeScanId = null;
  updateDownloadMenu();
});

// Topbar Download Report dropdown
const dlBtn = $("#btn-download-report");
const dlPanel = $("#download-dropdown");
if (dlBtn && dlPanel) {
  dlBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    updateDownloadMenu();
    dlPanel.classList.toggle("hidden");
  });
  dlPanel.addEventListener("click", () => {
    setTimeout(() => dlPanel.classList.add("hidden"), 120);
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest("#download-menu")) {
      dlPanel.classList.add("hidden");
    }
  });
}

$("#btn-gen-demos").addEventListener("click", async () => {
  try {
    const res = await fetch("/api/demo/generate", { method: "POST" });
    if (!res.ok) throw new Error("Could not reset demo folders");
    toast("Demo USB folders regenerated");
    await refreshAll(false);
  } catch (err) {
    toast(err.message, "err");
  }
});

$("#btn-fill-demo").addEventListener("click", () => {
  const demoBtn = $(".btn-scan-drive");
  if (demoBtn) {
    $("#scan-path").value = demoBtn.dataset.path;
    $("#scan-label").value = demoBtn.dataset.label;
  } else {
    $("#scan-path").value = "D:\\Projects\\USB-MCS\\demo_usbs\\clean_drive";
    $("#scan-label").value = "clean_drive";
  }
});

$("#custom-scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const path = $("#scan-path").value.trim();
  const label = $("#scan-label").value.trim();
  if (!path) return;
  const submitBtn = $("#btn-scan-custom");
  submitBtn.disabled = true;
  try {
    await runScan(path, label || undefined);
  } finally {
    submitBtn.disabled = false;
  }
});

$("#toggle-autorefresh").addEventListener("change", (e) => {
  if (state.autoTimer) {
    clearInterval(state.autoTimer);
    state.autoTimer = null;
  }
  if (e.target.checked) {
    state.autoTimer = setInterval(() => refreshAll(false), 10000);
    toast("Auto-refresh enabled (10s)");
  } else {
    toast("Auto-refresh disabled");
  }
});

$("#toggle-autoscan").addEventListener("change", (e) => {
  updateWatcherSettings({ auto_scan: e.target.checked });
});

$("#btn-toggle-watcher").addEventListener("click", () => {
  updateWatcherSettings({ enabled: !state.watcherEnabled });
});

$("#filter-history").addEventListener("input", renderHistoryTable);
$("#filter-infections").addEventListener("input", renderInfections);
$("#filter-logs").addEventListener("input", renderLogs);

// Initial load & start live USB watcher polling
refreshAll(false);
pollWatcher();
state.watcherTimer = setInterval(pollWatcher, 2500);

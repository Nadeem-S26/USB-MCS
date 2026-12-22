const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  const d = document.createElement("div");
  d.textContent = str ?? "";
  return d.innerHTML;
}

function decisionPill(action) {
  const cls = `pill pill-${(action || "").toLowerCase()}`;
  return `<span class="${cls}">${esc(action)}</span>`;
}

function severityPill(sev) {
  const cls = `pill pill-${(sev || "clean").toLowerCase()}`;
  return `<span class="${cls}">${esc((sev || "clean").toUpperCase())}</span>`;
}

function formatTime(iso) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace("+00:00", " UTC");
}

function animatePipeline(running) {
  const stages = $$("#pipeline-track .stage");
  stages.forEach((s) => s.classList.remove("active", "done"));
  if (running) {
    $("#pipeline-status").textContent = "Scanning inside isolated container...";
    stages.forEach((s, i) => {
      setTimeout(() => s.classList.add("active"), i * 120);
    });
  } else {
    stages.forEach((s) => s.classList.add("done"));
  }
}

async function fetchStatus() {
  const res = await fetch("/api/status");
  const data = await res.json();
  const s = data.stats;
  $("#stat-total").textContent = s.total_scans;
  $("#stat-allow").textContent = s.allowed;
  $("#stat-readonly").textContent = s.read_only;
  $("#stat-block").textContent = s.blocked;
  $("#stat-quarantine").textContent = s.quarantined_files;
  $("#stat-threats").textContent = s.tracked_threats;

  const pill = $("#sandbox-pill");
  if (data.docker_available) {
    pill.textContent = "Sandbox: Docker Ready";
    pill.className = "pill pill-allow";
  } else {
    pill.textContent = "Sandbox: Local Isolated Container";
    pill.className = "pill pill-info";
  }
}

async function fetchUSBs() {
  const res = await fetch("/api/usbs");
  const data = await res.json();
  const container = $("#usb-list");
  const items = [];

  data.physical_drives.forEach((d) => {
    items.push(`
      <div class="usb-item">
        <div>
          <div class="usb-item-title">${esc(d.label)} <span class="pill pill-allow">Physical USB</span></div>
          <div class="usb-item-sub">${esc(d.path)} · ${esc(d.filesystem)} · Serial ${esc(d.serial)}</div>
        </div>
        <button class="btn btn-sm btn-primary" onclick='runScan(${JSON.stringify(d.path)}, ${JSON.stringify(d.label)})'>Scan</button>
      </div>
    `);
  });

  data.demo_drives.forEach((d) => {
    items.push(`
      <div class="usb-item">
        <div>
          <div class="usb-item-title">${esc(d.name)} <span class="pill pill-info">Demo USB</span></div>
          <div class="usb-item-sub">${esc(d.path)}</div>
        </div>
        <button class="btn btn-sm btn-primary" onclick='runScan(${JSON.stringify(d.path)}, ${JSON.stringify(d.name)})'>Scan</button>
      </div>
    `);
  });

  container.innerHTML = items.length
    ? items.join("")
    : `<p class="muted">No removable USB drives or demo folders found. Click "Reset Demo USBs" or plug in a USB drive.</p>`;
}

function renderReport(report) {
  const section = $("#result-section");
  section.classList.remove("hidden");

  const label = report.device ? report.device.label : report.label;
  const scanId = report.scan_id;
  const policy = report.policy || {
    action: report.policy_action,
    risk_score: report.risk_score,
    reasons: report.reasons || [],
    recommended_controls: report.controls || [],
  };
  const files = report.behavior ? report.behavior.file_assessments : report.files || [];

  $("#result-title").textContent = `Scan Report — ${label} (${scanId})`;
  $("#result-meta").textContent = `Sandbox: ${report.sandbox_mode} · Completed: ${formatTime(report.completed_at)}`;

  const badge = $("#result-decision");
  badge.textContent = policy.action;
  badge.className = `decision-badge decision-${policy.action}`;

  $("#result-score").textContent = policy.risk_score;
  $("#result-reasons").innerHTML = (policy.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  $("#result-controls").innerHTML = (policy.recommended_controls || []).map((c) => `<li>${esc(c)}</li>`).join("");

  const tbody = $("#result-files-body");
  if (!files.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No files found inside this target directory.</td></tr>`;
    return;
  }

  tbody.innerHTML = files
    .map((f) => {
      const indicators = (f.indicators || []).length
        ? f.indicators.map((i) => `<div>• ${esc(i)}</div>`).join("")
        : `<span class="muted">Clean</span>`;
      const qBadge = f.quarantined
        ? `<span class="pill pill-block">Quarantined</span>`
        : `<span class="muted">—</span>`;
      return `
        <tr>
          <td>
            <strong>${esc(f.relative_path)}</strong>
            <div class="mono muted">${esc((f.sha256 || "").slice(0, 16))}…</div>
          </td>
          <td>${esc(f.detected_type)}</td>
          <td>${esc(f.entropy)}</td>
          <td><strong>${esc(f.risk_score)}</strong></td>
          <td>${severityPill(f.severity)}</td>
          <td>${indicators}</td>
          <td>${qBadge}</td>
        </tr>
      `;
    })
    .join("");
}

async function runScan(path, label) {
  $("#scan-error").classList.add("hidden");
  animatePipeline(true);
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, label }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Scan failed");
    }
    animatePipeline(false);
    $("#pipeline-status").textContent = `Completed ${data.scan_id} → ${data.policy.action}`;
    renderReport(data);
    await refreshAll();
  } catch (err) {
    $("#pipeline-status").textContent = "Scan failed";
    const errEl = $("#scan-error");
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
}

async function viewScan(scanId) {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) return;
  const detail = await res.json();
  renderReport(detail);
  $("#result-section").scrollIntoView({ behavior: "smooth" });
}

async function fetchHistory() {
  const res = await fetch("/api/scans");
  const data = await res.json();
  const tbody = $("#history-body");
  if (!data.scans.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">No scans recorded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.scans
    .map(
      (s) => `
      <tr>
        <td class="mono">${esc(s.scan_id)}</td>
        <td><strong>${esc(s.label)}</strong></td>
        <td>${s.total_files} (${s.malicious_files} bad, ${s.suspicious_files} warn)</td>
        <td><strong>${s.risk_score}</strong>/100</td>
        <td>${decisionPill(s.policy_action)}</td>
        <td>${esc(s.sandbox_mode)}</td>
        <td>${formatTime(s.completed_at)}</td>
        <td><button class="btn btn-sm btn-secondary" onclick='viewScan(${JSON.stringify(s.scan_id)})'>Details</button></td>
      </tr>
    `
    )
    .join("");
}

async function fetchInfections() {
  const res = await fetch("/api/infections");
  const data = await res.json();
  const tbody = $("#infections-body");
  if (!data.infections.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No high-risk threat hashes tracked yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.infections
    .map(
      (inf) => `
      <tr>
        <td class="mono">${esc(inf.sha256)}</td>
        <td>${esc(inf.threat_label)}</td>
        <td><strong>${inf.seen_count}</strong></td>
        <td>${esc((inf.affected_devices || []).join(", "))}</td>
        <td>${formatTime(inf.last_seen)}</td>
      </tr>
    `
    )
    .join("");
}

async function fetchDevices() {
  const res = await fetch("/api/devices");
  const data = await res.json();
  const tbody = $("#devices-body");
  if (!data.devices.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No devices scanned yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.devices
    .map(
      (d) => `
      <tr>
        <td class="mono">${esc(d.device_id)}</td>
        <td><strong>${esc(d.label)}</strong></td>
        <td>${d.is_physical ? "Physical USB" : "Virtual / Folder"}</td>
        <td>${esc(d.filesystem)}</td>
        <td>${d.scan_count}</td>
        <td>${decisionPill(d.last_decision)}</td>
        <td>${formatTime(d.last_seen)}</td>
      </tr>
    `
    )
    .join("");
}

async function fetchLogs() {
  const res = await fetch("/api/logs");
  const data = await res.json();
  const tbody = $("#logs-body");
  if (!data.logs.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No audit logs yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.logs
    .map(
      (l) => `
      <tr>
        <td>${formatTime(l.timestamp)}</td>
        <td>${severityPill(l.level)}</td>
        <td class="mono">${esc(l.event_type)}</td>
        <td class="mono">${esc(l.scan_id || "—")}</td>
        <td>${esc(l.message)}</td>
      </tr>
    `
    )
    .join("");
}

async function refreshAll() {
  await Promise.all([
    fetchStatus(),
    fetchUSBs(),
    fetchHistory(),
    fetchInfections(),
    fetchDevices(),
    fetchLogs(),
  ]);
}

// Event listeners
$$(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".tab").forEach((t) => t.classList.remove("active"));
    $$(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`#tab-${btn.dataset.tab}`).classList.add("active");
  });
});

$("#btn-refresh").addEventListener("click", refreshAll);

$("#btn-gen-demos").addEventListener("click", async () => {
  await fetch("/api/demo/generate", { method: "POST" });
  await refreshAll();
});

$("#custom-scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const path = $("#scan-path").value.trim();
  const label = $("#scan-label").value.trim();
  if (!path) return;
  await runScan(path, label || undefined);
});

refreshAll();

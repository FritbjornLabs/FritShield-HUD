(() => {
  "use strict";

  const TOKEN = document.querySelector('meta[name="console-token"]')?.getAttribute("content") || "";

  const state = {
    windowSec: 300,
    paused: false,
    history: [],
    events: [],
    actions: [],
    latest: null,
    aiCooldown: { known: false, enabled: null, seconds: null, source: "unknown", helper_path: "" },
    monitoring: { paused: false, status: "active", paused_at: null, paused_units: [], stopped_units: [], units: {}, helper_path: "" },
    monitorModalMode: "pause",
    pendingAction: null,
    sse: null,
    lastTelemetryAt: 0,
    hoverIndex: {},
    eventsRequestSeq: 0,
    searchDebounceTimer: null,
  };

  function showBannerNotice(htmlMsg) {
    let el = document.getElementById("origin-banner");
    if (!el) {
      el = document.createElement("div");
      el.id = "origin-banner";
      el.style.cssText =
        "background:rgba(245,158,11,0.16);border-bottom:1px solid #f59e0b;color:#fde68a;padding:0.7rem 1.25rem;font-size:0.86rem;text-align:center;";
      document.body.insertBefore(el, document.querySelector("main"));
    }
    el.innerHTML = htmlMsg;
  }

  // ---------- Helpers ----------
  function fmtTime(ts) {
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function fmtUptime(sec) {
    if (!sec || sec < 0) return "--";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function fmtRate(kbs) {
    if (kbs == null || Number.isNaN(kbs)) return "--";
    if (kbs >= 1024) return `${(kbs / 1024).toFixed(2)} MB/s`;
    return `${kbs.toFixed(1)} KB/s`;
  }

  function fmtDuration(secs) {
    const s = Math.max(0, Math.round(Number(secs) || 0));
    if (s === 0) return "0s";
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    const parts = [];
    if (h > 0) parts.push(`${h}h`);
    if (m > 0) parts.push(`${m}m`);
    if (r > 0 && h === 0) parts.push(`${r}s`);
    return parts.join(" ") || `${s}s`;
  }

  function toast(msg, isError = false) {
    const wrap = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast${isError ? " error" : ""}`;
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3800);
  }

  async function apiGet(path) {
    const res = await fetch(path, { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function apiPost(path, body = {}) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Console-Token": TOKEN,
      },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  // ---------- High-DPI Canvas Line/Bar Timeline Renderer ----------
  function drawChart(canvasId, tipId, seriesList, options = {}) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;

    const dpr = window.devicePixelRatio || 1;
    const w = Math.floor(rect.width * dpr);
    const h = Math.floor(rect.height * dpr);
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }

    const ctx = canvas.getContext("2d");
    ctx.save();
    ctx.scale(dpr, dpr);
    const W = rect.width;
    const H = rect.height;

    ctx.clearRect(0, 0, W, H);

    const pad = { top: 14, right: 12, bottom: 22, left: 42 };
    const plotW = Math.max(10, W - pad.left - pad.right);
    const plotH = Math.max(10, H - pad.top - pad.bottom);

    const points = state.history;
    if (!points.length) {
      ctx.fillStyle = "#5d7390";
      ctx.font = "12px monospace";
      ctx.fillText("Collecting local telemetry samples...", pad.left + 8, pad.top + 24);
      ctx.restore();
      return;
    }

    // Determine Y max
    let yMax = options.fixedMax || 100;
    if (!options.fixedMax) {
      let peak = options.minMax || 10;
      for (const s of seriesList) {
        for (const p of points) {
          const v = p[s.key];
          if (v != null && v > peak) peak = v;
        }
      }
      yMax = peak * 1.18;
    }

    // Horizontal gridlines & labels
    const ticks = 4;
    ctx.strokeStyle = "rgba(30, 46, 69, 0.7)";
    ctx.lineWidth = 1;
    ctx.font = "10px monospace";
    ctx.fillStyle = "#6c84a3";
    for (let i = 0; i <= ticks; i++) {
      const ratio = i / ticks;
      const y = pad.top + plotH * (1 - ratio);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(W - pad.right, y);
      ctx.stroke();

      const labelVal = yMax * ratio;
      let label = options.unit === "%" ? `${Math.round(labelVal)}%` : `${labelVal >= 100 ? Math.round(labelVal) : labelVal.toFixed(1)}`;
      if (options.unit === "rate") {
        label = labelVal >= 1024 ? `${(labelVal / 1024).toFixed(1)}M` : `${Math.round(labelVal)}K`;
      } else if (options.unit === "count") {
        label = `${Math.round(labelVal)}`;
      }
      ctx.fillText(label, 5, y + 3);
    }

    // Time axis labels (start, mid, end)
    const firstTs = points[0].ts;
    const lastTs = points[points.length - 1].ts;
    const midTs = (firstTs + lastTs) / 2;
    ctx.fillStyle = "#6c84a3";
    ctx.fillText(fmtTime(firstTs), pad.left, H - 6);
    ctx.fillText(fmtTime(midTs), pad.left + plotW / 2 - 24, H - 6);
    ctx.fillText(fmtTime(lastTs), Math.max(pad.left, W - pad.right - 52), H - 6);

    const xFor = (idx) => {
      if (points.length <= 1) return pad.left + plotW;
      return pad.left + (idx / (points.length - 1)) * plotW;
    };
    const yFor = (val) => {
      const clamped = Math.max(0, Math.min(yMax, val));
      return pad.top + plotH * (1 - clamped / yMax);
    };

    if (options.mode === "bars") {
      const barW = Math.max(2, Math.min(10, plotW / Math.max(points.length, 20)));
      points.forEach((p, idx) => {
        const x = xFor(idx);
        let offset = 0;
        seriesList.forEach((s) => {
          const val = Number(p[s.key] || 0);
          if (val <= 0) return;
          const bh = Math.max(3, (Math.min(val, yMax) / yMax) * plotH);
          ctx.fillStyle = s.color;
          ctx.fillRect(x - barW / 2 + offset, pad.top + plotH - bh, Math.max(2, barW * 0.7), bh);
          offset += 2;
        });
      });
    } else {
      seriesList.forEach((s) => {
        ctx.beginPath();
        let started = false;
        let firstX = pad.left;
        let lastX = pad.left;
        points.forEach((p, idx) => {
          const val = p[s.key];
          if (val == null) return;
          const x = xFor(idx);
          const y = yFor(val);
          if (!started) {
            ctx.moveTo(x, y);
            firstX = x;
            started = true;
          } else {
            ctx.lineTo(x, y);
          }
          lastX = x;
        });
        if (!started) return;

        ctx.strokeStyle = s.color;
        ctx.lineWidth = s.width || 1.8;
        ctx.stroke();

        if (s.fill) {
          ctx.lineTo(lastX, pad.top + plotH);
          ctx.lineTo(firstX, pad.top + plotH);
          ctx.closePath();
          ctx.fillStyle = s.fill;
          ctx.fill();
        }
      });
    }

    // Hover crosshair
    const hi = state.hoverIndex[canvasId];
    const tip = document.getElementById(tipId);
    if (hi != null && hi >= 0 && hi < points.length && tip) {
      const p = points[hi];
      const hx = xFor(hi);
      ctx.strokeStyle = "rgba(230, 238, 249, 0.35)";
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(hx, pad.top);
      ctx.lineTo(hx, pad.top + plotH);
      ctx.stroke();
      ctx.setLineDash([]);

      const lines = [`<strong>${fmtTime(p.ts)}</strong>`];
      seriesList.forEach((s) => {
        const v = p[s.key];
        const formatted = v == null ? "N/A" : s.fmt ? s.fmt(v) : `${v}`;
        lines.push(`<span style="color:${s.color}">${s.label}:</span> ${formatted}`);
      });
      tip.innerHTML = lines.join("<br>");
      tip.style.display = "block";
      const leftPos = hx + 12 + tip.offsetWidth > W ? Math.max(4, hx - tip.offsetWidth - 12) : hx + 12;
      tip.style.left = `${leftPos}px`;
      tip.style.top = `10px`;
    } else if (tip) {
      tip.style.display = "none";
    }

    ctx.restore();
  }

  function renderAllCharts() {
    const pts = state.history;
    const latest = pts[pts.length - 1];

    drawChart(
      "chart-cpu",
      "tip-cpu",
      [
        { key: "cpu_pct", label: "CPU", color: "#22d3ee", fill: "rgba(34, 211, 238, 0.14)", fmt: (v) => `${v.toFixed(1)}%` },
        { key: "cpu_temp_c", label: "CPU Temp", color: "#f59e0b", fmt: (v) => `${v.toFixed(1)}°C` },
        { key: "gpu_temp_c", label: "GPU Temp", color: "#a78bfa", fmt: (v) => `${v.toFixed(1)}°C` },
      ],
      { fixedMax: 100, unit: "%" }
    );

    drawChart(
      "chart-mem",
      "tip-mem",
      [
        { key: "mem_pct", label: "RAM", color: "#34d399", fill: "rgba(52, 211, 153, 0.14)", fmt: (v) => `${v.toFixed(1)}%` },
        { key: "gpu_pct", label: "GPU", color: "#f59e0b", fmt: (v) => `${v.toFixed(1)}%` },
        { key: "gpu_mem_pct", label: "VRAM", color: "#fb7185", fmt: (v) => `${v.toFixed(1)}%` },
      ],
      { fixedMax: 100, unit: "%" }
    );

    drawChart(
      "chart-io",
      "tip-io",
      [
        { key: "net_rx_kbs", label: "Net RX", color: "#22d3ee", fill: "rgba(34, 211, 238, 0.1)", fmt: fmtRate },
        { key: "net_tx_kbs", label: "Net TX", color: "#a78bfa", fmt: fmtRate },
        { key: "disk_read_kbs", label: "Disk R", color: "#34d399", fmt: fmtRate },
        { key: "disk_write_kbs", label: "Disk W", color: "#f59e0b", fmt: fmtRate },
      ],
      { minMax: 64, unit: "rate" }
    );

    drawChart(
      "chart-pulse",
      "tip-pulse",
      [
        { key: "scans_seen", label: "Scans", color: "#34d399", fmt: (v) => `${v}` },
        { key: "edr_events", label: "EDR Triggers", color: "#f59e0b", fmt: (v) => `${v}` },
        { key: "anomalies_seen", label: "Anomalies", color: "#fb7185", fmt: (v) => `${v}` },
      ],
      { mode: "bars", minMax: 5, unit: "count" }
    );

    if (latest) {
      const cpuPeak = Math.max(...pts.map((p) => p.cpu_pct || 0)).toFixed(1);
      document.getElementById("stats-cpu").textContent = `Now ${latest.cpu_pct.toFixed(1)}% • Peak ${cpuPeak}%`;
      document.getElementById("stats-mem").textContent = `RAM ${latest.mem_pct.toFixed(1)}% • Swap ${latest.swap_pct.toFixed(1)}%`;
      document.getElementById("stats-io").textContent = `RX ${fmtRate(latest.net_rx_kbs)} • W ${fmtRate(latest.disk_write_kbs)}`;
      const totScans = pts.reduce((a, b) => a + (b.scans_seen || 0), 0);
      const totEdr = pts.reduce((a, b) => a + (b.edr_events || 0), 0);
      const totAnom = pts.reduce((a, b) => a + (b.anomalies_seen || 0), 0);
      document.getElementById("stats-pulse").textContent = `Window: ${totScans} scans • ${totEdr} EDR • ${totAnom} anomalies`;
    }
  }

  function wireChartHover(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    canvas.addEventListener("mousemove", (ev) => {
      const rect = canvas.getBoundingClientRect();
      const padLeft = 42;
      const padRight = 12;
      const plotW = Math.max(10, rect.width - padLeft - padRight);
      const relX = ev.clientX - rect.left - padLeft;
      if (relX < 0 || relX > plotW || !state.history.length) {
        state.hoverIndex[canvasId] = null;
      } else {
        const idx = Math.round((relX / plotW) * (state.history.length - 1));
        state.hoverIndex[canvasId] = Math.max(0, Math.min(state.history.length - 1, idx));
      }
      renderAllCharts();
    });
    canvas.addEventListener("mouseleave", () => {
      state.hoverIndex[canvasId] = null;
      renderAllCharts();
    });
  }

  // ---------- Render Live Telemetry Snapshot ----------
  function renderSnapshot(snap) {
    if (!snap || !snap.cpu) return;
    state.latest = snap;

    const host = snap.host || {};
    document.getElementById("host-meta").textContent =
      `${host.hostname || "localhost"} • Linux ${host.kernel || ""} (${host.arch || ""}) • ${host.cpu_count || "?"} cores • Up ${fmtUptime(host.uptime_sec)}`;

    // CPU
    document.getElementById("kpi-cpu").textContent = `${snap.cpu.percent.toFixed(1)}%`;
    document.getElementById("kpi-cpu-temp").textContent = snap.cpu.temp_c != null ? `${snap.cpu.temp_c.toFixed(1)} °C` : "Temp N/A";
    document.getElementById("kpi-load").textContent = `Load: ${snap.cpu.load_1m} / ${snap.cpu.load_5m} / ${snap.cpu.load_15m}`;

    const coreBars = document.getElementById("core-bars");
    const cores = snap.cpu.per_core || [];
    if (coreBars.childElementCount !== cores.length) {
      coreBars.innerHTML = cores.map(() => '<div class="core-bar"><span></span></div>').join("");
    }
    cores.forEach((pct, i) => {
      const span = coreBars.children[i]?.firstElementChild;
      if (span) {
        span.style.height = `${Math.max(6, Math.min(100, pct))}%`;
        span.style.background = pct > 85 ? "#fb7185" : pct > 60 ? "#f59e0b" : "#22d3ee";
      }
    });

    // Memory
    const mem = snap.memory;
    document.getElementById("kpi-mem").textContent = `${mem.percent.toFixed(1)}%`;
    document.getElementById("kpi-swap").textContent = `Swap: ${mem.swap_percent.toFixed(1)}%`;
    document.getElementById("kpi-mem-detail").textContent =
      `${(mem.used_mb / 1024).toFixed(2)} / ${(mem.total_mb / 1024).toFixed(2)} GiB`;
    document.getElementById("meter-mem").style.width = `${Math.min(100, mem.percent)}%`;

    // GPU
    const gpu = snap.gpu;
    if (gpu) {
      document.getElementById("kpi-gpu").textContent = `${gpu.utilization_pct.toFixed(0)}%`;
      document.getElementById("kpi-gpu-temp").textContent = `${gpu.temp_c.toFixed(0)} °C`;
      document.getElementById("kpi-gpu-detail").textContent =
        `${gpu.name.replace("NVIDIA GeForce ", "")} • ${Math.round(gpu.memory_used_mb)}/${Math.round(gpu.memory_total_mb)} MiB`;
      document.getElementById("meter-gpu").style.width = `${Math.min(100, gpu.memory_pct)}%`;
    } else {
      document.getElementById("kpi-gpu").textContent = "N/A";
      document.getElementById("kpi-gpu-temp").textContent = "--";
      document.getElementById("kpi-gpu-detail").textContent = "No NVIDIA GPU detected";
      document.getElementById("meter-gpu").style.width = "0%";
    }

    // Disk
    const disk = snap.disk;
    document.getElementById("kpi-disk").textContent = `${disk.percent.toFixed(1)}%`;
    document.getElementById("kpi-disk-free").textContent = `${disk.free_gb.toFixed(1)} GiB free`;
    document.getElementById("kpi-disk-io").textContent = `R: ${fmtRate(disk.read_kbs)} • W: ${fmtRate(disk.write_kbs)}`;
    document.getElementById("meter-disk").style.width = `${Math.min(100, disk.percent)}%`;

    // Network
    const net = snap.network;
    const combinedNet = (net.rx_kbs || 0) + (net.tx_kbs || 0);
    document.getElementById("kpi-net").textContent = fmtRate(combinedNet);
    document.getElementById("kpi-net-ifaces").textContent = `${(net.interfaces || []).length} ifaces`;
    document.getElementById("kpi-net-detail").textContent = `RX: ${fmtRate(net.rx_kbs)} • TX: ${fmtRate(net.tx_kbs)}`;
    document.getElementById("kpi-net-totals").textContent = `Session RX ${net.rx_total_mb} MB • TX ${net.tx_total_mb} MB`;

    // Sentinel Posture
    const ssum = snap.sentinel_summary || {};
    const b = snap.bridge || {};
    const mon = snap.monitoring || {};
    const isMonPaused = Boolean(mon.paused);
    const statusText = isMonPaused ? "PAUSED" : (b.status?.last_scan_health || ssum.last_healer_status || "ACTIVE");
    const postureEl = document.getElementById("kpi-sentinel-state");
    postureEl.textContent = statusText;
    postureEl.style.color =
      isMonPaused ? "#f59e0b" :
      statusText.includes("HEALTHY") ? "#34d399" :
      statusText.includes("ANOMAL") ? "#f59e0b" : "#e6eef9";

    document.getElementById("kpi-bridge-tag").textContent = b.connected ? `Bridge: ${b.source === "systemd-bridge" ? "Live" : "Snapshot"}` : "Bridge: User-Space";
    const webUnit = mon.units?.website;
    const webText = (webUnit && webUnit.installed && !webUnit.active) ? "Paused" : (ssum.last_website_status || "Monitoring");
    document.getElementById("kpi-website-state").textContent = `Website Sentinel: ${webText}`;
    const ec = snap.event_counts_1h || {};
    document.getElementById("kpi-events-1h").textContent = `1h Events: ${ec.total || 0} (${ec.warn || 0} warn, ${ec.alert || 0} alert)`;

    // Services & Ollama
    renderServices(snap.services || [], snap.ollama || {});
    renderProcesses(snap.processes || []);
    renderBridge(b);
    if (snap.knowledge_loop) {
      renderKnowledgeLoop(snap.knowledge_loop);
    }
    if (snap.ai_cooldown) {
      renderCooldownStatus(snap.ai_cooldown);
    }
    if (snap.monitoring) {
      renderMonitoringStatus(snap.monitoring);
    }
  }

  let showOptionalKlMetrics = (() => {
    try {
      return localStorage.getItem("sc_kl_optional") !== "0";
    } catch (_) {
      return true;
    }
  })();
  let lastKnowledgeLoop = null;

  function renderKnowledgeLoop(kl) {
    if (!kl || typeof kl !== "object") return;
    lastKnowledgeLoop = kl;
    const pill = document.getElementById("kl-status-pill");
    const body = document.getElementById("knowledge-loop-body");
    const toggleBtn = document.getElementById("kl-optional-toggle");
    if (!pill || !body) return;

    if (toggleBtn) {
      toggleBtn.textContent = showOptionalKlMetrics ? "Optional Metrics: ON" : "Optional Metrics: OFF";
      toggleBtn.setAttribute("aria-expanded", showOptionalKlMetrics ? "true" : "false");
    }

    const st = kl.status || "NOT_DETECTED";
    if (st === "ESCALATION_READY") {
      pill.className = "pill pill-warn";
      pill.textContent = "ESCALATION READY";
    } else if (st === "GAPS_QUEUED") {
      pill.className = "pill pill-warn";
      pill.textContent = "GAPS QUEUED";
    } else if (st === "NOMINAL") {
      pill.className = "pill pill-lock";
      pill.textContent = "NOMINAL";
    } else {
      pill.className = "pill pill-muted";
      pill.textContent = "NOT DETECTED";
    }

    const req = kl.required || {};
    const opt = kl.optional || {};
    const drill = req.last_drill;
    const drillText = drill
      ? `${drill.passed}/${drill.total} (${drill.score_percent.toFixed(1)}%)`
      : "Not run yet";
    const drillColor = !drill ? "#8da2be" : drill.failed === 0 ? "#34d399" : "#f59e0b";
    const profiles = (req.gemma_profiles || []).length ? req.gemma_profiles.join(", ") : "None detected";
    const kbText = req.kb_available
      ? `v${escapeHtml(req.kb_version || "?")} (${req.skill_count} skills / ${req.drill_count} drills)`
      : "Not found";

    const daemonUnresText = opt.bridge_connected
      ? `${opt.daemon_unresolved_gaps ?? 0} active / ${opt.daemon_resolved_gaps ?? 0} archived`
      : "Bridge off (capture snapshot)";
    const threshText = opt.escalate_threshold != null
      ? `${opt.escalate_threshold} gaps -> ${escapeHtml(opt.escalate_target || "agent")}`
      : "Default (3 -> agent)";
    const daemonEscText = opt.daemon_escalation_active
      ? `TRIGGERED (${(opt.daemon_escalation_skills || []).join(", ") || "ready"})`
      : opt.last_gap_escalation_ts
        ? `Triggered ${fmtTime(opt.last_gap_escalation_ts)}`
        : "Idle";
    const handoffText = opt.agent_handoff_ready
      ? `Ready (${fmtTime(opt.agent_handoff_ts)})`
      : "Not generated";
    const cloudPropText = opt.cloud_proposal_ready
      ? `${opt.cloud_proposal_valid_count} valid / ${opt.cloud_proposal_rejected_count} rejected`
      : opt.cloud_proposal_error
        ? `Error: ${opt.cloud_proposal_error}`
        : "None";
    const cloudPropColor = opt.cloud_proposal_error ? "#f59e0b" : (opt.cloud_proposal_ready ? "#34d399" : "#e6eef9");

    const recentGaps = opt.recent_gaps || [];
    const recentHtml = recentGaps.length
      ? `<div class="kl-recent"><strong>Recent Recorded Gaps (${recentGaps.length}):</strong> ${recentGaps
          .map((g) => `<span class="kl-gap-chip" title="${escapeHtml(g.source)}">${escapeHtml(g.anomaly_code || g.topic)}</span>`)
          .join(" ")}</div>`
      : "";

    const optionalHtml = showOptionalKlMetrics
      ? `
        <div class="kl-section-label">
          <span>Optional Metrics</span>
          <span class="kl-tag kl-tag-opt">BRIDGE, CONFIG &amp; HANDOFF ARTIFACTS</span>
        </div>
        <div class="kl-grid">
          <div class="bridge-stat">
            <div class="bridge-stat-k">Daemon Gap Ledger (Root)</div>
            <div class="bridge-stat-v" style="color:${opt.bridge_connected ? "#e6eef9" : "#8da2be"}">${daemonUnresText}</div>
          </div>
          <div class="bridge-stat">
            <div class="bridge-stat-k">Auto-Escalate Policy</div>
            <div class="bridge-stat-v">${threshText}</div>
          </div>
          <div class="bridge-stat">
            <div class="bridge-stat-k">Daemon Escalation Packet</div>
            <div class="bridge-stat-v" style="color:${opt.daemon_escalation_active ? "#f59e0b" : "#34d399"}">${escapeHtml(daemonEscText)}</div>
          </div>
          <div class="bridge-stat">
            <div class="bridge-stat-k">Agent Handoff Packet</div>
            <div class="bridge-stat-v">${escapeHtml(handoffText)}</div>
          </div>
          <div class="bridge-stat">
            <div class="bridge-stat-k">Cloud Patch Proposal</div>
            <div class="bridge-stat-v" style="color:${cloudPropColor}" title="${escapeHtml(opt.cloud_proposal_error || cloudPropText)}">${escapeHtml(cloudPropText)}</div>
          </div>
        </div>
        ${recentHtml}
      `
      : "";

    body.innerHTML = `
      <div class="kl-section-label">
        <span>Required Metrics</span>
        <span class="kl-tag kl-tag-req">CORE &bull; USER-SPACE</span>
      </div>
      <div class="kl-grid">
        <div class="bridge-stat">
          <div class="bridge-stat-k">Knowledgebank</div>
          <div class="bridge-stat-v">${kbText}</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">User / Drill Gaps</div>
          <div class="bridge-stat-v" style="color:${(req.user_unresolved_gaps || 0) > 0 ? "#f59e0b" : "#34d399"}">${req.user_unresolved_gaps ?? 0} active &bull; ${req.user_resolved_gaps ?? 0} archived</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Latest Drill Score</div>
          <div class="bridge-stat-v" style="color:${drillColor}">${escapeHtml(drillText)}</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Session Gaps Logged</div>
          <div class="bridge-stat-v">${req.session_gaps_logged ?? 0} events</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Packaged Gemma Profiles</div>
          <div class="bridge-stat-v">${escapeHtml(profiles)}</div>
        </div>
      </div>
      ${optionalHtml}
      <div class="bridge-btn-row" style="margin-top:0.55rem">
        <button class="ctrl-btn" data-kl-action="inspect-knowledge-gaps" type="button">Inspect Gaps</button>
        <button class="ctrl-btn btn-primary" data-kl-action="escalate-gaps-agent" type="button">Escalate &rarr; Agent</button>
        <button class="ctrl-btn" data-kl-action="escalate-gaps-cloud" type="button">Escalate &rarr; Cloud</button>
        <button class="ctrl-btn" data-kl-action="run-gemma-drills" type="button">Run 24 Drills</button>
        <button class="ctrl-btn" data-kl-action="rebuild-gemma-models" type="button">Rebuild Gemma</button>
      </div>
    `;
    body.querySelectorAll("[data-kl-action]").forEach((btn) => {
      btn.addEventListener("click", () => triggerActionById(btn.getAttribute("data-kl-action")));
    });
  }

  function renderServices(services, ollama) {
    const wrap = document.getElementById("service-list");
    wrap.innerHTML = services
      .map((s) => {
        const cls = s.active_state === "active" ? "svc-active" : s.active_state === "failed" ? "svc-failed" : "svc-inactive";
        const pidTxt = s.pid ? ` #${s.pid}` : "";
        return `
          <div class="svc-row">
            <span class="svc-name" title="${s.name} (${s.scope})">${s.name}</span>
            <span class="svc-state ${cls}">${s.active_state}/${s.sub_state}${pidTxt}</span>
          </div>`;
      })
      .join("");

    const opill = document.getElementById("ollama-pill");
    if (ollama.reachable) {
      opill.className = "pill pill-lock";
      opill.textContent = `Ollama: ${(ollama.installed_models || []).length} models`;
    } else {
      opill.className = "pill pill-muted";
      opill.textContent = "Ollama: Offline";
    }

    const mwrap = document.getElementById("ollama-models");
    const installed = ollama.installed_models || [];
    const runningNames = new Set((ollama.running_models || []).map((m) => m.name));
    mwrap.innerHTML = installed
      .map((m) => {
        const activeMark = runningNames.has(m.name) ? " ● ACTIVE" : "";
        return `<span class="model-chip">${m.name} (${m.size_gb}GB${activeMark})</span>`;
      })
      .join("");
  }

  function renderProcesses(procs) {
    const tbody = document.getElementById("proc-tbody");
    tbody.innerHTML = procs
      .map(
        (p) => `
        <tr>
          <td>${p.pid}</td>
          <td title="${p.command}">${p.command}</td>
          <td>${p.user}</td>
          <td>${p.cpu_pct.toFixed(1)}%</td>
          <td>${p.mem_pct.toFixed(1)}%</td>
        </tr>`
      )
      .join("");
  }

  function renderBridge(bridge) {
    const pill = document.getElementById("bridge-status-pill");
    const body = document.getElementById("bridge-body");

    if (!bridge || !bridge.connected || !bridge.status) {
      pill.className = "pill pill-muted";
      pill.textContent = "USER-SPACE MODE";
      body.innerHTML = `
        <div class="bridge-note">
          Sentinel Console is running in <strong>zero-touch user-space mode</strong> (live host metrics, GPU, Ollama, systemd, and real-time <code>journalctl</code> reports require no root privileges).
          <br><br>
          To also display root-protected <code>/var/lib/sentinel-healer</code> telemetry (Vault count, SHA-256 Forensic Ledger verification, Pending AI Advice, and API quota), capture an on-demand snapshot or install Sentinel Console's optional read-only local bridge.
          <div class="bridge-btn-row">
            <button class="ctrl-btn btn-primary" data-quick-action="deep-snapshot" type="button">Capture Deep Snapshot</button>
            <button class="ctrl-btn" data-quick-action="install-bridge" type="button">Install Read-Only Bridge</button>
            <button class="ctrl-btn" data-open-cooldown="1" type="button">AI Cooldown</button>
          </div>
        </div>`;
      body.querySelectorAll("[data-quick-action]").forEach((btn) => {
        btn.addEventListener("click", () => triggerActionById(btn.getAttribute("data-quick-action")));
      });
      body.querySelectorAll("[data-open-cooldown]").forEach((btn) => {
        btn.addEventListener("click", () => openCooldownModal());
      });
      return;
    }

    pill.className = bridge.stale ? "pill pill-warn" : "pill pill-lock";
    pill.textContent = bridge.source === "systemd-bridge"
      ? `LIVE BRIDGE (${Math.round(bridge.age_sec || 0)}s ago)`
      : `SNAPSHOT (${Math.round(bridge.age_sec || 0)}s ago)`;

    const st = bridge.status;
    const ledger = st.forensic_ledger || {};
    const advice = bridge.advice || [];
    const cdEnabled = Boolean(st.ai_advisor_cooldown_enabled);
    const cdSecs = Number(st.ai_advisor_cooldown_seconds || 0);
    const cdText = cdEnabled && cdSecs > 0 ? `Enabled (${fmtDuration(cdSecs)})` : "Disabled (Optional)";

    body.innerHTML = `
      <div class="bridge-grid">
        <div class="bridge-stat">
          <div class="bridge-stat-k">Last Scan Health</div>
          <div class="bridge-stat-v">${st.last_scan_health || "UNKNOWN"}</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Forensic Ledger</div>
          <div class="bridge-stat-v" style="color:${ledger.valid ? "#34d399" : "#fb7185"}">${ledger.valid ? "VERIFIED" : "CHECK"} (${ledger.entries ?? 0})</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Golden-Master Vault</div>
          <div class="bridge-stat-v">${st.vault_snapshot_count ?? 0} snapshots</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Pending AI Advice</div>
          <div class="bridge-stat-v" style="color:${(st.pending_advice_count || 0) > 0 ? "#f59e0b" : "#34d399"}">${st.pending_advice_count ?? 0} items</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Local Ollama Today</div>
          <div class="bridge-stat-v">${st.local_ollama_calls || "0 ($0.00)"}</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">Cloud Fallback Quota</div>
          <div class="bridge-stat-v">${st.cloud_fallback_calls || "0 / 10"}</div>
        </div>
        <div class="bridge-stat">
          <div class="bridge-stat-k">AI Advisor Cooldown</div>
          <div class="bridge-stat-v" style="color:${cdEnabled && cdSecs > 0 ? "#f59e0b" : "#34d399"}">${cdText}</div>
        </div>
      </div>
      ${advice.length ? `<div class="bridge-note" style="margin-top:0.55rem"><strong>Pending AI Advice (${advice.length}):</strong><br>${advice.slice(0, 3).map((a) => `#${a.index || "?"} [${a.severity || "info"}] ${a.root_cause || a.summary || "Review via terminal"}`).join("<br>")}</div>` : ""}
      <div class="bridge-btn-row">
        <button class="ctrl-btn" data-quick-action="deep-snapshot" type="button">Refresh Snapshot</button>
        <button class="ctrl-btn" data-open-cooldown="1" type="button">Configure AI Cooldown</button>
      </div>
    `;
    body.querySelectorAll("[data-quick-action]").forEach((btn) => {
      btn.addEventListener("click", () => triggerActionById(btn.getAttribute("data-quick-action")));
    });
    body.querySelectorAll("[data-open-cooldown]").forEach((btn) => {
      btn.addEventListener("click", () => openCooldownModal());
    });
  }

  // ---------- Running Activity Feed ----------
  const TAG_BADGE_SPEC = [
    ["escalation", "ESCALATION", "ev-tag-escalation"],
    ["gemini", "GEMINI", "ev-tag-gemini"],
    ["gemma", "GEMMA", "ev-tag-gemma"],
    ["ollama", "OLLAMA", "ev-tag-ollama"],
    ["knowledge_gap", "GAP", "ev-tag-gap"],
    ["edr", "EDR", "ev-tag-edr"],
    ["usb", "USB", "ev-tag-usb"],
    ["malware", "CLAMAV", "ev-tag-malware"],
    ["remediation", "REMEDIATION", "ev-tag-remediation"],
    ["vault_ledger", "VAULT", "ev-tag-vault"],
    ["network", "NET", "ev-tag-net"],
    ["alerting", "ALERTING", "ev-tag-gap"],
  ];

  function getEventFilters() {
    return {
      source: document.getElementById("filter-source")?.value || "all",
      category: document.getElementById("filter-category")?.value || "all",
      severity: document.getElementById("filter-severity")?.value || "all",
      windowSec: document.getElementById("filter-window")?.value || "all",
      search: (document.getElementById("filter-search")?.value || "").trim(),
    };
  }

  function hasActiveEventFilters(f) {
    return (
      f.source !== "all" ||
      f.category !== "all" ||
      f.severity !== "all" ||
      f.windowSec !== "all" ||
      f.search.length > 0
    );
  }

  function buildEventsApiUrl(limit = 250) {
    const f = getEventFilters();
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    if (f.source !== "all") params.set("source", f.source);
    if (f.category !== "all") params.set("category", f.category);
    if (f.severity !== "all") params.set("severity", f.severity);
    if (f.windowSec !== "all") params.set("since_sec", f.windowSec);
    if (f.search) params.set("q", f.search);
    return `/api/v1/events?${params.toString()}`;
  }

  function eventTagsFor(e) {
    const det = e?.details && typeof e.details === "object" ? e.details : {};
    if (Array.isArray(det.tags) && det.tags.length) {
      return det.tags.map((t) => String(t).toLowerCase());
    }
    const text = `${e?.title || ""} ${e?.message || ""} ${det.action_id || ""}`.toLowerCase();
    const cat = String(e?.category || "").toLowerCase();
    const src = String(e?.source || "").toLowerCase();
    const tags = [];
    const add = (t) => {
      if (!tags.includes(t)) tags.push(t);
    };
    if (
      det.gap_escalation ||
      det.agent_escalation ||
      det.escalation_requested ||
      cat === "escalation" ||
      text.includes("[knowledge gap escalation]") ||
      text.includes("auto-escalat") ||
      text.includes("cloud escalation") ||
      text.includes("escalate gaps") ||
      text.includes("escalate-gaps") ||
      text.includes("escalate advice") ||
      text.includes("escalate-advice") ||
      text.includes("agent handoff") ||
      text.includes("handoff packet") ||
      /\"?escalate_to_cloud\"?\s*[:=]\s*true\b/i.test(text)
    ) {
      add("escalation");
    }
    if (
      det.ai_engine === "gemini" ||
      text.includes("gemini") ||
      text.includes("cloud fallback (gemini)") ||
      text.includes("cloud escalation") ||
      (text.includes("daily cloud cap") && text.includes("reached")) ||
      text.includes("escalate-gaps-cloud") ||
      text.includes("escalate gaps -> cloud") ||
      text.includes("--escalate cloud") ||
      text.includes("cloud_skill_patch") ||
      text.includes("escalate-advice")
    ) {
      add("gemini");
    }
    if (
      det.ai_engine === "gemma" ||
      text.includes("gemma") ||
      text.includes("run-gemma-drills") ||
      text.includes("rebuild-gemma-models")
    ) {
      add("gemma");
    }
    if (src === "ollama" || cat === "ollama" || text.includes("ollama")) {
      add("ollama");
    }
    if (cat === "ai_advisor" || cat === "escalation" || text.includes("ai advisor") || text.includes("pending_advice") || text.includes("ai cooldown")) {
      add("ai_advisor");
    }
    if (
      cat === "knowledge_gap" ||
      det.knowledge_gap ||
      det.gap_escalation ||
      text.includes("knowledge gap") ||
      text.includes("knowledge_gap") ||
      text.includes("knowledgebank") ||
      text.includes("from_gaps") ||
      text.includes("escalate gaps") ||
      text.includes("escalate-gaps") ||
      text.includes("gemma drill") ||
      text.includes("run-gemma-drills")
    ) {
      add("knowledge_gap");
    }
    if (cat !== "scan" && (cat === "edr" || det.edr_event || text.includes("kernel edr") || text.includes("edr_") || text.includes("auditd") || text.includes("inotify"))) {
      add("edr");
    }
    if (cat === "anomaly" || det.anomalies || text.includes("[anomaly ")) {
      add("anomaly");
    }
    if (cat === "remediation" || text.includes("remediat") || text.includes("quarantin") || text.includes("rollback") || text.includes("blocked unsafe") || text.includes("autonomously applied config rule")) {
      add("remediation");
    }
    if (src === "website-sentinel" || cat === "website" || text.includes("website-sentinel") || text.includes("website sentinel")) {
      add("website");
    }
    if (text.includes("usbguard") || text.includes("unauthorized peripheral") || text.includes("allowed_usb_ids")) {
      add("usb");
    }
    if (cat !== "scan" && (text.includes("ufw") || text.includes("iptables") || text.includes("listening_port") || text.includes("listening port") || text.includes("network share") || text.includes("firewall"))) {
      add("network");
    }
    if (text.includes("clamav") || text.includes("clamd") || text.includes("freshclam") || text.includes("malware") || text.includes("rootkit")) {
      add("malware");
    }
    if (cat === "vault_ledger" || text.includes("vault") || text.includes("forensic ledger") || text.includes("forensic_ledger") || text.includes("verify-ledger") || text.includes("sha-256 file baseline")) {
      add("vault_ledger");
    }
    if (cat === "alerting" || text.includes("off-box") || text.includes("telegram") || text.includes("webhook") || text.includes("ntfy") || text.includes("syslog") || text.includes("test-alert")) {
      add("alerting");
    }
    if (cat === "scan") {
      add("scan");
    }
    if (cat === "daemon" || cat === "monitoring" || text.includes("game mode") || text.includes("loaded configuration") || text.includes("enforcement mode active")) {
      add("lifecycle");
    }
    if (src === "actions" || cat === "operator") {
      add("operator");
    }
    return tags;
  }

  function eventMatchesFilters(e, f) {
    const tags = new Set(eventTagsFor(e));
    const src = String(e.source || "").toLowerCase();
    const cat = String(e.category || "").toLowerCase();
    const sev = String(e.severity || "").toLowerCase();

    if (f.source !== "all") {
      if (f.source === "agent-escalations") {
        if (!tags.has("escalation")) return false;
      } else if (f.source === "gemini") {
        if (!tags.has("gemini")) return false;
      } else if (f.source === "gemma") {
        if (!tags.has("gemma")) return false;
      } else if (f.source === "ollama") {
        if (src !== "ollama" && !tags.has("ollama")) return false;
      } else if (f.source === "ai-advisor") {
        if (
          !tags.has("ai_advisor") &&
          !tags.has("escalation") &&
          !tags.has("gemini") &&
          !tags.has("gemma") &&
          !tags.has("ollama") &&
          !tags.has("knowledge_gap")
        ) {
          return false;
        }
      } else if (f.source === "knowledge-gap") {
        if (!tags.has("knowledge_gap")) return false;
      } else if (src !== f.source) {
        return false;
      }
    }

    if (f.category !== "all") {
      if (f.category === "ollama_engine") {
        if (src !== "ollama" && !tags.has("ollama")) return false;
      } else if (f.category === "issues") {
        if (sev !== "warn" && sev !== "alert" && cat !== "error" && cat !== "warning") return false;
      } else if (!tags.has(f.category) && cat !== f.category) {
        return false;
      }
    }

    if (f.severity !== "all") {
      if (f.severity === "warn_alert") {
        if (sev !== "warn" && sev !== "alert") return false;
      } else if (f.severity === "non_ok") {
        if (sev === "ok") return false;
      } else if (sev !== f.severity) {
        return false;
      }
    }

    if (f.windowSec !== "all") {
      const win = Number(f.windowSec);
      if (Number.isFinite(win) && win > 0) {
        const cutoff = Date.now() / 1000 - win;
        if ((e.ts || 0) < cutoff) return false;
      }
    }

    if (f.search) {
      const q = f.search.toLowerCase();
      const hay = `${e.title || ""} ${e.message || ""} ${e.category || ""} ${e.source || ""} ${Array.from(tags).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }

    return true;
  }

  function renderEventTags(tags) {
    const tagSet = new Set(tags);
    const chips = [];
    for (const [key, label, cls] of TAG_BADGE_SPEC) {
      if (tagSet.has(key)) {
        chips.push(`<span class="ev-tag ${cls}">${label}</span>`);
        if (chips.length >= 3) break;
      }
    }
    return chips.length ? `<span class="ev-tags">${chips.join("")}</span>` : "";
  }

  function syncFilterIndicators(f, matchCount) {
    const active = hasActiveEventFilters(f);
    const countEl = document.getElementById("feed-count");
    if (countEl) {
      countEl.className = active ? "pill pill-live" : "pill pill-muted";
      countEl.textContent = active
        ? `${matchCount} match${matchCount === 1 ? "" : "es"}`
        : `${matchCount} event${matchCount === 1 ? "" : "s"}`;
    }
    const resetBtn = document.getElementById("filter-reset");
    if (resetBtn) {
      resetBtn.classList.toggle("hidden", !active);
    }
    const mark = (id, isSet) => {
      const el = document.getElementById(id);
      if (el) el.classList.toggle("is-filtered", Boolean(isSet));
    };
    mark("filter-source", f.source !== "all");
    mark("filter-category", f.category !== "all");
    mark("filter-severity", f.severity !== "all");
    mark("filter-window", f.windowSec !== "all");
    mark("filter-search", f.search.length > 0);
  }

  async function loadFilteredEvents() {
    const reqSeq = ++state.eventsRequestSeq;
    try {
      const data = await apiGet(buildEventsApiUrl(250));
      if (reqSeq !== state.eventsRequestSeq) return;
      state.events = data.events || [];
      renderEvents();
    } catch (err) {
      console.error("Filtered events load error:", err);
    }
  }

  function renderEvents() {
    const f = getEventFilters();
    const filtered = state.events.filter((e) => eventMatchesFilters(e, f));
    syncFilterIndicators(f, filtered.length);

    const container = document.getElementById("event-feed");
    if (!filtered.length) {
      container.innerHTML = hasActiveEventFilters(f)
        ? '<div class="empty-state">No matching report entries for the active filter selection. Click &ldquo;Reset Filters&rdquo; or broaden the time window.</div>'
        : '<div class="empty-state">No report entries captured yet.</div>';
      return;
    }

    container.innerHTML = filtered
      .slice(0, 250)
      .map((e) => {
        const sev = ["ok", "info", "warn", "alert"].includes(e.severity) ? e.severity : "info";
        const tagHtml = renderEventTags(eventTagsFor(e));
        return `
          <div class="event-row sev-${sev}">
            <span class="ev-time">${fmtTime(e.ts)}</span>
            <span class="ev-sev ${sev}">${sev}</span>
            <span class="ev-src" title="${escapeHtml(e.source)}">${escapeHtml(e.source)}</span>
            <div class="ev-body">
              ${tagHtml}<span class="ev-title">${escapeHtml(e.title)}</span>
              <span class="ev-msg">${escapeHtml(e.message)}</span>
            </div>
          </div>`;
      })
      .join("");
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ---------- Command Deck & Terminal Launcher ----------
  function renderActions() {
    const deck = document.getElementById("action-deck");
    const groups = new Map();
    state.actions.forEach((a) => {
      if (!groups.has(a.category)) groups.set(a.category, []);
      groups.get(a.category).push(a);
    });

    deck.innerHTML = "";
    groups.forEach((items, cat) => {
      const section = document.createElement("div");
      section.innerHTML = `<h3 class="action-cat-title">${escapeHtml(cat)}</h3><div class="action-grid"></div>`;
      const grid = section.querySelector(".action-grid");

      if (cat === "Operations") {
        const monBtn = document.createElement("button");
        monBtn.type = "button";
        monBtn.className = "action-btn needs-confirm";
        monBtn.id = "monitor-deck-btn";
        monBtn.innerHTML = `
          <div class="action-btn-top">
            <span class="action-badge" id="monitor-deck-badge">GAME MODE</span>
            <span class="action-root">pkexec</span>
          </div>
          <div class="action-label" id="monitor-deck-label">Pause / Resume Sentinel</div>
          <div class="action-desc" id="monitor-deck-desc">Pause Sentinel Healer, Website Sentinel &amp; Ollama while gaming and resume anytime.</div>
        `;
        monBtn.addEventListener("click", () => openMonitorModal());
        grid.appendChild(monBtn);
      }

      if (cat === "AI & Agents") {
        const cdBtn = document.createElement("button");
        cdBtn.type = "button";
        cdBtn.className = "action-btn needs-confirm";
        cdBtn.id = "cooldown-deck-btn";
        cdBtn.innerHTML = `
          <div class="action-btn-top">
            <span class="action-badge">COOLDOWN</span>
            <span class="action-root">pkexec</span>
          </div>
          <div class="action-label">AI Advisor Cooldown</div>
          <div class="action-desc" id="cooldown-deck-desc">Toggle per-anomaly AI cooldown ON/OFF and set custom duration.</div>
        `;
        cdBtn.addEventListener("click", () => openCooldownModal());
        grid.appendChild(cdBtn);
      }

      items.forEach((a) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `action-btn${a.confirm ? " needs-confirm" : ""}`;
        btn.title = a.command;
        btn.innerHTML = `
          <div class="action-btn-top">
            <span class="action-badge">${escapeHtml(a.badge || "RUN")}</span>
            <span class="action-root">${a.requires_root ? "pkexec" : "user"}</span>
          </div>
          <div class="action-label">${escapeHtml(a.label)}</div>
          <div class="action-desc">${escapeHtml(a.description)}</div>
        `;
        btn.addEventListener("click", () => handleActionClick(a));
        grid.appendChild(btn);
      });
      deck.appendChild(section);
    });
    renderCooldownStatus(state.aiCooldown);
    renderMonitoringStatus(state.monitoring);
  }

  // ---------- Pause / Resume Sentinel Monitoring (Game Mode) ----------
  function renderMonitoringStatus(mon) {
    if (!mon || typeof mon !== "object") return;
    state.monitoring = { ...state.monitoring, ...mon };

    const isPaused = Boolean(state.monitoring.paused);
    const status = state.monitoring.status || (isPaused ? "paused" : "active");
    const pausedUnits = state.monitoring.paused_units || [];
    const stoppedUnits = state.monitoring.stopped_units || [];

    const topBtn = document.getElementById("monitor-toggle-btn");
    if (topBtn) {
      topBtn.classList.remove("is-active", "is-partial", "is-paused");
      if (isPaused) {
        topBtn.textContent = "\u25b6 Resume Sentinel";
        topBtn.classList.add("is-paused");
      } else if (status === "partial") {
        topBtn.textContent = "\u23f8 Pause / Resume";
        topBtn.classList.add("is-partial");
      } else {
        topBtn.textContent = "\u23f8 Pause Sentinel";
        topBtn.classList.add("is-active");
      }
    }

    const banner = document.getElementById("paused-banner");
    const bannerDetail = document.getElementById("paused-banner-detail");
    if (banner && bannerDetail) {
      if (isPaused) {
        banner.classList.remove("hidden");
        const list = (pausedUnits.length ? pausedUnits : stoppedUnits).join(", ") || "monitoring services";
        const ago = state.monitoring.paused_at
          ? ` (paused ${fmtDuration(Math.max(0, Date.now() / 1000 - state.monitoring.paused_at))} ago)`
          : "";
        bannerDetail.textContent = `Stopped: ${list}${ago}`;
      } else {
        banner.classList.add("hidden");
      }
    }

    const deckLabel = document.getElementById("monitor-deck-label");
    const deckDesc = document.getElementById("monitor-deck-desc");
    const deckBadge = document.getElementById("monitor-deck-badge");
    if (deckLabel && deckDesc && deckBadge) {
      if (isPaused) {
        deckBadge.textContent = "PAUSED";
        deckLabel.textContent = "Resume Sentinel Protection";
        deckDesc.textContent = `Game Mode is ON (${(pausedUnits.length ? pausedUnits : stoppedUnits).join(", ")} stopped). Click to resume.`;
      } else if (status === "partial") {
        deckBadge.textContent = "PARTIAL";
        deckLabel.textContent = "Pause / Resume Sentinel";
        deckDesc.textContent = `Some services stopped (${stoppedUnits.join(", ")}). Click to pause or resume.`;
      } else {
        deckBadge.textContent = "GAME MODE";
        deckLabel.textContent = "Pause Sentinel (Game Mode)";
        deckDesc.textContent = "Pause Sentinel Healer, Website Sentinel & Ollama while gaming and resume anytime.";
      }
    }

    // Update live unit badges inside modal
    const units = state.monitoring.units || {};
    ["healer", "website", "ollama", "clamav"].forEach((key) => {
      const tag = document.getElementById(`unit-badge-${key}`);
      if (!tag) return;
      const u = units[key];
      if (!u) {
        tag.className = "unit-state-tag";
        tag.textContent = "--";
      } else if (!u.installed) {
        tag.className = "unit-state-tag";
        tag.textContent = "not installed";
      } else if (u.active) {
        tag.className = "unit-state-tag active";
        tag.textContent = "active";
      } else {
        tag.className = "unit-state-tag stopped";
        tag.textContent = "stopped";
      }
    });
  }

  function getMonitorModalSelection() {
    return {
      healer: Boolean(document.getElementById("monitor-opt-healer")?.checked),
      website: Boolean(document.getElementById("monitor-opt-website")?.checked),
      ollama: Boolean(document.getElementById("monitor-opt-ollama")?.checked),
      clamav: Boolean(document.getElementById("monitor-opt-clamav")?.checked),
    };
  }

  function setMonitorModalMode(mode) {
    state.monitorModalMode = mode === "resume" ? "resume" : "pause";
    const isResume = state.monitorModalMode === "resume";

    document.getElementById("monitor-tab-pause").classList.toggle("active", !isResume);
    document.getElementById("monitor-tab-resume").classList.toggle("active", isResume);
    document.getElementById("monitor-modal-title").textContent = isResume
      ? "Resume Sentinel Monitoring"
      : "Pause Sentinel (Game Mode)";
    document.getElementById("monitor-modal-desc").textContent = isResume
      ? "Restart your Sentinel Stack monitors and local Ollama engine to restore full protection."
      : "Temporarily pause Sentinel Stack background monitoring and unload local Gemma (Ollama) to free CPU, RAM, and GPU VRAM while gaming. Resume everything anytime with one click.";

    const units = state.monitoring.units || {};
    const pausedSet = new Set([...(state.monitoring.paused_units || []), ...(state.monitoring.stopped_units || [])]);
    if (isResume) {
      const anyKnownStopped = pausedSet.size > 0;
      document.getElementById("monitor-opt-healer").checked = anyKnownStopped
        ? pausedSet.has("sentinel-healer.service") || !units.healer?.active
        : true;
      document.getElementById("monitor-opt-website").checked = anyKnownStopped
        ? pausedSet.has("website-sentinel.timer") || !units.website?.active
        : true;
      document.getElementById("monitor-opt-ollama").checked = anyKnownStopped
        ? pausedSet.has("ollama.service") || !units.ollama?.active
        : true;
      document.getElementById("monitor-opt-clamav").checked =
        pausedSet.has("clamav-daemon.service") || (units.clamav?.installed && !units.clamav?.active);
    } else {
      document.getElementById("monitor-opt-healer").checked = true;
      document.getElementById("monitor-opt-website").checked = true;
      document.getElementById("monitor-opt-ollama").checked = true;
      document.getElementById("monitor-opt-clamav").checked = false;
    }

    const applyBtn = document.getElementById("monitor-apply-btn");
    applyBtn.disabled = false;
    applyBtn.className = isResume ? "ctrl-btn btn-resume" : "ctrl-btn btn-pause-action";
    applyBtn.textContent = isResume ? "Resume Sentinel \u2192" : "Pause Sentinel \u2192";

    refreshMonitorModalPreview();
  }

  function refreshMonitorModalPreview() {
    const mode = state.monitorModalMode;
    const sel = getMonitorModalSelection();
    const sysUnits = [];
    if (sel.healer) sysUnits.push("sentinel-healer.service");
    if (sel.ollama) sysUnits.push("ollama.service");
    if (sel.clamav) sysUnits.push("clamav-daemon.service");

    const helperPath = state.monitoring.helper_path || "bridge/sentinel_pause_ctl.py";
    const parts = [];
    if (sysUnits.length) {
      parts.push(`pkexec /usr/bin/python3 ${helperPath} --action ${mode} --units ${sysUnits.join(",")}`);
    }
    if (sel.website) {
      parts.push(
        mode === "pause"
          ? "systemctl --user stop website-sentinel.timer website-sentinel.service"
          : "systemctl --user start website-sentinel.timer"
      );
    }

    const lbl = document.getElementById("monitor-cmd-label");
    const cmdEl = document.getElementById("monitor-cmd-preview");
    if (!parts.length) {
      lbl.textContent = "Select at least one service above";
      cmdEl.textContent = "(no services selected)";
    } else if (sysUnits.length) {
      lbl.textContent = "Exact System Control Command (single pkexec prompt)";
      cmdEl.textContent = parts.join(" && ");
    } else {
      lbl.textContent = "User-Space Command (no root password required)";
      cmdEl.textContent = parts.join(" && ");
    }
  }

  function openMonitorModal(forcedMode = null) {
    const mon = state.monitoring || {};
    const livePill = document.getElementById("monitor-live-pill");
    if (mon.paused) {
      livePill.className = "pill pill-warn";
      livePill.textContent = "LIVE: PAUSED (GAME MODE)";
    } else if (mon.status === "partial") {
      livePill.className = "pill pill-warn";
      livePill.textContent = "LIVE: PARTIAL";
    } else {
      livePill.className = "pill pill-lock";
      livePill.textContent = "LIVE: ACTIVE";
    }

    renderMonitoringStatus(mon);
    const defaultMode = forcedMode || (mon.paused ? "resume" : "pause");
    setMonitorModalMode(defaultMode);
    document.getElementById("monitor-modal").classList.remove("hidden");
  }

  function closeMonitorModal() {
    document.getElementById("monitor-modal").classList.add("hidden");
  }

  async function applyMonitorMode(overrideMode = null, overrideSelection = null, triggerBtn = null) {
    const mode = overrideMode || state.monitorModalMode;
    const sel = overrideSelection || getMonitorModalSelection();
    if (!overrideSelection && !sel.healer && !sel.website && !sel.ollama && !sel.clamav) {
      toast("Select at least one service to pause or resume.", true);
      return;
    }

    const btn = triggerBtn || document.getElementById("monitor-apply-btn");
    const origText = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.textContent = mode === "pause" ? "Pausing (check pkexec prompt)..." : "Resuming (check pkexec prompt)...";
    }
    try {
      const endpoint = mode === "pause" ? "/api/v1/monitoring/pause" : "/api/v1/monitoring/resume";
      const payload = overrideSelection === "auto" ? {} : sel;
      const res = await apiPost(endpoint, payload);
      if (res.monitoring) {
        renderMonitoringStatus(res.monitoring);
      }
      closeMonitorModal();
      const count = (res.system_units || []).length + (res.user_units || []).length;
      if (mode === "pause") {
        toast(`Game Mode ON — paused ${count} service(s). Click Resume Sentinel when done playing.`);
      } else {
        toast(`Sentinel Monitoring resumed (${count} service(s) started).`);
      }
    } catch (err) {
      toast(`Monitoring ${mode} failed: ${err.message}`, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = origText;
      }
    }
  }

  // ---------- AI Advisor Cooldown Modal ----------
  function renderCooldownStatus(cd) {
    if (!cd || typeof cd !== "object") return;
    state.aiCooldown = { ...state.aiCooldown, ...cd };
    const btn = document.getElementById("cooldown-btn");
    const deckDesc = document.getElementById("cooldown-deck-desc");
    const known = Boolean(state.aiCooldown.known);
    const enabled = Boolean(state.aiCooldown.enabled);
    const secs = Number(state.aiCooldown.seconds || 0);

    if (btn) {
      btn.classList.remove("is-on", "is-off");
      if (!known) {
        btn.textContent = "AI Cooldown: --";
      } else if (enabled && secs > 0) {
        btn.textContent = `AI Cooldown: ON (${fmtDuration(secs)})`;
        btn.classList.add("is-on");
      } else {
        btn.textContent = "AI Cooldown: OFF";
        btn.classList.add("is-off");
      }
    }
    if (deckDesc) {
      if (!known) {
        deckDesc.textContent = "Toggle per-anomaly AI cooldown ON/OFF and set custom duration.";
      } else if (enabled && secs > 0) {
        deckDesc.textContent = `Currently ON (${fmtDuration(secs)}). Click to disable or change duration.`;
      } else {
        deckDesc.textContent = "Currently OFF (local AI always responsive). Click to enable or set time.";
      }
    }
  }

  function unitMultiplier(unit) {
    if (unit === "hours") return 3600;
    if (unit === "minutes") return 60;
    return 1;
  }

  function getCooldownModalSeconds() {
    const valEl = document.getElementById("cooldown-duration-val");
    const unitEl = document.getElementById("cooldown-duration-unit");
    const rawVal = Number(valEl?.value ?? 0);
    if (!Number.isFinite(rawVal) || rawVal < 0) return 0;
    return Math.round(rawVal * unitMultiplier(unitEl?.value || "seconds"));
  }

  function setCooldownModalDurationFromSeconds(totalSecs) {
    const valEl = document.getElementById("cooldown-duration-val");
    const unitEl = document.getElementById("cooldown-duration-unit");
    const secs = Math.max(0, Math.round(Number(totalSecs) || 0));
    if (secs > 0 && secs % 3600 === 0) {
      unitEl.value = "hours";
      valEl.value = String(secs / 3600);
    } else if (secs > 0 && secs % 60 === 0) {
      unitEl.value = "minutes";
      valEl.value = String(secs / 60);
    } else {
      unitEl.value = "seconds";
      valEl.value = String(secs);
    }
  }

  function refreshCooldownModalPreview() {
    const enabled = Boolean(document.getElementById("cooldown-enabled-input").checked);
    const secs = getCooldownModalSeconds();
    const timeBox = document.getElementById("cooldown-time-box");
    const calcEl = document.getElementById("cooldown-calc-label");
    const cmdEl = document.getElementById("cooldown-cmd-preview");

    timeBox.classList.toggle("dimmed", !enabled);
    if (secs > 604800) {
      calcEl.textContent = `Max is 604,800s (7d)`;
      calcEl.style.color = "#fb7185";
    } else {
      calcEl.textContent = `= ${secs.toLocaleString()}s (${fmtDuration(secs)})`;
      calcEl.style.color = "#22d3ee";
    }

    document.querySelectorAll(".preset-chip").forEach((chip) => {
      const chipSecs = Number(chip.getAttribute("data-seconds") || 0);
      chip.classList.toggle("active", chipSecs === secs);
    });

    const helperPath = state.aiCooldown.helper_path || "bridge/sentinel_cooldown_ctl.py";
    cmdEl.textContent = `pkexec /usr/bin/python3 ${helperPath} --enabled ${enabled ? "true" : "false"} --seconds ${secs}`;
  }

  function openCooldownModal() {
    const cd = state.aiCooldown || {};
    const livePill = document.getElementById("cooldown-live-pill");
    const enabledInput = document.getElementById("cooldown-enabled-input");
    const isEnabled = Boolean(cd.enabled && (cd.seconds || 0) > 0);

    if (!cd.known) {
      livePill.className = "pill pill-muted";
      livePill.textContent = "STATE UNKNOWN";
    } else if (isEnabled) {
      livePill.className = "pill pill-warn";
      livePill.textContent = `LIVE: ON (${fmtDuration(cd.seconds)})`;
    } else {
      livePill.className = "pill pill-lock";
      livePill.textContent = "LIVE: OFF";
    }

    enabledInput.checked = isEnabled;
    const initialSecs = cd.seconds && cd.seconds > 0 ? cd.seconds : 21600;
    setCooldownModalDurationFromSeconds(initialSecs);
    refreshCooldownModalPreview();

    const applyBtn = document.getElementById("cooldown-apply-btn");
    applyBtn.disabled = false;
    applyBtn.textContent = "Apply & Restart Healer \u2192";

    document.getElementById("cooldown-modal").classList.remove("hidden");
  }

  function closeCooldownModal() {
    document.getElementById("cooldown-modal").classList.add("hidden");
  }

  async function applyCooldownSettings() {
    const enabled = Boolean(document.getElementById("cooldown-enabled-input").checked);
    const secs = getCooldownModalSeconds();
    if (secs < 0 || secs > 604800) {
      toast("Cooldown duration must be between 0 seconds and 7 days (604,800s).", true);
      return;
    }
    if (enabled && secs === 0) {
      toast("Set a duration greater than 0s when enabling cooldown, or toggle cooldown OFF.", true);
      return;
    }

    const applyBtn = document.getElementById("cooldown-apply-btn");
    applyBtn.disabled = true;
    applyBtn.textContent = "Applying (check pkexec prompt)...";
    try {
      const res = await apiPost("/api/v1/ai-advisor/cooldown", {
        enabled,
        seconds: secs,
      });
      if (res.ai_cooldown) {
        renderCooldownStatus(res.ai_cooldown);
      } else {
        renderCooldownStatus({
          known: true,
          enabled: Boolean(res.effective_cooldown_enabled),
          seconds: Number(res.effective_cooldown_seconds || 0),
          source: "console-update",
        });
      }
      closeCooldownModal();
      const summary = enabled ? `ON (${fmtDuration(secs)})` : "OFF";
      toast(`AI Advisor cooldown set to ${summary} and sentinel-healer restarted.`);
    } catch (err) {
      toast(`Cooldown update failed: ${err.message}`, true);
      applyBtn.disabled = false;
      applyBtn.textContent = "Apply & Restart Healer \u2192";
    }
  }

  function triggerActionById(actionId) {
    const act = state.actions.find((a) => a.id === actionId);
    if (act) handleActionClick(act);
  }

  function handleActionClick(action) {
    if (action.confirm) {
      state.pendingAction = action;
      document.getElementById("modal-title").textContent = `Confirm: ${action.label}`;
      document.getElementById("modal-desc").textContent = action.description;
      document.getElementById("modal-cmd").textContent = action.command;
      document.getElementById("confirm-modal").classList.remove("hidden");
      return;
    }
    executeAction(action);
  }

  async function executeAction(action) {
    try {
      const res = await apiPost(`/api/v1/actions/${encodeURIComponent(action.id)}/launch`, {});
      toast(`Launched "${res.label}" in ${res.terminal} (PID ${res.pid})`);
    } catch (err) {
      toast(`Failed to launch "${action.label}": ${err.message}`, true);
    }
  }

  // ---------- Data Loading & SSE Live Stream ----------
  function appendHistoryPoint(snap) {
    if (!snap || !snap.cpu || !snap.memory) return;
    const gpu = snap.gpu || {};
    const pulse = snap.pulse || {};
    const lastTs = state.history.length ? state.history[state.history.length - 1].ts : 0;
    if (snap.ts <= lastTs) return;
    state.history.push({
      ts: snap.ts,
      cpu_pct: snap.cpu.percent,
      load_1m: snap.cpu.load_1m,
      mem_pct: snap.memory.percent,
      mem_used_mb: snap.memory.used_mb,
      swap_pct: snap.memory.swap_percent,
      disk_pct: snap.disk.percent,
      disk_read_kbs: snap.disk.read_kbs,
      disk_write_kbs: snap.disk.write_kbs,
      net_rx_kbs: snap.network.rx_kbs,
      net_tx_kbs: snap.network.tx_kbs,
      gpu_pct: gpu.utilization_pct ?? null,
      gpu_mem_pct: gpu.memory_pct ?? null,
      gpu_temp_c: gpu.temp_c ?? null,
      cpu_temp_c: snap.cpu.temp_c ?? null,
      anomalies_seen: pulse.anomalies_seen || 0,
      edr_events: pulse.edr_events || 0,
      scans_seen: pulse.scans_seen || 0,
    });
    const cutoff = snap.ts - state.windowSec;
    while (state.history.length > 2 && state.history[0].ts < cutoff) {
      state.history.shift();
    }
  }

  async function loadHistory() {
    try {
      const data = await apiGet(`/api/v1/telemetry/history?window=${state.windowSec}&max_points=320`);
      state.history = data.points || [];
      renderAllCharts();
    } catch (err) {
      console.error("History load error:", err);
    }
  }

  async function pollFallbackTick() {
    if (state.paused) return;
    // Only poll if SSE hasn't delivered a telemetry frame in the last 3.5 seconds
    if (Date.now() - state.lastTelemetryAt < 3500) return;
    try {
      const [current, evs] = await Promise.all([
        apiGet("/api/v1/telemetry/current"),
        apiGet(buildEventsApiUrl(250)),
      ]);
      state.lastTelemetryAt = Date.now();
      renderSnapshot(current);
      appendHistoryPoint(current);
      state.events = evs.events || state.events;
      renderEvents();
      renderAllCharts();
      if (!state.actions.length) {
        const acts = await apiGet("/api/v1/actions");
        state.actions = acts.actions || [];
        renderActions();
      }
      const badge = document.getElementById("stream-badge");
      if (badge && !badge.textContent.includes("LIVE STREAM")) {
        badge.className = "pill pill-live";
        badge.innerHTML = '<span class="dot"></span>LIVE POLL';
      }
    } catch (err) {
      console.error("Fallback poll error:", err);
    }
  }

  async function loadInitialData() {
    if (window.location.protocol === "file:") {
      showBannerNotice(
        'You opened <code>index.html</code> directly as a static file. Open the live local server instead: ' +
        '<a href="http://127.0.0.1:8787/" style="color:#22d3ee;font-weight:700;text-decoration:underline">http://127.0.0.1:8787/</a>'
      );
      document.getElementById("host-meta").textContent = "Static file preview — open http://127.0.0.1:8787/ for live telemetry";
      return;
    }

    const results = await Promise.allSettled([
      apiGet("/api/v1/telemetry/current"),
      apiGet(`/api/v1/telemetry/history?window=${state.windowSec}&max_points=320`),
      apiGet(buildEventsApiUrl(250)),
      apiGet("/api/v1/actions"),
    ]);

    let anyFailed = false;
    if (results[1].status === "fulfilled") {
      state.history = results[1].value.points || [];
    } else {
      anyFailed = true;
    }
    if (results[2].status === "fulfilled") {
      state.events = results[2].value.events || [];
      renderEvents();
    } else {
      anyFailed = true;
    }
    if (results[3].status === "fulfilled") {
      state.actions = results[3].value.actions || [];
      renderActions();
    } else {
      anyFailed = true;
    }
    if (results[0].status === "fulfilled") {
      state.lastTelemetryAt = Date.now();
      renderSnapshot(results[0].value);
      appendHistoryPoint(results[0].value);
      renderAllCharts();
    } else {
      anyFailed = true;
    }

    const klToggle = document.getElementById("kl-optional-toggle");
    if (klToggle && !klToggle.dataset.wired) {
      klToggle.dataset.wired = "1";
      klToggle.addEventListener("click", () => {
        showOptionalKlMetrics = !showOptionalKlMetrics;
        try {
          localStorage.setItem("sc_kl_optional", showOptionalKlMetrics ? "1" : "0");
        } catch (_) {}
        if (lastKnowledgeLoop) {
          renderKnowledgeLoop(lastKnowledgeLoop);
        }
      });
    }

    if (anyFailed && results.every((r) => r.status === "rejected")) {
      showBannerNotice(
        'Cannot reach the Sentinel Console local API from this address. Make sure the service is running (<code>systemctl --user start sentinel-console.service</code>) and open ' +
        '<a href="http://127.0.0.1:8787/" style="color:#22d3ee;font-weight:700;text-decoration:underline">http://127.0.0.1:8787/</a>.'
      );
      toast("Unable to reach local API — check http://127.0.0.1:8787/", true);
    }
  }

  function connectSSE() {
    if (window.location.protocol === "file:") return;
    if (state.sse) state.sse.close();
    const badge = document.getElementById("stream-badge");
    const sse = new EventSource("/api/v1/stream");
    state.sse = sse;

    sse.onopen = () => {
      badge.className = "pill pill-live";
      badge.innerHTML = '<span class="dot"></span>LIVE STREAM';
    };

    sse.onerror = () => {
      badge.className = "pill pill-warn";
      badge.innerHTML = '<span class="dot"></span>RECONNECTING';
    };

    sse.addEventListener("telemetry", (ev) => {
      if (state.paused) return;
      try {
        const snap = JSON.parse(ev.data);
        state.lastTelemetryAt = Date.now();
        renderSnapshot(snap);
        appendHistoryPoint(snap);
        renderAllCharts();
      } catch (err) {
        console.error("SSE telemetry parse error:", err);
      }
    });

    sse.addEventListener("event", (ev) => {
      if (state.paused) return;
      try {
        const item = JSON.parse(ev.data);
        const f = getEventFilters();
        if (!eventMatchesFilters(item, f)) return;
        if (item.id != null && state.events.some((existing) => existing.id === item.id)) return;
        state.events.unshift(item);
        if (state.events.length > 400) state.events.pop();
        renderEvents();
      } catch (err) {
        console.error("SSE event parse error:", err);
      }
    });
  }

  // ---------- Controls Wiring ----------
  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.windowSec = Number(btn.getAttribute("data-window") || 300);
      loadHistory();
    });
  });

  document.getElementById("pause-btn").addEventListener("click", (ev) => {
    state.paused = !state.paused;
    const btn = ev.currentTarget;
    btn.textContent = state.paused ? "Resume Feed" : "Pause Feed";
    btn.classList.toggle("paused", state.paused);
    const badge = document.getElementById("stream-badge");
    if (state.paused) {
      badge.className = "pill pill-warn";
      badge.innerHTML = '<span class="dot"></span>PAUSED';
    } else {
      badge.className = "pill pill-live";
      badge.innerHTML = '<span class="dot"></span>LIVE STREAM';
      loadHistory();
    }
  });

  document.getElementById("export-btn").addEventListener("click", () => {
    const activeFilters = getEventFilters();
    const visibleEvents = state.events.filter((e) => eventMatchesFilters(e, activeFilters));
    const payload = {
      exported_at: new Date().toISOString(),
      window_sec: state.windowSec,
      active_filters: activeFilters,
      latest: state.latest,
      history_points: state.history.length,
      history: state.history,
      events: visibleEvents.slice(0, 250),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel-console-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast("Exported local telemetry JSON report.");
  });

  ["filter-source", "filter-category", "filter-severity", "filter-window"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener("change", () => {
        renderEvents();
        loadFilteredEvents();
      });
    }
  });

  const searchInput = document.getElementById("filter-search");
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      renderEvents();
      if (state.searchDebounceTimer) clearTimeout(state.searchDebounceTimer);
      state.searchDebounceTimer = setTimeout(() => {
        loadFilteredEvents();
      }, 200);
    });
    searchInput.addEventListener("change", () => {
      if (state.searchDebounceTimer) clearTimeout(state.searchDebounceTimer);
      loadFilteredEvents();
    });
  }

  const resetFilterBtn = document.getElementById("filter-reset");
  if (resetFilterBtn) {
    resetFilterBtn.addEventListener("click", () => {
      ["filter-source", "filter-category", "filter-severity", "filter-window"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = "all";
      });
      const qEl = document.getElementById("filter-search");
      if (qEl) qEl.value = "";
      loadFilteredEvents();
    });
  }

  const closeModal = () => {
    state.pendingAction = null;
    document.getElementById("confirm-modal").classList.add("hidden");
  };
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-cancel").addEventListener("click", closeModal);
  document.getElementById("modal-confirm").addEventListener("click", () => {
    const act = state.pendingAction;
    closeModal();
    if (act) executeAction(act);
  });

  document.getElementById("cooldown-btn").addEventListener("click", openCooldownModal);
  document.getElementById("monitor-toggle-btn").addEventListener("click", () => openMonitorModal());
  document.getElementById("banner-resume-btn").addEventListener("click", (ev) => {
    applyMonitorMode("resume", "auto", ev.currentTarget);
  });
  document.getElementById("monitor-modal-close").addEventListener("click", closeMonitorModal);
  document.getElementById("monitor-cancel-btn").addEventListener("click", closeMonitorModal);
  document.getElementById("monitor-apply-btn").addEventListener("click", () => applyMonitorMode());
  document.getElementById("monitor-tab-pause").addEventListener("click", () => setMonitorModalMode("pause"));
  document.getElementById("monitor-tab-resume").addEventListener("click", () => setMonitorModalMode("resume"));
  ["monitor-opt-healer", "monitor-opt-website", "monitor-opt-ollama", "monitor-opt-clamav"].forEach((id) => {
    document.getElementById(id).addEventListener("change", refreshMonitorModalPreview);
  });
  document.getElementById("cooldown-modal-close").addEventListener("click", closeCooldownModal);
  document.getElementById("cooldown-cancel-btn").addEventListener("click", closeCooldownModal);
  document.getElementById("cooldown-apply-btn").addEventListener("click", applyCooldownSettings);
  document.getElementById("cooldown-enabled-input").addEventListener("change", refreshCooldownModalPreview);
  document.getElementById("cooldown-duration-val").addEventListener("input", refreshCooldownModalPreview);
  document.getElementById("cooldown-duration-unit").addEventListener("change", refreshCooldownModalPreview);
  document.querySelectorAll(".preset-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const secs = Number(chip.getAttribute("data-seconds") || 0);
      setCooldownModalDurationFromSeconds(secs);
      refreshCooldownModalPreview();
    });
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      closeModal();
      closeCooldownModal();
      closeMonitorModal();
    }
  });

  ["chart-cpu", "chart-mem", "chart-io", "chart-pulse"].forEach(wireChartHover);
  window.addEventListener("resize", renderAllCharts);

  loadInitialData().then(() => {
    connectSSE();
    setInterval(pollFallbackTick, 2500);
  });
})();

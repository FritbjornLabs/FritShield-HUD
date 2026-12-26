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
    ollamaInfo: { reachable: false, default_model: "gemma4-fast:latest", installed: [], running: [] },
    presets: [],
    workspaces: [],
    activePresetId: "full-overview",
    mode: "new", // "new" | "refine"
    generating: false,
    genTimer: null,
    blueprint: null,
    blueprintMeta: { source: "preset", model: "", elapsed_ms: 0, prompt: "", thinking_preview: "" },
    undoStack: [],
    redoStack: [],
    widgetInstances: new Map(), // wid -> { widget, el, update(), extraState }
    hoverIndex: {},
    pendingAction: null,
    aiCooldown: { known: false, enabled: null, seconds: null, source: "unknown", helper_path: "" },
    monitoring: { paused: false, status: "active", paused_at: null, paused_units: [], stopped_units: [], units: {}, helper_path: "" },
    monitorModalMode: "pause",
    klShowOptional: true,
    sse: null,
  };

  // ---------- Safe Formatting & DOM Helpers ----------
  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(ts) {
    if (!ts) return "--:--:--";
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
    if (kbs == null || Number.isNaN(Number(kbs))) return "--";
    const v = Number(kbs);
    if (v >= 1024) return `${(v / 1024).toFixed(2)} MB/s`;
    return `${v.toFixed(1)} KB/s`;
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
    if (!wrap) return;
    const el = document.createElement("div");
    el.className = `toast${isError ? " error" : ""}`;
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 4200);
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

  // ---------- Series Definitions for Charts ----------
  const SERIES_META = {
    cpu_pct: { label: "CPU %", color: "#22d3ee", fill: "rgba(34, 211, 238, 0.14)", fmt: (v) => `${v.toFixed(1)}%` },
    cpu_temp_c: { label: "CPU Temp", color: "#f59e0b", fmt: (v) => `${v.toFixed(1)}°C` },
    gpu_temp_c: { label: "GPU Temp", color: "#a78bfa", fmt: (v) => `${v.toFixed(1)}°C` },
    mem_pct: { label: "RAM %", color: "#34d399", fill: "rgba(52, 211, 153, 0.14)", fmt: (v) => `${v.toFixed(1)}%` },
    swap_pct: { label: "Swap %", color: "#a78bfa", fmt: (v) => `${v.toFixed(1)}%` },
    gpu_pct: { label: "GPU %", color: "#f59e0b", fmt: (v) => `${v.toFixed(1)}%` },
    gpu_mem_pct: { label: "VRAM %", color: "#fb7185", fmt: (v) => `${v.toFixed(1)}%` },
    disk_pct: { label: "Disk %", color: "#34d399", fmt: (v) => `${v.toFixed(1)}%` },
    net_rx_kbs: { label: "Net RX", color: "#22d3ee", fill: "rgba(34, 211, 238, 0.10)", fmt: fmtRate },
    net_tx_kbs: { label: "Net TX", color: "#a78bfa", fmt: fmtRate },
    disk_read_kbs: { label: "Disk R", color: "#34d399", fmt: fmtRate },
    disk_write_kbs: { label: "Disk W", color: "#f59e0b", fmt: fmtRate },
    scans_seen: { label: "Scans", color: "#34d399", fmt: (v) => `${v}` },
    edr_events: { label: "EDR", color: "#f59e0b", fmt: (v) => `${v}` },
    anomalies_seen: { label: "Anomalies", color: "#fb7185", fmt: (v) => `${v}` },
  };

  function resolveChartSpec(cfg) {
    const preset = cfg.preset || "cpu_thermal";
    if (preset === "memory_gpu") {
      return {
        series: ["mem_pct", "gpu_pct", "gpu_mem_pct"],
        options: { fixedMax: 100, unit: "%", mode: "line" },
      };
    }
    if (preset === "network_disk") {
      return {
        series: ["net_rx_kbs", "net_tx_kbs", "disk_read_kbs", "disk_write_kbs"],
        options: { minMax: 64, unit: "rate", mode: "line" },
      };
    }
    if (preset === "sentinel_pulse") {
      return {
        series: ["scans_seen", "edr_events", "anomalies_seen"],
        options: { minMax: 5, unit: "count", mode: "bars" },
      };
    }
    if (preset === "custom" && Array.isArray(cfg.series) && cfg.series.length) {
      const keys = cfg.series.filter((k) => SERIES_META[k]);
      const allRate = keys.every((k) => k.endsWith("_kbs"));
      const allCount = keys.every((k) => ["scans_seen", "edr_events", "anomalies_seen"].includes(k));
      const allPctOrTemp = keys.every((k) => k.endsWith("_pct") || k.endsWith("_c"));
      return {
        series: keys,
        options: {
          fixedMax: allPctOrTemp ? 100 : undefined,
          minMax: allRate ? 64 : allCount ? 5 : 10,
          unit: allRate ? "rate" : allCount ? "count" : "%",
          mode: cfg.mode || (allCount ? "bars" : "line"),
        },
      };
    }
    return {
      series: ["cpu_pct", "cpu_temp_c", "gpu_temp_c"],
      options: { fixedMax: 100, unit: "%", mode: "line" },
    };
  }

  function drawCanvasChart(canvas, tipEl, seriesKeys, options = {}) {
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

    const seriesList = seriesKeys.map((k) => ({ key: k, ...(SERIES_META[k] || { label: k, color: "#22d3ee" }) }));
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

    const firstTs = points[0].ts;
    const lastTs = points[points.length - 1].ts;
    ctx.fillStyle = "#6c84a3";
    ctx.fillText(fmtTime(firstTs), pad.left, H - 6);
    ctx.fillText(fmtTime((firstTs + lastTs) / 2), pad.left + plotW / 2 - 24, H - 6);
    ctx.fillText(fmtTime(lastTs), Math.max(pad.left, W - pad.right - 52), H - 6);

    const xFor = (idx) => (points.length <= 1 ? pad.left + plotW : pad.left + (idx / (points.length - 1)) * plotW);
    const yFor = (val) => pad.top + plotH * (1 - Math.max(0, Math.min(yMax, val)) / yMax);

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
        ctx.lineWidth = 1.8;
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

    const hi = state.hoverIndex[canvas.id];
    if (hi != null && hi >= 0 && hi < points.length && tipEl) {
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
        lines.push(`<span style="color:${s.color}">${esc(s.label)}:</span> ${esc(formatted)}`);
      });
      tipEl.innerHTML = lines.join("<br>");
      tipEl.style.display = "block";
      const leftPos = hx + 12 + tipEl.offsetWidth > W ? Math.max(4, hx - tipEl.offsetWidth - 12) : hx + 12;
      tipEl.style.left = `${leftPos}px`;
      tipEl.style.top = `10px`;
    } else if (tipEl) {
      tipEl.style.display = "none";
    }
    ctx.restore();
  }

  // ---------- Live Metric Extractors ----------
  function extractKpiData(metricKey, snap) {
    if (!snap) return { label: metricKey.toUpperCase(), sub: "--", val: "--", foot: "Waiting for telemetry..." };
    const cpu = snap.cpu || {};
    const mem = snap.memory || {};
    const gpu = snap.gpu || null;
    const disk = snap.disk || {};
    const net = snap.network || {};
    const ol = snap.ollama || {};
    const kl = snap.knowledge_loop || {};
    const klReq = kl.required || {};
    const host = snap.host || {};
    const bridge = snap.bridge || {};
    const counts = snap.event_counts_1h || {};
    const svcs = snap.services || [];
    const healerSvc = svcs.find((s) => s.name === "sentinel-healer.service");
    const webSvc = svcs.find((s) => s.name === "website-sentinel.timer");

    switch (metricKey) {
      case "cpu":
        return {
          label: "CPU & Load",
          sub: cpu.temp_c != null ? `${cpu.temp_c.toFixed(1)} °C` : "-- °C",
          val: `${(cpu.percent ?? 0).toFixed(1)}%`,
          foot: `Load: ${(cpu.load_1m ?? 0).toFixed(2)} / ${(cpu.load_5m ?? 0).toFixed(2)} / ${(cpu.load_15m ?? 0).toFixed(2)}`,
          cores: cpu.per_core || [],
        };
      case "memory":
        return {
          label: "Memory & Swap",
          sub: `Swap: ${(mem.swap_percent ?? 0).toFixed(0)}%`,
          val: `${(mem.percent ?? 0).toFixed(1)}%`,
          foot: `${((mem.used_mb || 0) / 1024).toFixed(1)} / ${((mem.total_mb || 0) / 1024).toFixed(1)} GiB`,
          meter: { pct: mem.percent || 0, cls: "meter-cyan" },
        };
      case "gpu":
        return gpu
          ? {
              label: "GPU & VRAM",
              sub: gpu.temp_c != null ? `${gpu.temp_c.toFixed(0)} °C` : "-- °C",
              val: `${(gpu.utilization_pct ?? 0).toFixed(0)}%`,
              foot: `${gpu.name || "GPU"} • VRAM ${(gpu.memory_pct ?? 0).toFixed(0)}%`,
              meter: { pct: gpu.memory_pct || 0, cls: "meter-amber" },
            }
          : {
              label: "GPU & VRAM",
              sub: "N/A",
              val: "N/A",
              foot: "No NVIDIA GPU detected",
              meter: { pct: 0, cls: "meter-amber" },
            };
      case "vram":
        return gpu
          ? {
              label: "GPU VRAM",
              sub: gpu.temp_c != null ? `${gpu.temp_c.toFixed(0)} °C` : "--",
              val: `${(gpu.memory_pct ?? 0).toFixed(1)}%`,
              foot: `${gpu.memory_used_mb ?? "--"} / ${gpu.memory_total_mb ?? "--"} MiB`,
              meter: { pct: gpu.memory_pct || 0, cls: "meter-amber" },
            }
          : { label: "GPU VRAM", sub: "N/A", val: "N/A", foot: "No GPU VRAM reported" };
      case "disk":
        return {
          label: "Root Disk & I/O",
          sub: `${(disk.free_gb ?? 0).toFixed(1)} GiB free`,
          val: `${(disk.percent ?? 0).toFixed(1)}%`,
          foot: `R: ${fmtRate(disk.read_kbs)} • W: ${fmtRate(disk.write_kbs)}`,
          meter: { pct: disk.percent || 0, cls: "meter-emerald" },
        };
      case "network":
        return {
          label: "Network Throughput",
          sub: `${(net.interfaces || []).length} ifaces`,
          val: fmtRate((net.rx_kbs || 0) + (net.tx_kbs || 0)),
          foot: `RX: ${fmtRate(net.rx_kbs)} • TX: ${fmtRate(net.tx_kbs)}`,
        };
      case "sentinel":
        return {
          label: "Sentinel Posture",
          sub: bridge.connected ? "Bridge: Live" : "Bridge: Off",
          val: healerSvc ? String(healerSvc.active_state || "unknown").toUpperCase() : "UNKNOWN",
          foot: `WebShield: ${webSvc ? webSvc.active_state : "--"} • 1h Events: ${counts.total ?? 0}`,
          sentinelAccent: true,
        };
      case "ollama": {
        const running = ol.running_models || [];
        const installed = ol.installed_models || [];
        return {
          label: "Local Ollama AI",
          sub: ol.reachable ? `${installed.length} installed` : "OFFLINE",
          val: running.length ? `${running.length} LOADED` : ol.reachable ? "READY" : "DOWN",
          foot: running.length ? running.map((m) => m.name).join(", ") : "Idle — $0.00 local inference",
        };
      }
      case "cpu_temp":
        return {
          label: "CPU Thermal",
          sub: `Load ${(cpu.load_1m ?? 0).toFixed(2)}`,
          val: cpu.temp_c != null ? `${cpu.temp_c.toFixed(1)} °C` : "N/A",
          foot: `CPU Util: ${(cpu.percent ?? 0).toFixed(1)}%`,
          meter: { pct: Math.min(100, cpu.temp_c || 0), cls: (cpu.temp_c || 0) > 78 ? "meter-amber" : "meter-cyan" },
        };
      case "gpu_temp":
        return {
          label: "GPU Thermal",
          sub: gpu ? `${(gpu.utilization_pct ?? 0).toFixed(0)}% util` : "N/A",
          val: gpu && gpu.temp_c != null ? `${gpu.temp_c.toFixed(0)} °C` : "N/A",
          foot: gpu ? `${gpu.name || "GPU"} • Fan/Power live` : "No GPU sensor",
          meter: { pct: Math.min(100, (gpu && gpu.temp_c) || 0), cls: "meter-amber" },
        };
      case "swap":
        return {
          label: "Swap Usage",
          sub: `RAM ${(mem.percent ?? 0).toFixed(0)}%`,
          val: `${(mem.swap_percent ?? 0).toFixed(1)}%`,
          foot: `${mem.swap_used_mb ?? 0} / ${mem.swap_total_mb ?? 0} MiB`,
          meter: { pct: mem.swap_percent || 0, cls: "meter-cyan" },
        };
      case "load":
        return {
          label: "Load Average",
          sub: `${cpu.cores || "--"} cores`,
          val: `${(cpu.load_1m ?? 0).toFixed(2)}`,
          foot: `5m: ${(cpu.load_5m ?? 0).toFixed(2)} • 15m: ${(cpu.load_15m ?? 0).toFixed(2)}`,
        };
      case "events_1h":
        return {
          label: "Events (1h)",
          sub: `${counts.alert || 0} alerts`,
          val: `${counts.total ?? 0}`,
          foot: `Warn: ${counts.warn || 0} • Info: ${counts.info || 0} • OK: ${counts.ok || 0}`,
        };
      case "knowledge_gaps":
        return {
          label: "Knowledge Gaps",
          sub: kl.status || "UNKNOWN",
          val: `${klReq.user_unresolved_gaps ?? 0}`,
          foot: `Skills: ${klReq.skill_count ?? 0} • Drills: ${klReq.drill_count ?? 0}`,
        };
      case "uptime":
        return {
          label: "Host Uptime",
          sub: host.hostname || "localhost",
          val: fmtUptime(host.uptime_sec),
          foot: `Kernel ${host.kernel || "--"}`,
        };
      default:
        return { label: metricKey.toUpperCase(), sub: "--", val: "--", foot: "" };
    }
  }

  function extractGaugeData(gKey, snap) {
    const cpu = (snap && snap.cpu) || {};
    const mem = (snap && snap.memory) || {};
    const gpu = (snap && snap.gpu) || null;
    const disk = (snap && snap.disk) || {};
    switch (gKey) {
      case "cpu":
        return { label: "CPU", pct: cpu.percent ?? 0, text: `${(cpu.percent ?? 0).toFixed(0)}%`, sub: `Load ${(cpu.load_1m ?? 0).toFixed(2)}` };
      case "memory":
        return { label: "RAM", pct: mem.percent ?? 0, text: `${(mem.percent ?? 0).toFixed(0)}%`, sub: `${((mem.used_mb || 0) / 1024).toFixed(1)} GiB` };
      case "gpu":
        return gpu
          ? { label: "GPU", pct: gpu.utilization_pct ?? 0, text: `${(gpu.utilization_pct ?? 0).toFixed(0)}%`, sub: gpu.temp_c != null ? `${gpu.temp_c.toFixed(0)}°C` : "Active" }
          : { label: "GPU", pct: 0, text: "N/A", sub: "No GPU" };
      case "vram":
        return gpu
          ? { label: "VRAM", pct: gpu.memory_pct ?? 0, text: `${(gpu.memory_pct ?? 0).toFixed(0)}%`, sub: `${gpu.memory_used_mb ?? 0} MiB` }
          : { label: "VRAM", pct: 0, text: "N/A", sub: "No GPU" };
      case "disk":
        return { label: "DISK", pct: disk.percent ?? 0, text: `${(disk.percent ?? 0).toFixed(0)}%`, sub: `${(disk.free_gb ?? 0).toFixed(0)}G free` };
      case "cpu_temp":
        return { label: "CPU °C", pct: Math.min(100, cpu.temp_c ?? 0), text: cpu.temp_c != null ? `${cpu.temp_c.toFixed(0)}°` : "N/A", sub: "Thermal" };
      case "gpu_temp":
        return { label: "GPU °C", pct: Math.min(100, (gpu && gpu.temp_c) ?? 0), text: gpu && gpu.temp_c != null ? `${gpu.temp_c.toFixed(0)}°` : "N/A", sub: "Thermal" };
      case "swap":
        return { label: "SWAP", pct: mem.swap_percent ?? 0, text: `${(mem.swap_percent ?? 0).toFixed(0)}%`, sub: `${mem.swap_used_mb ?? 0} MiB` };
      default:
        return { label: gKey.toUpperCase(), pct: 0, text: "--", sub: "" };
    }
  }

  function gaugeColor(pct, gKey) {
    if (gKey.includes("temp")) {
      if (pct >= 82) return "#fb7185";
      if (pct >= 68) return "#f59e0b";
      return "#22d3ee";
    }
    if (pct >= 88) return "#fb7185";
    if (pct >= 72) return "#f59e0b";
    if (gKey === "memory" || gKey === "disk") return "#34d399";
    if (gKey === "vram" || gKey === "gpu") return "#a78bfa";
    return "#22d3ee";
  }

  // ---------- Blueprint Rendering & Live Binding Engine ----------
  function cloneBp(bp) {
    return JSON.parse(JSON.stringify(bp));
  }

  function pushUndo() {
    if (!state.blueprint) return;
    state.undoStack.push({ blueprint: cloneBp(state.blueprint), meta: { ...state.blueprintMeta } });
    if (state.undoStack.length > 20) state.undoStack.shift();
    state.redoStack = [];
    syncUndoRedoButtons();
  }

  function syncUndoRedoButtons() {
    const u = document.getElementById("genui-undo-btn");
    const r = document.getElementById("genui-redo-btn");
    if (u) u.disabled = state.undoStack.length === 0;
    if (r) r.disabled = state.redoStack.length === 0;
  }

  function applyBlueprint(bp, meta = {}, recordHistory = true) {
    if (recordHistory && state.blueprint) {
      pushUndo();
    }
    state.blueprint = cloneBp(bp);
    state.blueprintMeta = {
      source: meta.source || "ollama",
      model: meta.model || "",
      elapsed_ms: meta.elapsed_ms || 0,
      prompt: meta.prompt || "",
      thinking_preview: meta.thinking_preview || "",
    };

    document.body.dataset.accent = state.blueprint.accent || "cyan";
    document.body.dataset.density = state.blueprint.density || "comfortable";

    // Update studio status strip
    const titleEl = document.getElementById("genui-active-title");
    const ratEl = document.getElementById("genui-active-rationale");
    const pillEl = document.getElementById("genui-meta-pill");
    const follEl = document.getElementById("genui-followups");

    if (titleEl) titleEl.textContent = state.blueprint.title || "FritShield Generative HUD";
    if (ratEl) ratEl.textContent = state.blueprint.rationale || state.blueprint.subtitle || "";
    if (pillEl) {
      const wc = (state.blueprint.widgets || []).length;
      if (state.blueprintMeta.source === "ollama") {
        pillEl.className = "pill pill-genui";
        pillEl.textContent = `${state.blueprintMeta.model} • ${state.blueprintMeta.elapsed_ms}ms • ${wc} WIDGETS`;
      } else if (state.blueprintMeta.source === "workspace") {
        pillEl.className = "pill pill-live";
        pillEl.textContent = `SAVED VIEW • ${wc} WIDGETS`;
      } else if (state.blueprintMeta.source === "edited") {
        pillEl.className = "pill pill-warn";
        pillEl.textContent = `CUSTOM BLUEPRINT • ${wc} WIDGETS`;
      } else {
        pillEl.className = "pill pill-muted";
        pillEl.textContent = `PRESET • ${wc} LIVE WIDGETS`;
      }
    }
    if (follEl) {
      follEl.innerHTML = "";
      (state.blueprint.suggested_followups || []).slice(0, 3).forEach((fp) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "followup-chip";
        btn.textContent = `✦ ${fp}`;
        btn.title = "Click to refine the HUD with Ollama using this prompt";
        btn.addEventListener("click", () => {
          setMode("refine");
          document.getElementById("genui-prompt").value = fp;
          triggerGenerate(false);
        });
        follEl.appendChild(btn);
      });
    }

    mountAllWidgets();
    updateAllWidgets();
    renderPresetChips();
    syncUndoRedoButtons();
  }

  function mountAllWidgets() {
    const grid = document.getElementById("genui-grid");
    if (!grid || !state.blueprint) return;
    grid.innerHTML = "";
    state.widgetInstances.clear();

    const widgets = state.blueprint.widgets || [];
    widgets.forEach((widget, idx) => {
      const card = document.createElement("article");
      const span = [3, 4, 6, 8, 12].includes(widget.span) ? widget.span : 6;
      const emph = widget.emphasis && widget.emphasis !== "normal" ? ` emph-${widget.emphasis}` : "";
      card.className = `panel genui-widget span-${span}${emph}`;
      card.dataset.wid = widget.id;
      card.dataset.wtype = widget.type;

      const head = document.createElement("div");
      head.className = "panel-head";
      head.innerHTML = `
        <div>
          <h2>${esc(widget.title)}</h2>
          ${widget.subtitle ? `<div class="panel-sub">${esc(widget.subtitle)}</div>` : ""}
        </div>
        <div class="widget-tools">
          <button type="button" class="wtool-btn" data-wact="span" title="Cycle column width (${span}/12)">${span}/12</button>
          <button type="button" class="wtool-btn" data-wact="up" title="Move widget up" ${idx === 0 ? "disabled" : ""}>&uarr;</button>
          <button type="button" class="wtool-btn" data-wact="down" title="Move widget down" ${idx === widgets.length - 1 ? "disabled" : ""}>&darr;</button>
          <button type="button" class="wtool-btn danger" data-wact="remove" title="Remove widget">&times;</button>
        </div>
      `;
      head.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-wact]");
        if (!btn) return;
        handleWidgetToolAction(widget.id, btn.dataset.wact);
      });

      const body = document.createElement("div");
      body.className = "widget-body";
      card.appendChild(head);
      card.appendChild(body);
      grid.appendChild(card);

      const instance = createWidgetInstance(widget, card, body);
      state.widgetInstances.set(widget.id, instance);
    });
  }

  function handleWidgetToolAction(wid, action) {
    if (!state.blueprint) return;
    const list = state.blueprint.widgets || [];
    const idx = list.findIndex((w) => w.id === wid);
    if (idx === -1) return;
    pushUndo();
    if (action === "remove") {
      list.splice(idx, 1);
    } else if (action === "up" && idx > 0) {
      [list[idx - 1], list[idx]] = [list[idx], list[idx - 1]];
    } else if (action === "down" && idx < list.length - 1) {
      [list[idx + 1], list[idx]] = [list[idx], list[idx + 1]];
    } else if (action === "span") {
      const cycle = [4, 6, 8, 12];
      const cur = list[idx].span || 6;
      const next = cycle[(cycle.indexOf(cur) + 1) % cycle.length];
      list[idx].span = next;
    }
    state.blueprintMeta.source = "edited";
    mountAllWidgets();
    updateAllWidgets();
    syncUndoRedoButtons();
  }

  function createWidgetInstance(widget, card, body) {
    const cfg = widget.config || {};
    const t = widget.type;

    if (t === "hero_brief") {
      const tone = cfg.tone || "info";
      const badgesHtml = (cfg.badges || [])
        .map(
          (b) =>
            `<span class="hero-badge tone-${esc(b.tone || "info")}"><span class="hero-badge-k">${esc(b.label)}:</span><span class="hero-badge-v">${esc(b.value)}</span></span>`
        )
        .join("");
      body.innerHTML = `
        <div class="hero-brief-box tone-${esc(tone)}">
          <div class="hero-headline">${esc(cfg.headline || widget.title)}</div>
          <div class="hero-summary">${esc(cfg.summary || "")}</div>
          ${badgesHtml ? `<div class="hero-badges">${badgesHtml}</div>` : ""}
        </div>
      `;
      return { widget, card, body, update() {} };
    }

    if (t === "kpi_strip") {
      const metrics = cfg.metrics || ["cpu", "memory", "gpu", "disk", "network", "sentinel"];
      const container = document.createElement("div");
      container.className = "genui-kpi-grid";
      body.appendChild(container);
      return {
        widget,
        card,
        body,
        update(snap) {
          container.innerHTML = metrics
            .map((mk) => {
              const d = extractKpiData(mk, snap);
              const coreHtml =
                d.cores && d.cores.length
                  ? `<div class="core-bars">${d.cores
                      .map((c) => `<div class="core-bar"><span style="height:${Math.max(6, Math.min(100, c))}%"></span></div>`)
                      .join("")}</div>`
                  : "";
              const meterHtml = d.meter
                ? `<div class="meter"><div class="meter-fill ${esc(d.meter.cls)}" style="width:${Math.max(0, Math.min(100, d.meter.pct))}%"></div></div>`
                : "";
              return `
                <div class="kpi-card${d.sentinelAccent ? " kpi-sentinel" : ""}">
                  <div class="kpi-head">
                    <span class="kpi-label">${esc(d.label)}</span>
                    <span class="kpi-sub">${esc(d.sub)}</span>
                  </div>
                  <div class="kpi-value">${esc(d.val)}</div>
                  <div class="kpi-foot">${esc(d.foot)}</div>
                  ${coreHtml}${meterHtml}
                </div>
              `;
            })
            .join("");
        },
      };
    }

    if (t === "gauge_cluster") {
      const gauges = cfg.gauges || ["cpu", "memory", "gpu", "vram"];
      const grid = document.createElement("div");
      grid.className = "gauge-grid";
      body.appendChild(grid);
      const R = 40;
      const ARC_LEN = Math.PI * R; // semicircle ~125.66
      return {
        widget,
        card,
        body,
        update(snap) {
          grid.innerHTML = gauges
            .map((gk) => {
              const g = extractGaugeData(gk, snap);
              const clamped = Math.max(0, Math.min(100, Number(g.pct) || 0));
              const offset = ARC_LEN * (1 - clamped / 100);
              const col = gaugeColor(clamped, gk);
              return `
                <div class="gauge-card">
                  <svg class="gauge-svg" viewBox="0 0 100 62" aria-label="${esc(g.label)} ${esc(g.text)}">
                    <path class="gauge-track" d="M 10 54 A 40 40 0 0 1 90 54" />
                    <path class="gauge-arc" d="M 10 54 A 40 40 0 0 1 90 54"
                          style="stroke:${col};stroke-dasharray:${ARC_LEN.toFixed(2)};stroke-dashoffset:${offset.toFixed(2)}" />
                    <text class="gauge-val" x="50" y="48">${esc(g.text)}</text>
                  </svg>
                  <div class="gauge-lbl">${esc(g.label)}</div>
                  <div class="gauge-sub">${esc(g.sub)}</div>
                </div>
              `;
            })
            .join("");
        },
      };
    }

    if (t === "timeline_chart") {
      const spec = resolveChartSpec(cfg);
      const cid = `genui-canvas-${widget.id}`;
      const legendHtml = spec.series
        .map((k) => {
          const m = SERIES_META[k] || { label: k, color: "#22d3ee" };
          return `<span class="leg"><i class="sw" style="background:${m.color}"></i>${esc(m.label)}</span>`;
        })
        .join("");
      body.innerHTML = `
        <div class="panel-head" style="margin-bottom:0.35rem">
          <div class="legend">${legendHtml}</div>
          <div class="chart-stats" data-role="stats">--</div>
        </div>
        <div class="canvas-wrap">
          <canvas id="${esc(cid)}"></canvas>
          <div class="chart-tooltip" data-role="tip"></div>
        </div>
      `;
      const canvas = body.querySelector("canvas");
      const tip = body.querySelector('[data-role="tip"]');
      const statsEl = body.querySelector('[data-role="stats"]');

      canvas.addEventListener("mousemove", (ev) => {
        const rect = canvas.getBoundingClientRect();
        const plotW = Math.max(10, rect.width - 54);
        const relX = ev.clientX - rect.left - 42;
        if (relX < 0 || relX > plotW || !state.history.length) {
          state.hoverIndex[cid] = null;
        } else {
          state.hoverIndex[cid] = Math.round((relX / plotW) * (state.history.length - 1));
        }
        drawCanvasChart(canvas, tip, spec.series, spec.options);
      });
      canvas.addEventListener("mouseleave", () => {
        state.hoverIndex[cid] = null;
        drawCanvasChart(canvas, tip, spec.series, spec.options);
      });

      return {
        widget,
        card,
        body,
        update() {
          drawCanvasChart(canvas, tip, spec.series, spec.options);
          const latest = state.history[state.history.length - 1];
          if (latest && statsEl) {
            const parts = spec.series.slice(0, 2).map((k) => {
              const m = SERIES_META[k];
              const v = latest[k];
              return `${m ? m.label : k}: ${v == null ? "N/A" : m && m.fmt ? m.fmt(v) : v}`;
            });
            statsEl.textContent = parts.join(" • ");
          }
        },
      };
    }

    if (t === "event_feed") {
      const fState = {
        source: cfg.source || "all",
        category: cfg.category || "all",
        severity: cfg.severity || "all",
        window: cfg.window || "all",
        search: cfg.search || "",
        limit: cfg.limit || 80,
        items: [],
      };
      const tpl = document.getElementById("event-feed-filters-tpl");
      if (tpl && tpl.content) {
        const frag = tpl.content.cloneNode(true);
        // Strip duplicate IDs so multiple event_feed widgets can coexist cleanly
        frag.querySelectorAll("[id]").forEach((el) => el.removeAttribute("id"));
        body.appendChild(frag);
      } else {
        body.innerHTML = `<div class="event-feed" data-role="list" style="height:340px"></div>`;
      }
      const selSrc = body.querySelector('[data-f="source"]');
      const selCat = body.querySelector('[data-f="category"]');
      const selSev = body.querySelector('[data-f="severity"]');
      const selWin = body.querySelector('[data-f="window"]');
      const inpSearch = body.querySelector('[data-f="search"]');
      const resetBtn = body.querySelector('[data-f="reset"]');
      const countEl = body.querySelector('[data-role="count"]');
      const listEl = body.querySelector('[data-role="list"]');
      if (selSrc) selSrc.value = fState.source;
      if (selCat) selCat.value = fState.category;
      if (selSev) selSev.value = fState.severity;
      if (selWin) selWin.value = fState.window;
      if (inpSearch) inpSearch.value = fState.search;

      function syncFilterBadges() {
        const active =
          fState.source !== "all" ||
          fState.category !== "all" ||
          fState.severity !== "all" ||
          fState.window !== "all" ||
          Boolean(fState.search.trim());
        if (resetBtn) resetBtn.classList.toggle("hidden", !active);
        if (selSrc) selSrc.classList.toggle("is-filtered", fState.source !== "all");
        if (selCat) selCat.classList.toggle("is-filtered", fState.category !== "all");
        if (selSev) selSev.classList.toggle("is-filtered", fState.severity !== "all");
        if (selWin) selWin.classList.toggle("is-filtered", fState.window !== "all");
        if (inpSearch) inpSearch.classList.toggle("is-filtered", Boolean(fState.search.trim()));
      }

      async function fetchFiltered() {
        syncFilterBadges();
        const params = new URLSearchParams();
        params.set("limit", String(fState.limit));
        if (fState.source !== "all") params.set("source", fState.source);
        if (fState.category !== "all") params.set("category", fState.category);
        if (fState.severity !== "all") params.set("severity", fState.severity);
        if (fState.window !== "all") params.set("since_sec", fState.window);
        if (fState.search.trim()) params.set("q", fState.search.trim());
        try {
          const data = await apiGet(`/api/v1/events?${params.toString()}`);
          fState.items = data.events || [];
          renderList();
        } catch (_e) {}
      }

      function renderTags(ev) {
        const tags = (ev.details && Array.isArray(ev.details.tags)) ? ev.details.tags : [];
        if (!tags.length) return "";
        const clsMap = {
          hive: "ev-tag-hive",
          escalation: "ev-tag-escalation",
          gemini: "ev-tag-gemini",
          gemma: "ev-tag-gemma",
          ollama: "ev-tag-ollama",
          edr: "ev-tag-edr",
          usb: "ev-tag-usb",
          remediation: "ev-tag-remediation",
          vault_ledger: "ev-tag-vault",
          knowledge_gap: "ev-tag-gap",
          network: "ev-tag-net",
          malware: "ev-tag-malware",
        };
        return `<span class="ev-tags">${tags
          .slice(0, 4)
          .map((tg) => `<span class="ev-tag ${clsMap[tg] || ""}">${esc(tg)}</span>`)
          .join("")}</span>`;
      }

      function renderList() {
        if (countEl) countEl.textContent = `${fState.items.length} events`;
        if (!fState.items.length) {
          listEl.innerHTML = `<div class="empty-state">No matching events for current filter.</div>`;
          return;
        }
        listEl.innerHTML = fState.items
          .map((ev) => {
            const sev = (ev.severity || "info").toLowerCase();
            return `
              <div class="event-row sev-${esc(sev)}">
                <span class="ev-time">${fmtTime(ev.ts)}</span>
                <span class="ev-sev ${esc(sev)}">${esc(sev)}</span>
                <span class="ev-src" title="${esc(ev.source)}">${esc(ev.source)}</span>
                <div class="ev-body">
                  ${renderTags(ev)}
                  <span class="ev-title">${esc(ev.title)}</span>
                  <span class="ev-msg">${esc(ev.message)}</span>
                </div>
              </div>
            `;
          })
          .join("");
      }

      selSrc?.addEventListener("change", () => {
        fState.source = selSrc.value;
        fetchFiltered();
      });
      selCat?.addEventListener("change", () => {
        fState.category = selCat.value;
        fetchFiltered();
      });
      selSev?.addEventListener("change", () => {
        fState.severity = selSev.value;
        fetchFiltered();
      });
      selWin?.addEventListener("change", () => {
        fState.window = selWin.value;
        fetchFiltered();
      });
      resetBtn?.addEventListener("click", () => {
        fState.source = "all";
        fState.category = "all";
        fState.severity = "all";
        fState.window = "all";
        fState.search = "";
        if (selSrc) selSrc.value = "all";
        if (selCat) selCat.value = "all";
        if (selSev) selSev.value = "all";
        if (selWin) selWin.value = "all";
        if (inpSearch) inpSearch.value = "";
        fetchFiltered();
      });
      let deb = null;
      inpSearch?.addEventListener("input", () => {
        fState.search = inpSearch.value;
        clearTimeout(deb);
        deb = setTimeout(fetchFiltered, 220);
      });

      fetchFiltered();
      return {
        widget,
        card,
        body,
        onEvent() {
          fetchFiltered();
        },
        update() {},
      };
    }

    if (t === "process_table") {
      const sortBy = cfg.sort_by || "cpu";
      const limit = cfg.limit || 10;
      const filterText = (cfg.filter || "").toLowerCase();
      body.innerHTML = `
        <div class="table-scroll">
          <table class="proc-table">
            <thead>
              <tr><th>PID</th><th>Command</th><th>User</th><th>CPU</th><th>MEM</th></tr>
            </thead>
            <tbody data-role="tbody"></tbody>
          </table>
        </div>
      `;
      const tbody = body.querySelector('[data-role="tbody"]');
      return {
        widget,
        card,
        body,
        update(snap) {
          let procs = [...((snap && snap.processes) || [])];
          if (filterText) {
            procs = procs.filter(
              (p) =>
                String(p.command || "").toLowerCase().includes(filterText) ||
                String(p.user || "").toLowerCase().includes(filterText)
            );
          }
          procs.sort((a, b) => (sortBy === "mem" ? (b.mem_pct || 0) - (a.mem_pct || 0) : (b.cpu_pct || 0) - (a.cpu_pct || 0)));
          procs = procs.slice(0, limit);
          if (!procs.length) {
            tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No matching processes.</td></tr>`;
            return;
          }
          tbody.innerHTML = procs
            .map(
              (p) => `
                <tr>
                  <td>${esc(p.pid)}</td>
                  <td title="${esc(p.command)}">${esc(p.command)}</td>
                  <td>${esc(p.user)}</td>
                  <td style="color:${(p.cpu_pct || 0) >= 35 ? "var(--amber)" : "var(--cyan)"}">${Number(p.cpu_pct || 0).toFixed(1)}%</td>
                  <td style="color:${(p.mem_pct || 0) >= 20 ? "var(--amber)" : "var(--emerald)"}">${Number(p.mem_pct || 0).toFixed(1)}%</td>
                </tr>
              `
            )
            .join("");
        },
      };
    }

    if (t === "service_health") {
      const flt = cfg.filter || "all";
      const showModels = cfg.show_models !== false;
      body.innerHTML = `<div class="service-list" data-role="list"></div><div class="ollama-models" data-role="models"></div>`;
      const listEl = body.querySelector('[data-role="list"]');
      const modEl = body.querySelector('[data-role="models"]');
      return {
        widget,
        card,
        body,
        update(snap) {
          let svcs = [...((snap && snap.services) || [])];
          if (flt === "security") {
            svcs = svcs.filter((s) => /sentinel|auditd|clamav|ufw|ssh|website/i.test(s.name || ""));
          } else if (flt === "ai") {
            svcs = svcs.filter((s) => /ollama|sentinel-healer/i.test(s.name || ""));
          } else if (flt === "issues") {
            svcs = svcs.filter((s) => s.active_state !== "active");
          }
          listEl.innerHTML = svcs.length
            ? svcs
                .map((s) => {
                  const st = s.active_state || "unknown";
                  const cls = st === "active" ? "svc-active" : st === "failed" ? "svc-failed" : "svc-inactive";
                  return `<div class="svc-row"><span class="svc-name">${esc(s.name)}</span><span class="svc-state ${cls}">${esc(st)}</span></div>`;
                })
                .join("")
            : `<div class="empty-state">All services nominal (no issues).</div>`;

          if (showModels && snap && snap.ollama) {
            const installed = snap.ollama.installed_models || [];
            const runningNames = new Set((snap.ollama.running_models || []).map((m) => m.name));
            modEl.innerHTML = installed
              .map(
                (m) =>
                  `<span class="model-chip">${runningNames.has(m.name) ? "● " : ""}${esc(m.name)}</span>`
              )
              .join("");
          } else {
            modEl.innerHTML = "";
          }
        },
      };
    }

    if (t === "ollama_monitor") {
      body.innerHTML = `<div class="ollama-widget-body" data-role="body"></div>`;
      const bEl = body.querySelector('[data-role="body"]');
      bEl.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-use-model]");
        if (!btn) return;
        const m = btn.dataset.useModel;
        const sel = document.getElementById("genui-model-select");
        if (sel) sel.value = m;
        toast(`Selected Ollama model: ${m}`);
      });
      return {
        widget,
        card,
        body,
        update(snap) {
          const ol = (snap && snap.ollama) || {};
          const running = ol.running_models || [];
          const installed = ol.installed_models || [];
          const runSet = new Set(running.map((m) => m.name));
          const statusRow = `
            <div class="bridge-grid">
              <div class="bridge-stat"><div class="bridge-stat-k">Engine</div><div class="bridge-stat-v" style="color:${ol.reachable ? "var(--emerald)" : "var(--rose)"}">${ol.reachable ? "ONLINE (127.0.0.1)" : "OFFLINE"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Loaded in VRAM</div><div class="bridge-stat-v">${running.length} active / ${installed.length} installed</div></div>
            </div>
          `;
          const rows = installed
            .map((m) => {
              const loaded = runSet.has(m.name);
              const gb = m.size ? `${(m.size / 1024 ** 3).toFixed(1)} GB` : "";
              return `
                <div class="ollama-model-row${loaded ? " is-loaded" : ""}">
                  <div>
                    <strong>${loaded ? "● " : ""}${esc(m.name)}</strong>
                    <div class="ollama-model-meta">${loaded ? "ACTIVE IN VRAM" : "On disk"} ${gb ? `• ${gb}` : ""}</div>
                  </div>
                  <button type="button" class="ctrl-btn ctrl-mini" data-use-model="${esc(m.name)}">Use for GenUI</button>
                </div>
              `;
            })
            .join("");
          bEl.innerHTML = statusRow + (rows || `<div class="empty-state">No local Ollama models detected.</div>`);
        },
      };
    }

    if (t === "knowledge_loop") {
      let showOpt = cfg.show_optional !== false;
      body.innerHTML = `<div class="kl-body" data-role="kl"></div>`;
      const klEl = body.querySelector('[data-role="kl"]');
      klEl.addEventListener("click", (ev) => {
        if (ev.target.closest("[data-toggle-opt]")) {
          showOpt = !showOpt;
          if (state.latest) renderKl(state.latest);
        }
      });
      function renderKl(snap) {
        const kl = (snap && snap.knowledge_loop) || {};
        const req = kl.required || {};
        const opt = kl.optional || {};
        const recent = (opt.recent_gaps || [])
          .map((g) => {
            const nodeTag = g.source_node ? `[${esc(g.source_node)}] ` : "";
            const modelTag = g.active_model ? ` (${esc(g.active_model)})` : "";
            const titleParts = [];
            if (g.anomaly_code) titleParts.push(g.anomaly_code);
            if (g.source_node) titleParts.push(`node=${g.source_node}`);
            if (g.active_model) titleParts.push(`model=${g.active_model}`);
            if (Array.isArray(g.skill_refs) && g.skill_refs.length) titleParts.push(`skills=${g.skill_refs.join(",")}`);
            if (g.hardware_tier != null) titleParts.push(`tier=${g.hardware_tier}`);
            const titleAttr = titleParts.length ? ` title="${esc(titleParts.join(" | "))}"` : "";
            return `<span class="kl-gap-chip"${titleAttr}>${nodeTag}${esc(g.topic || g.skill || "gap")}${modelTag}</span>`;
          })
          .join("");
        const fmq = opt.fleet_model_quality && typeof opt.fleet_model_quality === "object" ? opt.fleet_model_quality : null;
        const fleetAgreeVal =
          fmq && fmq.fleet_agreement_rate != null && Number.isFinite(Number(fmq.fleet_agreement_rate))
            ? `${Math.round(Number(fmq.fleet_agreement_rate) * 100)}%`
            : "N/A";
        klEl.innerHTML = `
          <div class="kl-section-label">
            <span>Required Knowledgebank Metrics <span class="kl-tag kl-tag-req">${esc(kl.status || "UNKNOWN")}</span></span>
            <button type="button" class="ctrl-btn kl-toggle-btn" data-toggle-opt="1">Optional: ${showOpt ? "ON" : "OFF"}</button>
          </div>
          <div class="kl-grid">
            <div class="bridge-stat"><div class="bridge-stat-k">KB Version</div><div class="bridge-stat-v">${esc(req.kb_version || (req.kb_available ? "Installed" : "Not Detected"))}</div></div>
            <div class="bridge-stat"><div class="bridge-stat-k">Skills / Drills</div><div class="bridge-stat-v">${req.skill_count ?? 0} / ${req.drill_count ?? 0}</div></div>
            <div class="bridge-stat"><div class="bridge-stat-k">Unresolved Gaps</div><div class="bridge-stat-v">${req.user_unresolved_gaps ?? 0} (Resolved: ${req.user_resolved_gaps ?? 0})</div></div>
            <div class="bridge-stat"><div class="bridge-stat-k">Gemma Profiles</div><div class="bridge-stat-v">${esc((req.gemma_profiles || []).join(", ") || "None")}</div></div>
          </div>
          ${
            showOpt
              ? `
            <div class="kl-section-label"><span>Optional Daemon &amp; Escalation Metrics <span class="kl-tag kl-tag-opt">BRIDGE</span></span></div>
            <div class="kl-grid">
              <div class="bridge-stat"><div class="bridge-stat-k">Daemon Gaps</div><div class="bridge-stat-v">${opt.daemon_unresolved_gaps ?? "N/A"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Escalation</div><div class="bridge-stat-v">${req.escalation_triggered ? "TRIGGERED" : "Standby"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Agent Handoff</div><div class="bridge-stat-v">${opt.agent_handoff_ready ? "READY" : "Idle"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Cloud Proposals</div><div class="bridge-stat-v">${opt.cloud_proposal_ready ? `${opt.cloud_proposal_valid_count} valid` : "None"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Fleet Gaps</div><div class="bridge-stat-v">${esc(opt.fleet_gaps_count ?? "N/A")}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Fleet Agreement</div><div class="bridge-stat-v">${esc(fleetAgreeVal)}</div></div>
            </div>
            ${recent ? `<div class="kl-recent"><span>Recent topics:</span>${recent}</div>` : ""}
          `
              : ""
          }
        `;
      }
      return { widget, card, body, update: renderKl };
    }

    if (t === "bridge_panel") {
      body.innerHTML = `<div class="bridge-body" data-role="bridge"></div>`;
      const bEl = body.querySelector('[data-role="bridge"]');
      bEl.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-launch-action]");
        if (btn) triggerActionById(btn.dataset.launchAction);
      });
      return {
        widget,
        card,
        body,
        update(snap) {
          const b = (snap && snap.bridge) || {};
          if (!b.connected) {
            bEl.innerHTML = `
              <div class="bridge-note">
                Deep root-protected vault/ledger bridge is not connected yet. Capture a one-shot deep snapshot anytime without modifying <code>sentinel-stack</code>.
                <div class="bridge-btn-row">
                  <button type="button" class="ctrl-btn btn-primary" data-launch-action="deep-snapshot">Capture Deep Snapshot</button>
                </div>
              </div>
            `;
            return;
          }
          const st = b.status || {};
          bEl.innerHTML = `
            <div class="bridge-grid">
              <div class="bridge-stat"><div class="bridge-stat-k">Bridge Status</div><div class="bridge-stat-v" style="color:var(--emerald)">CONNECTED</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Pending AI Advice</div><div class="bridge-stat-v">${st.pending_advice_count ?? "--"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Vault Entries</div><div class="bridge-stat-v">${st.vault_entries ?? "--"}</div></div>
              <div class="bridge-stat"><div class="bridge-stat-k">Forensic Ledger</div><div class="bridge-stat-v">${st.ledger_entries ?? "--"} rows</div></div>
            </div>
          `;
        },
      };
    }

    if (t === "command_deck") {
      const cats = new Set((cfg.categories || []).map((c) => c.toLowerCase()));
      const aids = new Set(cfg.action_ids || []);
      body.innerHTML = `<div class="action-deck" data-role="deck"></div>`;
      const dEl = body.querySelector('[data-role="deck"]');
      dEl.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-action-id]");
        if (btn) triggerActionById(btn.dataset.actionId);
      });

      function renderDeck() {
        let acts = state.actions || [];
        if (aids.size) {
          acts = acts.filter((a) => aids.has(a.id));
        } else if (cats.size) {
          acts = acts.filter((a) => cats.has(String(a.category || "").toLowerCase()));
        }
        if (!acts.length) acts = state.actions.slice(0, 6);

        const grouped = new Map();
        acts.forEach((a) => {
          const k = a.category || "Operations";
          if (!grouped.has(k)) grouped.set(k, []);
          grouped.get(k).push(a);
        });

        dEl.innerHTML = Array.from(grouped.entries())
          .map(
            ([cat, items]) => `
              <div>
                <h3 class="action-cat-title">${esc(cat)}</h3>
                <div class="action-grid">
                  ${items
                    .map(
                      (a) => `
                    <button type="button" class="action-btn${a.confirm ? " needs-confirm" : ""}" data-action-id="${esc(a.id)}">
                      <div class="action-btn-top">
                        <span class="action-badge">${esc(a.badge || "RUN")}</span>
                        ${a.requires_root ? `<span class="action-root">pkexec</span>` : ""}
                      </div>
                      <span class="action-label">${esc(a.label)}</span>
                      <span class="action-desc">${esc(a.description)}</span>
                    </button>
                  `
                    )
                    .join("")}
                </div>
              </div>
            `
          )
          .join("");
      }
      renderDeck();
      return { widget, card, body, update: renderDeck };
    }

    if (t === "control_strip") {
      const controls = cfg.controls || ["game_mode", "cooldown", "window", "export"];
      body.innerHTML = `<div class="control-strip-row" data-role="ctrls"></div>`;
      const row = body.querySelector('[data-role="ctrls"]');
      row.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-ctrl]");
        if (!btn) return;
        const c = btn.dataset.ctrl;
        if (c === "game_mode") openMonitorModal();
        else if (c === "cooldown") openCooldownModal();
        else if (c === "export") exportSnapshotJson();
        else if (c === "pause_feed") toggleFeedPause();
        else if (c.startsWith("win:")) setTimeWindow(Number(c.slice(4)));
      });
      return {
        widget,
        card,
        body,
        update() {
          const m = state.monitoring || {};
          const cd = state.aiCooldown || {};
          const parts = [];
          if (controls.includes("game_mode")) {
            const label = m.paused ? "Resume FritShield (Paused)" : "Pause FritShield (Game Mode)";
            parts.push(`<button type="button" class="ctrl-btn ctrl-monitor ${m.paused ? "is-paused" : "is-active"}" data-ctrl="game_mode">${esc(label)}</button>`);
          }
          if (controls.includes("cooldown")) {
            const cdTxt = !cd.known ? "AI Cooldown: --" : cd.enabled ? `AI Cooldown: ON (${fmtDuration(cd.seconds)})` : "AI Cooldown: OFF";
            parts.push(`<button type="button" class="ctrl-btn ctrl-cooldown ${cd.known ? (cd.enabled ? "is-on" : "is-off") : ""}" data-ctrl="cooldown">${esc(cdTxt)}</button>`);
          }
          if (controls.includes("window")) {
            parts.push(`
              <div class="window-group">
                ${[
                  [300, "5m"],
                  [900, "15m"],
                  [3600, "1h"],
                  [21600, "6h"],
                ]
                  .map(
                    ([w, lbl]) =>
                      `<button type="button" class="seg-btn${state.windowSec === w ? " active" : ""}" data-ctrl="win:${w}">${lbl}</button>`
                  )
                  .join("")}
              </div>
            `);
          }
          if (controls.includes("pause_feed")) {
            parts.push(`<button type="button" class="ctrl-btn${state.paused ? " paused" : ""}" data-ctrl="pause_feed">${state.paused ? "Resume Feed" : "Pause Feed"}</button>`);
          }
          if (controls.includes("export")) {
            parts.push(`<button type="button" class="ctrl-btn" data-ctrl="export">Export Snapshot JSON</button>`);
          }
          row.innerHTML = parts.join("");
        },
      };
    }

    if (t === "insight_cards") {
      const cards = cfg.cards || [];
      body.innerHTML = `
        <div class="insight-grid">
          ${cards
            .map(
              (c) => `
            <div class="insight-card tone-${esc(c.tone || "info")}">
              <div class="insight-title">${esc(c.title)}</div>
              <div class="insight-val">${esc(c.value)}</div>
              <div class="insight-detail">${esc(c.detail)}</div>
            </div>
          `
            )
            .join("")}
        </div>
      `;
      return { widget, card, body, update() {} };
    }

    if (t === "diagnostic_checklist") {
      const items = (cfg.items || []).map((it) => ({ ...it }));
      const list = document.createElement("div");
      list.className = "checklist-list";
      body.appendChild(list);

      function renderChecklist() {
        list.innerHTML = items
          .map(
            (it, idx) => `
          <div class="checklist-item${it.checked ? " is-checked" : ""}">
            <label class="checklist-left">
              <input type="checkbox" data-chk="${idx}" ${it.checked ? "checked" : ""}>
              <div>
                <div class="checklist-label">${esc(it.label)}</div>
                ${it.detail ? `<div class="checklist-detail">${esc(it.detail)}</div>` : ""}
              </div>
            </label>
            <div class="checklist-actions">
              ${it.action_id ? `<button type="button" class="ctrl-btn ctrl-mini" data-run-act="${esc(it.action_id)}">Run</button>` : ""}
              ${it.prompt ? `<button type="button" class="ctrl-btn ctrl-mini ctrl-violet" data-run-prompt="${esc(it.prompt)}">Ask AI</button>` : ""}
            </div>
          </div>
        `
          )
          .join("");
      }

      list.addEventListener("change", (ev) => {
        const chk = ev.target.closest("[data-chk]");
        if (!chk) return;
        items[Number(chk.dataset.chk)].checked = chk.checked;
        renderChecklist();
      });
      list.addEventListener("click", (ev) => {
        const actBtn = ev.target.closest("[data-run-act]");
        if (actBtn) triggerActionById(actBtn.dataset.runAct);
        const pBtn = ev.target.closest("[data-run-prompt]");
        if (pBtn) {
          setMode("refine");
          document.getElementById("genui-prompt").value = pBtn.dataset.runPrompt;
          triggerGenerate(false);
        }
      });

      renderChecklist();
      return { widget, card, body, update() {} };
    }

    body.innerHTML = `<div class="empty-state">Unsupported widget type: ${esc(t)}</div>`;
    return { widget, card, body, update() {} };
  }

  function updateAllWidgets() {
    for (const inst of state.widgetInstances.values()) {
      try {
        inst.update(state.latest);
      } catch (_e) {}
    }
  }

  // ---------- Global Telemetry, Topbar & Modals ----------
  function renderTopbarTelemetry(snap) {
    if (!snap) return;
    const host = snap.host || {};
    const metaEl = document.getElementById("host-meta");
    if (metaEl) {
      metaEl.textContent = `${host.hostname || "localhost"} • ${host.os || "Linux"} • Kernel ${host.kernel || "--"} • Uptime ${fmtUptime(host.uptime_sec)}`;
    }
    if (snap.ai_cooldown) {
      state.aiCooldown = snap.ai_cooldown;
      const cdBtn = document.getElementById("cooldown-btn");
      if (cdBtn) {
        cdBtn.classList.remove("is-on", "is-off");
        if (!snap.ai_cooldown.known) {
          cdBtn.textContent = "AI Cooldown: --";
        } else if (snap.ai_cooldown.enabled) {
          cdBtn.classList.add("is-on");
          cdBtn.textContent = `AI Cooldown: ON (${fmtDuration(snap.ai_cooldown.seconds)})`;
        } else {
          cdBtn.classList.add("is-off");
          cdBtn.textContent = "AI Cooldown: OFF";
        }
      }
    }
    if (snap.monitoring) {
      state.monitoring = snap.monitoring;
      const mBtn = document.getElementById("monitor-toggle-btn");
      const banner = document.getElementById("paused-banner");
      if (mBtn) {
        mBtn.classList.remove("is-active", "is-partial", "is-paused");
        if (snap.monitoring.paused) {
          mBtn.classList.add("is-paused");
          mBtn.textContent = "Resume FritShield";
        } else if (snap.monitoring.status === "partial") {
          mBtn.classList.add("is-partial");
          mBtn.textContent = "FritShield Partial";
        } else {
          mBtn.classList.add("is-active");
          mBtn.textContent = "Pause FritShield";
        }
      }
      if (banner) {
        banner.classList.toggle("hidden", !snap.monitoring.paused);
      }
    }
  }

  async function loadHistory(windowSec) {
    try {
      const data = await apiGet(`/api/v1/telemetry/history?window=${windowSec}&max_points=360`);
      state.history = data.points || [];
      updateAllWidgets();
    } catch (_e) {}
  }

  function setTimeWindow(winSec) {
    state.windowSec = winSec;
    document.querySelectorAll(".topbar-controls .window-group .seg-btn").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.window) === winSec);
    });
    loadHistory(winSec);
  }

  function toggleFeedPause() {
    state.paused = !state.paused;
    const btn = document.getElementById("pause-btn");
    if (btn) {
      btn.classList.toggle("paused", state.paused);
      btn.textContent = state.paused ? "Resume Feed" : "Pause Feed";
    }
    updateAllWidgets();
  }

  function exportSnapshotJson() {
    const payload = {
      exported_at: new Date().toISOString(),
      blueprint: state.blueprint,
      blueprint_meta: state.blueprintMeta,
      telemetry: state.latest,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `fritshield-genui-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast("Exported HUD blueprint + live telemetry JSON.");
  }

  // ---------- Ollama GenUI Interactions ----------
  function setMode(mode) {
    state.mode = mode === "refine" ? "refine" : "new";
    document.getElementById("mode-new-btn")?.classList.toggle("active", state.mode === "new");
    document.getElementById("mode-refine-btn")?.classList.toggle("active", state.mode === "refine");
  }

  function renderPresetChips() {
    const wrap = document.getElementById("genui-presets");
    if (!wrap) return;
    wrap.innerHTML = state.presets
      .map(
        (p) =>
          `<button type="button" class="genui-chip${state.activePresetId === p.preset_id ? " active" : ""}" data-preset="${esc(p.preset_id)}" title="${esc(p.description)}">${esc(p.label)}</button>`
      )
      .join("");
  }

  function renderWorkspacesSelect() {
    const sel = document.getElementById("genui-workspaces-select");
    const delBtn = document.getElementById("genui-delete-ws-btn");
    if (!sel) return;
    const prevVal = sel.value;
    sel.innerHTML =
      `<option value="">Saved Views (${state.workspaces.length})</option>` +
      state.workspaces.map((w) => `<option value="${esc(w.id)}">${esc(w.name)}</option>`).join("");
    if (state.workspaces.some((w) => w.id === prevVal)) {
      sel.value = prevVal;
    }
    if (delBtn) delBtn.classList.toggle("hidden", !sel.value);
  }

  async function refreshOllamaModels() {
    try {
      const info = await apiGet("/api/v1/genui/models");
      state.ollamaInfo = info;
      const badge = document.getElementById("ollama-genui-badge");
      if (badge) {
        badge.innerHTML = info.reachable
          ? `<span class="dot"></span>OLLAMA READY (${(info.installed || []).length})`
          : `<span class="dot"></span>OLLAMA OFFLINE`;
        badge.className = `pill ${info.reachable ? "pill-genui" : "pill-warn"}`;
      }
      const sel = document.getElementById("genui-model-select");
      if (sel && info.installed && info.installed.length) {
        const cur = sel.value;
        const runSet = new Set((info.running || []).map((m) => m.name));
        sel.innerHTML = info.installed
          .map((m) => {
            const tag = runSet.has(m.name) ? " ●" : "";
            const sz = m.parameter_size ? ` (${m.parameter_size})` : "";
            return `<option value="${esc(m.name)}">${esc(m.name)}${esc(sz)}${tag}</option>`;
          })
          .join("");
        if (info.installed.some((m) => m.name === cur)) {
          sel.value = cur;
        } else if (info.default_model) {
          sel.value = info.default_model;
        }
      }
    } catch (_e) {}
  }

  async function triggerGenerate(autoCompose = false) {
    if (state.generating) return;
    const promptInput = document.getElementById("genui-prompt");
    const prompt = (promptInput ? promptInput.value : "").trim();
    if (!autoCompose && !prompt) {
      toast("Describe the HUD you want Ollama to build, or click Auto-Compose.", true);
      promptInput?.focus();
      return;
    }
    const model = document.getElementById("genui-model-select")?.value || state.ollamaInfo.default_model;
    const think = Boolean(document.getElementById("genui-think-input")?.checked);

    state.generating = true;
    const genBtn = document.getElementById("genui-generate-btn");
    const autoBtn = document.getElementById("genui-auto-btn");
    const loadBar = document.getElementById("genui-loading-bar");
    const loadTxt = document.getElementById("genui-loading-text");
    if (genBtn) genBtn.disabled = true;
    if (autoBtn) autoBtn.disabled = true;
    if (loadBar) loadBar.classList.remove("hidden");

    const started = performance.now();
    const verb = autoCompose ? "analyzing live telemetry & auto-composing" : state.mode === "refine" ? "refining your HUD" : "composing a live HUD";
    clearInterval(state.genTimer);
    state.genTimer = setInterval(() => {
      const sec = ((performance.now() - started) / 1000).toFixed(1);
      if (loadTxt) loadTxt.textContent = `Local Ollama (${model}${think ? " + Deep Think" : ""}) is ${verb}... ${sec}s`;
    }, 100);

    try {
      const res = await apiPost("/api/v1/genui/generate", {
        prompt,
        model,
        mode: autoCompose ? "new" : state.mode,
        think,
        auto_compose: autoCompose,
        current_blueprint: state.mode === "refine" && !autoCompose ? state.blueprint : null,
      });
      state.activePresetId = "";
      applyBlueprint(res.blueprint, {
        source: "ollama",
        model: res.meta?.model || model,
        elapsed_ms: res.meta?.elapsed_ms || Math.round(performance.now() - started),
        prompt: res.meta?.prompt || prompt,
        thinking_preview: res.meta?.thinking_preview || "",
      });
      toast(
        res.fallback_used
          ? `Ollama output was truncated or malformed; applied safe fallback HUD preset (${((res.meta?.elapsed_ms || 0) / 1000).toFixed(1)}s).`
          : `HUD composed by ${res.meta?.model || model} in ${((res.meta?.elapsed_ms || 0) / 1000).toFixed(1)}s`,
        Boolean(res.fallback_used)
      );
      // After generating a layout, default to Refine so conversational iteration is effortless!
      setMode("refine");
    } catch (err) {
      toast(`Ollama GenUI failed: ${err.message}`, true);
    } finally {
      state.generating = false;
      clearInterval(state.genTimer);
      if (genBtn) genBtn.disabled = false;
      if (autoBtn) autoBtn.disabled = false;
      if (loadBar) loadBar.classList.add("hidden");
    }
  }

  // ---------- Blueprint Inspector Modal ----------
  function openInspectorModal() {
    const modal = document.getElementById("inspector-modal");
    const ta = document.getElementById("inspector-json");
    const thinkBox = document.getElementById("inspector-thinking-box");
    const thinkTxt = document.getElementById("inspector-thinking-text");
    if (ta) ta.value = JSON.stringify(state.blueprint || {}, null, 2);
    if (thinkBox && thinkTxt) {
      if (state.blueprintMeta.thinking_preview) {
        thinkTxt.textContent = state.blueprintMeta.thinking_preview;
        thinkBox.classList.remove("hidden");
      } else {
        thinkBox.classList.add("hidden");
      }
    }
    modal?.classList.remove("hidden");
  }

  async function applyInspectorJson() {
    const ta = document.getElementById("inspector-json");
    let parsed;
    try {
      parsed = JSON.parse(ta.value);
    } catch (err) {
      toast(`Invalid JSON: ${err.message}`, true);
      return;
    }
    try {
      const res = await apiPost("/api/v1/genui/validate", { blueprint: parsed });
      state.activePresetId = "";
      applyBlueprint(res.blueprint, { source: "edited" });
      document.getElementById("inspector-modal")?.classList.add("hidden");
      toast("Applied validated Blueprint JSON.");
    } catch (err) {
      toast(`Validation error: ${err.message}`, true);
    }
  }

  // ---------- Command Deck Launching ----------
  function triggerActionById(actionId) {
    const act = state.actions.find((a) => a.id === actionId);
    if (!act) {
      toast(`Action '${actionId}' not found.`, true);
      return;
    }
    if (act.confirm) {
      state.pendingAction = act;
      document.getElementById("modal-title").textContent = `Confirm: ${act.label}`;
      document.getElementById("modal-desc").textContent = act.description;
      document.getElementById("modal-cmd").textContent = act.command;
      document.getElementById("confirm-modal").classList.remove("hidden");
    } else {
      executeAction(act);
    }
  }

  async function executeAction(act, confirmed = false) {
    try {
      const payload = confirmed ? { confirmed: true } : {};
      const res = await apiPost(`/api/v1/actions/${encodeURIComponent(act.id)}/launch`, payload);
      toast(`Launched ${act.label} in ${res.terminal || "terminal"}.`);
    } catch (err) {
      toast(`Launch failed: ${err.message}`, true);
    }
  }

  // ---------- Cooldown & Game Mode Modals ----------
  function computeCooldownSeconds() {
    const val = Math.max(0, Math.round(Number(document.getElementById("cooldown-duration-val")?.value) || 0));
    const unit = document.getElementById("cooldown-duration-unit")?.value || "hours";
    const mult = unit === "hours" ? 3600 : unit === "minutes" ? 60 : 1;
    return Math.min(604800, val * mult);
  }

  async function refreshCooldownPreview() {
    const enabled = Boolean(document.getElementById("cooldown-enabled-input")?.checked);
    const secs = computeCooldownSeconds();
    const calc = document.getElementById("cooldown-calc-label");
    if (calc) calc.textContent = `= ${secs.toLocaleString()}s (${fmtDuration(secs)})`;
    document.getElementById("cooldown-time-box")?.classList.toggle("dimmed", !enabled);
    try {
      const res = await apiPost("/api/v1/ai-advisor/cooldown", { enabled, seconds: secs, dry_run: true });
      document.getElementById("cooldown-cmd-preview").textContent = res.command || "";
    } catch (err) {
      document.getElementById("cooldown-cmd-preview").textContent = `Error: ${err.message}`;
    }
  }

  function openCooldownModal() {
    const cd = state.aiCooldown || {};
    const pill = document.getElementById("cooldown-live-pill");
    if (pill) {
      pill.textContent = cd.known ? (cd.enabled ? `LIVE: ON (${fmtDuration(cd.seconds)})` : "LIVE: OFF") : "LIVE: UNKNOWN";
    }
    const chk = document.getElementById("cooldown-enabled-input");
    if (chk) chk.checked = Boolean(cd.enabled);
    const secs = cd.seconds != null ? cd.seconds : 21600;
    const valEl = document.getElementById("cooldown-duration-val");
    const unitEl = document.getElementById("cooldown-duration-unit");
    if (secs % 3600 === 0 && secs > 0) {
      valEl.value = String(secs / 3600);
      unitEl.value = "hours";
    } else if (secs % 60 === 0 && secs > 0) {
      valEl.value = String(secs / 60);
      unitEl.value = "minutes";
    } else {
      valEl.value = String(secs);
      unitEl.value = "seconds";
    }
    document.getElementById("cooldown-modal").classList.remove("hidden");
    refreshCooldownPreview();
  }

  async function refreshMonitorPreview() {
    const mode = state.monitorModalMode;
    const payload = {
      healer: Boolean(document.getElementById("monitor-opt-healer")?.checked),
      client_ai: Boolean(document.getElementById("monitor-opt-client_ai")?.checked),
      updater: Boolean(document.getElementById("monitor-opt-updater")?.checked),
      website: Boolean(document.getElementById("monitor-opt-website")?.checked),
      ollama: Boolean(document.getElementById("monitor-opt-ollama")?.checked),
      clamav: Boolean(document.getElementById("monitor-opt-clamav")?.checked),
      dry_run: true,
    };
    try {
      const res = await apiPost(`/api/v1/monitoring/${mode}`, payload);
      document.getElementById("monitor-cmd-preview").textContent = res.command || "";
    } catch (err) {
      document.getElementById("monitor-cmd-preview").textContent = err.message;
    }
  }

  function openMonitorModal(forceMode) {
    const m = state.monitoring || {};
    state.monitorModalMode = forceMode || (m.paused ? "resume" : "pause");
    document.getElementById("monitor-tab-pause").classList.toggle("active", state.monitorModalMode === "pause");
    document.getElementById("monitor-tab-resume").classList.toggle("active", state.monitorModalMode === "resume");
    const applyBtn = document.getElementById("monitor-apply-btn");
    applyBtn.textContent = state.monitorModalMode === "pause" ? "Pause Sentinel →" : "Resume Protection →";
    applyBtn.className = `ctrl-btn ${state.monitorModalMode === "pause" ? "btn-pause-action" : "btn-resume"}`;

    const units = m.units || {};
    const hasUnitMap = Object.keys(units).length > 0;
    ["healer", "client_ai", "updater", "website", "ollama", "clamav"].forEach((k) => {
      const badge = document.getElementById(`unit-badge-${k}`);
      const cb = document.getElementById(`monitor-opt-${k}`);
      const row = cb ? cb.closest(".toggle-row") : null;
      const u = units[k];
      const installed = u ? u.installed !== false : !hasUnitMap;
      if (cb) {
        cb.disabled = !installed;
        if (!installed) {
          cb.checked = false;
        }
      }
      if (row) {
        row.classList.toggle("disabled", !installed);
        row.style.opacity = installed ? "" : "0.45";
        row.style.pointerEvents = installed ? "" : "none";
      }
      if (badge && u) {
        badge.textContent = installed ? (u.active_state || "--") : "not installed";
        badge.className = `unit-state-tag ${installed && u.active ? "active" : "stopped"}`;
      }
    });
    document.getElementById("monitor-modal").classList.remove("hidden");
    refreshMonitorPreview();
  }

  // ---------- SSE Live Stream ----------
  function connectSSE() {
    if (state.sse) state.sse.close();
    const badge = document.getElementById("stream-badge");
    const es = new EventSource("/api/v1/stream");
    state.sse = es;

    es.onopen = () => {
      if (badge) {
        badge.className = "pill pill-live";
        badge.innerHTML = `<span class="dot"></span>LIVE`;
      }
    };

    es.addEventListener("telemetry", (ev) => {
      if (state.paused) return;
      try {
        const snap = JSON.parse(ev.data);
        state.latest = snap;
        const gpu = snap.gpu || {};
        const pulse = snap.pulse || {};
        state.history.push({
          ts: snap.ts,
          cpu_pct: snap.cpu?.percent,
          load_1m: snap.cpu?.load_1m,
          mem_pct: snap.memory?.percent,
          swap_pct: snap.memory?.swap_percent,
          disk_pct: snap.disk?.percent,
          disk_read_kbs: snap.disk?.read_kbs,
          disk_write_kbs: snap.disk?.write_kbs,
          net_rx_kbs: snap.network?.rx_kbs,
          net_tx_kbs: snap.network?.tx_kbs,
          gpu_pct: gpu.utilization_pct,
          gpu_mem_pct: gpu.memory_pct,
          gpu_temp_c: gpu.temp_c,
          cpu_temp_c: snap.cpu?.temp_c,
          anomalies_seen: pulse.anomalies_seen || 0,
          edr_events: pulse.edr_events || 0,
          scans_seen: pulse.scans_seen || 0,
        });
        const cutoff = snap.ts - state.windowSec;
        while (state.history.length > 420 || (state.history.length > 2 && state.history[0].ts < cutoff)) {
          state.history.shift();
        }
        renderTopbarTelemetry(snap);
        updateAllWidgets();
      } catch (_e) {}
    });

    es.addEventListener("event", () => {
      if (state.paused) return;
      for (const inst of state.widgetInstances.values()) {
        if (typeof inst.onEvent === "function") inst.onEvent();
      }
    });

    es.onerror = () => {
      if (badge) {
        badge.className = "pill pill-warn";
        badge.innerHTML = `<span class="dot"></span>RECONNECTING`;
      }
    };
  }

  // ---------- Wire All Static Controls ----------
  function wireControls() {
    document.querySelectorAll(".topbar-controls .window-group .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => setTimeWindow(Number(btn.dataset.window)));
    });
    document.getElementById("pause-btn")?.addEventListener("click", toggleFeedPause);
    document.getElementById("export-btn")?.addEventListener("click", exportSnapshotJson);
    document.getElementById("inspector-btn")?.addEventListener("click", openInspectorModal);
    document.getElementById("cooldown-btn")?.addEventListener("click", openCooldownModal);
    document.getElementById("monitor-toggle-btn")?.addEventListener("click", () => openMonitorModal());
    document.getElementById("banner-resume-btn")?.addEventListener("click", () => openMonitorModal("resume"));

    // GenUI Studio
    document.getElementById("genui-generate-btn")?.addEventListener("click", () => triggerGenerate(false));
    document.getElementById("genui-auto-btn")?.addEventListener("click", () => triggerGenerate(true));
    document.getElementById("genui-prompt")?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        triggerGenerate(false);
      }
    });
    document.getElementById("mode-new-btn")?.addEventListener("click", () => setMode("new"));
    document.getElementById("mode-refine-btn")?.addEventListener("click", () => setMode("refine"));

    // Keyboard shortcut `/` to focus prompt
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
        ev.preventDefault();
        document.getElementById("genui-prompt")?.focus();
      }
      if (ev.key === "Escape") {
        document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
      }
    });

    // Presets click
    document.getElementById("genui-presets")?.addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-preset]");
      if (!btn) return;
      const p = state.presets.find((x) => x.preset_id === btn.dataset.preset);
      if (p) {
        state.activePresetId = p.preset_id;
        applyBlueprint(p.blueprint, { source: "preset" });
        setMode("refine");
      }
    });

    // Undo / Redo
    document.getElementById("genui-undo-btn")?.addEventListener("click", () => {
      if (!state.undoStack.length) return;
      state.redoStack.push({ blueprint: cloneBp(state.blueprint), meta: { ...state.blueprintMeta } });
      const prev = state.undoStack.pop();
      applyBlueprint(prev.blueprint, prev.meta, false);
    });
    document.getElementById("genui-redo-btn")?.addEventListener("click", () => {
      if (!state.redoStack.length) return;
      state.undoStack.push({ blueprint: cloneBp(state.blueprint), meta: { ...state.blueprintMeta } });
      const next = state.redoStack.pop();
      applyBlueprint(next.blueprint, next.meta, false);
    });

    // Workspaces save / load / delete
    document.getElementById("genui-save-btn")?.addEventListener("click", () => {
      const inp = document.getElementById("save-ws-name");
      if (inp) inp.value = state.blueprint?.title || "Custom HUD";
      document.getElementById("save-ws-modal")?.classList.remove("hidden");
      inp?.focus();
    });
    document.getElementById("save-ws-close")?.addEventListener("click", () => document.getElementById("save-ws-modal").classList.add("hidden"));
    document.getElementById("save-ws-cancel")?.addEventListener("click", () => document.getElementById("save-ws-modal").classList.add("hidden"));
    document.getElementById("save-ws-confirm")?.addEventListener("click", async () => {
      const name = document.getElementById("save-ws-name")?.value.trim();
      if (!name) return;
      try {
        const res = await apiPost("/api/v1/genui/workspaces", {
          name,
          blueprint: state.blueprint,
          prompt: state.blueprintMeta.prompt,
          model: state.blueprintMeta.model,
        });
        state.workspaces.unshift(res.workspace);
        renderWorkspacesSelect();
        document.getElementById("save-ws-modal").classList.add("hidden");
        toast(`Saved workspace "${name}".`);
      } catch (err) {
        toast(`Save failed: ${err.message}`, true);
      }
    });

    document.getElementById("genui-workspaces-select")?.addEventListener("change", (ev) => {
      const wid = ev.target.value;
      document.getElementById("genui-delete-ws-btn")?.classList.toggle("hidden", !wid);
      const ws = state.workspaces.find((w) => w.id === wid);
      if (ws && ws.blueprint) {
        state.activePresetId = "";
        applyBlueprint(ws.blueprint, { source: "workspace", model: ws.model, prompt: ws.prompt });
        toast(`Loaded workspace "${ws.name}".`);
      }
    });

    document.getElementById("genui-delete-ws-btn")?.addEventListener("click", async () => {
      const sel = document.getElementById("genui-workspaces-select");
      const wid = sel?.value;
      if (!wid) return;
      try {
        await apiPost(`/api/v1/genui/workspaces/${encodeURIComponent(wid)}/delete`, {});
        state.workspaces = state.workspaces.filter((w) => w.id !== wid);
        sel.value = "";
        renderWorkspacesSelect();
        toast("Deleted saved workspace.");
      } catch (err) {
        toast(`Delete failed: ${err.message}`, true);
      }
    });

    // Inspector modal
    document.getElementById("inspector-close")?.addEventListener("click", () => document.getElementById("inspector-modal").classList.add("hidden"));
    document.getElementById("inspector-cancel-btn")?.addEventListener("click", () => document.getElementById("inspector-modal").classList.add("hidden"));
    document.getElementById("inspector-apply-btn")?.addEventListener("click", applyInspectorJson);
    document.getElementById("inspector-copy-btn")?.addEventListener("click", async () => {
      const ta = document.getElementById("inspector-json");
      try {
        await navigator.clipboard.writeText(ta.value);
        toast("Blueprint JSON copied to clipboard.");
      } catch (_e) {
        ta.select();
        toast("Selected JSON — press Ctrl+C to copy.");
      }
    });

    // Confirm action modal
    document.getElementById("modal-close")?.addEventListener("click", () => {
      state.pendingAction = null;
      document.getElementById("confirm-modal").classList.add("hidden");
    });
    document.getElementById("modal-cancel")?.addEventListener("click", () => {
      state.pendingAction = null;
      document.getElementById("confirm-modal").classList.add("hidden");
    });
    document.getElementById("modal-confirm")?.addEventListener("click", () => {
      const act = state.pendingAction;
      state.pendingAction = null;
      document.getElementById("confirm-modal").classList.add("hidden");
      if (act) executeAction(act, true);
    });

    // Cooldown modal
    document.getElementById("cooldown-modal-close")?.addEventListener("click", () => document.getElementById("cooldown-modal").classList.add("hidden"));
    document.getElementById("cooldown-cancel-btn")?.addEventListener("click", () => document.getElementById("cooldown-modal").classList.add("hidden"));
    document.getElementById("cooldown-enabled-input")?.addEventListener("change", refreshCooldownPreview);
    document.getElementById("cooldown-duration-val")?.addEventListener("input", refreshCooldownPreview);
    document.getElementById("cooldown-duration-unit")?.addEventListener("change", refreshCooldownPreview);
    document.querySelectorAll(".cooldown-presets .preset-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const s = Number(chip.dataset.seconds);
        const valEl = document.getElementById("cooldown-duration-val");
        const unitEl = document.getElementById("cooldown-duration-unit");
        if (s >= 3600 && s % 3600 === 0) {
          valEl.value = String(s / 3600);
          unitEl.value = "hours";
        } else {
          valEl.value = String(s / 60);
          unitEl.value = "minutes";
        }
        refreshCooldownPreview();
      });
    });
    document.getElementById("cooldown-apply-btn")?.addEventListener("click", async () => {
      try {
        await apiPost("/api/v1/ai-advisor/cooldown", {
          enabled: Boolean(document.getElementById("cooldown-enabled-input").checked),
          seconds: computeCooldownSeconds(),
        });
        document.getElementById("cooldown-modal").classList.add("hidden");
        toast("Updated AI Advisor cooldown.");
      } catch (err) {
        toast(`Cooldown update failed: ${err.message}`, true);
      }
    });

    // Monitor modal
    document.getElementById("monitor-modal-close")?.addEventListener("click", () => document.getElementById("monitor-modal").classList.add("hidden"));
    document.getElementById("monitor-cancel-btn")?.addEventListener("click", () => document.getElementById("monitor-modal").classList.add("hidden"));
    document.getElementById("monitor-tab-pause")?.addEventListener("click", () => openMonitorModal("pause"));
    document.getElementById("monitor-tab-resume")?.addEventListener("click", () => openMonitorModal("resume"));
    ["monitor-opt-healer", "monitor-opt-client_ai", "monitor-opt-updater", "monitor-opt-website", "monitor-opt-ollama", "monitor-opt-clamav"].forEach((id) => {
      document.getElementById(id)?.addEventListener("change", refreshMonitorPreview);
    });
    document.getElementById("monitor-apply-btn")?.addEventListener("click", async () => {
      try {
        await apiPost(`/api/v1/monitoring/${state.monitorModalMode}`, {
          healer: Boolean(document.getElementById("monitor-opt-healer")?.checked),
          client_ai: Boolean(document.getElementById("monitor-opt-client_ai")?.checked),
          updater: Boolean(document.getElementById("monitor-opt-updater")?.checked),
          website: Boolean(document.getElementById("monitor-opt-website")?.checked),
          ollama: Boolean(document.getElementById("monitor-opt-ollama")?.checked),
          clamav: Boolean(document.getElementById("monitor-opt-clamav")?.checked),
        });
        document.getElementById("monitor-modal").classList.add("hidden");
        toast(`Sentinel monitoring ${state.monitorModalMode === "pause" ? "paused" : "resumed"}.`);
      } catch (err) {
        toast(`Monitoring action failed: ${err.message}`, true);
      }
    });

    window.addEventListener("resize", () => updateAllWidgets());
  }

  // ---------- Bootstrap ----------
  async function init() {
    wireControls();
    const [presetsData, actionsData, snapData, histData, wsData] = await Promise.all([
      apiGet("/api/v1/genui/presets").catch(() => ({ presets: [] })),
      apiGet("/api/v1/actions").catch(() => ({ actions: [] })),
      apiGet("/api/v1/telemetry/current").catch(() => null),
      apiGet(`/api/v1/telemetry/history?window=${state.windowSec}&max_points=360`).catch(() => ({ points: [] })),
      apiGet("/api/v1/genui/workspaces").catch(() => ({ workspaces: [] })),
    ]);

    state.presets = presetsData.presets || [];
    state.actions = actionsData.actions || [];
    state.latest = snapData;
    state.history = histData.points || [];
    state.workspaces = wsData.workspaces || [];

    renderWorkspacesSelect();
    if (snapData) renderTopbarTelemetry(snapData);

    const initial = state.presets.find((p) => p.preset_id === "full-overview") || state.presets[0];
    if (initial) {
      state.activePresetId = initial.preset_id;
      applyBlueprint(initial.blueprint, { source: "preset" }, false);
    }

    refreshOllamaModels();
    refreshHiveStatus();
    setInterval(refreshHiveStatus, 10000);
    const btnHiveRefresh = document.getElementById("btn-refresh-hive");
    if (btnHiveRefresh) btnHiveRefresh.addEventListener("click", () => refreshHiveStatus());
    const btnHiveDiscover = document.getElementById("btn-hive-discover");
    if (btnHiveDiscover) btnHiveDiscover.addEventListener("click", () => runHiveDiscover());
    const btnHivePair = document.getElementById("btn-hive-pair");
    if (btnHivePair) btnHivePair.addEventListener("click", () => runHivePair());
    const availableActionIds = new Set((state.actions || []).map((a) => a.id));
    document.querySelectorAll(".hive-action-btn").forEach((btn) => {
      const aid = btn.getAttribute("data-action");
      if (aid && !availableActionIds.has(aid)) {
        btn.style.display = "none";
        return;
      }
      btn.addEventListener("click", () => {
        if (aid) triggerActionById(aid);
      });
    });

    refreshNetworkTunnels();
    setInterval(refreshNetworkTunnels, 10000);
    const btnNetRefresh = document.getElementById("btn-refresh-network-tunnels");
    if (btnNetRefresh) btnNetRefresh.addEventListener("click", () => refreshNetworkTunnels());
    connectSSE();
  }

  async function runHiveDiscover() {
    const statusEl = document.getElementById("hive-pair-status");
    const hostInput = document.getElementById("hive-pair-host");
    if (statusEl) statusEl.textContent = "Probing LAN, mDNS & Tailscale for Fritnet Host Hive...";
    try {
      const res = await apiPost("/api/v1/hive/discover", {});
      if (res.found && res.host) {
        if (hostInput && !hostInput.value.trim()) hostInput.value = res.host.url;
        if (statusEl) statusEl.textContent = `Discovered Host Hive: ${res.host.hostname} (${res.host.url})`;
        toast(`Discovered Fritnet Host at ${res.host.url}`);
      } else {
        if (statusEl) statusEl.textContent = "No Fritnet Host Hive found on LAN/Tailscale (ensure Host is running and port 8790 is open).";
      }
    } catch (err) {
      if (statusEl) statusEl.textContent = `Discovery failed: ${err.message}`;
      toast(`Hive discovery failed: ${err.message}`, true);
    }
  }

  async function runHivePair() {
    const codeInput = document.getElementById("hive-pair-code");
    const hostInput = document.getElementById("hive-pair-host");
    const statusEl = document.getElementById("hive-pair-status");
    const pairCode = (codeInput?.value || "").trim();
    if (!pairCode) {
      toast("Enter a Host pairing key (e.g. FRIT-XXXX-XXXX-XXXX).", true);
      return;
    }
    if (statusEl) statusEl.textContent = "Redeeming pairing key and saving 0600 node token...";
    try {
      const res = await apiPost("/api/v1/hive/pair", {
        pair_code: pairCode,
        host_url: (hostInput?.value || "").trim(),
      });
      if (statusEl) statusEl.textContent = `${res.message} (token: ${res.token_path})`;
      if (codeInput) codeInput.value = "";
      toast(res.message || "Workstation paired.");
      refreshHiveStatus();
    } catch (err) {
      if (statusEl) statusEl.textContent = `Pairing failed: ${err.message}`;
      toast(`Hive pairing failed: ${err.message}`, true);
    }
  }

  async function refreshHiveStatus() {
    const summaryEl = document.getElementById("hive-summary");
    const gridEl = document.getElementById("hive-nodes-grid");
    if (!summaryEl || !gridEl) return;
    try {
      const data = await apiGet("/api/v1/hive/status");
      let updText = "";
      try {
        const upd = await apiGet("/api/v1/updater/status");
        if (upd.connected) {
          const repoSummary = (upd.repos || []).map((r) => `${r.name}:${r.commit || "-"}(${r.status})`).join(", ");
          updText = ` | Updater: ${upd.auto_update ? "auto" : "manual"} [${repoSummary || "idle"}]`;
        }
      } catch (_e) {}
      if (!data.connected) {
        summaryEl.textContent = `Host Hive snapshot not active on this node (use Start Host or Self-Discover + Pair to join).${updText}`;
        gridEl.textContent = "";
        return;
      }
      const nodes = data.connected_nodes || [];
      const alerts = data.correlation_alerts || [];
      const q = data.delegation_queue || {};
      const clam = data.clam_scan || {};
      const clamInfected = Array.isArray(clam.infected) ? clam.infected.length : Number(clam.infected_count || 0);
      const clamPaths = Array.isArray(clam.scanned_paths) ? clam.scanned_paths.length : 0;
      const cloudEsc = data.cloud_escalations || [];
      const aiAdvisories = data.ai_advisories || [];
      const peerClam = data.peer_clam_results || [];
      const mqs = data.model_quality_summary && typeof data.model_quality_summary === "object" ? data.model_quality_summary : null;
      const fleetGaps = Array.isArray(data.fleet_knowledge_gaps) ? data.fleet_knowledge_gaps : [];
      const agreeTxt =
        mqs && mqs.fleet_agreement_rate != null && Number.isFinite(Number(mqs.fleet_agreement_rate))
          ? ` | Fleet Agreement: ${Math.round(Number(mqs.fleet_agreement_rate) * 100)}%`
          : "";
      const fleetGapsTxt = fleetGaps.length ? ` | Fleet Gaps: ${fleetGaps.length}` : "";
      summaryEl.textContent =
        `Host: ${data.host || "-"} | Nodes: ${data.node_count || 0} | Rule v${data.rule_version || 0} | ` +
        `ClamAV: ${clam.status || "idle"} (infected: ${clamInfected}, paths: ${clamPaths}) | ` +
        `Peer Clam: ${peerClam.length} | AI Advisories: ${aiAdvisories.length} | Cloud Proxy: ${cloudEsc.length} | ` +
        `Alerts: ${alerts.length} | Tasks (Q:${q.queued || 0} D:${q.dispatched || 0} C:${q.completed || 0})${agreeTxt}${fleetGapsTxt}${updText}`;

      gridEl.textContent = "";
      if (!nodes.length) {
        const empty = document.createElement("div");
        empty.style.cssText = "font-size:0.8rem; opacity:0.75;";
        empty.textContent = "No workstations paired yet. Click 'Start Host (+ Pair)' to generate a pairing key.";
        gridEl.appendChild(empty);
        return;
      }
      for (const n of nodes) {
        const box = document.createElement("div");
        box.style.cssText = "padding:0.65rem 0.75rem; border:1px solid rgba(148,163,184,0.2); border-radius:8px; background:rgba(15,23,42,0.45);";
        const h = document.createElement("div");
        h.style.cssText = "font-weight:600; font-size:0.85rem; margin-bottom:0.35rem;";
        h.textContent = `${n.node_id} (Score: ${n.attestation_score ?? "--"})`;
        box.appendChild(h);
        const rm = n.resource_metrics || {};
        const dns = n.dns_integrity || {};
        const svcs = n.service_health || {};
        const sec = n.security_telemetry || {};
        const svcSummary = Object.entries(svcs)
          .map(([k, v]) => `${k.replace(".service", "")}:${v}`)
          .join(" ");
        const lines = [
          `Ver: ${n.software_version || "unknown"} | Posture: ${sec.posture_state || "NORMAL"} | Tier: ${n.hardware_tier ?? "--"} (${n.active_model || "none"}) | Mode: ${n.inference_mode || "unknown"}`,
          `CPU: ${rm.cpu_percent ?? "--"}% | RAM: ${rm.ram_percent ?? "--"}% | Idle: ${rm.idle_for_delegation ? "yes" : "no"} | Outbox: ${n.outbox_queued || 0} | DNS: ${(dns.nameservers || []).join(",") || "none"}`,
          `Exposed Ports: ${sec.exposed_ports_count ?? 0} | Auth Fail (5m): ${sec.auth_failures_5m ?? 0} | Quarantine: ${sec.quarantine_count ?? 0} | USB: ${sec.usb_count ?? 0}`,
          `Integrity: ${sec.integrity_fingerprint || "n/a"} | Key: ${sec.host_pubkey_fingerprint || "unpinned"} | Clam: ${sec.last_clam_status || "idle"}`,
          `Services: ${svcSummary || "n/a"}`,
          `Escalated: ${n.escalated_count || 0} | Filtered Noise: ${n.noise_filtered_count || 0}`,
        ];
        if (n.ollama_vs_deterministic_agreement != null && Number.isFinite(Number(n.ollama_vs_deterministic_agreement))) {
          const pct = Math.round(Number(n.ollama_vs_deterministic_agreement) * 100);
          const mq = n.model_quality && typeof n.model_quality === "object" ? n.model_quality : null;
          const mqExtra = mq
            ? ` (cycles=${mq.ollama_cycles ?? 0}, fallbacks=${mq.fallback_cycles ?? 0}, overrides=${mq.tier1_overrides ?? 0}, contradictions=${mq.contradictions ?? 0})`
            : "";
          lines.push(`Agreement: ${pct}%${mqExtra}`);
        }
        if (n.ai_report && typeof n.ai_report === "object") {
          const ar = n.ai_report;
          const skillsTxt = Array.isArray(ar.skill_refs) && ar.skill_refs.length ? ar.skill_refs.join(", ") : "none";
          const findingsArr = Array.isArray(ar.findings) ? ar.findings : [];
          const questionsArr = Array.isArray(ar.peer_questions) ? ar.peer_questions : [];
          lines.push(`AI Report: risk=${ar.risk_level || "low"} | skills=${skillsTxt} | findings=${findingsArr.length} | questions=${questionsArr.length}`);
          if (ar.summary) {
            lines.push(`AI Summary: ${ar.summary}`);
          }
          if (findingsArr.length) {
            const fTxt = findingsArr
              .slice(0, 3)
              .map((f) => `[${f.severity || "info"}] ${f.category || "item"}: ${f.indicator || f.detail || ""}`)
              .join("; ");
            lines.push(`Findings: ${fTxt}`);
          }
          if (questionsArr.length) {
            lines.push(`Peer Questions: ${questionsArr.slice(0, 2).join(" | ")}`);
          }
        }
        if (n.host_ai_advisory && typeof n.host_ai_advisory === "object") {
          const adv = n.host_ai_advisory;
          const corrPeers = Array.isArray(adv.correlated_peers) && adv.correlated_peers.length ? adv.correlated_peers.join(", ") : "";
          const c2Part = adv.recommended_c2_action ? ` | C2=${adv.recommended_c2_action}` : "";
          const corrPart = corrPeers ? ` | Correlated=${corrPeers}` : "";
          lines.push(`Host Advisory: verdict=${adv.verdict || "benign"}${c2Part}${corrPart}`);
          if (adv.summary) {
            lines.push(`Advisory Summary: ${adv.summary}`);
          }
        }
        if (n.last_clam_result && typeof n.last_clam_result === "object") {
          const cr = n.last_clam_result;
          const crInfected = Array.isArray(cr.infected) ? cr.infected.length : (cr.infected_count ?? cr.infected ?? 0);
          const crQuar = Array.isArray(cr.quarantined) ? cr.quarantined.length : (cr.quarantined_count ?? cr.quarantined ?? 0);
          lines.push(`Last ClamAV: ${cr.status || "unknown"} (infected=${crInfected}, quarantined=${crQuar})`);
        }
        for (const ln of lines) {
          const p = document.createElement("div");
          p.style.cssText = "font-size:0.78rem; opacity:0.88; word-break:break-word;";
          p.textContent = ln;
          box.appendChild(p);
        }
        gridEl.appendChild(box);
      }
      if (alerts.length) {
        const alertBox = document.createElement("div");
        alertBox.style.cssText = "grid-column: 1 / -1; padding:0.7rem 0.8rem; border:1px solid rgba(56,189,248,0.3); border-radius:8px; background:rgba(15,23,42,0.58); margin-top:0.35rem;";
        const ah = document.createElement("div");
        ah.style.cssText = "font-weight:600; font-size:0.84rem; margin-bottom:0.35rem;";
        ah.textContent = `Analyzed Fleet Correlation & Integrity Incidents (${alerts.length})`;
        alertBox.appendChild(ah);
        for (const a of alerts.slice(-6).reverse()) {
          const ai = (a && typeof a.ai_analysis === "object" && a.ai_analysis) ? a.ai_analysis : {};
          const verdict = String(ai.verdict || (a.severity === "info" ? "benign" : "suspicious")).toUpperCase();
          const expl = a.explanation || ai.explanation || a.summary || "";
          const recs = Array.isArray(ai.recommended_actions) && ai.recommended_actions.length
            ? ` | Next: ${ai.recommended_actions.join(" ; ")}`
            : "";
          const row = document.createElement("div");
          row.style.cssText = "font-size:0.78rem; padding:0.35rem 0; border-top:1px solid rgba(148,163,184,0.14); word-break:break-word;";
          row.textContent = `[${verdict}] ${a.timestamp || ""} (${(a.nodes || []).join(", ") || "fleet"}) — ${expl}${recs}`;
          alertBox.appendChild(row);
        }
        gridEl.appendChild(alertBox);
      }
    } catch (err) {
      summaryEl.textContent = `Hive status unavailable: ${err.message}`;
    }
  }

  async function refreshNetworkTunnels() {
    const summaryEl = document.getElementById("network-tunnels-summary");
    const gridEl = document.getElementById("network-tunnels-grid");
    if (!summaryEl || !gridEl) return;
    try {
      const data = await apiGet("/api/v1/network/tunnels");
      const ts = data.tailscale || {};
      const wg = data.wireguard || {};
      const smb = data.samba || {};
      const tunnels = data.ssh_tunnels || [];
      const ifaces = data.interfaces || [];
      summaryEl.textContent =
        `LAN Interfaces: ${ifaces.length} | Tailscale: ${ts.backend_state || "unknown"} (${ts.online_peers || 0}/${ts.total_peers || 0} peers) | ` +
        `WireGuard: ${(wg.interfaces || []).length} iface(s) | SSH Tunnels: ${tunnels.length} | Samba: ${smb.smbd_active ? "active" : "inactive"}`;

      gridEl.textContent = "";
      const cards = [
        {
          title: "Tailscale Overlay Mesh",
          lines: [
            `State: ${ts.backend_state || "not_installed"}`,
            `Self: ${ts.self_hostname || "-"} (${ts.self_ip || "-"})`,
            `Peers Online: ${ts.online_peers || 0} / ${ts.total_peers || 0}`,
          ],
        },
        {
          title: "WireGuard & SSH Tunnels",
          lines: [
            `WireGuard: ${wg.active ? (wg.interfaces || []).join(", ") : "no active wg* iface"}`,
            `Active SSH Tunnels: ${tunnels.length}`,
            tunnels.length ? tunnels.slice(0, 3).map((t) => `PID ${t.pid}: ${(t.forwards || []).join(", ")}`).join(" | ") : "No active -L/-R/-D forwards",
          ],
        },
        {
          title: "Samba SMBv3 & LAN",
          lines: [
            `smbd: ${smb.smbd_active ? "active" : "inactive"} (${smb.active_connections || 0} TCP/445 conns)`,
            ...ifaces.slice(0, 3).map((i) => `${i.name} [${i.state}]: ${(i.ipv4 || []).join(", ") || "no IPv4"}`),
          ],
        },
      ];

      for (const c of cards) {
        const box = document.createElement("div");
        box.style.cssText = "padding:0.65rem 0.75rem; border:1px solid rgba(148,163,184,0.2); border-radius:8px; background:rgba(15,23,42,0.45);";
        const h = document.createElement("div");
        h.style.cssText = "font-weight:600; font-size:0.85rem; margin-bottom:0.35rem;";
        h.textContent = c.title;
        box.appendChild(h);
        for (const ln of c.lines) {
          const p = document.createElement("div");
          p.style.cssText = "font-size:0.78rem; opacity:0.88; word-break:break-word;";
          p.textContent = ln;
          box.appendChild(p);
        }
        gridEl.appendChild(box);
      }
    } catch (_err) {
      summaryEl.textContent = "Unable to load network/VPN status.";
    }
  }

  init();
})();

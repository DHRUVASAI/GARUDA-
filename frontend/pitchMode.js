(() => {
  const escapeHtml = (str) => {
    if (typeof window.escapeHtml === "function") return window.escapeHtml(str);
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  };

  const ICONS = {
    clock: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
    close: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
    prev: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 18 9 12 15 6"/></svg>',
    next: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>',
    bolt: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
  };

  const IOT_TYPES = new Set(["iot", "tv", "printer", "bulb", "fan", "ac", "fridge", "camera"]);
  const PROBE_SOURCES = new Set(["arp", "mdns", "ssdp", "oui"]);

  const BEATS = [
    {
      step: 1,
      shortLabel: "Overview",
      view: "landing",
      title: "1. Hook: Full Wi-Fi Clarity",
      cue: "GARUDA gives instant visibility into your live Wi-Fi, connected devices, and local safety score with zero cloud tracking.",
      getMetrics(snap) {
        if (!snap) {
          return [{ label: "Telemetry", value: "Awaiting live snapshot", tone: "neutral" }];
        }
        const ssid = snap.network?.ssid || "Unknown Wi-Fi";
        const onlineCount = (snap.devices || []).filter((d) => d.is_online).length;
        const connected = snap.counts?.total_connected ?? onlineCount;
        const score = snap.advisor?.safety_score;
        const label = snap.advisor?.safety_label || "Checking";
        const scoreTone = score == null ? "neutral" : score >= 82 ? "safe" : score >= 55 ? "warn" : "danger";
        return [
          { label: "SSID", value: ssid, tone: "accent" },
          { label: "Connected", value: `${connected} device${connected === 1 ? "" : "s"}`, tone: "accent" },
          { label: "Safety Score", value: score != null ? `${score}/100 (${label})` : label, tone: scoreTone },
        ];
      },
    },
    {
      step: 2,
      shortLabel: "Devices",
      view: "devices",
      title: "2. Real Brands, Zero MAC Guesswork",
      cue: "Multi-layer discovery fuses ARP, mDNS, SSDP, and IEEE OUI lookups so every phone, router, and IoT node shows its real identity.",
      getMetrics(snap) {
        if (!snap) {
          return [{ label: "Discovery", value: "Waiting for device inventory", tone: "neutral" }];
        }
        const online = (snap.devices || []).filter((d) => d.is_online);
        let phones = 0;
        let iot = 0;
        let routers = 0;
        let resolvedByProbe = 0;

        for (const d of online) {
          const dtype = String(d.device_type || "").toLowerCase();
          const src = String(d.name_source || "").toLowerCase();
          if (dtype === "phone" || dtype === "tablet") phones += 1;
          else if (dtype === "router" || d.is_gateway) routers += 1;
          else if (IOT_TYPES.has(dtype)) iot += 1;
          if (PROBE_SOURCES.has(src)) resolvedByProbe += 1;
        }

        return [
          { label: "Smartphones", value: String(phones), tone: "accent" },
          { label: "IoT", value: String(iot), tone: "accent" },
          { label: "Routers", value: String(routers), tone: "accent" },
          { label: "ARP/mDNS/SSDP/OUI", value: `${resolvedByProbe} of ${online.length} named`, tone: resolvedByProbe > 0 ? "safe" : "neutral" },
        ];
      },
    },
    {
      step: 3,
      shortLabel: "Threats",
      view: "threats",
      title: "3. Live Intrusion + 12x Hex Loupe",
      cue: "Live packet inspection catches ARP spoofs and rogue DHCP in real time—trigger a safe demo alert to spotlight the 12x hex loupe.",
      hasDemoAlertAction: true,
      getMetrics(snap) {
        if (!snap) {
          return [{ label: "IDS", value: "Waiting for packet telemetry", tone: "neutral" }];
        }
        const packets = Number(snap.ids_stats?.packets_inspected || 0).toLocaleString();
        const activeAlerts = snap.counts?.active_alerts ?? (snap.alerts || []).filter((a) => !a.resolved).length;
        const snifferMode = snap.ids_stats?.active_sniffer_running ? "Live Packet IDS" : "Heuristic + DoH";
        return [
          { label: "Packets Inspected", value: packets, tone: "accent" },
          { label: "Active Alerts", value: String(activeAlerts), tone: activeAlerts > 0 ? "danger" : "safe" },
          { label: "Sensor", value: snifferMode, tone: "neutral" },
        ];
      },
    },
    {
      step: 4,
      shortLabel: "AI & Ledger",
      view: "ai-ledger",
      title: "4. Self-Learning AI & Ed25519 Seal",
      cue: "IsolationForest scores behavioral anomalies locally while every critical event is sealed into an Ed25519 SHA-256 Merkle ledger.",
      getMetrics(snap) {
        if (!snap) {
          return [{ label: "AI & Ledger", value: "Waiting for model telemetry", tone: "neutral" }];
        }
        const peak = snap.ml?.network_anomaly_score ?? 0;
        const peakTone = peak >= 70 ? "danger" : peak >= 42 ? "warn" : "safe";
        const blocks = snap.ledger?.total_blocks ?? 0;
        const valid = snap.ledger?.integrity_valid !== false;
        const alg = snap.ledger?.signature_alg || "Ed25519";
        return [
          { label: "Anomaly Peak", value: `${peak} / 100`, tone: peakTone },
          { label: "Baseline", value: `${snap.ml?.baseline_samples ?? 0} vectors`, tone: "accent" },
          { label: "Proof Blocks", value: `${blocks} (${valid ? `${alg} Valid` : "Tampered"})`, tone: valid ? "safe" : "danger" },
        ];
      },
    },
    {
      step: 5,
      shortLabel: "Shield",
      view: "shield",
      title: "5. Malware Scan & Real Firewall",
      cue: "Built-in YARA and ClamAV scanning pair with native OS firewall enforcement and instant lockdown to contain threats on the host.",
      getMetrics(snap) {
        if (!snap) {
          return [{ label: "Shield", value: "Waiting for defense telemetry", tone: "neutral" }];
        }
        const cap = snap.capabilities || {};
        const fw = snap.firewall || {};
        const yaraLabel = cap.yara_available ? "YARA Rules Active" : "Built-in YARA Sigs";
        const scannerLabel = cap.clamav_available ? `ClamAV + ${yaraLabel}` : yaraLabel;
        const backend = cap.firewall_backend || "OS Firewall";
        const fwState = fw.lockdown_active
          ? "LOCKDOWN ACTIVE"
          : fw.can_enforce
            ? `${backend} (Enforce)`
            : `${backend} (Audit)`;
        const fwTone = fw.lockdown_active ? "danger" : fw.can_enforce ? "safe" : "warn";
        const blocked = (fw.blocked_ips || []).length;
        return [
          { label: "YARA / AV", value: scannerLabel, tone: "safe" },
          { label: "OS Firewall", value: fwState, tone: fwTone },
          { label: "Blocked IPs", value: String(blocked), tone: blocked > 0 ? "warn" : "neutral" },
        ];
      },
    },
  ];

  const pitchState = {
    active: false,
    step: 1,
    startedAt: 0,
    tickerId: null,
    simBusy: false,
    hudEl: null,
  };

  function formatElapsed(ms) {
    const totalSec = Math.max(0, Math.floor(ms / 1000));
    const mins = String(Math.floor(totalSec / 60)).padStart(2, "0");
    const secs = String(totalSec % 60).padStart(2, "0");
    return `${mins}:${secs}`;
  }

  function getSnapshot() {
    return window.GarudaState?.snapshot || null;
  }

  function switchAppView(viewName) {
    const navBtn = document.querySelector(`.nav-btn[data-view="${viewName}"]`);
    if (navBtn) {
      navBtn.click();
      return;
    }
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    const target = document.getElementById(`view-${viewName}`);
    if (target) target.classList.add("active");
  }

  function syncTopbarButton() {
    const btn = document.getElementById("btnPitchMode");
    if (!btn) return;
    btn.classList.toggle("is-active", pitchState.active);
    btn.setAttribute("aria-pressed", pitchState.active ? "true" : "false");
  }

  function ensureHudElement() {
    if (pitchState.hudEl && document.body.contains(pitchState.hudEl)) {
      return pitchState.hudEl;
    }
    const existing = document.getElementById("garudaPitchHud");
    if (existing) {
      pitchState.hudEl = existing;
      return existing;
    }

    const hud = document.createElement("aside");
    hud.id = "garudaPitchHud";
    hud.className = "pitch-hud";
    hud.setAttribute("role", "region");
    hud.setAttribute("aria-label", "GARUDA Live Pitch HUD");
    hud.hidden = true;

    hud.innerHTML = `
      <div class="pitch-progress-track" aria-hidden="true">
        <div class="pitch-progress-fill" id="pitchProgressFill"></div>
      </div>
      <div class="pitch-hud-inner">
        <div class="pitch-hud-top">
          <div class="pitch-hud-left">
            <span class="pitch-live-badge"><span class="pitch-live-dot" aria-hidden="true"></span>Live Pitch HUD</span>
            <div class="pitch-beat-pills" id="pitchBeatPills" role="tablist" aria-label="Pitch Beats"></div>
          </div>
          <div class="pitch-hud-meta">
            <span class="pitch-timer" id="pitchTimer" title="Elapsed pitch time">${ICONS.clock}<span id="pitchTimerVal">00:00</span></span>
            <button type="button" class="pitch-exit-btn" id="pitchExitBtn" title="Exit Pitch Mode (Esc)">${ICONS.close}<span>Exit</span></button>
          </div>
        </div>
        <div class="pitch-hud-body">
          <div class="pitch-hud-copy">
            <h2 class="pitch-beat-title" id="pitchBeatTitle"></h2>
            <p class="pitch-beat-cue" id="pitchBeatCue"></p>
            <div class="pitch-telemetry-row" id="pitchTelemetryRow" aria-live="polite"></div>
          </div>
          <div class="pitch-hud-controls">
            <button type="button" class="pitch-btn pitch-btn-alert" id="pitchDemoAlertBtn" hidden>${ICONS.bolt}<span>Trigger Safe Demo Alert</span></button>
            <div class="pitch-nav-group">
              <button type="button" class="pitch-btn" id="pitchPrevBtn">${ICONS.prev}<span>Prev</span></button>
              <button type="button" class="pitch-btn pitch-btn-primary" id="pitchNextBtn"><span>Next</span>${ICONS.next}</button>
            </div>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(hud);
    pitchState.hudEl = hud;

    hud.querySelector("#pitchExitBtn").addEventListener("click", () => stop());
    hud.querySelector("#pitchPrevBtn").addEventListener("click", () => {
      if (pitchState.step > 1) goToStep(pitchState.step - 1);
    });
    hud.querySelector("#pitchNextBtn").addEventListener("click", () => {
      if (pitchState.step < BEATS.length) goToStep(pitchState.step + 1);
      else stop();
    });
    hud.querySelector("#pitchDemoAlertBtn").addEventListener("click", triggerSafeDemoAlert);
    hud.querySelector("#pitchBeatPills").addEventListener("click", (e) => {
      const pill = e.target.closest("[data-pitch-step]");
      if (!pill) return;
      goToStep(Number(pill.dataset.pitchStep));
    });

    return hud;
  }

  function renderTelemetry() {
    if (!pitchState.hudEl) return;
    const beat = BEATS[pitchState.step - 1] || BEATS[0];
    const row = pitchState.hudEl.querySelector("#pitchTelemetryRow");
    if (!row) return;
    const metrics = beat.getMetrics(getSnapshot());
    row.innerHTML = metrics
      .map(
        (m) => `
          <span class="pitch-metric-chip tone-${escapeHtml(m.tone || "neutral")}">
            <span class="pitch-metric-dot" aria-hidden="true"></span>
            <span>${escapeHtml(m.label)}:</span>
            <span class="pitch-metric-val">${escapeHtml(m.value)}</span>
          </span>
        `
      )
      .join("");
  }

  function renderTimer() {
    if (!pitchState.hudEl) return;
    const el = pitchState.hudEl.querySelector("#pitchTimerVal");
    if (el) {
      el.textContent = pitchState.active ? formatElapsed(Date.now() - pitchState.startedAt) : "00:00";
    }
  }

  function renderHud() {
    const hud = ensureHudElement();
    const beat = BEATS[pitchState.step - 1] || BEATS[0];

    const fill = hud.querySelector("#pitchProgressFill");
    if (fill) fill.style.width = `${(pitchState.step / BEATS.length) * 100}%`;

    const pillsWrap = hud.querySelector("#pitchBeatPills");
    if (pillsWrap) {
      pillsWrap.innerHTML = BEATS.map((b) => {
        const isActive = b.step === pitchState.step;
        const isDone = b.step < pitchState.step;
        return `
          <button
            type="button"
            role="tab"
            aria-selected="${isActive ? "true" : "false"}"
            aria-label="${escapeHtml(b.title)}"
            title="${escapeHtml(b.title)}"
            class="pitch-beat-pill ${isActive ? "is-active" : ""} ${isDone ? "is-done" : ""}"
            data-pitch-step="${b.step}"
          >
            <span>${b.step}</span>
            <span class="pitch-beat-pill-label">${escapeHtml(b.shortLabel)}</span>
          </button>
        `;
      }).join("");
    }

    const titleEl = hud.querySelector("#pitchBeatTitle");
    if (titleEl) titleEl.textContent = beat.title;

    const cueEl = hud.querySelector("#pitchBeatCue");
    if (cueEl) cueEl.textContent = beat.cue;

    const prevBtn = hud.querySelector("#pitchPrevBtn");
    if (prevBtn) prevBtn.disabled = pitchState.step <= 1;

    const nextBtn = hud.querySelector("#pitchNextBtn");
    if (nextBtn) {
      const label = pitchState.step >= BEATS.length ? "Finish" : "Next";
      nextBtn.innerHTML = `<span>${label}</span>${ICONS.next}`;
    }

    const isSim = (window.GarudaState?.snapshot?.mode === "simulation") || Boolean(window.GarudaState?.snapshot?.settings?.simulation_mode);
    const alertBtn = hud.querySelector("#pitchDemoAlertBtn");
    if (alertBtn) {
      alertBtn.hidden = !(beat.hasDemoAlertAction || isSim);
      alertBtn.disabled = pitchState.simBusy;
      const lbl = alertBtn.querySelector("span");
      if (lbl) {
        lbl.textContent = pitchState.simBusy
          ? (isSim ? "Restoring…" : "Triggering…")
          : (isSim ? "Restore Live Wi-Fi" : "Trigger Safe Demo Alert");
      }
    }

    renderTimer();
    renderTelemetry();
  }

  async function triggerSafeDemoAlert() {
    if (pitchState.simBusy) return;
    const isSim = (window.GarudaState?.snapshot?.mode === "simulation") || Boolean(window.GarudaState?.snapshot?.settings?.simulation_mode);
    const scenario = isSim ? "reset" : "arp_spoof";
    pitchState.simBusy = true;
    renderHud();
    try {
      const res = await fetch("/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const errJson = await res.json();
          detail = errJson.detail || errJson.message || detail;
        } catch (_) {}
        throw new Error(detail);
      }
      const snap = await res.json();
      if (typeof window.GarudaApplySnapshot === "function") {
        window.GarudaApplySnapshot(snap);
      } else if (window.GarudaState) {
        window.GarudaState.snapshot = snap;
      }
      if (typeof window.GarudaShowToast === "function") {
        window.GarudaShowToast(
          isSim ? "Live Wi-Fi Restored" : "Safe Demo Alert Triggered",
          isSim
            ? `Switched back to live scanning on ${snap?.network?.ssid || "your Wi-Fi"}.`
            : "MITM ARP spoof simulation active — click 'Restore Live Wi-Fi' when done.",
          isSim ? "info" : "critical"
        );
      }
    } catch (err) {
      if (typeof window.GarudaShowToast === "function") {
        window.GarudaShowToast("Demo Alert Failed", err?.message || "Server unavailable", "warning");
      }
    } finally {
      pitchState.simBusy = false;
      renderHud();
    }
  }

  function startTicker() {
    stopTicker();
    pitchState.tickerId = window.setInterval(() => {
      if (!pitchState.active) return;
      renderTimer();
      renderTelemetry();
    }, 1000);
  }

  function stopTicker() {
    if (pitchState.tickerId !== null) {
      window.clearInterval(pitchState.tickerId);
      pitchState.tickerId = null;
    }
  }

  function goToStep(stepNumber) {
    const clamped = Math.max(1, Math.min(BEATS.length, Number(stepNumber) || 1));
    if (!pitchState.active) {
      pitchState.active = true;
      pitchState.startedAt = Date.now();
      document.body.classList.add("pitch-mode-active");
      startTicker();
    }
    pitchState.step = clamped;
    const hud = ensureHudElement();
    hud.hidden = false;
    syncTopbarButton();

    const beat = BEATS[clamped - 1];
    switchAppView(beat.view);
    renderHud();
  }

  function start(stepNumber = 1) {
    pitchState.startedAt = Date.now();
    goToStep(stepNumber);
  }

  function stop() {
    if (!pitchState.active) return;
    pitchState.active = false;
    stopTicker();
    document.body.classList.remove("pitch-mode-active");
    if (pitchState.hudEl) pitchState.hudEl.hidden = true;
    syncTopbarButton();
  }

  function toggle() {
    if (pitchState.active) stop();
    else start(1);
  }

  function isEditableTarget(target) {
    if (!target || !(target instanceof Element)) return false;
    if (target.isContentEditable) return true;
    const tag = target.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
  }

  function hasOpenOverlay() {
    const cmdModal = document.getElementById("cmdModal");
    if (cmdModal && !cmdModal.hidden) return true;
    const drawer = document.getElementById("deviceDrawer");
    if (drawer && drawer.classList.contains("open")) return true;
    const authModal = document.getElementById("v7AuthModal") || document.getElementById("authModal");
    if (authModal && !authModal.hidden) return true;
    return false;
  }

  function bindTriggers() {
    const btn = document.getElementById("btnPitchMode");
    if (btn && !btn.dataset.pitchBound) {
      btn.dataset.pitchBound = "1";
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        toggle();
      });
      syncTopbarButton();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindTriggers);
  } else {
    bindTriggers();
  }

  // Fallback delegation in case #btnPitchMode is mounted after script evaluation
  document.addEventListener("click", (e) => {
    const btn = e.target instanceof Element ? e.target.closest("#btnPitchMode") : null;
    if (!btn || btn.dataset.pitchBound) return;
    e.preventDefault();
    bindTriggers();
    toggle();
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (pitchState.active && !hasOpenOverlay()) {
        e.preventDefault();
        stop();
      }
      return;
    }

    if (isEditableTarget(e.target)) return;

    if (e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey && (e.key === "P" || e.key === "p")) {
      e.preventDefault();
      toggle();
      return;
    }

    if (pitchState.active && !hasOpenOverlay() && !e.ctrlKey && !e.metaKey && !e.altKey) {
      if (e.key === "ArrowRight") {
        if (pitchState.step < BEATS.length) {
          e.preventDefault();
          goToStep(pitchState.step + 1);
        }
      } else if (e.key === "ArrowLeft") {
        if (pitchState.step > 1) {
          e.preventDefault();
          goToStep(pitchState.step - 1);
        }
      }
    }
  });

  window.GarudaPitch = { start, stop, toggle, goToStep };
})();

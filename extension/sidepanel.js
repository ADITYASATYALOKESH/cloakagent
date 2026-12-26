// CloakAgent Chrome Side Panel UI controller.
// Talks to the local Python bridge (127.0.0.1) using the pairing token and
// drives one tab through background.js (so URLs come from chrome.tabs).

import { parseApprovalCommand } from "./approval_voice.js";
import {
  extractWakeCommand,
  looksLikeSpokenSecret,
  parseJarvisCommand,
} from "./jarvis_commands.js";

const $ = (id) => document.getElementById(id);

const state = {
  bridgeUrl: "http://127.0.0.1:8765",
  token: "",
  connected: false,
  providers: [],
  activeBackend: "groq",
  strategy: "task_relevant_text",
  profile: "standard",
  policy: null,
  currentHost: "",
  running: false,
  stopRequested: false,
  pendingApproval: null,
  lastPrivacyReport: null,
  reportTabId: undefined,
  elemFilter: "all",
  overlayEnabled: true,
  voiceAuto: false,
  jarvisEnabled: false,
};

let toastTimer = null;
function toast(msg, kind = "ok") {
  const el = $("toast");
  el.textContent = msg;
  el.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 3200);
}

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function hostFromUrl(url) {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return "";
  }
}

// -- Storage & bridge HTTP ------------------------------------------------- //

async function loadPrefs() {
  const saved = await chrome.storage.local.get([
    "bridgeUrl",
    "bridgeToken",
    "overlayEnabled",
    "voiceAuto",
    "jarvisEnabled",
  ]);
  if (saved.bridgeUrl) state.bridgeUrl = saved.bridgeUrl;
  if (saved.bridgeToken) state.token = saved.bridgeToken;
  if (typeof saved.overlayEnabled === "boolean") state.overlayEnabled = saved.overlayEnabled;
  if (typeof saved.voiceAuto === "boolean") state.voiceAuto = saved.voiceAuto;
  if (typeof saved.jarvisEnabled === "boolean") state.jarvisEnabled = saved.jarvisEnabled;
  $("cfg-bridge-url").value = state.bridgeUrl;
  $("cfg-bridge-token").value = state.token;
  $("toggle-overlay").checked = state.overlayEnabled;
  $("toggle-voice-auto").checked = state.voiceAuto;
}

async function savePrefs() {
  state.bridgeUrl = $("cfg-bridge-url").value.trim().replace(/\/+$/, "") || "http://127.0.0.1:8765";
  state.token = $("cfg-bridge-token").value.trim();
  await chrome.storage.local.set({
    bridgeUrl: state.bridgeUrl,
    bridgeToken: state.token,
    overlayEnabled: state.overlayEnabled,
  });
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (state.token) headers["X-CloakAgent-Token"] = state.token;
  const res = await fetch(`${state.bridgeUrl}${path}`, { ...opts, headers });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function bg(msg) {
  return chrome.runtime.sendMessage(msg);
}

// -- Tabs ------------------------------------------------------------------ //

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
  document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
  if (name === "vault" && state.connected) refreshVaultAndPolicy();
  if (name === "settings" && state.connected) refreshReports();
}

// -- Active tab host & connection ------------------------------------------ //

async function refreshTabHost() {
  try {
    const res = await bg({ type: "GET_ACTIVE_TAB" });
    const host = res && res.tab ? hostFromUrl(res.tab.url) : "";
    state.currentHost = host;
    $("origin-badge").textContent = host || "no web tab";
    $("policy-current-host").textContent = host || "—";
    if (host && !$("secret-origin").value) $("secret-origin").value = host;
    renderHostStatus();
  } catch {
    $("origin-badge").textContent = "—";
  }
}

function originMatchesList(host, list) {
  if (!host || !Array.isArray(list)) return false;
  return list.some((pat) => {
    const p = String(pat || "").trim().toLowerCase();
    return p && (host === p || (p.startsWith(".") && host.endsWith(p)));
  });
}

function renderHostStatus() {
  const badge = $("policy-host-status");
  if (!state.policy || !state.currentHost) {
    badge.className = "badge badge-muted";
    badge.textContent = "Unknown";
    return;
  }
  if (originMatchesList(state.currentHost, state.policy.blocked_origins)) {
    badge.className = "badge badge-danger";
    badge.textContent = "Blocked";
  } else if (originMatchesList(state.currentHost, state.policy.allowed_origins)) {
    badge.className = "badge badge-ok";
    badge.textContent = "Allowlisted";
  } else {
    badge.className = "badge badge-warn";
    badge.textContent = "Unlisted";
  }
}

async function connectBridge(silent = false) {
  try {
    const health = await api("/api/health");
    state.connected = true;
    $("conn-dot").className = "conn-dot online";
    $("conn-dot").title = `Connected (v${health.version})`;
    $("connect-banner").classList.add("hidden");
    if (!state.token) {
      $("connect-banner").classList.remove("hidden");
      if (!silent) toast("Bridge reachable — paste pairing token to unlock API.", "err");
      return false;
    }
    await refreshProviders();
    await refreshVaultAndPolicy();
    await refreshReports();
    if (!silent) toast(`Connected to CloakAgent (${state.activeBackend})`);
    return true;
  } catch (err) {
    state.connected = false;
    $("conn-dot").className = "conn-dot offline";
    $("conn-dot").title = "Bridge offline";
    $("connect-banner").classList.remove("hidden");
    if (!silent) toast(`Bridge error: ${err.message}`, "err");
    return false;
  }
}

// -- Pipeline strip & activity log ----------------------------------------- //

const STAGES = ["observe", "detect", "cloak", "minimize", "boundary", "llm", "policy", "execute"];

function setPipeline(activeUpTo, blockedStage = null) {
  const idx = STAGES.indexOf(activeUpTo);
  document.querySelectorAll("#pipeline-strip span").forEach((el) => {
    const s = el.dataset.stage;
    const i = STAGES.indexOf(s);
    el.className = "";
    if (blockedStage === s) el.className = "blocked";
    else if (activeUpTo === "all" || (idx >= 0 && i < idx)) el.className = "done";
    else if (i === idx) el.className = "active";
  });
}

let welcomeHtml = "";

function scrollChatBottom() {
  const box = $("activity-log");
  if (box) box.scrollTop = box.scrollHeight;
}

function hideWelcome() {
  const w = $("welcome-state");
  if (w) w.remove();
}

function appendUserBubble(text) {
  hideWelcome();
  const box = $("activity-log");
  const el = document.createElement("div");
  el.className = "msg-user";
  el.textContent = text;
  box.appendChild(el);
  scrollChatBottom();
  return el;
}

function createAgentCard(backendLabel) {
  hideWelcome();
  const box = $("activity-log");
  const card = document.createElement("div");
  card.className = "msg-agent";
  card.innerHTML = `
    <div class="msg-agent-head">
      <span class="strong">CloakAgent · ${escapeHtml(backendLabel || "local")}</span>
      <span class="mono step-status">Working…</span>
    </div>
    <div class="msg-steps"></div>
    <div class="msg-final hidden"></div>
    <div class="msg-metrics hidden"></div>
  `;
  box.appendChild(card);
  scrollChatBottom();
  return {
    card,
    statusEl: card.querySelector(".step-status"),
    stepsEl: card.querySelector(".msg-steps"),
    finalEl: card.querySelector(".msg-final"),
    metricsEl: card.querySelector(".msg-metrics"),
    totalCloaked: 0,
    lastReport: null,
  };
}

function addCardStep(ctx, title, detail = "", kind = "ok") {
  if (!ctx) return appendLog(title, detail, kind);
  const dot = kind === "ok" ? "✓" : kind === "err" ? "✕" : kind === "warn" ? "!" : "›";
  const row = document.createElement("div");
  row.className = `step-row ${kind}`;
  row.innerHTML = `
    <span class="step-dot">${dot}</span>
    <div class="step-body">
      <div class="step-action">${escapeHtml(title)}</div>
      ${detail ? `<div class="step-reason">${escapeHtml(detail)}</div>` : ""}
    </div>
  `;
  ctx.stepsEl.appendChild(row);
  scrollChatBottom();
}

function finishAgentCard(ctx, message, kind = "ok") {
  if (!ctx) return;
  ctx.statusEl.textContent = kind === "ok" ? "Done" : kind === "err" ? "Error" : "Stopped";
  ctx.finalEl.textContent = message || (kind === "ok" ? "Task complete." : "Task ended.");
  ctx.finalEl.className = `msg-final${kind === "warn" ? " warn" : kind === "err" ? " err" : ""}`;
  if (ctx.lastReport) {
    const r = ctx.lastReport;
    const saved = r.reduction_pct ?? 0;
    const leaked = r.boundary?.passed ? 0 : (r.boundary?.violations || []).length;
    ctx.metricsEl.innerHTML = `<span>🛡 ${leaked} leaked</span><span>·</span><span>${ctx.totalCloaked} cloaked</span><span>·</span><span>${saved}% tokens saved</span>`;
    ctx.metricsEl.classList.remove("hidden");
  }
  scrollChatBottom();
}

function appendLog(title, detail = "", kind = "info") {
  hideWelcome();
  const box = $("activity-log");
  const item = document.createElement("div");
  item.className = `log-item ${kind}`;
  item.innerHTML = `<div class="strong">${escapeHtml(title)}</div>${
    detail ? `<div class="tiny muted mt-xs">${escapeHtml(detail)}</div>` : ""
  }`;
  box.appendChild(item);
  scrollChatBottom();
}

// -- Privacy Inspector rendering ------------------------------------------- //

function renderPrivacyReport(report, tabId) {
  if (!report) return;
  state.lastPrivacyReport = report;

  const banner = $("boundary-banner");
  const passed = report.boundary && report.boundary.passed;
  const pill = $("live-privacy-pill");
  const pillText = $("shield-pill-text");
  if (pill && pillText) {
    pill.classList.toggle("blocked", !passed);
    pillText.textContent = passed
      ? `${report.cloaked_count ?? 0} cloaked · ${report.reduction_pct ?? 0}% saved`
      : "Blocked";
  }
  banner.className = `boundary-banner ${passed ? "ok" : "blocked"}`;
  $("boundary-title").textContent = passed
    ? "Boundary Enforced — Zero Raw Leaks"
    : "Boundary BLOCKED Outbound Payload";
  $("boundary-mode").textContent = passed ? "PASS ✓" : "BLOCKED ✕";
  $("boundary-sub").textContent = passed
    ? `Re-scanned rendered context on ${report.host || "page"} using ${report.strategy}.`
    : `Violations: ${(report.boundary.violations || []).join(", ")}`;

  $("stat-detected").textContent = String(report.detections_total ?? 0);
  $("stat-cloaked").textContent = String(report.cloaked_count ?? 0);
  $("stat-reduction").textContent = `${report.reduction_pct ?? 0}%`;
  $("stat-elements").textContent = `${report.elements_out ?? 0}/${report.elements_in ?? 0}`;

  const rawTok = report.tokens_raw_est || 0;
  const sentTok = report.tokens_sent_est || 0;
  const widthPct = rawTok > 0 ? Math.max(8, Math.min(100, (sentTok / rawTok) * 100)) : 100;
  $("funnel-labels").textContent = `${rawTok} → ${sentTok} tok`;
  $("funnel-sent-bar").style.width = `${widthPct}%`;
  $("funnel-sent-pct").textContent = `${sentTok} tok`;

  const t = report.timings_ms || {};
  $("timings-row").innerHTML = `<span>Detect: ${t.detect ?? 0} ms</span><span>Cloak: ${
    t.cloak ?? 0
  } ms</span><span>Minimize: ${t.minimize ?? 0} ms</span>`;

  const pills = $("category-pills");
  const cats = Object.entries(report.by_category || {});
  if (cats.length === 0 && !report.sensitive_elements) {
    pills.innerHTML = `<span class="muted tiny">No sensitive values detected in visible text.</span>`;
  } else {
    const parts = cats.map(([k, v]) => `<span class="chip cat">${escapeHtml(k)} ×${v}</span>`);
    if (report.sensitive_elements) {
      parts.push(`<span class="chip allow">${report.sensitive_elements} credential field(s) masked</span>`);
    }
    pills.innerHTML = parts.join("");
  }

  $("payload-view").textContent = report.payload || "(Blocked — nothing transmitted)";
  renderElementsList();

  // Push overlay hints to the tab the report is about.
  state.reportTabId = tabId;
  if (state.overlayEnabled && Array.isArray(report.overlay_hints)) {
    bg({ type: "SET_OVERLAY", tabId, enabled: true, hints: report.overlay_hints }).catch(() => {});
  }
}

function renderElementsList() {
  const box = $("elements-list");
  const report = state.lastPrivacyReport;
  if (!report || !Array.isArray(report.elements)) {
    box.innerHTML = `<div class="empty-state">No observation yet.</div>`;
    return;
  }
  const f = state.elemFilter;
  const rows = report.elements.filter((el) => {
    if (f === "sensitive") return el.kind === "credential" || el.kind === "cloaked";
    if (f === "kept") return el.kept;
    if (f === "dropped") return !el.kept;
    return true;
  });
  if (!rows.length) {
    box.innerHTML = `<div class="empty-state">No elements match this filter.</div>`;
    return;
  }
  box.innerHTML = rows
    .slice(0, 120)
    .map((el) => {
      const label = el.name ? `"${escapeHtml(el.name)}"` : "<span class='muted'>(unlabelled)</span>";
      const val = el.value ? ` = <span class="mono">${escapeHtml(el.value)}</span>` : "";
      const tag =
        el.kind === "credential"
          ? `<span class="badge badge-danger">${escapeHtml(el.category || "SECRET")}</span>`
          : el.kind === "cloaked"
          ? `<span class="badge badge-warn">CLOAKED</span>`
          : el.kept
          ? `<span class="badge badge-ok">KEPT</span>`
          : `<span class="badge badge-muted">DROP</span>`;
      return `<div class="elem-row ${escapeHtml(el.kind)}">
        <div class="row between gap-xs">
          <span class="mono strong">${escapeHtml(el.ref)} ${escapeHtml(el.role)}</span>
          ${tag}
        </div>
        <div class="tiny mt-xs">${label}${val}</div>
      </div>`;
    })
    .join("");
}

document.querySelectorAll("#elem-filter button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#elem-filter button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.elemFilter = btn.dataset.filter;
    renderElementsList();
  });
});

// -- Standalone Inspect ---------------------------------------------------- //

async function inspectCurrentTab() {
  if (!state.connected) return toast("Start `cloakagent serve` and connect in Settings.", "err");
  await refreshTabHost();
  setPipeline("observe");
  try {
    const obsRes = await bg({ type: "OBSERVE_TAB" });
    if (!obsRes.ok) throw new Error(obsRes.error);
    setPipeline("detect");
    const task = $("task-input").value.trim() || "Inspect page privacy";
    const res = await api("/api/inspect", {
      method: "POST",
      body: JSON.stringify({
        ...obsRes.observation,
        task,
        strategy: state.strategy,
        profile: state.profile,
      }),
    });
    const r = res.privacy_report;
    renderPrivacyReport(r, obsRes.tabId);
    setPipeline("boundary", r.boundary.passed ? null : "boundary");
    appendLog(
      `Inspected ${r.host}: ${r.detections_total} detected, ${r.reduction_pct}% saved`,
      `Sent ${r.elements_out}/${r.elements_in} elements (~${r.tokens_sent_est} tok). Boundary: ${
        r.boundary.passed ? "PASS" : "BLOCKED"
      }.`,
      r.boundary.passed ? "ok" : "err"
    );
    toast("Privacy inspection complete");
  } catch (err) {
    toast(err.message, "err");
    appendLog("Inspection failed", err.message, "err");
  }
}

// -- Live Agent Loop ------------------------------------------------------- //

function setRunningUI(running) {
  state.running = running;
  $("btn-run").classList.toggle("hidden", running);
  $("btn-stop").classList.toggle("hidden", !running);
  $("btn-inspect").disabled = running;
  if (!running) $("approval-card").classList.add("hidden");
}

function showApprovalCard(stepRes) {
  state.pendingApproval = stepRes;
  const p = stepRes.proposal || {};
  const d = stepRes.decision || {};
  $("appr-tier").textContent = d.tier || "ACTION";
  $("appr-action").textContent = p.description || p.action || "";
  $("appr-target").textContent = d.target || "(page)";
  $("appr-origin").textContent = stepRes.origin || "";
  $("appr-reason").textContent = d.reason || "";
  $("appr-cats").textContent = (stepRes.categories || []).join(", ") || "none";
  $("appr-reasoning").textContent = p.reasoning || "";
  $("btn-appr-session").classList.toggle("hidden", !stepRes.rememberable);
  $("btn-appr-day").classList.toggle("hidden", !stepRes.rememberable);
  switchTab("agent");
  const card = $("approval-card");
  card.classList.remove("hidden");
  card.scrollIntoView({ behavior: "smooth", block: "center" });
}

async function runAgent() {
  const task = $("task-input").value.trim();
  if (!task) return toast("Enter a task first.", "err");
  if (!state.connected) return toast("Connect to `cloakagent serve` in Settings first.", "err");

  state.stopRequested = false;
  $("task-input").value = "";
  $("task-input").style.height = "auto";
  checkTaskForSecretHint("");
  setRunningUI(true);
  $("step-counter").textContent = "Starting…";
  appendUserBubble(task);
  const runCard = createAgentCard(state.activeBackend);

  try {
    // The run stays on this tab unless the agent opens/switches/closes a tab.
    const { tab: runTab } = await bg({ type: "GET_ACTIVE_TAB" });
    if (!runTab) throw new Error("No active browser tab.");
    let tabId = runTab.id;

    const startRes = await api("/api/session/start", {
      method: "POST",
      body: JSON.stringify({
        task,
        backend: state.activeBackend,
        strategy: state.strategy,
        profile: state.profile,
      }),
    });
    const maxSteps = startRes.max_steps || 25;
    if (startRes.offered_placeholders && startRes.offered_placeholders.length) {
      addCardStep(
        runCard,
        "Vault ready",
        `Available: ${startRes.offered_placeholders.join(", ")}`,
        "info"
      );
    }

    let finished = false;
    while (!state.stopRequested) {
      await refreshTabHost();
      setPipeline("observe");
      const obsRes = await bg({ type: "OBSERVE_TAB", tabId });
      if (!obsRes.ok) throw new Error(obsRes.error);

      setPipeline("llm");
      setJarvisOrb("thinking", "Thinking…");
      const stepRes = await api("/api/session/step", {
        method: "POST",
        body: JSON.stringify(obsRes.observation),
      });

      $("step-counter").textContent = `Step ${stepRes.step || "?"}/${maxSteps}`;
      runCard.statusEl.textContent = `Step ${stepRes.step || "?"}/${maxSteps}`;
      if (stepRes.privacy_report) {
        renderPrivacyReport(stepRes.privacy_report, tabId);
        runCard.lastReport = stepRes.privacy_report;
        runCard.totalCloaked += stepRes.privacy_report.cloaked_count || 0;
      }

      if (stepRes.status === "blocked") {
        setPipeline("boundary", "boundary");
        finishAgentCard(runCard, `Privacy boundary blocked outbound data: ${stepRes.reason}`, "err");
        finished = true;
        if (state.voiceAuto || state.jarvisEnabled) {
          speakText("Warning. Privacy boundary blocked outbound data. Nothing was sent.");
        }
        break;
      }
      if (stepRes.status === "error") {
        setPipeline("llm", "llm");
        finishAgentCard(runCard, stepRes.error || "Model error.", "err");
        finished = true;
        if (state.voiceAuto || state.jarvisEnabled) {
          speakText(`Error from model: ${String(stepRes.error || "").slice(0, 80)}`);
        }
        break;
      }
      if (stepRes.status === "done") {
        setPipeline("all");
        finishAgentCard(
          runCard,
          stepRes.reason || (stepRes.success ? "Task complete." : "Task ended."),
          stepRes.success ? "ok" : "warn"
        );
        finished = true;
        if (state.voiceAuto || state.jarvisEnabled) {
          playChime("done");
          const stats = stepRes.privacy_report
            ? ` ${stepRes.privacy_report.cloaked_count || 0} items cloaked.`
            : "";
          speakText(
            (stepRes.success ? "Task complete." : "Task ended.") +
              (stepRes.reason ? ` ${String(stepRes.reason).slice(0, 120)}` : "") +
              stats
          );
        }
        refreshReports().catch(() => {});
        break;
      }
      if (stepRes.status === "denied") {
        setPipeline("policy", "policy");
        addCardStep(
          runCard,
          `Blocked: ${stepRes.proposal.description}`,
          stepRes.decision.reason,
          "warn"
        );
        continue;
      }

      let execCommand = stepRes.exec_command;
      if (stepRes.status === "approval_required") {
        setPipeline("policy");
        addCardStep(
          runCard,
          `Waiting approval: ${stepRes.proposal.description}`,
          stepRes.decision.reason,
          "warn"
        );
        const decision = await waitForApproval(stepRes);
        const tabRes = await bg({ type: "GET_TAB", tabId });
        const apprRes = await api("/api/session/approve", {
          method: "POST",
          body: JSON.stringify({
            pending_id: stepRes.pending_id,
            decision,
            url: (tabRes.tab && tabRes.tab.url) || "",
          }),
        });
        if (apprRes.status === "declined" || apprRes.status === "denied") {
          addCardStep(
            runCard,
            apprRes.status === "declined" ? "Declined by you" : "Cancelled",
            apprRes.reason || "",
            "warn"
          );
          continue;
        }
        if (apprRes.status === "done") {
          finishAgentCard(runCard, apprRes.reason || "Done.", apprRes.success ? "ok" : "warn");
          finished = true;
          break;
        }
        execCommand = apprRes.exec_command;
      }

      if (execCommand) {
        setPipeline("execute");
        const execRes = await bg({ type: "EXECUTE_ACTION", tabId, command: execCommand });
        if (
          ["new_tab", "close_tab", "switch_tab", "search_web"].includes(
            String(execCommand.action || "").toLowerCase()
          )
        ) {
          const cur = await bg({ type: "GET_ACTIVE_TAB" });
          if (cur && cur.tab && cur.tab.id) tabId = cur.tab.id;
        }
        await api("/api/session/exec-result", {
          method: "POST",
          body: JSON.stringify({
            step: stepRes.step,
            action: execCommand.action,
            ref: execCommand.ref,
            ok: execRes.ok,
            detail: execRes.detail,
            url: execRes.url || "",
            resolved_placeholders: execCommand.resolved_placeholders || [],
          }),
        });
        const used = (execCommand.resolved_placeholders || []).length
          ? ` (restored ${execCommand.resolved_placeholders.join(", ")} locally)`
          : "";
        addCardStep(
          runCard,
          `${stepRes.proposal.description}${used}`,
          stepRes.proposal.reasoning || execRes.detail,
          execRes.ok ? "ok" : "err"
        );
        const navAct = ["navigate", "search_web", "new_tab", "go_back", "go_forward", "reload"].includes(
          String(execCommand.action || "").toLowerCase()
        );
        await new Promise((r) => setTimeout(r, navAct ? 1500 : 750));
      }
    }
    if (!finished && state.stopRequested) {
      finishAgentCard(runCard, "Stopped by user.", "warn");
    }
  } catch (err) {
    finishAgentCard(runCard, err.message, "err");
    toast(err.message, "err");
  } finally {
    setRunningUI(false);
    $("step-counter").textContent = "Idle";
    api("/api/session/stop", { method: "POST", body: JSON.stringify({}) }).catch(() => {});
    if (state.jarvisEnabled) {
      setJarvisOrb("listening", "Listening");
      resumeJarvisSoon();
    } else {
      setJarvisOrb("standby", "Ready");
    }
  }
}

let approvalResolver = null;
function resolveApproval(decision) {
  stopApprovalVoice();
  stopSpeech();
  $("approval-card").classList.add("hidden");
  state.pendingApproval = null;
  if (approvalResolver) {
    const fn = approvalResolver;
    approvalResolver = null;
    fn(decision);
  }
}

function waitForApproval(stepRes) {
  showApprovalCard(stepRes);
  setJarvisOrb("approval", "Awaiting approval…");
  if (state.voiceAuto || state.jarvisEnabled) {
    playChime("alert");
    const cats = (stepRes.categories || []).join(", ");
    const kind = cats ? `using ${cats}` : "";
    const options = stepRes.rememberable
      ? "Say allow once, allow session, allow 24 hours, or deny."
      : "Say allow once, or deny.";
    speakText(
      `Approval required for ${stepRes.decision?.tier || "action"} on ${
        stepRes.origin || "this site"
      } ${kind}. ${options}`,
      () => {
        if (approvalResolver) startApprovalVoice(stepRes);
      }
    );
  } else {
    $("appr-voice-status").textContent = stepRes.rememberable
      ? 'Click Mic or say "allow once", "session", "24h", or "deny"'
      : 'Click Mic or say "allow once" or "deny"';
  }
  return new Promise((resolve) => {
    approvalResolver = resolve;
  });
}

document.querySelectorAll("#approval-card [data-appr]").forEach((btn) => {
  btn.addEventListener("click", () => resolveApproval(btn.dataset.appr));
});

// -- Providers & Settings -------------------------------------------------- //

async function refreshProviders() {
  const data = await api("/api/providers");
  state.providers = data.providers || [];
  state.activeBackend = data.active_backend || "groq";
  state.strategy = data.strategy || "task_relevant_text";
  state.profile = data.profile || "standard";

  const sel = $("cfg-provider");
  sel.innerHTML = state.providers
    .map((p) => `<option value="${escapeHtml(p.name)}">${escapeHtml(p.label)}</option>`)
    .join("");
  sel.value = state.activeBackend;
  $("cfg-strategy").value = state.strategy;
  $("cfg-profile").value = state.profile;

  const active = state.providers.find((p) => p.name === state.activeBackend);
  $("provider-badge").textContent = active ? active.label : state.activeBackend;
  renderSelectedProvider();
}

function renderSelectedProvider() {
  const name = $("cfg-provider").value;
  const p = state.providers.find((x) => x.name === name);
  if (!p) return;

  const mSel = $("cfg-model-preset");
  const models = p.models || [];
  mSel.innerHTML = models
    .map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`)
    .join("") + `<option value="__custom__">Custom model…</option>`;

  if (models.includes(p.selected_model)) {
    mSel.value = p.selected_model;
    $("cfg-model-custom").value = "";
  } else {
    mSel.value = "__custom__";
    $("cfg-model-custom").value = p.selected_model || "";
  }

  $("cfg-baseurl-wrap").classList.toggle("hidden", !p.supports_base_url);
  $("cfg-base-url").value = p.base_url || p.default_base_url || "";
  $("cfg-key-hint").textContent = p.api_key_hint || "";

  const ks = $("cfg-key-status");
  if (!p.requires_api_key && !p.key_present) {
    ks.className = "badge badge-ok";
    ks.textContent = "Optional";
  } else if (p.key_present) {
    ks.className = "badge badge-ok";
    ks.textContent = `Configured (${p.key_source})`;
  } else {
    ks.className = "badge badge-warn";
    ks.textContent = "Missing key";
  }
}

$("cfg-provider").addEventListener("change", renderSelectedProvider);
$("cfg-model-preset").addEventListener("change", () => {
  if ($("cfg-model-preset").value !== "__custom__") $("cfg-model-custom").value = "";
});

async function saveProviderSettings() {
  const backend = $("cfg-provider").value;
  const customModel = $("cfg-model-custom").value.trim();
  const presetModel = $("cfg-model-preset").value;
  const model = customModel || (presetModel !== "__custom__" ? presetModel : "");
  const baseUrl = $("cfg-base-url").value.trim();
  const apiKey = $("cfg-api-key").value.trim();
  const strategy = $("cfg-strategy").value;
  const profile = $("cfg-profile").value;

  const body = { backend, model, strategy, profile };
  if (!$("cfg-baseurl-wrap").classList.contains("hidden")) body.base_url = baseUrl;
  if (apiKey) body.api_key = apiKey;

  try {
    await api("/api/providers/config", { method: "POST", body: JSON.stringify(body) });
    $("cfg-api-key").value = "";
    await refreshProviders();
    toast(`Saved ${backend} settings`);
  } catch (err) {
    toast(err.message, "err");
  }
}

// -- Vault, Policy & Grants ------------------------------------------------ //

async function refreshVaultAndPolicy() {
  try {
    const [v, p, g] = await Promise.all([api("/api/vault"), api("/api/policy"), api("/api/grants")]);
    state.policy = p;
    renderHostStatus();
    renderVaultList(v.secrets || []);
    renderPolicy(p);
    renderGrants(g.grants || []);
  } catch (err) {
    toast(err.message, "err");
  }
}

function renderVaultList(secrets) {
  const box = $("vault-list");
  if (!secrets.length) {
    box.innerHTML = `<div class="empty-state">No secrets saved.</div>`;
    return;
  }
  box.innerHTML = secrets
    .map(
      (s) => `<div class="item-row row between gap-xs">
        <div>
          <span class="strong mono">${escapeHtml(s.name)}</span>
          <span class="badge badge-muted">${escapeHtml(s.category)}</span>
          <div class="tiny muted mono">${escapeHtml(s.origin)}</div>
        </div>
        <button class="btn btn-danger btn-sm" data-del-origin="${escapeHtml(s.origin)}" data-del-name="${escapeHtml(s.name)}">Delete</button>
      </div>`
    )
    .join("");
  box.querySelectorAll("[data-del-name]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(
        `/api/vault?origin=${encodeURIComponent(btn.dataset.delOrigin)}&name=${encodeURIComponent(btn.dataset.delName)}`,
        { method: "DELETE" }
      );
      toast("Secret deleted");
      refreshVaultAndPolicy();
    });
  });
}

function renderPolicy(p) {
  const box = $("allowed-list");
  const list = p.allowed_origins || [];
  box.innerHTML = list.length
    ? list
        .map(
          (o) => `<span class="chip allow">${escapeHtml(o)} <button data-rm-origin="${escapeHtml(o)}" title="Remove">×</button></span>`
        )
        .join("")
    : `<span class="tiny muted">Empty — denies credential egress everywhere.</span>`;

  box.querySelectorAll("[data-rm-origin]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const next = list.filter((x) => x !== btn.dataset.rmOrigin);
      await api("/api/policy", { method: "POST", body: JSON.stringify({ allowed_origins: next }) });
      refreshVaultAndPolicy();
    });
  });

  const tGrid = $("tiers-grid");
  const tiers = p.tiers || {};
  tGrid.innerHTML = ["READ", "WRITE", "SENSITIVE", "DESTRUCTIVE", "EGRESS"]
    .map((tier) => {
      const val = tiers[tier] || "approve";
      const allowOpt = tier === "EGRESS" ? "" : `<option value="allow" ${val === "allow" ? "selected" : ""}>allow</option>`;
      return `<div class="tier-row">
        <span class="mono strong">${tier}</span>
        <select data-tier="${tier}">
          ${allowOpt}
          <option value="approve" ${val === "approve" ? "selected" : ""}>approve</option>
          <option value="deny" ${val === "deny" ? "selected" : ""}>deny</option>
        </select>
      </div>`;
    })
    .join("");
  tGrid.querySelectorAll("[data-tier]").forEach((sel) => {
    sel.addEventListener("change", async () => {
      try {
        const nextTiers = { ...tiers, [sel.dataset.tier]: sel.value };
        await api("/api/policy", { method: "POST", body: JSON.stringify({ tiers: nextTiers }) });
        toast(`${sel.dataset.tier} → ${sel.value}`);
        refreshVaultAndPolicy();
      } catch (err) {
        toast(err.message, "err");
        refreshVaultAndPolicy();
      }
    });
  });
}

function renderGrants(grants) {
  const box = $("grants-list");
  if (!grants.length) {
    box.innerHTML = `<div class="empty-state">No active grants.</div>`;
    return;
  }
  box.innerHTML = grants
    .map(
      (g) => `<div class="item-row row between gap-xs">
        <span class="tiny mono">${escapeHtml(g.description)}</span>
        <button class="link-btn tiny danger-text" data-revoke-origin="${escapeHtml(g.origin)}">Revoke</button>
      </div>`
    )
    .join("");
  box.querySelectorAll("[data-revoke-origin]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(`/api/grants?origin=${encodeURIComponent(btn.dataset.revokeOrigin)}`, { method: "DELETE" });
      refreshVaultAndPolicy();
    });
  });
}

// -- Reports --------------------------------------------------------------- //

async function refreshReports() {
  const data = await api("/api/reports");
  const list = data.reports || [];
  const box = $("reports-list");
  if (!list.length) {
    box.innerHTML = `<div class="empty-state">No reports yet.</div>`;
    return;
  }
  box.innerHTML = list
    .map(
      (r) => `<div class="item-row row between gap-xs">
        <div class="tiny">
          <div class="strong mono">${escapeHtml(r.task_id || r.run_id || "report")}</div>
          <div class="muted">${r.success ? "✓" : "✕"} ${r.steps || 0} step(s) · ${r.exposure_count ?? 0} exposed</div>
        </div>
        ${
          r.markdown
            ? `<button class="btn btn-secondary btn-sm" data-open-report="${escapeHtml(String(r.markdown).split(/[\\/]/).pop())}">View</button>`
            : ""
        }
      </div>`
    )
    .join("");
  box.querySelectorAll("[data-open-report]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const rep = await api(`/api/reports/${encodeURIComponent(btn.dataset.openReport)}`);
      const v = $("report-viewer");
      v.textContent = rep.markdown;
      v.classList.remove("hidden");
    });
  });
}

// -- Voice Control (Web Speech API) ---------------------------------------- //

const SpeechRecognitionCtor = window.SpeechRecognition || window.webkitSpeechRecognition;
let recognition = null;
let apprRecognition = null;
let voiceListening = false;
let apprVoiceListening = false;
let voiceBaseText = "";

function stopSpeech() {
  try {
    if ("speechSynthesis" in window) window.speechSynthesis.cancel();
  } catch (_) {}
}

function speakText(text, onDone = null) {
  if (!("speechSynthesis" in window) || !text) {
    if (onDone) onDone();
    return;
  }
  stopSpeech();
  stopJarvisLoop();
  isSpeaking = true;
  if (state.jarvisEnabled) setJarvisOrb("speaking", "Jarvis Speaking");

  let done = false;
  let fallbackTimer = null;
  const finish = () => {
    if (done) return;
    done = true;
    clearTimeout(fallbackTimer);
    isSpeaking = false;
    if (state.jarvisEnabled && !approvalResolver && !state.running) {
      setJarvisOrb("listening", "Jarvis Listening");
    }
    if (onDone) onDone();
  };

  // Chromium side panels can drop speechSynthesis onend/onerror events.
  // Guarantee we always resume listening even if TTS stalls.
  const maxWaitMs = Math.min(7000, Math.max(1500, text.length * 80));
  fallbackTimer = setTimeout(finish, maxWaitMs);

  try {
    const utter = new SpeechSynthesisUtterance(text);
    utter.rate = 1.06;
    utter.onend = finish;
    utter.onerror = finish;
    window.speechSynthesis.speak(utter);
    if (window.speechSynthesis.paused) {
      window.speechSynthesis.resume();
    }
  } catch (_) {
    finish();
  }
}

function checkTaskForSecretHint(text) {
  const looksLikeSecret = looksLikeSpokenSecret(text);
  $("task-secret-warning").classList.toggle("hidden", !looksLikeSecret);
  return looksLikeSecret;
}

// -- Jarvis Wake-Word Engine & Orb UI -------------------------------------- //

let jarvisRecognition = null;
let jarvisListening = false;
let jarvisCommandWindowUntil = 0;
let jarvisRestartTimer = null;
let isSpeaking = false;

function playChime(kind = "wake") {
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain);
    gain.connect(ctx.destination);
    const now = ctx.currentTime;

    if (kind === "wake") {
      osc.type = "sine";
      osc.frequency.setValueAtTime(520, now);
      osc.frequency.exponentialRampToValueAtTime(880, now + 0.14);
      gain.gain.setValueAtTime(0.08, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.18);
      osc.start(now);
      osc.stop(now + 0.2);
    } else if (kind === "done") {
      osc.type = "triangle";
      osc.frequency.setValueAtTime(587, now);
      osc.frequency.setValueAtTime(880, now + 0.09);
      gain.gain.setValueAtTime(0.07, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.26);
      osc.start(now);
      osc.stop(now + 0.28);
    } else if (kind === "alert") {
      osc.type = "square";
      osc.frequency.setValueAtTime(640, now);
      osc.frequency.setValueAtTime(480, now + 0.1);
      gain.gain.setValueAtTime(0.05, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
      osc.start(now);
      osc.stop(now + 0.26);
    }
    osc.onended = () => ctx.close().catch(() => {});
  } catch (_) {}
}

function setJarvisOrb(mode, label, heardText = null) {
  const orb = $("jarvis-orb");
  const title = $("jarvis-state-label");
  const pill = $("jarvis-mode-pill");
  const toggleBtn = $("btn-jarvis-toggle");
  if (!orb) return;

  orb.className = `jarvis-orb ${mode}`;
  if (title && label) title.textContent = label;
  if (pill) {
    if (state.jarvisEnabled) {
      pill.textContent = "ON";
      pill.className = "badge badge-ok";
    } else {
      pill.textContent = "OFF";
      pill.className = "badge badge-muted";
    }
  }
  if (toggleBtn) {
    toggleBtn.textContent = state.jarvisEnabled ? "Auto ON" : "Auto";
    toggleBtn.classList.toggle("active", state.jarvisEnabled);
  }
  if (heardText !== null && $("jarvis-heard")) {
    $("jarvis-heard").textContent = heardText;
  }
}

function stopJarvisLoop() {
  clearTimeout(jarvisRestartTimer);
  jarvisRestartTimer = null;
  if (jarvisRecognition) {
    try {
      jarvisRecognition.onend = null;
      jarvisRecognition.stop();
    } catch (_) {}
    jarvisRecognition = null;
  }
  jarvisListening = false;
}

function resumeJarvisSoon(delayMs = 350) {
  clearTimeout(jarvisRestartTimer);
  if (!state.jarvisEnabled || approvalResolver || apprVoiceListening || voiceListening || isSpeaking) {
    return;
  }
  jarvisRestartTimer = setTimeout(() => {
    if (state.jarvisEnabled && !jarvisListening && !approvalResolver && !apprVoiceListening && !voiceListening && !isSpeaking) {
      startJarvisLoop();
    }
  }, delayMs);
}

async function executeJarvisCommand(rawCmd) {
  const parsed = parseJarvisCommand(rawCmd);
  if (!parsed) return;

  if (parsed.type === "ui") {
    if (parsed.target === "stop") {
      if (state.running) $("btn-stop").click();
      speakText("Stopped.");
      return;
    }
    if (parsed.target === "run") {
      if (!state.running) runAgent();
      return;
    }
    if (parsed.target === "clear") {
      $("task-input").value = "";
      checkTaskForSecretHint("");
      speakText(parsed.speak);
      return;
    }
    if (parsed.target === "inspect") {
      inspectCurrentTab();
      speakText(parsed.speak);
      return;
    }
    if (parsed.target === "status") {
      const host = state.currentHost || "no web page";
      const r = state.lastPrivacyReport;
      const summary = r
        ? `On ${host}. ${r.detections_total || 0} sensitive items detected, ${r.reduction_pct || 0} percent tokens saved, boundary ${r.boundary?.passed ? "enforced" : "blocked"}.`
        : `On ${host}. Say inspect page to run a privacy scan.`;
      speakText(summary, () => resumeJarvisSoon());
      return;
    }
    if (parsed.target === "tab_privacy") switchTab("privacy");
    if (parsed.target === "tab_vault") switchTab("vault");
    if (parsed.target === "tab_settings") switchTab("settings");
    if (parsed.target === "tab_agent") switchTab("agent");
    if (parsed.target === "overlay_on") {
      $("toggle-overlay").checked = true;
      $("toggle-overlay").dispatchEvent(new Event("change"));
    }
    if (parsed.target === "overlay_off") {
      $("toggle-overlay").checked = false;
      $("toggle-overlay").dispatchEvent(new Event("change"));
    }
    if (parsed.speak) speakText(parsed.speak, () => resumeJarvisSoon());
    return;
  }

  if (parsed.type === "browser") {
    setJarvisOrb("thinking", "Executing…", `→ ${rawCmd}`);
    const res = await bg({ type: "EXECUTE_ACTION", command: parsed.command });
    if (res && res.ok) {
      appendLog(`Voice nav: ${rawCmd}`, res.detail || "", "ok");
      await refreshTabHost();
      if (parsed.speak) speakText(parsed.speak, () => resumeJarvisSoon());
      else resumeJarvisSoon();
    } else {
      const msg = (res && (res.detail || res.error)) || "Could not execute command.";
      appendLog(`Voice nav failed: ${rawCmd}`, msg, "err");
      speakText(msg, () => resumeJarvisSoon());
    }
    return;
  }

  if (parsed.type === "agent") {
    if (checkTaskForSecretHint(parsed.task)) {
      appendLog(
        "Blocked spoken secret",
        "Task sounded like a password or card number. Save it in Vault and use [PASSWORD_1] instead.",
        "warn"
      );
      speakText(
        "Safety block. Do not speak passwords or card numbers in the task. Save them in the Vault first.",
        () => resumeJarvisSoon()
      );
      return;
    }
    $("task-input").value = parsed.task;
    if (state.running) {
      speakText("Agent is busy. Say stop first.", () => resumeJarvisSoon());
      return;
    }
    speakText(`On it. ${parsed.task.slice(0, 60)}`);
    runAgent();
  }
}

function startJarvisLoop() {
  if (!SpeechRecognitionCtor) {
    toast("Voice recognition is not supported in this browser.", "err");
    return;
  }
  if (!state.jarvisEnabled || jarvisListening || approvalResolver || voiceListening || apprVoiceListening) {
    return;
  }

  jarvisRecognition = new SpeechRecognitionCtor();
  jarvisRecognition.lang = navigator.language || "en-US";
  jarvisRecognition.interimResults = true;
  jarvisRecognition.continuous = true;

  jarvisRecognition.onstart = () => {
    jarvisListening = true;
    setJarvisOrb("listening", "Jarvis Listening", 'Say "Hey Jarvis, …"');
  };

  jarvisRecognition.onresult = (event) => {
    for (let i = event.resultIndex; i < event.results.length; i += 1) {
      const res = event.results[i];
      const text = (res[0] && res[0].transcript ? res[0].transcript : "").trim();
      if (!text) continue;
      if ($("jarvis-heard")) $("jarvis-heard").textContent = `"${text}"`;
      if (!res.isFinal) continue;

      const inWindow = Date.now() < jarvisCommandWindowUntil;
      const wake = extractWakeCommand(text);

      // While running, always honour direct "stop".
      if (state.running && /^(?:hey\s+jarvis\s+)?(?:stop|halt|abort)(?:\s+agent)?[.!?]?$/i.test(text)) {
        jarvisCommandWindowUntil = 0;
        $("btn-stop").click();
        return;
      }

      if (wake.woken) {
        playChime("wake");
        if (wake.command) {
          jarvisCommandWindowUntil = 0;
          executeJarvisCommand(wake.command);
        } else {
          jarvisCommandWindowUntil = Date.now() + 8000;
          setJarvisOrb("listening", "Listening for command…", "Go ahead — speak your command");
          speakText("Yes?", () => resumeJarvisSoon());
        }
        return;
      }

      if (inWindow) {
        jarvisCommandWindowUntil = 0;
        executeJarvisCommand(text);
        return;
      }

      // If the user spoke a phrase without the wake word, remind them visibly.
      if ($("jarvis-heard")) {
        $("jarvis-heard").textContent = `Heard "${text}" — say "Hey Jarvis, ..."`;
      }
    }
  };

  jarvisRecognition.onerror = (event) => {
    if (event.error === "not-allowed" || event.error === "service-not-allowed") {
      state.jarvisEnabled = false;
      chrome.storage.local.set({ jarvisEnabled: false });
      stopJarvisLoop();
      setJarvisOrb("standby", "Mic Blocked", "Grant microphone access in the opened tab");
      chrome.tabs.create({ url: chrome.runtime.getURL("mic_grant.html") });
      return;
    }
    if (event.error === "audio-capture") {
      state.jarvisEnabled = false;
      chrome.storage.local.set({ jarvisEnabled: false });
      stopJarvisLoop();
      setJarvisOrb("standby", "No Microphone", "Check that a microphone is connected and selected");
      return;
    }
    if (event.error === "network") {
      setJarvisOrb("listening", "Speech Network Error", "Retrying Chrome speech service…");
    }
  };

  jarvisRecognition.onend = () => {
    jarvisListening = false;
    jarvisRecognition = null;
    if (state.jarvisEnabled) resumeJarvisSoon(400);
    else setJarvisOrb("standby", "Jarvis Standby", 'Click orb to enable "Hey Jarvis" / "Hey Cloak"');
  };

  try {
    jarvisRecognition.start();
  } catch (_) {
    jarvisListening = false;
    resumeJarvisSoon(800);
  }
}

let pttRecognition = null;
let pttListening = false;

function stopPushToTalk() {
  if (pttRecognition && pttListening) {
    try {
      pttRecognition.stop();
    } catch (_) {}
  }
  pttListening = false;
  const btn = $("btn-jarvis-talk");
  if (btn) btn.classList.remove("listening");
}

function startPushToTalk() {
  if (!SpeechRecognitionCtor) {
    toast("Voice recognition is not supported in this browser.", "err");
    return;
  }
  if (approvalResolver) {
    if (apprVoiceListening) stopApprovalVoice();
    else if (state.pendingApproval) startApprovalVoice(state.pendingApproval);
    return;
  }
  if (pttListening) {
    stopPushToTalk();
    return;
  }
  stopVoice();
  stopJarvisLoop();
  stopSpeech();

  const btn = $("btn-jarvis-talk");
  pttRecognition = new SpeechRecognitionCtor();
  pttRecognition.lang = navigator.language || "en-US";
  pttRecognition.interimResults = true;
  pttRecognition.continuous = false;
  let captured = "";
  let handled = false;

  pttRecognition.onstart = () => {
    pttListening = true;
    playChime("wake");
    if (btn) btn.classList.add("listening");
    setJarvisOrb("listening", "Listening…", "Speak your command (no wake word)…");
  };

  pttRecognition.onresult = (event) => {
    let text = "";
    for (let i = 0; i < event.results.length; i += 1) {
      text += event.results[i][0].transcript + " ";
    }
    captured = text.trim();
    if ($("jarvis-heard")) $("jarvis-heard").textContent = `"${captured}"`;
    const isFinal = event.results[event.results.length - 1]?.isFinal;
    if (isFinal && captured && !handled) {
      handled = true;
      stopPushToTalk();
      const wake = extractWakeCommand(captured);
      const cmd = wake.woken && wake.command ? wake.command : captured;
      executeJarvisCommand(cmd);
    }
  };

  pttRecognition.onerror = (event) => {
    stopPushToTalk();
    if (event.error === "not-allowed" || event.error === "service-not-allowed") {
      setJarvisOrb("standby", "Mic Blocked", "Grant microphone access in the opened tab");
      chrome.tabs.create({ url: chrome.runtime.getURL("mic_grant.html") });
    } else if (event.error === "audio-capture") {
      setJarvisOrb("standby", "No Microphone", "Check that a microphone is connected");
    } else if (event.error === "no-speech") {
      setJarvisOrb(state.jarvisEnabled ? "listening" : "standby", "No speech heard", "Click Talk (or Alt+J) and try again");
    } else if (event.error !== "aborted") {
      setJarvisOrb("standby", "Voice error", `Error: ${event.error}`);
    }
    if (state.jarvisEnabled) resumeJarvisSoon(600);
  };

  pttRecognition.onend = () => {
    const leftover = captured;
    stopPushToTalk();
    if (!handled && leftover) {
      handled = true;
      const wake = extractWakeCommand(leftover);
      executeJarvisCommand(wake.woken && wake.command ? wake.command : leftover);
    } else if (!handled) {
      setJarvisOrb(state.jarvisEnabled ? "listening" : "standby", state.jarvisEnabled ? "Jarvis Listening" : "Jarvis Standby");
      if (state.jarvisEnabled) resumeJarvisSoon(500);
    }
  };

  try {
    pttRecognition.start();
  } catch (err) {
    stopPushToTalk();
    setJarvisOrb("standby", "Mic error", err.message);
  }
}

async function setJarvisEnabled(enabled) {
  state.jarvisEnabled = Boolean(enabled);
  await chrome.storage.local.set({ jarvisEnabled: state.jarvisEnabled });
  if (state.jarvisEnabled) {
    stopVoice();
    playChime("wake");
    jarvisCommandWindowUntil = Date.now() + 8000;
    setJarvisOrb("listening", "Jarvis Listening", 'Say any command (or "Hey Jarvis, …")');
    startJarvisLoop();
    toast('Jarvis mode ON — speak a command now or say "Hey Jarvis, …"');
  } else {
    jarvisCommandWindowUntil = 0;
    stopJarvisLoop();
    stopSpeech();
    setJarvisOrb("standby", "Jarvis Standby", 'Click orb to enable "Hey Jarvis" / "Hey Cloak"');
    toast("Jarvis mode OFF");
  }
}

$("task-input").addEventListener("input", (e) => checkTaskForSecretHint(e.target.value));

function setVoiceUI(listening, statusText = "") {
  voiceListening = listening;
  $("btn-voice").classList.toggle("listening", listening);
  $("btn-voice").title = listening ? "Stop listening" : "Speak task (voice control)";
  $("voice-status").textContent = statusText;
}

function stopVoice() {
  if (recognition && voiceListening) {
    try {
      recognition.stop();
    } catch (_) {}
  }
  setVoiceUI(false, "");
}

function stopApprovalVoice() {
  if (apprRecognition && apprVoiceListening) {
    try {
      apprRecognition.stop();
    } catch (_) {}
  }
  apprVoiceListening = false;
  const btn = $("btn-appr-voice");
  if (btn) {
    btn.classList.remove("listening");
    btn.textContent = "Mic";
  }
}

function startApprovalVoice(stepRes) {
  if (!SpeechRecognitionCtor || !approvalResolver) return;
  stopVoice();
  stopApprovalVoice();
  stopSpeech();

  const btn = $("btn-appr-voice");
  const statusEl = $("appr-voice-status");
  apprRecognition = new SpeechRecognitionCtor();
  apprRecognition.lang = navigator.language || "en-US";
  apprRecognition.interimResults = true;
  apprRecognition.continuous = false;

  apprRecognition.onstart = () => {
    apprVoiceListening = true;
    btn.classList.add("listening");
    btn.textContent = "Listening…";
    statusEl.textContent = "Listening for approval decision…";
  };

  apprRecognition.onresult = (event) => {
    let text = "";
    for (let i = event.resultIndex; i < event.results.length; i += 1) {
      text += event.results[i][0].transcript + " ";
    }
    text = text.trim();
    statusEl.textContent = `Heard: "${text}"`;

    const isFinal = event.results[event.results.length - 1].isFinal;
    if (!isFinal) return;

    const parsed = parseApprovalCommand(text, Boolean(stepRes.rememberable));
    if (!parsed) {
      statusEl.textContent = `Didn't catch command ("${text}"). Click Mic to retry.`;
      return;
    }
    if (parsed.error) {
      statusEl.textContent = parsed.error;
      speakText(parsed.error, () => {
        if (approvalResolver) startApprovalVoice(stepRes);
      });
      return;
    }
    toast(`Voice approval: ${parsed.decision}`);
    resolveApproval(parsed.decision);
  };

  apprRecognition.onerror = (event) => {
    stopApprovalVoice();
    if (event.error === "not-allowed" || event.error === "service-not-allowed") {
      statusEl.textContent = "Mic blocked — opening permission tab…";
      chrome.tabs.create({ url: chrome.runtime.getURL("mic_grant.html") });
    } else if (event.error === "no-speech") {
      statusEl.textContent = "No speech heard — click Mic or press a button.";
    }
  };

  apprRecognition.onend = () => {
    stopApprovalVoice();
  };

  try {
    apprRecognition.start();
  } catch (err) {
    stopApprovalVoice();
    statusEl.textContent = `Mic error: ${err.message}`;
  }
}

function toggleVoice() {
  if (!SpeechRecognitionCtor) {
    toast("Voice input is not supported in this browser.", "err");
    return;
  }
  if (approvalResolver) {
    if (apprVoiceListening) stopApprovalVoice();
    else if (state.pendingApproval) startApprovalVoice(state.pendingApproval);
    return;
  }
  if (voiceListening) {
    stopVoice();
    return;
  }

  recognition = new SpeechRecognitionCtor();
  recognition.lang = navigator.language || "en-US";
  recognition.interimResults = true;
  recognition.continuous = true;
  voiceBaseText = $("task-input").value.trim();
  let finalTranscript = "";

  recognition.onstart = () => {
    setVoiceUI(true, "Listening…");
  };

  recognition.onresult = (event) => {
    let interim = "";
    for (let i = event.resultIndex; i < event.results.length; i += 1) {
      const piece = event.results[i][0].transcript;
      if (event.results[i].isFinal) {
        finalTranscript += piece + " ";
      } else {
        interim += piece;
      }
    }
    const spoken = (finalTranscript + interim).trim();
    const cleanedFinal = finalTranscript.trim().replace(/[.!?]+$/, "").trim();

    // Direct standalone voice commands.
    if (/^(stop agent|stop)$/i.test(cleanedFinal) && state.running) {
      stopVoice();
      $("btn-stop").click();
      return;
    }
    if (/^(inspect page|inspect)$/i.test(cleanedFinal) && !state.running) {
      stopVoice();
      inspectCurrentTab();
      return;
    }
    if (/^(clear task|clear)$/i.test(cleanedFinal) && !state.running) {
      $("task-input").value = "";
      checkTaskForSecretHint("");
      voiceBaseText = "";
      finalTranscript = "";
      toast("Task cleared");
      return;
    }
    if (/^(run agent|start agent|run)$/i.test(cleanedFinal) && !state.running && voiceBaseText) {
      stopVoice();
      toast("Voice command: running agent");
      runAgent();
      return;
    }

    const combined = voiceBaseText ? `${voiceBaseText} ${spoken}`.trim() : spoken;
    $("task-input").value = combined;
    checkTaskForSecretHint(combined);

    // Hands-free shortcut: ending with "run agent" or "start agent" starts it.
    if (/\b(run agent|start agent)\s*[.!?]?$/i.test(finalTranscript.trim())) {
      const cleaned = combined.replace(/\b(run agent|start agent)\s*[.!?]?$/i, "").trim();
      $("task-input").value = cleaned;
      checkTaskForSecretHint(cleaned);
      stopVoice();
      if (cleaned && !state.running) {
        toast("Voice command: running agent");
        runAgent();
      }
    }
  };

  recognition.onerror = (event) => {
    if (event.error === "not-allowed" || event.error === "service-not-allowed") {
      setVoiceUI(false, "Mic blocked");
      toast("Opening microphone permission tab…", "err");
      chrome.tabs.create({ url: chrome.runtime.getURL("mic_grant.html") });
    } else if (event.error === "no-speech") {
      setVoiceUI(false, "");
    } else if (event.error !== "aborted") {
      setVoiceUI(false, "");
      toast(`Voice error: ${event.error}`, "err");
    }
  };

  recognition.onend = () => {
    setVoiceUI(false, "");
  };

  try {
    recognition.start();
  } catch (err) {
    setVoiceUI(false, "");
    toast(`Could not start microphone: ${err.message}`, "err");
  }
}

// -- Event bindings -------------------------------------------------------- //

$("jarvis-orb").addEventListener("click", startPushToTalk);
$("btn-jarvis-talk").addEventListener("click", startPushToTalk);
$("btn-jarvis-toggle").addEventListener("click", () => setJarvisEnabled(!state.jarvisEnabled));
document.addEventListener("keydown", (e) => {
  if (e.altKey && (e.key === "j" || e.key === "J")) {
    e.preventDefault();
    startPushToTalk();
  }
});
$("btn-voice").addEventListener("click", () => {
  if (state.jarvisEnabled) stopJarvisLoop();
  toggleVoice();
});
$("btn-appr-voice").addEventListener("click", () => {
  if (apprVoiceListening) stopApprovalVoice();
  else if (state.pendingApproval) startApprovalVoice(state.pendingApproval);
});
$("toggle-voice-auto").addEventListener("change", async (e) => {
  state.voiceAuto = e.target.checked;
  await chrome.storage.local.set({ voiceAuto: state.voiceAuto });
  toast(
    state.voiceAuto
      ? "Hands-free voice enabled (speaks & listens for approvals)"
      : "Hands-free voice disabled"
  );
});
$("btn-run").addEventListener("click", () => {
  if (voiceListening) stopVoice();
  runAgent();
});
$("btn-stop").addEventListener("click", () => {
  state.stopRequested = true;
  if (approvalResolver) resolveApproval("deny");
  stopApprovalVoice();
  stopSpeech();
  toast("Stopping after current step…");
});
$("btn-inspect").addEventListener("click", inspectCurrentTab);
$("live-privacy-pill")?.addEventListener("click", () => switchTab("privacy"));
$("btn-clear-log").addEventListener("click", () => {
  $("activity-log").innerHTML = welcomeHtml;
  bindStarterChips();
});

function bindStarterChips() {
  document.querySelectorAll(".starter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      if (chip.dataset.action === "inspect") {
        inspectCurrentTab();
        return;
      }
      if (chip.dataset.prompt) {
        $("task-input").value = chip.dataset.prompt;
        runAgent();
      }
    });
  });
}

// Auto-grow composer textarea & Enter to send (Shift+Enter for newline).
$("task-input").addEventListener("input", () => {
  const ta = $("task-input");
  ta.style.height = "auto";
  ta.style.height = `${Math.min(110, ta.scrollHeight)}px`;
});
$("task-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    if (!state.running) $("btn-run").click();
  }
});
$("btn-goto-settings").addEventListener("click", () => switchTab("settings"));
$("toggle-overlay").addEventListener("change", async (e) => {
  state.overlayEnabled = e.target.checked;
  await chrome.storage.local.set({ overlayEnabled: state.overlayEnabled });
  bg({
    type: "SET_OVERLAY",
    tabId: state.reportTabId,
    enabled: state.overlayEnabled,
    hints: (state.lastPrivacyReport && state.lastPrivacyReport.overlay_hints) || [],
  }).catch(() => {});
});
$("btn-copy-payload").addEventListener("click", async () => {
  const txt = $("payload-view").textContent || "";
  await navigator.clipboard.writeText(txt);
  toast("Copied sanitized payload");
});
$("btn-detect-test").addEventListener("click", async () => {
  const text = $("detect-input").value;
  if (!text) return;
  try {
    const res = await api("/api/detect", {
      method: "POST",
      body: JSON.stringify({ text, profile: state.profile }),
    });
    $("detect-output").textContent = `${res.detections} hit(s) → ${res.cloaked_text}`;
  } catch (err) {
    toast(err.message, "err");
  }
});

$("btn-connect").addEventListener("click", async () => {
  await savePrefs();
  await connectBridge(false);
});
$("btn-save-provider").addEventListener("click", saveProviderSettings);
$("btn-fetch-models").addEventListener("click", async () => {
  const backend = $("cfg-provider").value;
  const btn = $("btn-fetch-models");
  btn.disabled = true;
  btn.textContent = "Loading…";
  try {
    const res = await api(`/api/providers/models?backend=${encodeURIComponent(backend)}`);
    const models = res.models || [];
    if (!models.length) {
      toast("No chat models returned for this provider.", "err");
      return;
    }
    const p = state.providers.find((x) => x.name === backend);
    if (p) p.models = models;
    const mSel = $("cfg-model-preset");
    mSel.innerHTML =
      models.map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`).join("") +
      `<option value="__custom__">Custom model…</option>`;
    if (p && models.includes(p.selected_model)) {
      mSel.value = p.selected_model;
    } else {
      mSel.value = models[0];
    }
    toast(`Loaded ${models.length} live model(s) from ${backend}`);
  } catch (err) {
    toast(err.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Refresh live models";
  }
});
$("btn-clear-key").addEventListener("click", async () => {
  const backend = $("cfg-provider").value;
  await api(`/api/providers/key?backend=${encodeURIComponent(backend)}`, { method: "DELETE" });
  toast(`Cleared saved key for ${backend}`);
  refreshProviders();
});
$("btn-refresh-reports").addEventListener("click", () => refreshReports().catch(() => {}));

$("btn-allow-host").addEventListener("click", async () => {
  if (!state.currentHost || !state.policy) return;
  const set = new Set(state.policy.allowed_origins || []);
  set.add(state.currentHost);
  const blocked = (state.policy.blocked_origins || []).filter((x) => x !== state.currentHost);
  await api("/api/policy", {
    method: "POST",
    body: JSON.stringify({ allowed_origins: Array.from(set), blocked_origins: blocked }),
  });
  toast(`Allowlisted ${state.currentHost}`);
  refreshVaultAndPolicy();
});
$("btn-block-host").addEventListener("click", async () => {
  if (!state.currentHost || !state.policy) return;
  const blocked = new Set(state.policy.blocked_origins || []);
  blocked.add(state.currentHost);
  const allowed = (state.policy.allowed_origins || []).filter((x) => x !== state.currentHost);
  await api("/api/policy", {
    method: "POST",
    body: JSON.stringify({ allowed_origins: allowed, blocked_origins: Array.from(blocked) }),
  });
  toast(`Blocked ${state.currentHost}`);
  refreshVaultAndPolicy();
});
$("btn-add-origin").addEventListener("click", async () => {
  const val = $("add-origin-input").value.trim().toLowerCase();
  if (!val || !state.policy) return;
  const set = new Set(state.policy.allowed_origins || []);
  set.add(val);
  await api("/api/policy", { method: "POST", body: JSON.stringify({ allowed_origins: Array.from(set) }) });
  $("add-origin-input").value = "";
  refreshVaultAndPolicy();
});
$("btn-save-secret").addEventListener("click", async () => {
  const origin = $("secret-origin").value.trim();
  const name = $("secret-name").value.trim();
  const category = $("secret-category").value;
  const value = $("secret-value").value;
  if (!origin || !name || !value) return toast("Fill origin, name, and value.", "err");
  try {
    await api("/api/vault", {
      method: "POST",
      body: JSON.stringify({ origin, name, category, value }),
    });
    $("secret-value").value = "";
    toast(`Saved ${name} bound to ${origin}`);
    refreshVaultAndPolicy();
  } catch (err) {
    toast(err.message, "err");
  }
});
$("btn-revoke-all").addEventListener("click", async () => {
  await api("/api/grants", { method: "DELETE" });
  toast("All grants revoked");
  refreshVaultAndPolicy();
});

// Keep active-tab origin badge current when the user switches tabs.
chrome.tabs.onActivated?.addListener(() => refreshTabHost());
chrome.tabs.onUpdated?.addListener((_id, info) => {
  if (info.status === "complete" || info.url) refreshTabHost();
});

// -- Boot ------------------------------------------------------------------ //
(async () => {
  welcomeHtml = $("activity-log").innerHTML;
  bindStarterChips();
  await loadPrefs();
  await refreshTabHost();
  await connectBridge(true);
  if (state.jarvisEnabled) {
    setJarvisOrb("standby", "Ready", "Click orb to resume Auto wake word");
  }
})();

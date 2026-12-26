// CloakAgent MV3 background service worker.
// Opens the side panel on icon click, manages multi-tab browser navigation
// (new_tab, close_tab, switch_tab, go_back, go_forward, reload, search_web),
// ensures content.js is injected into the active tab, and reads authoritative
// tab URLs via chrome.tabs so a page cannot misstate its own origin.

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch(() => {});

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function listWindowTabs() {
  const tabs = await chrome.tabs.query({ currentWindow: true });
  return tabs.map((t, i) => ({
    id: t.id,
    ref: `t${i + 1}`,
    active: Boolean(t.active),
    title: t.title || "",
    url: t.url || "",
  }));
}

function isWebUrl(url) {
  return typeof url === "string" && /^https?:\/\/[^/\s]/i.test(url);
}

function normalizeWebUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (/^https?:\/\//i.test(s)) return s;
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(s)) return `https://${s}`;
  return "";
}

async function ensureContentScript(tabId) {
  try {
    const ping = await chrome.tabs.sendMessage(tabId, { type: "CLOAK_PING" });
    if (ping && ping.ok) return true;
  } catch (_) {
    // Not injected yet — inject below.
  }
  await chrome.scripting.executeScript({
    target: { tabId },
    files: ["content.js"],
  });
  return true;
}

async function waitForTabLoad(tabId, timeoutMs = 12000) {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.status === "complete") return;
  } catch (_) {
    return;
  }
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      chrome.tabs.onUpdated.removeListener(listener);
      resolve();
    }, timeoutMs);
    function listener(updatedId, info) {
      if (updatedId === tabId && info.status === "complete") {
        clearTimeout(timer);
        chrome.tabs.onUpdated.removeListener(listener);
        resolve();
      }
    }
    chrome.tabs.onUpdated.addListener(listener);
  });
}

async function switchTabTarget(tabs, cmd) {
  if (!tabs.length) return { ok: false, detail: "No open tabs." };
  const activeIdx = Math.max(0, tabs.findIndex((t) => t.active));
  const ref = String(cmd.ref || "").trim().toLowerCase();
  const val = String(cmd.value || "").trim().toLowerCase();

  let target = null;
  if (ref) {
    target = tabs.find((t) => t.ref === ref) || null;
  }
  if (!target && (val === "next" || val === "right")) {
    target = tabs[(activeIdx + 1) % tabs.length];
  } else if (!target && (val === "prev" || val === "previous" || val === "left")) {
    target = tabs[(activeIdx - 1 + tabs.length) % tabs.length];
  } else if (!target && val) {
    target =
      tabs.find((t) => t.title.toLowerCase().includes(val)) ||
      tabs.find((t) => t.url.toLowerCase().includes(val)) ||
      null;
  }
  if (!target) {
    return { ok: false, detail: `No matching tab found for ${ref || val || "switch_tab"}.` };
  }
  await chrome.tabs.update(target.id, { active: true });
  return { ok: true, url: target.url, detail: `switched to ${target.ref} (${target.title || "tab"})` };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "GET_ACTIVE_TAB" || msg.type === "GET_TAB") {
        const tab =
          msg.tabId != null
            ? await chrome.tabs.get(msg.tabId).catch(() => null)
            : await getActiveTab();
        sendResponse({
          ok: true,
          tab: tab ? { id: tab.id, url: tab.url || "", title: tab.title || "" } : null,
        });
        return;
      }

      if (msg.type === "GET_TABS") {
        const tabs = await listWindowTabs();
        sendResponse({ ok: true, tabs });
        return;
      }

      const tab = await getActiveTab();

      if (msg.type === "OBSERVE_TAB") {
        const tabs = await listWindowTabs();
        const targetTab =
          msg.tabId != null
            ? await chrome.tabs.get(msg.tabId).catch(() => tab)
            : tab;
        const tabMeta = tabs.map(({ ref, active, title, url }) => ({ ref, active, title, url }));
        if (!targetTab || !targetTab.id) {
          sendResponse({ ok: false, error: "No active browser tab." });
          return;
        }
        // On chrome://, new tab, or restricted pages, return a safe blank
        // observation so the agent can immediately use search_web / navigate / new_tab.
        if (!isWebUrl(targetTab.url)) {
          sendResponse({
            ok: true,
            tabId: targetTab.id,
            restricted: true,
            observation: {
              url: "",
              title: targetTab.title || "Browser Tab",
              dom_text:
                "This is a browser internal or blank page (content cannot be read). Use search_web, navigate, new_tab, or switch_tab to open a website.",
              elements: [],
              tabs: tabMeta,
            },
          });
          return;
        }
        try {
          await ensureContentScript(targetTab.id);
          const obs = await chrome.tabs.sendMessage(targetTab.id, { type: "CLOAK_OBSERVE" });
          // Always stamp authoritative URL from chrome.tabs, not from the DOM.
          sendResponse({
            ok: true,
            tabId: targetTab.id,
            observation: {
              url: targetTab.url,
              title: (obs && obs.title) || targetTab.title || "",
              dom_text: (obs && obs.dom_text) || "",
              elements: (obs && obs.elements) || [],
              tabs: tabMeta,
            },
          });
        } catch (_) {
          // One quick retry after re-injecting in case the extension reloaded
          // or the tab just finished navigating.
          try {
            await new Promise((r) => setTimeout(r, 400));
            await chrome.scripting.executeScript({
              target: { tabId: targetTab.id },
              files: ["content.js"],
            });
            const obs = await chrome.tabs.sendMessage(targetTab.id, { type: "CLOAK_OBSERVE" });
            sendResponse({
              ok: true,
              tabId: targetTab.id,
              observation: {
                url: targetTab.url,
                title: (obs && obs.title) || targetTab.title || "",
                dom_text: (obs && obs.dom_text) || "",
                elements: (obs && obs.elements) || [],
                tabs: tabMeta,
              },
            });
          } catch (retryErr) {
            // Truly still loading or restricted (e.g. Chrome Web Store).
            sendResponse({
              ok: true,
              tabId: targetTab.id,
              restricted: true,
              observation: {
                url: targetTab.url,
                title: targetTab.title || "Loading Page",
                dom_text:
                  "Page content is temporarily unavailable (still loading or restricted). Use wait, search_web, navigate, or switch_tab.",
                elements: [],
                tabs: tabMeta,
              },
            });
          }
        }
        return;
      }

      if (msg.type === "SET_OVERLAY") {
        if (!tab || !tab.id || !isWebUrl(tab.url)) {
          sendResponse({ ok: false, error: "Not a web page." });
          return;
        }
        await ensureContentScript(tab.id);
        const res = await chrome.tabs.sendMessage(tab.id, {
          type: "CLOAK_OVERLAY",
          enabled: Boolean(msg.enabled),
          hints: msg.hints || [],
        });
        sendResponse({ ok: true, res });
        return;
      }

      if (msg.type === "EXECUTE_ACTION") {
        const cmd = msg.command || {};
        const action = String(cmd.action || "").toLowerCase();

        // Multi-tab & browser-level actions work even on chrome:// pages!
        if (action === "new_tab") {
          const url = cmd.url ? normalizeWebUrl(cmd.url) : "";
          if (cmd.url && !isWebUrl(url)) {
            sendResponse({ ok: false, detail: "Only http and https addresses can be opened." });
            return;
          }
          const created = await chrome.tabs.create(url ? { url, active: true } : { active: true });
          if (url && created.id) await waitForTabLoad(created.id);
          sendResponse({ ok: true, url: url || created.url || "", detail: url ? `opened new tab` : "opened blank tab" });
          return;
        }

        if (action === "close_tab") {
          const tabs = await listWindowTabs();
          let target = tab;
          if (cmd.ref) {
            const match = tabs.find((t) => t.ref === String(cmd.ref).toLowerCase());
            if (match) target = match;
          }
          if (!target || !target.id) {
            sendResponse({ ok: false, detail: "No tab to close." });
            return;
          }
          await chrome.tabs.remove(target.id);
          const next = await getActiveTab();
          sendResponse({ ok: true, url: (next && next.url) || "", detail: "closed tab" });
          return;
        }

        if (action === "switch_tab") {
          const tabs = await listWindowTabs();
          const res = await switchTabTarget(tabs, cmd);
          sendResponse(res);
          return;
        }

        if (action === "search_web") {
          const query = String(cmd.value || "").trim();
          if (!query) {
            sendResponse({ ok: false, detail: "search_web requires a query." });
            return;
          }
          const searchUrl = `https://www.google.com/search?q=${encodeURIComponent(query)}`;
          if (tab && tab.id && isWebUrl(tab.url) && cmd.new_tab !== true) {
            await chrome.tabs.update(tab.id, { url: searchUrl });
            await waitForTabLoad(tab.id);
          } else {
            const created = await chrome.tabs.create({ url: searchUrl, active: true });
            if (created.id) await waitForTabLoad(created.id);
          }
          sendResponse({ ok: true, url: searchUrl, detail: `searched for ${query}` });
          return;
        }

        if (!tab || !tab.id) {
          sendResponse({ ok: false, detail: "No active browser tab." });
          return;
        }

        if (action === "navigate") {
          const targetUrl = normalizeWebUrl(cmd.url);
          if (!isWebUrl(targetUrl)) {
            sendResponse({
              ok: false,
              detail: "Only http and https addresses can be opened.",
            });
            return;
          }
          if (isWebUrl(tab.url)) {
            await chrome.tabs.update(tab.id, { url: targetUrl });
            await waitForTabLoad(tab.id);
          } else {
            const created = await chrome.tabs.create({ url: targetUrl, active: true });
            if (created.id) await waitForTabLoad(created.id);
          }
          sendResponse({ ok: true, url: targetUrl, detail: "navigated" });
          return;
        }

        if (action === "go_back") {
          await chrome.tabs.goBack(tab.id);
          await waitForTabLoad(tab.id);
          const after = await chrome.tabs.get(tab.id);
          sendResponse({ ok: true, url: after.url || "", detail: "went back" });
          return;
        }

        if (action === "go_forward") {
          await chrome.tabs.goForward(tab.id);
          await waitForTabLoad(tab.id);
          const after = await chrome.tabs.get(tab.id);
          sendResponse({ ok: true, url: after.url || "", detail: "went forward" });
          return;
        }

        if (action === "reload") {
          await chrome.tabs.reload(tab.id);
          await waitForTabLoad(tab.id);
          const after = await chrome.tabs.get(tab.id);
          sendResponse({ ok: true, url: after.url || "", detail: "reloaded" });
          return;
        }

        if (action === "wait") {
          const ms = Math.max(0, Math.min(5000, parseInt(cmd.value || "600", 10) || 600));
          await new Promise((r) => setTimeout(r, ms));
          sendResponse({ ok: true, url: tab.url, detail: `waited ${ms}ms` });
          return;
        }

        if (!isWebUrl(tab.url)) {
          sendResponse({ ok: false, detail: "Active tab is not an http(s) page." });
          return;
        }
        await ensureContentScript(tab.id);
        const execRes = await chrome.tabs.sendMessage(tab.id, {
          type: "CLOAK_EXECUTE",
          command: cmd,
        });
        sendResponse({
          ok: Boolean(execRes && execRes.ok),
          url: tab.url,
          detail: (execRes && execRes.detail) || "failed",
        });
        return;
      }

      sendResponse({ ok: false, error: `Unknown message type: ${msg.type}` });
    } catch (err) {
      // Never echo unexpected values; report error type cleanly.
      sendResponse({ ok: false, error: String(err && err.message ? err.message : err) });
    }
  })();
  return true;
});

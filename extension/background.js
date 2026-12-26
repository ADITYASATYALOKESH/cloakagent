// CloakAgent MV3 background service worker.
// Opens the side panel on icon click, ensures content.js is injected into the
// target tab, and reads authoritative tab URLs via chrome.tabs so a page or
// content script cannot misstate its own origin.
//
// An agent run belongs to the tab it started on, so the panel sends that tab's
// `tabId` with every message of the run. Only one-off requests (Inspect, the
// overlay switch) leave it out and get the tab in front.

const TAB_CLOSED = "The tab this task started on was closed.";
const WRONG_SITE = "The tab is no longer on the site this action was approved for.";

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch(() => {});

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function getTargetTab(tabId) {
  if (tabId == null) return getActiveTab();
  return chrome.tabs.get(tabId).catch(() => null);
}

function hostFromUrl(url) {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return "";
  }
}

function isWebUrl(url) {
  return typeof url === "string" && /^https?:\/\/[^/\s]/i.test(url);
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

// The page in the tab right now: its site, and an id that no later page shares.
async function currentDocument(tabId) {
  const [frame] = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => location.host,
  });
  return { id: frame.documentId, host: frame.result };
}

async function waitForTabLoad(tabId, timeoutMs = 12000) {
  const tab = await chrome.tabs.get(tabId);
  if (tab.status === "complete") return;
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

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "GET_ACTIVE_TAB") {
        const tab = await getActiveTab();
        sendResponse({
          ok: true,
          tab: tab ? { id: tab.id, url: tab.url || "", title: tab.title || "" } : null,
        });
        return;
      }

      const tab = await getTargetTab(msg.tabId);
      if (!tab || !tab.id) {
        const error = msg.tabId == null ? "No active browser tab." : TAB_CLOSED;
        sendResponse({ ok: false, error, detail: error });
        return;
      }

      if (msg.type === "GET_TAB") {
        sendResponse({ ok: true, tab: { id: tab.id, url: tab.url || "" } });
        return;
      }

      if (msg.type === "OBSERVE_TAB") {
        if (!isWebUrl(tab.url)) {
          sendResponse({
            ok: false,
            error: "Open an http:// or https:// webpage to inspect or run CloakAgent.",
          });
          return;
        }
        await ensureContentScript(tab.id);
        const obs = await chrome.tabs.sendMessage(tab.id, { type: "CLOAK_OBSERVE" });
        // Always stamp authoritative URL from chrome.tabs, not from the DOM.
        sendResponse({
          ok: true,
          tabId: tab.id,
          observation: {
            url: tab.url,
            title: obs.title || tab.title || "",
            dom_text: obs.dom_text || "",
            elements: obs.elements || [],
          },
        });
        return;
      }

      if (msg.type === "SET_OVERLAY") {
        if (!isWebUrl(tab.url)) {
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
        // The command may hold a restored password, so it goes only to the tab
        // of this run, and only while that tab is on the approved site.
        if (msg.tabId == null || !cmd.origin || hostFromUrl(tab.url) !== cmd.origin) {
          sendResponse({ ok: false, detail: WRONG_SITE });
          return;
        }
        if (cmd.action === "navigate") {
          if (!isWebUrl(cmd.url)) {
            sendResponse({
              ok: false,
              detail: "Only http and https addresses can be opened.",
            });
            return;
          }
          await chrome.tabs.update(tab.id, { url: cmd.url });
          await waitForTabLoad(tab.id);
          sendResponse({ ok: true, url: cmd.url, detail: "navigated" });
          return;
        }
        if (cmd.action === "wait") {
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
        // The tab may have moved since it was looked up, even back to a page
        // whose refs are still live. Send to the checked page or to nothing.
        const doc = await currentDocument(tab.id);
        if (!doc.id || doc.host !== cmd.origin) {
          sendResponse({ ok: false, detail: WRONG_SITE });
          return;
        }
        const execRes = await chrome.tabs.sendMessage(
          tab.id,
          { type: "CLOAK_EXECUTE", command: cmd },
          { documentId: doc.id }
        );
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

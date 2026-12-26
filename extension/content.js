// CloakAgent content script.
// Mirrors cloakagent/perception/manifest.py (COLLECT_JS) closely:
//   - Walks DOM, open shadow roots, and same-origin iframes.
//   - NEVER reads credential field values (password / one-time-code / cc-number / cc-csc).
//   - Stamps elements with a fresh per-observation nonce `data-cloakagent-ref="<nonce>:<ref>"`.
//   - Renders an optional on-page privacy overlay showing cloaked badges (never raw values).
//   - Executes approved actions by stamped ref only; never quotes typed values in errors.

(() => {
  // Always replace any orphaned listener left behind after an extension reload.
  // Keeping a blind boolean guard caused newly injected scripts to exit early
  // while the old listener was dead, leaving already-open tabs unreadable.
  if (typeof window.__CLOAKAGENT_CLEANUP__ === "function") {
    try {
      window.__CLOAKAGENT_CLEANUP__();
    } catch (_) {}
  }

  const STAMP_ATTR = "data-cloakagent-ref";
  const OVERLAY_ID = "__cloakagent_overlay_root__";
  const SENSITIVE_AUTOCOMPLETE = new Set([
    "current-password",
    "new-password",
    "password",
    "one-time-code",
    "cc-number",
    "cc-csc",
  ]);
  const SELECTOR = [
    "a[href]",
    "button",
    "input",
    "select",
    "textarea",
    "summary",
    "[role=button]",
    "[role=link]",
    "[role=textbox]",
    "[role=checkbox]",
    "[role=radio]",
    "[role=combobox]",
    "[role=tab]",
    "[role=menuitem]",
    "[role=switch]",
    "[role=option]",
    "[role=combobox]",
    "[contenteditable=true]",
    "[onclick]",
    "[data-tooltip]",
    '[tabindex]:not([tabindex="-1"])',
  ].join(",");

  let currentStamp = "";
  let overlayEnabled = false;
  let lastHints = [];

  function makeNonce() {
    const buf = new Uint8Array(6);
    crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function isVisible(el) {
    const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const style = view.getComputedStyle(el);
    if (style.visibility === "hidden" || style.display === "none") return false;
    if (parseFloat(style.opacity || "1") < 0.05) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    return (
      r.bottom > 0 &&
      r.right > 0 &&
      r.top < (window.innerHeight || 0) + 2000 &&
      r.left < (window.innerWidth || 0) + 2000
    );
  }

  function accessibleName(el) {
    const aria = el.getAttribute("aria-label");
    if (aria) return aria.trim();
    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      const root = el.getRootNode();
      const lookup = root && root.getElementById ? root : document;
      const parts = labelledBy
        .split(/\s+/)
        .map((id) => lookup.getElementById(id))
        .filter(Boolean)
        .map((n) => (n.innerText || n.textContent || "").trim());
      if (parts.length) return parts.join(" ").trim();
    }
    if (el.id) {
      const root = el.getRootNode();
      const scope = root && root.querySelector ? root : document;
      try {
        const lbl = scope.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lbl) return (lbl.innerText || lbl.textContent || "").trim();
      } catch (_) {}
    }
    const wrapping = el.closest && el.closest("label");
    if (wrapping) return (wrapping.innerText || wrapping.textContent || "").trim();
    const text = (el.innerText || el.textContent || "").trim();
    if (text) return text;
    if (el.tagName.toLowerCase() === "input") {
      const t = (el.getAttribute("type") || "").toLowerCase();
      if ((t === "submit" || t === "button" || t === "reset") && el.value) {
        return String(el.value).trim();
      }
    }
    const img = el.querySelector && el.querySelector("img[alt]");
    if (img && img.getAttribute("alt")) return img.getAttribute("alt").trim();
    const tooltip = el.getAttribute("data-tooltip") || el.getAttribute("data-label");
    if (tooltip) return tooltip.trim();
    const ph = el.getAttribute("placeholder");
    if (ph) return ph.trim();
    const title = el.getAttribute("title");
    if (title) return title.trim();
    const name = el.getAttribute("name");
    return name ? name.trim() : "";
  }

  function roleOf(el) {
    const explicit = el.getAttribute("role");
    if (explicit) return explicit.toLowerCase();
    const tag = el.tagName.toLowerCase();
    if (tag === "a") return el.hasAttribute("href") ? "link" : "generic";
    if (tag === "button" || tag === "summary") return "button";
    if (tag === "select") return "combobox";
    if (tag === "textarea") return "textbox";
    if (tag === "input") {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      if (t === "checkbox") return "checkbox";
      if (t === "radio") return "radio";
      if (t === "submit" || t === "button" || t === "reset") return "button";
      if (t === "file") return "file";
      if (t === "search") return "searchbox";
      return "textbox";
    }
    return tag;
  }

  function clearStamps(root) {
    for (const el of root.querySelectorAll(`[${STAMP_ATTR}]`)) {
      el.removeAttribute(STAMP_ATTR);
    }
  }

  function collectObservation() {
    currentStamp = makeNonce();
    const matched = [];
    const extraText = [];

    const visit = (root) => {
      clearStamps(root);
      for (const el of root.querySelectorAll("*")) {
        if (el.id === OVERLAY_ID || (el.closest && el.closest(`#${OVERLAY_ID}`))) {
          continue;
        }
        try {
          if (el.matches(SELECTOR)) matched.push(el);
        } catch (_) {}
        if (el.shadowRoot) {
          visit(el.shadowRoot);
          for (const child of el.shadowRoot.children) {
            const t = (child.innerText || "").trim();
            if (t && child.tagName !== "STYLE" && child.tagName !== "SCRIPT") {
              extraText.push(t);
            }
          }
        }
        if (el.tagName === "IFRAME" || el.tagName === "FRAME") {
          let doc = null;
          try {
            doc = el.contentDocument;
          } catch (_) {
            doc = null;
          }
          if (doc && doc.body) {
            visit(doc);
            extraText.push((doc.body.innerText || "").trim());
          }
        }
      }
    };
    visit(document);

    const seen = new Set();
    const elements = [];
    let index = 0;

    for (const el of matched) {
      if (seen.has(el)) continue;
      seen.add(el);

      const tag = el.tagName.toLowerCase();
      const inputType =
        tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : null;
      const autocomplete = (el.getAttribute("autocomplete") || "").toLowerCase();
      const isCredential =
        inputType === "password" || SENSITIVE_AUTOCOMPLETE.has(autocomplete);

      // Credential field values are NEVER read.
      let value = null;
      if (!isCredential && "value" in el && typeof el.value === "string") {
        value = el.value.slice(0, 500);
      }

      index += 1;
      const ref = `e${index}`;
      el.setAttribute(STAMP_ATTR, `${currentStamp}:${ref}`);
      elements.push({
        ref,
        role: roleOf(el),
        name: accessibleName(el).slice(0, 300),
        value: value || null,
        input_type: inputType,
        autocomplete: autocomplete || null,
        enabled: !el.disabled && el.getAttribute("aria-disabled") !== "true",
        visible: isVisible(el),
        focused: el === document.activeElement,
        credential_field: isCredential,
      });
    }

    const mainText = document.body ? document.body.innerText || "" : "";
    return {
      title: document.title || "",
      dom_text: [mainText, ...extraText].filter(Boolean).join("\n").slice(0, 200000),
      elements,
    };
  }

  function findByRef(ref) {
    if (!currentStamp || !ref) return null;
    const selector = `[${STAMP_ATTR}="${currentStamp}:${ref}"]`;
    const hits = [];

    const search = (root) => {
      for (const node of root.querySelectorAll(selector)) hits.push(node);
      for (const el of root.querySelectorAll("*")) {
        if (el.shadowRoot) search(el.shadowRoot);
        if (el.tagName === "IFRAME" || el.tagName === "FRAME") {
          try {
            if (el.contentDocument) search(el.contentDocument);
          } catch (_) {}
        }
      }
    };
    search(document);
    // Ambiguous stamp (e.g., page copied our attribute): refuse rather than guess.
    return hits.length === 1 ? hits[0] : null;
  }

  // -- On-page privacy overlay ------------------------------------------- //

  function removeOverlay() {
    const existing = document.getElementById(OVERLAY_ID);
    if (existing) existing.remove();
  }

  function renderOverlay(hints) {
    removeOverlay();
    if (!overlayEnabled || !Array.isArray(hints) || !hints.length) return;

    const root = document.createElement("div");
    root.id = OVERLAY_ID;
    root.style.cssText = [
      "position:fixed",
      "inset:0",
      "pointer-events:none",
      "z-index:2147483646",
      "font-family:ui-monospace,SFMono-Regular,Consolas,monospace",
    ].join(";");

    const COLORS = {
      credential: { border: "#ef4444", bg: "rgba(239,68,68,0.12)", tag: "#b91c1c" },
      cloaked: { border: "#f59e0b", bg: "rgba(245,158,11,0.14)", tag: "#b45309" },
      kept: { border: "#10b981", bg: "rgba(16,185,129,0.06)", tag: "#047857" },
      dropped: { border: "rgba(148,163,184,0.45)", bg: "transparent", tag: "#64748b" },
    };

    for (const h of hints) {
      if (h.kind === "dropped") continue;
      const el = findByRef(h.ref);
      if (!el) continue;
      const r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      if (r.bottom < 0 || r.top > window.innerHeight || r.right < 0 || r.left > window.innerWidth) {
        continue;
      }

      const c = COLORS[h.kind] || COLORS.kept;
      const box = document.createElement("div");
      box.style.cssText = [
        "position:fixed",
        `left:${r.left - 2}px`,
        `top:${r.top - 2}px`,
        `width:${r.width + 4}px`,
        `height:${r.height + 4}px`,
        `border:2px solid ${c.border}`,
        `background:${c.bg}`,
        "border-radius:6px",
        "box-sizing:border-box",
      ].join(";");

      if (h.badge) {
        const tag = document.createElement("span");
        tag.textContent = h.badge;
        tag.style.cssText = [
          "position:absolute",
          "top:-18px",
          "left:0",
          `background:${c.tag}`,
          "color:#fff",
          "font-size:10px",
          "font-weight:700",
          "line-height:14px",
          "padding:1px 5px",
          "border-radius:4px",
          "white-space:nowrap",
          "box-shadow:0 1px 4px rgba(0,0,0,0.25)",
        ].join(";");
        box.appendChild(tag);
      }
      root.appendChild(box);
    }

    document.documentElement.appendChild(root);
  }

  let overlayRaf = null;
  function scheduleOverlay() {
    if (!overlayEnabled) return;
    if (overlayRaf) return;
    overlayRaf = requestAnimationFrame(() => {
      overlayRaf = null;
      renderOverlay(lastHints);
    });
  }
  window.addEventListener("scroll", scheduleOverlay, { passive: true });
  window.addEventListener("resize", scheduleOverlay, { passive: true });

  function flashTarget(el) {
    try {
      const prev = el.style.outline;
      const prevOff = el.style.outlineOffset;
      el.style.outline = "3px solid #6366f1";
      el.style.outlineOffset = "2px";
      el.scrollIntoView({ block: "center", behavior: "instant" });
      setTimeout(() => {
        el.style.outline = prev;
        el.style.outlineOffset = prevOff;
      }, 650);
    } catch (_) {}
  }

  // -- Action execution -------------------------------------------------- //

  function setNativeValue(el, val) {
    const tag = el.tagName.toLowerCase();
    const proto =
      tag === "textarea"
        ? window.HTMLTextAreaElement.prototype
        : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) {
      setter.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function executeCommand(cmd) {
    const action = (cmd.action || "").toLowerCase();
    if (action === "scroll") {
      const raw = String(cmd.value || "").trim().toLowerCase();
      if (raw === "top") {
        window.scrollTo({ top: 0, behavior: "smooth" });
        return { ok: true, detail: "scrolled to top" };
      }
      if (raw === "bottom") {
        window.scrollTo({ top: document.documentElement.scrollHeight, behavior: "smooth" });
        return { ok: true, detail: "scrolled to bottom" };
      }
      let amount = 600;
      if (/^-?\d+$/.test(raw)) {
        amount = parseInt(raw, 10);
      } else if (raw.includes("up")) {
        amount = -600;
      }
      window.scrollBy({ top: amount, behavior: "smooth" });
      return { ok: true, detail: `scrolled ${amount}px` };
    }

    if (action === "press") {
      const key = String(cmd.value || "Enter").trim();
      const target = cmd.ref ? findByRef(cmd.ref) : document.activeElement || document.body;
      if (cmd.ref && !target) return { ok: false, detail: `stale ref ${cmd.ref}` };
      target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
      target.dispatchEvent(new KeyboardEvent("keypress", { key, bubbles: true, cancelable: true }));
      target.dispatchEvent(new KeyboardEvent("keyup", { key, bubbles: true, cancelable: true }));
      if (key === "Enter" && target.form) {
        try {
          target.form.requestSubmit ? target.form.requestSubmit() : target.form.submit();
        } catch (_) {}
      }
      return { ok: true, detail: `pressed ${key}` };
    }

    const el = findByRef(cmd.ref);
    if (!el) return { ok: false, detail: `stale ref ${cmd.ref}` };
    flashTarget(el);

    if (action === "click") {
      try {
        el.dispatchEvent(new MouseEvent("pointerdown", { bubbles: true, cancelable: true }));
        el.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true }));
        el.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, cancelable: true }));
      } catch (_) {}
      el.click();
      return { ok: true, detail: "clicked" };
    }

    if (action === "type") {
      const tag = el.tagName.toLowerCase();
      if (tag === "select") {
        return {
          ok: false,
          detail: "This element is a dropdown. Use action `select` with the option text.",
        };
      }
      el.focus();
      const val = String(cmd.value ?? "");
      if (el.isContentEditable) {
        el.textContent = val;
        el.dispatchEvent(new Event("input", { bubbles: true }));
      } else if ("value" in el) {
        setNativeValue(el, val);
      } else {
        return { ok: false, detail: "Element does not accept typed text." };
      }
      // Never echo typed value back!
      const usedPlaceholder =
        Array.isArray(cmd.resolved_placeholders) && cmd.resolved_placeholders.length > 0;
      return {
        ok: true,
        detail: usedPlaceholder
          ? `typed ${cmd.resolved_placeholders.length} protected value(s)`
          : "typed literal text",
      };
    }

    if (action === "select") {
      if (el.tagName.toLowerCase() !== "select") {
        return { ok: false, detail: "This element is not a dropdown. Use `type` or `click`." };
      }
      const wanted = String(cmd.value ?? "").trim().toLowerCase();
      let matched = null;
      for (const opt of el.options) {
        if (
          opt.value.trim().toLowerCase() === wanted ||
          opt.textContent.trim().toLowerCase() === wanted
        ) {
          matched = opt;
          break;
        }
      }
      if (!matched) {
        return { ok: false, detail: "No dropdown option matched the requested value." };
      }
      el.value = matched.value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return { ok: true, detail: "selected" };
    }

    if (action === "submit") {
      const form = el.closest && el.closest("form");
      if (form) {
        form.requestSubmit ? form.requestSubmit() : form.submit();
      } else {
        el.click();
      }
      return { ok: true, detail: "submitted" };
    }

    return { ok: false, detail: `Unsupported action: ${action}` };
  }

  function waitForDomQuiet(quietMs = 350, capMs = 2000) {
    return new Promise((resolve) => {
      if (!document.body) {
        resolve();
        return;
      }
      let timer = setTimeout(done, quietMs);
      const hard = setTimeout(done, capMs);
      const obs = new MutationObserver(() => {
        clearTimeout(timer);
        timer = setTimeout(done, quietMs);
      });
      try {
        obs.observe(document.body, { childList: true, subtree: true, attributes: false });
      } catch (_) {
        done();
        return;
      }
      function done() {
        obs.disconnect();
        clearTimeout(timer);
        clearTimeout(hard);
        resolve();
      }
    });
  }

  const onMessage = (msg, _sender, sendResponse) => {
    if (msg.type === "CLOAK_PING") {
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === "CLOAK_OBSERVE") {
      const doObserve = async () => {
        try {
          if (msg.settle !== false) {
            await waitForDomQuiet(350, 2000);
          }
          const obs = collectObservation();
          sendResponse(obs);
        } catch (_) {
          sendResponse({ title: document.title || "", dom_text: "", elements: [] });
        }
      };
      doObserve();
      return true;
    }
    if (msg.type === "CLOAK_OVERLAY") {
      overlayEnabled = Boolean(msg.enabled);
      if (Array.isArray(msg.hints)) lastHints = msg.hints;
      if (overlayEnabled) {
        renderOverlay(lastHints);
      } else {
        removeOverlay();
      }
      sendResponse({ ok: true, enabled: overlayEnabled });
      return;
    }
    if (msg.type === "CLOAK_EXECUTE") {
      try {
        const res = executeCommand(msg.command || {});
        sendResponse(res);
      } catch (_) {
        sendResponse({ ok: false, detail: "The browser could not perform this action." });
      }
      return;
    }
  };
  chrome.runtime.onMessage.addListener(onMessage);
  window.__CLOAKAGENT_CLEANUP__ = () => {
    try {
      chrome.runtime.onMessage.removeListener(onMessage);
    } catch (_) {}
    window.removeEventListener("scroll", scheduleOverlay);
    window.removeEventListener("resize", scheduleOverlay);
    removeOverlay();
  };
})();

"""Element manifest construction.

Assigns each interactive element a short, stable ref (`e1`, `e2`, ...) and keeps
the ref-to-locator mapping on-device. The model issues `click e7` and never
receives a CSS selector, an XPath, or a DOM fragment -- selector resolution is
not something it needs in order to choose an action, so it does not get it.

Refs are scoped to one observation. A ref from a previous step is rejected by
the executor rather than resolved against a page that may have changed, because
silently acting on a stale target is worse than re-observing.
"""

from __future__ import annotations

from typing import Any

from cloakagent.core.types import ManifestElement
from cloakagent.privacy.detectors.structural import StructuralDetector

# The JavaScript that walks the DOM. It runs in the page and returns plain data;
# no node references cross back into Python.
#
# Credential field *values* are deliberately never read. For an input whose type
# or autocomplete marks it as a credential, the value is reported as null rather
# than collected, so a password does not enter the Python process at all -- there
# is nothing to leak into a log, a traceback, or a crash dump.
#
# Traversal covers open shadow roots and same-origin iframes, in document order.
# Each collected element is stamped with `data-cloakagent-ref="<nonce>:<ref>"`
# so execution can find *that* element again. Resolving by position instead
# breaks as soon as perception and execution disagree about what counts -- on a
# page with shadow DOM, Playwright's selector engine counts shadow controls
# that a plain querySelectorAll does not, and a click lands on the wrong
# element. The nonce is fresh per observation, so a stamp from an earlier step
# never matches.
STAMP_ATTR = "data-cloakagent-ref"

COLLECT_JS = r"""
(stamp) => {
  const SENSITIVE_AUTOCOMPLETE = new Set([
    'current-password', 'new-password', 'password', 'one-time-code',
    'cc-number', 'cc-csc'
  ]);

  const isVisible = (el) => {
    const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const style = view.getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none') return false;
    if (parseFloat(style.opacity || '1') < 0.05) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    return r.bottom > 0 && r.right > 0 &&
           r.top < (window.innerHeight || 0) + 2000 &&
           r.left < (window.innerWidth || 0) + 2000;
  };

  const accessibleName = (el) => {
    const aria = el.getAttribute('aria-label');
    if (aria) return aria.trim();
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const root = el.getRootNode();
      const lookup = (root && root.getElementById) ? root : document;
      const parts = labelledBy.split(/\s+/)
        .map(id => lookup.getElementById(id))
        .filter(Boolean)
        .map(n => (n.innerText || n.textContent || '').trim());
      if (parts.length) return parts.join(' ').trim();
    }
    if (el.id) {
      // Labels live in the element's own tree: a shadow root or iframe
      // document, not necessarily the top-level document.
      const root = el.getRootNode();
      const scope = (root && root.querySelector) ? root : document;
      const lbl = scope.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lbl) return (lbl.innerText || lbl.textContent || '').trim();
    }
    const wrapping = el.closest('label');
    if (wrapping) return (wrapping.innerText || wrapping.textContent || '').trim();
    const text = (el.innerText || el.textContent || '').trim();
    if (text) return text;
    const ph = el.getAttribute('placeholder');
    if (ph) return ph.trim();
    const title = el.getAttribute('title');
    if (title) return title.trim();
    const name = el.getAttribute('name');
    return name ? name.trim() : '';
  };

  const roleOf = (el) => {
    const explicit = el.getAttribute('role');
    if (explicit) return explicit.toLowerCase();
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') return el.hasAttribute('href') ? 'link' : 'generic';
    if (tag === 'button') return 'button';
    if (tag === 'select') return 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'summary') return 'button';
    if (tag === 'input') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (t === 'checkbox') return 'checkbox';
      if (t === 'radio') return 'radio';
      if (t === 'submit' || t === 'button' || t === 'reset') return 'button';
      if (t === 'file') return 'file';
      if (t === 'search') return 'searchbox';
      return 'textbox';
    }
    return tag;
  };

  const SELECTOR = [
    'a[href]', 'button', 'input', 'select', 'textarea', 'summary',
    '[role=button]', '[role=link]', '[role=textbox]', '[role=checkbox]',
    '[role=radio]', '[role=combobox]', '[role=tab]', '[role=menuitem]',
    '[role=switch]', '[contenteditable=true]', '[onclick]', '[tabindex]:not([tabindex="-1"])'
  ].join(',');

  // Clear stamps left by earlier observations, everywhere we can reach.
  const clearStamps = (root) => {
    for (const el of root.querySelectorAll('[STAMP]')) el.removeAttribute('STAMP');
  };

  const matched = [];
  const extraText = [];
  const visit = (root) => {
    clearStamps(root);
    for (const el of root.querySelectorAll('*')) {
      if (el.matches(SELECTOR)) matched.push(el);
      if (el.shadowRoot) {
        // Open shadow roots only; closed ones are unreachable by design.
        visit(el.shadowRoot);
        for (const child of el.shadowRoot.children) {
          const t = (child.innerText || '').trim();
          if (t && child.tagName !== 'STYLE' && child.tagName !== 'SCRIPT') extraText.push(t);
        }
      }
      if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') {
        let doc = null;
        try { doc = el.contentDocument; } catch (e) { doc = null; }
        // Cross-origin frames throw or return null: they stay out of view,
        // which is a limitation, not a leak.
        if (doc && doc.body) {
          visit(doc);
          extraText.push((doc.body.innerText || '').trim());
        }
      }
    }
  };
  visit(document);

  const seen = new Set();
  const out = [];
  let index = 0;

  for (const el of matched) {
    if (seen.has(el)) continue;
    seen.add(el);

    const tag = el.tagName.toLowerCase();
    const inputType = tag === 'input'
      ? (el.getAttribute('type') || 'text').toLowerCase()
      : null;
    const autocomplete = (el.getAttribute('autocomplete') || '').toLowerCase();

    const isCredential =
      inputType === 'password' || SENSITIVE_AUTOCOMPLETE.has(autocomplete);

    let value = null;
    if (!isCredential && 'value' in el && typeof el.value === 'string') {
      value = el.value.slice(0, 500);
    }

    index += 1;
    if (stamp) el.setAttribute('STAMP', stamp + ':e' + index);
    out.push({
      ref: 'e' + index,
      role: roleOf(el),
      name: accessibleName(el).slice(0, 300),
      value: value || null,
      input_type: inputType,
      autocomplete: autocomplete || null,
      enabled: !el.disabled && el.getAttribute('aria-disabled') !== 'true',
      visible: isVisible(el),
      focused: el === document.activeElement,
      credential_field: isCredential,
    });
  }

  const mainText = document.body ? (document.body.innerText || '') : '';
  return {
    title: document.title || '',
    text: [mainText, ...extraText].filter(Boolean).join('\n').slice(0, 200000),
    elements: out,
  };
}
""".replace("STAMP", STAMP_ATTR)


class ManifestBuilder:
    """Turns collected element data into `ManifestElement` objects."""

    def __init__(self, *, structural: StructuralDetector | None = None) -> None:
        self.structural = structural or StructuralDetector()
        self._locators: dict[str, int] = {}

    def build(self, collected: list[dict[str, Any]]) -> list[ManifestElement]:
        """Build the manifest and remember the ref-to-index mapping."""
        self._locators = {}
        elements: list[ManifestElement] = []

        for position, raw in enumerate(collected):
            ref = str(raw.get("ref") or f"e{position + 1}")
            self._locators[ref] = position

            elements.append(
                ManifestElement(
                    ref=ref,
                    role=str(raw.get("role") or "generic"),
                    name=str(raw.get("name") or ""),
                    value=raw.get("value") or None,
                    input_type=raw.get("input_type") or None,
                    # The autocomplete token rides in `placeholder_text`, which
                    # is where the structural detector reads it from.
                    placeholder_text=raw.get("autocomplete") or None,
                    enabled=bool(raw.get("enabled", True)),
                    visible=bool(raw.get("visible", True)),
                    focused=bool(raw.get("focused", False)),
                    structurally_sensitive=bool(raw.get("credential_field", False)),
                )
            )

        return elements

    def index_for(self, ref: str) -> int | None:
        """Position of `ref` in the current observation, or None if stale."""
        return self._locators.get(ref)

    def known_refs(self) -> set[str]:
        return set(self._locators)

// Pure wake-word & instant browser command parser for CloakAgent Jarvis Mode.
// No Chrome APIs here so it can be unit-tested directly with Node.

const WAKE_RE = /\b(?:(?:hey|hi|ok|okay)\s+)?(?:jarvis|jarves|javis|cloak(?:\s*agent)?)\b[\s,:;.!?-]*(.*)$/i;

const KNOWN_SITES = {
  google: "https://www.google.com",
  youtube: "https://www.youtube.com",
  github: "https://github.com",
  gmail: "https://mail.google.com",
  wikipedia: "https://www.wikipedia.org",
  reddit: "https://www.reddit.com",
  linkedin: "https://www.linkedin.com",
  fast: "https://fast.com",
  chatgpt: "https://chatgpt.com",
  claude: "https://claude.ai",
  gemini: "https://gemini.google.com",
  stackoverflow: "https://stackoverflow.com",
  "stack overflow": "https://stackoverflow.com",
};

export function extractWakeCommand(transcript) {
  const clean = String(transcript || "").trim();
  const match = WAKE_RE.exec(clean);
  if (!match) return { woken: false, command: "" };
  return { woken: true, command: (match[1] || "").trim().replace(/[.!?]+$/, "").trim() };
}

export function looksLikeSpokenSecret(text) {
  const t = String(text || "");
  if (/\b(password|passcode|otp|one[- ]time code|api[\s_-]?key|cvv|pin)\s*(is|:|=)\s*\S+/i.test(t)) {
    return true;
  }
  // 13-19 consecutive digits (with optional spaces/hyphens) resembling a card number.
  if (/\b(?:\d[\s-]?){13,19}\b/.test(t)) return true;
  return false;
}

export function parseJarvisCommand(raw) {
  let orig = String(raw || "").trim().replace(/[.!?]+$/, "").trim();
  // Strip polite greetings / lead-ins so "hello open YouTube" or
  // "please can you open github" execute cleanly as instant shortcuts.
  orig = orig
    .replace(/^(?:(?:hello|hi|hey|ok|okay|yo|please|jarvis|cloak(?:\s*agent)?)[,\s]+)+/i, "")
    .replace(/^(?:can\s+you|could\s+you|would\s+you|please)\s+/i, "")
    .trim();
  if (!orig) return null;
  const t = orig.toLowerCase().replace(/\bplease\b/g, " ").replace(/\s+/g, " ").trim();

  // Control & UI commands
  if (/^(stop|stop agent|halt|abort|cancel)$/.test(t)) {
    return { type: "ui", target: "stop", speak: "Stopping." };
  }
  if (/^(run|run agent|start agent|go ahead)$/.test(t)) {
    return { type: "ui", target: "run", speak: "Running agent." };
  }
  if (/^(clear|clear task|reset task)$/.test(t)) {
    return { type: "ui", target: "clear", speak: "Task cleared." };
  }
  if (/^(inspect|inspect page|check privacy|scan page|privacy scan|show privacy report)$/.test(t)) {
    return { type: "ui", target: "inspect", speak: "Inspecting page privacy." };
  }
  if (/^(status|what site is this|where am i|read status|privacy status)$/.test(t)) {
    return { type: "ui", target: "status" };
  }
  if (/^(show|open)\s+(the\s+)?privacy(\s+tab)?$/.test(t)) {
    return { type: "ui", target: "tab_privacy", speak: "Opening Privacy tab." };
  }
  if (/^(show|open)\s+(the\s+)?vault(\s+tab)?$/.test(t)) {
    return { type: "ui", target: "tab_vault", speak: "Opening Vault." };
  }
  if (/^(show|open)\s+(the\s+)?settings?(\s+tab)?$/.test(t)) {
    return { type: "ui", target: "tab_settings", speak: "Opening Settings." };
  }
  if (/^(show|open)\s+(the\s+)?agent(\s+tab)?$/.test(t)) {
    return { type: "ui", target: "tab_agent", speak: "Opening Agent tab." };
  }
  if (/^(show|enable|turn on)\s+(the\s+)?overlay$/.test(t)) {
    return { type: "ui", target: "overlay_on", speak: "Privacy overlay on." };
  }
  if (/^(hide|disable|turn off)\s+(the\s+)?overlay$/.test(t)) {
    return { type: "ui", target: "overlay_off", speak: "Privacy overlay off." };
  }

  // Multi-tab management
  if (/^(open\s+)?(a\s+)?new tab$/.test(t)) {
    return { type: "browser", command: { action: "new_tab" }, speak: "Opening new tab." };
  }
  if (/^close\s+(this\s+|current\s+|the\s+)?tab$/.test(t)) {
    return { type: "browser", command: { action: "close_tab" }, speak: "Closing tab." };
  }
  if (/^(next|switch|other)\s+tab$/.test(t)) {
    return { type: "browser", command: { action: "switch_tab", value: "next" }, speak: "Next tab." };
  }
  if (/^(previous|prev|last)\s+tab$/.test(t)) {
    return { type: "browser", command: { action: "switch_tab", value: "prev" }, speak: "Previous tab." };
  }
  const switchMatch = /^switch\s+(?:to\s+)?(?:the\s+)?(.+?)(?:\s+tab)?$/.exec(t);
  if (switchMatch && switchMatch[1]) {
    const name = switchMatch[1].trim();
    return {
      type: "browser",
      command: { action: "switch_tab", value: name },
      speak: `Switching to ${name}.`,
    };
  }

  // History & reload
  if (/^(go\s+)?back(\s+page)?$/.test(t)) {
    return { type: "browser", command: { action: "go_back" }, speak: "Going back." };
  }
  if (/^(go\s+)?forward(\s+page)?$/.test(t)) {
    return { type: "browser", command: { action: "go_forward" }, speak: "Going forward." };
  }
  if (/^(reload|refresh)(\s+(this\s+|the\s+)?page)?$/.test(t)) {
    return { type: "browser", command: { action: "reload" }, speak: "Reloading page." };
  }

  // Scroll
  if (/^scroll\s+(to\s+)?(the\s+)?top$|^go\s+to\s+top$/.test(t)) {
    return { type: "browser", command: { action: "scroll", value: "top" }, speak: "Scrolling to top." };
  }
  if (/^scroll\s+(to\s+)?(the\s+)?bottom$|^go\s+to\s+bottom$/.test(t)) {
    return { type: "browser", command: { action: "scroll", value: "bottom" }, speak: "Scrolling to bottom." };
  }
  if (/^scroll\s+up$|^page\s+up$/.test(t)) {
    return { type: "browser", command: { action: "scroll", value: "up" }, speak: "Scrolling up." };
  }
  if (/^scroll\s+down$|^page\s+down$/.test(t)) {
    return { type: "browser", command: { action: "scroll", value: "down" }, speak: "Scrolling down." };
  }

  // Multi-step requests ("open email and compose a mail to ...", "open youtube and play ...")
  // must ALWAYS go to the full AI agent loop, never a single shortcut.
  const isMultiStep = /\b(and|then|after|compose|reply|forward\s+mail|send\s+(?:a|an|the)?\s*(?:mail|email|message)|log\s*in|sign\s*in|fill|upload|download|book|buy|purchase|checkout|subscribe|comment|like|post|delete|submit|on\s+this\s+page)\b/i.test(orig)
    || /@/.test(orig);

  // Web search ("search for ...", "google ...") -- single-step only
  if (!isMultiStep) {
    const searchMatch = /^(?:search(?:\s+google|\s+the\s+web|\s+web)?\s+(?:for\s+)?|google\s+)(.+)$/i.exec(orig);
    if (searchMatch && searchMatch[1]) {
      const query = searchMatch[1].trim();
      return {
        type: "browser",
        command: { action: "search_web", value: query },
        speak: `Searching for ${query}.`,
      };
    }
  }

  // Direct open/navigate ("open youtube", "open github.com", "go to fast.com in new tab")
  if (!isMultiStep) {
    const navMatch = /^(?:open|go\s+to|visit|navigate\s+to)\s+(.+?)(?:\s+in\s+(?:a\s+)?new\s+tab)?$/i.exec(orig);
    if (navMatch && navMatch[1]) {
      const wantNewTab = /\bin\s+(?:a\s+)?new\s+tab$/i.test(orig);
      const rawDest = navMatch[1].trim().replace(/^the\s+/i, "").replace(/\s+(website|site|page)$/i, "").trim();
      const key = rawDest.toLowerCase();
      let url = "";
      if (KNOWN_SITES[key]) {
        url = KNOWN_SITES[key];
      } else if (/^https?:\/\/\S+$/i.test(rawDest)) {
        url = rawDest;
      } else if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+(\/\S*)?$/i.test(rawDest)) {
        url = `https://${rawDest}`;
      }
      if (url) {
        return {
          type: "browser",
          command: { action: wantNewTab ? "new_tab" : "navigate", url },
          speak: `Opening ${rawDest}.`,
        };
      }
    }
  }

  // Anything more complex goes to the full privacy-preserving LLM agent loop!
  const cleanedTask = orig.replace(/\b(run agent|start agent)\s*$/i, "").trim();
  if (cleanedTask) {
    return { type: "agent", task: cleanedTask };
  }
  return null;
}

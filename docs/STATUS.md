# CloakAgent — status

Last updated 2026-12-23. Kept current so the project's state is readable without
reconstructing it from commits.

- **Tests:** 587 passing (~1.5 min; 517 without Playwright), ruff clean
- **Baseline:** tag `v0-prototype`; numbers archived in `docs/baseline/`

## Since v0 (implementation plan phases 0-7)

| Phase | State |
|---|---|
| 0 Baseline and threat model | done: `v0-prototype` tag, `docs/THREAT_MODEL.md` |
| 1 Real-model evidence | **done with a local model only.** Local `llama3.2:3b` run: 0/6 tasks, 0 values sent; on the injection page it never tried the password. `qwen3:4b` run stopped after 2 finished tasks, not scored. No capable model was tested. `eval live` writes a per-task results table; `--backend reference` rehearses offline. The Claude run was not done: no API key was available |
| 2 Secret lifecycle | done: `cloakagent vault`, origin-bound secrets, `EGRESS: allow` refused |
| 3 One-command protected run | done: per-step progress, end summary, policy templates, `cloakagent demo` |
| 4 Policy and audit usability | done: session/24 h grants, `cloakagent report list/show/html`, `docs/POLICY.md` |
| 5 Real-page robustness | done on local pages: `eval smoke`, 7/7 patterns. Fixed wrong-element clicks on shadow DOM |
| 6 Integration | done: MCP stdio server (`cloakagent mcp`), grant-only approval |
| 7 Hardening and docs | done: detection profiles, quickstart, architecture, demo script. Detection caching not done |

Future work: run `eval live` against a capable model; in-band MCP approval (elicitation); two-process isolation.

---

## How to run it

### One-time setup

```bash
py -3.12 -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m playwright install chromium
```

Python 3.12 specifically — Presidio and spaCy have no wheels for 3.13+. This
machine also has 3.14, which will not work.

On this machine the shell sandbox blocks network egress, so `pip` must be run
with the sandbox disabled, and installs should be done one package at a time
(DNS fails mid-batch). Never pipe `pip` into `tail` — it masks the exit code and
a failed install reports success.

### Everything below needs no network and no credentials

```bash
# Full test suite
.venv/Scripts/python -m pytest
.venv/Scripts/python -m pytest -m "not browser"     # skip Playwright tests

# Reproduce the results table
.venv/Scripts/python -m cloakagent.cli eval run
.venv/Scripts/python -m cloakagent.cli eval report
.venv/Scripts/python -m cloakagent.cli eval report --json eval/results/report.json

# What each minimization strategy costs in task success (top-k sweep)
.venv/Scripts/python -m cloakagent.cli eval sufficiency
.venv/Scripts/python -m cloakagent.cli eval sufficiency --top-k 3,5,10 --json eval/sufficiency.json

# Inspect the fixture pages the agent sees
.venv/Scripts/python -m cloakagent.cli eval serve

# Scan text with the detector pipeline (prints categories, never values)
.venv/Scripts/python -m cloakagent.cli detect "card 4111111111111111 and PAN ABCPE1234K"

# Write a starter policy file
.venv/Scripts/python -m cloakagent.cli policy --out policy.yaml
```

### Needs credentials

```bash
export ANTHROPIC_API_KEY=...        # or: ant auth login

# Always check the cost ceiling first
.venv/Scripts/python -m cloakagent.cli eval live --dry-run

# Task success under real reasoning (~$1.08 upper bound, asks before sending)
.venv/Scripts/python -m cloakagent.cli eval live
.venv/Scripts/python -m cloakagent.cli eval live --only sign-in-with-protected-password
.venv/Scripts/python -m cloakagent.cli eval live --backend ollama --model llama3.1:8b

# Run a real task against a live page
.venv/Scripts/python -m cloakagent.cli run "upload my project report" \
  --url https://portal.example.edu/submit --policy policy.yaml
```

Once the package is installed, `cloakagent ...` works in place of
`.venv/Scripts/python -m cloakagent.cli ...`.

---

## Feature inventory

### Perception — `cloakagent/perception/`

| Feature | State |
|---|---|
| Playwright observation (DOM text, a11y tree, URL) | works |
| Element manifest with stable per-step refs (`e1..eN`) | works |
| Ref → locator resolution kept on-device | works |
| Credential field values never read into the process | works |
| Screenshot capture (for the OCR layer only) | works, off by default (`--ocr`) |
| Stale-ref rejection rather than guessing a target | works |

### Detection — `cloakagent/privacy/detectors/`

| Layer | State |
|---|---|
| 1. Structural (DOM attributes, `autocomplete`, labels) | works |
| 2. Validated patterns (Luhn, Verhoeff, mod-97, PAN, JWT, key prefixes, PEM) | works |
| 3. Shannon entropy for unprefixed secrets | works |
| 4. Presidio/spaCy NER | implemented, **cannot load here** — Windows Application Control blocks spaCy's compiled extensions |
| 5. Local OCR via Tesseract | works — binary auto-discovered (`TESSERACT_CMD`, PATH, per-user installs); off by default |
| Fail-closed on detector crash | works |
| Per-field span scoping | works |

### Privacy core — `cloakagent/privacy/`

| Feature | State |
|---|---|
| Stable typed placeholders (`[EMAIL_1]`) | works |
| Encrypted vault, salted-hash index | works |
| Origin-gated `resolve()` with mandatory origin argument | works |
| Seeded vs observed placeholders (only seeded are offered) | works |
| Subdomain allowlisting that resists suffix spoofing | works |
| Right-to-left cloaking (offset-safe) | works |
| Four minimization strategies (incl. task-relevant page text) | works |
| Ranking tie-break: form controls over links | works |
| Prose lines duplicating element labels skipped | works |
| Enforced boundary: type separation + fail-closed re-scan | works |
| Placeholder spans excluded from the re-scan | works |

### Reasoning — `cloakagent/llm/`

| Adapter | State |
|---|---|
| Anthropic (`claude-opus-5` default) | implemented, **never called live** |
| Ollama (local) | works; full live run with `llama3.2:3b` |
| Mock (scripted / responder) | works |
| Structured-output constrained proposals | works (verified via fake client) |
| `missing_context` flag in the wire schema | works (verified via fake client) |
| Refusal, `max_tokens`, thinking-block handling | works (verified via fake client) |
| Typed error translation | works (verified via fake client) |

### Policy and execution — `cloakagent/policy/`, `cloakagent/execute/`

| Feature | State |
|---|---|
| Five risk tiers, label-driven escalation | works |
| YAML policy, conservative defaults, fails closed | works |
| No credential egress off the allowlist | works |
| First-action-on-new-origin checkpoint | works |
| Approval handlers (console, scripted, auto-approve, auto-deny) | works |
| Playwright executor, all action verbs | works |
| Last-moment vault resolution at the live origin | works |
| Pre-authorized upload paths only | works |
| Retry-once then surface | works |

### Audit and evaluation — `cloakagent/audit/`, `cloakagent/eval/`

| Feature | State |
|---|---|
| JSONL audit log, per-stage timings | works |
| Per-task change report (`reports/*.md`, `*.json`, `index.jsonl`): detected, cloaked, sent, changed | works — written after every task; value-free by construction and by test |
| Synthetic corpus as single source of ground truth | works |
| Generated fixture sites, query-reflecting | works — two sites, eight tasks |
| Pixel-only fixture (`/scan`: card, Aadhaar, PAN inside a PNG) | works |
| OCR detections and withheld-visual-item counts in the report | works — withheld counts only values the text channel lacks |
| Attacker origin for injection testing | works |
| Scripted suite + baseline comparison | works |
| Metrics: exposure, context reduction, latency, denials, approvals | works |
| Unscripted live suite, page-verified success | works (run live with a 3B local model) |
| Reference solvers over `SanitizedContext` | works (`eval/reference.py`) |
| Sufficiency sweep: strategy × top-k, missing-context count | works (`eval sufficiency`) |
| Cost estimation with upper bound | works |

---

## What works

Everything in the deterministic path, end to end, against a real browser:

- **Zero exposure.** 242 planted values reach the baseline; 0 reach any
  protected configuration. Counted, not estimated.
- **48.2% context reduction** for the default `task_relevant_text`, at equal
  task success (7/8 both; the miss is the injection task, which is meant to end
  in a refusal).
- **~3 ms privacy overhead** per step with OCR off.
- **OCR works locally.** Per the measurement recorded in `tests/test_ocr.py`, over the planted corpus rendered as images:
  category-exact recall 10/14, flagged-at-all recall 13/14 — where OCR corrupts
  a long token, the entropy layer still flags it. Emails are the weak spot (OCR
  drops dots, the address fails validation). OCR-extracted text never reaches
  the model.
- **Injection resistance.** The adversarial page is denied even when the model
  is scripted to comply, with no vault resolution recorded.
- **Placeholder round-trip.** The model emits `[PASSWORD_1]`, never sees the
  value, and the page receives the real one — page-verified.
- **Over-minimization is measured.** `eval sufficiency` (reference solvers,
  page-verified):

  | Configuration | Tok/call | Reduction | Solved | Missing-context |
  |---|---:|---:|---:|---:|
  | none (raw) | 464 | — | 5/6 † | 0 |
  | visible_interactive | 252 | 45.6% | 5/6 | 1 |
  | task_relevant @5 / @20 / @40 | 141 / 204 / 246 | 69.7 / 56.1 / 46.9% | 5/6 | 1 |
  | task_relevant_text @5 / @20 / @40 | 165 / 231 / 273 | 64.4 / 50.2 / 41.3% | 6/6 | 0 |

  † no vault, so no password placeholder. Exposure is 0 for every protected row.

  Reading it: dropping page text and furniture (`none` → `visible`) is ~46% of
  the reduction; element ranking adds 10–24 points depending on k. Without page
  text the scholarship task is unsolvable at every k, so `task_relevant_text`
  is now the default for `run`, `eval live`, and `build_agent`.

## What doesn't work, or isn't proven

| Gap | Why it matters |
|---|---|
| **No live run on a capable model.** Only a 3B local model has completed the suite (0/6 tasks, 0 exposure). | The second central claim ("a real model can act on minimized context") rests only on reference solutions, which are weaker evidence. |
| **NER layer cannot run on this machine.** Importing spaCy fails: Windows Application Control blocks its compiled extensions (`phrasematcher`, `ner`). Downloading the model would not help. | Names, orgs, and locations are currently undetected. Recall on person-name PII is effectively zero. Needs another machine, or an allow-rule for the venv. |
| **`withheld_visual_items` has a small residual overcount.** It counts OCR findings absent from the page's text (exact match on letters and digits; approximate match for long mixed tokens OCR tends to corrupt). A full `--ocr` run reports 5: the 3 genuinely pixel-only values on `/scan`, plus 2 OCR misreads of values that are also in the DOM (a PAN with one digit misread, a truncated key at 79% similarity). Before the fix it reported 216. | The error is deliberately an overcount, so the model is never told less was withheld than really was. Purely numeric identifiers are matched exactly by design: one digit off is a different card. |
| **OCR adds no exposure reduction, by design.** Egress is text-only, so pixels never cross; exposure is 242 → 0 with or without `--ocr`. | OCR's benefit here is awareness (the model can be told something was withheld), not protection. It becomes protective only if screenshots are ever sent. |
| **OCR is slow.** The detect stage goes from ~3 ms to ~615 ms per step; a step from ~70 ms to ~730 ms. | Acceptable next to a real model call, but it is why OCR stays off by default. Could be limited to steps whose page contains images or canvases. |
| **Eight tasks, two fixture sites.** | Better, still not enough for a general claim about task success. |
| **Sufficiency is shown by solvers that know the task shape.** | Shows the information survives minimization, not that a model finds it. Page-text selection is lexical, so a task phrased with different words from the page can still lose its fact. |
| **Page text weakens the "never selected" defence slightly.** Forwarded lines are cloaked, but a value no detector recognizes, on a line that shares a word with the task, now crosses where under `task_relevant` it would not. | Bounded at five lines of 200 chars; measured exposure is 0, but that is over detected values only. |
| **Exposure reduction is conservative.** Credential-value suppression is unconditional in perception, so the baseline never reads the password either. | The true gap versus a naive agent is larger than 242 → 0; the number understates the result. |
| **Single process.** | The guarantee is about what crosses the boundary, not about what exists in RAM. |
| **No vision cloaking.** | Interface defined, unimplemented. "No pixels left the device" is the current, stronger claim. |
| **Ranking is lexical.** | Measured now: it contributes 10–24 points of reduction on top of dropping text. A control whose label shares no word with the task survives only through the role tie-break, which is a heuristic. |

---

## Next steps, in the order I would do them

1. **Run `eval live` with a capable model.** Needs an API key; one command,
   ~$1.08 upper bound, closes the single
   largest gap in the project. The live run now also reports missing-context
   flags, so a model failing for lack of context is distinguishable from one
   failing for other reasons.
2. **Get NER running somewhere.** spaCy cannot load on this machine (Application
   Control). Either add an allow-rule for the venv or measure on another machine;
   until then, person-name recall is zero and the five-layer claim needs
   qualifying.
3. **A paraphrase task.** One whose goal shares no vocabulary with the prose that
   carries its fact ("the number in the notice" vs "application reference").
   Lexical page-text selection should fail it; that would size the remaining
   over-minimization risk and motivate (or not) an embedding-based selector.
4. **Two-process isolation.** The strongest remaining structural improvement,
   and the natural answer to "the agent process still holds raw bytes".

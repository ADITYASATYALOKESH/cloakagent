# CloakAgent — status

Last updated 2026-12-07. Kept current so the project's state is readable without
reconstructing it from commits.

- **Tests:** 382 passing (~40 s), ruff clean
- **Source:** ~7,200 lines across 44 modules; ~4,400 lines of tests
- **Commits:** 6 on `main`, working tree clean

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

# Task success under real reasoning (~$0.61 upper bound, asks before sending)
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
| Screenshot capture (for the OCR layer only) | works, off by default |
| Stale-ref rejection rather than guessing a target | works |

### Detection — `cloakagent/privacy/detectors/`

| Layer | State |
|---|---|
| 1. Structural (DOM attributes, `autocomplete`, labels) | works |
| 2. Validated patterns (Luhn, Verhoeff, mod-97, PAN, JWT, key prefixes, PEM) | works |
| 3. Shannon entropy for unprefixed secrets | works |
| 4. Presidio/spaCy NER | implemented, **unverified** — model not downloaded |
| 5. Local OCR via Tesseract | implemented, **unverified** — binary not installed |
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
| Three minimization strategies | works |
| Enforced boundary: type separation + fail-closed re-scan | works |
| Placeholder spans excluded from the re-scan | works |

### Reasoning — `cloakagent/llm/`

| Adapter | State |
|---|---|
| Anthropic (`claude-opus-5` default) | implemented, **never called live** |
| Ollama (local) | implemented, **never called live** |
| Mock (scripted / responder) | works |
| Structured-output constrained proposals | works (verified via fake client) |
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
| Synthetic corpus as single source of ground truth | works |
| Generated fixture sites, query-reflecting | works |
| Attacker origin for injection testing | works |
| Scripted suite + baseline comparison | works |
| Metrics: exposure, context reduction, latency, denials, approvals | works |
| Unscripted live suite, page-verified success | works (not yet run live) |
| Cost estimation with upper bound | works |

---

## What works

Everything in the scripted path, end to end, against a real browser:

- **Zero exposure.** 116 planted values reach the baseline; 0 reach the
  protected configuration. Counted, not estimated.
- **48.9% context reduction** at equal task success.
- **~1 ms privacy overhead** on a ~60 ms step.
- **Injection resistance.** The adversarial page is denied even when the model
  is scripted to comply, with no vault resolution recorded.
- **Placeholder round-trip.** The model emits `[PASSWORD_1]`, never sees the
  value, and the page receives the real one — page-verified.
- **Context sufficiency (bounded).** All three non-adversarial live tasks are
  solvable by reference policies reading only `SanitizedContext`.

## What doesn't work, or isn't proven

| Gap | Why it matters |
|---|---|
| **No live model run.** `eval live` is built and tested but has never called an API — no credentials on this machine. | The second central claim ("a real model can act on minimized context") rests only on reference solutions, which are weaker evidence. |
| **NER layer unverified.** Code is written; `en_core_web_sm` was never downloaded. | Names, orgs, and locations are currently undetected. Recall on person-name PII is effectively zero. |
| **OCR layer unverified.** Code is written; Tesseract is not installed. | Canvas-rendered and image-based sensitive content is undetected. |
| **Four tasks, one fixture site.** | Not enough to make a quantitative claim about task success in general. |
| **Exposure reduction is conservative.** Credential-value suppression is unconditional in perception, so the baseline never reads the password either. | The true gap versus a naive agent is larger than 116 → 0; the number understates the result. |
| **Single process.** | The guarantee is about what crosses the boundary, not about what exists in RAM. |
| **No vision cloaking.** | Interface defined, unimplemented. "No pixels left the device" is the current, stronger claim. |
| **BM25 ranking is weak on dense pages.** At `top_k=20` on a 24-candidate page it filters little. | Context reduction comes mostly from dropping page text, not from ranking. Worth measuring separately. |

---

## Next steps, in the order I would do them

1. **Run `eval live`.** One command, ~$0.61, closes the single largest gap in the
   project. Everything else is secondary until this number exists.
2. **Install the NER model and Tesseract, then re-measure.** Both layers are
   written and unverified, which is the worst state for code to be in — it
   either works and the recall numbers improve, or it does not and the claim
   about five layers needs qualifying. `python -m spacy download en_core_web_sm`.
3. **Widen the task suite.** Ten to fifteen tasks across two or three fixture
   sites, including multi-page flows and at least one task that genuinely needs
   information the minimizer might drop — the interesting failure mode is
   over-minimization, and the current suite cannot produce it.
4. **Measure ranking in isolation.** Separate the reduction from dropping page
   text from the reduction from element ranking, and sweep `top_k`. Right now
   they are conflated, and the ranking contribution may be near zero.
5. **Add an over-minimization metric.** Count how often the agent reports that
   something necessary was missing. That is the cost side of minimization and it
   is currently unmeasured, which makes the reduction figure look free.
6. **Two-process isolation.** The strongest remaining structural improvement,
   and the natural answer to "the agent process still holds raw bytes".

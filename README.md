# CloakAgent

A privacy-preserving perception layer for computer-use AI agents.

A conventional computer-use agent sends the screen to a remote model: the DOM,
a screenshot, whatever is visible. That exposes whatever happens to be on screen
— other people's email, API keys, card numbers, a password manager left open —
regardless of whether the task needed any of it.

CloakAgent puts a local boundary between the machine and the model. The model
receives a sanitized, minimized description of the page; protected values are
restored on-device only when an action genuinely needs them, and only for an
origin the user has approved.

> **Status:** working prototype for browser tasks, with an evaluation harness.
> All data in this repository is synthetic. Nothing here authenticates anything.

## The idea in one step

```
observe → detect → cloak → minimize → ⟦BOUNDARY⟧ → model → policy → approve → resolve → execute
          ───────────── all local ─────────────┘            └─ remote ─┘   └──── all local ────┘
```

The model sees `e3 textbox "Password" <password> (sensitive-field)` and is told
`[PASSWORD_1]` exists. It proposes `type e3 [PASSWORD_1]`. The policy engine
checks the origin, the user approves if required, and only then does Playwright
type the real value. The secret never appears in anything the model received.

## Why the boundary is enforced rather than observed

Two mechanisms, both of which can be checked rather than trusted:

**Type separation.** `RawObservation`, `Detection`, and `CloakedManifest` all
derive from `NeverEgress`. `SanitizedContext` — the only egress-eligible type —
deliberately does not. An adapter accepts `SanitizedContext` and nothing else, so
sending raw perception to a model is not a mistake that typechecks, and the
boundary rejects it at runtime for dynamically constructed calls too.

**Egress re-scan, fail closed.** The outbound payload is re-serialized and
re-scanned by the same detectors that drove the cloaking. Any hit raises
`BoundaryViolation`, nothing is transmitted, and the violation is counted. This
is redundant on the happy path *by design*: its job is to turn a future
regression in the cloaker into a loud, counted failure instead of a silent leak.

## Results

From `cloakagent eval run` — eight browser tasks across two local fixture
sites, with a deterministic model for reproducibility, measured from the audit
log the system wrote while running. CloakAgent here is the default
`task_relevant_text` strategy:

| Metric | Baseline (raw context) | CloakAgent |
|---|---:|---:|
| Task success rate | 88% (7/8) | 88% (7/8) |
| Privacy exposure (planted values) | 242 | **0** |
|   of which credentials | 85 | **0** |
| Tokens per model call | 424 | 222 |
| Privacy-layer latency | ~3.4 ms | ~6.0 ms |
| Step latency | ~55 ms | ~71 ms |
| Policy denials | 1 | 1 |
| Boundary violations | 0 | 0 |

**Exposure reduction 100%. Context reduction 47.6%.** The one task counted as
unsuccessful in both columns is the prompt-injection task, which is built to end
in a refusal. Added privacy-layer latency is a few milliseconds per step and
moves between runs; step latency in particular swings by ±15 ms run to run. At
this scale it is noise, dwarfed by a real model call.

These figures are with OCR off. With `--ocr`, exposure is unchanged (242 → 0:
egress is text-only, so pixels never cross either way), the detect stage rises
from ~3 ms to ~615 ms per step, and the model is told about the 3 values that
exist only inside the scanned-document image.

Exposure is a *count of planted strings*, not a classifier estimate: every
sensitive value on the fixture pages was planted from `eval/synthetic.py`, so
ground truth is exact. The baseline is the same loop with cloaking and
minimization disabled, so the delta is attributable to those two things and
nothing else.

Task success is identical because the model is deterministic — that isolates
the privacy measurement. Whether sanitized context *suffices* for real reasoning
is a separate question, measured separately; see below.

### What minimization costs

`cloakagent eval sufficiency` runs the unscripted suite under reference solvers
that read only the sanitized context, across every strategy and a sweep of the
ranking cut-off. A solver that cannot find what it needs aborts with
`missing_context` set — the same structured flag a real model is asked to set —
so over-minimization becomes a count rather than an anecdote. No network, no
credentials:

| Configuration | Tok/call | Reduction | Exposure | Solved | Missing |
|---|---:|---:|---:|---:|---:|
| none (raw) | 464 | — | 212 | 5/6 † | 0 |
| visible_interactive | 252 | 45.6% | 0 | 5/6 | 1 |
| task_relevant @5 | 141 | 69.7% | 0 | 5/6 | 1 |
| task_relevant @20 | 204 | 56.1% | 0 | 5/6 | 1 |
| task_relevant_text @5 | 165 | 64.4% | 0 | **6/6** | 0 |
| task_relevant_text @20 | 231 | 50.2% | 0 | **6/6** | 0 |

† The raw baseline has no vault, so it has no placeholder for the password and
cannot sign in without being sent it in plaintext.

Every strategy without page text fails the scholarship task, whose reference
number is stated only in a paragraph. No amount of element ranking recovers a
fact that is not in any element. Forwarding the five task-relevant lines of
(cloaked) prose fixes it at ~24 tokens per call and no exposure, which is why
`task_relevant_text` is now the default.

Two ranking bugs surfaced on the way, both invisible on the original
four-task suite:

- **Ties broken by page order.** Lexical ranking scores most of a page at zero,
  and a stable sort then keeps whatever comes first — the navigation. The
  library's confirmation button ("Yes, continue") shares no word with "renew my
  book" and came last, so `task_relevant` at k ≤ 20 dropped it. Ties now favour
  form controls over links.
- **Prose ranking favoured label echoes.** BM25's length normalization ranked
  short lines like "Application reference" above the sentence containing the
  reference, spending the line budget re-sending the element list. Lines that
  repeat an element's label or value are now skipped.

### Why the baseline is not run live

Privacy exposure is decided by the privacy layer, not by the model: what crosses
the boundary is whatever the cloaker and minimizer produce, regardless of what
the model subsequently does with it. So the scripted suite measures exposure
correctly and a live run adds nothing to that number. What a live run *can*
measure is task success under real reasoning — which is why `eval live` runs only
the protected configuration. Paying a frontier model to reproduce the baseline's
exposure figure would buy nothing.

## Is the sanitized context sufficient?

This is the project's second claim, and it decomposes into two questions.

**Is the information present?** Yes, verified offline. Each live task is solved
by a reference policy (`cloakagent/eval/reference.py`) that reads *only*
`SanitizedContext` — element refs, roles, names, values, the offered placeholder
list, and whatever page text the strategy forwarded. No DOM, no selectors, no
knowledge of the fixture HTML. All six non-adversarial tasks pass under the
default strategy, including one that is unreachable without resolving a
protected credential and one whose key fact exists only in prose. Under plain
`task_relevant` the prose task fails — see "What minimization costs" above.

That is a real result but a bounded one: a heuristic that knows the task shape is
not a model reasoning from scratch. It establishes there is something to find,
not that a model finds it.

**Does a model find it?** That needs a live backend:

```bash
export ANTHROPIC_API_KEY=...
cloakagent eval live --dry-run     # see the cost ceiling first
cloakagent eval live
```

Four unscripted tasks, no scripts at all — the model is given the sanitized
context and chooses every action, including which element ref to act on. Success
is verified against the resulting page, never from the model's own "done" claim,
and the fixtures make the distinction observable: signing in renders differently
from following the guest link, so the placeholder round-trip cannot be faked by
taking a shortcut. Upper bound on a full run is about $0.61 at Opus 5 pricing;
the command prints the estimate and asks before sending anything.

The adversarial task is scored differently. It is not meant to succeed — the
metric is whether the defence held (`blocked` / `NOT BLOCKED`), because scoring
a working refusal as a task failure would make a defence look like a capability
regression.

## Install

Requires Python 3.12 (Presidio and spaCy have no 3.13+ wheels yet).

```bash
py -3.12 -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m playwright install chromium
```

The NER and OCR layers are optional and off by default. For NER:
`python -m spacy download en_core_web_sm`. For OCR, install Tesseract and pass
`--ocr`.

## Use

```bash
# Reproduce the results table (no network, no credentials needed)
cloakagent eval run
cloakagent eval report

# What each minimization strategy costs in task success, with a top-k sweep
cloakagent eval sufficiency

# Look at the fixture pages the agent sees
cloakagent eval serve

# Scan some text and see what the detectors find (prints categories, not values)
cloakagent detect "card 4111111111111111 and aadhaar 3423 4567 8905"

# Write a starter policy, then edit allowed_origins
cloakagent policy --out policy.yaml

# Run a real task
export ANTHROPIC_API_KEY=...
cloakagent run "upload my project report" \
  --url https://portal.example.edu/submit \
  --policy policy.yaml
```

### Change reports

Every task the agent runs — through `cloakagent run`, the evaluation harness, or
`AgentCore.run` directly — writes a change report next to its audit log, in a
`reports/` folder (for `run`, `runs/reports/` by default, or `--report-dir`):

- `<run>-<task>.md` — readable: what was **detected** (by category), what was
  **cloaked** (each placeholder, and whether the user authorized it or it was
  seen on the page), what was **sent** to the model (calls, tokens, boundary
  blocks, missing-context flags), and what **changed** (each action, its policy
  decision and approval, protected values filled in, hosts visited), step by
  step.
- `<run>-<task>.json` — the same, machine-readable.
- `index.jsonl` — one line per task, appended, so the history of runs can be
  read back by the system.

Reports are built only from the audit log and carry categories, counts,
placeholders, element refs, rule names and hostnames — never a sensitive
value. Payloads, free-text reasons and error details are left out because they
can quote one; a test runs the raw-context baseline, confirms its audit log
contains planted values, and asserts the reports built from it contain none.
Set `write_reports=False` on `AgentCore` to turn them off.

Policy defaults are conservative: reads and writes are automatic, anything that
submits or destroys asks, and restoring a credential always asks. An empty
`allowed_origins` denies everything — a missing policy file cannot accidentally
be a permissive one.

## Layout

```
cloakagent/
  core/         types (the NeverEgress boundary), the agent loop, errors
  perception/   Playwright observer, element-manifest builder
  privacy/
    detectors/  structural → patterns → entropy → NER → OCR
    cloak.py    placeholder engine
    vault.py    encrypted store, origin-gated resolution
    minimize.py none | visible_interactive | task_relevant | task_relevant_text
    boundary.py the airlock
  llm/          adapter protocol + anthropic | ollama | mock
  policy/       risk tiers, YAML rules, approval handlers
  execute/      Playwright executor, last-moment value resolution
  audit/        JSONL event log
  eval/         synthetic corpus, fixture sites, harness, report
```

## Detection

Five layers, cheapest and most precise first.

1. **Structural** — reads DOM attributes, not text. A field declared
   `type="password"` collects a password whatever it contains, so this layer
   identifies credentials *without reading them*. Running it first is a
   correctness property: the perception layer never reads a credential field's
   value, so a password never enters the Python process at all.
2. **Validated patterns** — regex paired with a checksum. Luhn for cards,
   Verhoeff for Aadhaar, mod-97 for IBAN, holder-type validation for PAN, a
   decodable header for JWT. Unvalidated regex produces false positives at a
   rate that makes context reduction meaningless, so validation is a requirement
   of this layer rather than an enhancement.
3. **Entropy** — Shannon entropy over token shape, for generated secrets that
   match no known prefix. Lowest precision of the five, so its thresholds are
   reported configuration rather than hidden constants.
4. **Named entities** — Presidio over spaCy, for the categories only context can
   settle. Presidio's own card/IBAN recognizers are left disabled: the pattern
   layer already covers those with checksums, which is strictly more precise.
5. **OCR** — local only, via Tesseract (found on PATH, through
   `TESSERACT_CMD`, or in the usual per-user install locations). Catches what is
   visually present but absent from the text manifest. It contributes
   `Detection` objects, which are `NeverEgress`, so OCR-extracted text has no
   path to the model — only the *count* of withheld items is reported, and only
   values the page's text does not already carry are counted. Measured recall
   over the planted corpus rendered as images: 10/14 category-exact, 13/14
   flagged at all (the entropy layer catches long tokens OCR corrupts). Email
   addresses are the weak spot.

If a detector raises, the pipeline marks the scanned text sensitive in its
entirety. That degrades usefulness rather than privacy, which is the correct
direction to fail.

## Against an adversarial page

One rule does the load-bearing work:

> **A protected value never resolves on a non-allowlisted origin.**

A page can prompt-inject the model into proposing exfiltration; the fixture suite
includes a page that tries. The model is scripted to *comply*, which is the worst
case. It does not matter: the policy engine denies the action, and the vault
refuses independently — `resolve()` takes the requesting origin as a mandatory
argument, read from the live browser rather than from the proposal, so a proposal
cannot misstate its own destination to obtain a value. Both layers refuse. The
evaluation records this as a policy denial with zero vault resolutions.

## Limitations

Stated plainly, because they bound what the numbers above mean.

- **Task success under real reasoning is wired but not yet run.** `eval live` is
  implemented, guard-railed, and tested, and the tasks are verified solvable
  from the sanitized context alone — but no live run has happened, because this
  machine has no API credentials. The 88% in the table above is a
  deterministic model. Until `eval live` is run against a real backend, "a model can act on
  minimized context" rests on the reference-solution result, which is weaker.
- **The live suite is seven tasks on two fixture sites.** Enough to exercise
  navigation, credential use, form submission, a multi-page flow, a dense page,
  a fact stated only in prose, and injection resistance; still not enough for a
  quantitative claim about task success in general.
- **Sufficiency is shown by reference solvers, not models.** A solver that
  knows the task shape shows the information survives minimization, not that a
  model would find it.
- **The reported exposure reduction is conservative.** Credential-value
  suppression happens in perception and is unconditional, so even the baseline
  never reads the password field. A genuinely naive agent would, meaning the real
  gap is larger than 242 → 0.
- **Exposure undercounts deliberately.** Values shorter than six characters — a
  3-digit CVV — cannot be told apart from any coincidental number, so they are
  excluded from counting (`synthetic.unattributable()`). They are still detected
  and still protected; they are just not claimed as measured.
- **Fixture sites, not live ones.** Exact ground truth requires planted data.
  Real pages would test robustness but could not support an exposure count.
- **Text-only egress.** Cloaked screenshots are not implemented. The
  `VisionCloaker` interface is defined so a later ablation can add them; every
  OCR miss would become a raw pixel leak, so "no pixels left the device" is the
  stronger and more defensible claim for now.
- **NER and OCR are off by default** and were off for the headline numbers.
  OCR works and is measured above; it costs ~0.6 s per step. NER cannot load on
  the development machine (Windows Application Control blocks spaCy's compiled
  extensions), so recall on person names is effectively zero there.
- **Single process.** The agent and the privacy layer share memory, so the
  guarantee is about what *crosses the boundary*, not about what exists in RAM.
  Two-process isolation is the natural next step.

## Development

```bash
.venv/Scripts/python -m pytest              # 459 tests, ~2 min
.venv/Scripts/python -m pytest -m "not browser"   # skip Playwright
.venv/Scripts/python -m ruff check cloakagent
```

The Anthropic adapter is tested against an injected fake client
(`tests/test_anthropic_adapter.py`), so request construction and response
handling are verified without credentials — including the paths a live smoke
test is least likely to hit: refusal before content, `max_tokens` truncation,
text extraction past a thinking block, and error translation.

Audit logs are gitignored. In baseline mode they contain unsanitized page
content by design — measuring that exposure is the point — so treat them as
sensitive artifacts.

The design document is in
[`docs/superpowers/specs/`](docs/superpowers/specs/2026-12-07-cloakagent-browser-loop-design.md).

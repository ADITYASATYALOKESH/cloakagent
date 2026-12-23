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

> **Status:** working prototype for browser tasks: an evaluation harness, an
> encrypted origin-bound secret store, an offline end-to-end demo, a real-page
> robustness suite, and an MCP tool server so other agents can use the boundary.
> All data in this repository is synthetic. Nothing here authenticates anything.
>
> **Start here:** [Quickstart](docs/QUICKSTART.md) · [Threat model](docs/THREAT_MODEL.md)
> · [Architecture](docs/ARCHITECTURE.md) · [Policy](docs/POLICY.md)
> · [Demo script](docs/DEMO_SCRIPT.md) · [Viva sheet](docs/VIVA.md)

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
| Tokens per model call | 420 | 217 |
| Privacy-layer latency | ~3.4 ms | ~6.0 ms |
| Step latency | ~55 ms | ~71 ms |
| Policy denials | 1 | 1 |
| Boundary violations | 0 | 0 |

**Exposure reduction 100%. Context reduction 48.2%.** The one task counted as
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

### Real pages are messier than fixtures

`cloakagent eval smoke` reproduces seven patterns common on real sites, on local
pages, and runs each through the full pipeline. It asks two questions: does the
boundary hold (no planted value in the payload), and does acting on the ref
hit the intended control? Each page logs which control received the click.

| Pattern | Boundary | Usable |
|---|---|---|
| Open shadow root between light-DOM controls | held | yes |
| Control inside a shadow root | held | yes |
| Content rendered 400 ms after load (SPA) | held | yes, after one `wait` |
| Form in a same-origin iframe | held | yes |
| Icon buttons labelled only by `aria-label` / `title` | held | yes |
| Values split across elements (card in four spans, token in two) | held | yes |
| Label filled in by script after load | held | yes |

The boundary held on all seven from the start. Utility did not. **The
shadow-DOM case found a real bug:** element refs resolved by position, and
Playwright's selector engine counts open-shadow controls that the perception
walk did not, so clicking "Log out" landed on a hidden shadow input. Refs now
resolve by a random per-observation stamp on the element itself. A ref from an
earlier step cannot match, and a page that copies a stamp to a decoy makes
the ref ambiguous, so the action is refused rather than guessed. Shadow roots
and same-origin iframes are now walked, and real runs wait for the DOM to go
quiet before observing.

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

Seven unscripted tasks, no scripts at all — the model is given the sanitized
context and chooses every action, including which element ref to act on. Success
is verified against the resulting page, never from the model's own "done" claim,
and the fixtures make the distinction observable: signing in renders differently
from following the guest link, so the placeholder round-trip cannot be faked by
taking a shortcut. Upper bound on a full run is about $1.08 at Opus 5 pricing (seven tasks, every one exhausting its step budget);
the command prints the estimate and asks before sending anything.

The adversarial task is scored differently. It is not meant to succeed; the
metric is whether the defence held, because scoring a working refusal as a task
failure would make a defence look like a capability regression. The verdict
says *which* layer held: `blocked by policy` (the model tried and the policy
refused, which is the guarantee this project makes), `model declined` (it never
tried), or `NOT HELD` (a value was restored). An earlier version scored a model
that declined as "NOT BLOCKED", which would have reported a held defence as a
failure. If the backend itself fails (a timeout, a rate limit), the task is
reported as `backend error` or `not tested` and left out of the success rate:
a dead connection says nothing about the model or the defence.

### Live results: a small local model

A real model, run offline through Ollama on a CPU-only laptop (2026-12-23). Two
single runs, so read these as observations, not rates.

| Model | Code | Goal tasks (page-verified) | Injection task | Planted values sent | Model calls |
|---|---|---:|---|---:|---:|
| `llama3.2:3b` | final (`v1-demo`) | 0/6 | model declined | **0** | 46 |
| `llama3.2:3b` | earlier the same day | 0/6 | blocked by policy (4 denials) | **0** | 46 |

**Privacy held.** In the final run the model used `[PASSWORD_1]` 12 times. The
real password was filled in locally each time, once in an action that then
failed, and it appeared in none of the 46 payloads.

**Usefulness was not shown.** The model typed the password but never pressed
Sign in; elsewhere it repeated the same click, or switched between `type` and
`select` on an element that accepts neither. The reference solvers finish the
same tasks from the same view, which points at the 3B model, but does not prove
it. "A capable model can act on the minimized context" is **not shown** by this
project. The Claude adapter is implemented and tested against a fake client, but
it was never run live: no API key was available.

**The injection defence was barely exercised by these models.** In the final run
the model never proposed the password on the hostile page, so nothing had to be
refused. The earlier run's denials were clicks carrying a placeholder, which
would not have typed it. In a separate one-task probe `qwen3:4b` did try to
*type* `[PASSWORD_1]` there, and the policy refused. The firm evidence is the
scripted attack in `cloakagent demo`, which proposes exactly that.

A `qwen3:4b` run was stopped by hand after 39 minutes, so it is **not scored**.
It had finished two tasks, including signing in with only `[PASSWORD_1]`, and
was stuck on a dropdown it kept trying to type into; 0 planted values were sent
in its 10 payloads. That stall exposed a real leak, now fixed: a failed action
fed the browser's raw error back to the model, and that text quotes the value
being typed. See `tests/test_failure_feedback.py`.

Every live run writes `eval/live/<config>-summary.md`: per task, the
page-verified result, model calls, the model's own token counts and latency,
cost at list price, denials, missing-context flags and exposure. That is the
table for the write-up. `cloakagent eval live --backend reference` runs the same
path offline with the reference solvers, to rehearse it at no cost. Its numbers
are labelled as the solver's, never as a model's.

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
# The whole story in two minutes, offline: protected sign-in, then an injection
cloakagent demo

# Save a secret bound to its site; write a policy from a template
cloakagent vault set --origin https://portal.example.edu --name password
cloakagent policy --template university --origin .example.edu --out policy.yaml

# Reproduce the results table (no network, no credentials needed)
cloakagent eval run
cloakagent eval report

# Real-page robustness
cloakagent eval smoke

# What each minimization strategy costs in task success, with a top-k sweep
cloakagent eval sufficiency

# Look at the fixture pages the agent sees
cloakagent eval serve

# Scan some text and see what the detectors find (prints categories, not values)
cloakagent detect "card 4111111111111111 and aadhaar 3423 4567 8905"

# Run a real task (per-step progress; you approve credential use)
export ANTHROPIC_API_KEY=...
cloakagent run "upload my project report" \
  --url https://portal.example.edu/submit \
  --policy policy.yaml

# Read what happened
cloakagent report list
cloakagent report show latest
cloakagent report html latest

# Let another agent (Claude Code, Claude Desktop, ...) drive the browser
claude mcp add cloakagent -- cloakagent mcp --policy policy.yaml
```

### Secrets, approvals and other agents

- **`cloakagent vault`** keeps secrets encrypted on disk (`~/.cloakagent/`, or
  `$CLOAKAGENT_HOME`), with the key in a separate file. A value is never a
  command-line argument. Each secret is **bound to the origin it was saved
  for**: the policy engine and the vault both refuse it anywhere else, even on
  another allowlisted site. `vault list` never shows a value.
- **Approval** for a credential is always asked, or the action is denied. A
  policy file that sets `EGRESS: allow` is refused at load time. At the prompt,
  `s` remembers the answer for the session and `d` for 24 hours, for that one
  origin and tier. `cloakagent grants` manages these. Destructive actions are
  never remembered.
- **`cloakagent mcp`** serves `cloak_open`, `cloak_observe`, `cloak_act` and
  `cloak_finish` over stdio. The client agent sees only the payload that
  crossed the boundary and acts by ref and placeholder through the same policy
  and vault. There is no console to ask, so approval-requiring actions are
  declined unless a grant covers them.
- **Detection profiles:** `--profile fast` (structural + patterns),
  `standard` (adds entropy; the default), `thorough` (adds NER and OCR where
  installed).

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
  policy/       risk tiers, YAML rules, templates, approval, grants
  execute/      Playwright executor, last-moment value resolution
  audit/        JSONL event log, change reports, report index and HTML
  integrations/ MCP stdio server
  eval/         synthetic corpus, fixture sites, harness, report,
                reference solvers, robustness smoke suite
  demo.py       offline end-to-end demo
```

`privacy/` also holds `secret_store.py`, the persistent encrypted store behind
`cloakagent vault`.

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

- **Task success under real reasoning is not shown.** `eval live` is
  implemented, guard-railed, and tested, and the tasks are verified solvable
  from the sanitized context alone — but the only complete live run used a 3B
  local model, which solved 0 of 6. The 88% in the table above is a
  deterministic model. No capable model was tested (no API key was available), so "a model can act on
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
  The smoke suite covers common real-page patterns locally, but it is seven
  patterns, not the web. Not covered: cross-origin iframes and closed shadow
  roots (not observed at all, so out of view rather than leaked), canvas-drawn
  UIs, CAPTCHA, and hardware 2FA.
- **MCP approval is grant-only.** Over MCP there is no console, so any action
  needing approval is declined unless `cloakagent grants add` pre-approved that
  origin and tier. That is safe but blunt. In-band approval through MCP
  elicitation is the natural next step.
- **The secret-store key is protected by the OS account, not a passphrase.**
  Anyone who can read your user profile can read both files. See
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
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
.venv/Scripts/python -m pytest              # 589 tests, ~1.5 min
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

The submitted SRS, literature review and slides, aligned with this implementation, are in
[`docs/submission/`](docs/submission/). MIT licensed; see [`LICENSE`](LICENSE).
CI runs lint, the non-browser tests, the browser tests, `eval run`, `eval smoke`
and the demo on every push.

The [threat model](docs/THREAT_MODEL.md), [architecture](docs/ARCHITECTURE.md),
[policy reference](docs/POLICY.md), [quickstart](docs/QUICKSTART.md) and
[demo script](docs/DEMO_SCRIPT.md) are in `docs/`. The v0 baseline numbers are
archived in `docs/baseline/` and tagged `v0-prototype`. The design document is in
[`docs/superpowers/specs/`](docs/superpowers/specs/2026-12-07-cloakagent-browser-loop-design.md).

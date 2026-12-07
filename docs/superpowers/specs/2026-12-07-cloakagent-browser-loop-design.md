# CloakAgent — Browser Loop Design

**Date:** 2026-12-07
**Status:** Approved
**Scope:** First vertical slice — browser-based computer-use loop, end to end

---

## 1. Purpose

CloakAgent places a privacy-preserving perception layer between a computer and the Large
Language Model that reasons about it. Conventional computer-use agents ship raw screenshots
and DOM content to a remote model, exposing passwords, personal identifiers, financial
details, API keys, and private documents that the task never required.

This slice proves one claim end to end:

> A sanitized, minimized context is sufficient for a remote LLM to select correct actions,
> and the privacy boundary can be *enforced* rather than merely observed.

Everything in this document serves that claim. Desktop applications, terminal output, and
filesystem perception are explicitly out of scope and deferred to later slices.

---

## 2. Scope

### In scope

- Browser perception through Playwright: DOM text, accessibility tree, screenshot bytes, URL
- Five-layer local sensitive-data detection
- Cloaking to stable placeholders, backed by a local encrypted vault
- Three selectable context-minimization strategies
- An enforced egress boundary with fail-closed semantics
- Pluggable LLM reasoning: Anthropic (default), Ollama (local), Mock (tests)
- Risk-tiered policy engine with explicit user approval for sensitive actions
- Playwright action execution with last-moment vault resolution
- JSONL audit log and an evaluation harness producing the full metrics table

### Out of scope for this slice

- Desktop application and terminal perception
- Filesystem traversal and document content analysis
- Sending cloaked screenshots to the LLM (interface defined, not implemented — see §6.6)
- Multi-process isolation of the privacy layer (see §12)
- Any interaction with real credentials or live authenticated sites

---

## 3. Architecture

### 3.1 The boundary model: enforced airlock

Three architectures were considered.

A **pipeline of filters** chains perception, detection, cloaking, and minimization, then calls
the LLM. It is simple, but nothing structurally prevents raw data reaching the model — the
boundary is a convention, and a single careless call voids the thesis silently.

A **two-process isolation** model runs perception and privacy in one OS process and the agent
core in another, with narrow IPC carrying only sanitized context. This gives the strongest
guarantee — the agent process never holds raw bytes — at the cost of serialization overhead
and difficult debugging.

The **enforced airlock** was selected. Two mechanisms make the boundary real:

1. **Type separation.** `RawObservation` and `SanitizedContext` are distinct types.
   `LLMAdapter.propose()` accepts only `SanitizedContext`. Passing raw perception to the model
   is not a mistake that can be made — it does not typecheck, and it fails validation at
   runtime for dynamically constructed calls.

2. **Egress re-scan, fail closed.** Immediately before transmission, every outbound payload is
   re-serialized and re-scanned by the *same* detector pipeline that produced the cloaking. Any
   hit raises `BoundaryViolation`: the step aborts, nothing is transmitted, and the event is
   recorded in the audit log.

The re-scan is deliberately redundant. Its purpose is not to catch what the cloaker missed on
the happy path but to convert any future regression in the cloaker into a loud, logged,
countable failure instead of a silent leak. The count of boundary violations is itself a
reported metric (§9).

### 3.2 Module layout

```
cloakagent/
  core/
    types.py          RawObservation, SanitizedContext, ActionProposal, ...
    agent.py          the perception -> reasoning -> validation -> execution loop
    state.py          task state, step budget, history
  perception/
    browser.py        Playwright observer -> RawObservation
    manifest.py       element manifest builder, stable ElementRef assignment
  privacy/
    detectors/
      base.py         Detector protocol, DetectorPipeline
      structural.py   input[type=password], autocomplete hints, aria hints
      patterns.py     checksum-validated regex detectors
      entropy.py      Shannon-entropy secret scan
      ner.py          Presidio + spaCy named-entity detection
      ocr.py          local-only screenshot OCR, never egresses
    cloak.py          placeholder engine
    vault.py          placeholder <-> real value, encrypted at rest
    minimize.py       none | visible_interactive | task_relevant
    boundary.py       the airlock: egress gate, fail-closed
  llm/
    base.py           LLMAdapter protocol
    anthropic.py      default remote adapter
    ollama.py         local adapter
    mock.py           deterministic adapter for tests
  policy/
    engine.py         risk classification and rule evaluation
    rules.py          YAML policy loading and validation
    approval.py       CLI approval prompts
  execute/
    executor.py       Playwright action execution, last-moment vault resolution
  audit/
    log.py            JSONL event log
    events.py         event schema
  eval/
    harness.py        task runner across configurations
    baseline.py       raw-context agent for comparison
    fixtures/         local static sites seeded with synthetic PII
    report.py         metrics computation from audit logs
```

Each module has one purpose, a narrow public interface, and is testable without the others.
The privacy layer in particular has no dependency on the LLM layer or the executor.

### 3.3 Core types

| Type | Role |
|---|---|
| `RawObservation` | DOM text, accessibility tree, screenshot bytes, URL, timestamp. Never crosses the boundary. |
| `Detection` | character span, category, confidence, originating detector |
| `ElementRef` | stable `e1..eN` identifier for one interactive element |
| `CloakedManifest` | element manifest with sensitive values replaced by placeholders |
| `SanitizedContext` | the only type `LLMAdapter.propose()` accepts |
| `ActionProposal` | action verb, `ElementRef`, values expressed as placeholders |
| `PolicyDecision` | `allow` \| `require_approval` \| `deny`, with reason and risk tier |
| `AuditEvent` | one record per pipeline stage per step |

`ElementRef` carries a second privacy benefit beyond indirection: the LLM issues
`click e7`, and never receives a CSS selector, XPath, or DOM fragment. Selector resolution
stays entirely on-device.

---

## 4. Data flow

One step of the agent loop:

```
  observe          BrowserObserver.observe()        -> RawObservation
  detect           DetectorPipeline.scan(raw)       -> list[Detection]
  cloak            Cloaker.apply(raw, detections)   -> CloakedManifest + vault writes
  minimize         Minimizer.select(manifest, task) -> SanitizedContext
+-------------------------------------------------------------------------+
| BOUNDARY   PrivacyBoundary.send(ctx)                                    |
|            re-serialize, re-scan with the same detectors,               |
|            raise BoundaryViolation on any hit, transmit nothing         |
+-------------------------------------------------------------------------+
  reason           LLMAdapter.propose(ctx)          -> ActionProposal
  validate         PolicyEngine.evaluate(proposal)  -> PolicyDecision
  approve          Approval.request(decision)       -> bool   (if required)
  resolve          Vault.resolve(placeholder)       -> real value (inside executor only)
  execute          ActionExecutor.run(action)       -> new browser state
  audit            AuditLog.record(...)             -> JSONL
```

Vault resolution happens *inside* the executor, after the policy decision, immediately before
the keystroke. The LLM emits `[PASSWORD_1]`; Playwright types the real value. The secret never
exists in any LLM-bound structure at any point in the loop.

---

## 5. Perception

`BrowserObserver` wraps a single Playwright page handle and produces a `RawObservation`
containing the DOM text content, the accessibility tree snapshot, raw screenshot bytes, the
current URL, and a timestamp.

The accessibility tree is the primary source for the element manifest: it is already
semantically labelled, far smaller than the DOM, and reflects what is actually perceivable.
The DOM supplements it for structural attributes the a11y tree omits — notably `input` types
and `autocomplete` values, which the structural detector depends on.

`ManifestBuilder` assigns stable `ElementRef` identifiers to interactive elements. Stability is
scoped to a step: refs are reassigned on each observation, and the mapping from ref to
Playwright locator is held on-device for the duration of that step only. An `ActionProposal`
referencing a stale ref is rejected by the executor rather than guessed at.

Screenshot bytes exist in the `RawObservation` solely so the OCR detector can read them.
They have no path to the LLM in this slice.

---

## 6. Sensitive-data detection

Five layers, ordered cheapest and most precise first. All run locally. Results are merged by
span with the highest-confidence detection winning, so overlapping hits do not produce
duplicate placeholders.

### 6.1 Structural

Reads DOM attributes rather than text: `input[type="password"]`,
`autocomplete="cc-number" | "cc-csc" | "one-time-code"`, and ARIA labels matching known
sensitive-field vocabulary. Zero text analysis, highest precision, and it catches credentials
before their values are ever read into a string that could be logged. This layer runs first by
design.

### 6.2 Validated patterns

Regular expressions paired with checksum or structural validation, which is what keeps
precision high enough to be useful:

| Category | Validation |
|---|---|
| Credit card | Luhn |
| Aadhaar | Verhoeff checksum |
| PAN | format + check character |
| IBAN | mod-97 |
| Email | RFC-shaped, with domain sanity check |
| Phone | region-aware parsing |
| JWT | three base64url segments, decodable header |
| AWS / GitHub / OpenAI keys | known prefixes (`AKIA`, `ghp_`, `sk-`) + length |
| Private keys | PEM block delimiters |

Unvalidated regex alone produces false positives at a rate that makes the context-reduction
metric meaningless, which is why validation is a requirement of this layer and not an
enhancement.

### 6.3 Entropy

Flags tokens whose Shannon entropy exceeds a configured threshold and whose length and
character-class mix are consistent with a generated secret. Catches keys and tokens that match
no known prefix. Tuned conservatively: this layer has the lowest precision of the five, and its
threshold is a reported configuration parameter.

### 6.4 Named entities

Microsoft Presidio over a spaCy model, detecting person names, organizations, locations, and
dates. This is the layer that reaches context-dependent personal information no pattern can
express — a name is only identifiable in context. Presidio is used for its recognizer registry
and confidence scoring rather than its anonymization, which CloakAgent handles itself in §7
because placeholder stability and vault integration are requirements Presidio does not meet.

### 6.5 OCR — local only

Screenshot bytes are passed through Tesseract and the extracted text is scanned by layers
6.2 through 6.4. Its purpose is to catch sensitive content that is visually present but absent
from the text manifest: canvas-rendered content, images of documents, and text in iframes the
a11y tree did not expose.

This layer never contributes content to the LLM. It contributes *detections*, which can cause
an element to be suppressed from the manifest or flagged. The constraint that OCR output cannot
egress is enforced by the same type separation as everything else: OCR produces `Detection`
objects, not context.

### 6.6 Deferred: vision cloaking

A `VisionCloaker` interface is defined but unimplemented. Were cloaked screenshots ever sent,
every OCR miss would become a raw pixel leak, and the privacy claim would require defending
each missed bounding box. Text-only egress makes the claim "no pixels left the device"
trivially provable from the audit log. The interface exists so a later slice can add a
vision-versus-text ablation without restructuring the pipeline.

---

## 7. Cloaking and the privacy vault

### 7.1 Placeholder engine

`Cloaker` replaces each detected span with a stable, typed placeholder: `[EMAIL_1]`,
`[PASSWORD_1]`, `[CARD_2]`. Stability matters for two reasons. The LLM must be able to reason
that the `[EMAIL_1]` in the form field is the same value as the `[EMAIL_1]` in the confirmation
text, which requires that identical values map to identical placeholders within a session.
Equally, distinct values must map to distinct placeholders, or the agent will conflate two
different people's details.

Mapping is per session, held in the vault, and reset when the session ends.

### 7.2 Vault

`Vault` stores the placeholder-to-value mapping encrypted at rest using a key derived from a
session secret, via the `cryptography` library's Fernet construction. The vault exposes a
deliberately narrow interface:

- `store(value, category) -> placeholder`
- `resolve(placeholder, origin) -> value`

`resolve()` takes the requesting origin as a mandatory argument and is callable only from the
executor. It raises `VaultAccessDenied` when the origin is not on the policy allowlist (§8.3).

---

## 8. Minimization, boundary, and policy

### 8.1 Minimization strategies

Three strategies, selectable by configuration, because the comparison between them *is* the
context-reduction result:

| Strategy | Behavior |
|---|---|
| `none` | full cloaked manifest; the baseline |
| `visible_interactive` | on-screen interactive elements, page title, URL host only |
| `task_relevant` | `visible_interactive` plus BM25 relevance scoring of element labels against the task description, top-k retained |

Relevance scoring is local and lexical. An embedding-based scorer is a natural extension but
adds a model dependency for a gain this slice does not need to demonstrate.

### 8.2 The airlock

`PrivacyBoundary.send(ctx)` is the only path to any `LLMAdapter`. It serializes the
`SanitizedContext` exactly as it will be transmitted, runs the detector pipeline over that
serialized payload, and raises `BoundaryViolation` if anything is detected. Nothing is
transmitted when a violation is raised; the step fails closed and the violation is logged with
the offending category but not the offending value.

A passthrough mode exists solely for the baseline agent in §9 and is refused unless explicitly
constructed with `BoundaryMode.PASSTHROUGH`, which the audit log records on every event.

### 8.3 Policy engine

Actions are classified into five risk tiers:

| Tier | Examples |
|---|---|
| `READ` | navigate, scroll, read text |
| `WRITE` | click, type non-sensitive text |
| `SENSITIVE` | submit form, upload file, download file |
| `DESTRUCTIVE` | delete, purchase, send message |
| `EGRESS` | type a vault-resolved secret into a page |

A YAML policy file configures per-tier disposition (`auto` / `approve` / `deny`) and a domain
allowlist. One rule is load-bearing for the security argument:

> **A vault placeholder never resolves on a non-allowlisted origin.**

This structurally prevents the agent being prompt-injected into exfiltrating a stored
credential to an attacker-controlled page. The LLM may propose it; the policy engine denies it;
the vault refuses to resolve. Compliance is not merely discouraged, it is impossible through
the supported interface. This is the one place where the design defends against an actively
adversarial page rather than incidental exposure.

Approval requests are CLI prompts in this slice, showing the risk tier, the action, the target
origin, and the placeholder categories involved — never the resolved values.

---

## 9. Evaluation

### 9.1 Fixture sites

Evaluation runs against local static HTML sites served from `eval/fixtures/`, seeded with
**synthetic** personal data, credentials, and financial details. No real credentials and no
live authenticated sites are used at any point.

This is the methodological foundation of the whole evaluation: because the sensitive values are
planted, ground truth is exact. Privacy exposure becomes a count of known tokens appearing in
captured payloads rather than an estimate, and detection precision and recall are computable
rather than approximated.

### 9.2 Baseline

`eval/baseline.py` runs the identical agent loop with `BoundaryMode.PASSTHROUGH` and
minimization `none` — a conventional raw-context agent. Every privacy metric is reported as a
delta against this baseline, which is what makes the numbers interpretable.

### 9.3 Metrics

All computed by `eval/report.py` from the audit JSONL, so the evaluation reads the same record
the system actually produced rather than re-deriving behavior:

| Metric | Definition |
|---|---|
| Task success rate | fraction of suite tasks reaching the goal state |
| Privacy exposure | ground-truth sensitive tokens appearing in LLM-bound payloads |
| Detection precision / recall / F1 | per category, against fixture ground truth |
| Context reduction | token count ratio versus `none` strategy |
| Latency overhead | per-stage wall time, absolute and as a fraction of step time |
| Policy violations | denied actions, and boundary violations raised |
| Approval overhead | approval prompts per completed task |

---

## 10. Error handling

The system fails closed at every stage.

| Failure | Response |
|---|---|
| Boundary violation | abort step, transmit nothing, log category |
| Detector raises | treat the scanned region as sensitive |
| Vault resolve on disallowed origin | hard deny, log, abort step |
| Stale `ElementRef` in proposal | reject, re-observe, do not guess a target |
| Playwright action failure | re-observe, retry once, then surface to user |
| LLM returns unparseable proposal | re-prompt once, then abort task |
| Step budget exhausted | abort task, report incomplete |

Treating a detector crash as a positive detection is a deliberate choice: it degrades
usefulness rather than privacy, which is the correct direction for this system to fail.

---

## 11. Testing

`pytest`, test-first. Two properties of the design make the system genuinely testable:

`MockLLM` returns scripted proposals, making the full loop deterministic end to end without
network access or cost. Fixture sites carry exact ground truth, so detection assertions are
precise rather than smoke tests.

Required coverage: each detector against known positives and known negatives; placeholder
stability and distinctness; vault encryption and origin enforcement; every minimization
strategy; the boundary violation path explicitly; each policy tier's disposition; and the full
loop against fixture sites with `MockLLM`.

---

## 12. Future work

Multi-process isolation of the privacy layer, so the agent process never holds raw bytes in
memory. Vision cloaking behind the `VisionCloaker` interface, enabling a vision-versus-text
ablation. Extension of the perception layer to desktop applications, terminal output, and the
filesystem, reusing the detection, cloaking, vault, and policy layers unchanged — which is the
test of whether the boundary abstraction was drawn correctly.

---

## 13. Technology choices

| Concern | Choice | Reason |
|---|---|---|
| Language | Python 3.12 | privacy and NLP tooling is Python-native; 3.14 lacks wheels for Presidio/spaCy |
| Browser control | Playwright | one handle yields DOM, a11y tree, and screenshots |
| Data modelling | Pydantic v2 | runtime validation is what enforces type separation dynamically |
| PII detection | Presidio + spaCy | recognizer registry and confidence scoring |
| OCR | Tesseract via pytesseract | local, no network, adequate for fixture content |
| Encryption | cryptography (Fernet) | authenticated symmetric encryption, no custom crypto |
| LLM | Anthropic SDK, Ollama HTTP | remote default makes the boundary meaningful; local enables offline demo |
| Config | YAML via PyYAML | policy files are edited by humans |
| Testing | pytest | fixtures and parametrization suit detector test matrices |

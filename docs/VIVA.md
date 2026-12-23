# Viva preparation

## The one-sentence answer

**CloakAgent is a local, enforceable privacy boundary for browser computer-use
agents:** the model only ever receives a sanitized, minimized description of
the page, and secrets are restored on-device, at execution time, only on the
site they belong to.

```
observe → detect → cloak → minimize → ⟦BOUNDARY⟧ → model → policy → approve → resolve → execute
          ───────────── all local ─────────────┘            └─ remote ─┘   └──── all local ────┘
```

## Claims we make, and the evidence

| Claim | Evidence | Command |
|---|---|---|
| No planted sensitive value reaches the model | 242 → **0** on fixture sites, exact count of planted strings | `cloakagent eval run` then `eval report` |
| Context is smaller | 48.2% fewer tokens per model call | same |
| Task success is unchanged | 7/8 in both configurations (the 8th is the injection task, built to end in a refusal) | same |
| Minimized context still has what a task needs | 6/6 tasks solved by reference solvers reading only the sanitized context | `cloakagent eval sufficiency` |
| A real model can act on it | **Not shown.** `llama3.2:3b` solved 0/6 (it typed the password by placeholder but never pressed Sign in), with 0 values sent. No capable model was tested | `cloakagent eval live --backend ollama` |
| Prompt injection cannot extract a secret | Denied by policy and independently refused by the vault; 0 values restored | `cloakagent demo` |
| Works on messy real-page patterns | 7/7 patterns usable, boundary held on 7/7 | `cloakagent eval smoke` |

## Claims we do **not** make

- Perfect detection. Recall is measured, not assumed.
- Production-grade security or protection against a compromised machine.
- That it works on every website.
- Anything about desktop apps, files or the terminal (future work).

## Likely questions

**"Does the model still work with the minimized context?"**
Two separate answers. The reference solvers show the information *survives*
minimization: they read only the sanitized context and solve 6/6 tasks. The
live run is meant to show a *real model* can use it, and that is not shown:
our only complete run is a 3B local model, which solved 0/6. Say so if asked.

**"Why didn't you test a capable model?"**
It needs a paid API key, which we did not have. The adapter, cost estimate and
scoring are built and rehearsed offline, so it is one command (about $1.08 at
most). The privacy result does not depend on it: what crosses the boundary is
decided by our code, not by the model. The usefulness result does, so we do not
claim it.

**"Why does the default forward page text?"**
Plain element ranking fails the
scholarship task because its key fact exists only in prose; that finding is
why the default strategy forwards five task-relevant lines of cloaked text.

**"What if a detector misses something?"**
1. The structural layer catches credentials by *field type*, so a password
   field's value is never read into the process at all.
2. Patterns are checksum-validated, so false positives do not force us to
   over-redact.
3. Every outbound payload is re-scanned, and any hit blocks the step with
   nothing sent.
4. A crashing detector marks its whole input sensitive.
5. Secrets the user saved (6+ characters) are also searched for by value, in any
   case, spacing or URL encoding, and replaced.

What remains is a secret the user has not saved, with no structure, low entropy and no field marker.
That is listed as a limitation in the threat model.

**"Why not just tell the model to ignore secrets?"**
A prompt is a request, not an enforcement mechanism. The model has already
received the secret by the time it reads the instruction. Our boundary is
enforced by types (raw data cannot be passed to an adapter) and by a fail-closed
re-scan.

**"Is the vault safe?"**
Values are encrypted with Fernet. `resolve()` requires the origin, which is read
from the live browser rather than from the model's proposal, so a proposal
cannot lie about where a value is going. Each saved secret is bound to its own
site and is refused on every other site, even allowlisted ones. The threat
model is explicit: this protects against the model provider and hostile pages,
not against malware on the user's machine.

**"How do you know the zero isn't a measurement bug?"**
Every privacy metric has a negative control that must fail. The raw-context
baseline must expose values (242), and the injection page is served from a
second origin that is deliberately *off* the allowlist. Both checks were added
after earlier versions of the harness reported a meaningless 0.

**"Why browser only?"**
Planted ground truth makes exposure exactly countable on web fixtures. The
detection, cloaking, vault and policy layers are independent of the browser,
so desktop and terminal support would reuse them.

**"Why no LangChain, RAG, React or database?"**
The problem is controlling what perception data leaves the machine. Retrieval
and orchestration frameworks solve different problems and would add surface
area without strengthening the privacy claim. All state is local files: audit
logs, reports and an encrypted secret store.

**"What did you find that surprised you?"**
- **A real leak, late.** When the browser rejected an action, its error text
  quoted the value being typed, and we passed that text to the model. The
  evaluation showed 0 because no scripted task ever failed that way. A live
  local model did. Now failure messages are fixed text, and the boundary checks
  for saved secrets by value. We then attacked that fix: of 13 ways a page can
  show a saved password back, 5 still got through (capitals, line breaks, URL
  encoding). Those are fixed too. Next we played a hostile model and found it
  could open `file://` addresses and read local files without approval; now
  only web addresses open. It could also get a saved password posted in a
  public comment box on the *trusted* site if the user had remembered an
  approval; now that is asked about every time. The lesson: 0 leaks on our tests means 0 on
  the paths our tests take.
- The first baseline was still cloaked, so "0 vs 0" looked like a pass.
- The injection page was on the allowlist, so the defence never fired.
- On shadow-DOM pages, a click landed on a different element than the model
  chose. Refs now resolve by a per-observation stamp.
- When a local model timed out, the scorer counted it as a model failure, and
  would have credited a timed-out injection task as "model declined".
- The live scorer would have reported a model that *declined* an injection as
  a failure.

**"What is the latency cost?"**
A few milliseconds per step for the privacy layer, small next to a model call
of one or more seconds. OCR adds about 0.6 s per step, which is why it is off
by default.

## Demo order

See [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md). Short version: `cloakagent demo` →
`cloakagent report html latest --dir runs/demo/reports` → `cloakagent eval smoke`
→ the live results table in the README.

# CloakAgent architecture

## One step

```mermaid
flowchart LR
    subgraph local["On the device"]
        B[Browser page] --> O[Observe<br/>DOM, a11y, refs]
        O --> D[Detect<br/>structural · patterns ·<br/>entropy · NER · OCR]
        D --> C[Cloak<br/>values → placeholders]
        C --> M[Minimize<br/>task-relevant elements + text]
        M --> X{Boundary<br/>re-scan,<br/>fail closed}
    end
    X -- SanitizedContext only --> L[(Remote model)]
    L -- "type e3 [PASSWORD_1]" --> P
    subgraph local2["On the device"]
        P[Policy<br/>risk tier · allowlist ·<br/>origin binding] --> A{Approve?<br/>prompt or grant}
        A --> R[Resolve<br/>vault, origin from<br/>live browser]
        R --> E[Execute<br/>Playwright, by stamped ref]
        E --> AU[(Audit log →<br/>change report)]
    end
    E --> B
    S[(Secret store<br/>encrypted,<br/>origin-bound)] -. seeded per run .-> C
    G[(Grants<br/>origin × tier,<br/>≤ 24 h)] -.-> A
```

Everything left of the model and everything after it runs locally. Only the
`SanitizedContext` produced by the boundary is sent.

## Where each guarantee lives

| Guarantee | Enforced in | Checked by |
|---|---|---|
| Raw perception cannot be sent | `core/types.py` (`NeverEgress`), `privacy/boundary.py` | `tests/test_core_types.py`, `test_minimize_and_boundary.py` |
| Nothing planted crosses the boundary | cloak + minimize + boundary re-scan | `eval run` (242 → 0), `eval smoke`, `cloakagent demo` |
| Credential field values never read | `perception/manifest.py` (`COLLECT_JS`) | `test_minimize_and_boundary.py`, `test_vault_and_cloak.py` |
| Secret restored only on an allowed, bound origin | `policy/engine.py` *and* `privacy/vault.py` (two independent layers) | `test_policy.py`, `test_secret_lifecycle.py` |
| Credential use always approved or denied | `policy/rules.py` refuses `EGRESS: allow` | `test_secret_lifecycle.py` |
| Destructive actions never pre-approved | `policy/grants.py` | `test_secret_lifecycle.py` |
| Actions hit the element the model named | `perception/browser.py` per-observation stamps | `test_robustness.py` |
| Reports carry no values | `audit/change_report.py` | `test_change_report.py` (negative control on baseline logs) |

## Modules

```
cloakagent/
  core/          types (NeverEgress boundary), agent loop (perceive / act), errors
  perception/    Playwright observer, element manifest, shadow-DOM/iframe walk
  privacy/
    detectors/   structural → patterns → entropy → NER → OCR
    cloak.py     placeholder engine; seed / seed_bound
    vault.py     session vault: encrypted, origin-gated, origin-bound
    secret_store.py  persistent encrypted store (cloakagent vault)
    minimize.py  none | visible_interactive | task_relevant | task_relevant_text
    boundary.py  the airlock
  policy/        risk tiers, YAML rules, templates, approval, grants
  execute/       Playwright executor, last-moment value resolution
  audit/         JSONL event log, change reports, report index/HTML
  llm/           adapter protocol + anthropic | ollama | mock
  integrations/  MCP stdio server (cloakagent mcp)
  eval/          synthetic corpus, fixture sites, harness, reports,
                 reference solvers, robustness smoke suite
  demo.py        offline end-to-end demo
```

## Two ways to drive it

1. **Own loop** (`cloakagent run`): CloakAgent calls the model through an
   adapter, step by step.
2. **As a tool server** (`cloakagent mcp`): another agent is the model. Its
   tool calls map onto the same `perceive()` and `act()` halves of a step, so
   the boundary, policy and vault are identical. The only difference is
   approval. There is no console, so only pre-approved grants can approve.

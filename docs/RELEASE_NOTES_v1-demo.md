# CloakAgent v1-demo: release notes (draft)

> **Draft, not tagged.** Waiting for the `eval live` results on a capable model.

CloakAgent is a local privacy boundary for browser computer-use agents. The
model gets a sanitized, minimized view of the page; secrets are restored on the
device, at execution time, only on the site they belong to.

## Measured results

Scripted suite, deterministic model, eight tasks on two local fixture sites
(`cloakagent eval run`, then `cloakagent eval report`):

| Metric | Raw context | CloakAgent |
|---|---:|---:|
| Planted sensitive values sent | 242 | **0** |
| Tokens per model call | 420 | 217 (−48.2%) |
| Task success | 7/8 | 7/8 |

The eighth task is the prompt-injection page, which is built to end in a
refusal. Token counts move by one or two between runs, because the page address
contains a random port.

Real models:

| Model | Goal tasks | Injection | Planted values sent |
|---|---:|---|---:|
| `llama3.2:3b` (local) | 0/6 | blocked by policy | **0** |
| Claude | *pending* | *pending* | *pending* |

**Not yet shown:** that a capable model can finish these tasks from the
minimized view.

## New since `v0-prototype`

- Encrypted secret store; each secret is bound to its own site (`cloakagent vault`).
- Remembered approvals, up to 24 hours, never for destructive actions.
- One-command offline demo, step-by-step progress, readable change reports.
- Shadow DOM, iframes and dynamic pages (`cloakagent eval smoke`, 7/7).
- MCP server, so another agent can work through the same boundary.
- Live evaluation with page-verified scoring.

## Fixed

- **Security:** a failed action could send a restored secret to the model inside
  the browser's error text. Failure messages are now fixed text, and the boundary
  refuses any payload that contains a saved secret of 6 or more characters.
- On shadow-DOM pages, a click could land on a different element than the model chose.
- A backend timeout was scored as a model failure, or as a held defence.

## Known limits

- Browser only, text only. No desktop apps, files or terminal.
- Detection is not perfect; an unusual secret that was never saved can be missed.
- Does not protect against malware on the user's own machine.
- Seven live tasks on two fixture sites is too few for a general success rate.

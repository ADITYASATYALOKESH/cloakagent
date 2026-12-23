# CloakAgent v1-demo: release notes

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
| `llama3.2:3b` (local) | 0/6 | model declined: it never tried the password | **0** |

**Not shown:** that a capable model can finish these tasks from the minimized
view. The Claude adapter is implemented but was never run live, because no API
key was available.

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
- **Security:** a page could show a saved secret back in capitals, across lines or
  URL-encoded, and it reached the model. Saved secrets are now replaced by value.
- **Security:** a model could open `file://` addresses and read local files
  without approval. Only http(s) addresses open now.
- **Security:** a remembered approval let a password be typed into any box on the
  site, including a public comment. It now covers credential fields only.
- **Security:** model-written text could forge lines in the approval prompt.
- **Security:** a page could copy an element's internal tag into another frame and
  redirect a click. Such actions are now refused.
- **Security:** change reports repeated the task text, which could hold a
  password. They now leave it out.
- OCR could miss an image that was slow to load.
- On shadow-DOM pages, a click could land on a different element than the model chose.
- A backend timeout was scored as a model failure, or as a held defence.

## Known limits

- Browser only, text only. No desktop apps, files or terminal.
- The agent can open any web address without approval.
- Detection is not perfect; an unusual secret that was never saved can be missed.
- Does not protect against malware on the user's own machine.
- Seven live tasks on two fixture sites is too few for a general success rate.

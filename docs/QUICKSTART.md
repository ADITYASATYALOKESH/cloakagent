# Quickstart: your first protected task

About ten minutes. Windows PowerShell shown; on macOS/Linux use
`.venv/bin/python` and drop the `.exe`.

## 1. Install (once)

Python 3.12 is required (Presidio and spaCy have no 3.13+ wheels).

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m playwright install chromium
```

From here on, `cloakagent` means `.venv\Scripts\cloakagent` (or activate the
venv).

## 2. See it work offline (no API key, no network)

```powershell
cloakagent demo
```

The demo saves a synthetic password, signs in to a local portal page, and asks
you to approve each sensitive step. The model side only ever sees
`[PASSWORD_1]`. Then a hostile page tries to get the password and is refused.
It ends by searching everything that was sent to the model for planted values.
The count should be **0**.

Answer `s` at the first credential prompt to approve that origin for the rest
of the session. Use `cloakagent demo --yes` for an unattended run.

## 3. Save a real secret, bound to its site

```powershell
cloakagent vault set --origin https://portal.example.edu --name password
```

You are prompted twice (input hidden). The value is encrypted in
`%USERPROFILE%\.cloakagent\` and bound to `portal.example.edu`. CloakAgent will
refuse to type it anywhere else, even on another site you have allowed.

```powershell
cloakagent vault list      # names, origins, categories; never values
```

## 4. Write a policy

```powershell
cloakagent policy --template university --origin .example.edu --out policy.yaml
```

Templates: `generic`, `university`, `strict`. Read the file: it is short and
commented. `allowed_origins` is the list of sites the agent may act on.

## 5. Run a task

```powershell
$env:ANTHROPIC_API_KEY = "..."
cloakagent run "sign in and open my submissions" --url https://portal.example.edu/login --policy policy.yaml
```

Each step prints what was detected, how much was sent, what the model
proposed, and what the policy decided. When the model wants to type your
password, you get a prompt like this:

```
╭─ Approval required ─────────────────────────────────────────╮
│ Action    type e3 '[PASSWORD_1]'                            │
│ Origin    portal.example.edu                                │
│ Risk      EGRESS                                            │
│ Protected PASSWORD (values stay local and are not shown)    │
╰─────────────────────────────────────────────────────────────╯
    Allow? [y] once  [s] this session  [d] 24h on this origin  [N] no:
```

## 6. Read what happened

```powershell
cloakagent report list
cloakagent report show latest
cloakagent report html latest     # writes a standalone page
```

The report lists, by category, what was **detected**, **cloaked**, **sent**
and **changed**. It never contains a value.

## When something stops

| You see | Meaning | What to do |
|---|---|---|
| `missing context` | The minimized view lacked something the model needed | Try `--strategy visible_interactive`, or rephrase the task |
| `deny (no_credential_egress_off_allowlist)` | A secret was about to go to a site not on your allowlist | Expected on hostile pages. If the site is legitimate, add it to `allowed_origins` |
| `deny (secret_not_bound_to_origin)` | The secret belongs to a different site | Save one for this site with `vault set` |
| `boundary BLOCKED` | The sanitized page still held something sensitive, so nothing was sent | Report it: this is the fail-closed backstop catching a cloaking miss |
| `declined` | You (or the lack of a grant, under MCP) said no | Approve, or `cloakagent grants add` |

## Removing things

```powershell
cloakagent vault delete --origin portal.example.edu --name password
cloakagent vault revoke --origin portal.example.edu   # all secrets and grants for it
cloakagent grants revoke                              # every remembered approval
```

# Policy and risk tiers

Every proposed action is given a risk tier, then a disposition: `allow`,
`approve` (ask the user) or `deny`.

## Tiers, as the engine assigns them

| Tier | Assigned when | Default |
|---|---|---|
| `READ` | `navigate`, `scroll`, `wait`, `done`, `abort` | allow, on any origin |
| `WRITE` | `click`, `type`, `select`, `press` on an ordinary element | allow |
| `SENSITIVE` | `submit`, `upload`, or a click on an element labelled *submit, upload, download, export, send, confirm, apply, save changes, sign in, log in, continue* | approve |
| `DESTRUCTIVE` | a click on an element labelled *delete, remove, pay, purchase, buy, checkout, transfer, withdraw, deactivate, close account, cancel subscription, publish, …* | approve |
| `EGRESS` | any action whose value contains a placeholder for a credential (password, OTP, API key, …) | approve; **cannot be set to allow** |

The highest tier that applies wins. A credential placeholder is always
`EGRESS`, whatever the verb.

## Checks, in order

1. **Blocked origin:** deny.
2. **Protected value off the allowlist** (`no_credential_egress_off_allowlist`):
   deny. This is the anti-exfiltration rule.
3. **Secret bound to another origin** (`secret_not_bound_to_origin`): deny.
4. **Non-read action on an unlisted origin:** approve.
5. **First action on a new origin this session:** approve (configurable).
6. **The tier's configured disposition.**

The vault repeats checks 2 and 3 independently at resolution time, using the
origin read from the live browser. Bypassing the policy engine would not
release a value.

## Remembered approvals (grants)

At a prompt, `s` approves that origin and tier for the session, and `d` for
24 hours. From the command line:

```powershell
cloakagent grants add --origin portal.example.edu --tier EGRESS --hours 2
cloakagent grants list
cloakagent grants revoke --origin portal.example.edu
```

A grant is scoped to one origin and one tier, lasts at most 24 hours, and only
skips the prompt. It never overrides a denial. `DESTRUCTIVE` cannot be granted.

## Templates

`cloakagent policy --template NAME --origin HOST` writes one of these:

- `generic`: the defaults above.
- `university`: allows a campus domain and blocks common payment gateways.
- `strict`: every write asks, and destructive actions are denied outright.

The same files are in [`examples/policies/`](../examples/policies/).

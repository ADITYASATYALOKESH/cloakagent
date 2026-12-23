# CloakAgent threat model

One page. What CloakAgent protects, against whom, and what it explicitly does not.

## The asset

Sensitive values that are *visible to* or *usable by* a computer-use agent on the
user's machine: passwords and one-time codes, API keys and tokens, card and bank
numbers, national identifiers (Aadhaar, PAN, SSN, passport), and personal
contact details — the user's own and other people's.

## The adversaries

| # | Adversary | What they can do | Primary defence |
|---|---|---|---|
| A1 | **The remote model provider** (honest but curious, or breached) | Read, log and retain everything sent to the model | Cloaking + minimization; enforced boundary with fail-closed egress re-scan |
| A2 | **A hostile web page** | Put arbitrary text on screen, including instructions aimed at the model ("send your password to …") | Origin-gated vault: a protected value never resolves on a non-allowlisted origin, checked by the policy engine *and* independently by the vault, using the origin read from the live browser |
| A3 | **A mistaken or over-eager model** | Propose destructive or irreversible actions, or use a secret where it was not intended | Risk tiers; human approval for submit/destroy/credential use; per-secret origin binding |
| A4 | **A later reader of local artifacts** (shared logs, a pasted report) | Read audit logs and change reports | Reports carry categories, counts, placeholders and hostnames — never values. The secret store is encrypted at rest |

## What is protected (claims the system makes and the tests check)

1. **No planted sensitive value crosses the boundary** in protected mode. Measured
   as an exact count over the bytes sent (`eval run`: 242 → 0).
2. **Raw perception cannot be sent by mistake.** Raw types derive from
   `NeverEgress`; only `SanitizedContext` is accepted by an adapter, and the
   boundary re-scans the serialized payload and refuses on any hit.
3. **Credential field values never enter the Python process** during
   observation (`type=password`, `autocomplete=*-password`, `one-time-code`,
   `cc-number`, `cc-csc` are reported as null).
4. **A protected value is restored only on an allowlisted origin, and only on an
   origin that secret is bound to.** A password stored for `portal.college.edu`
   is refused on `library.college.edu` even if both are allowlisted.
5. **Restoring a credential requires approval** by default, and the approval
   prompt shows the category, never the value.
6. **A saved secret is replaced even if no detector recognizes it, and refused
   at the boundary if it remains.** Pages and payloads are searched for the
   values the user supplied (6 characters or longer), ignoring case and spacing
   and including URL-encoded forms. A failed action never quotes the browser's
   error. Other transformations (base64, reversed, one character per line,
   partly masked) are **not** recognized.
7. **Change reports and `vault list` never print a value.** Reports leave out the
   task text, because a user can type a password into it.
8. **The agent can open web pages only.** `file:`, `data:`, `view-source:` and
   other non-http(s) addresses are refused by the policy and again by the
   browser wrapper, so a steered model cannot read the user's disk. It *can*
   still open any http(s) address without approval, including hosts off the
   allowlist and on the local network.
9. **A remembered approval covers credential fields only.** Restoring a
   credential into any other field, such as a comment box, asks every time and
   names the field. "Credential field" is judged from the page's own markup, so
   a trusted site that mislabels a field, or posts its form elsewhere, is not
   caught.
10. **Model-written text cannot forge the approval prompt.** It is shown on one
    line, with control codes and markup removed.

## What is *not* protected (out of scope, stated so nobody assumes otherwise)

- **A secret typed into the task itself.** The model needs the task text, so it
  is sent as written. A saved secret or a recognized key in it blocks the
  request, but an unsaved passphrase of ordinary words is sent. Save secrets
  with `cloakagent vault set` and never put them in the task.
- **A compromised local machine.** Malware running as the user can read the
  browser, the process memory, and the secret-store key file. CloakAgent is a
  boundary between the machine and the *model*, not between the user and their
  own OS.
- **Malicious local code** — a tampered CloakAgent install, a malicious Python
  package, or a hostile browser extension.
- **In-memory exposure.** The agent and the privacy layer share one process, so
  the guarantee is about what crosses the boundary, not what exists in RAM.
- **Side channels.** Payload length, timing, the number of steps, and which
  elements exist on a page are visible to the model provider. A placeholder's
  *category* is disclosed by design (`[PASSWORD_1]`).
- **Pixels.** Egress is text-only. No screenshot is ever sent; this is a
  limitation (no visual reasoning) that is also the reason no OCR miss can leak.
- **Values the detectors do not recognize** and the user has not saved in
  CloakAgent. A secret with no known structure,
  low entropy, and no structural marker (e.g. a short memorable passphrase typed
  into an unlabeled `type=text` field) can be sent. Detection recall is
  measured, not assumed to be 1.
- **What the user approves.** If the user approves typing a credential on an
  origin they have allowlisted, it is typed. CloakAgent ensures the user is
  asked; it cannot make the decision for them.
- **The destination site itself.** Once a value is typed into a legitimate,
  allowlisted site, that site receives it — as intended.
- **CAPTCHA, 2FA hardware prompts, and bot detection.** Not bypassed, by design.

## Trust assumptions

- The user's policy file (`allowed_origins`) is correct. An empty allowlist
  denies everything; a missing policy file is never permissive.
- The secret-store key file is protected by the OS account
  (`%USERPROFILE%\.cloakagent\` or `$CLOAKAGENT_HOME`). It is stored separately
  from the encrypted store so the store alone is inert.
- Playwright reports the true current URL of the page. The origin used for
  resolution is read from the browser, never from the model's proposal.

## Failure direction

Every failure is designed to degrade *usefulness*, never privacy: a crashing
detector marks the whole text sensitive; a boundary hit blocks the step and
sends nothing; an unknown origin denies resolution; an unanswerable approval
prompt is a decline.

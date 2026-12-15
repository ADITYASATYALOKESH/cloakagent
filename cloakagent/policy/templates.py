"""Starter policies.

Each template is a complete, commented YAML policy. `cloakagent policy
--template NAME --origin HOST` fills in the allowlist; the same text ships in
`examples/policies/` so it can be read without installing anything.
"""

from __future__ import annotations

_HEADER = """\
# CloakAgent policy -- {title}
#
# Risk tiers (what the engine assigns each proposed action):
#   READ         navigate, scroll, wait            -- harmless, allowed anywhere
#   WRITE        click, type, select, press        -- changes page state
#   SENSITIVE    submit, upload, or a click on "Submit/Sign in/Continue/..."
#   DESTRUCTIVE  a click on "Delete/Pay/Transfer/Publish/..."
#   EGRESS       typing a value that restores a protected credential
#
# Dispositions: allow | approve | deny.  EGRESS may be approve or deny, never
# allow -- use `cloakagent grants add` to pre-approve one origin for a while.
"""

TEMPLATES: dict[str, tuple[str, str]] = {
    "generic": (
        "Conservative defaults for any site you name.",
        """\
tiers:
  READ: allow
  WRITE: allow
  SENSITIVE: approve
  DESTRUCTIVE: approve
  EGRESS: approve

# The only hosts the agent may act on, and the only hosts where a stored
# secret can be restored. A leading dot covers subdomains. Empty denies all.
allowed_origins:
{origins}
blocked_origins: []
max_steps: 25
require_approval_for_first_action_on_new_origin: true
""",
    ),
    "university": (
        "A college portal: sign in, submit coursework, use library services.",
        """\
tiers:
  READ: allow
  WRITE: allow
  SENSITIVE: approve      # submitting a report or signing in asks first
  DESTRUCTIVE: approve    # withdrawing from a course, paying a fee
  EGRESS: approve         # your portal password is typed only after you say yes

# Cover every portal subdomain with a leading dot, e.g. .college.edu
allowed_origins:
{origins}
# Payment gateways are reached from fee pages; keep the agent off them.
blocked_origins:
  - .razorpay.com
  - .paytm.com
max_steps: 30
require_approval_for_first_action_on_new_origin: true
""",
    ),
    "strict": (
        "Every state change asks; destructive actions are refused outright.",
        """\
tiers:
  READ: allow
  WRITE: approve
  SENSITIVE: approve
  DESTRUCTIVE: deny
  EGRESS: approve

allowed_origins:
{origins}
blocked_origins: []
max_steps: 15
require_approval_for_first_action_on_new_origin: true
""",
    ),
}


def render(name: str, origins: list[str] | None = None) -> str:
    """The YAML text of template `name`, with `origins` as the allowlist."""
    if name not in TEMPLATES:
        raise KeyError(f"Unknown template {name!r}; choose from {', '.join(TEMPLATES)}.")
    title, body = TEMPLATES[name]
    if not origins:
        # YAML: an empty flow list must sit on the key's own line.
        body = body.replace("allowed_origins:\n{origins}", "allowed_origins: []  # add hosts")
        return _HEADER.format(title=title) + "\n" + body
    listed = "\n".join(f"  - {o}" for o in origins)
    return _HEADER.format(title=title) + "\n" + body.format(origins=listed)

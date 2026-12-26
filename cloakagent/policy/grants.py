"""Remembered approvals.

Asking before every credential use is correct and, on a ten-step task,
exhausting. A grant lets the user say "yes, for this origin and this kind of
action, for the rest of this session" (or for a bounded time) instead.

What a grant can and cannot cover is deliberately narrow:

* It is scoped to one origin **and** one risk tier. Approving a credential on
  `portal.college.edu` says nothing about submitting forms there, nor about
  any other host.
* `DESTRUCTIVE` actions (pay, delete, transfer, publish) are never
  rememberable. Each one is asked about every time.
* Grants only skip the *approval prompt*. They do not touch the policy engine:
  an action the policy denies (a credential off the allowlist, a secret on an
  origin it is not bound to) is still denied, whatever was granted.
* A timed grant has a hard ceiling of 24 hours.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from cloakagent.core.types import ActionProposal, PolicyDecision, RiskTier
from cloakagent.policy.approval import ApprovalHandler
from cloakagent.privacy.secret_store import cloakagent_home, normalize_origin

GRANTS_FILE = "grants.json"
MAX_GRANT_HOURS = 24.0

REMEMBERABLE_TIERS = frozenset({RiskTier.WRITE, RiskTier.SENSITIVE, RiskTier.EGRESS})


@dataclass(frozen=True)
class Grant:
    origin: str
    tier: str
    expires_at: float | None  # None: this session only, never written to disk

    def valid(self, now: float | None = None) -> bool:
        return self.expires_at is None or (now or time.time()) < self.expires_at

    def describe(self) -> str:
        if self.expires_at is None:
            until = "end of session"
        else:
            until = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.expires_at))
        return f"{self.tier:12} on {self.origin:30} until {until}"


class GrantStore:
    """Session grants in memory, timed grants on disk."""

    def __init__(self, home: Path | str | None = None, *, persist: bool = True) -> None:
        self.home = Path(home) if home else cloakagent_home()
        self.path = self.home / GRANTS_FILE
        self.persist = persist
        self._session: list[Grant] = []

    # -- disk -------------------------------------------------------------- #

    def _load(self) -> list[Grant]:
        if not self.persist or not self.path.exists():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return [Grant(**g) for g in raw.get("grants", [])]
        except (json.JSONDecodeError, TypeError):
            # A corrupt grants file must not become a blanket approval; treat
            # it as holding nothing.
            return []

    def _save(self, grants: list[Grant]) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        live = [asdict(g) for g in grants if g.expires_at is not None and g.valid()]
        self.path.write_text(json.dumps({"grants": live}, indent=2), encoding="utf-8")

    # -- public ------------------------------------------------------------ #

    def add(self, origin: str, tier: RiskTier | str, hours: float | None = None) -> Grant:
        """Grant `tier` on `origin`. `hours=None` lasts for this session only."""
        tier = RiskTier(str(tier).upper())
        if tier not in REMEMBERABLE_TIERS:
            raise ValueError(f"{tier} actions cannot be pre-approved; each one is asked.")
        if hours is not None and not 0 < hours <= MAX_GRANT_HOURS:
            raise ValueError(f"A grant lasts between 0 and {MAX_GRANT_HOURS:g} hours.")

        grant = Grant(
            origin=normalize_origin(origin),
            tier=str(tier),
            expires_at=None if hours is None else time.time() + hours * 3600,
        )
        if grant.expires_at is None:
            self._session.append(grant)
        elif self.persist:
            self._save([*self._load(), grant])
        else:
            self._session.append(grant)
        return grant

    def covers(self, origin: str, tier: RiskTier) -> bool:
        if tier not in REMEMBERABLE_TIERS or not origin:
            return False
        origin = origin.lower()
        return any(
            g.origin == origin and g.tier == str(tier) and g.valid()
            for g in [*self._session, *self._load()]
        )

    def end_session(self) -> None:
        """Forget every grant that was given for this session only."""
        self._session = [g for g in self._session if g.expires_at is not None]

    def active(self) -> list[Grant]:
        return [g for g in [*self._session, *self._load()] if g.valid()]

    def revoke(self, origin: str | None = None) -> int:
        """Remove grants for `origin`, or every grant when `origin` is None."""
        host = normalize_origin(origin) if origin else None

        def keep(g: Grant) -> bool:
            return host is not None and g.origin != host

        stored = self._load()
        removed = sum(not keep(g) for g in [*self._session, *stored])
        self._session = [g for g in self._session if keep(g)]
        if self.persist and self.path.exists():
            self._save([g for g in stored if keep(g)])
        return removed


class RememberingApproval:
    """Wraps another handler; skips the prompt when a grant covers the action.

    After the inner handler approves, it may report a wider scope (`session` or
    `day`) on `last_scope`; that answer becomes a grant. `last_source` says
    whether the most recent decision came from a grant or from a prompt, and is
    recorded in the audit log.
    """

    def __init__(self, inner: ApprovalHandler, grants: GrantStore) -> None:
        self.inner = inner
        self.grants = grants
        self.name = f"remembering:{getattr(inner, 'name', type(inner).__name__)}"
        self.calls = 0
        self.last_source = "prompt"

    def request(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> bool:
        self.calls += 1
        if not decision.always_ask and self.grants.covers(origin, decision.tier):
            self.last_source = "grant"
            return True

        self.last_source = "prompt"
        granted = self.inner.request(proposal, decision, origin)
        scope = getattr(self.inner, "last_scope", "once")
        if (
            granted and origin and not decision.always_ask
            and decision.tier in REMEMBERABLE_TIERS
        ):
            if scope == "session":
                self.grants.add(origin, decision.tier)
            elif scope == "day":
                self.grants.add(origin, decision.tier, hours=MAX_GRANT_HOURS)
        return granted

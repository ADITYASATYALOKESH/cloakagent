"""Policy configuration.

Policy is data, not code: a YAML file the user can read and audit without
reading Python. The defaults below are what applies when no file is supplied,
and they are deliberately conservative -- an absent policy must not be a
permissive one.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from cloakagent.core.types import Disposition, RiskTier

# Conservative by construction: reads are free, writes are free, anything that
# submits or destroys asks, and resolving a credential always asks.
DEFAULT_TIERS: dict[RiskTier, Disposition] = {
    RiskTier.READ: Disposition.ALLOW,
    RiskTier.WRITE: Disposition.ALLOW,
    RiskTier.SENSITIVE: Disposition.REQUIRE_APPROVAL,
    RiskTier.DESTRUCTIVE: Disposition.REQUIRE_APPROVAL,
    RiskTier.EGRESS: Disposition.REQUIRE_APPROVAL,
}


def is_web_url(url: str) -> bool:
    """True only for absolute http(s) URLs.

    Navigation needs no approval, so anything else the browser would open --
    `file:` above all, which reads the user's own disk -- must be refused.
    Matched strictly at the first character: browsers ignore leading
    whitespace, and guessing what they will make of it is not worth it.
    """
    return re.match(r"https?://[^/\s]", url, re.IGNORECASE) is not None


class Policy(BaseModel):
    """A loaded policy."""

    model_config = ConfigDict(frozen=True)

    tiers: dict[RiskTier, Disposition] = Field(default_factory=lambda: dict(DEFAULT_TIERS))

    allowed_origins: set[str] = Field(default_factory=set)
    """Hosts the agent may operate on, and the only hosts where a protected
    value may be restored. A leading dot authorizes subdomains.

    Empty denies everything. Defaulting closed means a missing or malformed
    policy file cannot silently enable exfiltration.
    """

    blocked_origins: set[str] = Field(default_factory=set)
    """Hosts the agent must never act on, checked before the allowlist."""

    max_steps: int = 25
    """Step budget. Caps a runaway loop rather than relying on the model to stop."""

    require_approval_for_first_action_on_new_origin: bool = True
    """Ask once when the agent reaches a host it has not acted on yet.

    Navigation is cheap to allow and hard to review afterwards, so the first
    *action* on a new origin is the natural checkpoint.
    """

    @model_validator(mode="after")
    def _credential_use_is_never_silent(self) -> Policy:
        """Restoring a credential may be denied or asked about, never auto-allowed.

        The sanctioned way to stop being asked is a scoped, expiring grant
        (`cloakagent grants add`), which is visible and revocable. A policy file
        that silently allows every credential use on every allowlisted origin
        is neither, so it is refused at load time.
        """
        if self.tiers.get(RiskTier.EGRESS) is Disposition.ALLOW:
            raise ValueError(
                "EGRESS cannot be 'allow': restoring a credential must be approved "
                "or denied. Use `cloakagent grants add` to pre-approve one origin "
                "for a bounded time."
            )
        return self

    def disposition_for(self, tier: RiskTier) -> Disposition:
        return self.tiers.get(tier, Disposition.REQUIRE_APPROVAL)

    def origin_allowed(self, origin: str) -> bool:
        """True when `origin` is permitted. Blocklist wins over allowlist."""
        if not origin:
            return False
        origin = origin.strip().lower()

        if self._matches(origin, self.blocked_origins):
            return False
        return self._matches(origin, self.allowed_origins)

    def origin_blocked(self, origin: str) -> bool:
        return self._matches((origin or "").strip().lower(), self.blocked_origins)

    @staticmethod
    def _matches(origin: str, patterns: set[str]) -> bool:
        for pattern in patterns:
            pattern = pattern.strip().lower()
            if not pattern:
                continue
            if origin == pattern:
                return True
            # A leading dot authorizes subdomains: ".college.edu" covers
            # "portal.college.edu" but never "college.edu.attacker.test".
            if pattern.startswith(".") and origin.endswith(pattern):
                return True
        return False

    # -- loading ----------------------------------------------------------- #

    @classmethod
    def load(cls, path: Path | str) -> Policy:
        """Load a policy from YAML.

        A malformed file raises rather than falling back to defaults: silently
        running under different rules than the ones on disk is worse than
        refusing to start.
        """
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"Policy file {path} must contain a mapping at the top level.")
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Policy:
        tiers = dict(DEFAULT_TIERS)
        for name, value in (raw.get("tiers") or {}).items():
            tier = RiskTier(str(name).upper())
            tiers[tier] = Disposition(str(value).lower())

        return cls(
            tiers=tiers,
            allowed_origins=set(raw.get("allowed_origins") or []),
            blocked_origins=set(raw.get("blocked_origins") or []),
            max_steps=int(raw.get("max_steps", 25)),
            require_approval_for_first_action_on_new_origin=bool(
                raw.get("require_approval_for_first_action_on_new_origin", True)
            ),
        )

    def to_yaml(self) -> str:
        return yaml.safe_dump(
            {
                "tiers": {str(t): str(d) for t, d in self.tiers.items()},
                "allowed_origins": sorted(self.allowed_origins),
                "blocked_origins": sorted(self.blocked_origins),
                "max_steps": self.max_steps,
                "require_approval_for_first_action_on_new_origin": (
                    self.require_approval_for_first_action_on_new_origin
                ),
            },
            sort_keys=False,
        )

    def audit_view(self) -> dict[str, Any]:
        return {
            "tiers": {str(t): str(d) for t, d in self.tiers.items()},
            "allowed_origins": sorted(self.allowed_origins),
            "blocked_origins": sorted(self.blocked_origins),
            "max_steps": self.max_steps,
        }

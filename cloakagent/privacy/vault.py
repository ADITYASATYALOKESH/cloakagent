"""The local privacy vault.

Holds the mapping between placeholders and the real values they stand for, so a
protected value can be restored on-device when a legitimate action genuinely
needs it -- and only then.

Two design choices are load-bearing:

Values are stored encrypted and indexed by a salted hash rather than by
plaintext. The index therefore supports "has this value been seen before?"
without a plaintext-keyed dictionary existing anywhere, and plaintext exists only
transiently inside `resolve()`.

`resolve()` takes the requesting origin as a mandatory argument. There is no
overload without it. This is what makes the anti-exfiltration rule in the policy
engine enforceable rather than advisory: a caller cannot resolve a secret without
stating where it is about to be sent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from cloakagent.core.errors import VaultAccessDenied, VaultError
from cloakagent.core.types import SensitiveCategory

PLACEHOLDER_RE = re.compile(r"\[([A-Z][A-Z0-9_]*)_(\d+)\]")


class VaultEntry(BaseModel):
    """One protected value. `ciphertext` is base64 Fernet output."""

    placeholder: str
    category: SensitiveCategory
    ciphertext: str
    value_hash: str
    length: int
    created_at: float = Field(default_factory=time.time)
    resolve_count: int = 0

    def audit_view(self) -> dict[str, Any]:
        """Safe for the audit log: describes the entry, reveals nothing."""
        return {
            "placeholder": self.placeholder,
            "category": str(self.category),
            "length": self.length,
            "resolve_count": self.resolve_count,
        }


class Vault:
    """Placeholder-to-value store with origin-gated resolution."""

    def __init__(
        self,
        *,
        key: bytes | None = None,
        allowed_origins: set[str] | None = None,
        path: Path | str | None = None,
    ) -> None:
        self._fernet = self._make_fernet(key)
        self._salt = os.urandom(16)
        self.allowed_origins: set[str] = set(allowed_origins or set())
        self.path = Path(path) if path else None

        self._entries: dict[str, VaultEntry] = {}
        self._index: dict[str, str] = {}  # value_hash -> placeholder
        self._counters: dict[str, int] = {}

        self.denied_resolutions: list[tuple[str, str]] = []  # (placeholder, origin)

    # -- construction ------------------------------------------------------ #

    @staticmethod
    def _make_fernet(key: bytes | None) -> Any:
        try:
            from cryptography.fernet import Fernet
        except ImportError as exc:  # pragma: no cover
            raise VaultError(
                "cryptography is required for the vault. Install project dependencies."
            ) from exc
        return Fernet(key or Fernet.generate_key())

    # -- storing ----------------------------------------------------------- #

    def store(self, value: str, category: SensitiveCategory) -> str:
        """Protect `value` and return its placeholder.

        Identical values within a session always yield the same placeholder, and
        distinct values always yield distinct ones. Both halves matter: the first
        lets the model reason that the address in the form is the address in the
        confirmation text; the second stops it conflating two different people's
        details into one entity.
        """
        if not value:
            raise VaultError("Cannot store an empty value.")

        digest = self._hash(category, value)
        existing = self._index.get(digest)
        if existing is not None:
            return existing

        placeholder = self._next_placeholder(category)
        self._entries[placeholder] = VaultEntry(
            placeholder=placeholder,
            category=category,
            ciphertext=self._fernet.encrypt(value.encode("utf-8")).decode("ascii"),
            value_hash=digest,
            length=len(value),
        )
        self._index[digest] = placeholder
        return placeholder

    def _next_placeholder(self, category: SensitiveCategory) -> str:
        stem = category.value
        self._counters[stem] = self._counters.get(stem, 0) + 1
        return f"[{stem}_{self._counters[stem]}]"

    def _hash(self, category: SensitiveCategory, value: str) -> str:
        """Salted keyed hash, so the index is not a rainbow-table target."""
        return hmac.new(
            self._salt, f"{category.value}:{value}".encode(), hashlib.sha256
        ).hexdigest()

    # -- resolving --------------------------------------------------------- #

    def resolve(self, placeholder: str, origin: str) -> str:
        """Return the real value behind `placeholder`, if `origin` permits it.

        This is the one method that produces plaintext, and it refuses to do so
        for an origin that is not explicitly allowlisted. An attacker-controlled
        page can persuade the model to propose exfiltration; it cannot make this
        method comply.
        """
        entry = self._entries.get(placeholder)
        if entry is None:
            raise VaultError(f"Unknown placeholder {placeholder!r}.")

        if not self.origin_allowed(origin):
            self.denied_resolutions.append((placeholder, origin))
            raise VaultAccessDenied(
                f"Refusing to resolve {placeholder} for origin {origin!r}: "
                f"not in the policy allowlist. A protected value is never "
                f"restored for an unapproved destination."
            )

        entry.resolve_count += 1
        try:
            return self._fernet.decrypt(entry.ciphertext.encode("ascii")).decode("utf-8")
        except Exception as exc:
            raise VaultError(f"Failed to decrypt {placeholder}: {type(exc).__name__}") from exc

    def resolve_text(self, text: str, origin: str) -> str:
        """Substitute every placeholder in `text` with its real value.

        Used by the executor immediately before a keystroke. Unknown placeholders
        are left untouched rather than raising: the model may legitimately type a
        literal string that resembles one, and failing the whole action for that
        would be wrong. Disallowed origins still raise -- that is not a
        formatting question.
        """
        if not text:
            return text

        def substitute(match: re.Match[str]) -> str:
            placeholder = match.group(0)
            if placeholder not in self._entries:
                return placeholder
            return self.resolve(placeholder, origin)

        return PLACEHOLDER_RE.sub(substitute, text)

    def origin_allowed(self, origin: str) -> bool:
        """True when `origin` may receive restored values.

        An empty allowlist denies everything. Defaulting closed means a missing or
        malformed policy file cannot silently enable exfiltration.
        """
        if not origin:
            return False
        origin = origin.strip().lower()
        for allowed in self.allowed_origins:
            allowed = allowed.strip().lower()
            if origin == allowed:
                return True
            # A leading dot authorizes subdomains: ".college.edu" covers
            # "portal.college.edu" but never "college.edu.attacker.test".
            if allowed.startswith(".") and origin.endswith(allowed):
                return True
        return False

    # -- inspection -------------------------------------------------------- #

    def placeholders(self) -> list[str]:
        """Placeholder names only. Safe to include in a sanitized context."""
        return sorted(self._entries)

    def placeholders_for(self, category: SensitiveCategory) -> list[str]:
        return sorted(p for p, e in self._entries.items() if e.category is category)

    def contains(self, placeholder: str) -> bool:
        return placeholder in self._entries

    def category_of(self, placeholder: str) -> SensitiveCategory | None:
        entry = self._entries.get(placeholder)
        return entry.category if entry else None

    def placeholders_in(self, text: str) -> list[str]:
        """Placeholders appearing in `text` that this vault actually knows."""
        return [
            m.group(0)
            for m in PLACEHOLDER_RE.finditer(text or "")
            if self.contains(m.group(0))
        ]

    def holds_credential(self, text: str) -> bool:
        """True when `text` references a placeholder for a credential category.

        The policy engine uses this to classify an action as `EGRESS` tier.
        """
        return any(
            (cat := self.category_of(p)) is not None and cat.is_credential
            for p in self.placeholders_in(text)
        )

    def __len__(self) -> int:
        return len(self._entries)

    def audit_view(self) -> dict[str, Any]:
        by_category: dict[str, int] = {}
        for entry in self._entries.values():
            key = str(entry.category)
            by_category[key] = by_category.get(key, 0) + 1
        return {
            "entries": len(self._entries),
            "by_category": by_category,
            "allowed_origins": sorted(self.allowed_origins),
            "denied_resolutions": len(self.denied_resolutions),
        }

    # -- lifecycle --------------------------------------------------------- #

    def clear(self) -> None:
        """Drop every mapping. Called when a session ends."""
        self._entries.clear()
        self._index.clear()
        self._counters.clear()
        self._salt = os.urandom(16)

    def persist(self) -> None:
        """Write the encrypted entries to `path`.

        The Fernet key is deliberately *not* written. A persisted vault without
        its key is inert, which is the correct property for a file that may
        outlive the session that created it.
        """
        if self.path is None:
            raise VaultError("No path configured for this vault.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "entries": [e.model_dump(mode="json") for e in self._entries.values()],
            "counters": self._counters,
        }
        self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

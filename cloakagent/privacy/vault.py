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

    seeded: bool = False
    """True when the user supplied this value for the agent to use.

    Distinguishes two very different kinds of entry. A *seeded* value is one the
    user authorized -- their password, their one-time code -- and the agent is
    meant to be able to use it. An *observed* value is one the cloaker minted
    while sanitizing whatever happened to be on the page.

    Both need a placeholder, but for different reasons: observed values need one
    so the model can reason that two mentions are the same entity, while seeded
    values need one so the model can ask for a value it was never given. Only
    seeded placeholders are advertised as available, because listing an observed
    one tells the model a card number exists and invites it to type it.
    """

    bound_origins: list[str] = Field(default_factory=list)
    """Origins this value may be restored on, in addition to the allowlist.

    Empty means the session allowlist alone decides. A secret loaded from the
    persistent store carries the origin it was saved for, so a password for
    `portal.college.edu` is refused on `library.college.edu` even when both
    are allowlisted.
    """

    def audit_view(self) -> dict[str, Any]:
        """Safe for the audit log: describes the entry, reveals nothing."""
        return {
            "placeholder": self.placeholder,
            "category": str(self.category),
            "length": self.length,
            "resolve_count": self.resolve_count,
            "seeded": self.seeded,
            "bound": bool(self.bound_origins),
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

    def store(
        self,
        value: str,
        category: SensitiveCategory,
        *,
        seeded: bool = False,
        bind_origins: set[str] | list[str] | None = None,
    ) -> str:
        """Protect `value` and return its placeholder.

        Identical values within a session always yield the same placeholder, and
        distinct values always yield distinct ones. Both halves matter: the first
        lets the model reason that the address in the form is the address in the
        confirmation text; the second stops it conflating two different people's
        details into one entity.

        `seeded` marks a value the user authorized the agent to use, as opposed
        to one the cloaker minted from page content. See `VaultEntry.seeded`.

        `bind_origins` restricts where a seeded value may be restored. Binding
        only ever narrows: a value bound twice is restorable on either origin,
        and an unbound seeded value is not narrowed by a later binding.
        """
        if not value:
            raise VaultError("Cannot store an empty value.")

        digest = self._hash(category, value)
        existing = self._index.get(digest)
        if existing is not None:
            # A value already seen as page content and later seeded is
            # authorized from then on; the reverse must not revoke it.
            entry = self._entries[existing]
            if seeded:
                was_seeded = entry.seeded
                entry.seeded = True
                if bind_origins and (entry.bound_origins or not was_seeded):
                    entry.bound_origins = sorted(
                        set(entry.bound_origins) | {o.lower() for o in bind_origins}
                    )
            return existing

        placeholder = self._next_placeholder(category)
        self._entries[placeholder] = VaultEntry(
            placeholder=placeholder,
            category=category,
            ciphertext=self._fernet.encrypt(value.encode("utf-8")).decode("ascii"),
            value_hash=digest,
            length=len(value),
            seeded=seeded,
            bound_origins=sorted({o.lower() for o in bind_origins or []}) if seeded else [],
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
        if not self.binding_allows(placeholder, origin):
            self.denied_resolutions.append((placeholder, origin))
            raise VaultAccessDenied(
                f"Refusing to resolve {placeholder} for origin {origin!r}: the "
                f"value is bound to {', '.join(entry.bound_origins)}."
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

    def binding_allows(self, placeholder: str, origin: str) -> bool:
        """True unless `placeholder` is bound to origins that exclude `origin`."""
        from cloakagent.privacy.secret_store import origin_matches

        entry = self._entries.get(placeholder)
        if entry is None or not entry.bound_origins:
            return True
        return origin_matches(origin, entry.bound_origins)

    def bound_origins_of(self, placeholder: str) -> list[str]:
        entry = self._entries.get(placeholder)
        return list(entry.bound_origins) if entry else []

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

    # Shorter values match ordinary text by coincidence.
    MIN_EXACT_MATCH = 6

    @staticmethod
    def _variant_pattern(value: str) -> re.Pattern[str]:
        """Match `value` however a page is likely to echo it.

        Ignores case, treats any run of whitespace (including line breaks and
        non-breaking spaces) as one gap, and accepts percent- and plus-encoding.
        """
        from urllib.parse import quote

        parts = []
        for chunk in re.findall(r"\s+|\S", value.strip()):
            if chunk.isspace():
                parts.append(r"(?:\s|\+|%20|%0D|%0A|%09|%C2%A0)+")
            else:
                encoded = "".join(f"%{b:02X}" for b in chunk.encode("utf-8"))
                forms = {re.escape(chunk), re.escape(encoded), re.escape(quote(chunk))}
                parts.append(f"(?:{'|'.join(sorted(forms))})")
        return re.compile("".join(parts), re.IGNORECASE)

    def seeded_spans(self, text: str) -> list[tuple[int, int, str]]:
        """(start, end, placeholder) wherever a user-supplied value appears.

        Detectors recognise what *looks* sensitive. A passphrase of ordinary
        words does not, but the vault knows it exactly. The cloaker uses this to
        replace such values and the boundary uses it to refuse any that remain.
        """
        if not text:
            return []
        spans = []
        for entry in self._entries.values():
            if not entry.seeded or entry.length < self.MIN_EXACT_MATCH:
                continue
            value = self._fernet.decrypt(entry.ciphertext.encode("ascii")).decode("utf-8")
            if len(value.strip()) < self.MIN_EXACT_MATCH:
                continue
            spans += [
                (m.start(), m.end(), entry.placeholder)
                for m in self._variant_pattern(value).finditer(text)
            ]
        return spans

    def seeded_values_in(self, text: str) -> list[str]:
        """Categories of user-supplied values present in `text`; never values."""
        return [str(self._entries[p].category) for _, _, p in self.seeded_spans(text)]

    def placeholders(self) -> list[str]:
        """Every placeholder name. Safe to include in a sanitized context.

        Use `offered_placeholders()` for what to advertise to the model; this is
        the full set, for auditing and for resolution checks.
        """
        return sorted(self._entries)

    def offered_placeholders(self) -> list[str]:
        """Placeholders the model should be told it may use.

        Seeded values only. An observed placeholder still appears inline wherever
        it replaced page content -- that is what makes the page coherent -- but
        it is not offered, because advertising it would tell the model that a
        card number or a national id exists and is available to type.
        """
        return sorted(p for p, e in self._entries.items() if e.seeded)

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
            # Per-entry views carry the placeholder and category, never the
            # value. Recorded so a change report can say what was cloaked.
            "placeholders": [
                {
                    "placeholder": view["placeholder"],
                    "category": view["category"],
                    "seeded": view["seeded"],
                }
                for view in (e.audit_view() for e in self._entries.values())
            ],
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

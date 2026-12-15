"""The persistent secret store: how a user's own credentials enter CloakAgent.

The session `Vault` holds placeholders for one run and forgets them. This store
is the long-lived side: the user saves a password once, bound to the origin it
belongs to, and every later run seeds it into the session vault as an
authorized (`seeded`) value. The model only ever sees `[PASSWORD_1]`.

Three properties matter:

* **Values are never accepted on the command line.** `cloakagent vault set`
  reads from a hidden prompt or stdin, so a password does not land in shell
  history or a process listing.
* **Every secret is bound to an origin.** When seeded, the binding travels with
  the value into the session vault, which refuses to resolve it anywhere else
  -- even on another allowlisted origin.
* **Listing reveals nothing.** `entries()` returns name, origin, category and
  creation time. Only `values_for()` decrypts, and only for an origin that
  matches the binding.

The Fernet key lives in its own file beside the store. The store alone is inert;
protecting the key file is the OS account's job (see docs/THREAT_MODEL.md).
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from cloakagent.core.errors import VaultError
from cloakagent.core.types import SensitiveCategory

STORE_FILE = "secrets.json"
KEY_FILE = "secrets.key"

# Name fragments that imply a category, so `--name password` needs no flag.
_NAME_HINTS: tuple[tuple[str, SensitiveCategory], ...] = (
    ("otp", SensitiveCategory.OTP),
    ("one-time", SensitiveCategory.OTP),
    ("totp", SensitiveCategory.OTP),
    ("api", SensitiveCategory.API_KEY),
    ("token", SensitiveCategory.API_KEY),
    ("key", SensitiveCategory.API_KEY),
    ("pin", SensitiveCategory.PASSWORD),
    ("pass", SensitiveCategory.PASSWORD),
)


def cloakagent_home() -> Path:
    """Where per-user state lives: `$CLOAKAGENT_HOME`, else `~/.cloakagent`."""
    override = os.environ.get("CLOAKAGENT_HOME")
    return Path(override) if override else Path.home() / ".cloakagent"


def normalize_origin(origin: str) -> str:
    """Reduce a URL or host to the host[:port] the vault compares against.

    `https://Portal.Example.edu/submit` -> `portal.example.edu`. A leading dot
    (subdomain wildcard) is preserved: `.example.edu` stays as written.
    """
    raw = (origin or "").strip().lower()
    if not raw:
        raise VaultError("An origin is required.")
    if raw.startswith("."):
        return raw.rstrip("/")
    host = urlparse(raw).netloc if "://" in raw else raw.split("/", 1)[0]
    if not host:
        raise VaultError(f"Could not read a host from {origin!r}.")
    return host


def origin_matches(origin: str, patterns: set[str] | list[str]) -> bool:
    """True when `origin` equals a pattern, or falls under a `.domain` pattern.

    `.college.edu` covers `portal.college.edu` but never
    `college.edu.attacker.test`: the suffix match is anchored at a dot.
    """
    origin = (origin or "").strip().lower()
    if not origin:
        return False
    for pattern in patterns:
        pattern = (pattern or "").strip().lower()
        if not pattern:
            continue
        if origin == pattern:
            return True
        if pattern.startswith(".") and origin.endswith(pattern):
            return True
    return False


def infer_category(name: str) -> SensitiveCategory:
    lowered = name.lower()
    for fragment, category in _NAME_HINTS:
        if fragment in lowered:
            return category
    return SensitiveCategory.PASSWORD


@dataclass(frozen=True)
class SecretInfo:
    """What may be shown about a stored secret. Carries no value."""

    name: str
    origin: str
    category: SensitiveCategory
    created_at: float

    @property
    def created_iso(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(self.created_at))


class SecretStore:
    """Encrypted, origin-bound credential store on disk."""

    def __init__(self, home: Path | str | None = None) -> None:
        self.home = Path(home) if home else cloakagent_home()
        self.path = self.home / STORE_FILE
        self.key_path = self.home / KEY_FILE
        self._fernet: object | None = None

    # -- key handling ------------------------------------------------------ #

    def _cipher(self, *, create: bool) -> object:
        if self._fernet is not None:
            return self._fernet
        from cryptography.fernet import Fernet

        if self.key_path.exists():
            key = self.key_path.read_bytes().strip()
        elif create:
            self.home.mkdir(parents=True, exist_ok=True)
            key = Fernet.generate_key()
            self.key_path.write_bytes(key)
            # Best effort: meaningful on POSIX, a no-op beyond read-only on
            # Windows, where the user profile ACL is what protects it.
            with contextlib.suppress(OSError):
                os.chmod(self.key_path, 0o600)
        else:
            raise VaultError(
                f"No key file at {self.key_path}. The store cannot be decrypted "
                f"without it."
            )
        self._fernet = Fernet(key)
        return self._fernet

    # -- persistence ------------------------------------------------------- #

    def _load(self) -> list[dict[str, object]]:
        if not self.path.exists():
            return []
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            # Refuse rather than silently starting empty and overwriting.
            raise VaultError(f"Secret store {self.path} is not valid JSON.") from exc
        entries = payload.get("entries", [])
        if not isinstance(entries, list):
            raise VaultError(f"Secret store {self.path} is malformed.")
        return entries

    def _save(self, entries: list[dict[str, object]]) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "entries": entries}, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    # -- public ------------------------------------------------------------ #

    def set(
        self,
        origin: str,
        name: str,
        value: str,
        category: SensitiveCategory | None = None,
    ) -> SecretInfo:
        """Store or replace the secret `name` for `origin`."""
        if not value:
            raise VaultError("Refusing to store an empty value.")
        name = name.strip()
        if not name:
            raise VaultError("A secret needs a name.")
        host = normalize_origin(origin)
        cat = category or infer_category(name)
        cipher = self._cipher(create=True)
        token = cipher.encrypt(value.encode("utf-8")).decode("ascii")  # type: ignore[attr-defined]

        entries = [
            e for e in self._load() if not (e["origin"] == host and e["name"] == name)
        ]
        created = time.time()
        entries.append(
            {
                "name": name,
                "origin": host,
                "category": cat.value,
                "ciphertext": token,
                "created_at": created,
            }
        )
        self._save(entries)
        return SecretInfo(name=name, origin=host, category=cat, created_at=created)

    def entries(self) -> list[SecretInfo]:
        return sorted(
            (
                SecretInfo(
                    name=str(e["name"]),
                    origin=str(e["origin"]),
                    category=SensitiveCategory(str(e["category"])),
                    created_at=float(e.get("created_at", 0.0)),  # type: ignore[arg-type]
                )
                for e in self._load()
            ),
            key=lambda i: (i.origin, i.name),
        )

    def delete(self, origin: str, name: str) -> bool:
        host = normalize_origin(origin)
        entries = self._load()
        kept = [e for e in entries if not (e["origin"] == host and e["name"] == name)]
        if len(kept) == len(entries):
            return False
        self._save(kept)
        return True

    def revoke(self, origin: str) -> int:
        """Delete every secret bound to `origin`. Returns how many were removed."""
        host = normalize_origin(origin)
        entries = self._load()
        kept = [e for e in entries if e["origin"] != host]
        removed = len(entries) - len(kept)
        if removed:
            self._save(kept)
        return removed

    def values_for(self, origins: set[str] | list[str]) -> list[tuple[SecretInfo, str]]:
        """Decrypt the secrets whose bound origin is covered by `origins`.

        A secret is returned when its bound origin is one of `origins`, falls
        under one of their `.domain` patterns, or is itself a `.domain` pattern
        covering one of them. The binding itself is returned so
        the caller can carry it into the session vault.
        """
        wanted = {normalize_origin(o) for o in origins if o}
        out: list[tuple[SecretInfo, str]] = []
        selected = [
            e for e in self._load()
            if origin_matches(str(e["origin"]), wanted)
            or any(origin_matches(w, {str(e["origin"])}) for w in wanted)
        ]
        if not selected:
            return out
        cipher = self._cipher(create=False)
        for e in selected:
            try:
                value = cipher.decrypt(str(e["ciphertext"]).encode("ascii")).decode(  # type: ignore[attr-defined]
                    "utf-8"
                )
            except Exception as exc:
                raise VaultError(
                    f"Could not decrypt {e['name']!r} for {e['origin']!r}: "
                    f"{type(exc).__name__}. Was the key file replaced?"
                ) from exc
            info = SecretInfo(
                name=str(e["name"]),
                origin=str(e["origin"]),
                category=SensitiveCategory(str(e["category"])),
                created_at=float(e.get("created_at", 0.0)),  # type: ignore[arg-type]
            )
            out.append((info, value))
        return out

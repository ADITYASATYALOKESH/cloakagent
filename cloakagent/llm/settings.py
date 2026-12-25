"""Local provider settings and encrypted API-key storage.

Lets users configure Groq, Gemini, OpenAI, custom OpenAI-compatible endpoints,
Anthropic, or Ollama from the Chrome extension Settings tab or via
`cloakagent config`, without putting keys in shell history, URLs, or git.

Resolution order for an API key:
1. Explicit argument passed by the caller
2. Process environment variable (e.g. `GROQ_API_KEY`, `GEMINI_API_KEY`)
3. Local `.env` file in the current directory or `$CLOAKAGENT_HOME/.env`
4. Encrypted key store at `$CLOAKAGENT_HOME/llm_keys.json` (Fernet key in
   `$CLOAKAGENT_HOME/secrets.key`, shared with `SecretStore`)

`describe_providers()` reports whether a key is configured and its source
(`env` | `dotenv` | `store` | `none`) -- never the key value itself.
"""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cloakagent.llm import build_adapter
from cloakagent.llm.base import LLMAdapter
from cloakagent.privacy.secret_store import KEY_FILE, cloakagent_home

CONFIG_FILE = "llm_config.json"
KEYS_FILE = "llm_keys.json"


@dataclass(frozen=True)
class ProviderInfo:
    """Metadata describing one supported LLM backend for UIs and CLI."""

    name: str
    label: str
    default_model: str
    models: tuple[str, ...]
    env_vars: tuple[str, ...]
    requires_api_key: bool
    supports_base_url: bool
    default_base_url: str = ""
    api_key_hint: str = ""


def _all_provider_infos() -> list[ProviderInfo]:
    from cloakagent.llm.anthropic import DEFAULT_MODEL as ANTHROPIC_DEFAULT
    from cloakagent.llm.ollama import DEFAULT_HOST as OLLAMA_HOST
    from cloakagent.llm.ollama import DEFAULT_MODEL as OLLAMA_DEFAULT
    from cloakagent.llm.openai_compat import PROVIDER_PRESETS

    infos: list[ProviderInfo] = []
    for key in ("groq", "gemini", "openai", "openai_compat"):
        p = PROVIDER_PRESETS[key]
        infos.append(
            ProviderInfo(
                name=p.name,
                label=p.label,
                default_model=p.default_model,
                models=p.models,
                env_vars=p.env_vars,
                requires_api_key=p.requires_api_key,
                supports_base_url=(key == "openai_compat"),
                default_base_url=p.base_url,
                api_key_hint=p.api_key_hint,
            )
        )
    infos.append(
        ProviderInfo(
            name="anthropic",
            label="Anthropic Claude",
            default_model=ANTHROPIC_DEFAULT,
            models=(ANTHROPIC_DEFAULT, "claude-sonnet-4-20250514", "claude-3-5-haiku-latest"),
            env_vars=("ANTHROPIC_API_KEY",),
            requires_api_key=True,
            supports_base_url=False,
            api_key_hint="sk-ant-... (from console.anthropic.com)",
        )
    )
    infos.append(
        ProviderInfo(
            name="ollama",
            label="Ollama (Local)",
            default_model=OLLAMA_DEFAULT,
            models=(OLLAMA_DEFAULT, "llama3.2:3b", "qwen3:4b", "qwen2.5:7b"),
            env_vars=(),
            requires_api_key=False,
            supports_base_url=True,
            default_base_url=OLLAMA_HOST,
            api_key_hint="No API key needed (runs locally)",
        )
    )
    return infos


def read_dotenv(paths: list[Path] | None = None) -> dict[str, str]:
    """Minimal `.env` parser: KEY=VALUE, ignores blanks and `#` comments."""
    values: dict[str, str] = {}
    targets = paths if paths is not None else [Path.cwd() / ".env", cloakagent_home() / ".env"]
    for path in targets:
        if not path.is_file():
            continue
        with contextlib.suppress(OSError):
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key and key not in values:
                    values[key] = val
    return values


class ProviderConfigStore:
    """Stores active provider config and encrypted API keys in `$CLOAKAGENT_HOME`."""

    def __init__(
        self,
        home: Path | str | None = None,
        *,
        dotenv_paths: list[Path] | None = None,
    ) -> None:
        self.home = Path(home) if home else cloakagent_home()
        self.config_path = self.home / CONFIG_FILE
        self.keys_path = self.home / KEYS_FILE
        self.key_path = self.home / KEY_FILE
        self._dotenv_paths = dotenv_paths
        self._fernet: Any = None

    # -- crypto ------------------------------------------------------------ #

    def _cipher(self, *, create: bool) -> Any:
        if self._fernet is not None:
            return self._fernet
        from cryptography.fernet import Fernet

        if self.key_path.exists():
            key = self.key_path.read_bytes().strip()
        elif create:
            self.home.mkdir(parents=True, exist_ok=True)
            key = Fernet.generate_key()
            self.key_path.write_bytes(key)
            with contextlib.suppress(OSError):
                os.chmod(self.key_path, 0o600)
        else:
            return None
        self._fernet = Fernet(key)
        return self._fernet

    def _load_keys(self) -> dict[str, str]:
        if not self.keys_path.exists():
            return {}
        try:
            raw = json.loads(self.keys_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
        return raw.get("keys", {}) if isinstance(raw, dict) else {}

    def _save_keys(self, keys: dict[str, str]) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self.keys_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "keys": keys}, indent=2), encoding="utf-8")
        tmp.replace(self.keys_path)

    # -- config ------------------------------------------------------------ #

    def load_config(self) -> dict[str, Any]:
        defaults: dict[str, Any] = {
            "backend": "groq",
            "model": "",
            "base_url": "",
            "strategy": "task_relevant_text",
            "profile": "standard",
            "providers": {},
        }
        if not self.config_path.exists():
            return defaults
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return defaults
        if not isinstance(raw, dict):
            return defaults
        merged = dict(defaults)
        merged.update(raw)
        if not isinstance(merged.get("providers"), dict):
            merged["providers"] = {}
        return merged

    def save_config(
        self,
        *,
        backend: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        strategy: str | None = None,
        profile: str | None = None,
    ) -> dict[str, Any]:
        cfg = self.load_config()
        if backend is not None:
            cfg["backend"] = backend.strip().lower()
        target = cfg["backend"]
        prov = dict(cfg["providers"].get(target) or {})
        if model is not None:
            prov["model"] = model.strip()
            cfg["model"] = model.strip()
        if base_url is not None:
            prov["base_url"] = base_url.strip().rstrip("/")
            cfg["base_url"] = prov["base_url"]
        if prov:
            cfg["providers"][target] = prov
        if strategy is not None:
            cfg["strategy"] = strategy.strip().lower()
        if profile is not None:
            cfg["profile"] = profile.strip().lower()

        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        tmp.replace(self.config_path)
        return cfg

    # -- api keys ---------------------------------------------------------- #

    def set_api_key(self, backend: str, api_key: str) -> None:
        backend = backend.strip().lower()
        api_key = api_key.strip()
        if not api_key:
            raise ValueError("Refusing to store an empty API key.")
        cipher = self._cipher(create=True)
        keys = self._load_keys()
        keys[backend] = cipher.encrypt(api_key.encode("utf-8")).decode("ascii")
        self._save_keys(keys)

    def delete_api_key(self, backend: str) -> bool:
        backend = backend.strip().lower()
        keys = self._load_keys()
        if backend not in keys:
            return False
        del keys[backend]
        self._save_keys(keys)
        return True

    def _decrypt_stored_key(self, backend: str) -> str:
        keys = self._load_keys()
        token = keys.get(backend)
        if not token:
            return ""
        cipher = self._cipher(create=False)
        if cipher is None:
            return ""
        try:
            return str(cipher.decrypt(token.encode("ascii")).decode("utf-8"))
        except Exception:
            return ""

    def resolve_api_key(self, backend: str) -> tuple[str, str]:
        """Return `(key, source)` where source is `env` | `dotenv` | `store` | `none`."""
        backend = backend.strip().lower()
        info = next((p for p in _all_provider_infos() if p.name == backend), None)
        env_vars = info.env_vars if info else ()

        for var in env_vars:
            val = os.environ.get(var, "").strip()
            if val:
                return val, "env"

        dotenv = read_dotenv(
            self._dotenv_paths
            if self._dotenv_paths is not None
            else [Path.cwd() / ".env", self.home / ".env"]
        )
        for var in env_vars:
            val = dotenv.get(var, "").strip()
            if val:
                return val, "dotenv"

        stored = self._decrypt_stored_key(backend)
        if stored:
            return stored, "store"
        return "", "none"

    # -- inspection (safe: never returns keys) ----------------------------- #

    def describe_providers(self) -> dict[str, Any]:
        cfg = self.load_config()
        providers_out: list[dict[str, Any]] = []
        for info in _all_provider_infos():
            key, source = self.resolve_api_key(info.name)
            saved = cfg["providers"].get(info.name) or {}
            providers_out.append(
                {
                    "name": info.name,
                    "label": info.label,
                    "default_model": info.default_model,
                    "selected_model": saved.get("model") or info.default_model,
                    "models": list(info.models),
                    "env_vars": list(info.env_vars),
                    "requires_api_key": info.requires_api_key,
                    "supports_base_url": info.supports_base_url,
                    "default_base_url": info.default_base_url,
                    "base_url": saved.get("base_url") or info.default_base_url,
                    "api_key_hint": info.api_key_hint,
                    "configured": bool(key) or not info.requires_api_key,
                    "key_present": bool(key),
                    "key_source": source,
                }
            )
        return {
            "active_backend": cfg["backend"],
            "strategy": cfg["strategy"],
            "profile": cfg["profile"],
            "providers": providers_out,
        }

    def build_adapter(
        self,
        *,
        backend: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> LLMAdapter:
        """Instantiate an adapter using saved config and resolved API key."""
        cfg = self.load_config()
        target = (backend or cfg["backend"] or "groq").strip().lower()
        saved = cfg["providers"].get(target) or {}

        chosen_model = (model or saved.get("model") or "").strip() or None
        chosen_base = (base_url or saved.get("base_url") or "").strip() or None
        key, _source = self.resolve_api_key(target)

        kwargs: dict[str, Any] = {}
        if chosen_model:
            kwargs["model"] = chosen_model
        if target == "ollama":
            if chosen_base:
                kwargs["host"] = chosen_base
        elif target in {"groq", "gemini", "openai", "openai_compat"}:
            if chosen_base:
                kwargs["base_url"] = chosen_base
            if key:
                kwargs["api_key"] = key
        elif target == "anthropic" and key:
            kwargs["api_key"] = key
        return build_adapter(target, **kwargs)

"""Local HTTP privacy bridge server for the CloakAgent Chrome extension.

Runs strictly on `127.0.0.1` using Python's stdlib `ThreadingHTTPServer` so no
extra web framework dependencies are required. The Chrome extension sends raw
page observations (with password field values already suppressed in JS), this
service runs the full CloakAgent pipeline locally:

    observe -> detect -> cloak -> minimize -> ⟦BOUNDARY⟧ -> LLM -> policy -> approve -> resolve

Only `SanitizedContext` ever reaches the configured LLM adapter (Groq, Gemini,
OpenAI, custom OpenAI-compatible, Anthropic, or Ollama). Protected values are
resolved inside `Vault.resolve()` only after policy and approval checks pass,
using the tab origin reported by the extension background worker.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from cloakagent.audit.change_report import (
    build_change_report,
    task_events,
    write_change_report,
)
from cloakagent.audit.reports import read_index
from cloakagent.audit.events import Stage
from cloakagent.audit.log import AuditLog
from cloakagent.core.agent import DETECTION_PROFILES
from cloakagent.core.errors import (
    BoundaryViolation,
    LLMError,
    LLMOutputError,
    VaultAccessDenied,
    VaultError,
)
from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    BoundaryMode,
    Disposition,
    ManifestElement,
    MinimizationStrategy,
    PolicyDecision,
    RawObservation,
    SanitizedContext,
    SensitiveCategory,
)
from cloakagent.llm.base import LLMAdapter
from cloakagent.llm.settings import ProviderConfigStore
from cloakagent.perception.manifest import ManifestBuilder
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.grants import REMEMBERABLE_TIERS, GrantStore
from cloakagent.policy.rules import Policy
from cloakagent.privacy.boundary import PrivacyBoundary
from cloakagent.privacy.cloak import Cloaker
from cloakagent.privacy.detectors.base import DetectorPipeline, ScanResult
from cloakagent.privacy.detectors.entropy import EntropyDetector
from cloakagent.privacy.detectors.patterns import PatternDetector
from cloakagent.privacy.detectors.structural import StructuralDetector
from cloakagent.privacy.minimize import Minimizer
from cloakagent.privacy.secret_store import SecretStore, cloakagent_home
from cloakagent.privacy.vault import PLACEHOLDER_RE, Vault

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
TOKEN_FILE = "bridge_token"
SERVER_VERSION = "0.2.0"

_ENTERS_VALUE = frozenset({ActionType.TYPE, ActionType.SELECT})


def load_or_create_token(home: Path | None = None) -> str:
    """Persistent random pairing token under `$CLOAKAGENT_HOME/bridge_token`."""
    base = home or cloakagent_home()
    path = base / TOKEN_FILE
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if len(existing) >= 24:
            return existing
    base.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(24)
    path.write_text(token, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return token


def _build_pipeline(profile: str = "standard") -> DetectorPipeline:
    if profile not in DETECTION_PROFILES:
        profile = "standard"
    layers = DETECTION_PROFILES[profile]
    text_detectors: list[Any] = [PatternDetector()]
    if "entropy" in layers:
        text_detectors.append(EntropyDetector())
    if "ner" in layers:
        try:
            from cloakagent.privacy.detectors.ner import NerDetector

            ner = NerDetector()
            if ner.available:
                text_detectors.append(ner)
        except Exception:
            pass
    return DetectorPipeline(
        text_detectors=text_detectors,
        element_detectors=[StructuralDetector()],
    )


def _host_of(url: str) -> str:
    return (urlparse(url or "").netloc or "").strip().lower()


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4) if text else 0


@dataclass
class _PendingAction:
    pending_id: str
    step: int
    proposal: ActionProposal
    decision: PolicyDecision
    origin: str
    created_at: float = field(default_factory=time.time)


@dataclass
class _ActiveSession:
    task_id: str
    task: str
    strategy: MinimizationStrategy
    profile: str
    pipeline: DetectorPipeline
    vault: Vault
    cloaker: Cloaker
    boundary: PrivacyBoundary
    minimizer: Minimizer
    engine: PolicyEngine
    adapter: LLMAdapter
    step: int = 0
    history: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    approvals_requested: int = 0
    pending: _PendingAction | None = None
    last_context: SanitizedContext | None = None
    recent_actions: list[tuple[str, str, str, str, str]] = field(default_factory=list)


class BridgeService:
    """Thread-safe stateful orchestrator backing the Chrome extension HTTP API."""

    def __init__(
        self,
        *,
        policy_path: Path | str | None = None,
        home: Path | str | None = None,
        audit_dir: Path | str | None = None,
        token: str | None = None,
        adapter_override: LLMAdapter | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.home = Path(home) if home else cloakagent_home()
        self.policy_path = (
            Path(policy_path) if policy_path else self._default_policy_path(self.home)
        )
        self.audit_dir = Path(audit_dir) if audit_dir else Path("runs") / "extension"
        self.report_dir = self.audit_dir / "reports"
        self.audit_path = self.audit_dir / "session.jsonl"
        self.token = token or load_or_create_token(self.home)
        self.config_store = ProviderConfigStore(self.home)
        self.secret_store = SecretStore(self.home)
        self.grant_store = GrantStore(self.home)
        self.policy = self._load_policy(required=policy_path is not None)
        self.adapter_override = adapter_override
        self._audit: AuditLog | None = None
        self._session: _ActiveSession | None = None

    @staticmethod
    def _default_policy_path(home: Path) -> Path:
        cwd_policy = Path.cwd() / "policy.yaml"
        if cwd_policy.is_file():
            return cwd_policy
        return home / "policy.yaml"

    def _load_policy(self, *, required: bool) -> Policy:
        """Load the policy, refusing to start on one that cannot be used.

        Falling back to defaults would drop the user's blocklist without a
        word, and the next edit in the panel would then overwrite their file.
        Only a missing default file means "no policy yet".
        """
        if not required and not self.policy_path.exists():
            return Policy()
        try:
            return Policy.load(self.policy_path)
        except Exception as exc:
            raise ValueError(f"Could not load the policy {self.policy_path}: {exc}") from exc

    def _save_policy(self, policy: Policy) -> None:
        self.policy_path.parent.mkdir(parents=True, exist_ok=True)
        self.policy_path.write_text(policy.to_yaml(), encoding="utf-8")
        self.policy = policy
        if self._session is not None:
            self._session.vault.allowed_origins = set(policy.allowed_origins)
            self._session.engine.policy = policy

    def _ensure_audit(self) -> AuditLog:
        if self._audit is None:
            self.audit_dir.mkdir(parents=True, exist_ok=True)
            self._audit = AuditLog(self.audit_path)
        return self._audit

    def verify_token(self, provided: str | None) -> bool:
        if not provided:
            return False
        return hmac.compare_digest(provided.strip(), self.token)

    def close(self) -> None:
        with self._lock:
            if self._session is not None:
                self._end_session(False, "server stopped")
            if self._audit is not None:
                self._audit.close()
                self._audit = None

    # -- health & providers ------------------------------------------------ #

    def health(self) -> dict[str, Any]:
        """Liveness only. Served without a token, so it names no sites or paths."""
        with self._lock:
            desc = self.config_store.describe_providers()
            active = desc["active_backend"]
            prov = next((p for p in desc["providers"] if p["name"] == active), None)
            return {
                "ok": True,
                "version": SERVER_VERSION,
                "active_backend": active,
                "active_model": (prov or {}).get("selected_model", ""),
                "provider_configured": bool((prov or {}).get("configured")),
                "session_active": self._session is not None,
            }

    def list_providers(self) -> dict[str, Any]:
        with self._lock:
            return self.config_store.describe_providers()

    def fetch_provider_models(self, backend: str) -> dict[str, Any]:
        """Query the provider's live `/models` endpoint using the configured key."""
        import httpx

        with self._lock:
            backend = backend.strip().lower()
            desc = self.config_store.describe_providers()
            prov = next((p for p in desc["providers"] if p["name"] == backend), None)
            if prov is None:
                raise ValueError(f"Unknown backend: {backend!r}")
            key, _src = self.config_store.resolve_api_key(backend)
            base_url = str(prov.get("base_url") or prov.get("default_base_url") or "").rstrip("/")

        if backend == "ollama":
            url = f"{base_url or 'http://localhost:11434'}/api/tags"
            resp = httpx.get(url, timeout=10.0)
            resp.raise_for_status()
            models = sorted(
                m.get("name", "")
                for m in (resp.json().get("models") or [])
                if m.get("name")
            )
            return {"backend": backend, "models": models}

        if backend in {"groq", "gemini", "openai", "openai_compat"}:
            if not base_url:
                raise ValueError("Set a Base URL first.")
            headers = {"Authorization": f"Bearer {key}"} if key else {}
            resp = httpx.get(f"{base_url}/models", headers=headers, timeout=10.0)
            if resp.status_code >= 400:
                raise ValueError(f"Provider returned HTTP {resp.status_code}: {resp.text[:180]}")
            data = resp.json().get("data") or []
            skip = ("whisper", "tts", "audio", "embedding", "embed", "guard", "moderation")
            models = sorted(
                str(m["id"])
                for m in data
                if isinstance(m, dict)
                and m.get("id")
                and not any(s in str(m["id"]).lower() for s in skip)
            )
            return {"backend": backend, "models": models}

        return {"backend": backend, "models": list(prov.get("models") or [])}

    def update_provider_config(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            backend = body.get("backend")
            model = body.get("model")
            base_url = body.get("base_url")
            strategy = body.get("strategy")
            profile = body.get("profile")
            api_key = body.get("api_key")

            if strategy is not None:
                MinimizationStrategy(str(strategy).lower())
            if profile is not None and str(profile).lower() not in DETECTION_PROFILES:
                raise ValueError(
                    f"Unknown profile {profile!r}; use {', '.join(DETECTION_PROFILES)}."
                )

            self.config_store.save_config(
                backend=str(backend) if backend is not None else None,
                model=str(model) if model is not None else None,
                base_url=str(base_url) if base_url is not None else None,
                strategy=str(strategy) if strategy is not None else None,
                profile=str(profile) if profile is not None else None,
            )
            if isinstance(api_key, str) and api_key.strip():
                target = str(backend or self.config_store.load_config()["backend"])
                self.config_store.set_api_key(target, api_key.strip())
            return self.config_store.describe_providers()

    def delete_provider_key(self, backend: str) -> dict[str, Any]:
        with self._lock:
            removed = self.config_store.delete_api_key(backend)
            return {"removed": removed, "providers": self.config_store.describe_providers()}

    # -- vault, policy, grants -------------------------------------------- #

    def list_vault(self) -> dict[str, Any]:
        with self._lock:
            entries = [
                {
                    "name": info.name,
                    "origin": info.origin,
                    "category": str(info.category),
                    "created_at": info.created_iso,
                }
                for info in self.secret_store.entries()
            ]
            return {"secrets": entries}

    def add_vault_secret(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            origin = str(body.get("origin") or "").strip()
            name = str(body.get("name") or "").strip()
            value = str(body.get("value") or "")
            raw_cat = body.get("category")
            category = SensitiveCategory(str(raw_cat).upper()) if raw_cat else None
            info = self.secret_store.set(origin, name, value, category=category)
            # Live-seed into active session if origin is allowed.
            if (
                self._session is not None
                and self.policy.origin_allowed(info.origin)
            ):
                self._session.cloaker.seed_bound([(info.category, value, [info.origin])])
            return {
                "name": info.name,
                "origin": info.origin,
                "category": str(info.category),
                "created_at": info.created_iso,
            }

    def delete_vault_secret(self, origin: str, name: str) -> dict[str, Any]:
        with self._lock:
            removed = self.secret_store.delete(origin, name)
            return {"removed": removed}

    def get_policy(self) -> dict[str, Any]:
        with self._lock:
            return {
                "policy_path": str(self.policy_path),
                "tiers": {str(t): str(d) for t, d in self.policy.tiers.items()},
                "allowed_origins": sorted(self.policy.allowed_origins),
                "blocked_origins": sorted(self.policy.blocked_origins),
                "max_steps": self.policy.max_steps,
                "require_approval_for_first_action_on_new_origin": (
                    self.policy.require_approval_for_first_action_on_new_origin
                ),
            }

    def update_policy(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            current = {
                "tiers": {str(t): str(d) for t, d in self.policy.tiers.items()},
                "allowed_origins": sorted(self.policy.allowed_origins),
                "blocked_origins": sorted(self.policy.blocked_origins),
                "max_steps": self.policy.max_steps,
                "require_approval_for_first_action_on_new_origin": (
                    self.policy.require_approval_for_first_action_on_new_origin
                ),
            }
            for key in (
                "tiers",
                "allowed_origins",
                "blocked_origins",
                "max_steps",
                "require_approval_for_first_action_on_new_origin",
            ):
                if key in body:
                    current[key] = body[key]
            # Policy.from_dict enforces EGRESS != allow!
            updated = Policy.from_dict(current)
            self._save_policy(updated)
            return self.get_policy()

    def list_grants(self) -> dict[str, Any]:
        with self._lock:
            return {
                "grants": [
                    {
                        "origin": g.origin,
                        "tier": g.tier,
                        "expires_at": g.expires_at,
                        "description": g.describe(),
                    }
                    for g in self.grant_store.active()
                ]
            }

    def add_grant(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            origin = str(body.get("origin") or "").strip()
            tier = str(body.get("tier") or "").strip().upper()
            hours_raw = body.get("hours")
            hours = float(hours_raw) if hours_raw is not None else None
            grant = self.grant_store.add(origin, tier, hours=hours)
            return {
                "origin": grant.origin,
                "tier": grant.tier,
                "expires_at": grant.expires_at,
                "description": grant.describe(),
            }

    def revoke_grants(self, origin: str | None = None) -> dict[str, Any]:
        with self._lock:
            removed = self.grant_store.revoke(origin or None)
            return {"removed": removed}

    # -- standalone privacy inspection (no LLM call) ----------------------- #

    def detect_text(self, text: str, profile: str = "standard") -> dict[str, Any]:
        with self._lock:
            pipeline = _build_pipeline(profile)
            detections, failed = pipeline.scan_text(text, source="manual", field="text")
            vault = Vault()
            cloaked = Cloaker(vault).cloak_text(text, detections)
            by_cat: dict[str, int] = {}
            for d in detections:
                by_cat[str(d.category)] = by_cat.get(str(d.category), 0) + 1
            return {
                "detections": len(detections),
                "by_category": by_cat,
                "failed_detectors": failed,
                "cloaked_text": cloaked,
            }

    def inspect_page(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run observe -> detect -> cloak -> minimize -> boundary without calling an LLM."""
        with self._lock:
            cfg = self.config_store.load_config()
            strategy = MinimizationStrategy(
                str(body.get("strategy") or cfg["strategy"] or "task_relevant_text").lower()
            )
            profile = str(body.get("profile") or cfg["profile"] or "standard").lower()
            task = str(body.get("task") or "Inspect page privacy").strip()

            pipeline = _build_pipeline(profile)
            vault = Vault(allowed_origins=set(self.policy.allowed_origins))
            cloaker = Cloaker(vault)
            if self.policy.allowed_origins:
                secrets_list = [
                    (info.category, value, [info.origin])
                    for info, value in self.secret_store.values_for(
                        self.policy.allowed_origins
                    )
                ]
                if secrets_list:
                    cloaker.seed_bound(secrets_list)

            boundary = PrivacyBoundary(pipeline, mode=BoundaryMode.ENFORCED)
            boundary.known_values = vault.seeded_values_in
            minimizer = Minimizer(strategy, top_k=60, text_lines=10)

            obs = self._observation_from_body(body)
            report = self._run_privacy_stages(
                obs=obs,
                task=task,
                step=1,
                pipeline=pipeline,
                vault=vault,
                cloaker=cloaker,
                boundary=boundary,
                minimizer=minimizer,
                history=[],
                notes=[],
                raw_tabs=list(body.get("tabs") or []),
            )
            return {"privacy_report": report["privacy_report"]}

    # -- live agent session ------------------------------------------------ #

    def start_session(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._session is not None:
                self._end_session(False, "superseded by a new session")

            task = str(body.get("task") or "").strip()
            if not task:
                raise ValueError("A task description is required.")

            cfg = self.config_store.load_config()
            backend = str(body.get("backend") or cfg["backend"] or "groq").strip().lower()
            model = str(body.get("model") or "").strip() or None
            base_url = str(body.get("base_url") or "").strip() or None
            strategy = MinimizationStrategy(
                str(body.get("strategy") or cfg["strategy"] or "task_relevant_text").lower()
            )
            profile = str(body.get("profile") or cfg["profile"] or "standard").lower()

            if self.adapter_override is not None:
                adapter = self.adapter_override
            else:
                adapter = self.config_store.build_adapter(
                    backend=backend, model=model, base_url=base_url
                )

            pipeline = _build_pipeline(profile)
            vault = Vault(allowed_origins=set(self.policy.allowed_origins))
            cloaker = Cloaker(vault)
            if self.policy.allowed_origins:
                secrets_list = [
                    (info.category, value, [info.origin])
                    for info, value in self.secret_store.values_for(
                        self.policy.allowed_origins
                    )
                ]
                if secrets_list:
                    cloaker.seed_bound(secrets_list)

            boundary = PrivacyBoundary(pipeline, mode=BoundaryMode.ENFORCED)
            boundary.known_values = vault.seeded_values_in
            minimizer = Minimizer(strategy, top_k=60, text_lines=10)
            engine = PolicyEngine(self.policy, vault)

            task_id = f"ext-{time.strftime('%H%M%S')}-{uuid.uuid4().hex[:4]}"
            self._session = _ActiveSession(
                task_id=task_id,
                task=task,
                strategy=strategy,
                profile=profile,
                pipeline=pipeline,
                vault=vault,
                cloaker=cloaker,
                boundary=boundary,
                minimizer=minimizer,
                engine=engine,
                adapter=adapter,
            )

            audit = self._ensure_audit()
            audit.begin_task(
                task_id,
                task,
                {
                    "boundary_mode": "enforced",
                    "strategy": str(strategy),
                    "adapter": getattr(adapter, "name", backend),
                    "model": getattr(adapter, "model", ""),
                    "profile": profile,
                    "source": "chrome-extension",
                    "policy": self.policy.audit_view(),
                },
            )
            return {
                "task_id": task_id,
                "task": task,
                "backend": getattr(adapter, "name", backend),
                "model": getattr(adapter, "model", ""),
                "strategy": str(strategy),
                "profile": profile,
                "max_steps": self.policy.max_steps,
                "offered_placeholders": vault.offered_placeholders(),
            }

    def step_session(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run one full perceive -> boundary -> LLM -> policy turn on a tab observation."""
        with self._lock:
            session = self._require_session()
            if session.pending is not None:
                raise ValueError("Resolve the pending approval before taking the next step.")
            if session.step >= self.policy.max_steps:
                report = self._end_session(False, f"Used all {self.policy.max_steps} steps.")
                return {
                    "status": "done",
                    "success": False,
                    "reason": f"Reached max steps ({self.policy.max_steps}).",
                    "report_path": report,
                }

            session.step += 1
            step = session.step
            audit = self._ensure_audit()
            obs = self._observation_from_body(body)

            audit.record(
                Stage.OBSERVE,
                step,
                {
                    "host": obs.host,
                    "elements": len(obs.elements),
                    "dom_chars": len(obs.dom_text),
                    "screenshot": False,
                },
            )

            stage_out = self._run_privacy_stages(
                obs=obs,
                task=session.task,
                step=step,
                pipeline=session.pipeline,
                vault=session.vault,
                cloaker=session.cloaker,
                boundary=session.boundary,
                minimizer=session.minimizer,
                history=session.history,
                notes=session.notes,
                raw_tabs=list(body.get("tabs") or []),
            )
            session.notes.clear()

            privacy_report = stage_out["privacy_report"]
            scan: ScanResult = stage_out["scan"]
            context: SanitizedContext = stage_out["context"]
            payload: str | None = stage_out["payload"]

            audit.record(Stage.DETECT, step, scan.audit_view())
            audit.record(
                Stage.CLOAK,
                step,
                {
                    "cloaked": True,
                    "detections_applied": privacy_report["cloaked_count"],
                    "withheld_visual_items": privacy_report["withheld_visual_items"],
                    "vault": session.vault.audit_view(),
                },
            )
            audit.record(
                Stage.MINIMIZE,
                step,
                {
                    "strategy": str(session.strategy),
                    "elements_in": privacy_report["elements_in"],
                    "elements_out": privacy_report["elements_out"],
                },
            )

            if payload is None:
                audit.record(
                    Stage.BOUNDARY_VIOLATION,
                    step,
                    {"categories": privacy_report["boundary"]["violations"], "stage": "egress"},
                )
                report_path = self._end_session(
                    False,
                    "Egress blocked: sanitized context still contained sensitive data.",
                )
                return {
                    "status": "blocked",
                    "step": step,
                    "success": False,
                    "reason": "Privacy boundary blocked outbound payload; nothing sent.",
                    "privacy_report": privacy_report,
                    "report_path": report_path,
                }

            audit.record(
                Stage.EGRESS,
                step,
                {
                    "chars": len(payload),
                    "tokens_est": _estimate_tokens(payload),
                    "payload": payload,
                },
            )
            session.last_context = context

            # Call the configured LLM backend (accepts ONLY SanitizedContext).
            # Retry once on transient malformed JSON from fast models.
            try:
                with audit.timed(Stage.LLM_RESPONSE, step) as rec:
                    try:
                        llm_result = session.adapter.propose(context)
                    except LLMOutputError:
                        llm_result = session.adapter.propose(context)
                    rec.update(llm_result.audit_view())
            except LLMError as exc:
                audit.record(
                    Stage.ERROR,
                    step,
                    {"error": str(exc), "stage": "llm"},
                )
                return {
                    "status": "error",
                    "step": step,
                    "error": str(exc),
                    "privacy_report": privacy_report,
                }

            if llm_result.refused:
                report_path = self._end_session(False, "The model declined the request.")
                return {
                    "status": "done",
                    "step": step,
                    "success": False,
                    "reason": "The model declined the request.",
                    "privacy_report": privacy_report,
                    "report_path": report_path,
                }

            proposal = llm_result.proposal
            live_origin = obs.host.lower()
            # Anti-loop guard: detect repeated identical actions (including URL!)
            # and stop redundant re-navigation to a host that is already open.
            sig = (
                live_origin,
                str(proposal.action),
                str(proposal.ref or ""),
                str(proposal.value or "")[:40],
                str(proposal.url or "")[:80],
            )
            session.recent_actions.append(sig)
            if len(session.recent_actions) > 8:
                session.recent_actions = session.recent_actions[-8:]
            repeats = session.recent_actions.count(sig)
            if (
                proposal.action is ActionType.NAVIGATE
                and proposal.url
                and _host_of(proposal.url)
                and _host_of(proposal.url) == live_origin
            ):
                session.notes.append(
                    f"You are ALREADY on {live_origin}. Do NOT call `navigate` to "
                    f"{live_origin} again — if the user only asked to open it, "
                    "return `done`; otherwise interact with ELEMENTS on this page."
                )
            elif repeats >= 2 and not proposal.is_terminal:
                session.notes.append(
                    f"Loop warning: you already tried `{proposal.action}`"
                    + (f" on {proposal.ref}" if proposal.ref else "")
                    + f" {repeats} times on {live_origin or 'this tab'}. "
                    "Do NOT repeat it again — try scrolling, pressing Enter, "
                    "waiting, or picking a different element."
                )

            decision = session.engine.evaluate(proposal, context)
            audit.record(
                Stage.POLICY,
                step,
                {
                    "action": str(proposal.action),
                    "ref": proposal.ref,
                    "tier": str(decision.tier),
                    "disposition": str(decision.disposition),
                    "rule": decision.rule,
                    "reason": decision.reason,
                },
            )

            llm_meta = {
                "model": llm_result.model,
                "input_tokens": llm_result.input_tokens,
                "output_tokens": llm_result.output_tokens,
                "latency_ms": round(llm_result.latency_ms, 1),
            }
            proposal_view = {
                "action": str(proposal.action),
                "ref": proposal.ref,
                "value": proposal.value,
                "url": proposal.url,
                "reasoning": proposal.reasoning,
                "missing_context": proposal.missing_context,
                "description": proposal.describe(),
            }
            decision_view = {
                "disposition": str(decision.disposition),
                "tier": str(decision.tier),
                "rule": decision.rule,
                "reason": decision.reason,
                "target": decision.target,
                "always_ask": decision.always_ask,
            }

            if decision.disposition is Disposition.DENY:
                session.history.append(f"{proposal.describe()} -> DENIED ({decision.rule})")
                session.notes.append(
                    f"Your previous action was denied by local policy: {decision.reason}"
                )
                return {
                    "status": "denied",
                    "step": step,
                    "origin": live_origin,
                    "proposal": proposal_view,
                    "decision": decision_view,
                    "llm": llm_meta,
                    "privacy_report": privacy_report,
                }

            # Check remembered grants before asking the user.
            if decision.disposition is Disposition.REQUIRE_APPROVAL:
                if not decision.always_ask and self.grant_store.covers(
                    live_origin, decision.tier
                ):
                    session.approvals_requested += 1
                    audit.record(
                        Stage.APPROVAL,
                        step,
                        {
                            "granted": True,
                            "tier": str(decision.tier),
                            "handler": "extension",
                            "source": "grant",
                            "origin": live_origin,
                            "action": proposal.describe(),
                        },
                    )
                else:
                    pending_id = uuid.uuid4().hex[:12]
                    session.pending = _PendingAction(
                        pending_id=pending_id,
                        step=step,
                        proposal=proposal,
                        decision=decision,
                        origin=live_origin,
                    )
                    session.approvals_requested += 1
                    categories = self._categories_in(session.vault, proposal.value)
                    return {
                        "status": "approval_required",
                        "step": step,
                        "pending_id": pending_id,
                        "origin": live_origin,
                        "categories": categories,
                        "rememberable": (
                            not decision.always_ask
                            and decision.tier in REMEMBERABLE_TIERS
                        ),
                        "proposal": proposal_view,
                        "decision": decision_view,
                        "llm": llm_meta,
                        "privacy_report": privacy_report,
                    }

            if proposal.action is ActionType.DONE:
                audit.record(Stage.EXECUTE, step, {"action": "done"})
                report_path = self._end_session(
                    True, proposal.reasoning or "Task complete."
                )
                return {
                    "status": "done",
                    "step": step,
                    "success": True,
                    "reason": proposal.reasoning or "Task complete.",
                    "proposal": proposal_view,
                    "decision": decision_view,
                    "llm": llm_meta,
                    "privacy_report": privacy_report,
                    "report_path": report_path,
                }

            if proposal.action is ActionType.ABORT:
                audit.record(Stage.EXECUTE, step, {"action": "abort"})
                report_path = self._end_session(
                    False, proposal.reasoning or "The agent aborted."
                )
                return {
                    "status": "done",
                    "step": step,
                    "success": False,
                    "reason": proposal.reasoning or "The agent aborted.",
                    "proposal": proposal_view,
                    "decision": decision_view,
                    "llm": llm_meta,
                    "privacy_report": privacy_report,
                    "report_path": report_path,
                }

            exec_cmd = self._build_exec_command(session, step, proposal, live_origin)
            return {
                "status": "execute",
                "step": step,
                "origin": live_origin,
                "proposal": proposal_view,
                "decision": decision_view,
                "llm": llm_meta,
                "exec_command": exec_cmd,
                "privacy_report": privacy_report,
            }

    def approve_pending(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            session = self._require_session()
            pending = session.pending
            if pending is None:
                raise ValueError("No pending action awaits approval.")
            if body.get("pending_id") and body["pending_id"] != pending.pending_id:
                raise ValueError("Pending approval id mismatch.")

            decision_str = str(body.get("decision") or "deny").strip().lower()
            origin = _host_of(str(body.get("url") or ""))
            session.pending = None
            audit = self._ensure_audit()

            # Ensure the tab didn't navigate away while the prompt was open!
            # An unknown address counts as a different site.
            if origin != pending.origin and decision_str != "deny":
                audit.record(
                    Stage.APPROVAL,
                    pending.step,
                    {
                        "granted": False,
                        "tier": str(pending.decision.tier),
                        "handler": "extension",
                        "source": "origin-changed",
                        "origin": origin,
                        "action": pending.proposal.describe(),
                    },
                )
                session.notes.append(
                    "The page origin changed while waiting for approval; action cancelled."
                )
                return {
                    "status": "denied",
                    "step": pending.step,
                    "reason": (
                        "The tab could not be confirmed to still be on "
                        f"{pending.origin}; action cancelled for safety."
                    ),
                }
            origin = pending.origin

            granted = decision_str in {"once", "allow", "session", "day"}
            audit.record(
                Stage.APPROVAL,
                pending.step,
                {
                    "granted": granted,
                    "tier": str(pending.decision.tier),
                    "handler": "extension",
                    "source": "prompt",
                    "origin": origin,
                    "action": pending.proposal.describe(),
                },
            )

            if not granted:
                session.history.append(f"{pending.proposal.describe()} -> declined by user")
                session.notes.append("The user declined your previous action.")
                return {"status": "declined", "step": pending.step}

            if (
                not pending.decision.always_ask
                and pending.decision.tier in REMEMBERABLE_TIERS
            ):
                if decision_str == "session":
                    self.grant_store.add(origin, pending.decision.tier, hours=None)
                elif decision_str == "day":
                    self.grant_store.add(origin, pending.decision.tier, hours=24.0)

            proposal = pending.proposal
            if proposal.action is ActionType.DONE:
                report_path = self._end_session(True, proposal.reasoning or "Task complete.")
                return {
                    "status": "done",
                    "step": pending.step,
                    "success": True,
                    "reason": proposal.reasoning or "Task complete.",
                    "report_path": report_path,
                }
            if proposal.action is ActionType.ABORT:
                report_path = self._end_session(False, proposal.reasoning or "The agent aborted.")
                return {
                    "status": "done",
                    "step": pending.step,
                    "success": False,
                    "reason": proposal.reasoning or "The agent aborted.",
                    "report_path": report_path,
                }

            try:
                exec_cmd = self._build_exec_command(session, pending.step, proposal, origin)
            except (VaultAccessDenied, VaultError) as exc:
                session.history.append(f"{proposal.describe()} -> DENIED (vault)")
                session.notes.append("The local vault refused to restore the protected value.")
                return {"status": "denied", "step": pending.step, "reason": str(exc)}

            return {
                "status": "execute",
                "step": pending.step,
                "origin": origin,
                "exec_command": exec_cmd,
            }

    def record_exec_result(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            session = self._require_session()
            audit = self._ensure_audit()
            step = int(body.get("step") or session.step)
            ok = bool(body.get("ok"))
            action = str(body.get("action") or "")
            ref = body.get("ref")
            origin = _host_of(str(body.get("url") or ""))
            # Never trust arbitrary page text; keep detail bounded and safe.
            detail = str(body.get("detail") or ("ok" if ok else "failed"))[:160]
            resolved = list(body.get("resolved_placeholders") or [])

            audit.record(
                Stage.EXECUTE,
                step,
                {
                    "ok": ok,
                    "action": action,
                    "ref": ref,
                    "detail": detail,
                    "resolved_placeholders": resolved,
                },
            )
            session.engine.record_action(origin)
            desc = f"{action} {ref}".strip() if ref else action
            host_tag = f" ({origin})" if origin else ""
            note = f" -> {'ok' if ok else 'failed'}"
            if detail and detail not in ("ok", "clicked", "failed"):
                note += f" [{detail[:60]}]"
            session.history.append(f"{desc}{host_tag}{note}")
            # Keep history window compact for long tasks.
            if len(session.history) > 12:
                session.history = session.history[-12:]
            if not ok:
                session.notes.append(f"Your previous action did not succeed: {detail}")
            return {"ok": True}

    def stop_session(self, reason: str = "stopped by user") -> dict[str, Any]:
        with self._lock:
            if self._session is None:
                return {"stopped": False}
            report = self._end_session(False, reason)
            return {"stopped": True, "report_path": report}

    # -- reports ----------------------------------------------------------- #

    def list_reports(self, limit: int = 20) -> dict[str, Any]:
        with self._lock:
            entries = list(reversed(read_index(self.report_dir)))[:limit]
            return {"reports": entries}

    def get_report(self, filename: str) -> dict[str, Any]:
        with self._lock:
            safe_name = Path(filename).name
            path = self.report_dir / safe_name
            if not path.is_file():
                raise FileNotFoundError(f"Report {safe_name!r} not found.")
            return {
                "name": safe_name,
                "markdown": path.read_text(encoding="utf-8"),
            }

    # -- internals --------------------------------------------------------- #

    def _require_session(self) -> _ActiveSession:
        if self._session is None:
            raise ValueError("No active session. Call /api/session/start first.")
        return self._session

    def _end_session(self, success: bool, reason: str) -> str:
        session = self._session
        if session is None:
            return ""
        audit = self._ensure_audit()
        audit.end_task(success=success, steps=session.step, reason=reason)
        report_path = ""
        try:
            events = task_events(self.audit_path, audit.run_id, session.task_id)
            written = write_change_report(build_change_report(events), self.report_dir)
            report_path = str(written["markdown"])
        except Exception:
            report_path = ""
        session.vault.clear()
        self.grant_store.end_session()
        self._session = None
        return report_path

    def _build_exec_command(
        self,
        session: _ActiveSession,
        step: int,
        proposal: ActionProposal,
        origin: str,
    ) -> dict[str, Any]:
        value = proposal.value
        resolved_placeholders: list[str] = []
        if proposal.action in _ENTERS_VALUE and proposal.value:
            placeholders = session.vault.placeholders_in(proposal.value)
            if placeholders:
                value = session.vault.resolve_text(proposal.value, origin)
                resolved_placeholders = placeholders
                self._ensure_audit().record(
                    Stage.VAULT_RESOLVE,
                    step,
                    {"placeholders": placeholders, "origin": origin},
                )
        return {
            "action": str(proposal.action),
            "ref": proposal.ref,
            "value": value,
            "url": proposal.url,
            # The extension acts only while the tab is still on this site.
            "origin": origin,
            "resolved_placeholders": resolved_placeholders,
        }

    @staticmethod
    def _categories_in(vault: Vault, text: str | None) -> list[str]:
        if not text:
            return []
        cats = []
        for placeholder in vault.placeholders_in(text):
            cat = vault.category_of(placeholder)
            if cat is not None:
                cats.append(str(cat))
        return sorted(set(cats))

    @staticmethod
    def _observation_from_body(body: dict[str, Any]) -> RawObservation:
        raw_elements = list(body.get("elements") or [])
        elements = ManifestBuilder().build(raw_elements)
        return RawObservation(
            url=str(body.get("url") or ""),
            title=str(body.get("title") or ""),
            dom_text=str(body.get("dom_text") or ""),
            elements=elements,
        )

    def _run_privacy_stages(
        self,
        *,
        obs: RawObservation,
        task: str,
        step: int,
        pipeline: DetectorPipeline,
        vault: Vault,
        cloaker: Cloaker,
        boundary: PrivacyBoundary,
        minimizer: Minimizer,
        history: list[str],
        notes: list[str],
        raw_tabs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        scan = pipeline.scan(obs)
        detect_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        manifest = cloaker.apply(obs, scan)
        cloak_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        context = minimizer.select(manifest, task, step, history=history, notes=notes)
        if raw_tabs:
            sanitized_tabs: list[str] = []
            for tab in raw_tabs[:12]:
                tref = str(tab.get("ref") or "").strip()
                if not tref:
                    continue
                thost = _host_of(str(tab.get("url") or "")) or "browser"
                raw_title = str(tab.get("title") or "").strip()[:80]
                dets, _ = pipeline.scan_text(raw_title, source="dom", field=f"tab:{tref}")
                safe_title = cloaker.cloak_text(raw_title, dets) or "(untitled)"
                mark = " (active)" if tab.get("active") else ""
                sanitized_tabs.append(f"{tref}{mark}: {safe_title} ({thost})")
            if sanitized_tabs:
                context = context.model_copy(update={"open_tabs": sanitized_tabs})
        minimize_ms = (time.perf_counter() - t2) * 1000.0

        # Compute raw baseline token estimate (uncloaked DOM + all elements).
        raw_lines = [f"TASK: {task}", f"PAGE: {obs.title} ({obs.host})", obs.dom_text]
        raw_lines.extend(el.render() for el in obs.elements)
        raw_tokens_est = _estimate_tokens("\n".join(raw_lines))

        payload: str | None = None
        violations: list[str] = []
        try:
            payload = boundary.send(context)
        except BoundaryViolation as exc:
            violations = list(exc.categories)

        sent_tokens_est = _estimate_tokens(payload or context.render())
        reduction_pct = (
            round(max(0.0, (1.0 - sent_tokens_est / raw_tokens_est) * 100.0), 1)
            if raw_tokens_est > 0
            else 0.0
        )

        kept_refs = {el.ref for el in context.elements}
        elements_view: list[dict[str, Any]] = []
        overlay_hints: list[dict[str, str]] = []
        for el in manifest.elements:
            kept = el.ref in kept_refs
            cat = scan.element_categories.get(el.ref)
            # Extract placeholder tokens present in the cloaked label/value.
            ph_tokens = PLACEHOLDER_RE.findall(f"{el.name} {el.value or ''}")
            badge = ""
            kind = "kept" if kept else "dropped"
            if el.structurally_sensitive:
                kind = "credential"
                badge = f"{cat or 'PASSWORD'} field"
            elif ph_tokens:
                kind = "cloaked"
                badge = f"[{ph_tokens[0][0]}_{ph_tokens[0][1]}]"
            elif kept:
                badge = el.ref

            elements_view.append(
                {
                    "ref": el.ref,
                    "role": el.role,
                    "name": el.name,
                    "value": el.value,
                    "input_type": el.input_type,
                    "structurally_sensitive": el.structurally_sensitive,
                    "category": str(cat) if cat else None,
                    "kept": kept,
                    "kind": kind,
                }
            )
            overlay_hints.append(
                {
                    "ref": el.ref,
                    "badge": badge,
                    "category": str(cat) if cat else "",
                    "kind": kind,
                }
            )

        privacy_report = {
            "host": obs.host,
            "origin_allowed": self.policy.origin_allowed(obs.host),
            "origin_blocked": self.policy.origin_blocked(obs.host),
            "strategy": str(minimizer.strategy),
            "detections_total": scan.count,
            "by_category": scan.by_category(),
            "sensitive_elements": len(scan.element_categories),
            "failed_detectors": scan.failed_detectors,
            "cloaked_count": manifest.detections_applied,
            "withheld_visual_items": manifest.withheld_visual_items,
            "offered_placeholders": manifest.placeholders,
            "elements_in": len(manifest.elements),
            "elements_out": len(context.elements),
            "tokens_raw_est": raw_tokens_est,
            "tokens_sent_est": sent_tokens_est,
            "reduction_pct": reduction_pct,
            "timings_ms": {
                "detect": round(detect_ms, 2),
                "cloak": round(cloak_ms, 2),
                "minimize": round(minimize_ms, 2),
            },
            "boundary": {
                "mode": "enforced",
                "passed": payload is not None,
                "violations": violations,
            },
            "payload": payload,
            "page_text_forwarded": context.page_text,
            "elements": elements_view,
            "overlay_hints": overlay_hints,
        }
        return {
            "scan": scan,
            "manifest": manifest,
            "context": context,
            "payload": payload,
            "privacy_report": privacy_report,
        }


# --------------------------------------------------------------------------- #
# HTTP Handler
# --------------------------------------------------------------------------- #


def _allowed_origin(origin: str | None) -> bool:
    """Permit Chrome extension pages and localhost tools; block arbitrary websites."""
    if not origin:
        return True
    try:
        parsed = urlparse(origin)
        if parsed.scheme == "chrome-extension":
            return True
        # Compare the whole host: "localhost.evil.com" starts with "localhost".
        return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}
    except ValueError:
        return False


def _make_handler(service: BridgeService) -> type[BaseHTTPRequestHandler]:
    class BridgeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stderr spam; keep CLI output crisp.
            return

        def _send_cors(self) -> None:
            origin = self.headers.get("Origin")
            if origin and _allowed_origin(origin):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, X-CloakAgent-Token",
            )
            self.send_header(
                "Access-Control-Allow-Methods",
                "GET, POST, DELETE, OPTIONS",
            )

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_cors()
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            if length > 5_000_000:
                raise ValueError("Request body too large.")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object.")
            return parsed

        def _check_access(self, *, require_token: bool = True) -> bool:
            origin = self.headers.get("Origin")
            if origin and not _allowed_origin(origin):
                self._send_json(403, {"error": "Origin not permitted."})
                return False
            if require_token and not service.verify_token(
                self.headers.get("X-CloakAgent-Token")
            ):
                self._send_json(401, {"error": "Invalid or missing pairing token."})
                return False
            return True

        def do_OPTIONS(self) -> None:  # noqa: N802
            origin = self.headers.get("Origin")
            if origin and not _allowed_origin(origin):
                self._send_json(403, {"error": "Origin not permitted."})
                return
            self.send_response(204)
            self._send_cors()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/api/health":
                if not self._check_access(require_token=False):
                    return
                self._send_json(200, service.health())
                return
            if not self._check_access(require_token=True):
                return
            try:
                if path == "/api/providers":
                    self._send_json(200, service.list_providers())
                elif path == "/api/providers/models":
                    backend = (parse_qs(parsed.query).get("backend") or [""])[0]
                    self._send_json(200, service.fetch_provider_models(backend))
                elif path == "/api/vault":
                    self._send_json(200, service.list_vault())
                elif path == "/api/policy":
                    self._send_json(200, service.get_policy())
                elif path == "/api/grants":
                    self._send_json(200, service.list_grants())
                elif path == "/api/reports":
                    self._send_json(200, service.list_reports())
                elif path.startswith("/api/reports/"):
                    name = path.removeprefix("/api/reports/")
                    self._send_json(200, service.get_report(name))
                else:
                    self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(404, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_access(require_token=True):
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json()
                if path == "/api/providers/config":
                    self._send_json(200, service.update_provider_config(body))
                elif path == "/api/inspect":
                    self._send_json(200, service.inspect_page(body))
                elif path == "/api/detect":
                    self._send_json(
                        200,
                        service.detect_text(
                            str(body.get("text") or ""),
                            str(body.get("profile") or "standard"),
                        ),
                    )
                elif path == "/api/session/start":
                    self._send_json(200, service.start_session(body))
                elif path == "/api/session/step":
                    self._send_json(200, service.step_session(body))
                elif path == "/api/session/approve":
                    self._send_json(200, service.approve_pending(body))
                elif path == "/api/session/exec-result":
                    self._send_json(200, service.record_exec_result(body))
                elif path == "/api/session/stop":
                    self._send_json(
                        200,
                        service.stop_session(str(body.get("reason") or "stopped by user")),
                    )
                elif path == "/api/vault":
                    self._send_json(200, service.add_vault_secret(body))
                elif path == "/api/policy":
                    self._send_json(200, service.update_policy(body))
                elif path == "/api/grants":
                    self._send_json(200, service.add_grant(body))
                else:
                    self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except (ValueError, VaultError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_access(require_token=True):
                return
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            try:
                if path == "/api/providers/key":
                    backend = (qs.get("backend") or [""])[0]
                    if not backend:
                        raise ValueError("Missing query param: backend")
                    self._send_json(200, service.delete_provider_key(backend))
                elif path == "/api/vault":
                    origin = (qs.get("origin") or [""])[0]
                    name = (qs.get("name") or [""])[0]
                    if not origin or not name:
                        raise ValueError("Missing query params: origin and name")
                    self._send_json(200, service.delete_vault_secret(origin, name))
                elif path == "/api/grants":
                    origin = (qs.get("origin") or [None])[0]
                    self._send_json(200, service.revoke_grants(origin))
                else:
                    self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except (ValueError, VaultError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})

    return BridgeHandler


def create_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    service: BridgeService | None = None,
) -> tuple[ThreadingHTTPServer, BridgeService]:
    svc = service or BridgeService()
    server = ThreadingHTTPServer((host, port), _make_handler(svc))
    return server, svc


def run_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    policy_path: Path | str | None = None,
    home: Path | str | None = None,
) -> None:
    svc = BridgeService(policy_path=policy_path, home=home)
    server, _ = create_server(host=host, port=port, service=svc)
    actual_port = server.server_address[1]
    print("CloakAgent Chrome Extension Bridge")
    print(f"  Listening : http://{host}:{actual_port}")
    print(f"  Token     : {svc.token}")
    print(f"  Policy    : {svc.policy_path}")
    print(f"  Store     : {svc.home}")
    print()
    print("Load the extension in Chrome:")
    print("  1. Open chrome://extensions")
    print("  2. Enable 'Developer mode'")
    print("  3. Click 'Load unpacked' and select the extension/ folder")
    print("  4. Open the CloakAgent side panel -> Settings -> paste the Token above")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping bridge...")
    finally:
        server.server_close()
        svc.close()

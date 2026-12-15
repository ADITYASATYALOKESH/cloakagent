"""Secret lifecycle: the persistent store, origin binding, grants, policy guard.

These are the properties that let a user hand CloakAgent a real password:
it is stored encrypted, listed without its value, restored only on the origin
it was saved for, and its use is always either approved or denied.
"""

from __future__ import annotations

import json
import time

import pytest
import yaml
from typer.testing import CliRunner

from cloakagent.core.errors import VaultAccessDenied, VaultError
from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    Disposition,
    PolicyDecision,
    RiskTier,
    SanitizedContext,
    SensitiveCategory,
)
from cloakagent.policy.approval import AutoDeny, ScriptedApproval
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.grants import GrantStore, RememberingApproval
from cloakagent.policy.rules import Policy
from cloakagent.policy.templates import TEMPLATES, render
from cloakagent.privacy.cloak import Cloaker
from cloakagent.privacy.secret_store import (
    SecretStore,
    infer_category,
    normalize_origin,
    origin_matches,
)
from cloakagent.privacy.vault import Vault

PORTAL = "portal.college.edu"
LIBRARY = "library.college.edu"
SECRET = "Tr0ub4dor&3-portal"


def _ctx(host: str) -> SanitizedContext:
    return SanitizedContext(
        task="sign in", step=1, url_host=host, page_title="Sign in", elements=[]
    )


# --------------------------------------------------------------------------- #
# The store
# --------------------------------------------------------------------------- #


class TestSecretStore:
    def test_value_is_not_on_disk_in_plaintext(self, tmp_path) -> None:
        store = SecretStore(tmp_path)
        store.set(PORTAL, "password", SECRET)
        assert SECRET not in (tmp_path / "secrets.json").read_text(encoding="utf-8")

    def test_store_without_key_is_inert(self, tmp_path) -> None:
        store = SecretStore(tmp_path)
        store.set(PORTAL, "password", SECRET)
        (tmp_path / "secrets.key").unlink()
        with pytest.raises(VaultError):
            SecretStore(tmp_path).values_for({PORTAL})

    def test_listing_carries_no_value(self, tmp_path) -> None:
        store = SecretStore(tmp_path)
        store.set(PORTAL, "password", SECRET)
        [info] = store.entries()
        assert SECRET not in repr(info)
        assert (info.origin, info.name, info.category) == (
            PORTAL, "password", SensitiveCategory.PASSWORD
        )

    def test_set_replaces_same_name_and_origin(self, tmp_path) -> None:
        store = SecretStore(tmp_path)
        store.set(PORTAL, "password", "old-value-1")
        store.set(PORTAL, "password", SECRET)
        assert [v for _, v in store.values_for({PORTAL})] == [SECRET]

    def test_values_only_for_matching_origins(self, tmp_path) -> None:
        store = SecretStore(tmp_path)
        store.set(PORTAL, "password", SECRET)
        store.set(LIBRARY, "password", "library-pass-9")
        assert [i.origin for i, _ in store.values_for({PORTAL})] == [PORTAL]
        # A subdomain wildcard on the allowlist covers both.
        assert len(store.values_for({".college.edu"})) == 2
        assert store.values_for({"college.edu.attacker.test"}) == []

    def test_delete_and_revoke(self, tmp_path) -> None:
        store = SecretStore(tmp_path)
        store.set(PORTAL, "password", SECRET)
        store.set(PORTAL, "otp", "551234")
        store.set(LIBRARY, "password", "library-pass-9")
        assert store.delete(PORTAL, "otp")
        assert not store.delete(PORTAL, "otp")
        assert store.revoke(PORTAL) == 1
        assert [e.origin for e in store.entries()] == [LIBRARY]

    def test_empty_value_refused(self, tmp_path) -> None:
        with pytest.raises(VaultError):
            SecretStore(tmp_path).set(PORTAL, "password", "")

    def test_corrupt_store_raises_instead_of_starting_empty(self, tmp_path) -> None:
        (tmp_path / "secrets.json").write_text("{not json", encoding="utf-8")
        with pytest.raises(VaultError):
            SecretStore(tmp_path).entries()

    @pytest.mark.parametrize(
        ("raw", "host"),
        [
            ("https://Portal.College.edu/login?x=1", PORTAL),
            ("portal.college.edu/anything", PORTAL),
            ("127.0.0.1:8080", "127.0.0.1:8080"),
            (".college.edu", ".college.edu"),
        ],
    )
    def test_normalize_origin(self, raw: str, host: str) -> None:
        assert normalize_origin(raw) == host

    def test_suffix_spoofing_does_not_match(self) -> None:
        assert origin_matches(PORTAL, {".college.edu"})
        assert not origin_matches("evilcollege.edu", {".college.edu"})
        assert not origin_matches("college.edu.attacker.test", {".college.edu"})

    @pytest.mark.parametrize(
        ("name", "category"),
        [
            ("password", SensitiveCategory.PASSWORD),
            ("otp", SensitiveCategory.OTP),
            ("github token", SensitiveCategory.API_KEY),
            ("something", SensitiveCategory.PASSWORD),
        ],
    )
    def test_category_inference(self, name: str, category: SensitiveCategory) -> None:
        assert infer_category(name) is category


# --------------------------------------------------------------------------- #
# Origin binding in the session vault and the policy engine
# --------------------------------------------------------------------------- #


class TestOriginBinding:
    @pytest.fixture
    def vault(self) -> Vault:
        v = Vault(allowed_origins={PORTAL, LIBRARY})
        Cloaker(v).seed_bound([(SensitiveCategory.PASSWORD, SECRET, [PORTAL])])
        return v

    def test_bound_secret_resolves_on_its_origin(self, vault: Vault) -> None:
        assert vault.resolve("[PASSWORD_1]", PORTAL) == SECRET

    def test_bound_secret_refused_on_another_allowlisted_origin(self, vault: Vault) -> None:
        with pytest.raises(VaultAccessDenied):
            vault.resolve("[PASSWORD_1]", LIBRARY)
        assert vault.denied_resolutions == [("[PASSWORD_1]", LIBRARY)]

    def test_policy_denies_before_the_vault_is_asked(self, vault: Vault) -> None:
        policy = Policy(allowed_origins={PORTAL, LIBRARY})
        engine = PolicyEngine(policy, vault)
        proposal = ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")

        on_library = engine.evaluate(proposal, _ctx(LIBRARY))
        assert on_library.disposition is Disposition.DENY
        assert on_library.rule == "secret_not_bound_to_origin"
        assert SECRET not in on_library.reason

        on_portal = engine.evaluate(proposal, _ctx(PORTAL))
        assert on_portal.disposition is Disposition.REQUIRE_APPROVAL

    def test_unbound_seed_keeps_allowlist_behaviour(self) -> None:
        v = Vault(allowed_origins={PORTAL, LIBRARY})
        Cloaker(v).seed({SensitiveCategory.PASSWORD: SECRET})
        assert v.resolve("[PASSWORD_1]", LIBRARY) == SECRET

    def test_same_value_bound_twice_covers_both(self) -> None:
        v = Vault(allowed_origins={PORTAL, LIBRARY})
        Cloaker(v).seed_bound(
            [
                (SensitiveCategory.PASSWORD, SECRET, [PORTAL]),
                (SensitiveCategory.PASSWORD, SECRET, [LIBRARY]),
            ]
        )
        assert v.offered_placeholders() == ["[PASSWORD_1]"]
        assert v.resolve("[PASSWORD_1]", LIBRARY) == SECRET

    def test_page_value_later_seeded_becomes_bound(self) -> None:
        v = Vault(allowed_origins={PORTAL, LIBRARY})
        v.store(SECRET, SensitiveCategory.PASSWORD)  # seen on a page first
        Cloaker(v).seed_bound([(SensitiveCategory.PASSWORD, SECRET, [PORTAL])])
        with pytest.raises(VaultAccessDenied):
            v.resolve("[PASSWORD_1]", LIBRARY)

    def test_audit_view_shows_binding_not_origin_list_or_value(self, vault: Vault) -> None:
        view = json.dumps(vault.audit_view())
        assert SECRET not in view
        assert '"bound": true' in json.dumps(vault._entries["[PASSWORD_1]"].audit_view())


# --------------------------------------------------------------------------- #
# Policy guard and templates
# --------------------------------------------------------------------------- #


class TestPolicyGuard:
    def test_egress_cannot_be_auto_allowed(self) -> None:
        with pytest.raises(ValueError, match="EGRESS"):
            Policy.from_dict({"tiers": {"EGRESS": "allow"}})

    def test_egress_may_be_denied(self) -> None:
        p = Policy.from_dict({"tiers": {"EGRESS": "deny"}})
        assert p.disposition_for(RiskTier.EGRESS) is Disposition.DENY

    @pytest.mark.parametrize("name", sorted(TEMPLATES))
    @pytest.mark.parametrize("origins", [None, [".example.edu", "portal.example.com"]])
    def test_templates_load(self, name: str, origins: list[str] | None) -> None:
        policy = Policy.from_dict(yaml.safe_load(render(name, origins)))
        assert policy.allowed_origins == set(origins or [])
        assert policy.disposition_for(RiskTier.EGRESS) is Disposition.REQUIRE_APPROVAL

    def test_strict_denies_destructive(self) -> None:
        policy = Policy.from_dict(yaml.safe_load(render("strict", ["a.test"])))
        assert policy.disposition_for(RiskTier.DESTRUCTIVE) is Disposition.DENY


# --------------------------------------------------------------------------- #
# Remembered approvals
# --------------------------------------------------------------------------- #


def _decision(tier: RiskTier) -> PolicyDecision:
    return PolicyDecision(disposition=Disposition.REQUIRE_APPROVAL, tier=tier, reason="r")


_PROPOSAL = ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")


class _ScopedYes:
    name = "scoped"

    def __init__(self, scope: str) -> None:
        self.last_scope = scope
        self.calls = 0

    def request(self, proposal, decision, origin) -> bool:  # noqa: ANN001
        self.calls += 1
        return True


class TestGrants:
    def test_session_answer_skips_later_prompts_on_that_origin_and_tier(self, tmp_path) -> None:
        inner = _ScopedYes("session")
        approval = RememberingApproval(inner, GrantStore(tmp_path))
        assert approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)
        assert approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)
        assert inner.calls == 1
        assert approval.last_source == "grant"
        # A session grant is never written to disk.
        assert not (tmp_path / "grants.json").exists()

    def test_grant_does_not_cover_another_origin_or_tier(self, tmp_path) -> None:
        inner = _ScopedYes("session")
        approval = RememberingApproval(inner, GrantStore(tmp_path))
        approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)
        approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), LIBRARY)
        approval.request(_PROPOSAL, _decision(RiskTier.SENSITIVE), PORTAL)
        assert inner.calls == 3

    def test_destructive_is_never_remembered(self, tmp_path) -> None:
        inner = _ScopedYes("day")
        approval = RememberingApproval(inner, GrantStore(tmp_path))
        approval.request(_PROPOSAL, _decision(RiskTier.DESTRUCTIVE), PORTAL)
        approval.request(_PROPOSAL, _decision(RiskTier.DESTRUCTIVE), PORTAL)
        assert inner.calls == 2
        with pytest.raises(ValueError):
            GrantStore(tmp_path).add(PORTAL, RiskTier.DESTRUCTIVE, hours=1)

    def test_once_answer_is_not_remembered(self, tmp_path) -> None:
        inner = ScriptedApproval([True, False])
        approval = RememberingApproval(inner, GrantStore(tmp_path))
        assert approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)
        assert not approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)

    def test_timed_grant_persists_and_expires(self, tmp_path, monkeypatch) -> None:
        GrantStore(tmp_path).add(PORTAL, "egress", hours=1)
        fresh = GrantStore(tmp_path)
        assert fresh.covers(PORTAL, RiskTier.EGRESS)
        monkeypatch.setattr(time, "time", lambda: 10**12)
        assert not fresh.covers(PORTAL, RiskTier.EGRESS)

    def test_grant_length_is_capped(self, tmp_path) -> None:
        with pytest.raises(ValueError):
            GrantStore(tmp_path).add(PORTAL, "EGRESS", hours=48)

    def test_corrupt_grants_file_grants_nothing(self, tmp_path) -> None:
        (tmp_path / "grants.json").write_text("garbage", encoding="utf-8")
        assert not GrantStore(tmp_path).covers(PORTAL, RiskTier.EGRESS)

    def test_grant_only_mode_declines_without_a_grant(self, tmp_path) -> None:
        approval = RememberingApproval(AutoDeny(), GrantStore(tmp_path))
        assert not approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)
        GrantStore(tmp_path).add(PORTAL, "EGRESS", hours=1)
        assert approval.request(_PROPOSAL, _decision(RiskTier.EGRESS), PORTAL)

    def test_revoke(self, tmp_path) -> None:
        store = GrantStore(tmp_path)
        store.add(PORTAL, "EGRESS", hours=1)
        store.add(LIBRARY, "EGRESS")
        assert store.revoke(PORTAL) == 1
        assert [g.origin for g in store.active()] == [LIBRARY]
        assert store.revoke() == 1
        assert store.active() == []


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class TestVaultCli:
    def test_set_list_delete_never_print_the_value(self, tmp_path, monkeypatch) -> None:
        from cloakagent.cli import app

        monkeypatch.setenv("CLOAKAGENT_HOME", str(tmp_path))
        runner = CliRunner()

        out = runner.invoke(
            app,
            ["vault", "set", "--origin", f"https://{PORTAL}/login", "--name", "password",
             "--value-from-stdin"],
            input=SECRET + "\n",
        )
        assert out.exit_code == 0, out.output
        assert SECRET not in out.output

        listed = runner.invoke(app, ["vault", "list"])
        assert PORTAL in listed.output and SECRET not in listed.output

        assert runner.invoke(
            app, ["vault", "delete", "--origin", PORTAL, "--name", "password"]
        ).exit_code == 0
        assert "No secrets saved" in runner.invoke(app, ["vault", "list"]).output

    def test_policy_template_command(self, tmp_path) -> None:
        from cloakagent.cli import app

        out = tmp_path / "policy.yaml"
        result = CliRunner().invoke(
            app,
            ["policy", "--template", "university", "--origin", "https://portal.x.edu/",
             "--out", str(out)],
        )
        assert result.exit_code == 0, result.output
        assert Policy.load(out).allowed_origins == {"portal.x.edu"}

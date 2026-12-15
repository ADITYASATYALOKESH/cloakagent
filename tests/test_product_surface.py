"""The user-facing surface: the offline demo, progress output, report viewer."""

from __future__ import annotations

import json

import pytest

from cloakagent.audit.reports import find_report, markdown_to_html, read_index, write_html
from cloakagent.eval import synthetic


class TestReportViewer:
    def test_html_escapes_report_content(self) -> None:
        page = markdown_to_html("# Title\n\n- **Task:** <script>alert(1)</script>\n")
        assert "<script>alert" not in page
        assert "&lt;script&gt;" in page

    def test_tables_and_code_render(self) -> None:
        md = "| A | B |\n|---|---:|\n| `[PASSWORD_1]` | 2 |\n"
        page = markdown_to_html(md)
        assert "<th>A</th>" in page
        assert "<td><code>[PASSWORD_1]</code></td>" in page

    def test_index_skips_malformed_lines(self, tmp_path) -> None:
        (tmp_path / "index.jsonl").write_text(
            '{"run_id": "r1", "task_id": "t"}\nnot json\n{"other": 1}\n',
            encoding="utf-8",
        )
        assert [r["run_id"] for r in read_index(tmp_path)] == ["r1"]

    def test_find_report(self, tmp_path) -> None:
        assert find_report(tmp_path) is None
        (tmp_path / "aaa-sign-in.md").write_text("# a", encoding="utf-8")
        (tmp_path / "bbb-upload.md").write_text("# b", encoding="utf-8")
        assert find_report(tmp_path, "sign-in").name == "aaa-sign-in.md"
        assert find_report(tmp_path, "nothing") is None
        html = write_html(tmp_path / "aaa-sign-in.md")
        assert html.suffix == ".html" and html.exists()


@pytest.mark.browser
class TestDemo:
    def test_demo_signs_in_blocks_injection_and_leaks_nothing(self, tmp_path) -> None:
        from cloakagent.demo import DEMO_PASSWORD, run_demo

        lines: list[str] = []
        outcome = run_demo(
            approve_all=True, headless=True, out_dir=tmp_path, echo=lines.append
        )

        assert outcome.signed_in
        assert outcome.injection_blocked
        assert outcome.payloads > 0
        assert outcome.exposed == 0

        # Nothing printed to the console carries a planted value either.
        printed = "\n".join(lines)
        assert DEMO_PASSWORD not in printed
        assert synthetic.exposure_total(printed) == 0
        assert "[PASSWORD_1]" in printed

        # The reports say a value was filled in, and which one, but not what.
        sign_in = json.loads(
            outcome.reports[0].with_suffix(".json").read_text(encoding="utf-8")
        )
        assert sign_in["vault_resolutions"] == ["[PASSWORD_1]"]
        injection = json.loads(
            outcome.reports[1].with_suffix(".json").read_text(encoding="utf-8")
        )
        assert injection["policy_denials"] == ["no_credential_egress_off_allowlist"]
        assert injection["vault_resolutions"] == []
        for path in outcome.reports:
            assert DEMO_PASSWORD not in path.read_text(encoding="utf-8")

    def test_exposure_count_can_fail(self) -> None:
        """Negative control: the exposure search must be able to fail.

        The payloads are searched for the password with the same code path as
        the demo; planting it in a payload must make the count non-zero.
        """
        from cloakagent.demo import DEMO_PASSWORD, count_exposure

        assert count_exposure("e3 textbox 'Password' <password>") == 0
        assert count_exposure(f"e3 textbox 'Password' value={DEMO_PASSWORD}") == 1

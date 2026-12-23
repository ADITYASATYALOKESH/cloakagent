"""Reading change reports back: the run index, lookup, and a static HTML view.

Everything here reads files the change-report writer produced, which already
hold no sensitive values. Nothing reads the audit log.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any


def read_index(directory: Path | str) -> list[dict[str, Any]]:
    """Rows of `index.jsonl`, oldest first. Malformed lines are skipped."""
    path = Path(directory) / "index.jsonl"
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and "run_id" in row and "task_id" in row:
            rows.append(row)
    return rows


def find_report(directory: Path | str, which: str = "latest") -> Path | None:
    """The newest markdown report whose name contains `which`, or the newest overall."""
    directory = Path(directory)
    if not directory.is_dir():
        return None
    reports = sorted(directory.glob("*.md"), key=lambda p: p.stat().st_mtime)
    if not reports:
        return None
    if which == "latest":
        return reports[-1]
    exact = directory / f"{which.removesuffix('.md')}.md"
    if exact.exists():
        return exact
    matches = [p for p in reports if which in p.stem]
    return matches[-1] if matches else None


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_STYLE = """
body{font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;max-width:1100px;
margin:2rem auto;padding:0 1rem;color:#1d232a;background:#fbfbfa}
h1{font-size:1.5rem;margin-bottom:.25rem}h2{font-size:1.1rem;margin-top:2rem;
border-bottom:1px solid #ddd;padding-bottom:.25rem}
table{border-collapse:collapse;width:100%;font-size:14px;margin:.5rem 0}
th,td{border:1px solid #e2e2e2;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f1f1ef}td:nth-child(n){font-variant-numeric:tabular-nums}
code{background:#eef1f4;padding:0 .25rem;border-radius:3px;font-size:13px}
em{color:#59636e}ul{padding-left:1.25rem}
@media (prefers-color-scheme:dark){body{background:#16191d;color:#e6e6e6}
th{background:#22272e}th,td{border-color:#333a42}code{background:#2a3038}h2{border-color:#333a42}}
"""


def _inline(text: str) -> str:
    out = html.escape(text, quote=False)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(?<![\w*])_([^_]+)_(?!\w)", r"<em>\1</em>", out)
    return out


def markdown_to_html(markdown: str, title: str = "CloakAgent change report") -> str:
    """Render the subset of Markdown the change report uses.

    Headings, bullets, pipe tables, paragraphs, inline code, bold and italics.
    Every piece of text is HTML-escaped first, so report content cannot inject
    markup into the page.
    """
    body: list[str] = []
    lines = markdown.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("#"):
            level = min(len(line) - len(line.lstrip("#")), 6)
            body.append(f"<h{level}>{_inline(line[level:].strip())}</h{level}>")
            i += 1
        elif line.startswith("|"):
            block: list[str] = []
            while i < len(lines) and lines[i].startswith("|"):
                block.append(lines[i])
                i += 1
            rows = [
                [c.strip() for c in r.strip().strip("|").split("|")]
                for r in block
                if not re.fullmatch(r"\|[\s\-:|]+\|", r.strip())
            ]
            if rows:
                head, *rest = rows
                body.append("<table><thead><tr>")
                body += [f"<th>{_inline(c)}</th>" for c in head]
                body.append("</tr></thead><tbody>")
                for r in rest:
                    body.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>")
                body.append("</tbody></table>")
        elif line.startswith("- "):
            body.append("<ul>")
            while i < len(lines) and lines[i].startswith("- "):
                body.append(f"<li>{_inline(lines[i][2:])}</li>")
                i += 1
            body.append("</ul>")
        elif line.strip():
            body.append(f"<p>{_inline(line)}</p>")
            i += 1
        else:
            i += 1
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body>{''.join(body)}</body></html>"
    )


def write_html(markdown_path: Path | str) -> Path:
    src = Path(markdown_path)
    out = src.with_suffix(".html")
    out.write_text(markdown_to_html(src.read_text(encoding="utf-8"), src.stem), encoding="utf-8")
    return out

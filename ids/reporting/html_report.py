"""Interactive HTML report generator using Jinja2 with strict XSS autoescaping."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

_ALLOWED_LOGO_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".webp"})


def _safe_logo_data_uri(logo_path: str | Path | None) -> str | None:
    if not logo_path:
        return None
    p = Path(logo_path)
    if not p.is_file() or p.suffix.lower() not in _ALLOWED_LOGO_SUFFIXES:
        return None
    mime_map = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
    }
    b64 = base64.b64encode(p.read_bytes()).decode("ascii")
    return f"data:{mime_map[p.suffix.lower()]};base64,{b64}"


def _safe_json_for_script(obj: Any) -> str:
    # Escape '<' so '</script>' cannot appear inside inline JSON script block
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c")


class HTMLReportWriter:
    """Renders interactive HTML reports via Jinja2 templates."""

    def __init__(self, template_dir: Path | None = None) -> None:
        tpl_dir = template_dir or (Path(__file__).parent / "templates")
        self.env = Environment(
            loader=FileSystemLoader(str(tpl_dir)),
            autoescape=select_autoescape(["html", "j2", "xml"]),
        )

    def write(
        self,
        output_path: Path,
        alerts: list[dict[str, Any]],
        summary: dict[str, Any],
        title: str,
        start_date: str,
        end_date: str,
        generated_at: str,
        included_sections: list[str],
        logo_path: str | Path | None = None,
    ) -> Path:
        template = self.env.get_template("report.html.j2")
        chart_json = _safe_json_for_script(
            {
                "by_severity": summary.get("by_severity", {}),
                "by_rule": summary.get("by_rule", {}),
                "timeline": summary.get("timeline", {}),
            }
        )
        rendered = template.render(
            title=title,
            start_date=start_date,
            end_date=end_date,
            generated_at=generated_at,
            alerts=alerts,
            summary=summary,
            included_sections=included_sections,
            logo_data_uri=_safe_logo_data_uri(logo_path),
            chart_json=chart_json,
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        return output_path

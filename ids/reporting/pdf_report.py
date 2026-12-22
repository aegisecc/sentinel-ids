"""Formatted PDF report generator with embedded ReportLab charts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_ALLOWED_LOGO_SUFFIXES = frozenset({".png", ".jpg", ".jpeg"})


class PDFReportWriter:
    """Generates formatted PDF security reports with charts using ReportLab."""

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
        output_path.parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(str(output_path), pagesize=letter)
        styles = getSampleStyleSheet()
        elements: list[Any] = []

        if logo_path:
            lp = Path(logo_path)
            if lp.is_file() and lp.suffix.lower() in _ALLOWED_LOGO_SUFFIXES:
                elements.append(Image(str(lp), width=1.2 * inch, height=0.6 * inch))
                elements.append(Spacer(1, 8))

        elements.append(Paragraph(title, styles["Title"]))
        elements.append(
            Paragraph(
                f"Period: {start_date} to {end_date} | Generated: {generated_at} | "
                f"Total Alerts: {summary.get('total_alerts', 0)}",
                styles["Normal"],
            )
        )
        elements.append(Spacer(1, 14))

        if "summary" in included_sections:
            elements.append(Paragraph("Alert Summary by Severity", styles["Heading2"]))
            sev_counts = summary.get("by_severity", {})
            severities = ["low", "medium", "high", "critical"]
            values = [int(sev_counts.get(s, 0)) for s in severities]

            drawing = Drawing(420, 170)
            chart = VerticalBarChart()
            chart.x = 40
            chart.y = 25
            chart.height = 120
            chart.width = 340
            chart.data = [values]
            chart.categoryAxis.categoryNames = [s.upper() for s in severities]
            chart.valueAxis.valueMin = 0
            chart.valueAxis.valueMax = max(values + [1]) + 1
            chart.bars[0].fillColor = colors.HexColor("#2563eb")
            drawing.add(chart)
            elements.append(drawing)
            elements.append(Spacer(1, 10))

            rule_rows = [["Rule", "Count"]] + [
                [str(k)[:60], str(v)] for k, v in (summary.get("by_rule") or {}).items()
            ]
            if len(rule_rows) > 1:
                elements.append(self._styled_table(rule_rows, [380, 90]))
                elements.append(Spacer(1, 12))

        if "timeline" in included_sections:
            elements.append(Paragraph("Timeline of Events", styles["Heading2"]))
            tl_rows = [["Time Bucket (UTC)", "Alerts"]] + [
                [str(k), str(v)] for k, v in (summary.get("timeline") or {}).items()
            ]
            if len(tl_rows) == 1:
                tl_rows.append(["No events", "0"])
            elements.append(self._styled_table(tl_rows, [320, 150]))
            elements.append(Spacer(1, 12))

        if "top_offenders" in included_sections:
            elements.append(Paragraph("Top Offending Source IPs & Targets", styles["Heading2"]))
            ip_rows = [["Source IP", "Alerts"]] + [
                [str(ip), str(cnt)] for ip, cnt in (summary.get("top_source_ips") or [])
            ]
            if len(ip_rows) == 1:
                ip_rows.append(["None", "0"])
            elements.append(self._styled_table(ip_rows, [320, 150]))
            elements.append(Spacer(1, 8))

            target_rows = [["Targeted Endpoint / Destination", "Alerts"]] + [
                [str(ep)[:60], str(cnt)] for ep, cnt in (summary.get("top_targets") or [])
            ]
            if len(target_rows) == 1:
                target_rows.append(["None", "0"])
            elements.append(self._styled_table(target_rows, [320, 150]))
            elements.append(Spacer(1, 12))

        if "mitre_heatmap" in included_sections:
            elements.append(Paragraph("MITRE ATT&CK Coverage Heatmap", styles["Heading2"]))
            mitre_rows = [["Technique ID", "Name", "Tactic", "Hits"]] + [
                [
                    str(m.get("technique_id")),
                    str(m.get("technique_name"))[:32],
                    str(m.get("tactic"))[:22],
                    str(m.get("count")),
                ]
                for m in (summary.get("mitre_heatmap") or [])
            ]
            if len(mitre_rows) == 1:
                mitre_rows.append(["-", "None recorded", "-", "0"])
            elements.append(self._styled_table(mitre_rows, [90, 190, 130, 60]))
            elements.append(Spacer(1, 12))

        if "alerts_table" in included_sections and alerts:
            elements.append(Paragraph("Recent Alerts (Sample)", styles["Heading2"]))
            alert_rows = [["Timestamp", "Severity", "Rule", "Source IP"]] + [
                [
                    str(a.get("timestamp", ""))[:19],
                    str(a.get("severity", "")).upper(),
                    str(a.get("rule_name", ""))[:36],
                    str(a.get("source_ip", "")),
                ]
                for a in alerts[:50]
            ]
            elements.append(self._styled_table(alert_rows, [120, 70, 180, 100]))

        doc.build(elements)
        return output_path

    @staticmethod
    def _styled_table(rows: list[list[str]], col_widths: list[int]) -> Table:
        tbl = Table(rows, colWidths=col_widths)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )
        return tbl

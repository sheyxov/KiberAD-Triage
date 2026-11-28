from __future__ import annotations

import json
import unicodedata
from datetime import datetime
from pathlib import Path

from core.models import Finding, TriageReport

_SEVERITY_COLORS = {
    "CRITICAL": (170, 35, 45),
    "HIGH": (205, 75, 45),
    "MEDIUM": (205, 145, 30),
    "LOW": (55, 135, 85),
}

_GUIDANCE = {
    "kerberoastable": (
        "A service account may be exposed to increased credential risk, particularly if its password "
        "is weak, reused, or unmanaged.",
        "Confirm that the account requires a service principal name. Where practical, use a group "
        "Managed Service Account, maintain a long and unique managed password, and remove unnecessary "
        "privileges.",
    ),
    "as-rep": (
        "The account is configured without Kerberos pre-authentication, reducing an important "
        "authentication safeguard.",
        "Enable Kerberos pre-authentication. If an exception is essential, document its business "
        "justification, restrict the account's privileges, and review it regularly.",
    ),
    "delegation": (
        "Delegation settings can broaden trust between services and should be limited to documented "
        "business requirements.",
        "Remove unnecessary delegation. Restrict trusted principals and target services, document "
        "approved exceptions, and review delegation settings periodically.",
    ),
    "dcsync": (
        "Directory replication permissions are highly sensitive and may provide broader directory "
        "data access than intended.",
        "Remove replication rights from principals that do not require them. Retain only approved "
        "assignments, document their owners, and audit changes to these permissions.",
    ),
    "acl": (
        "Broad permissions on an administrative or protected object can weaken its access-control "
        "boundary.",
        "Remove unnecessary broad rights from the affected object. Reassign only the minimum "
        "permissions required and periodically review the object's access-control entries.",
    ),
}


def resolve_output_path(path: Path | str, extension: str) -> Path:
    """Resolve a file name, adding a timestamped default for directory destinations."""
    if not extension.startswith("."):
        extension = f".{extension}"
    raw_path = str(path).strip()
    if not raw_path:
        raise ValueError("An output path is required.")

    has_trailing_separator = raw_path.endswith(("/", "\\"))
    if raw_path.endswith("\\"):
        raw_path = raw_path.rstrip("/\\").replace("\\", "/")
    candidate = Path(raw_path)
    if has_trailing_separator or candidate.is_dir():
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        candidate = candidate / f"kiberad_report_{timestamp}{extension}"
    elif candidate.suffix.casefold() != extension.casefold():
        candidate = candidate.with_suffix(extension) if candidate.suffix else candidate.with_name(candidate.name + extension)
    return candidate


def _prepare_path(path: Path | str, extension: str) -> Path:
    destination = resolve_output_path(path, extension)
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination


def _guidance(finding: Finding) -> tuple[str, str]:
    return _GUIDANCE.get(
        finding.category,
        (
            "The supplied evidence indicates a configuration that should be validated against "
            "current policy and business requirements.",
            "Confirm that the configuration is required, apply least privilege, document any "
            "approved exception, and schedule a periodic review.",
        ),
    )


def export_json(report: TriageReport, path: Path | str) -> Path:
    destination = _prepare_path(path, ".json")
    destination.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination


def export_markdown(report: TriageReport, path: Path | str) -> Path:
    destination = _prepare_path(path, ".md")
    summary = report.to_dict()["summary"]
    lines = [
        "# KiberAD-Triage — Active Directory Security Assessment Report",
        "",
        f"- Generated: **{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}**",
        f"- Analyzed source: **{report.source_path or 'Not recorded'}**",
        f"- Objects analyzed: **{summary['nodes_analyzed']}**",
        f"- Findings: **{summary['findings']}**",
        "",
        "## Executive Summary",
        "",
        _risk_narrative(summary["nodes_analyzed"], summary["by_severity"]),
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low |",
        "| ---: | ---: | ---: | ---: |",
        f"| {summary['by_severity']['CRITICAL']} | {summary['by_severity']['HIGH']} | "
        f"{summary['by_severity']['MEDIUM']} | {summary['by_severity']['LOW']} |",
        "",
        "## Shortest Privilege Escalation Paths to Tier-0",
        "",
        "Not computed. This report reviews configuration indicators and does not synthesize privilege-escalation chains.",
        "",
        "## Detailed Findings and Remediation",
        "",
    ]
    if not report.findings:
        lines.append("No configured exposure indicators were identified in the supplied exports.")
    for finding in report.findings:
        impact, remediation = _guidance(finding)
        lines.extend([
            f"### [{finding.severity}] {finding.title}",
            "",
            f"- **Category:** {finding.category}",
            f"- **Affected principal/object:** {finding.principal}",
            f"- **Source:** {finding.source or 'Unknown'}",
            f"- **Technical evidence:** {finding.evidence}",
            f"- **Security impact:** {impact}",
            f"- **Recommended remediation:** {remediation}",
            "",
        ])
    lines.extend([
        "---",
        "",
        "Generated by KiberAx Security Toolkit (tools.kiberax.com)",
        "",
    ])
    destination.write_text("\n".join(lines), encoding="utf-8")
    return destination


def _pdf_text(value: object) -> str:
    text = str(value).translate(str.maketrans({
        "\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'",
        "\u201c": '"', "\u201d": '"', "\u2022": "-", "\u00a0": " ",
    }))
    return unicodedata.normalize("NFKD", text).encode("ascii", "replace").decode("ascii")


def _risk_narrative(total: int, by_severity: dict[str, int]) -> str:
    critical_high = by_severity["CRITICAL"] + by_severity["HIGH"]
    findings = sum(by_severity.values())
    if not findings:
        return (
            f"The review analyzed {total} directory objects and identified no configured exposure "
            "indicators in the supplied exports. This result is limited to the data provided and "
            "does not establish that the environment is free of risk."
        )
    if critical_high:
        return (
            f"The review analyzed {total} directory objects and identified {findings} configuration "
            f"finding(s), including {critical_high} rated Critical or High. Validate these findings "
            "against current directory state and prioritize remediation according to business impact."
        )
    return (
        f"The review analyzed {total} directory objects and identified {findings} configuration "
        "finding(s), with none rated Critical or High. Confirm that each setting is intentional, "
        "document approved exceptions, and address findings through routine security maintenance."
    )


def export_pdf(report: TriageReport, path: Path | str) -> Path:
    """Generate an executive-ready PDF report using fpdf2."""
    from fpdf import FPDF

    destination = _prepare_path(path, ".pdf")
    summary = report.to_dict()["summary"]
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    class AssessmentPDF(FPDF):
        def footer(self) -> None:
            self.set_y(-13)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(90, 100, 115)
            self.cell(
                0,
                8,
                _pdf_text(f"Generated by KiberAx Security Toolkit (tools.kiberax.com) | Page {self.page_no()}"),
                align="C",
            )

    pdf = AssessmentPDF()
    pdf.set_title("KiberAD-Triage - Active Directory Security Assessment Report")
    pdf.set_author("KiberAx Security Toolkit")
    pdf.set_margins(16, 16, 16)
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    def write_multiline(text: str, line_height: float) -> None:
        pdf.multi_cell(
            0,
            line_height,
            _pdf_text(text),
            new_x="LMARGIN",
            new_y="NEXT",
        )

    pdf.set_fill_color(14, 35, 58)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 19)
    pdf.multi_cell(0, 12, _pdf_text("KiberAD-Triage - Active Directory Security Assessment Report"),
                   fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(65, 75, 90)
    write_multiline(f"Generated: {generated}", 6)
    write_multiline(f"Analyzed source: {report.source_path or 'Not recorded'}", 6)
    pdf.ln(5)

    def section(title: str) -> None:
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(14, 70, 105)
        write_multiline(title, 8)
        pdf.set_draw_color(45, 160, 190)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(3)

    section("Executive Summary")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(45, 52, 62)
    write_multiline(_risk_narrative(summary["nodes_analyzed"], summary["by_severity"]), 6)
    pdf.ln(3)

    section("KPI Breakdown")
    pdf.set_fill_color(235, 242, 247)
    pdf.set_text_color(25, 45, 60)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(90, 8, "Measure", border=1, fill=True)
    pdf.cell(0, 8, "Count", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")
    kpis = [
        ("Total objects analyzed", summary["nodes_analyzed"]),
        ("Critical findings", summary["by_severity"]["CRITICAL"]),
        ("High findings", summary["by_severity"]["HIGH"]),
        ("Medium findings", summary["by_severity"]["MEDIUM"]),
        ("Low findings", summary["by_severity"]["LOW"]),
    ]
    pdf.set_font("Helvetica", "", 10)
    for label, count in kpis:
        pdf.cell(90, 7, _pdf_text(label), border=1)
        pdf.cell(0, 7, str(count), border=1, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    section("Shortest Privilege Escalation Paths to Tier-0")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(45, 52, 62)
    write_multiline(
        "Not computed. This report reviews configuration indicators and does not synthesize privilege-escalation chains.",
        6,
    )
    pdf.ln(4)

    section("Detailed Findings and Remediation Guidance")
    if not report.findings:
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(45, 52, 62)
        write_multiline("No configured exposure indicators were identified in the supplied exports.", 6)
    for index, finding in enumerate(report.findings, start=1):
        color = _SEVERITY_COLORS.get(finding.severity, (70, 85, 100))
        pdf.set_fill_color(*color)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(
            0,
            8,
            _pdf_text(f"{finding.severity}  |  Finding {index}: {finding.title}"),
            fill=True,
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.ln(2)
        impact, remediation = _guidance(finding)
        fields = (
            ("Category", finding.category),
            ("Affected principal/object", finding.principal),
            ("Technical evidence", finding.evidence),
            ("Security impact", impact),
            ("Recommended remediation", remediation),
        )
        for label, value in fields:
            pdf.set_text_color(30, 55, 72)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(0, 5, _pdf_text(label), new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(50, 58, 68)
            pdf.set_font("Helvetica", "", 9)
            write_multiline(value, 5)
            pdf.ln(1)
        pdf.ln(4)

    pdf.output(str(destination))
    return destination

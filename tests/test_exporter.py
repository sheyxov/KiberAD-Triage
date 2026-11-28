import json
import re

from core.exporter import export_json, export_markdown, export_pdf
from core.models import Finding, TriageReport


def test_json_export_resolves_directory_to_timestamped_file(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()

    saved_path = export_json(TriageReport(source_path="users.json"), str(directory) + "/")

    assert saved_path.parent == directory
    assert re.fullmatch(r"kiberad_report_\d{8}_\d{6}\.json", saved_path.name)
    assert json.loads(saved_path.read_text())["source_path"] == "users.json"


def test_markdown_export_adds_extension_and_includes_remediation(tmp_path):
    report = TriageReport(
        findings=[
            Finding(
                category="delegation",
                severity="HIGH",
                title="Delegation settings require review",
                principal="svc-account",
                evidence="Unconstrained delegation is enabled.",
            )
        ],
        source_path="./exports",
    )

    saved_path = export_markdown(report, tmp_path / "assessment")
    content = saved_path.read_text()

    assert saved_path.name == "assessment.md"
    assert "Analyzed source: **./exports**" in content
    assert "Recommended remediation" in content


def test_pdf_export_generates_a_readable_pdf(tmp_path):
    saved_path = export_pdf(TriageReport(source_path="./exports"), tmp_path / "assessment")

    assert saved_path.name == "assessment.pdf"
    assert saved_path.read_bytes().startswith(b"%PDF-")

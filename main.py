from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from core.analyzer import analyze
from core.exporter import export_json, export_markdown, export_pdf
from core.parser import load_directory
from core.ui import run_interactive, show_banner, show_report

app = typer.Typer(
    name="kiberad",
    help="Offline Active Directory exposure auditing for BloodHound and LDAP exports.",
    no_args_is_help=False,
)
console = Console()


@app.callback(invoke_without_command=True)
def launch(ctx: typer.Context) -> None:
    """Launch the interactive audit when no subcommand is provided."""
    show_banner(console)
    if ctx.invoked_subcommand is None:
        run_interactive(console)


@app.command()
def scan(
    directory: Path = typer.Option(..., "--dir", "-d", exists=True, file_okay=True, readable=True),
    json_output: Optional[str] = typer.Option(None, "--json", help="Write a JSON report."),
    md_output: Optional[str] = typer.Option(None, "--md", help="Write a Markdown report."),
    pdf_output: Optional[str] = typer.Option(None, "--pdf", help="Write an executive PDF report."),
    only: Optional[str] = typer.Option(None, help="Comma-separated categories to include."),
    min_severity: str = typer.Option("LOW", help="Minimum severity: LOW, MEDIUM, HIGH, CRITICAL."),
) -> None:
    """Analyze local JSON exports and print a defensive exposure report."""
    try:
        nodes = load_directory(directory)
        report = analyze(nodes)
        report.source_path = str(directory)
        if only:
            categories = {item.strip().casefold() for item in only.split(",") if item.strip()}
            report.findings = [f for f in report.findings if f.category.casefold() in categories]
        severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        minimum = min_severity.upper()
        if minimum not in severity_order:
            raise ValueError(f"Unknown severity {min_severity!r}; choose LOW, MEDIUM, HIGH, or CRITICAL.")
        report.findings = [
            f for f in report.findings if severity_order[f.severity] >= severity_order[minimum]
        ]
    except (OSError, ValueError) as exc:
        console.print(f"[bold red]Audit failed:[/] {exc}")
        raise typer.Exit(code=1) from exc

    show_report(report, console)
    if json_output:
        saved_path = export_json(report, json_output)
        console.print(f"JSON report saved to [bold]{saved_path}[/]")
    if md_output:
        saved_path = export_markdown(report, md_output)
        console.print(f"Markdown report saved to [bold]{saved_path}[/]")
    if pdf_output:
        saved_path = export_pdf(report, pdf_output)
        console.print(f"PDF report saved to [bold]{saved_path}[/]")


if __name__ == "__main__":
    app()

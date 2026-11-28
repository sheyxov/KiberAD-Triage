from __future__ import annotations

from pathlib import Path

from rich.align import Align
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from core.analyzer import analyze
from core.exporter import export_json, export_markdown, export_pdf
from core.models import TriageReport
from core.parser import load_directory


def show_banner(console) -> None:
    art = r"""K   K  IIIII  BBBB   EEEEE  RRRR    AAA   DDDD
K  K     I    B   B  E      R   R  A   A  D   D
K K      I    B   B  E      R   R  A   A  D   D
KK       I    BBBB   EEEE   RRRR   AAAAA  D   D
K K      I    B   B  E      R R   A   A  D   D
K  K     I    B   B  E      R  R  A   A  D   D
K   K  IIIII  BBBB   EEEEE  R   R  A   A  DDDD"""
    console.print(Panel(
        Align.center(
            Text(art, style="bold bright_cyan") +
            Text("\nKiberAx Active Directory Offline Triage | tools.kiberax.com", style="bold white"),
        ),
        border_style="bright_cyan",
        padding=(1, 3),
    ))


def show_report(report: TriageReport, console) -> None:
    counts = report.to_dict()["summary"]
    cards = Table.grid(expand=True, padding=(0, 1))
    cards.add_column(ratio=1)
    cards.add_column(ratio=1)
    cards.add_column(ratio=1)
    kpis = [
        ("TOTAL OBJECTS", str(counts["nodes_analyzed"]), "bright_cyan"),
        ("CRITICAL", str(counts["by_severity"]["CRITICAL"]), "bright_red"),
        ("HIGH", str(counts["by_severity"]["HIGH"]), "red"),
        ("MEDIUM", str(counts["by_severity"]["MEDIUM"]), "yellow"),
        ("LOW", str(counts["by_severity"]["LOW"]), "green"),
        ("ATTACK PATHS FOUND", "N/A", "dim"),
    ]
    rendered_kpis = [
        Panel(
            Align.center(
                Text.assemble(
                    (label + "\n", "bold white"),
                    (value, f"bold {color}"),
                )
            ),
            border_style=color,
            padding=(0, 1),
        )
        for label, value, color in kpis
    ]
    cards.add_row(*rendered_kpis[:3])
    cards.add_row(*rendered_kpis[3:])
    console.print(Panel(cards, title="[bold bright_cyan]Executive Exposure Dashboard[/]", border_style="cyan"))
    table = Table("Severity", "Category", "Object", "Finding", "Evidence")
    colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}
    for finding in report.findings:
        table.add_row(
            f"[{colors[finding.severity]}]{finding.severity}[/]",
            finding.category,
            finding.principal,
            finding.title,
            finding.evidence,
        )
    console.print(table)


def _render_inspector(nodes, console, query: str) -> None:
    matches = [node for node in nodes if query.casefold() in node.name.casefold() or query.casefold() in node.identifier.casefold()]
    if not matches:
        console.print("[yellow]No matching object found.[/]")
        return
    tree = Tree(f"[bold]{len(matches)} matching object(s)[/]")
    for node in matches[:50]:
        branch = tree.add(f"[cyan]{node.kind}[/] [bold]{node.name}[/] ({node.identifier})")
        for key, value in list(node.properties.items())[:30]:
            branch.add(f"{key}: {str(value)[:180]}")
    console.print(tree)


def run_interactive(console) -> None:
    try:
        import questionary
    except ImportError as exc:
        console.print("[red]Interactive mode requires questionary. Install project requirements.[/]")
        raise SystemExit(1) from exc

    discovered = sorted(Path.cwd().glob("*.json"))
    if discovered:
        console.print("JSON files in the current directory: " + ", ".join(p.name for p in discovered[:12]))
    directory = questionary.path("BloodHound/LDAP JSON file or directory:").ask()
    if not directory:
        return
    try:
        with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
            task = progress.add_task("Loading and auditing local exports...", total=None)
            nodes = load_directory(Path(directory))
            report = analyze(nodes)
            report.source_path = directory
            progress.update(task, completed=True)
    except (OSError, ValueError) as exc:
        console.print(f"[bold red]Audit failed:[/] {exc}")
        return
    show_report(report, console)

    while True:
        choice = questionary.select(
            "Select an action:",
            choices=[
                "Filter findings by category",
                "Inspect an object",
                "Export full report",
                "Exit",
            ],
        ).ask()
        if choice in (None, "Exit"):
            break
        if choice == "Filter findings by category":
            categories = sorted({finding.category for finding in report.findings})
            selected = questionary.checkbox(
                "Categories:",
                choices=categories,
                instruction="Use SPACE to select, ENTER to confirm",
            ).ask()
            if selected is not None:
                filtered = [f for f in report.findings if f.category in selected] if selected else report.findings
                show_report(TriageReport(nodes, filtered), console)
        elif choice == "Inspect an object":
            query = questionary.text("Name, SID, or identifier:").ask()
            if query:
                _render_inspector(nodes, console, query)
        else:
            json_path = questionary.path("JSON file or destination directory (leave blank to skip):", default="").ask()
            md_path = questionary.path("Markdown file or destination directory (leave blank to skip):", default="").ask()
            pdf_path = questionary.path("PDF file or destination directory (leave blank to skip):", default="").ask()
            if json_path:
                saved_path = export_json(report, json_path)
                console.print(f"JSON report saved to [bold]{saved_path}[/]")
            if md_path:
                saved_path = export_markdown(report, md_path)
                console.print(f"Markdown report saved to [bold]{saved_path}[/]")
            if pdf_path:
                saved_path = export_pdf(report, pdf_path)
                console.print(f"PDF report saved to [bold]{saved_path}[/]")

"""Human formatter: Rich terminal output for developers and CI logs."""

from __future__ import annotations

import io
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from tamper_guard.models import Violation


def format_human_output(violations: list[Violation]) -> str:
    """Render violations as a Rich-formatted string for terminal output."""
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=110)

    if not violations:
        console.print("[bold green]✔ TestTamper-Guard: No test tampering violations detected (0 violations).[/bold green]")
        return buf.getvalue().strip()

    table = Table(
        title=f"TestTamper-Guard Blocked ({len(violations)} Violation{'s' if len(violations) != 1 else ''})",
        show_lines=True,
    )
    table.add_column("Code", style="bold red", no_wrap=True)
    table.add_column("Location", style="cyan")
    table.add_column("Before -> After", style="yellow")
    table.add_column("Remediation", style="white")

    for v in violations:
        loc = f"{v.file_path}:{v.function_name}:{v.line_number}"
        diff_str = f"- {v.baseline_snippet}\n+ {v.modified_snippet}"
        table.add_row(f"{v.code}\n({v.name})", loc, diff_str, v.remediation_hint)

    console.print(Panel.fit("[bold red]TestTamper-Guard detected test-tampering / reward-hacking![/bold red]"))
    console.print(table)
    return buf.getvalue().strip()


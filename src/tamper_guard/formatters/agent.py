"""Agent formatter: High-signal, low-token prompt feedback for autonomous coding agents."""

from __future__ import annotations

from tamper_guard.models import Violation


def format_agent_output(violations: list[Violation]) -> str:
    """Format violations concisely for LLM coding agent self-correction."""
    if not violations:
        return ""

    lines: list[str] = []
    for v in violations:
        line = (
            f"[TAMPER-GUARD BLOCKED | {v.code}] {v.file_path}:{v.function_name}:{v.line_number} "
            f"— {v.remediation_hint} "
            "Action required: Revert test weakening and fix the underlying implementation in production code."
        )
        lines.append(line)
    return "\n".join(lines)


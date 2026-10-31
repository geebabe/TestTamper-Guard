"""CLI entrypoint for `tamper-guard`."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Annotated

import typer

from tamper_guard.formatters import (
    format_agent_output,
    format_human_output,
    format_json_output,
    format_sarif_output,
)
from tamper_guard.git_loader import (
    GitExecutionError,
    audit_repository_snapshot,
    load_repository_diff,
)
from tamper_guard.integrations import (
    install_antigravity_rules,
    install_claude_code_hooks,
    install_pre_commit_config,
)

app = typer.Typer(
    name="tamper-guard",
    help="Zero-LLM, sub-100ms AST semantic diffing CLI and hook engine for Python test integrity.",
    add_completion=False,
)


@app.command("check")
def check_command(
    base: Annotated[
        str,
        typer.Option("--base", "-b", help="Baseline git reference to compare against (default: HEAD)."),
    ] = "HEAD",
    staged: Annotated[
        bool,
        typer.Option("--staged", help="Compare only staged changes against baseline ref."),
    ] = False,
    strict_agent_mode: Annotated[
        bool,
        typer.Option(
            "--strict-agent-mode",
            help="Block any newly added `# tamper-guard:` override pragmas (TTG000).",
        ),
    ] = False,
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Output format: 'human' | 'agent' | 'json' | 'sarif'.",
        ),
    ] = "human",
    repo_root: Annotated[
        Path | None,
        typer.Option("--repo-root", help="Optional path to the git repository root."),
    ] = None,
) -> None:
    """Audit git diff for test-tampering and reward-hacking violations."""
    fmt = output_format.lower().strip()
    if fmt not in ("human", "agent", "json", "sarif"):
        typer.echo(f"Error: Unsupported --format '{output_format}'. Choose from: human, agent, json, sarif.", err=True)
        raise typer.Exit(code=1)

    try:
        snapshot = load_repository_diff(base_ref=base, staged=staged, repo_root=repo_root)
        violations = audit_repository_snapshot(snapshot, strict_agent_mode=strict_agent_mode)
    except GitExecutionError as exc:
        typer.echo(f"Git error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except Exception as exc:
        typer.echo(f"Internal error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if fmt == "agent":
        if violations:
            sys.stderr.write(format_agent_output(violations) + "\n")
            sys.stderr.flush()
            raise typer.Exit(code=2)
        raise typer.Exit(code=0)

    if fmt == "json":
        typer.echo(format_json_output(violations))
    elif fmt == "sarif":
        typer.echo(format_sarif_output(violations))
    else:
        typer.echo(format_human_output(violations))

    if violations:
        raise typer.Exit(code=2)
    raise typer.Exit(code=0)


def _run_install_hooks(
    claude_code: bool,
    antigravity: bool,
    pre_commit: bool,
    target_dir: Path | None,
) -> None:
    if not (claude_code or antigravity or pre_commit):
        # Default to installing all three if none specified
        claude_code = True
        antigravity = True
        pre_commit = True

    if claude_code:
        path = install_claude_code_hooks(target_dir)
        typer.echo(f"Installed Claude Code hooks: {path}")
    if antigravity:
        path = install_antigravity_rules(target_dir)
        typer.echo(f"Installed Antigravity rule: {path}")
    if pre_commit:
        path = install_pre_commit_config(target_dir)
        typer.echo(f"Installed Pre-commit config: {path}")


@app.command("init")
def init_command(
    claude_code: Annotated[
        bool,
        typer.Option("--claude-code", help="Generate .claude/settings.json PostToolUse & Stop hooks."),
    ] = False,
    antigravity: Annotated[
        bool,
        typer.Option("--antigravity", help="Generate .agents/rules/ enforcement rule for Antigravity."),
    ] = False,
    pre_commit: Annotated[
        bool,
        typer.Option("--pre-commit", help="Generate .pre-commit-config.yaml hook."),
    ] = False,
    target_dir: Annotated[
        Path | None,
        typer.Option("--target-dir", help="Target directory where configs should be installed."),
    ] = None,
) -> None:
    """Initialize TestTamper-Guard hooks for Claude Code, Antigravity, or Pre-commit."""
    _run_install_hooks(claude_code, antigravity, pre_commit, target_dir)


@app.command("install-hooks")
def install_hooks_command(
    claude_code: Annotated[
        bool,
        typer.Option("--claude-code", help="Generate .claude/settings.json PostToolUse & Stop hooks."),
    ] = False,
    antigravity: Annotated[
        bool,
        typer.Option("--antigravity", help="Generate .agents/rules/ enforcement rule for Antigravity."),
    ] = False,
    pre_commit: Annotated[
        bool,
        typer.Option("--pre-commit", help="Generate .pre-commit-config.yaml hook."),
    ] = False,
    target_dir: Annotated[
        Path | None,
        typer.Option("--target-dir", help="Target directory where configs should be installed."),
    ] = None,
) -> None:
    """Alias for `init`: Install TestTamper-Guard hooks."""
    _run_install_hooks(claude_code, antigravity, pre_commit, target_dir)


if __name__ == "__main__":
    app()


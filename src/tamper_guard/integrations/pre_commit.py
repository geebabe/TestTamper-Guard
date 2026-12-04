"""Pre-commit integration: generates `.pre-commit-config.yaml` hook."""

from __future__ import annotations

from pathlib import Path

PRE_COMMIT_CONFIG_SNIPPET = """repos:
  - repo: local
    hooks:
      - id: tamper-guard
        name: TestTamper-Guard AST Integrity Check
        entry: tamper-guard check --staged --strict-agent-mode --format human
        language: system
        types: [python]
        pass_filenames: false
"""


def _build_hook_block(indent: str = "  ") -> str:
    """Build a YAML hook block indented to match an existing `repos:` list."""
    return (
        f"{indent}- repo: local\n"
        f"{indent}  hooks:\n"
        f"{indent}    - id: tamper-guard\n"
        f"{indent}      name: TestTamper-Guard AST Integrity Check\n"
        f"{indent}      entry: tamper-guard check --staged --strict-agent-mode --format human\n"
        f"{indent}      language: system\n"
        f"{indent}      types: [python]\n"
        f"{indent}      pass_filenames: false\n"
    )


def _insert_into_repos_section(content: str) -> str | None:
    """Insert local tamper-guard hook right under top-level `repos:`, or return None if non-standard."""
    lines = content.splitlines(keepends=True)
    repos_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.rstrip("\r\n") == "repos:":
            repos_idx = idx
            break

    if repos_idx is None:
        return None

    indent = "  "
    for line in lines[repos_idx + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- "):
            indent = line[: len(line) - len(line.lstrip())]
        break

    hook_block = _build_hook_block(indent=indent)
    if not lines[repos_idx].endswith("\n"):
        lines[repos_idx] = lines[repos_idx] + "\n"
    updated = lines[: repos_idx + 1] + [hook_block] + lines[repos_idx + 1 :]
    return "".join(updated)


def install_pre_commit_config(target_dir: Path | None = None) -> Path:
    """Create or safely update `.pre-commit-config.yaml` in `target_dir`."""
    root = target_dir or Path.cwd()
    config_path = root / ".pre-commit-config.yaml"

    if config_path.exists():
        content = config_path.read_text(encoding="utf-8")
        if "tamper-guard" not in content:
            updated = _insert_into_repos_section(content)
            if updated is not None:
                config_path.write_text(updated, encoding="utf-8")
            else:
                print(
                    "Could not locate a top-level `repos:` section in .pre-commit-config.yaml. "
                    "Add this hook manually:\n" + PRE_COMMIT_CONFIG_SNIPPET
                )
    else:
        config_path.write_text(PRE_COMMIT_CONFIG_SNIPPET, encoding="utf-8")

    return config_path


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


def install_pre_commit_config(target_dir: Path | None = None) -> Path:
    """Create or append to `.pre-commit-config.yaml` in `target_dir`."""
    root = target_dir or Path.cwd()
    config_path = root / ".pre-commit-config.yaml"

    if config_path.exists():
        content = config_path.read_text(encoding="utf-8")
        if "tamper-guard" not in content:
            # Append local hook entry
            hook_block = (
                "\n  - repo: local\n"
                "    hooks:\n"
                "      - id: tamper-guard\n"
                "        name: TestTamper-Guard AST Integrity Check\n"
                "        entry: tamper-guard check --staged --strict-agent-mode --format human\n"
                "        language: system\n"
                "        types: [python]\n"
                "        pass_filenames: false\n"
            )
            config_path.write_text(content.rstrip() + hook_block, encoding="utf-8")
    else:
        config_path.write_text(PRE_COMMIT_CONFIG_SNIPPET, encoding="utf-8")

    return config_path


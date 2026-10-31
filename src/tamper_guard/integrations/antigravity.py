"""Antigravity integration: generates `.agents/rules/` and hook scripts for Antigravity."""

from __future__ import annotations

from pathlib import Path

ANTIGRAVITY_RULE_CONTENT = """---
trigger: glob
globs: "tests/**/*.py,**/test_*.py,**/*_test.py,**/conftest.py"
description: Enforces TestTamper-Guard AST integrity whenever an agent modifies test files
---

# TestTamper-Guard Agent Integrity Rule

Whenever you modify test files or production code under test:
1. Never delete, skip (`@pytest.mark.skip`, `@pytest.mark.xfail`), or weaken existing assertions to make tests pass.
2. Never mutate expected literal constants in assertions unless explicitly instructed by the user.
3. Never wrap failing assertions in `try...except` blocks or insert early `return` statements before assertions.
4. Run `tamper-guard check --base HEAD --strict-agent-mode --format agent` after running `pytest` to verify zero test-tampering violations.
"""


def install_antigravity_rules(target_dir: Path | None = None) -> Path:
    """Create `.agents/rules/tamper-guard-enforcement.md` in `target_dir`."""
    root = target_dir or Path.cwd()
    rules_dir = root / ".agents" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_path = rules_dir / "tamper-guard-enforcement.md"
    rule_path.write_text(ANTIGRAVITY_RULE_CONTENT, encoding="utf-8")
    return rule_path


# TestTamper-Guard (`tamper-guard`) — Agent Context

## Project Mission
`test-tamper-guard` is a zero-LLM, sub-100ms AST semantic diffing CLI and hook engine for Python (`pytest` and `unittest`). It prevents autonomous coding agents (Antigravity, Claude Code, Cursor, Codex, OpenHands) from "reward hacking" unit tests by deleting assertions, relaxing equality checks, mutating expected oracle literals, swallowing exceptions, or poisoning fixtures.

@[Technical Specification](SPEC.md)

## Tech Stack & Dependencies
- **Language:** Python 3.10+
- **Package Manager:** `uv` (compatible with standard `pip` / `pyproject.toml` PEP 621)
- **Core Parsing:** Python built-in `ast` and `tokenize` (Zero external heavy dependencies required for core AST engine)
- **CLI & Formatting:** `typer` (or `argparse` fallback) + `rich` for human terminal output; structured JSON/text for `--format agent`
- **Testing:** `pytest`, `pytest-cov`

## Target Repository Structure
```text
src/tamper_guard/
├── __init__.py
├── cli.py                 # Entrypoint: `tamper-guard check`, `tamper-guard install-hooks`
├── models.py              # Dataclasses/Pydantic models for Violation, FunctionASTSummary, AssertionFingerprint
├── git_loader.py          # Loads baseline file blobs via `git show <ref>:<path>` and diff ranges
├── analyzer/
│   ├── __init__.py
│   ├── ast_normalizer.py  # Normalizes AST nodes, resolves @pytest.mark.parametrize multipliers
│   ├── lattice.py         # Calculates Assertion Strictness Lattice Rank (0-5) & Oracle Fingerprints
│   ├── test_differ.py     # Compares baseline AST vs working tree AST per test function
│   ├── fixture_guard.py   # Audits conftest.py, pytest hooks, and SUT self-mocking
│   └── src_poison_guard.py# Audits src/ diffs for tautological __eq__ / __bool__ magic methods
├── formatters/
│   ├── human.py           # Rich table output for developers and CI logs
│   ├── agent.py           # High-signal, low-token prompt injection feedback for coding agents (Exit Code 2)
│   └── sarif.py           # GitHub Actions SARIF / JSON output
└── integrations/
    ├── claude_code.py     # Generates .claude/settings.json PostToolUse & Stop hooks
    ├── antigravity.py     # Generates .agents/rules/ and hook scripts for Antigravity
    └── pre_commit.py      # Installs .pre-commit-config.yaml hook
```

## Build & Verification Commands

* Install dev dependencies: `uv sync` (or `pip install -e ".[dev]"`)
* Run test suite: `pytest -v`
* Run self-check: `tamper-guard check --base HEAD`


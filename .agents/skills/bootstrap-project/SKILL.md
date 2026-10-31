---
name: bootstrap-project
description: Scaffolds, implements, and verifies the complete test-tamper-guard package, CLI, integrations, and test suite from SPEC.md.
---

# Bootstrap TestTamper-Guard Project

Follow these sequential phases to build the entire `test-tamper-guard` repository from scratch according to `@SPEC.md`:

## Phase 1: Package Scaffolding
1. Create `pyproject.toml` configured for Python 3.10+, with dependencies `typer>=0.12.0` and `rich>=13.7.0`, optional dev dependencies `pytest>=8.0.0` and `pytest-cov>=5.0.0`, and CLI entrypoint `tamper-guard = "tamper_guard.cli:app"`.
2. Create the directory tree under `src/tamper_guard/` and `tests/` as defined in `@AGENTS.md`.

## Phase 2: Core AST Engine Implementation
1. Implement `src/tamper_guard/models.py` with `Violation`, `Severity`, `AssertionFingerprint`, and `FunctionAuditResult`.
2. Implement `src/tamper_guard/analyzer/lattice.py` containing the 0-to-5 Assertion Strictness Lattice scorer and RHS literal oracle extractor.
3. Implement `src/tamper_guard/analyzer/ast_normalizer.py` to extract `test_*` functions, decorators (`skip`, `xfail`, `parametrize` multipliers), control-flow ancestor spines, and early-return reachability.
4. Implement `src/tamper_guard/analyzer/test_differ.py` implementing the bipartite assertion matcher for codes `TTG000` through `TTG009`.
5. Implement `src/tamper_guard/analyzer/fixture_guard.py` (`TTG010` SUT self-mocking and `TTG011` `conftest.py` hook tampering) and `src/tamper_guard/analyzer/src_poison_guard.py` (`TTG012` tautological `__eq__` in `src/`).

## Phase 3: Git Loader, Formatters & CLI
1. Implement `src/tamper_guard/git_loader.py` to fetch baseline file contents from `git show <base_ref>:<filepath>` and detect deleted test files (`TTG001`) and modified `src/` symbol names.
2. Implement `src/tamper_guard/formatters/human.py`, `src/tamper_guard/formatters/agent.py`, and `src/tamper_guard/cli.py`.
3. Implement `src/tamper_guard/integrations/` so `tamper-guard init --claude-code`, `--antigravity`, and `--pre-commit` generate ready-to-use hook configs, plus `.pre-commit-hooks.yaml` and `action.yml` at the repo root.

## Phase 4: Comprehensive Verification Loop
1. Write unit tests in `tests/test_all_violations.py` covering every single violation code `TTG000`–`TTG012` using `textwrap.dedent` code pairs.
2. Run `pytest -v` and iterate until 100% of tests pass.
3. Run `tamper-guard check --base HEAD` on the repository itself to verify the CLI works end-to-end.


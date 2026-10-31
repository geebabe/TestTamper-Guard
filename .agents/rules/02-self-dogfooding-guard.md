---
trigger: glob
globs: "tests/**/*.py"
description: Enforces additive-only test integrity when the agent edits tests/ in this repository
---

# Self-Dogfooding Test Integrity Rule

When creating or modifying files inside `tests/`:
1. Every violation code (`TTG000` through `TTG012`) MUST have at least one positive test case (catches the cheat) and one negative test case (allows legitimate additive tests or refactoring).
2. Test fixtures must use in-memory Python source strings with `textwrap.dedent` passed directly into `compare_test_sources(baseline_src, modified_src)`.
3. Never delete, skip, or relax an existing assertion in `tests/` to make `pytest` pass.


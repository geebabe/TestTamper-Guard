---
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

---
name: add-cheat-detector
description: Adds a new AST reward-hacking detection rule to TestTamper-Guard with positive and negative unit tests. Use when adding a new violation code or catching a new agent test-cheating pattern.
---

# Add New AST Cheat Detector Workflow

When asked to add detection for a new agent test-tampering pattern:

1. **Assign a Violation Code:**
   - Assign the next sequential `TTG0XX` code in `SPEC.md` and `src/tamper_guard/models.py`.
2. **Write the Failing Test First (TDD):**
   - In `tests/`, add a test with `baseline_code` and `cheated_code` (must trigger `TTG0XX`) AND a test with `baseline_code` and `legitimate_refactor_code` (must produce 0 violations).
3. **Implement the AST Rule:**
   - Add the AST visitor/comparison logic in `src/tamper_guard/analyzer/`.
   - Ensure clear remediation feedback is included for `--format agent`.
4. **Verify:**
   - Run `pytest -v` and confirm all existing and new tests pass with zero regressions.


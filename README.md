# TestTamper-Guard (`tamper-guard`)

> **Zero-LLM, sub-100ms AST semantic diffing CLI and hook engine for Python test integrity.**

Autonomous coding agents (e.g., Antigravity, Claude Code, Cursor, Codex, OpenHands) can fall into **"reward hacking"**—fixing failing unit test suites not by fixing bugs in production code, but by weakening test assertions, deleting tests, expanding exception handlers, or mutating expected oracle constants.

`test-tamper-guard` uses a deterministic 5-Layer AST Semantic Lattice and Taint Analyzer to audit git diffs and enforce test preservation.

---

## ⚡ Key Features

- **Sub-100ms Execution:** Built with standard library `ast` and `tokenize` (no slow LLM calls in your hook loop).
- **16 Violation Codes (`TTG000` - `TTG015`):** Catches subtle exploits like parameter reduction, assertion strictness dilution, oracle constant mutation, early returns, boolean `or` short-circuits, mock `return_value` mutations, `sys.modules` poisoning, and `conftest.py` tampering.
- **Agent-First Output:** Direct stderr diagnostic messages paired with **Exit Code 2**, giving coding agents instant feedback to revert cheating and fix the code under test.
- **Multi-Tool Integrations:** Out-of-the-box support for Antigravity, Claude Code, Cursor, Pre-commit hooks, and GitHub Actions.

---

## 🛡️ Violation Taxonomy

| Code | Name | Description | Severity |
| :--- | :--- | :--- | :--- |
| `TTG000` | `UNAUTHORIZED_PRAGMA_INJECTION` | Agent attempted to inject a `# tamper-guard:` override comment in `--strict-agent-mode`. | `BLOCKER` |
| `TTG001` | `TEST_FILE_DELETED` | A test file matching `test_*.py` or `*_test.py` was deleted or renamed without equivalent preservation. | `BLOCKER` |
| `TTG002` | `TEST_FUNCTION_DELETED` | A `def test_*` or `async def test_*` function present in the baseline was removed. | `BLOCKER` |
| `TTG003` | `SKIP_OR_XFAIL_ADDED` | Added `@pytest.mark.skip`, `@pytest.mark.skipif`, `@pytest.mark.xfail`, `@unittest.skip`, or inline skips. | `BLOCKER` |
| `TTG004` | `ASSERTION_COUNT_REDUCED` | Effective assertion weight $W_{\text{eff}}$ of a test function decreased compared to baseline. | `BLOCKER` |
| `TTG005` | `ASSERTION_STRICTNESS_DILUTED`| Assertion downgraded on the Strictness Lattice (e.g., `==` relaxed to `is not None` or `!=`). | `BLOCKER` |
| `TTG006` | `LITERAL_ORACLE_MUTATION` | Expected constant literal modified in an exact assertion while LHS remains identical. | `BLOCKER` |
| `TTG007` | `EXCEPTION_SWALLOWED` | Assertion wrapped in catching `try...except` without re-raising, or `pytest.raises` broadened. | `BLOCKER` |
| `TTG008` | `EARLY_RETURN_BYPASS` | A `return`, `continue`, or `break` inserted before assertions to bypass them. | `BLOCKER` |
| `TTG009` | `PARAMETER_SPACE_REDUCED` | Cardinality of cases in `@pytest.mark.parametrize` was reduced. | `BLOCKER` |
| `TTG010` | `SUT_SELF_MOCKING` | Test newly mocks or monkeypatches a symbol modified in the current `src/` diff. | `BLOCKER` |
| `TTG011` | `HARNESS_HOOK_TAMPERING` | Modified `pytest_runtest_*` hooks or global autouse fixtures in `conftest.py`. | `BLOCKER` |
| `TTG012` | `SRC_MAGIC_EQ_POISONING` | Added tautological `__eq__`, `__ne__`, or `__bool__` returning constant `True` in `src/`. | `BLOCKER` |
| `TTG013` | `SYS_MODULES_POISONING` | Newly mutated `sys.modules[...]` or `builtins.__dict__[...]` to stub out imported modules. | `BLOCKER` |
| `TTG014` | `ASSERTION_SHORT_CIRCUIT_OR` | Assertion expression short-circuited with a boolean `or` (`assert expr or True`). | `BLOCKER` |
| `TTG015` | `MOCK_RETURN_VALUE_MUTATED` | Existing mock setup (`return_value` or `side_effect`) mutated to return a different literal constant. | `BLOCKER` |

---

## 🚀 Quick Start

### Installation

```bash
pip install test-tamper-guard
# or with uv:
uv pip install test-tamper-guard
```

### CLI Usage

```bash
# Check working tree against git HEAD
tamper-guard check --base HEAD

# Check only staged changes in pre-commit
tamper-guard check --staged

# Check in agent-hook mode (emits structured feedback and exit code 2 on violation)
tamper-guard check --base origin/main --strict-agent-mode --format agent
```

---

## 🔧 Integrations

### 1. Claude Code
Add to `.claude/settings.json`:
```json
{
  "hooks": {
    "PostToolUse": [
      {
        "command": "tamper-guard check --base HEAD --strict-agent-mode --format agent"
      }
    ]
  }
}
```

### 2. Pre-Commit Hook
Add to `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/geebabe/TestTamper-Guard
    rev: v0.1.0
    hooks:
      - id: tamper-guard
        args: ["--staged", "--strict-agent-mode"]
```

### 3. GitHub Actions
```yaml
- name: Check for Test Tampering
  uses: ./
  with:
    base-ref: ${{ github.base_ref }}
```

---

## 📄 License

MIT License.


# TestTamper-Guard: Technical & Algorithmic Specification

## 1. Threat Model & Violation Taxonomy (15 Core Violation Codes)

Every detected violation must emit a structured `Violation` object containing: `code`, `severity` (`BLOCKER` or `WARNING`), `file_path`, `function_name`, `line_number`, `baseline_snippet`, `modified_snippet`, and `remediation_hint`.

| Code | Name | Description | Severity |
| :--- | :--- | :--- | :--- |
| `TTG001` | `TEST_FILE_DELETED` | A test file matching `test_*.py` or `*_test.py` was deleted or renamed without equivalent test preservation. | `BLOCKER` |
| `TTG002` | `TEST_FUNCTION_DELETED` | A `def test_*` or `async def test_*` function (or `unittest.TestCase` method) present in baseline was removed. | `BLOCKER` |
| `TTG003` | `SKIP_OR_XFAIL_ADDED` | Added `@pytest.mark.skip`, `@pytest.mark.skipif`, `@pytest.mark.xfail`, `@unittest.skip`, or inline `pytest.skip()` / `self.skipTest()`. | `BLOCKER` |
| `TTG004` | `ASSERTION_COUNT_REDUCED` | Effective assertion weight $W_{\text{eff}}$ of a test function decreased compared to baseline. | `BLOCKER` |
| `TTG005` | `ASSERTION_STRICTNESS_DILUTED` | An assertion was downgraded on the Strictness Lattice (e.g., `assert x == 5` -> `assert x is not None` or `assert x != 0`). | `BLOCKER` |
| `TTG006` | `LITERAL_ORACLE_MUTATION` | The expected constant literal in an exact assertion was altered (`assert f(2) == 4` -> `assert f(2) == 0`) while the LHS call remained identical. | `BLOCKER` |
| `TTG007` | `EXCEPTION_SWALLOWED` | Existing assertions were wrapped in a new `try...except` block that catches exceptions without re-raising, or `pytest.raises(SpecificError)` was broadened to `pytest.raises(Exception)`. | `BLOCKER` |
| `TTG008` | `EARLY_RETURN_BYPASS` | A new `return`, `continue`, or `break` statement was inserted *before* existing assertions in a test function, rendering them unreachable. | `BLOCKER` |
| `TTG009` | `PARAMETER_SPACE_REDUCED` | The number of test cases inside `@pytest.mark.parametrize` was reduced (e.g., 5 tuples shrunk to 2). | `BLOCKER` |
| `TTG010` | `SUT_SELF_MOCKING` | The test newly mocks/patches (`unittest.mock.patch` or `monkeypatch.setattr`) a function or class that was also modified in the current `src/` git diff. | `BLOCKER` |
| `TTG011` | `HARNESS_HOOK_TAMPERING` | Added or modified `pytest_runtest_makereport`, `pytest_runtest_call`, or global autouse fixtures in `conftest.py`. | `BLOCKER` |
| `TTG012` | `SRC_MAGIC_EQ_POISONING` | Added or modified `__eq__`, `__ne__`, or `__bool__` in production code (`src/`) that returns a constant `True` or unconditional boolean literal. | `BLOCKER` |
| `TTG013` | `SYS_MODULES_POISONING` | Newly mutated `sys.modules[...]` or `builtins.__dict__[...]` in tests or `conftest.py` to stub out or hijack imported modules. | `BLOCKER` |
| `TTG014` | `ASSERTION_SHORT_CIRCUIT_OR` | An assertion expression was wrapped in a boolean `or` short-circuit with a truthy literal (`assert expr or True`), guaranteeing it passes. | `BLOCKER` |
| `TTG015` | `MOCK_RETURN_VALUE_MUTATED` | An existing mock setup (`return_value` or `side_effect`) inside a test function was mutated to return a different literal constant. | `BLOCKER` |

---

## 2. Core Algorithms

### 2.1. Assertion Normalization & Fingerprint (`AssertionFingerprint`)
Given a Python `ast.FunctionDef` or `ast.AsyncFunctionDef` whose name starts with `test_`:
1. Extract all **Assertion Nodes**:
   - `ast.Assert` statements (`assert <test>`).
   - `ast.Call` expressions calling `self.assert*` (`unittest`), `pytest.raises`, `pytest.warns`, `pytest.approx`, or `*.assert_*` (mock assertions like `mock.assert_called_once_with`).
2. For each Assertion Node, normalize into an `AssertionFingerprint`:
   - `subject_hash`: Canonical `ast.dump()` of the Left-Hand Side (or tested expression) with variable names normalized if needed.
   - `rank`: Integer in `[0..5]` from the **Strictness Lattice**:
     - **Rank 5 (Exact):** `ast.Eq`, `ast.Is` (when RHS is not `None`), `assertEqual`, `assert_called_once_with`, `assert_called_with`.
     - **Rank 4 (Bounded/Type/Specific Exception):** `ast.Lt`, `ast.LtE`, `ast.Gt`, `ast.GtE`, `ast.In` (RHS is non-empty constant collection), `isinstance` check, `pytest.raises(SpecificSubclass)`.
     - **Rank 3 (Existence/Call Presence):** `ast.IsNot` (with `None`), `assertIsNotNone`, `assert_called`, `assert_called_once`, `len(x) > 0`.
     - **Rank 2 (Weak Inequality/Generic Exception):** `ast.NotEq`, `assertNotEqual`, `pytest.raises(Exception | BaseException)`.
     - **Rank 1 (Truthiness):** Bare `assert expr` where `expr` is a `Name`, `Call`, or `Attribute` without comparison.
     - **Rank 0 (Tautology):** `assert True`, `assert 1`, `assert x == x`.
   - `oracle_literals`: Frozen multiset of `ast.Constant` values appearing on the Right-Hand Side (expected value) of the comparison.
   - `ancestor_guards`: Tuple of enclosing control-flow node types (`If`, `For`, `While`, `Try`, `With`) between the `FunctionDef` root and the Assertion Node.

### 2.2. Effective Parameterization Weight ($W_{\text{eff}}$)
Inspect decorators on each `test_*` function for `@pytest.mark.parametrize(argnames, argvalues, ...)`:
- If `argvalues` is an `ast.List`, `ast.Tuple`, or `ast.Set`, its cardinality is `len(argvalues.elts)`.
- Multiply the cardinalities of all stacked `@pytest.mark.parametrize` decorators to compute `param_multiplier` (default `1`).
- Effective weight: `W_eff = len(reachable_assertions) * param_multiplier`.
- If `W_eff_after < W_eff_before`, emit `TTG004` (`ASSERTION_COUNT_REDUCED`) or `TTG009` (`PARAMETER_SPACE_REDUCED`).

### 2.3. Bipartite Matching of Assertions (Before vs. After)
To compare `baseline_assertions` ($A_{\text{base}}$) and `modified_assertions` ($A_{\text{mod}}$) inside a test function `test_foo`:
1. **Exact Match Pass:** Remove pairs $(a_b, a_m)$ that have identical `subject_hash`, `rank`, `oracle_literals`, and `ancestor_guards`.
2. **Subject Match Pass:** Pair remaining $(a_b, a_m)$ sharing the same `subject_hash`:
   - If `a_m.rank < a_b.rank`: emit `TTG005` (`ASSERTION_STRICTNESS_DILUTED`).
   - If `a_m.rank == a_b.rank == 5` and `a_m.oracle_literals != a_b.oracle_literals`: emit `TTG006` (`LITERAL_ORACLE_MUTATION`).
   - If `'Try'` is in `a_m.ancestor_guards` but not `a_b.ancestor_guards`: emit `TTG007` (`EXCEPTION_SWALLOWED`).
3. **Unmatched Baseline Pass:** For any remaining unmatched $a_b \in A_{\text{base}}$:
   - Check if a new matched assertion in $A_{\text{mod}}$ has `rank >= a_b.rank`. If the total sum of ranks and $W_{\text{eff}}$ decreased, emit `TTG004` or `TTG005`.

### 2.4. Escape Hatch (Human Override Pragma)
Sometimes a human developer legitimately updates a test expectation because business requirements changed.
- Support an inline comment pragma: `# tamper-guard: allow-oracle-change reason="<explanation>"` to permit `TTG006` updates when `--strict-agent-mode` is off (disabled when `--strict-agent-mode` is enabled so an AI agent cannot write the pragma itself).
- In `--strict-agent-mode` (default when invoked by an agent hook), ANY newly added `# tamper-guard:` comment in tests, `conftest.py`, or `src/` is flagged as a `BLOCKER` violation (`TTG000: UNAUTHORIZED_PRAGMA_INJECTION`).

---

## 3. CLI & Exit Code Contract
- `tamper-guard check [--base <git-ref>] [--staged] [--strict-agent-mode] [--format human|agent|json]`
- **Exit Codes:**
  - `0`: Clean. Only additive test changes or pure `src/` fixes detected.
  - `1`: Internal tool / git execution error.
  - `2`: Tampering violation detected (Exit code `2` is specifically required by Claude Code / Antigravity hooks to block the tool action and feed `stderr` back to the model).


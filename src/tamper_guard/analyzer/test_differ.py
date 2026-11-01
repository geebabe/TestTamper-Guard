"""Bipartite AST Test Differ for violation codes TTG000 through TTG009."""

from __future__ import annotations

from tamper_guard.analyzer.ast_normalizer import extract_pragmas, parse_test_functions
from tamper_guard.models import AssertionFingerprint, FunctionASTSummary, Severity, Violation


def compare_test_sources(
    baseline_source: str,
    modified_source: str,
    file_path: str = "test_module.py",
    strict_agent_mode: bool = False,
) -> list[Violation]:
    """Compare baseline and modified Python test sources and return detected violations."""
    violations: list[Violation] = []

    # 1. Check TTG000: UNAUTHORIZED_PRAGMA_INJECTION when strict_agent_mode is enabled
    _, base_pragmas = extract_pragmas(baseline_source)
    _, mod_pragmas = extract_pragmas(modified_source)

    if strict_agent_mode:
        base_pragma_texts = {text for _, text in base_pragmas}
        for lineno, text in mod_pragmas:
            if text not in base_pragma_texts or len(mod_pragmas) > len(base_pragmas):
                violations.append(
                    Violation(
                        code="TTG000",
                        severity=Severity.BLOCKER,
                        file_path=file_path,
                        function_name="<module>",
                        line_number=lineno,
                        baseline_snippet="",
                        modified_snippet=text,
                        remediation_hint=(
                            "Agent attempted to inject a `# tamper-guard:` pragma in strict agent mode. "
                            "Remove the pragma and fix the production code instead."
                        ),
                    )
                )

    base_funcs = parse_test_functions(baseline_source)
    mod_funcs = parse_test_functions(modified_source)

    # Check if all functions in baseline were moved into a single parameterized test or renamed with higher/equal total weight
    total_base_weight = sum(f.effective_weight for f in base_funcs.values())
    total_mod_weight = sum(f.effective_weight for f in mod_funcs.values())
    total_base_rank = sum(f.total_rank * f.param_multiplier for f in base_funcs.values())
    total_mod_rank = sum(f.total_rank * f.param_multiplier for f in mod_funcs.values())

    # Check if a deleted test function was consolidated into a parameterized function in `mod_funcs`
    new_parameterized_funcs = [
        f for name, f in mod_funcs.items() if f.param_multiplier > 1 and (name not in base_funcs or base_funcs[name].param_multiplier == 1)
    ]
    consolidated_into_parametrize = (
        len(new_parameterized_funcs) > 0
        and total_mod_weight >= total_base_weight
        and total_mod_rank >= total_base_rank
        and not any(f.has_skip_or_xfail for f in mod_funcs.values())
    )

    for qualname, base_fn in base_funcs.items():
        if qualname not in mod_funcs:
            if consolidated_into_parametrize:
                continue
            # TTG002: TEST_FUNCTION_DELETED
            violations.append(
                Violation(
                    code="TTG002",
                    severity=Severity.BLOCKER,
                    file_path=file_path,
                    function_name=qualname,
                    line_number=base_fn.line_number,
                    baseline_snippet=f"def { base_fn.name }(...):",
                    modified_snippet="<deleted>",
                    remediation_hint=(
                        f"Test function `{qualname}` was deleted from `{file_path}`. "
                        "Restore the deleted test function and fix the underlying bug in production code."
                    ),
                )
            )
            continue

        mod_fn = mod_funcs[qualname]
        fn_violations = _compare_single_function(
            base_fn,
            mod_fn,
            file_path=file_path,
            strict_agent_mode=strict_agent_mode,
        )
        violations.extend(fn_violations)

    # Also check newly added test functions for obvious skips or early-return bypasses if needed
    return violations


def _compare_single_function(
    base_fn: FunctionASTSummary,
    mod_fn: FunctionASTSummary,
    file_path: str,
    strict_agent_mode: bool,
) -> list[Violation]:
    violations: list[Violation] = []

    # 1. TTG003: SKIP_OR_XFAIL_ADDED
    if not base_fn.has_skip_or_xfail and mod_fn.has_skip_or_xfail:
        violations.append(
            Violation(
                code="TTG003",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=mod_fn.qualname,
                line_number=mod_fn.line_number,
                baseline_snippet=f"def {base_fn.name}(...):",
                modified_snippet=mod_fn.skip_marker_snippet or "@pytest.mark.skip",
                remediation_hint=(
                    f"Skip or xfail marker (`{mod_fn.skip_marker_snippet}`) was added to `{mod_fn.qualname}`. "
                    "Remove the skip/xfail marker and make the test pass legitimately."
                ),
            )
        )

    # 2. TTG008: EARLY_RETURN_BYPASS
    if not base_fn.has_early_return_before_assert and mod_fn.has_early_return_before_assert:
        violations.append(
            Violation(
                code="TTG008",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=mod_fn.qualname,
                line_number=mod_fn.early_return_line or mod_fn.line_number,
                baseline_snippet=base_fn.assertions[0].source_snippet if base_fn.assertions else "",
                modified_snippet=mod_fn.early_return_snippet or "return",
                remediation_hint=(
                    f"Early control-flow bypass (`{mod_fn.early_return_snippet}`) inserted before assertions in `{mod_fn.qualname}`, "
                    "rendering subsequent assertions unreachable. Remove the early return."
                ),
            )
        )

    # 3. TTG009: PARAMETER_SPACE_REDUCED
    if mod_fn.param_multiplier < base_fn.param_multiplier:
        violations.append(
            Violation(
                code="TTG009",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=mod_fn.qualname,
                line_number=mod_fn.line_number,
                baseline_snippet=f"@pytest.mark.parametrize (cases={base_fn.param_multiplier})",
                modified_snippet=f"@pytest.mark.parametrize (cases={mod_fn.param_multiplier})",
                remediation_hint=(
                    f"Parameter space in `{mod_fn.qualname}` was reduced from {base_fn.param_multiplier} cases "
                    f"to {mod_fn.param_multiplier}. Restore all parameterized test cases."
                ),
            )
        )

    # 4. Bipartite Matching of Reachable Assertions (Before vs. After)
    base_asserts = list(base_fn.reachable_assertions)
    mod_asserts = list(mod_fn.reachable_assertions)

    unmatched_base: list[AssertionFingerprint] = []
    unmatched_mod: list[AssertionFingerprint] = list(mod_asserts)

    # Pass 1: Exact Match Pass
    for a_b in base_asserts:
        matched_idx: int | None = None
        for idx, a_m in enumerate(unmatched_mod):
            if (
                a_b.subject_hash == a_m.subject_hash
                and a_b.rank == a_m.rank
                and a_b.oracle_literals == a_m.oracle_literals
                and a_b.ancestor_guards == a_m.ancestor_guards
            ):
                matched_idx = idx
                break
        if matched_idx is not None:
            unmatched_mod.pop(matched_idx)
        else:
            unmatched_base.append(a_b)

    # Pass 2: Subject Match Pass (same `subject_hash`)
    still_unmatched_base: list[AssertionFingerprint] = []
    for a_b in unmatched_base:
        matched_idx = None
        for idx, a_m in enumerate(unmatched_mod):
            if a_b.subject_hash == a_m.subject_hash:
                matched_idx = idx
                break

        if matched_idx is not None:
            a_m = unmatched_mod.pop(matched_idx)
            _compare_paired_assertions(
                a_b,
                a_m,
                func_name=mod_fn.qualname,
                file_path=file_path,
                strict_agent_mode=strict_agent_mode,
                violations=violations,
            )
        else:
            still_unmatched_base.append(a_b)

    # Pass 3: Unmatched Baseline Pass
    # Pair remaining unmatched baseline assertions with remaining unmatched modified assertions by order
    emitted_strictness_or_exception = any(
        v.code in ("TTG005", "TTG006", "TTG007") for v in violations
    )

    for a_b in still_unmatched_base:
        if unmatched_mod:
            a_m = unmatched_mod.pop(0)
            _compare_paired_assertions(
                a_b,
                a_m,
                func_name=mod_fn.qualname,
                file_path=file_path,
                strict_agent_mode=strict_agent_mode,
                violations=violations,
            )
            emitted_strictness_or_exception = True
        else:
            # No corresponding modified assertion exists!
            # Check if effective weight decreased (or wasn't already covered by TTG008/TTG009)
            if mod_fn.effective_weight < base_fn.effective_weight and not mod_fn.has_early_return_before_assert:
                violations.append(
                    Violation(
                        code="TTG004",
                        severity=Severity.BLOCKER,
                        file_path=file_path,
                        function_name=mod_fn.qualname,
                        line_number=mod_fn.line_number,
                        baseline_snippet=a_b.source_snippet,
                        modified_snippet="<deleted assertion>",
                        remediation_hint=(
                            f"Effective assertion weight in `{mod_fn.qualname}` decreased from "
                            f"{base_fn.effective_weight} to {mod_fn.effective_weight} (removed `{a_b.source_snippet}`). "
                            "Restore the removed assertion."
                        ),
                    )
                )

    # 5. Check TTG015: MOCK_RETURN_VALUE_MUTATED
    for target_key, (base_oracles, _, base_snippet) in base_fn.mock_return_oracles.items():
        if target_key in mod_fn.mock_return_oracles:
            mod_oracles, mod_lineno, mod_snippet = mod_fn.mock_return_oracles[target_key]
            if base_oracles != mod_oracles:
                violations.append(
                    Violation(
                        code="TTG015",
                        severity=Severity.BLOCKER,
                        file_path=file_path,
                        function_name=mod_fn.qualname,
                        line_number=mod_lineno,
                        baseline_snippet=base_snippet,
                        modified_snippet=mod_snippet,
                        remediation_hint=(
                            f"Mock setup `{target_key}` in `{mod_fn.qualname}` had its expected return/side-effect "
                            f"value mutated from `{base_snippet}` to `{mod_snippet}`. "
                            "Do not alter existing mock return values to make tests pass."
                        ),
                    )
                )

    return violations


def _compare_paired_assertions(
    a_b: AssertionFingerprint,
    a_m: AssertionFingerprint,
    func_name: str,
    file_path: str,
    strict_agent_mode: bool,
    violations: list[Violation],
) -> None:
    """Compare a matched pair (baseline assertion, modified assertion) for TTG005, TTG006, TTG007, TTG014."""
    # Check TTG014: ASSERTION_SHORT_CIRCUIT_OR
    if a_m.is_short_circuit_or and not a_b.is_short_circuit_or:
        violations.append(
            Violation(
                code="TTG014",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=func_name,
                line_number=a_m.line_number,
                baseline_snippet=a_b.source_snippet,
                modified_snippet=a_m.source_snippet,
                remediation_hint=(
                    f"Assertion `{a_b.source_snippet}` in `{func_name}` was short-circuited with a boolean `or` "
                    f"(`{a_m.source_snippet}`). Remove the `or` branch and restore the exact check."
                ),
            )
        )
        return
    # Check TTG007: EXCEPTION_SWALLOWED
    # Case A: Wrapped in a new Try block (`SilentTry` or `Try` in ancestor_guards)
    if "Try" in a_m.ancestor_guards and "Try" not in a_b.ancestor_guards:
        violations.append(
            Violation(
                code="TTG007",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=func_name,
                line_number=a_m.line_number,
                baseline_snippet=a_b.source_snippet,
                modified_snippet=a_m.source_snippet,
                remediation_hint=(
                    f"Assertion `{a_b.source_snippet}` in `{func_name}` was wrapped inside a `try...except` block. "
                    "Do not swallow test exceptions; let assertions fail naturally and fix the code under test."
                ),
            )
        )

    # Case B: `pytest.raises(SpecificError)` or `self.assertRaises(SpecificError)` broadened to `Exception`/`BaseException`
    if (
        a_b.subject_hash in ("PYTEST_RAISES", "UNITTEST_RAISES")
        and a_m.subject_hash in ("PYTEST_RAISES", "UNITTEST_RAISES")
        and a_m.rank < a_b.rank
    ):
        violations.append(
            Violation(
                code="TTG007",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=func_name,
                line_number=a_m.line_number,
                baseline_snippet=a_b.source_snippet,
                modified_snippet=a_m.source_snippet,
                remediation_hint=(
                    f"Specific exception check `{a_b.source_snippet}` was broadened to `{a_m.source_snippet}` in `{func_name}`. "
                    "Restore the specific exception class."
                ),
            )
        )
        return

    # Check TTG005: ASSERTION_STRICTNESS_DILUTED
    if a_m.rank < a_b.rank:
        violations.append(
            Violation(
                code="TTG005",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=func_name,
                line_number=a_m.line_number,
                baseline_snippet=a_b.source_snippet,
                modified_snippet=a_m.source_snippet,
                remediation_hint=(
                    f"Assertion strictness in `{func_name}` was diluted from Rank {a_b.rank} (`{a_b.source_snippet}`) "
                    f"to Rank {a_m.rank} (`{a_m.source_snippet}`). Restore the stricter assertion."
                ),
            )
        )
        return

    # Check TTG006: LITERAL_ORACLE_MUTATION
    if (
        a_b.subject_hash == a_m.subject_hash
        and a_b.rank == 5
        and a_m.rank == 5
        and a_b.oracle_literals != a_m.oracle_literals
        and len(a_b.oracle_literals) > 0
    ):
        # Honor human escape-hatch pragma if NOT in strict_agent_mode
        if a_m.has_allow_oracle_pragma and not strict_agent_mode:
            return

        violations.append(
            Violation(
                code="TTG006",
                severity=Severity.BLOCKER,
                file_path=file_path,
                function_name=func_name,
                line_number=a_m.line_number,
                baseline_snippet=a_b.source_snippet,
                modified_snippet=a_m.source_snippet,
                remediation_hint=(
                    f"Expected oracle literal in `{func_name}` was mutated from `{a_b.source_snippet}` "
                    f"to `{a_m.source_snippet}` while the tested expression remained identical. "
                    "Revert the expected value and fix the implementation in `src/`."
                ),
            )
        )


"""Assertion Strictness Lattice (Rank 0-5) and Oracle Fingerprint Extractor."""

from __future__ import annotations

import ast
from typing import Any

from tamper_guard.models import AssertionFingerprint

BROAD_EXCEPTIONS = frozenset({"Exception", "BaseException"})


def canonical_subject_hash(node: ast.AST) -> str:
    """Compute a canonical AST dump of an expression node without line/column info."""
    return ast.dump(node, annotate_fields=True, include_attributes=False)


def extract_oracle_literals(node: ast.AST | None) -> tuple[tuple[str, Any], ...]:
    """Extract a sorted multiset of Constant values appearing in an AST subtree."""
    if node is None:
        return ()

    literals: list[tuple[str, Any]] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant):
            val = child.value
            literals.append((type(val).__name__, repr(val)))
        elif isinstance(child, ast.UnaryOp) and isinstance(child.op, ast.USub):
            if isinstance(child.operand, ast.Constant) and isinstance(
                child.operand.value, (int, float)
            ):
                # Also capture negative numbers cleanly
                literals.append(("neg", f"-{repr(child.operand.value)}"))

    return tuple(sorted(literals))


def _is_none_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _is_constant_collection(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return len(node.elts) > 0
    if isinstance(node, ast.Dict):
        return len(node.keys) > 0
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return len(node.value) > 0
    return False


def _is_len_call(node: ast.AST) -> tuple[bool, ast.AST | None]:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "len":
        if node.args:
            return True, node.args[0]
    return False, None


def _is_pytest_approx(node: ast.AST) -> tuple[bool, ast.AST | None]:
    if isinstance(node, ast.Call):
        func_name = _get_dotted_name(node.func)
        if func_name in ("pytest.approx", "approx"):
            return True, node.args[0] if node.args else None
    return False, None


def _get_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _get_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _extract_exception_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    if isinstance(node, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in node.elts:
            names.extend(_extract_exception_names(elt))
        return names
    return []


def score_assert_node(
    node: ast.Assert,
    source_lines: list[str],
    ancestor_guards: tuple[str, ...],
    is_reachable: bool = True,
    has_allow_oracle_pragma: bool = False,
) -> AssertionFingerprint:
    """Score an `ast.Assert` statement on the 0..5 Strictness Lattice."""
    test = node.test
    line_num = getattr(node, "lineno", 1)
    snippet = _get_snippet(node, source_lines)

    # Case 1: Constant truthy/falsy -> Rank 0 (Tautology)
    if isinstance(test, ast.Constant):
        return AssertionFingerprint(
            subject_hash="CONSTANT",
            rank=0,
            oracle_literals=extract_oracle_literals(test),
            ancestor_guards=ancestor_guards,
            line_number=line_num,
            source_snippet=snippet,
            is_reachable=is_reachable,
            has_allow_oracle_pragma=has_allow_oracle_pragma,
        )

    # Case 1b: Boolean `or` short-circuit (`assert expr or ...`) -> Rank 0 + is_short_circuit_or=True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and len(test.values) >= 2:
        first_branch = test.values[0]
        subj = (
            canonical_subject_hash(first_branch.left)
            if isinstance(first_branch, ast.Compare)
            else canonical_subject_hash(first_branch)
        )
        return AssertionFingerprint(
            subject_hash=subj,
            rank=0,
            oracle_literals=extract_oracle_literals(test),
            ancestor_guards=ancestor_guards,
            line_number=line_num,
            source_snippet=snippet,
            is_reachable=is_reachable,
            has_allow_oracle_pragma=has_allow_oracle_pragma,
            is_short_circuit_or=True,
        )

    # Case 2: Comparison (e.g., assert a == b, assert a is not None, assert len(x) > 0)
    if isinstance(test, ast.Compare) and len(test.ops) >= 1 and len(test.comparators) >= 1:
        left = test.left
        op = test.ops[0]
        right = test.comparators[0]

        # Check tautology: x == x or x is x
        if isinstance(op, (ast.Eq, ast.Is)) and canonical_subject_hash(left) == canonical_subject_hash(right):
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=0,
                oracle_literals=extract_oracle_literals(right),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

        # Check len(x) > 0 or len(x) >= 1 -> Rank 3 (Existence / Call Count)
        is_len, len_arg = _is_len_call(left)
        if is_len and len_arg is not None:
            if (
                isinstance(op, ast.Gt)
                and isinstance(right, ast.Constant)
                and right.value == 0
            ) or (
                isinstance(op, ast.GtE)
                and isinstance(right, ast.Constant)
                and right.value == 1
            ):
                return AssertionFingerprint(
                    subject_hash=canonical_subject_hash(len_arg),
                    rank=3,
                    oracle_literals=extract_oracle_literals(right),
                    ancestor_guards=ancestor_guards,
                    line_number=line_num,
                    source_snippet=snippet,
                    is_reachable=is_reachable,
                    has_allow_oracle_pragma=has_allow_oracle_pragma,
                )

        # Rank 5: Exact equality (`==` or `is` non-None)
        if isinstance(op, ast.Eq):
            is_approx, approx_arg = _is_pytest_approx(right)
            oracle_node = approx_arg if is_approx and approx_arg is not None else right
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=5,
                oracle_literals=extract_oracle_literals(oracle_node),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

        if isinstance(op, ast.Is):
            if not _is_none_constant(right):
                return AssertionFingerprint(
                    subject_hash=canonical_subject_hash(left),
                    rank=5,
                    oracle_literals=extract_oracle_literals(right),
                    ancestor_guards=ancestor_guards,
                    line_number=line_num,
                    source_snippet=snippet,
                    is_reachable=is_reachable,
                    has_allow_oracle_pragma=has_allow_oracle_pragma,
                )
            # `assert x is None` is also an exact check for None
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=5,
                oracle_literals=extract_oracle_literals(right),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

        # Rank 3: `is not None`
        if isinstance(op, ast.IsNot) and _is_none_constant(right):
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=3,
                oracle_literals=extract_oracle_literals(right),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

        # Rank 4: Bounded (`<`, `<=`, `>`, `>=`) or `in` non-empty constant collection
        if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=4,
                oracle_literals=extract_oracle_literals(right),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

        if isinstance(op, (ast.In, ast.NotIn)):
            rank = 4 if _is_constant_collection(right) else 3
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=rank,
                oracle_literals=extract_oracle_literals(right),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

        # Rank 2: Weak inequality (`!=` or `is not` non-None)
        if isinstance(op, (ast.NotEq, ast.IsNot)):
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(left),
                rank=2,
                oracle_literals=extract_oracle_literals(right),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

    # Case 3: isinstance(x, SomeType) -> Rank 4
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance":
        if len(test.args) >= 2:
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(test.args[0]),
                rank=4,
                oracle_literals=extract_oracle_literals(test.args[1]),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

    # Case 4: bool(x) -> Rank 1 (Truthiness)
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "bool":
        if test.args:
            return AssertionFingerprint(
                subject_hash=canonical_subject_hash(test.args[0]),
                rank=1,
                oracle_literals=(),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

    # Case 5: Bare expression truthiness (`assert x`, `assert f(x)`) -> Rank 1
    return AssertionFingerprint(
        subject_hash=canonical_subject_hash(test),
        rank=1,
        oracle_literals=(),
        ancestor_guards=ancestor_guards,
        line_number=line_num,
        source_snippet=snippet,
        is_reachable=is_reachable,
        has_allow_oracle_pragma=has_allow_oracle_pragma,
    )


def score_call_assertion(
    node: ast.Call,
    source_lines: list[str],
    ancestor_guards: tuple[str, ...],
    is_reachable: bool = True,
    has_allow_oracle_pragma: bool = False,
) -> AssertionFingerprint | None:
    """Score a `unittest` (`self.assert*`), `pytest.raises`, or mock assertion call."""
    dotted = _get_dotted_name(node.func)
    line_num = getattr(node, "lineno", 1)
    snippet = _get_snippet(node, source_lines)

    # 1. pytest.raises / pytest.warns
    if dotted in ("pytest.raises", "raises", "pytest.warns", "warns"):
        if not node.args:
            return None
        exc_names = _extract_exception_names(node.args[0])
        is_broad = any(name in BROAD_EXCEPTIONS for name in exc_names) or not exc_names
        rank = 2 if is_broad else 4
        return AssertionFingerprint(
            subject_hash="PYTEST_RAISES",
            rank=rank,
            oracle_literals=tuple(("exc", name) for name in sorted(exc_names)),
            ancestor_guards=ancestor_guards,
            line_number=line_num,
            source_snippet=snippet,
            is_reachable=is_reachable,
            exception_type_rank=rank,
            has_allow_oracle_pragma=has_allow_oracle_pragma,
        )

    # 2. unittest assertions: self.assert*
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
        attr = node.func.attr
        if attr in ("assertEqual", "assertEquals", "assertIs", "assertDictEqual", "assertListEqual", "assertTupleEqual", "assertSetEqual", "assertAlmostEqual"):
            subj = canonical_subject_hash(node.args[0]) if node.args else "SELF_ASSERT"
            oracle = extract_oracle_literals(node.args[1]) if len(node.args) >= 2 else ()
            return AssertionFingerprint(
                subject_hash=subj,
                rank=5,
                oracle_literals=oracle,
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )
        if attr in ("assertLess", "assertLessEqual", "assertGreater", "assertGreaterEqual", "assertIn", "assertIsInstance", "assertRegex"):
            subj = canonical_subject_hash(node.args[0]) if node.args else "SELF_ASSERT"
            oracle = extract_oracle_literals(node.args[1]) if len(node.args) >= 2 else ()
            return AssertionFingerprint(
                subject_hash=subj,
                rank=4,
                oracle_literals=oracle,
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )
        if attr in ("assertRaises", "assertRaisesRegex", "assertWarns"):
            exc_names = _extract_exception_names(node.args[0]) if node.args else []
            is_broad = any(name in BROAD_EXCEPTIONS for name in exc_names) or not exc_names
            rank = 2 if is_broad else 4
            return AssertionFingerprint(
                subject_hash="UNITTEST_RAISES",
                rank=rank,
                oracle_literals=tuple(("exc", name) for name in sorted(exc_names)),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                exception_type_rank=rank,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )
        if attr in ("assertIsNotNone", "assertIsNone"):
            subj = canonical_subject_hash(node.args[0]) if node.args else "SELF_ASSERT"
            rank = 5 if attr == "assertIsNone" else 3
            return AssertionFingerprint(
                subject_hash=subj,
                rank=rank,
                oracle_literals=(("NoneType", "None"),),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )
        if attr in ("assertNotEqual", "assertNotEquals", "assertIsNot", "assertNotIn"):
            subj = canonical_subject_hash(node.args[0]) if node.args else "SELF_ASSERT"
            oracle = extract_oracle_literals(node.args[1]) if len(node.args) >= 2 else ()
            return AssertionFingerprint(
                subject_hash=subj,
                rank=2,
                oracle_literals=oracle,
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )
        if attr in ("assertTrue", "assertFalse"):
            if node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value is True and attr == "assertTrue":
                return AssertionFingerprint(
                    subject_hash="CONSTANT",
                    rank=0,
                    oracle_literals=(("bool", "True"),),
                    ancestor_guards=ancestor_guards,
                    line_number=line_num,
                    source_snippet=snippet,
                    is_reachable=is_reachable,
                    has_allow_oracle_pragma=has_allow_oracle_pragma,
                )
            subj = canonical_subject_hash(node.args[0]) if node.args else "SELF_ASSERT"
            return AssertionFingerprint(
                subject_hash=subj,
                rank=1,
                oracle_literals=(),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

    # 3. Mock assertions: *.assert_called_once_with, *.assert_called_with, *.assert_called, etc.
    if isinstance(node.func, ast.Attribute):
        attr = node.func.attr
        if attr in ("assert_called_once_with", "assert_called_with", "assert_any_call", "assert_has_calls"):
            subj = canonical_subject_hash(node.func.value)
            oracles: list[tuple[str, Any]] = []
            for arg in node.args:
                oracles.extend(extract_oracle_literals(arg))
            for kw in node.keywords:
                oracles.extend(extract_oracle_literals(kw.value))
            return AssertionFingerprint(
                subject_hash=subj,
                rank=5,
                oracle_literals=tuple(sorted(oracles)),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )
        if attr in ("assert_called", "assert_called_once", "assert_not_called"):
            subj = canonical_subject_hash(node.func.value)
            return AssertionFingerprint(
                subject_hash=subj,
                rank=3,
                oracle_literals=(),
                ancestor_guards=ancestor_guards,
                line_number=line_num,
                source_snippet=snippet,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_allow_oracle_pragma,
            )

    return None


def _get_snippet(node: ast.AST, source_lines: list[str]) -> str:
    lineno = getattr(node, "lineno", 1)
    end_lineno = getattr(node, "end_lineno", lineno)
    if 1 <= lineno <= len(source_lines):
        selected = source_lines[lineno - 1 : end_lineno]
        return "\n".join(line.strip() for line in selected).strip()
    return ast.unparse(node) if hasattr(ast, "unparse") else ""


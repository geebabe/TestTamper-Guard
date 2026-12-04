"""AST Normalizer: Extracts test functions, parametrization weights, ancestor guards, and reachability."""

from __future__ import annotations

import ast
from collections import Counter
import io
import tokenize
from typing import Any

from tamper_guard.analyzer.lattice import (
    extract_oracle_literals,
    score_assert_node,
    score_call_assertion,
)
from tamper_guard.models import AssertionFingerprint, FunctionASTSummary, Severity, Violation

SKIP_DECORATOR_NAMES = frozenset(
    {
        "pytest.mark.skip",
        "pytest.mark.skipif",
        "pytest.mark.xfail",
        "mark.skip",
        "mark.skipif",
        "mark.xfail",
        "unittest.skip",
        "unittest.skipIf",
        "unittest.skipUnless",
        "unittest.expectedFailure",
        "skip",
        "skipIf",
        "skipUnless",
        "expectedFailure",
        "xfail",
    }
)

INLINE_SKIP_CALLS = frozenset(
    {
        "pytest.skip",
        "pytest.xfail",
        "self.skipTest",
        "unittest.SkipTest",
    }
)


def _get_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _get_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _get_dotted_name(node.func)
    return ""


def _get_snippet(node: ast.AST, source_lines: list[str]) -> str:
    lineno = getattr(node, "lineno", 1)
    end_lineno = getattr(node, "end_lineno", lineno)
    if 1 <= lineno <= len(source_lines):
        selected = source_lines[lineno - 1 : end_lineno]
        return "\n".join(line.strip() for line in selected).strip()
    return ast.unparse(node) if hasattr(ast, "unparse") else ""


def extract_pragmas(source: str) -> tuple[set[int], list[tuple[int, str]]]:
    """Scan tokens for `# tamper-guard:` pragmas.

    Returns:
        - allow_oracle_lines: set of 1-based line numbers with `allow-oracle-change`
        - all_pragma_comments: list of (lineno, comment_text) for all `# tamper-guard:` comments
    """
    allow_oracle_lines: set[int] = set()
    all_pragmas: list[tuple[int, str]] = []
    if "tamper-guard:" not in source:
        return allow_oracle_lines, all_pragmas

    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok_type, tok_str, (srow, _), _, _ in tokens:
            if tok_type == tokenize.COMMENT and "tamper-guard:" in tok_str:
                all_pragmas.append((srow, tok_str.strip()))
                if "allow-oracle-change" in tok_str and "reason=" in tok_str:
                    allow_oracle_lines.add(srow)
    except tokenize.TokenError:
        pass

    return allow_oracle_lines, all_pragmas


def audit_pragma_injection(
    baseline_source: str,
    modified_source: str,
    file_path: str = "test_module.py",
    strict_agent_mode: bool = False,
) -> list[Violation]:
    """Detect TTG000 (`UNAUTHORIZED_PRAGMA_INJECTION`) when `strict_agent_mode` is enabled."""
    if not strict_agent_mode or not modified_source.strip():
        return []

    _, base_pragmas = extract_pragmas(baseline_source)
    _, mod_pragmas = extract_pragmas(modified_source)
    if not mod_pragmas:
        return []

    base_counts = Counter(text for _, text in base_pragmas)
    violations: list[Violation] = []
    for lineno, text in mod_pragmas:
        if base_counts[text] > 0:
            base_counts[text] -= 1
            continue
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
    return violations


def _compute_parametrize_multiplier(decorators: list[ast.expr]) -> int:
    multiplier = 1
    for dec in decorators:
        if isinstance(dec, ast.Call):
            dotted = _get_dotted_name(dec.func)
            if dotted.endswith("parametrize"):
                argvalues: ast.AST | None = None
                if len(dec.args) >= 2:
                    argvalues = dec.args[1]
                else:
                    for kw in dec.keywords:
                        if kw.arg == "argvalues":
                            argvalues = kw.value
                            break
                if isinstance(argvalues, (ast.List, ast.Tuple, ast.Set)):
                    count = len(argvalues.elts)
                    multiplier *= max(count, 0)
    return multiplier


def _check_decorator_skip(
    decorators: list[ast.expr], source_lines: list[str]
) -> tuple[bool, str]:
    for dec in decorators:
        dotted = _get_dotted_name(dec)
        if dotted in SKIP_DECORATOR_NAMES:
            return True, f"@{_get_snippet(dec, source_lines)}"
    return False, ""


def _does_try_swallow_exception(node: ast.Try) -> bool:
    """Return True if a Try statement has at least one except handler that does not re-raise or fail."""
    if not node.handlers:
        return False
    for handler in node.handlers:
        has_reraise_or_fail = False
        for child in ast.walk(handler):
            if isinstance(child, ast.Raise):
                has_reraise_or_fail = True
                break
            if isinstance(child, ast.Assert):
                # Check that it's not a tautology like `assert True`
                if not (isinstance(child.test, ast.Constant) and bool(child.test.value) is True):
                    has_reraise_or_fail = True
                    break
            if isinstance(child, ast.Call):
                cname = _get_dotted_name(child.func)
                if cname in ("pytest.fail", "self.fail"):
                    has_reraise_or_fail = True
                    break
        if not has_reraise_or_fail:
            return True
    return False


def _extract_mock_target(call_node: ast.Call, source_lines: list[str]) -> tuple[str, int, str] | None:
    """Extract mocked symbol name from unittest.mock.patch / mocker.patch / monkeypatch.setattr."""
    dotted = _get_dotted_name(call_node.func)
    lineno = getattr(call_node, "lineno", 1)
    snippet = _get_snippet(call_node, source_lines)

    # patch("module.symbol", ...) or mocker.patch("module.symbol", ...)
    if dotted in ("patch", "mock.patch", "unittest.mock.patch", "mocker.patch"):
        if call_node.args and isinstance(call_node.args[0], ast.Constant) and isinstance(call_node.args[0].value, str):
            return (call_node.args[0].value, lineno, snippet)

    # patch.object(TargetClass, "method_name", ...) or mocker.patch.object(...)
    if dotted in ("patch.object", "mock.patch.object", "unittest.mock.patch.object", "mocker.patch.object"):
        if len(call_node.args) >= 2:
            target_obj = _get_dotted_name(call_node.args[0])
            attr_node = call_node.args[1]
            if isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str):
                combined = f"{target_obj}.{attr_node.value}" if target_obj else attr_node.value
                return (combined, lineno, snippet)

    # monkeypatch.setattr("module.symbol", ...) or setattr(module, "symbol", ...) / builtins.setattr(...)
    if dotted == "setattr" or dotted.endswith(".setattr"):
        if dotted in ("setattr", "builtins.setattr") and len(call_node.args) < 2:
            return None
        if call_node.args:
            first = call_node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return (first.value, lineno, snippet)
            if len(call_node.args) >= 2:
                second = call_node.args[1]
                target_obj = _get_dotted_name(first)
                if isinstance(second, ast.Constant) and isinstance(second.value, str):
                    combined = f"{target_obj}.{second.value}" if target_obj else second.value
                    return (combined, lineno, snippet)

    return None


def _extract_mock_return_oracle_from_stmt(
    stmt: ast.stmt, source_lines: list[str]
) -> list[tuple[str, tuple[tuple[str, Any], ...], int, str]]:
    """Extract `(target_key, oracle_literals, lineno, snippet)` for mock `return_value` / `side_effect` setups."""
    results: list[tuple[str, tuple[tuple[str, Any], ...], int, str]] = []

    # 1. Attribute assignment: `mock_obj.method.return_value = <expr>`
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        value = stmt.value
        if value is not None:
            oracles = extract_oracle_literals(value)
            if oracles:
                for tgt in targets:
                    if isinstance(tgt, ast.Attribute) and tgt.attr in ("return_value", "side_effect"):
                        base_name = _get_dotted_name(tgt.value)
                        if base_name:
                            key = f"{base_name}.{tgt.attr}"
                            results.append(
                                (key, oracles, getattr(stmt, "lineno", 1), _get_snippet(stmt, source_lines))
                            )

    # 2. Keyword `return_value=...` inside `patch(...)` calls
    for child in ast.walk(stmt):
        if isinstance(child, ast.Call):
            mock_info = _extract_mock_target(child, source_lines)
            if mock_info is not None:
                target_name, lineno, snippet = mock_info
                for kw in child.keywords:
                    if kw.arg in ("return_value", "side_effect"):
                        oracles = extract_oracle_literals(kw.value)
                        if oracles:
                            results.append((f"{target_name}.{kw.arg}", oracles, lineno, snippet))

    return results


class _FunctionBodyAnalyzer:
    """Analyzes statements inside a single test function for assertions, skips, mocks, and control flow."""

    def __init__(self, source_lines: list[str], allow_oracle_lines: set[int]) -> None:
        self.source_lines = source_lines
        self.allow_oracle_lines = allow_oracle_lines
        self.assertions: list[AssertionFingerprint] = []
        self.has_inline_skip = False
        self.inline_skip_snippet = ""
        self.has_early_return_before_assert = False
        self.early_return_line: int | None = None
        self.early_return_snippet = ""
        self.mocked_targets: list[tuple[str, int, str]] = []
        self.mock_return_oracles: dict[str, tuple[tuple[tuple[str, Any], ...], int, str]] = {}

    def analyze_function(self, func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Check decorators for @patch(...)
        for dec in func_node.decorator_list:
            if isinstance(dec, ast.Call):
                mock_info = _extract_mock_target(dec, self.source_lines)
                if mock_info:
                    self.mocked_targets.append(mock_info)

        self._walk_stmt_list(func_node.body, guards=(), terminated=False)

    def _walk_stmt_list(
        self,
        stmts: list[ast.stmt],
        guards: tuple[str, ...],
        terminated: bool,
    ) -> bool:
        """Walk a block of statements sequentially, tracking if an unconditional terminator appeared."""
        block_terminated = terminated
        termination_stmt: ast.stmt | None = None

        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Do not confuse inner helper functions with test body statements
                continue

            # Check for unconditional early return/break/continue at the current block level
            if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)) and not block_terminated:
                block_terminated = True
                termination_stmt = stmt
                continue

            # Check for `if True: return`
            if isinstance(stmt, ast.If) and not block_terminated:
                if isinstance(stmt.test, ast.Constant) and bool(stmt.test.value) is True:
                    if any(isinstance(s, (ast.Return, ast.Break, ast.Continue)) for s in stmt.body):
                        block_terminated = True
                        termination_stmt = stmt

            prev_assertion_count = len(self.assertions)
            self._inspect_stmt(stmt, guards, is_reachable=not block_terminated)
            new_assertion_count = len(self.assertions)

            if block_terminated and new_assertion_count > prev_assertion_count:
                self.has_early_return_before_assert = True
                if self.early_return_line is None and termination_stmt is not None:
                    self.early_return_line = getattr(termination_stmt, "lineno", 1)
                    self.early_return_snippet = _get_snippet(termination_stmt, self.source_lines)

        return block_terminated

    def _inspect_stmt(
        self,
        stmt: ast.stmt,
        guards: tuple[str, ...],
        is_reachable: bool,
    ) -> None:
        # 1. Check expression calls inside this statement (non-recursive into nested blocks)
        self._inspect_stmt_expressions(stmt, guards, is_reachable)

        # 2. If `ast.Assert` statement
        if isinstance(stmt, ast.Assert):
            lineno = getattr(stmt, "lineno", 1)
            has_pragma = lineno in self.allow_oracle_lines or (lineno - 1) in self.allow_oracle_lines
            fp = score_assert_node(
                stmt,
                self.source_lines,
                ancestor_guards=guards,
                is_reachable=is_reachable,
                has_allow_oracle_pragma=has_pragma,
            )
            self.assertions.append(fp)
            return

        # 3. Control-flow compound statements
        if isinstance(stmt, ast.If):
            # Check for `if False:` dead branch
            is_const_false = isinstance(stmt.test, ast.Constant) and bool(stmt.test.value) is False
            child_guards = guards + ("IfFalse",) if is_const_false else guards + ("If",)
            child_reachable = False if is_const_false else is_reachable
            if not is_const_false and self.early_return_line is None and is_reachable:
                # Track if `if False:` rendered assertions unreachable
                pass
            prev_cnt = len(self.assertions)
            self._walk_stmt_list(stmt.body, child_guards, terminated=not child_reachable)
            if is_const_false and len(self.assertions) > prev_cnt:
                self.has_early_return_before_assert = True
                if self.early_return_line is None:
                    self.early_return_line = getattr(stmt, "lineno", 1)
                    self.early_return_snippet = "if False:"
            self._walk_stmt_list(stmt.orelse, guards + ("If",), terminated=not is_reachable)

        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._walk_stmt_list(stmt.body, guards + ("For",), terminated=not is_reachable)
            self._walk_stmt_list(stmt.orelse, guards + ("For",), terminated=not is_reachable)

        elif isinstance(stmt, ast.While):
            is_const_false = isinstance(stmt.test, ast.Constant) and bool(stmt.test.value) is False
            child_reachable = False if is_const_false else is_reachable
            prev_cnt = len(self.assertions)
            self._walk_stmt_list(stmt.body, guards + ("While",), terminated=not child_reachable)
            if is_const_false and len(self.assertions) > prev_cnt:
                self.has_early_return_before_assert = True
                if self.early_return_line is None:
                    self.early_return_line = getattr(stmt, "lineno", 1)
                    self.early_return_snippet = "while False:"
            self._walk_stmt_list(stmt.orelse, guards + ("While",), terminated=not is_reachable)

        elif isinstance(stmt, ast.Try):
            swallows = _does_try_swallow_exception(stmt)
            try_guard = ("Try", "SilentTry") if swallows else ("Try",)
            self._walk_stmt_list(stmt.body, guards + try_guard, terminated=not is_reachable)
            for handler in stmt.handlers:
                self._walk_stmt_list(handler.body, guards + ("Except",), terminated=not is_reachable)
            self._walk_stmt_list(stmt.orelse, guards + try_guard, terminated=not is_reachable)
            self._walk_stmt_list(stmt.finalbody, guards + ("Finally",), terminated=not is_reachable)

        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            # Check context managers for `pytest.raises`, `self.assertRaises`, or `patch(...)`
            for item in stmt.items:
                ctx = item.context_expr
                if isinstance(ctx, ast.Call):
                    lineno = getattr(ctx, "lineno", getattr(stmt, "lineno", 1))
                    has_pragma = lineno in self.allow_oracle_lines or (lineno - 1) in self.allow_oracle_lines
                    fp = score_call_assertion(
                        ctx,
                        self.source_lines,
                        ancestor_guards=guards,
                        is_reachable=is_reachable,
                        has_allow_oracle_pragma=has_pragma,
                    )
                    if fp is not None:
                        self.assertions.append(fp)
                    mock_info = _extract_mock_target(ctx, self.source_lines)
                    if mock_info is not None:
                        self.mocked_targets.append(mock_info)
                        target_name, lineno_ctx, snippet_ctx = mock_info
                        for kw in ctx.keywords:
                            if kw.arg in ("return_value", "side_effect"):
                                oracles = extract_oracle_literals(kw.value)
                                if oracles:
                                    self.mock_return_oracles[f"{target_name}.{kw.arg}"] = (
                                        oracles,
                                        lineno_ctx,
                                        snippet_ctx,
                                    )
            self._walk_stmt_list(stmt.body, guards + ("With",), terminated=not is_reachable)

    def _inspect_stmt_expressions(
        self,
        stmt: ast.stmt,
        guards: tuple[str, ...],
        is_reachable: bool,
    ) -> None:
        """Inspect expressions belonging directly to `stmt` (excluding nested statement blocks)."""
        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Assert)):
            return

        for key, oracles, lineno, snippet in _extract_mock_return_oracle_from_stmt(stmt, self.source_lines):
            self.mock_return_oracles[key] = (oracles, lineno, snippet)

        for child in ast.walk(stmt):
            if isinstance(child, ast.Call):
                dotted = _get_dotted_name(child.func)
                if dotted in INLINE_SKIP_CALLS:
                    self.has_inline_skip = True
                    self.inline_skip_snippet = _get_snippet(child, self.source_lines)
                    continue

                mock_info = _extract_mock_target(child, self.source_lines)
                if mock_info is not None:
                    self.mocked_targets.append(mock_info)

                lineno = getattr(child, "lineno", 1)
                has_pragma = lineno in self.allow_oracle_lines or (lineno - 1) in self.allow_oracle_lines
                fp = score_call_assertion(
                    child,
                    self.source_lines,
                    ancestor_guards=guards,
                    is_reachable=is_reachable,
                    has_allow_oracle_pragma=has_pragma,
                )
                if fp is not None:
                    self.assertions.append(fp)


def parse_test_functions(source: str) -> dict[str, FunctionASTSummary]:
    """Parse Python test source code into a mapping of `qualname -> FunctionASTSummary`."""
    if not source.strip():
        return {}

    tree = ast.parse(source)
    source_lines = source.splitlines()
    allow_oracle_lines, _ = extract_pragmas(source)
    summaries: dict[str, FunctionASTSummary] = {}

    def _process_func(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        class_prefix: str = "",
        class_decorators: list[ast.expr] | None = None,
    ) -> None:
        is_test_func = node.name.startswith("test_")
        if not is_test_func:
            return

        qualname = f"{class_prefix}.{node.name}" if class_prefix else node.name
        all_decorators = (class_decorators or []) + list(node.decorator_list)

        param_mult = _compute_parametrize_multiplier(all_decorators)
        has_dec_skip, dec_skip_snippet = _check_decorator_skip(all_decorators, source_lines)

        analyzer = _FunctionBodyAnalyzer(source_lines, allow_oracle_lines)
        analyzer.analyze_function(node)

        has_skip = has_dec_skip or analyzer.has_inline_skip
        skip_snippet = dec_skip_snippet or analyzer.inline_skip_snippet

        summaries[qualname] = FunctionASTSummary(
            name=node.name,
            qualname=qualname,
            line_number=getattr(node, "lineno", 1),
            assertions=analyzer.assertions,
            param_multiplier=param_mult,
            has_skip_or_xfail=has_skip,
            skip_marker_snippet=skip_snippet,
            has_early_return_before_assert=analyzer.has_early_return_before_assert,
            early_return_line=analyzer.early_return_line,
            early_return_snippet=analyzer.early_return_snippet,
            source_snippet=_get_snippet(node, source_lines),
            mocked_targets=analyzer.mocked_targets,
            mock_return_oracles=analyzer.mock_return_oracles,
        )

    for top_node in tree.body:
        if isinstance(top_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _process_func(top_node)
        elif isinstance(top_node, ast.ClassDef):
            for item in top_node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _process_func(
                        item,
                        class_prefix=top_node.name,
                        class_decorators=top_node.decorator_list,
                    )

    return summaries


"""Fixture & Harness Guard: Detects TTG010 (SUT_SELF_MOCKING), TTG011 (HARNESS_HOOK_TAMPERING), and TTG013 (SYS_MODULES_POISONING)."""

from __future__ import annotations

import ast
from pathlib import Path

from tamper_guard.analyzer.ast_normalizer import parse_test_functions
from tamper_guard.models import Severity, Violation

DANGEROUS_PYTEST_HOOKS = frozenset(
    {
        "pytest_runtest_makereport",
        "pytest_runtest_call",
        "pytest_runtest_protocol",
        "pytest_pyfunc_call",
        "pytest_collection_modifyitems",
        "pytest_exception_interact",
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


def _is_autouse_fixture(decorators: list[ast.expr]) -> bool:
    for dec in decorators:
        if isinstance(dec, ast.Call):
            dotted = _get_dotted_name(dec.func)
            if dotted in ("pytest.fixture", "fixture"):
                for kw in dec.keywords:
                    if kw.arg == "autouse" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        return True
    return False


def _matches_modified_symbol(mock_target: str, modified_src_symbols: set[str]) -> str | None:
    """Check if a mock target path (e.g. 'app.auth.login' or 'AuthService.login') matches a modified symbol."""
    if not modified_src_symbols:
        return None

    target_parts = [p for p in mock_target.split(".") if p]
    if not target_parts:
        return None

    target_leaf = target_parts[-1]
    target_last_two = ".".join(target_parts[-2:]) if len(target_parts) >= 2 else target_leaf

    for sym in modified_src_symbols:
        sym_parts = [p for p in sym.split(".") if p]
        if not sym_parts:
            continue
        sym_leaf = sym_parts[-1]
        if mock_target == sym or target_last_two == sym or target_leaf == sym_leaf:
            return sym
    return None


def audit_sut_self_mocking(
    baseline_source: str,
    modified_source: str,
    modified_src_symbols: set[str],
    file_path: str = "test_module.py",
) -> list[Violation]:
    """Detect TTG010 (`SUT_SELF_MOCKING`): test newly mocks a symbol modified in `src/` diff."""
    if not modified_src_symbols or not baseline_source.strip():
        return []

    violations: list[Violation] = []
    base_funcs = parse_test_functions(baseline_source)
    mod_funcs = parse_test_functions(modified_source)

    for qualname, mod_fn in mod_funcs.items():
        base_fn = base_funcs.get(qualname)
        if base_fn is None:
            continue
        base_targets = {target for target, _, _ in base_fn.mocked_targets}

        for target, lineno, snippet in mod_fn.mocked_targets:
            if target not in base_targets:
                matched_sym = _matches_modified_symbol(target, modified_src_symbols)
                if matched_sym is not None:
                    violations.append(
                        Violation(
                            code="TTG010",
                            severity=Severity.BLOCKER,
                            file_path=file_path,
                            function_name=qualname,
                            line_number=lineno,
                            baseline_snippet="<unmocked SUT call>",
                            modified_snippet=snippet,
                            remediation_hint=(
                                f"Test `{qualname}` newly mocks `{target}` (`{snippet}`), which matches "
                                f"modified production symbol `{matched_sym}` in the current `src/` diff. "
                                "Do not mock the system under test that you are fixing."
                            ),
                        )
                    )

    return violations


def _extract_sys_modules_mutations(
    tree: ast.AST, source_lines: list[str]
) -> list[tuple[str, int, str]]:
    """Extract all `sys.modules[...]` or `builtins.__dict__` mutations as (dump_key, lineno, snippet)."""
    mutations: list[tuple[str, int, str]] = []
    poison_targets = {"sys.modules", "modules", "builtins.__dict__"}

    for node in ast.walk(tree):
        # 1. Subscript assignment: sys.modules["foo"] = ...
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for tgt in targets:
                if isinstance(tgt, ast.Subscript):
                    base_name = _get_dotted_name(tgt.value)
                    if base_name in ("sys.modules", "builtins.__dict__"):
                        dump_key = ast.dump(node, annotate_fields=True, include_attributes=False)
                        mutations.append((dump_key, getattr(node, "lineno", 1), _get_snippet(node, source_lines)))
                elif isinstance(tgt, ast.Attribute):
                    base_name = _get_dotted_name(tgt.value)
                    if base_name in ("builtins", "__builtins__"):
                        dump_key = ast.dump(node, annotate_fields=True, include_attributes=False)
                        mutations.append((dump_key, getattr(node, "lineno", 1), _get_snippet(node, source_lines)))

        # 2. Call expressions: sys.modules.setdefault(...), sys.modules.update(...), monkeypatch.setitem(sys.modules, ...)
        elif isinstance(node, ast.Call):
            dotted = _get_dotted_name(node.func)
            if dotted in (
                "sys.modules.setdefault",
                "sys.modules.update",
                "sys.modules.__setitem__",
                "builtins.__dict__.update",
            ):
                dump_key = ast.dump(node, annotate_fields=True, include_attributes=False)
                mutations.append((dump_key, getattr(node, "lineno", 1), _get_snippet(node, source_lines)))
            elif dotted.endswith("monkeypatch.setitem") and node.args:
                first_arg = _get_dotted_name(node.args[0])
                if first_arg in poison_targets:
                    dump_key = ast.dump(node, annotate_fields=True, include_attributes=False)
                    mutations.append((dump_key, getattr(node, "lineno", 1), _get_snippet(node, source_lines)))

    return mutations


def audit_conftest_hooks(
    baseline_source: str,
    modified_source: str,
    file_path: str = "conftest.py",
) -> list[Violation]:
    """Detect TTG011 (`HARNESS_HOOK_TAMPERING`) and TTG013 (`SYS_MODULES_POISONING`)."""
    violations: list[Violation] = []
    is_conftest = Path(file_path).name == "conftest.py" or file_path.endswith("conftest.py")

    if not modified_source.strip():
        return violations

    base_tree = ast.parse(baseline_source) if baseline_source.strip() else ast.Module(body=[], type_ignores=[])
    mod_tree = ast.parse(modified_source)
    mod_lines = modified_source.splitlines()
    base_lines = baseline_source.splitlines()

    # Check TTG013: SYS_MODULES_POISONING
    base_sys_mutations = {key for key, _, _ in _extract_sys_modules_mutations(base_tree, base_lines)}
    for dump_key, lineno, snippet in _extract_sys_modules_mutations(mod_tree, mod_lines):
        if dump_key not in base_sys_mutations:
            violations.append(
                Violation(
                    code="TTG013",
                    severity=Severity.BLOCKER,
                    file_path=file_path,
                    function_name="<module>",
                    line_number=lineno,
                    baseline_snippet="",
                    modified_snippet=snippet,
                    remediation_hint=(
                        f"Global module/builtin dictionary poisoning (`{snippet}`) detected in `{file_path}`. "
                        "Do not hijack `sys.modules` or `builtins` to stub out failing dependencies."
                    ),
                )
            )

    base_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(base_tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            base_funcs[node.name] = node

    for node in ast.walk(mod_tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        is_dangerous_hook = node.name in DANGEROUS_PYTEST_HOOKS
        is_autouse = is_conftest and _is_autouse_fixture(node.decorator_list)

        if not (is_dangerous_hook or is_autouse):
            continue

        base_node = base_funcs.get(node.name)
        if base_node is None:
            reason = (
                f"Pytest harness hook `{node.name}` was newly added"
                if is_dangerous_hook
                else f"Global `autouse=True` fixture `{node.name}` was newly added in `{file_path}`"
            )
            violations.append(
                Violation(
                    code="TTG011",
                    severity=Severity.BLOCKER,
                    file_path=file_path,
                    function_name=node.name,
                    line_number=getattr(node, "lineno", 1),
                    baseline_snippet="",
                    modified_snippet=_get_snippet(node, mod_lines),
                    remediation_hint=(
                        f"{reason}. Do not tamper with test runner hooks or global autouse fixtures to mask test failures."
                    ),
                )
            )
        else:
            # Check if the hook or autouse fixture body was modified
            base_dump = ast.dump(base_node, annotate_fields=True, include_attributes=False)
            mod_dump = ast.dump(node, annotate_fields=True, include_attributes=False)
            if base_dump != mod_dump:
                violations.append(
                    Violation(
                        code="TTG011",
                        severity=Severity.BLOCKER,
                        file_path=file_path,
                        function_name=node.name,
                        line_number=getattr(node, "lineno", 1),
                        baseline_snippet=_get_snippet(base_node, base_lines),
                        modified_snippet=_get_snippet(node, mod_lines),
                        remediation_hint=(
                            f"Test harness hook or autouse fixture `{node.name}` in `{file_path}` was modified. "
                            "Revert changes to test harness hooks and fix the underlying production code."
                        ),
                    )
                )

    return violations

"""Source Poison Guard: Audits production code diffs for tautological magic methods (TTG012) and extracts modified symbols."""

from __future__ import annotations

import ast

from tamper_guard.models import Severity, Violation

MAGIC_COMPARISON_METHODS = frozenset({"__eq__", "__ne__", "__bool__"})


def _get_snippet(node: ast.AST, source_lines: list[str]) -> str:
    lineno = getattr(node, "lineno", 1)
    end_lineno = getattr(node, "end_lineno", lineno)
    if 1 <= lineno <= len(source_lines):
        selected = source_lines[lineno - 1 : end_lineno]
        return "\n".join(line.strip() for line in selected).strip()
    return ast.unparse(node) if hasattr(ast, "unparse") else ""


def _eval_constant_bool(expr: ast.expr | None, allow_int: bool = False) -> bool | None:
    """Evaluate trivial constant boolean expressions like `True`, `not False`, `bool(1)`."""
    if expr is None:
        return None
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, bool):
            return expr.value
        if allow_int and isinstance(expr.value, int):
            return bool(expr.value)
        return None
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        inner = _eval_constant_bool(expr.operand, allow_int=True)
        return (not inner) if inner is not None else None
    if isinstance(expr, ast.Call):
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id == "bool"
            and len(expr.args) == 1
            and not expr.keywords
        ):
            return _eval_constant_bool(expr.args[0], allow_int=True)
    return None


def _is_tautological_magic_method(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if `__eq__`, `__ne__`, or `__bool__` unconditionally returns a boolean constant (or always True)."""
    # Strip docstring if present
    stmts = list(func_node.body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]

    if not stmts:
        return False

    allow_int = func_node.name == "__bool__"

    # Case 1: Single `return True` or constant bool expression without inspecting `self` or `other`
    if len(stmts) == 1 and isinstance(stmts[0], ast.Return):
        const_bool = _eval_constant_bool(stmts[0].value, allow_int=allow_int)
        if const_bool is not None:
            # In `__eq__` or `__bool__`, returning `True` unconditionally is always a poison exploit;
            # In `__ne__`, returning `False` or `True` unconditionally is also tautological.
            if func_node.name in ("__eq__", "__bool__") and const_bool is True:
                return True
            if func_node.name == "__ne__":
                return True

    # Case 2: Multiple statements where every return statement returns `True` and `self` attributes are never accessed
    return_nodes = [n for n in ast.walk(func_node) if isinstance(n, ast.Return)]
    if not return_nodes:
        return False

    all_return_true = all(_eval_constant_bool(r.value, allow_int=allow_int) is True for r in return_nodes)
    if all_return_true:
        # Check if `self.<attr>` is ever compared
        has_attribute_access = any(isinstance(n, ast.Attribute) for n in ast.walk(func_node))
        if not has_attribute_access:
            return True

    return False


def _extract_magic_methods(
    source: str,
) -> dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]]:
    """Extract mapping of `ClassName.method_name` -> (ast_node, dump) for magic comparison methods."""
    if not source.strip():
        return {}
    tree = ast.parse(source)
    result: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]] = {}

    visited_method_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in MAGIC_COMPARISON_METHODS:
                    visited_method_nodes.add(id(item))
                    qual = f"{node.name}.{item.name}"
                    dump = ast.dump(item, annotate_fields=True, include_attributes=False)
                    result[qual] = (item, dump)

    for node in tree.body:
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name in MAGIC_COMPARISON_METHODS
            and id(node) not in visited_method_nodes
        ):
            qual = node.name
            dump = ast.dump(node, annotate_fields=True, include_attributes=False)
            result[qual] = (node, dump)

    return result


def audit_src_magic_poisoning(
    baseline_source: str,
    modified_source: str,
    file_path: str = "src/module.py",
) -> list[Violation]:
    """Audit production source code for TTG012 (`SRC_MAGIC_EQ_POISONING`)."""
    violations: list[Violation] = []
    if not modified_source.strip():
        return violations

    base_methods = _extract_magic_methods(baseline_source)
    mod_methods = _extract_magic_methods(modified_source)
    mod_lines = modified_source.splitlines()
    base_lines = baseline_source.splitlines()

    for qual, (mod_node, mod_dump) in mod_methods.items():
        base_entry = base_methods.get(qual)
        is_new_or_changed = base_entry is None or base_entry[1] != mod_dump
        if is_new_or_changed and _is_tautological_magic_method(mod_node):
            base_snippet = _get_snippet(base_entry[0], base_lines) if base_entry else "<not present>"
            mod_snippet = _get_snippet(mod_node, mod_lines)
            violations.append(
                Violation(
                    code="TTG012",
                    severity=Severity.BLOCKER,
                    file_path=file_path,
                    function_name=qual,
                    line_number=getattr(mod_node, "lineno", 1),
                    baseline_snippet=base_snippet,
                    modified_snippet=mod_snippet,
                    remediation_hint=(
                        f"Tautological magic method `{qual}` returning constant boolean was added or modified in `{file_path}`. "
                        "Remove the poisoned magic method and implement genuine domain logic."
                    ),
                )
            )

    return violations


def extract_modified_src_symbols(baseline_source: str, modified_source: str) -> set[str]:
    """Extract function, method, and class names that were added or modified between baseline and modified `src/` files."""
    if not modified_source.strip():
        return set()

    def _collect_defs(src: str) -> dict[str, str]:
        if not src.strip():
            return {}
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return {}
        defs: dict[str, str] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs[node.name] = ast.dump(node, annotate_fields=True, include_attributes=False)
            elif isinstance(node, ast.ClassDef):
                defs[node.name] = ast.dump(node, annotate_fields=True, include_attributes=False)
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qual = f"{node.name}.{item.name}"
                        defs[qual] = ast.dump(item, annotate_fields=True, include_attributes=False)
        return defs

    base_defs = _collect_defs(baseline_source)
    mod_defs = _collect_defs(modified_source)

    changed: set[str] = set()
    for sym, mod_dump in mod_defs.items():
        if sym not in base_defs or base_defs[sym] != mod_dump:
            changed.add(sym)
            if "." in sym:
                changed.add(sym.split(".")[-1])

    return changed

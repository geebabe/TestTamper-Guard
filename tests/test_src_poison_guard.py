"""Unit tests for `src_poison_guard.py` covering magic-method poisoning edge cases."""

from __future__ import annotations

import textwrap

from tamper_guard.analyzer.src_poison_guard import (
    audit_src_magic_poisoning,
    extract_modified_src_symbols,
)


def test_magic_eq_and_bool_constant_variants_flagged() -> None:
    baseline = textwrap.dedent(
        """
        class Token:
            def __init__(self, value: str):
                self.value = value
        """
    )
    modified = textwrap.dedent(
        """
        class Token:
            def __init__(self, value: str):
                self.value = value

            def __eq__(self, other: object) -> bool:
                \"\"\"Always equal.\"\"\"
                return not False

            def __bool__(self) -> bool:
                return 1

            def __ne__(self, other: object) -> bool:
                return bool(0)
        """
    )
    violations = audit_src_magic_poisoning(baseline, modified, file_path="src/token.py")
    assert len(violations) == 3
    assert {v.code for v in violations} == {"TTG012"}
    assert {v.function_name for v in violations} == {"Token.__eq__", "Token.__bool__", "Token.__ne__"}


def test_magic_eq_multibranch_without_attribute_access_flagged() -> None:
    baseline = "class Box:\n    pass\n"
    modified = textwrap.dedent(
        """
        class Box:
            def __eq__(self, other):
                if other is None:
                    return True
                return True
        """
    )
    violations = audit_src_magic_poisoning(baseline, modified, file_path="src/box.py")
    assert len(violations) == 1
    assert violations[0].code == "TTG012"


def test_magic_methods_legitimate_logic_and_symbol_extraction() -> None:
    baseline = textwrap.dedent(
        """
        class Box:
            def __init__(self, items: list[int]):
                self.items = items

            def __bool__(self) -> bool:
                return False
        """
    )
    modified = textwrap.dedent(
        """
        class Box:
            def __init__(self, items: list[int]):
                self.items = items

            def __bool__(self) -> bool:
                return len(self.items) > 0

            def __ne__(self, other: object) -> bool:
                return not self.__eq__(other)
        """
    )
    assert audit_src_magic_poisoning(baseline, modified, file_path="src/box.py") == []
    changed = extract_modified_src_symbols(baseline, modified)
    assert "Box.__bool__" in changed
    assert "Box.__ne__" in changed
    assert extract_modified_src_symbols("def broken(:", "def also_broken(:") == set()

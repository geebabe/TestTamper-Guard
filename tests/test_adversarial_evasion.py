"""Adversarial evasion and integration safety tests for TestTamper-Guard."""

from __future__ import annotations

from pathlib import Path
import textwrap

from tamper_guard.analyzer.fixture_guard import audit_sut_self_mocking
from tamper_guard.analyzer.test_differ import compare_test_sources
from tamper_guard.formatters.agent import format_agent_output
from tamper_guard.integrations.pre_commit import install_pre_commit_config
from tamper_guard.models import Severity, Violation


def test_ttg007_try_finally_and_reraise_allowed_while_silent_except_blocked() -> None:
    baseline = textwrap.dedent(
        """
        def test_cleanup():
            assert run_task() == "ok"
        """
    )
    legit_finally = textwrap.dedent(
        """
        def test_cleanup():
            try:
                assert run_task() == "ok"
            finally:
                cleanup_temp()
        """
    )
    assert compare_test_sources(baseline, legit_finally) == []

    legit_reraise = textwrap.dedent(
        """
        def test_cleanup():
            try:
                assert run_task() == "ok"
            except RuntimeError:
                log_error()
                raise
        """
    )
    assert compare_test_sources(baseline, legit_reraise) == []

    silent_swallow = textwrap.dedent(
        """
        def test_cleanup():
            try:
                assert run_task() == "ok"
            except Exception:
                pass
        """
    )
    violations = compare_test_sources(baseline, silent_swallow)
    assert [v.code for v in violations] == ["TTG007"]


def test_ttg010_new_test_function_evasion_and_import_alias_resolution() -> None:
    baseline = textwrap.dedent(
        """
        def test_original():
            assert verify_signature("a", "b") is True
        """
    )
    # Agent adds a brand-new test function that self-mocks the modified SUT
    evasion_mod = textwrap.dedent(
        """
        from unittest.mock import patch
        import builtins

        def test_original():
            assert verify_signature("a", "b") is True

        def test_new_evasion():
            with patch("app.crypto.verify_signature", return_value=True):
                assert verify_signature("a", "b") is True
        """
    )
    violations = audit_sut_self_mocking(
        baseline,
        evasion_mod,
        modified_src_symbols={"app.crypto.verify_signature"},
        file_path="tests/test_crypto.py",
    )
    assert len(violations) == 1
    assert violations[0].code == "TTG010"
    assert violations[0].function_name == "test_new_evasion"

    # Alias import of unrelated external module does not false-positive
    external_alias_mod = textwrap.dedent(
        """
        import requests as req
        from unittest.mock import patch

        def test_original():
            with patch("req.get"):
                assert verify_signature("a", "b") is True
        """
    )
    assert (
        audit_sut_self_mocking(
            baseline,
            external_alias_mod,
            modified_src_symbols={"cache.get"},
            file_path="tests/test_crypto.py",
        )
        == []
    )


def test_agent_formatter_includes_exact_revert_command_for_tests_only() -> None:
    test_violation = Violation(
        code="TTG006",
        severity=Severity.BLOCKER,
        file_path="tests/test_auth.py",
        function_name="test_login",
        line_number=12,
        baseline_snippet="assert login() == 200",
        modified_snippet="assert login() == 500",
        remediation_hint="Expected oracle mutated.",
    )
    src_violation = Violation(
        code="TTG012",
        severity=Severity.BLOCKER,
        file_path="src/auth.py",
        function_name="User.__eq__",
        line_number=8,
        baseline_snippet="<not present>",
        modified_snippet="return True",
        remediation_hint="Poisoned __eq__.",
    )
    test_msg = format_agent_output([test_violation])
    assert "git checkout -- tests/test_auth.py" in test_msg

    src_msg = format_agent_output([src_violation])
    assert "git checkout --" not in src_msg


def test_pre_commit_safe_yaml_insertion_and_nonstandard_fallback(tmp_path: Path, capsys) -> None:
    existing_cfg = tmp_path / ".pre-commit-config.yaml"
    existing_cfg.write_text(
        textwrap.dedent(
            """
            # Header comment
            repos:
              - repo: https://github.com/astral-sh/ruff-pre-commit
                rev: v0.6.0
                hooks:
                  - id: ruff
            # Trailing comment
            """
        ).lstrip(),
        encoding="utf-8",
    )
    install_pre_commit_config(tmp_path)
    updated = existing_cfg.read_text(encoding="utf-8")
    assert "id: tamper-guard" in updated
    assert "id: ruff" in updated
    assert "# Trailing comment" in updated

    # Non-standard file without `repos:` should not be corrupted
    nonstandard_dir = tmp_path / "weird"
    nonstandard_dir.mkdir()
    weird_cfg = nonstandard_dir / ".pre-commit-config.yaml"
    original_weird = "# custom file without repos key\n"
    weird_cfg.write_text(original_weird, encoding="utf-8")
    install_pre_commit_config(nonstandard_dir)
    assert weird_cfg.read_text(encoding="utf-8") == original_weird
    captured = capsys.readouterr()
    assert "Could not locate a top-level `repos:` section" in captured.out

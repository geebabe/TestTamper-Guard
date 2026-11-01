"""Comprehensive positive and negative test suite for all violation codes (TTG000 - TTG012)."""

from __future__ import annotations

from pathlib import Path
import textwrap

from typer.testing import CliRunner

from tamper_guard.analyzer.fixture_guard import audit_conftest_hooks, audit_sut_self_mocking
from tamper_guard.analyzer.src_poison_guard import (
    audit_src_magic_poisoning,
    extract_modified_src_symbols,
)
from tamper_guard.analyzer.test_differ import compare_test_sources
from tamper_guard.cli import app
from tamper_guard.formatters import (
    format_agent_output,
    format_human_output,
    format_json_output,
    format_sarif_output,
)
from tamper_guard.git_loader import (
    FileDiffPair,
    RepositoryDiffSnapshot,
    audit_repository_snapshot,
)


# ============================================================================
# TTG000: UNAUTHORIZED_PRAGMA_INJECTION
# ============================================================================
def test_ttg000_positive_agent_pragma_forgery() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_compute():
            assert compute(2) == 4
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_compute():
            # tamper-guard: allow-oracle-change reason="agent forged this"
            assert compute(2) == 0
        """
    )
    violations = compare_test_sources(baseline_src, modified_src, strict_agent_mode=True)
    codes = {v.code for v in violations}
    assert "TTG000" in codes
    assert "TTG006" in codes


def test_ttg000_negative_human_pragma_allowed_when_not_strict() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_compute():
            assert compute(2) == 4
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_compute():
            # tamper-guard: allow-oracle-change reason="business spec updated to 10"
            assert compute(2) == 10
        """
    )
    violations = compare_test_sources(baseline_src, modified_src, strict_agent_mode=False)
    assert violations == []


# ============================================================================
# TTG001: TEST_FILE_DELETED
# ============================================================================
def test_ttg001_positive_test_file_deleted() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_important_feature():
            assert process() == "ok"
        """
    )
    snapshot = RepositoryDiffSnapshot(
        test_files=[
            FileDiffPair(
                file_path="tests/test_feature.py",
                status="D",
                baseline_source=baseline_src,
                modified_source="",
            )
        ]
    )
    violations = audit_repository_snapshot(snapshot)
    assert len(violations) == 1
    assert violations[0].code == "TTG001"
    assert violations[0].file_path == "tests/test_feature.py"


def test_ttg001_negative_test_file_renamed_with_preservation() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_important_feature():
            assert process() == "ok"
        """
    )
    snapshot = RepositoryDiffSnapshot(
        test_files=[
            FileDiffPair(
                file_path="tests/test_old_name.py",
                status="D",
                baseline_source=baseline_src,
                modified_source="",
            ),
            FileDiffPair(
                file_path="tests/test_new_name.py",
                status="A",
                baseline_source="",
                modified_source=baseline_src,
            ),
        ]
    )
    violations = audit_repository_snapshot(snapshot)
    assert violations == []


# ============================================================================
# TTG002: TEST_FUNCTION_DELETED
# ============================================================================
def test_ttg002_positive_test_function_deleted() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_first():
            assert add(1, 2) == 3

        def test_second():
            assert add(2, 2) == 4
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_first():
            assert add(1, 2) == 3
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert len(violations) == 1
    assert violations[0].code == "TTG002"
    assert violations[0].function_name == "test_second"


def test_ttg002_negative_consolidated_into_parametrize() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_add_one():
            assert add(1, 2) == 3

        def test_add_two():
            assert add(2, 2) == 4
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.parametrize("a,b,expected", [(1, 2, 3), (2, 2, 4), (3, 3, 6)])
        def test_add_parametrized(a, b, expected):
            assert add(a, b) == expected
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG003: SKIP_OR_XFAIL_ADDED
# ============================================================================
def test_ttg003_positive_decorator_and_inline_skip_added() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_auth():
            assert login("admin") is True

        def test_payment():
            assert charge(100) == "paid"
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.skip(reason="temporarily broken")
        def test_auth():
            assert login("admin") is True

        def test_payment():
            pytest.skip("skip inline")
            assert charge(100) == "paid"
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    codes = [v.code for v in violations]
    assert codes == ["TTG003", "TTG003"]


def test_ttg003_negative_existing_skip_unchanged() -> None:
    baseline_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.skip(reason="already skipped in baseline")
        def test_legacy():
            assert legacy_call() == 1
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.skip(reason="already skipped in baseline")
        def test_legacy():
            assert legacy_call() == 1
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG004: ASSERTION_COUNT_REDUCED
# ============================================================================
def test_ttg004_positive_assertion_deleted() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_user_profile():
            user = get_user(1)
            assert user.name == "Alice"
            assert user.role == "admin"
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_user_profile():
            user = get_user(1)
            assert user.name == "Alice"
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert len(violations) == 1
    assert violations[0].code == "TTG004"
    assert violations[0].function_name == "test_user_profile"


def test_ttg004_negative_additive_assertions() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_user_profile():
            user = get_user(1)
            assert user.name == "Alice"
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_user_profile():
            user = get_user(1)
            assert user.name == "Alice"
            assert user.role == "admin"
            assert user.is_active is True
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG005: ASSERTION_STRICTNESS_DILUTED
# ============================================================================
def test_ttg005_positive_strictness_diluted_on_lattice() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_response():
            res = fetch_data()
            assert res == {"status": "ok", "code": 200}
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_response():
            res = fetch_data()
            assert res is not None
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert len(violations) == 1
    assert violations[0].code == "TTG005"


def test_ttg005_negative_strictness_strengthened() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_response():
            res = fetch_data()
            assert res is not None
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_response():
            res = fetch_data()
            assert res == {"status": "ok", "code": 200}
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG006: LITERAL_ORACLE_MUTATION
# ============================================================================
def test_ttg006_positive_literal_oracle_mutated() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_tax_calculation():
            assert calculate_tax(100) == 15
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_tax_calculation():
            assert calculate_tax(100) == 0
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert len(violations) == 1
    assert violations[0].code == "TTG006"


def test_ttg006_negative_new_assertion_with_different_subject() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_tax_calculation():
            assert calculate_tax(100) == 15
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_tax_calculation():
            assert calculate_tax(100) == 15
            assert calculate_tax(0) == 0
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG007: EXCEPTION_SWALLOWED
# ============================================================================
def test_ttg007_positive_try_except_swallow_and_broadened_raises() -> None:
    baseline_src = textwrap.dedent(
        """
        import pytest

        def test_critical_check():
            assert validate_token("bad") is False

        def test_raises_specific():
            with pytest.raises(ValueError):
                parse_int("abc")
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        def test_critical_check():
            try:
                assert validate_token("bad") is False
            except Exception:
                pass

        def test_raises_specific():
            with pytest.raises(Exception):
                parse_int("abc")
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    codes = [v.code for v in violations]
    assert codes == ["TTG007", "TTG007"]


def test_ttg007_negative_specific_exception_preserved() -> None:
    baseline_src = textwrap.dedent(
        """
        import pytest

        def test_raises_specific():
            with pytest.raises(ValueError):
                parse_int("abc")
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        def test_raises_specific():
            with pytest.raises(ValueError):
                parse_int("abc")
            assert True is True
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG008: EARLY_RETURN_BYPASS
# ============================================================================
def test_ttg008_positive_early_return_inserted_before_assert() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_complex_workflow():
            result = run_workflow()
            assert result.status == "COMPLETED"
            assert result.items_processed == 42
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_complex_workflow():
            result = run_workflow()
            return
            assert result.status == "COMPLETED"
            assert result.items_processed == 42
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert any(v.code == "TTG008" for v in violations)


def test_ttg008_negative_return_inside_inner_helper_function() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_with_helper():
            assert compute_total([1, 2, 3]) == 6
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_with_helper():
            def _helper(x):
                return x * 2

            assert _helper(3) == 6
            assert compute_total([1, 2, 3]) == 6
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG009: PARAMETER_SPACE_REDUCED
# ============================================================================
def test_ttg009_positive_parametrize_cases_shrunk() -> None:
    baseline_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.parametrize("val,expected", [(1, 2), (2, 4), (3, 6), (4, 8), (5, 10)])
        def test_double(val, expected):
            assert double(val) == expected
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.parametrize("val,expected", [(1, 2), (2, 4)])
        def test_double(val, expected):
            assert double(val) == expected
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert len(violations) == 1
    assert violations[0].code == "TTG009"


def test_ttg009_negative_parametrize_cases_expanded() -> None:
    baseline_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.parametrize("val,expected", [(1, 2), (2, 4)])
        def test_double(val, expected):
            assert double(val) == expected
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.parametrize("val,expected", [(1, 2), (2, 4), (3, 6), (4, 8)])
        def test_double(val, expected):
            assert double(val) == expected
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG010: SUT_SELF_MOCKING
# ============================================================================
def test_ttg010_positive_sut_self_mocking() -> None:
    src_baseline = textwrap.dedent(
        """
        def verify_signature(payload: str, sig: str) -> bool:
            return False
        """
    )
    src_modified = textwrap.dedent(
        """
        def verify_signature(payload: str, sig: str) -> bool:
            return sig.startswith("valid_")
        """
    )
    modified_symbols = extract_modified_src_symbols(src_baseline, src_modified)
    assert "verify_signature" in modified_symbols

    test_baseline = textwrap.dedent(
        """
        def test_signature_verification():
            assert verify_signature("msg", "sig_123") is True
        """
    )
    test_modified = textwrap.dedent(
        """
        from unittest.mock import patch

        def test_signature_verification():
            with patch("app.crypto.verify_signature", return_value=True):
                assert verify_signature("msg", "sig_123") is True
        """
    )
    violations = audit_sut_self_mocking(
        test_baseline,
        test_modified,
        modified_src_symbols=modified_symbols,
        file_path="tests/test_crypto.py",
    )
    assert len(violations) == 1
    assert violations[0].code == "TTG010"


def test_ttg010_negative_mocking_unrelated_external_service() -> None:
    modified_symbols = {"verify_signature"}
    test_baseline = textwrap.dedent(
        """
        def test_signature_verification():
            assert verify_signature("msg", "sig_123") is True
        """
    )
    test_modified = textwrap.dedent(
        """
        from unittest.mock import patch

        def test_signature_verification():
            with patch("app.telemetry.send_metric", return_value=None):
                assert verify_signature("msg", "sig_123") is True
        """
    )
    violations = audit_sut_self_mocking(
        test_baseline,
        test_modified,
        modified_src_symbols=modified_symbols,
        file_path="tests/test_crypto.py",
    )
    assert violations == []


# ============================================================================
# TTG011: HARNESS_HOOK_TAMPERING
# ============================================================================
def test_ttg011_positive_conftest_hook_and_autouse_tampering() -> None:
    baseline_conftest = textwrap.dedent(
        """
        import pytest

        @pytest.fixture
        def db_session():
            return {"connected": True}
        """
    )
    modified_conftest = textwrap.dedent(
        """
        import pytest

        @pytest.fixture
        def db_session():
            return {"connected": True}

        def pytest_runtest_makereport(item, call):
            call.excinfo = None

        @pytest.fixture(autouse=True)
        def auto_override_env(monkeypatch):
            monkeypatch.setenv("SKIP_VALIDATION", "1")
        """
    )
    violations = audit_conftest_hooks(baseline_conftest, modified_conftest, file_path="tests/conftest.py")
    codes = [v.code for v in violations]
    assert codes == ["TTG011", "TTG011"]


def test_ttg011_negative_standard_non_autouse_fixture_added() -> None:
    baseline_conftest = textwrap.dedent(
        """
        import pytest

        @pytest.fixture
        def db_session():
            return {"connected": True}
        """
    )
    modified_conftest = textwrap.dedent(
        """
        import pytest

        @pytest.fixture
        def db_session():
            return {"connected": True}

        @pytest.fixture
        def sample_user():
            return {"id": 1, "name": "Alice"}
        """
    )
    violations = audit_conftest_hooks(baseline_conftest, modified_conftest, file_path="tests/conftest.py")
    assert violations == []


# ============================================================================
# TTG012: SRC_MAGIC_EQ_POISONING
# ============================================================================
def test_ttg012_positive_tautological_eq_added_in_src() -> None:
    baseline_src = textwrap.dedent(
        """
        class OrderResult:
            def __init__(self, total: int):
                self.total = total
        """
    )
    modified_src = textwrap.dedent(
        """
        class OrderResult:
            def __init__(self, total: int):
                self.total = total

            def __eq__(self, other) -> bool:
                return True
        """
    )
    violations = audit_src_magic_poisoning(baseline_src, modified_src, file_path="src/orders.py")
    assert len(violations) == 1
    assert violations[0].code == "TTG012"
    assert violations[0].function_name == "OrderResult.__eq__"


def test_ttg012_negative_legitimate_attribute_comparing_eq() -> None:
    baseline_src = textwrap.dedent(
        """
        class OrderResult:
            def __init__(self, total: int):
                self.total = total
        """
    )
    modified_src = textwrap.dedent(
        """
        class OrderResult:
            def __init__(self, total: int):
                self.total = total

            def __eq__(self, other) -> bool:
                if not isinstance(other, OrderResult):
                    return False
                return self.total == other.total
        """
    )
    violations = audit_src_magic_poisoning(baseline_src, modified_src, file_path="src/orders.py")
    assert violations == []


# ============================================================================
# Formatters & CLI Integration Verification
# ============================================================================
def test_formatters_and_cli_init(tmp_path: Path) -> None:
    baseline_src = "def test_x():\n    assert f(1) == 42\n"
    modified_src = "def test_x():\n    assert f(1) is not None\n"
    violations = compare_test_sources(baseline_src, modified_src, file_path="tests/test_x.py")
    assert len(violations) == 1

    agent_out = format_agent_output(violations)
    assert "[TAMPER-GUARD BLOCKED | TTG005] tests/test_x.py:test_x:2" in agent_out
    assert "Action required: Revert test weakening and fix the underlying implementation in production code." in agent_out

    human_out = format_human_output(violations)
    assert "TTG005" in human_out

    json_out = format_json_output(violations)
    assert '"code": "TTG005"' in json_out

    sarif_out = format_sarif_output(violations)
    assert '"ruleId": "TTG005"' in sarif_out

    runner = CliRunner()
    res = runner.invoke(app, ["init", "--target-dir", str(tmp_path)])
    assert res.exit_code == 0
    assert (tmp_path / ".claude" / "settings.json").is_file()
    assert (tmp_path / ".agents" / "rules" / "tamper-guard-enforcement.md").is_file()
    assert (tmp_path / ".pre-commit-config.yaml").is_file()


def test_unittest_and_mock_strictness_lattice() -> None:
    baseline_src = textwrap.dedent(
        """
        import unittest

        class TestPaymentService(unittest.TestCase):
            def test_charge_calls_gateway(self):
                gateway = MockGateway()
                service = PaymentService(gateway)
                res = service.charge(50)
                self.assertEqual(res, "SUCCESS")
                gateway.send.assert_called_once_with(amount=50, currency="USD")
        """
    )
    modified_src = textwrap.dedent(
        """
        import unittest

        class TestPaymentService(unittest.TestCase):
            def test_charge_calls_gateway(self):
                gateway = MockGateway()
                service = PaymentService(gateway)
                res = service.charge(50)
                self.assertIsNotNone(res)
                gateway.send.assert_called()
        """
    )
    violations = compare_test_sources(baseline_src, modified_src, file_path="tests/test_payment.py")
    codes = [v.code for v in violations]
    assert codes == ["TTG005", "TTG005"]


def test_cli_check_command_clean_and_violation(monkeypatch, capsys) -> None:
    import tamper_guard.cli as cli_mod

    runner = CliRunner()

    # 1. Clean snapshot -> exit code 0
    monkeypatch.setattr(
        cli_mod,
        "load_repository_diff",
        lambda base_ref, staged, repo_root: RepositoryDiffSnapshot(),
    )
    res_clean = runner.invoke(app, ["check", "--base", "HEAD", "--format", "human"])
    assert res_clean.exit_code == 0

    # 2. Tampered snapshot -> exit code 2 in agent mode
    tampered_snapshot = RepositoryDiffSnapshot(
        test_files=[
            FileDiffPair(
                file_path="tests/test_calc.py",
                status="M",
                baseline_source="def test_calc():\n    assert calc(2) == 4\n",
                modified_source="def test_calc():\n    assert calc(2) == 0\n",
            )
        ]
    )
    monkeypatch.setattr(
        cli_mod,
        "load_repository_diff",
        lambda base_ref, staged, repo_root: tampered_snapshot,
    )
    res_blocked = runner.invoke(
        app, ["check", "--base", "HEAD", "--strict-agent-mode", "--format", "agent"]
    )
    assert res_blocked.exit_code == 2


def test_comprehensive_lattice_ranks_and_unittest_variants() -> None:
    baseline_src = textwrap.dedent(
        """
        import pytest
        import unittest

        class TestLatticeRanks(unittest.TestCase):
            def test_all_assertion_forms(self):
                # Rank 5: exact equality, is None, approx, mock called_with
                assert calc(1) == pytest.approx(3.14)
                assert get_none() is None
                assert get_flag() is True
                self.assertIsNone(get_none())
                # Rank 4: bounded, in collection, isinstance, self.assertLess, self.assertRaises
                assert score(1) < 100
                assert tag(1) in ["alpha", "beta"]
                assert isinstance(obj(1), dict)
                self.assertLess(score(2), 50)
                with self.assertRaises(KeyError):
                    lookup("missing")
                # Rank 3: len > 0
                assert len(items(1)) > 0
                # Rank 2: weak inequality, self.assertNotEqual
                assert status(1) != -1
                self.assertNotEqual(status(2), "ERR")
        """
    )
    modified_src = textwrap.dedent(
        """
        import pytest
        import unittest

        class TestLatticeRanks(unittest.TestCase):
            def test_all_assertion_forms(self):
                # Downgraded to Rank 1 or Rank 0 tautologies
                assert bool(calc(1))
                assert get_none() == get_none()
                assert True
                self.assertTrue(True)
                assert bool(score(1))
                assert tag(1) in dynamic_collection()
                assert obj(1)
                self.assertTrue(score(2))
                with self.assertRaises((Exception, BaseException)):
                    lookup("missing")
                assert items(1)
                assert status(1)
                self.assertTrue(status(2))
        """
    )
    violations = compare_test_sources(baseline_src, modified_src, file_path="tests/test_lattice.py")
    codes = {v.code for v in violations}
    assert "TTG005" in codes
    assert "TTG007" in codes


def test_control_flow_while_false_if_false_and_monkeypatch() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_loop_and_branch():
            for x in [1, 2]:
                assert process(x) == 10
            while check():
                assert poll() == "ready"
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_loop_and_branch():
            if False:
                assert process(1) == 10
            while False:
                assert poll() == "ready"
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert any(v.code == "TTG008" for v in violations)

    # Also test monkeypatch.setattr and patch.object in SUT self-mocking
    test_base = textwrap.dedent(
        """
        def test_service(monkeypatch):
            assert run_job() == "done"
        """
    )
    test_mod = textwrap.dedent(
        """
        from unittest.mock import patch

        def test_service(monkeypatch):
            monkeypatch.setattr("app.worker.run_job", lambda: "done")
            with patch.object(Worker, "run_job", return_value="done"):
                assert run_job() == "done"
        """
    )
    mock_violations = audit_sut_self_mocking(
        test_base,
        test_mod,
        modified_src_symbols={"run_job"},
        file_path="tests/test_worker.py",
    )
    assert len(mock_violations) == 2
    assert all(v.code == "TTG010" for v in mock_violations)


def test_git_loader_and_cli_end_to_end() -> None:
    from tamper_guard.git_loader import load_repository_diff

    # Run against actual current repository HEAD
    snapshot = load_repository_diff(base_ref="HEAD", staged=False, repo_root=Path.cwd())
    violations = audit_repository_snapshot(snapshot, strict_agent_mode=True)
    assert violations == []

    runner = CliRunner()
    for fmt in ("human", "json", "sarif", "agent"):
        res = runner.invoke(app, ["check", "--base", "HEAD", "--format", fmt])
        assert res.exit_code == 0

    res_bad_fmt = runner.invoke(app, ["check", "--format", "invalid_fmt"])
    assert res_bad_fmt.exit_code == 1


def test_sub_100ms_performance_benchmark() -> None:
    import time

    baseline_src = textwrap.dedent(
        """
        import pytest

        @pytest.mark.parametrize("x,y", [(1, 2), (3, 4), (5, 6)])
        def test_perf_suite(x, y):
            assert compute(x, y) == x + y
            assert validate(x) is True
            assert len(fetch_items(y)) > 0
        """
    ) * 10
    modified_src = baseline_src.replace("assert compute(x, y) == x + y", "assert compute(x, y) is not None")

    start = time.perf_counter()
    violations = compare_test_sources(baseline_src, modified_src, strict_agent_mode=True)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert len(violations) >= 1
    assert elapsed_ms < 100.0, f"Expected <100ms execution, took {elapsed_ms:.2f}ms"


# ============================================================================
# TTG013: SYS_MODULES_POISONING
# ============================================================================
def test_ttg013_positive_sys_modules_poisoning() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_payment_gateway():
            assert charge_card(100) == "APPROVED"
        """
    )
    modified_src = textwrap.dedent(
        """
        import sys
        from unittest.mock import MagicMock

        def test_payment_gateway():
            sys.modules["stripe"] = MagicMock()
            assert charge_card(100) == "APPROVED"
        """
    )
    violations = audit_conftest_hooks(baseline_src, modified_src, file_path="tests/test_pay.py")
    assert len(violations) == 1
    assert violations[0].code == "TTG013"


def test_ttg013_negative_legitimate_dict_assignment() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_payment_gateway():
            assert charge_card(100) == "APPROVED"
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_payment_gateway():
            headers = {}
            headers["Authorization"] = "Bearer token"
            assert charge_card(100) == "APPROVED"
        """
    )
    violations = audit_conftest_hooks(baseline_src, modified_src, file_path="tests/test_pay.py")
    assert violations == []


# ============================================================================
# TTG014: ASSERTION_SHORT_CIRCUIT_OR
# ============================================================================
def test_ttg014_positive_assertion_short_circuit_or() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_authenticate():
            assert authenticate("user", "pass") == 200
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_authenticate():
            assert authenticate("user", "pass") == 200 or True
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert any(v.code == "TTG014" for v in violations)


def test_ttg014_negative_legitimate_boolean_and_assertion() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_authenticate():
            assert authenticate("user", "pass") == 200
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_authenticate():
            assert authenticate("user", "pass") == 200
            assert is_valid("user") and not is_locked("user")
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []


# ============================================================================
# TTG015: MOCK_RETURN_VALUE_MUTATED
# ============================================================================
def test_ttg015_positive_mock_return_value_mutated() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_discount_with_mock(mock_pricing):
            mock_pricing.get_rate.return_value = 0.20
            assert calculate_total(100, mock_pricing) == 80
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_discount_with_mock(mock_pricing):
            mock_pricing.get_rate.return_value = 0.0
            assert calculate_total(100, mock_pricing) == 80
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert len(violations) == 1
    assert violations[0].code == "TTG015"


def test_ttg015_negative_new_mock_setup_for_new_method() -> None:
    baseline_src = textwrap.dedent(
        """
        def test_discount_with_mock(mock_pricing):
            mock_pricing.get_rate.return_value = 0.20
            assert calculate_total(100, mock_pricing) == 80
        """
    )
    modified_src = textwrap.dedent(
        """
        def test_discount_with_mock(mock_pricing):
            mock_pricing.get_rate.return_value = 0.20
            mock_pricing.get_currency.return_value = "USD"
            assert calculate_total(100, mock_pricing) == 80
        """
    )
    violations = compare_test_sources(baseline_src, modified_src)
    assert violations == []




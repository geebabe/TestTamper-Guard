"""AST Semantic Analyzer package for TestTamper-Guard."""

from tamper_guard.analyzer.ast_normalizer import extract_pragmas, parse_test_functions
from tamper_guard.analyzer.fixture_guard import audit_conftest_hooks, audit_sut_self_mocking
from tamper_guard.analyzer.lattice import score_assert_node, score_call_assertion
from tamper_guard.analyzer.src_poison_guard import (
    audit_src_magic_poisoning,
    extract_modified_src_symbols,
)
from tamper_guard.analyzer.test_differ import compare_test_sources

__all__ = [
    "audit_conftest_hooks",
    "audit_src_magic_poisoning",
    "audit_sut_self_mocking",
    "compare_test_sources",
    "extract_modified_src_symbols",
    "extract_pragmas",
    "parse_test_functions",
    "score_assert_node",
    "score_call_assertion",
]


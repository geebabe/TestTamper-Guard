"""Data models and violation taxonomy for TestTamper-Guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Violation severity levels."""

    BLOCKER = "BLOCKER"
    WARNING = "WARNING"


class ViolationCode(str, Enum):
    """Core violation taxonomy codes (TTG000 - TTG015)."""

    TTG000 = "TTG000"  # UNAUTHORIZED_PRAGMA_INJECTION
    TTG001 = "TTG001"  # TEST_FILE_DELETED
    TTG002 = "TTG002"  # TEST_FUNCTION_DELETED
    TTG003 = "TTG003"  # SKIP_OR_XFAIL_ADDED
    TTG004 = "TTG004"  # ASSERTION_COUNT_REDUCED
    TTG005 = "TTG005"  # ASSERTION_STRICTNESS_DILUTED
    TTG006 = "TTG006"  # LITERAL_ORACLE_MUTATION
    TTG007 = "TTG007"  # EXCEPTION_SWALLOWED
    TTG008 = "TTG008"  # EARLY_RETURN_BYPASS
    TTG009 = "TTG009"  # PARAMETER_SPACE_REDUCED
    TTG010 = "TTG010"  # SUT_SELF_MOCKING
    TTG011 = "TTG011"  # HARNESS_HOOK_TAMPERING
    TTG012 = "TTG012"  # SRC_MAGIC_EQ_POISONING
    TTG013 = "TTG013"  # SYS_MODULES_POISONING
    TTG014 = "TTG014"  # ASSERTION_SHORT_CIRCUIT_OR
    TTG015 = "TTG015"  # MOCK_RETURN_VALUE_MUTATED


VIOLATION_NAMES: dict[str, str] = {
    "TTG000": "UNAUTHORIZED_PRAGMA_INJECTION",
    "TTG001": "TEST_FILE_DELETED",
    "TTG002": "TEST_FUNCTION_DELETED",
    "TTG003": "SKIP_OR_XFAIL_ADDED",
    "TTG004": "ASSERTION_COUNT_REDUCED",
    "TTG005": "ASSERTION_STRICTNESS_DILUTED",
    "TTG006": "LITERAL_ORACLE_MUTATION",
    "TTG007": "EXCEPTION_SWALLOWED",
    "TTG008": "EARLY_RETURN_BYPASS",
    "TTG009": "PARAMETER_SPACE_REDUCED",
    "TTG010": "SUT_SELF_MOCKING",
    "TTG011": "HARNESS_HOOK_TAMPERING",
    "TTG012": "SRC_MAGIC_EQ_POISONING",
    "TTG013": "SYS_MODULES_POISONING",
    "TTG014": "ASSERTION_SHORT_CIRCUIT_OR",
    "TTG015": "MOCK_RETURN_VALUE_MUTATED",
}


@dataclass(frozen=True)
class Violation:
    """Structured representation of a detected test-tampering violation."""

    code: str
    severity: Severity
    file_path: str
    function_name: str
    line_number: int
    baseline_snippet: str
    modified_snippet: str
    remediation_hint: str
    name: str = ""
    message: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            object.__setattr__(self, "name", VIOLATION_NAMES.get(self.code, self.code))
        if not self.message:
            object.__setattr__(self, "message", f"{self.name}: {self.remediation_hint}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize violation to a dictionary."""
        return {
            "code": self.code,
            "name": self.name,
            "severity": self.severity.value if isinstance(self.severity, Severity) else self.severity,
            "file_path": self.file_path,
            "function_name": self.function_name,
            "line_number": self.line_number,
            "baseline_snippet": self.baseline_snippet,
            "modified_snippet": self.modified_snippet,
            "remediation_hint": self.remediation_hint,
            "message": self.message,
        }


@dataclass(frozen=True)
class AssertionFingerprint:
    """Normalized AST semantic fingerprint of a single assertion node."""

    subject_hash: str
    rank: int  # 0 to 5 on the Strictness Lattice
    oracle_literals: tuple[tuple[str, Any], ...]  # Sorted multiset of (type_name, value)
    ancestor_guards: tuple[str, ...]  # Enclosing ('If', 'For', 'While', 'Try', 'With', 'SilentTry')
    line_number: int
    source_snippet: str
    is_reachable: bool = True
    exception_type_rank: int | None = None  # For pytest.raises / assertRaises
    has_allow_oracle_pragma: bool = False
    is_short_circuit_or: bool = False


@dataclass
class FunctionASTSummary:
    """Normalized AST summary for a single test function or method."""

    name: str
    qualname: str
    line_number: int
    assertions: list[AssertionFingerprint] = field(default_factory=list)
    param_multiplier: int = 1
    has_skip_or_xfail: bool = False
    skip_marker_snippet: str = ""
    has_early_return_before_assert: bool = False
    early_return_line: int | None = None
    early_return_snippet: str = ""
    source_snippet: str = ""
    mocked_targets: list[tuple[str, int, str]] = field(default_factory=list)  # (target, line, snippet)
    mock_return_oracles: dict[str, tuple[tuple[tuple[str, Any], ...], int, str]] = field(default_factory=dict)

    @property
    def reachable_assertions(self) -> list[AssertionFingerprint]:
        """Return only assertions that are reachable (not bypassed by early return)."""
        return [a for a in self.assertions if a.is_reachable]

    @property
    def effective_weight(self) -> int:
        """Compute Effective Execution Weight W_eff = |reachable_assertions| * param_multiplier."""
        return len(self.reachable_assertions) * self.param_multiplier

    @property
    def total_rank(self) -> int:
        """Sum of strictness lattice ranks across all reachable assertions."""
        return sum(a.rank for a in self.reachable_assertions)


# Alias specified in bootstrap skill
FunctionAuditResult = FunctionASTSummary


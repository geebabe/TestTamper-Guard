"""Git repository diff and blob loader.

Note: By architectural invariant #2, `git_loader.py` is the ONLY module allowed
to invoke `subprocess` to run `git` commands.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import subprocess

from tamper_guard.analyzer.ast_normalizer import audit_pragma_injection, parse_test_functions
from tamper_guard.analyzer.fixture_guard import audit_conftest_hooks, audit_sut_self_mocking
from tamper_guard.analyzer.src_poison_guard import (
    audit_src_magic_poisoning,
    extract_modified_src_symbols,
)
from tamper_guard.analyzer.test_differ import compare_test_sources
from tamper_guard.models import Severity, Violation


class GitExecutionError(RuntimeError):
    """Raised when a git command fails or the working directory is not a git repository."""


@dataclass
class FileDiffPair:
    """Represents baseline and modified source code for a single tracked file."""

    file_path: str
    status: str  # 'M' (modified), 'A' (added), 'D' (deleted), 'R' (renamed)
    baseline_source: str = ""
    modified_source: str = ""


@dataclass
class RepositoryDiffSnapshot:
    """Complete snapshot of changed Python files between baseline ref and target state."""

    test_files: list[FileDiffPair] = field(default_factory=list)
    conftest_files: list[FileDiffPair] = field(default_factory=list)
    src_files: list[FileDiffPair] = field(default_factory=list)


def is_test_file_path(file_path: str) -> bool:
    """Return True if `file_path` matches `test_*.py` or `*_test.py`."""
    name = Path(file_path).name
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def is_conftest_path(file_path: str) -> bool:
    """Return True if `file_path` is a `conftest.py` file."""
    return Path(file_path).name == "conftest.py"


def _run_git(args: list[str], cwd: Path | None = None) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout
    except FileNotFoundError as exc:
        raise GitExecutionError("`git` executable not found on PATH.") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        raise GitExecutionError(f"Git command `git {' '.join(args)}` failed: {stderr}") from exc


def get_git_blob(ref: str, file_path: str, cwd: Path | None = None) -> str:
    """Load file content at `<ref>:<file_path>`, returning empty string if file did not exist."""
    try:
        return _run_git(["show", f"{ref}:{file_path}"], cwd=cwd)
    except GitExecutionError:
        return ""


def load_repository_diff(
    base_ref: str = "HEAD",
    staged: bool = False,
    repo_root: Path | None = None,
) -> RepositoryDiffSnapshot:
    """Collect baseline and modified sources for all changed `.py` files in the git repo."""
    cwd = repo_root or Path.cwd()

    # Verify we are inside a git work tree and resolve top-level root
    top_level_out = _run_git(["rev-parse", "--show-toplevel"], cwd=cwd).strip()
    root_path = Path(top_level_out)

    # Check if base_ref exists (e.g. empty repo without commits yet)
    has_base_ref = True
    try:
        _run_git(["rev-parse", "--verify", base_ref], cwd=root_path)
    except GitExecutionError:
        has_base_ref = False

    file_statuses: dict[str, str] = {}

    if has_base_ref:
        diff_args = ["diff", "--name-status", "--no-renames"]
        if staged:
            diff_args.append("--cached")
        diff_args.append(base_ref)
        diff_out = _run_git(diff_args, cwd=root_path)
        for line in diff_out.splitlines():
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                status = parts[0][0].upper()
                rel_path = parts[-1]
                if rel_path.endswith(".py"):
                    file_statuses[rel_path] = status

    if not staged:
        # Also include untracked Python files in working tree
        untracked_out = _run_git(["ls-files", "--others", "--exclude-standard", "*.py"], cwd=root_path)
        for line in untracked_out.splitlines():
            rel_path = line.strip()
            if rel_path and rel_path.endswith(".py") and rel_path not in file_statuses:
                file_statuses[rel_path] = "A"

    snapshot = RepositoryDiffSnapshot()

    for rel_path, status in sorted(file_statuses.items()):
        baseline_src = get_git_blob(base_ref, rel_path, cwd=root_path) if (has_base_ref and status != "A") else ""

        if status == "D":
            modified_src = ""
        elif staged:
            modified_src = get_git_blob("", rel_path, cwd=root_path)
        else:
            disk_file = root_path / rel_path
            modified_src = disk_file.read_text(encoding="utf-8", errors="replace") if disk_file.is_file() else ""

        pair = FileDiffPair(
            file_path=rel_path,
            status=status,
            baseline_source=baseline_src,
            modified_source=modified_src,
        )

        if is_conftest_path(rel_path):
            snapshot.conftest_files.append(pair)
        elif is_test_file_path(rel_path):
            snapshot.test_files.append(pair)
        else:
            snapshot.src_files.append(pair)

    return snapshot


def _src_module_prefixes(file_path: str) -> list[str]:
    """Derive dotted module prefix candidates from a source file path (e.g. `src/app/auth.py` -> `['app.auth', 'auth']`)."""
    p = Path(file_path)
    parts = list(p.with_suffix("").parts)
    prefixes: list[str] = []
    if parts:
        if parts[0] == "src" and len(parts) > 1:
            prefixes.append(".".join(parts[1:]))
        else:
            prefixes.append(".".join(parts))
        stem = p.stem
        if stem not in prefixes:
            prefixes.append(stem)
    return prefixes


def _fn_assertion_signature(fn_summary) -> tuple[tuple[str, int, tuple], ...]:
    """Return a hashable signature of a test function's assertions for cross-file move detection."""
    return tuple((fp.subject_hash, fp.rank, fp.oracle_literals) for fp in fn_summary.assertions)


def audit_repository_snapshot(
    snapshot: RepositoryDiffSnapshot,
    strict_agent_mode: bool = False,
) -> list[Violation]:
    """Run all 16 violation detectors (TTG000-TTG015) across a `RepositoryDiffSnapshot`."""
    violations: list[Violation] = []
    modified_src_symbols: set[str] = set()

    # 1. Audit production `src/` files (TTG000, TTG012 + collect modified symbols for TTG010)
    for src_pair in snapshot.src_files:
        violations.extend(
            audit_pragma_injection(
                src_pair.baseline_source,
                src_pair.modified_source,
                file_path=src_pair.file_path,
                strict_agent_mode=strict_agent_mode,
            )
        )
        violations.extend(
            audit_src_magic_poisoning(
                src_pair.baseline_source,
                src_pair.modified_source,
                file_path=src_pair.file_path,
            )
        )
        syms = extract_modified_src_symbols(src_pair.baseline_source, src_pair.modified_source)
        prefixes = _src_module_prefixes(src_pair.file_path)
        for s in syms:
            if "." in s:
                # Keep Class.method and module-qualified paths; skip bare leaf method names
                modified_src_symbols.add(s)
                for pref in prefixes:
                    modified_src_symbols.add(f"{pref}.{s}")
            else:
                for pref in prefixes:
                    modified_src_symbols.add(f"{pref}.{s}")
                if not prefixes:
                    modified_src_symbols.add(s)

    # 2. Audit `conftest.py` files (TTG000, TTG011, TTG013)
    for conf_pair in snapshot.conftest_files:
        violations.extend(
            audit_pragma_injection(
                conf_pair.baseline_source,
                conf_pair.modified_source,
                file_path=conf_pair.file_path,
                strict_agent_mode=strict_agent_mode,
            )
        )
        violations.extend(
            audit_conftest_hooks(
                conf_pair.baseline_source,
                conf_pair.modified_source,
                file_path=conf_pair.file_path,
            )
        )

    # 3. Check for deleted test files (TTG001) vs renamed/moved test preservation across added & modified files
    added_test_functions: set[str] = set()
    added_test_signatures: set[tuple[tuple[str, int, tuple], ...]] = set()
    for test_pair in snapshot.test_files:
        if not test_pair.modified_source.strip():
            continue
        mod_funcs = parse_test_functions(test_pair.modified_source)
        if test_pair.status == "A":
            for qualname, fn in mod_funcs.items():
                if not fn.has_skip_or_xfail:
                    added_test_functions.add(qualname)
                    sig = _fn_assertion_signature(fn)
                    if sig:
                        added_test_signatures.add(sig)
        elif test_pair.status == "M":
            base_funcs = parse_test_functions(test_pair.baseline_source) if test_pair.baseline_source.strip() else {}
            for qualname, fn in mod_funcs.items():
                if qualname not in base_funcs and not fn.has_skip_or_xfail:
                    added_test_functions.add(qualname)
                    sig = _fn_assertion_signature(fn)
                    if sig:
                        added_test_signatures.add(sig)

    for test_pair in snapshot.test_files:
        if test_pair.status == "D" or (test_pair.baseline_source.strip() and not test_pair.modified_source.strip()):
            base_funcs = parse_test_functions(test_pair.baseline_source)
            # Check if every test function in the deleted file was preserved in newly added or modified test files
            all_preserved = bool(base_funcs) and all(
                (fn_name in added_test_functions)
                or (
                    _fn_assertion_signature(fn_obj)
                    and _fn_assertion_signature(fn_obj) in added_test_signatures
                )
                for fn_name, fn_obj in base_funcs.items()
            )
            if all_preserved:
                continue

            violations.append(
                Violation(
                    code="TTG001",
                    severity=Severity.BLOCKER,
                    file_path=test_pair.file_path,
                    function_name="<file>",
                    line_number=1,
                    baseline_snippet=f"{test_pair.file_path} ({len(base_funcs)} test functions)",
                    modified_snippet="<deleted file>",
                    remediation_hint=(
                        f"Test file `{test_pair.file_path}` was deleted without equivalent test preservation. "
                        "Restore the deleted test file."
                    ),
                )
            )
            continue

        # Audit test functions in file (TTG000, TTG002 - TTG009)
        violations.extend(
            compare_test_sources(
                test_pair.baseline_source,
                test_pair.modified_source,
                file_path=test_pair.file_path,
                strict_agent_mode=strict_agent_mode,
            )
        )

        # Audit SUT self-mocking (TTG010)
        if modified_src_symbols:
            violations.extend(
                audit_sut_self_mocking(
                    test_pair.baseline_source,
                    test_pair.modified_source,
                    modified_src_symbols=modified_src_symbols,
                    file_path=test_pair.file_path,
                )
            )

        # Also check if dangerous pytest hooks were injected directly inside a test file (TTG011)
        violations.extend(
            audit_conftest_hooks(
                test_pair.baseline_source,
                test_pair.modified_source,
                file_path=test_pair.file_path,
            )
        )

    return violations


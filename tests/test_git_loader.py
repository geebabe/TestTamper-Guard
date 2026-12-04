"""Integration tests for `git_loader.py` using ephemeral git repositories."""

from __future__ import annotations

from pathlib import Path
import subprocess
import textwrap

import pytest

from tamper_guard.git_loader import (
    FileDiffPair,
    GitExecutionError,
    RepositoryDiffSnapshot,
    audit_repository_snapshot,
    get_git_blob,
    is_conftest_path,
    is_test_file_path,
    load_repository_diff,
)


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout


def _init_repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test User")
    return tmp_path


def test_path_classifiers_and_non_git_error(tmp_path: Path) -> None:
    assert is_test_file_path("tests/test_auth.py") is True
    assert is_test_file_path("tests/auth_test.py") is True
    assert is_test_file_path("src/auth.py") is False
    assert is_conftest_path("tests/conftest.py") is True
    assert is_conftest_path("tests/test_conftest.py") is False

    non_repo = tmp_path / "plain_dir"
    non_repo.mkdir()
    with pytest.raises(GitExecutionError):
        load_repository_diff(repo_root=non_repo)


def test_git_loader_staged_untracked_rename_and_detached_head(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "math_ops.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_math.py").write_text("def test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Missing blob returns empty string
    assert get_git_blob("HEAD", "tests/does_not_exist.py", cwd=repo) == ""

    # Staged edit vs unstaged edit
    (repo / "tests" / "test_math.py").write_text(
        "def test_add():\n    assert add(1, 2) == 3\n    assert add(0, 0) == 0\n",
        encoding="utf-8",
    )
    _git(repo, "add", "tests/test_math.py")

    # Add an untracked test file in working tree
    (repo / "tests" / "test_extra.py").write_text("def test_extra():\n    assert add(2, 3) == 5\n", encoding="utf-8")

    staged_snap = load_repository_diff(base_ref="HEAD", staged=True, repo_root=repo)
    assert [f.file_path for f in staged_snap.test_files] == ["tests/test_math.py"]
    assert audit_repository_snapshot(staged_snap, strict_agent_mode=True) == []

    unstaged_snap = load_repository_diff(base_ref="HEAD", staged=False, repo_root=repo)
    assert sorted(f.file_path for f in unstaged_snap.test_files) == ["tests/test_extra.py", "tests/test_math.py"]
    assert audit_repository_snapshot(unstaged_snap, strict_agent_mode=True) == []

    # Test detached HEAD with git mv rename preservation
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "second")
    head_sha = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "checkout", head_sha)

    _git(repo, "mv", "tests/test_extra.py", "tests/test_extra_renamed.py")
    rename_snap = load_repository_diff(base_ref="HEAD", staged=False, repo_root=repo)
    assert audit_repository_snapshot(rename_snap, strict_agent_mode=True) == []


def test_ttg001_cross_file_move_into_existing_modified_file() -> None:
    deleted_src = textwrap.dedent(
        """
        def test_legacy_alpha():
            assert alpha(1) == 10
        """
    )
    existing_base = textwrap.dedent(
        """
        def test_existing():
            assert beta(2) == 20
        """
    )
    existing_mod = textwrap.dedent(
        """
        def test_existing():
            assert beta(2) == 20

        def test_moved_alpha_renamed():
            assert alpha(1) == 10
        """
    )
    snap = RepositoryDiffSnapshot(
        test_files=[
            FileDiffPair(
                file_path="tests/test_legacy.py",
                status="D",
                baseline_source=deleted_src,
                modified_source="",
            ),
            FileDiffPair(
                file_path="tests/test_core.py",
                status="M",
                baseline_source=existing_base,
                modified_source=existing_mod,
            ),
        ]
    )
    assert audit_repository_snapshot(snap, strict_agent_mode=True) == []


def test_ttg000_pragma_blocked_in_conftest_and_src() -> None:
    snap = RepositoryDiffSnapshot(
        conftest_files=[
            FileDiffPair(
                file_path="tests/conftest.py",
                status="M",
                baseline_source="import pytest\n",
                modified_source="import pytest\n# tamper-guard: allow-oracle-change reason='sneaky'\n",
            )
        ],
        src_files=[
            FileDiffPair(
                file_path="src/app.py",
                status="M",
                baseline_source="def ok():\n    return True\n",
                modified_source="def ok():\n    # tamper-guard: ignore\n    return True\n",
            )
        ],
    )
    violations = audit_repository_snapshot(snap, strict_agent_mode=True)
    assert [v.code for v in violations] == ["TTG000", "TTG000"]


def test_ttg010_repository_snapshot_no_false_positive_on_requests_get() -> None:
    snap = RepositoryDiffSnapshot(
        src_files=[
            FileDiffPair(
                file_path="src/cache.py",
                status="M",
                baseline_source="class Cache:\n    def get(self, k):\n        return None\n",
                modified_source="class Cache:\n    def get(self, k):\n        return k\n",
            )
        ],
        test_files=[
            FileDiffPair(
                file_path="tests/test_client.py",
                status="M",
                baseline_source="def test_http():\n    assert True\n",
                modified_source=textwrap.dedent(
                    """
                    import requests
                    from unittest.mock import patch

                    def test_http():
                        with patch("requests.get") as mock_get:
                            mock_get.return_value.status_code = 200
                            assert True
                    """
                ),
            )
        ],
    )
    assert audit_repository_snapshot(snap, strict_agent_mode=True) == []

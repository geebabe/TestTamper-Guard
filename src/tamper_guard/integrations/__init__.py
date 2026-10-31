"""Integrations package for TestTamper-Guard."""

from tamper_guard.integrations.antigravity import install_antigravity_rules
from tamper_guard.integrations.claude_code import install_claude_code_hooks
from tamper_guard.integrations.pre_commit import install_pre_commit_config

__all__ = [
    "install_antigravity_rules",
    "install_claude_code_hooks",
    "install_pre_commit_config",
]


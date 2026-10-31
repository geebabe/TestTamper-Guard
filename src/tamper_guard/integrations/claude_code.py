"""Claude Code integration: generates `.claude/settings.json` hooks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HOOK_COMMAND = "tamper-guard check --base HEAD --strict-agent-mode --format agent"


def generate_claude_code_settings() -> dict[str, Any]:
    """Return the Claude Code settings dictionary with PostToolUse and Stop hooks."""
    return {
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Edit|MultiEdit|Write|Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": HOOK_COMMAND,
                        }
                    ],
                }
            ],
            "Stop": [
                {
                    "matcher": "",
                    "hooks": [
                        {
                            "type": "command",
                            "command": HOOK_COMMAND,
                        }
                    ],
                }
            ],
        }
    }


def install_claude_code_hooks(target_dir: Path | None = None) -> Path:
    """Create or merge `.claude/settings.json` in `target_dir`."""
    root = target_dir or Path.cwd()
    claude_dir = root / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)
    settings_path = claude_dir / "settings.json"

    existing: dict[str, Any] = {}
    if settings_path.exists():
        try:
            existing = json.loads(settings_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}

    generated = generate_claude_code_settings()
    if "hooks" not in existing or not isinstance(existing["hooks"], dict):
        existing["hooks"] = generated["hooks"]
    else:
        existing["hooks"].update(generated["hooks"])

    settings_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return settings_path


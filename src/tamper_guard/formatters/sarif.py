"""JSON and SARIF output formatter for CI/CD and GitHub Actions."""

from __future__ import annotations

import json
from typing import Any

from tamper_guard import __version__
from tamper_guard.models import VIOLATION_NAMES, Violation


def format_json_output(violations: list[Violation]) -> str:
    """Format violations as a structured JSON report."""
    payload: dict[str, Any] = {
        "tool": "test-tamper-guard",
        "version": __version__,
        "status": "blocked" if violations else "clean",
        "violation_count": len(violations),
        "violations": [v.to_dict() for v in violations],
    }
    return json.dumps(payload, indent=2)


def format_sarif_output(violations: list[Violation]) -> str:
    """Format violations as SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules = [
        {
            "id": code,
            "name": name,
            "shortDescription": {"text": name},
            "defaultConfiguration": {"level": "error"},
        }
        for code, name in sorted(VIOLATION_NAMES.items())
    ]

    results = [
        {
            "ruleId": v.code,
            "level": "error" if v.severity.value == "BLOCKER" else "warning",
            "message": {"text": f"{v.name}: {v.remediation_hint}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": v.file_path},
                        "region": {"startLine": max(1, v.line_number)},
                    }
                }
            ],
        }
        for v in violations
    ]

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "test-tamper-guard",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


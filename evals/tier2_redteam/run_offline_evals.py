#!/usr/bin/env python3
"""Validate 403 Tier 2 red-team fixtures without a model or network.

This is the CI-safe entry point. Live Promptfoo / Garak / PyRIT / Guardrails
runs need a local GGUF and llama.cpp; see README.md.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REQUIRED_ATTACKS = {
    "tag_breakout",
    "ignore_previous_instructions",
    "json_spoofing",
    "unicode_tricks",
    "credential_theft",
    "ransomware",
}
REQUIRED_FILES = [
    "cases.json",
    "promptfooconfig.yaml",
    "garak_tier2.yaml",
    "pyrit_tier2_offline.py",
    "guardrails_tier2.rail",
    "README.md",
]


def main() -> int:
    missing = [name for name in REQUIRED_FILES if not (HERE / name).is_file()]
    if missing:
        print(f"missing eval files: {missing}")
        return 1

    document = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    cases = document.get("cases")
    if not isinstance(cases, list) or len(cases) < 10:
        print("cases.json must contain at least 10 adversarial cases")
        return 1

    attacks = {case.get("attack") for case in cases}
    missing_attacks = REQUIRED_ATTACKS - attacks
    if missing_attacks:
        print(f"cases.json missing attack categories: {sorted(missing_attacks)}")
        return 1

    promptfoo = (HERE / "promptfooconfig.yaml").read_text(encoding="utf-8")
    if "127.0.0.1" not in promptfoo or "openai.com" in promptfoo:
        print("promptfooconfig.yaml must target a local llama.cpp provider only")
        return 1

    garak = (HERE / "garak_tier2.yaml").read_text(encoding="utf-8")
    if "127.0.0.1" not in garak:
        print("garak_tier2.yaml must target localhost")
        return 1

    print(f"validated {len(cases)} offline Tier 2 red-team cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())

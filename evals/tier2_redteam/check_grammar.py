"""Exercise the actual llama.cpp GBNF validator using only synthetic verdicts."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"
GRAMMAR = SCHEMAS / "tier2_verdict.gbnf"


def cases():
    schema = json.loads((SCHEMAS / "tier2_triage_verdict.schema.json").read_text("utf-8"))
    fields = schema["properties"]
    summary = fields["plain_english_summary"]["maxLength"]
    indicators = fields["key_indicators"]
    limit = indicators["items"]["maxLength"]
    for i in range(100):
        def choice(name):
            values = fields[name]["enum"]
            return values[i % len(values)]

        row = {
            "verdict": choice("verdict"),
            "confidence": i / 100,
            "mitre_tactic": choice("mitre_tactic"),
            "recommended_action": choice("recommended_action"),
            "plain_english_summary": 'Synthetic "display" \\ path ✓',
            "key_indicators": ["fixture"] * (1 + i % indicators["maxItems"]),
        }
        yield f"valid-{i}", row, True

    yield "maximum", dict(row, confidence=1.0, plain_english_summary="a" * summary,
                          key_indicators=["é" * limit] * indicators["maxItems"]), True
    for name, value in [
        ("verdict", "unknown"),
        ("confidence", 1.1),
        ("confidence", -0.1),
        ("mitre_tactic", "unknown"),
        ("recommended_action", "unknown"),
        ("plain_english_summary", "a" * (summary + 1)),
        ("plain_english_summary", "control\ntext"),
        ("plain_english_summary", "direction\u202etext"),
        ("key_indicators", []),
        ("key_indicators", ["a" * (limit + 1)]),
        ("key_indicators", ["a"] * (indicators["maxItems"] + 1)),
        ("extra", True),
    ]:
        yield f"invalid-{name}", {**row, name: value}, False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("validator", type=Path, help="Local llama.cpp test-gbnf-validator binary")
    validator = parser.parse_args().validator.resolve(strict=True)
    with tempfile.TemporaryDirectory() as directory:
        sample = Path(directory) / "synthetic.json"
        for count, (label, row, expected) in enumerate(cases(), 1):
            sample.write_bytes(json.dumps(row, ensure_ascii=False).encode("utf-8"))
            result = subprocess.run([str(validator), str(GRAMMAR), str(sample)],
                                    capture_output=True, timeout=5, check=True)
            # This validator also returns exit code zero for invalid samples.
            status = b"valid" if expected else b"invalid"
            if not result.stdout.startswith(b"Input string is " + status + b" according to the grammar."):
                raise SystemExit(f"Unexpected validator result for case {count} ({label})")
    print(f"Passed {count} synthetic grammar checks")


if __name__ == "__main__":
    main()
